//! DNS-018, UPS-007 (ADR-303) — `[[zone]] network_groups` and `[[route]] match_network_group`:
//! the names are configured groups, a zone is unique over its apex and both group lists, a route
//! with the key needs a suffix, and neither key is written while unset.

use telltale_config::{ConfigError, Loader};

const BASE: &str = r#"
[[upstream]]
name = "u"
url = "udp://127.0.0.1:9"

[[upstream_group]]
name = "default"
members = ["u"]

[[upstream_group]]
name = "lan-a-dns"
members = ["u"]

[[group]]
name = "lan-a"
networks = ["192.168.1.0/24"]
nodes = ["site:a"]

[[group]]
name = "site-b"
nodes = ["site:b"]

[[group]]
name = "internet"
networks = ["198.51.100.10/32"]

[[group]]
name = "roaming"
"#;

fn load(extra: &str) -> Result<telltale_config::Loaded, Vec<ConfigError>> {
    Loader::new()
        .toml_str("t.toml", format!("{BASE}{extra}"))
        .env(Vec::<(String, String)>::new())
        .load()
}

fn errors(extra: &str) -> Vec<(String, String)> {
    load(extra)
        .err()
        .unwrap_or_default()
        .into_iter()
        .map(|e| (e.path, e.message))
        .collect()
}

fn zone(groups: &str, network_groups: &str) -> String {
    format!(
        "[[zone]]\nname = \"home.example\"\ngroups = [{groups}]\nnetwork_groups = [{network_groups}]\n[[zone.record]]\nname = \"nas.home.example\"\ntype = \"A\"\nvalue = \"192.168.1.10\"\n"
    )
}

// REQ: DNS-018 (ADR-303) — the same apex twice is an error only with the same groups and the same
// network groups (each compared as a set).
#[test]
fn dns_018_a_zone_is_unique_over_its_groups_and_network_groups() {
    let same = format!(
        "{}{}",
        zone("\"roaming\"", "\"lan-a\", \"internet\""),
        zone("\"roaming\"", "\"internet\", \"lan-a\"")
    );
    assert_eq!(
        errors(&same),
        [(
            "zone[1].name".to_owned(),
            "the same zone twice for the same groups and network groups".to_owned()
        )]
    );
    for (a, b) in [
        (zone("", "\"lan-a\""), zone("", "\"internet\"")),
        (zone("", "\"lan-a\""), zone("", "")),
        (zone("\"roaming\"", "\"lan-a\""), zone("\"roaming\"", "")),
        (zone("\"roaming\"", "\"lan-a\""), zone("", "\"lan-a\"")),
    ] {
        assert!(load(&format!("{a}{b}")).is_ok(), "{a}{b}");
    }
    assert_eq!(
        errors(&format!("{}{}", zone("", ""), zone("", ""))),
        [(
            "zone[1].name".to_owned(),
            "the same zone twice for the same groups and network groups".to_owned()
        )],
        "two zones for everyone, as before"
    );
}

// REQ: DNS-018, UPS-007 (ADR-303) — a zone's names must be configured groups (or `default`), as
// its `groups`; a route's unknown name is a warning on any route, as for `match_group`.
#[test]
fn dns_018_network_groups_name_configured_groups() {
    assert_eq!(
        errors(&zone("", "\"lan-z\"")),
        [(
            "zone[0].network_groups[0]".to_owned(),
            "no group `lan-z`".to_owned()
        )]
    );
    assert!(load(&zone("", "\"default\"")).is_ok());
    for node_only in [false, true] {
        let route = format!(
            "[[route]]\nmatch_suffix = [\"home.example\"]\nmatch_network_group = [\"lan-z\"]\nmatch_group = [\"lan-y\"]\nupstream_group = \"lan-a-dns\"\nnode_only = {node_only}\n"
        );
        let warned = load(&route).unwrap().warnings;
        for key in [
            "match_network_group: no group `lan-z`",
            "match_group: no group `lan-y`",
        ] {
            assert!(
                warned
                    .iter()
                    .any(|w| w.starts_with(&format!("route[0].{key}"))),
                "node_only = {node_only}, {key}: {warned:?}"
            );
        }
    }
}

// REQ: DNS-018, UPS-007 (ADR-303) — only addresses in a group's `networks`, or Kubernetes workloads
// mapped to it, arrive from a group: naming one without `networks` (a site's default group, or a
// group for devices only) is warned about, once per key; a network group and `default` are not.
#[test]
fn dns_018_a_group_without_networks_named_as_arrival_is_warned_about() {
    let warned = |extra: &str| -> Vec<String> {
        load(extra)
            .unwrap()
            .warnings
            .into_iter()
            .filter(|w| w.contains("has no networks"))
            .collect()
    };
    let route = |g: &str| {
        format!(
            "[[route]]\nmatch_suffix = [\"lan.example\"]\nmatch_network_group = [\"{g}\"]\nupstream_group = \"lan-a-dns\"\n"
        )
    };
    for g in ["roaming", "site-b"] {
        let w = warned(&format!("{}{}", zone("", &format!("\"{g}\"")), route(g)));
        assert_eq!(
            w,
            [
                format!(
                    "route[0].match_network_group: group `{g}` has no networks, so nothing arrives from it"
                ),
                format!(
                    "zone[0].network_groups: group `{g}` has no networks, so nothing arrives from it"
                ),
            ],
            "{g}"
        );
    }
    assert_eq!(
        warned(&format!(
            "{}{}[kubernetes]\nenabled = true\n",
            zone("", "\"roaming\""),
            route("roaming")
        )),
        [
            "route[0].match_network_group: group `roaming` has no networks, so only a Kubernetes workload mapped to it arrives from it",
            "zone[0].network_groups: group `roaming` has no networks, so only a Kubernetes workload mapped to it arrives from it",
        ]
    );
    for g in ["lan-a", "default"] {
        assert_eq!(
            warned(&format!("{}{}", zone("", &format!("\"{g}\"")), route(g))),
            Vec::<String>::new(),
            "{g}"
        );
    }
}

// REQ: UPS-007 (ADR-303) — a route with `match_network_group` needs a `match_suffix` other than
// the root: a route for every name would rank before the devices' own group `upstreams` and take
// them away (filtering resolvers included) wherever the arrival matches. With a suffix it is
// valid; a route with no condition at all is still refused, naming the new key too.
#[test]
fn ups_007_a_route_by_network_group_needs_a_suffix() {
    let route = |suffix: &str, extra: &str| {
        format!(
            "[[route]]\n{suffix}match_network_group = [\"lan-a\"]\n{extra}upstream_group = \"lan-a-dns\"\n"
        )
    };
    let want = [(
        "route[0].match_suffix".to_owned(),
        "match_network_group needs a match_suffix other than the root".to_owned(),
    )];
    for bad in [
        route("", ""),
        route("match_suffix = [\".\"]\n", ""),
        route("match_suffix = [\"home.example\", \".\"]\n", ""),
        route("", "match_group = [\"roaming\"]\nmatch_qtype = [\"PTR\"]\n"),
    ] {
        assert_eq!(errors(&bad), want, "{bad}");
    }
    assert!(load(&route("match_suffix = [\"home.example\"]\n", "")).is_ok());
    assert!(
        load(&route(
            "match_suffix = [\"168.192.in-addr.arpa\"]\n",
            "match_qtype = [\"PTR\"]\n"
        ))
        .is_ok()
    );
    assert_eq!(
        errors("[[route]]\nupstream_group = \"lan-a-dns\"\n"),
        [(
            "route[0]".to_owned(),
            "needs at least one of match_suffix, match_group, match_network_group, match_qtype"
                .to_owned()
        )]
    );
}

// REQ: DNS-018 (ADR-293, ADR-303) — a route under a zone is warned about only when the zone and
// the route can serve the same query: their network groups too must overlap, or one be unset.
#[test]
fn dns_018_a_route_under_a_zone_is_warned_about_by_network_group_too() {
    let warns = |zone_ng: &str, route_ng: &str| {
        let route = format!(
            "[[route]]\nmatch_suffix = [\"nas.home.example\"]\nmatch_network_group = [{route_ng}]\nupstream_group = \"lan-a-dns\"\n"
        );
        load(&format!("{}{route}", zone("", zone_ng)))
            .unwrap()
            .warnings
            .into_iter()
            .filter(|w| w.contains("zones answer first"))
            .count()
    };
    assert_eq!(warns("\"lan-a\"", "\"lan-a\""), 1);
    assert_eq!(warns("\"lan-a\"", ""), 1);
    assert_eq!(warns("", "\"internet\""), 1);
    assert_eq!(
        warns("\"lan-a\"", "\"internet\""),
        0,
        "never the same query"
    );
}

// REQ: DNS-018, UPS-007, CLU-010 (ADR-303) — unset keys are not written: every existing
// configuration keeps its bytes (and so its hash); set ones are, and read back.
#[test]
fn dns_018_network_keys_are_written_only_when_set() {
    let plain = load(
        "[[route]]\nmatch_suffix = [\"home.example\"]\nupstream_group = \"lan-a-dns\"\n[[zone]]\nname = \"home.example\"\n[[zone.record]]\nname = \"nas.home.example\"\ntype = \"A\"\nvalue = \"192.168.1.10\"\n",
    )
    .unwrap()
    .config;
    let text = toml::to_string(&plain).unwrap();
    assert!(
        !text.contains("network_group"),
        "nothing written while unset: {text}"
    );
    // CLU-010 (ADR-047) — replicas compare the shared part's canonical JSON: unchanged too.
    let shared = telltale_config::shared::shared_part(&plain).to_string();
    assert!(
        !shared.contains("network_group"),
        "nothing shared while unset: {shared}"
    );
    let set = load(&format!(
        "{}[[route]]\nmatch_suffix = [\"home.example\"]\nmatch_network_group = [\"lan-a\"]\nupstream_group = \"lan-a-dns\"\n",
        zone("", "\"lan-a\"")
    ))
    .unwrap()
    .config;
    assert_eq!(set.zone[0].network_groups[0].as_str(), "lan-a");
    assert_eq!(set.route[0].match_network_group[0].as_str(), "lan-a");
    let text = toml::to_string(&set).unwrap();
    assert!(
        text.contains("network_groups = [\"lan-a\"]")
            && text.contains("match_network_group = [\"lan-a\"]"),
        "{text}"
    );
    let shared = telltale_config::shared::shared_part(&set);
    assert_eq!(shared["zone"][0]["network_groups"][0], "lan-a");
    assert_eq!(shared["route"][0]["match_network_group"][0], "lan-a");
}

// REQ: DNS-019, UPS-007 (ADR-199, ADR-303) — the hint about a group whose own upstreams are at
// private addresses: a reverse route limited to some arrivals doesn't quiet it, since the group's
// devices elsewhere still get NXDOMAIN; the same route without the key does.
#[test]
fn dns_019_an_arrival_route_does_not_quiet_the_private_reverse_hint() {
    let office = "[[upstream]]\nname = \"router\"\nurl = \"udp://192.168.1.1\"\n[[upstream_group]]\nname = \"office\"\nmembers = [\"router\"]\n[[group]]\nname = \"Office\"\nupstreams = \"office\"\n";
    let hints = |route: &str| {
        load(&format!("{office}{route}"))
            .unwrap()
            .warnings
            .into_iter()
            .filter(|w| w.contains("reverse lookups"))
            .count()
    };
    let route = |key: &str| {
        format!(
            "[[route]]\nmatch_suffix = [\"168.192.in-addr.arpa\"]\n{key}upstream_group = \"office\"\n"
        )
    };
    assert_eq!(hints(""), 1);
    assert_eq!(hints(&route("match_network_group = [\"lan-a\"]\n")), 1);
    assert_eq!(hints(&route("")), 0);
}
