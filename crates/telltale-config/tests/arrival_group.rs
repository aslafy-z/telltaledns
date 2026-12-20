//! DNS-018, UPS-007 (ADR-303) — `[[zone]] network_groups` and `[[route]] match_network_group`:
//! the names are configured groups, a zone is unique over its apex and both group lists, a route
//! needs one condition, and neither key is written while unset.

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
nodes = ["site:a"]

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

// REQ: DNS-018, UPS-007 (ADR-303) — the names must be configured groups (or `default`); on a
// `node_only` route an unknown one is only warned about.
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
    let route = |node_only: bool| {
        format!(
            "[[route]]\nmatch_suffix = [\"home.example\"]\nmatch_network_group = [\"lan-z\"]\nupstream_group = \"lan-a-dns\"\nnode_only = {node_only}\n"
        )
    };
    assert_eq!(
        errors(&route(false)),
        [(
            "route[0].match_network_group[0]".to_owned(),
            "no group `lan-z`".to_owned()
        )]
    );
    let warned = load(&route(true)).unwrap().warnings;
    assert!(
        warned
            .iter()
            .any(|w| w.starts_with("route[0].match_network_group: no group `lan-z`")),
        "{warned:?}"
    );
}

// REQ: UPS-007 (ADR-303) — `match_network_group` alone is a condition: such a route is valid; a
// route with no condition at all is still refused, naming the new key too.
#[test]
fn ups_007_a_route_may_match_the_network_group_alone() {
    assert!(
        load("[[route]]\nmatch_network_group = [\"lan-a\"]\nupstream_group = \"lan-a-dns\"\n")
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
}
