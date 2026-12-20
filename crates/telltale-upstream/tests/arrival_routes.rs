//! REQ: UPS-007, DNS-017 (ADR-303) — `[[route]] match_network_group`: a condition on the group of
//! the network a query arrives from, combined with the route's other conditions. It doesn't change how
//! routes rank: the longest suffix, then the first explicit route in the file, then the routes made
//! from the client groups' own `upstreams`, then `default`.

#![allow(clippy::unwrap_used)]

use telltale_proto::{NameBuf, rtype};
use telltale_upstream::{Question, Router};

fn router(routes: &str) -> Router {
    let toml = format!(
        r#"
[[upstream]]
name = "u"
url = "udp://127.0.0.1:9"
[[upstream_group]]
name = "default"
members = ["u"]
[[upstream_group]]
name = "lan-a-dns"
members = ["u"]
[[upstream_group]]
name = "lan-b-dns"
members = ["u"]
[[upstream_group]]
name = "roaming-dns"
members = ["u"]
[[upstream_group]]
name = "txt-dns"
members = ["u"]
[[group]]
name = "lan-a"
[[group]]
name = "lan-b"
[[group]]
name = "roaming"
upstreams = "roaming-dns"
{routes}"#
    );
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", &toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap()
        .config;
    Router::from_config(&cfg).unwrap()
}

fn q(name: &str, qtype: u16) -> Question {
    Question {
        name: NameBuf::from_presentation(name).unwrap(),
        qtype,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        client_subnet: 0,
    }
}

/// The upstream group a query for `name`/`qtype` from a device in `groups`, arriving from
/// `arrival`, goes to.
fn pick(r: &Router, name: &str, qtype: u16, groups: &[&str], arrival: &[&str]) -> String {
    r.select_arriving(&q(name, qtype), groups, arrival)
        .unwrap()
        .group
        .name
        .clone()
}

const PER_HOME: &str = r#"
[[route]]
match_suffix = ["home.example"]
match_network_group = ["lan-a"]
upstream_group = "lan-a-dns"
[[route]]
match_suffix = ["home.example"]
match_network_group = ["lan-b"]
upstream_group = "lan-b-dns"
"#;

// REQ: UPS-007 (ADR-303) — a route for each home's arrival group; the device's own groups (and
// their `upstreams`) are not what selects it.
#[test]
fn ups_007_a_route_follows_the_arrival_group() {
    let r = router(PER_HOME);
    let roaming = &["roaming"];
    assert_eq!(
        pick(&r, "nas.home.example", rtype::A, roaming, &["lan-a"]),
        "lan-a-dns"
    );
    assert_eq!(
        pick(&r, "nas.home.example", rtype::A, roaming, &["lan-b"]),
        "lan-b-dns"
    );
    assert_eq!(
        pick(&r, "nas.home.example", rtype::A, roaming, &["internet"]),
        "roaming-dns",
        "elsewhere: the device's own group's upstreams"
    );
    assert_eq!(
        pick(&r, "www.example.org", rtype::A, roaming, &["lan-a"]),
        "roaming-dns",
        "another name"
    );
    // `select` knows no arrival group: such a route never applies there.
    let plain = r.select(&q("nas.home.example", rtype::A), roaming).unwrap();
    assert_eq!(plain.group.name, "roaming-dns");
}

// REQ: UPS-007 (ADR-303) — with `match_group` and `match_qtype` too, every condition has to hold.
#[test]
fn ups_007_every_condition_of_a_route_has_to_hold() {
    let r = router(
        r#"
[[route]]
match_suffix = ["home.example"]
match_group = ["roaming"]
match_network_group = ["lan-a"]
match_qtype = ["TXT"]
upstream_group = "txt-dns"
"#,
    );
    let name = "nas.home.example";
    assert_eq!(
        pick(&r, name, rtype::TXT, &["roaming"], &["lan-a"]),
        "txt-dns"
    );
    assert_eq!(
        pick(&r, name, rtype::A, &["roaming"], &["lan-a"]),
        "roaming-dns"
    );
    assert_eq!(
        pick(&r, name, rtype::TXT, &["lan-a"], &["lan-a"]),
        "default"
    );
    assert_eq!(
        pick(&r, name, rtype::TXT, &["roaming"], &["lan-b"]),
        "roaming-dns"
    );
}

// REQ: UPS-007 (ADR-096, ADR-303) — the key is not a rank: a longer suffix wins over it, and
// between routes of the same suffix length the first in the file wins.
#[test]
fn ups_007_the_arrival_condition_does_not_rank_a_route() {
    let r = router(
        r#"
[[route]]
match_suffix = ["home.example"]
match_network_group = ["lan-a"]
upstream_group = "lan-a-dns"
[[route]]
match_suffix = ["printer.home.example"]
upstream_group = "lan-b-dns"
[[route]]
match_suffix = ["lab.example"]
upstream_group = "txt-dns"
[[route]]
match_suffix = ["lab.example"]
match_network_group = ["lan-a"]
upstream_group = "lan-a-dns"
"#,
    );
    let lan = &["lan-a"];
    assert_eq!(
        pick(&r, "x.printer.home.example", rtype::A, lan, lan),
        "lan-b-dns",
        "the longer suffix"
    );
    assert_eq!(
        pick(&r, "x.lab.example", rtype::A, lan, lan),
        "txt-dns",
        "the same suffix: the first in the file"
    );
    // A route without a suffix ranks with `match_group` routes: before the group's `upstreams`.
    let bare =
        router("[[route]]\nmatch_network_group = [\"lan-a\"]\nupstream_group = \"lan-a-dns\"\n");
    assert_eq!(
        pick(&bare, "www.example.org", rtype::A, &["roaming"], lan),
        "lan-a-dns"
    );
    assert_eq!(
        pick(&bare, "www.example.org", rtype::A, &["roaming"], &["lan-b"]),
        "roaming-dns"
    );
}

// REQ: UPS-007, OBS-015 (ADR-273, ADR-303) — a route with the key is not a route for every query.
#[test]
fn ups_007_a_route_by_arrival_does_not_serve_every_query() {
    let toml = r#"
[[upstream]]
name = "u"
url = "udp://127.0.0.1:9"
[[upstream_group]]
name = "lan-a-dns"
members = ["u"]
[[group]]
name = "lan-a"
[[route]]
match_network_group = ["lan-a"]
upstream_group = "lan-a-dns"
"#;
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap()
        .config;
    let r = Router::from_config(&cfg).unwrap();
    assert!(!r.unrouted_has_upstream());
    assert!(
        r.select_arriving(&q("a.example", rtype::A), &["x"], &["lan-b"])
            .is_none()
    );
}
