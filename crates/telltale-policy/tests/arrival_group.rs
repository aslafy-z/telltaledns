//! FLT-005, DNS-018, UPS-007 (ADR-303) — the arrival group: the group a query's address gives a
//! device without groups of its own, at the node's site. A device with groups of its own keeps
//! them; zones and routes may select on the arrival group beside them.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::net::IpAddr;
use std::sync::Arc;

use telltale_policy::{
    ClientTable, GroupOrigin, IdSource, Neighbors, Pod, Workload, WorkloadTable, Workloads,
};

/// A configuration for a node of `site`, with `rest` after its `[cluster]` section.
fn table(site: &str, rest: &str) -> ClientTable {
    let text = format!("[cluster]\nsite = \"{site}\"\n{rest}");
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", &text)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap_or_else(|e| panic!("{e:?}"))
        .config;
    ClientTable::from_config(&cfg)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap_or_else(|e| panic!("`{s}`: {e}"))
}

/// The device's groups and its arrival group, for a query from `addr` with client ID `id`.
fn seen(t: &ClientTable, addr: &str, id: Option<&str>, wl: &Workloads) -> (Vec<String>, String) {
    let ident = t.identify(ip(addr), id, None, &Neighbors::default(), wl);
    let groups = t
        .group_names(ident)
        .iter()
        .map(ToString::to_string)
        .collect();
    let arrival = t.arrival_names(ident, ip(addr), wl);
    assert_eq!(arrival.len(), 1, "one arrival group");
    (groups, arrival[0].to_string())
}

/// Two homes, each a site with a default group, an edge proxy's addresses, a phone known by its
/// client ID with a group of its own, and a zone that selects on the arrival group (the table
/// looks workloads up for arrival only while something selects on it).
const HOMES: &str = r#"
[[group]]
name = "lan-a"
nodes = ["site:a"]

[[group]]
name = "lan-b"
nodes = ["site:b"]

[[group]]
name = "internet"
networks = ["198.51.100.10/32"]

[[group]]
name = "roaming"

[[group]]
name = "vpn"

[[client]]
name = "phone"
match = ["id:phone-1"]
groups = ["roaming"]

[[zone]]
name = "home.example"
network_groups = ["lan-a"]
[[zone.record]]
name = "nas.home.example"
type = "A"
value = "192.168.1.10"
"#;

// REQ: FLT-005, DNS-018 (ADR-303) — a device with groups of its own keeps them everywhere; its
// arrival group is its site's default at home, and the edge proxy's network group away.
#[test]
fn flt_005_a_client_id_device_keeps_its_groups_and_arrives_from_its_network() {
    let a = table("a", HOMES);
    let none = Workloads::none();
    assert_eq!(
        seen(&a, "192.168.1.30", Some("phone-1"), none),
        (vec!["roaming".to_owned()], "lan-a".to_owned()),
        "at home A: the site default"
    );
    assert_eq!(
        seen(&a, "198.51.100.10", Some("phone-1"), none),
        (vec!["roaming".to_owned()], "internet".to_owned()),
        "through the edge proxy: the proxy's network group"
    );
    let b = table("b", HOMES);
    assert_eq!(
        seen(&b, "192.168.1.30", Some("phone-1"), none),
        (vec!["roaming".to_owned()], "lan-b".to_owned()),
        "at home B"
    );
    // A device without groups of its own arrives from the group it has.
    assert_eq!(
        seen(&a, "192.168.1.31", None, none),
        (vec!["lan-a".to_owned()], "lan-a".to_owned())
    );
    assert_eq!(
        seen(&a, "198.51.100.10", None, none),
        (vec!["internet".to_owned()], "internet".to_owned())
    );
    // A node whose site no group names: `default`.
    let other = table("c", HOMES);
    assert_eq!(
        seen(&other, "192.168.1.30", Some("phone-1"), none).1,
        "default"
    );
}

// REQ: FLT-005 (ADR-220, ADR-303) — one address reused at two sites arrives from two groups.
#[test]
fn flt_005_a_reused_range_arrives_from_each_sites_group() {
    let cfg = r#"
[[group]]
name = "home1"
nodes = ["site:home1"]
networks = ["192.168.1.0/24"]

[[group]]
name = "home2"
nodes = ["site:home2"]
networks = ["192.168.1.0/24"]

[[group]]
name = "roaming"

[[client]]
name = "phone"
match = ["id:phone-1"]
groups = ["roaming"]
"#;
    let none = Workloads::none();
    for (site, group) in [
        ("home1", "home1"),
        ("home2", "home2"),
        ("elsewhere", "default"),
    ] {
        let t = table(site, cfg);
        assert_eq!(
            seen(&t, "192.168.1.20", Some("phone-1"), none),
            (vec!["roaming".to_owned()], group.to_owned()),
            "{site}"
        );
    }
}

fn workload(addr: IpAddr, group: Option<&str>, origin: GroupOrigin) -> Workload {
    Workload {
        namespace: "tailscale".into(),
        kind: "sts".into(),
        name: "proxy".into(),
        text: Arc::from("tailscale/sts/proxy"),
        key: [9; 16],
        group: group.map(Into::into),
        origin,
        pods: vec![Pod {
            name: "proxy-0".into(),
            ips: vec![addr],
            deleted_s: None,
        }],
        labels: Vec::new(),
    }
}

// REQ: FLT-017, FLT-005 (ADR-303) — a query from a pod arrives from the pod's workload group (a
// `[[kubernetes.map]]` rule here), also for a device that its client ID recognized before the
// workload step; a workload no rule places arrives from the site default.
#[test]
fn flt_017_a_query_through_a_mapped_pod_arrives_from_the_workloads_group() {
    let a = table("a", HOMES);
    let pod = ip("10.42.0.7");
    let wl = Workloads::default();
    wl.replace(WorkloadTable::new(vec![workload(
        pod,
        Some("vpn"),
        GroupOrigin::Map,
    )]));
    let id = a.identify(pod, Some("phone-1"), None, &Neighbors::default(), &wl);
    assert_eq!(id.source, IdSource::ClientId);
    assert_eq!(
        seen(&a, "10.42.0.7", Some("phone-1"), &wl),
        (vec!["roaming".to_owned()], "vpn".to_owned()),
        "the phone through the VPN's proxy pod"
    );
    assert_eq!(
        seen(&a, "10.42.0.7", None, &wl),
        (vec!["vpn".to_owned()], "vpn".to_owned()),
        "the pod itself"
    );
    // No map entry, no label, no `default_group`: the site default, as for its groups.
    let bare = Workloads::default();
    bare.replace(WorkloadTable::new(vec![workload(
        pod,
        None,
        GroupOrigin::None,
    )]));
    assert_eq!(
        seen(&a, "10.42.0.7", Some("phone-1"), &bare),
        (vec!["roaming".to_owned()], "lan-a".to_owned())
    );
    assert_eq!(
        seen(&a, "10.42.0.7", None, &bare),
        (vec!["lan-a".to_owned()], "lan-a".to_owned())
    );
}

// REQ: FLT-005 (ADR-303) — the table looks a workload up for arrival only while a zone or a route
// selects on it: without one, a recognized device's arrival is its address's network group (the
// value nothing reads).
#[test]
fn flt_005_arrival_is_used_only_while_a_zone_or_route_selects_on_it() {
    let without = HOMES.split("[[zone]]").next().unwrap();
    assert!(!table("a", without).arrival_used());
    assert!(table("a", HOMES).arrival_used());
    let route = format!(
        "{without}[[upstream]]\nname = \"u\"\nurl = \"udp://127.0.0.1:9\"\n[[upstream_group]]\nname = \"default\"\nmembers = [\"u\"]\n[[route]]\nmatch_suffix = [\"home.example\"]\nmatch_network_group = [\"lan-a\"]\nupstream_group = \"default\"\n"
    );
    assert!(table("a", &route).arrival_used());
}
