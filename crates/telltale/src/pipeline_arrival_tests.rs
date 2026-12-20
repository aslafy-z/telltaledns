//! REQ: DNS-018, UPS-007, FLT-005 (ADR-303) — zones and routes that follow the network a query
//! arrives from: a device recognized by client ID keeps its own groups (filtering, block mode, the
//! logged group) and gets its home network's zone and route only when it asks from that network.
//!
//! The routes are told apart by the cache: each upstream group has its own cached answer for the
//! routed name (the cache view is the upstream group), so the answer says which route was taken.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use telltale_cache::{Cache, CachePolicy};
use telltale_net::{ClientId, QueryHandler, RequestMeta, Response, Transport};
use telltale_policy::{GroupOrigin, LocalData, Pod, Workload, WorkloadTable};
use telltale_proto::{
    NameBuf, ResponseBuilder, Section, build_query, parse_query, rcode, records, rtype, summarize,
};
use telltale_telemetry::event::Record;
use telltale_upstream::Router;

use super::tests::install_lists;
use super::{Handler, Pipeline, Policy, Settings};

const BASE: &str = r#"
[access]
allowed_networks = ["10.0.0.0/8", "192.168.0.0/16", "198.51.100.0/24"]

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

[[list]]
name = "ads"
rules = ["||ads.example^"]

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
name = "vpn"

[[group]]
name = "guest"

[[group]]
name = "roaming"
block_mode = "nxdomain"

[[client]]
name = "phone"
match = ["id:phone-1"]
groups = ["roaming"]

[[client]]
name = "tablet"
match = ["id:tablet-1"]
groups = ["guest"]
"#;

/// The issue's example: a zone and a route for each home, chosen by the arrival group.
const HOMES: &str = r#"
[[zone]]
name = "home.example"
network_groups = ["lan-a"]
[[zone.record]]
name = "nas.home.example"
type = "A"
value = "192.168.1.10"

[[zone]]
name = "home.example"
network_groups = ["lan-b"]
[[zone.record]]
name = "nas.home.example"
type = "A"
value = "192.168.2.10"

[[zone]]
name = "home.example"
network_groups = ["vpn"]
[[zone.record]]
name = "nas.home.example"
type = "A"
value = "100.64.0.10"

[[route]]
match_suffix = ["lan.example"]
match_network_group = ["lan-a"]
upstream_group = "lan-a-dns"

[[route]]
match_suffix = ["lan.example"]
match_network_group = ["lan-b"]
upstream_group = "lan-b-dns"
"#;

const LAN: &str = "192.168.1.30";
const EDGE: &str = "198.51.100.10";
const POD: &str = "10.42.0.7";

/// A node of `site` with [`BASE`] and `extra`: its zones loaded, the list `ads` installed, and
/// the routed name cached for each upstream group with its own address.
fn node(site: &str, extra: &str) -> Arc<Pipeline> {
    let cfg: telltale_config::Config = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            format!("[cluster]\nsite = \"{site}\"\n{BASE}{extra}"),
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let (local, _) = LocalData::from_config(&cfg);
    let mut policy = Policy::from_config_for_site(&cfg, local, site);
    policy.zones = Arc::new(crate::server::load_zones(&cfg).unwrap());
    let p = Pipeline::new(
        Settings::default(),
        Arc::new(Cache::new(CachePolicy::default())),
        Arc::new(Router::from_config(&cfg).unwrap()),
        policy,
    );
    install_lists(&p, &[("ads", "||ads.example^\n")]);
    for (group, last) in [("default", 9), ("lan-a-dns", 1), ("lan-b-dns", 2)] {
        cache(
            &p,
            "printer.lan.example",
            group,
            Ipv4Addr::new(10, 0, 0, last),
        );
        cache(
            &p,
            "nas.home.example",
            group,
            Ipv4Addr::new(203, 0, 113, last),
        );
    }
    p
}

/// Caches `name A ip` in upstream group `group`'s view, as its upstream's answer would be.
fn cache(p: &Pipeline, name: &str, group: &str, ip: Ipv4Addr) {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let len = build_query(&mut buf, 1, &n, rtype::A, 1, true, None).unwrap();
    let q = parse_query(&buf[..len]).unwrap();
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    b.answer_a(300, ip).unwrap();
    let len = b.finish(None).unwrap();
    let router = Arc::clone(&p.current().router);
    let view = router
        .groups()
        .iter()
        .position(|g| g.name == group)
        .unwrap();
    p.cache
        .insert(
            &p.key(&q, u16::try_from(view).unwrap()),
            &q,
            &out[..len],
            Instant::now(),
        )
        .unwrap();
}

/// What `peer` (with client ID `id`) gets for `name` A: the rcode and the first address.
fn ask(p: &Arc<Pipeline>, peer: &str, id: Option<&str>, name: &str) -> (u16, Option<IpAddr>) {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let len = build_query(&mut buf, 7, &n, rtype::A, 1, true, None).unwrap();
    let meta = RequestMeta {
        peer: format!("{peer}:5353").parse().unwrap(),
        local: None,
        transport: Transport::Dot,
        client_id: id.and_then(ClientId::new),
    };
    let mut out = [0u8; 4096];
    let Response::Ready(n) = Handler(Arc::clone(p)).handle(&buf[..len], &meta, &mut out) else {
        panic!("{name} from {peer}: answered at once");
    };
    let msg = &out[..n];
    let first = records(msg).unwrap().find_map(|r| {
        let r = r.ok()?;
        let v4: [u8; 4] = r.rdata(msg).try_into().ok()?;
        (r.section == Section::Answer && r.rtype == rtype::A).then(|| IpAddr::from(v4))
    });
    (summarize(msg).unwrap().rcode, first)
}

fn a(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// REQ: DNS-018 (ADR-303) — the phone gets its home's zone from its home's network (a site's
// default here) at each site, the VPN's through the VPN's proxy pod, and the public answer
// through the edge proxy; a LAN device without groups of its own gets the same zone as before.
#[test]
fn dns_018_a_client_id_device_sees_its_home_zone_only_from_home() {
    let a_node = node("a", HOMES);
    let name = "nas.home.example";
    assert_eq!(
        ask(&a_node, LAN, Some("phone-1"), name),
        (rcode::NOERROR, Some(a("192.168.1.10"))),
        "at home A"
    );
    assert_eq!(
        ask(&a_node, EDGE, Some("phone-1"), name),
        (rcode::NOERROR, Some(a("203.0.113.9"))),
        "through the edge proxy: the public answer"
    );
    assert_eq!(
        ask(&a_node, "192.168.1.31", None, name),
        (rcode::NOERROR, Some(a("192.168.1.10"))),
        "a LAN device without groups of its own"
    );
    let b_node = node("b", HOMES);
    assert_eq!(
        ask(&b_node, LAN, Some("phone-1"), name),
        (rcode::NOERROR, Some(a("192.168.2.10"))),
        "at home B, from the same address"
    );
    // REQ: FLT-017 — through a proxy pod that a `[[kubernetes.map]]` rule puts in `vpn`.
    a_node.workloads.replace(WorkloadTable::new(vec![Workload {
        namespace: "tailscale".into(),
        kind: "sts".into(),
        name: "proxy".into(),
        text: Arc::from("tailscale/sts/proxy"),
        key: [9; 16],
        group: Some("vpn".into()),
        origin: GroupOrigin::Map,
        pods: vec![Pod {
            name: "proxy-0".into(),
            ips: vec![POD.parse().unwrap()],
            deleted_s: None,
        }],
        labels: Vec::new(),
    }]));
    assert_eq!(
        ask(&a_node, POD, Some("phone-1"), name),
        (rcode::NOERROR, Some(a("100.64.0.10"))),
        "through the VPN's proxy pod"
    );
}

// REQ: UPS-007, DNS-017 (ADR-303) — the same for a route: each home's DNS server from its own
// network, `default` through the edge proxy.
#[test]
fn ups_007_a_client_id_device_takes_its_home_route_only_from_home() {
    let name = "printer.lan.example";
    let a_node = node("a", HOMES);
    assert_eq!(
        ask(&a_node, LAN, Some("phone-1"), name).1,
        Some(a("10.0.0.1")),
        "home A's DNS server"
    );
    assert_eq!(
        ask(&a_node, EDGE, Some("phone-1"), name).1,
        Some(a("10.0.0.9")),
        "through the edge proxy: default"
    );
    assert_eq!(
        ask(&node("b", HOMES), LAN, Some("phone-1"), name).1,
        Some(a("10.0.0.2")),
        "home B's"
    );
    // Without the key, the route follows the device's own groups, as before.
    let by_group = node(
        "a",
        "[[route]]\nmatch_suffix = [\"lan.example\"]\nmatch_group = [\"lan-a\"]\nupstream_group = \"lan-a-dns\"\n",
    );
    assert_eq!(
        ask(&by_group, LAN, Some("phone-1"), name).1,
        Some(a("10.0.0.9"))
    );
    assert_eq!(ask(&by_group, LAN, None, name).1, Some(a("10.0.0.1")));
}

// REQ: FLT-005, FLT-008, OBS-001 (ADR-303) — filtering, the block mode and the logged group follow
// the device's own groups wherever it arrives from.
#[test]
fn flt_005_filtering_follows_the_device_not_its_arrival() {
    let p = node("a", HOMES);
    let mut events = p.telemetry.drainer();
    let mut logged = |p: &Arc<Pipeline>| {
        let mut group = None;
        events.drain(|r| {
            if let Record::Query(e, _) = r {
                group = Some(e.group);
            }
        });
        let g = group.expect("logged");
        p.current().policy.clients.groups()[usize::from(g)]
            .name
            .to_string()
    };
    for peer in [LAN, EDGE] {
        assert_eq!(
            ask(&p, peer, Some("phone-1"), "ads.example"),
            (rcode::NXDOMAIN, None),
            "roaming's block mode, from {peer}"
        );
        assert_eq!(logged(&p), "roaming", "from {peer}");
        ask(&p, peer, Some("phone-1"), "nas.home.example");
        assert_eq!(logged(&p), "roaming", "a zone answer, from {peer}");
    }
    assert_eq!(
        ask(&p, "192.168.1.31", None, "ads.example"),
        (rcode::NOERROR, Some(a("0.0.0.0"))),
        "a LAN device: its own group's block mode"
    );
    assert_eq!(logged(&p), "lan-a");
}

// REQ: DNS-018 (ADR-303) — among zones of one apex: both keys, then `groups`, then
// `network_groups`, then the zone for everyone, whatever their order in the file; a more specific
// apex still comes first; two zones of one rank keep their file order.
#[test]
fn dns_018_zone_precedence_for_one_apex() {
    let zone = |groups: &str, network_groups: &str, ip: &str| {
        format!(
            "[[zone]]\nname = \"home.example\"\ngroups = [{groups}]\nnetwork_groups = [{network_groups}]\n[[zone.record]]\nname = \"nas.home.example\"\ntype = \"A\"\nvalue = \"{ip}\"\n"
        )
    };
    let zones = [
        zone("", "", "10.0.0.4"),
        zone("", "\"lan-a\"", "10.0.0.3"),
        zone("\"lan-a\"", "", "10.0.0.5"),
        zone("\"guest\"", "", "10.0.0.6"),
        zone("\"roaming\"", "", "10.0.0.2"),
        zone("\"roaming\"", "\"lan-a\"", "10.0.0.1"),
        "[[zone]]\nname = \"sub.home.example\"\n[[zone.record]]\nname = \"x.sub.home.example\"\ntype = \"A\"\nvalue = \"10.0.0.9\"\n".to_owned(),
    ]
    .concat();
    let p = node("a", &zones);
    let name = "nas.home.example";
    assert_eq!(
        ask(&p, LAN, Some("phone-1"), name).1,
        Some(a("10.0.0.1")),
        "both keys"
    );
    assert_eq!(
        ask(&p, EDGE, Some("phone-1"), name).1,
        Some(a("10.0.0.2")),
        "`groups` only"
    );
    assert_eq!(
        ask(&p, LAN, Some("tablet-1"), name).1,
        Some(a("10.0.0.6")),
        "`groups` before `network_groups`"
    );
    assert_eq!(
        ask(&p, "192.168.1.31", None, name).1,
        Some(a("10.0.0.5")),
        "same group in both: `groups` first"
    );
    assert_eq!(ask(&p, EDGE, None, name).1, Some(a("10.0.0.4")), "everyone");
    assert_eq!(
        ask(&p, LAN, Some("phone-1"), "x.sub.home.example").1,
        Some(a("10.0.0.9")),
        "the more specific apex"
    );
    // Without `groups`, the tablet (guest) at home gets the `network_groups` zone.
    let net = [zone("", "", "10.0.0.4"), zone("", "\"lan-a\"", "10.0.0.3")].concat();
    let p = node("a", &net);
    assert_eq!(ask(&p, LAN, Some("tablet-1"), name).1, Some(a("10.0.0.3")));
    assert_eq!(ask(&p, EDGE, Some("tablet-1"), name).1, Some(a("10.0.0.4")));
    // Two `groups` zones that both see the phone: the first in the file, as before.
    let roaming = "[[group]]\nname = \"travel\"\n[[client]]\nname = \"laptop\"\nmatch = [\"id:laptop-1\"]\ngroups = [\"roaming\", \"travel\"]\n";
    let tie = [
        roaming.to_owned(),
        zone("\"travel\"", "", "10.0.0.7"),
        zone("\"roaming\"", "", "10.0.0.2"),
    ]
    .concat();
    assert_eq!(
        ask(&node("a", &tie), EDGE, Some("laptop-1"), name).1,
        Some(a("10.0.0.7"))
    );
}

// REQ: FLT-013, DNS-018 (ADR-303) — Explain decides the zone with the arrival group and names it.
#[test]
fn flt_013_explain_names_the_arrival_group() {
    let p = node("a", HOMES);
    let req = |client: &str| crate::explain::Request {
        name: "nas.home.example",
        qtype: rtype::A,
        client: client.parse().unwrap(),
        mac: None,
        client_id: Some("phone-1"),
        site: None,
    };
    let home = crate::explain::explain_pipeline(&p, &req(LAN), |_| None, &|_| {
        crate::explain::CachedAnswer::Unavailable("none".into())
    })
    .unwrap();
    assert_eq!(home.outcome, crate::explain::Outcome::Local, "{home:?}");
    assert!(
        home.notes.iter().any(|n| n.contains("arrival group lan-a")),
        "{:?}",
        home.notes
    );
    let away = crate::explain::explain_pipeline(&p, &req(EDGE), |_| None, &|_| {
        crate::explain::CachedAnswer::Unavailable("none".into())
    })
    .unwrap();
    assert_ne!(away.outcome, crate::explain::Outcome::Local, "{away:?}");
}
