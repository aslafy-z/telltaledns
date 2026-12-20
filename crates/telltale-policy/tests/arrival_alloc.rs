//! REQ: FLT-005, DNS-018, UPS-007 (ADR-303, spec/02 §3) — the arrival group is read on the query
//! path: it allocates nothing, with or without a workload to look up. Its own test binary: the
//! allocation counter replaces the global allocator.

use std::hint::black_box;
use std::net::IpAddr;
use std::sync::Arc;

use telltale_policy::{
    ClientTable, GroupOrigin, Neighbors, Pod, Workload, WorkloadTable, Workloads,
};

#[test]
fn flt_005_reading_the_arrival_group_allocates_nothing() {
    let cfg = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            r#"
[cluster]
site = "a"

[[group]]
name = "lan-a"
nodes = ["site:a"]

[[group]]
name = "iot"
networks = ["192.168.2.0/24"]

[[group]]
name = "roaming"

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
"#,
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .expect("config")
        .config;
    let clients = ClientTable::from_config(&cfg);
    let ip = |s: &str| -> IpAddr { s.parse().expect("address") };
    let pod = ip("10.42.0.7");
    let workloads = Workloads::default();
    workloads.replace(WorkloadTable::new(vec![Workload {
        namespace: "tailscale".into(),
        kind: "sts".into(),
        name: "proxy".into(),
        text: Arc::from("tailscale/sts/proxy"),
        key: [9; 16],
        group: Some("iot".into()),
        origin: GroupOrigin::Map,
        pods: vec![Pod {
            name: "proxy-0".into(),
            ips: vec![pod],
            deleted_s: None,
        }],
        labels: Vec::new(),
    }]));
    let neighbors = Neighbors::default();
    let addrs = [ip("192.168.1.30"), ip("192.168.2.9"), pod];
    let arrival = |addr: IpAddr, id: Option<&str>| {
        let ident = clients.identify(addr, id, None, &neighbors, &workloads);
        clients.arrival_names(ident, addr, &workloads).len()
    };
    for a in addrs {
        black_box(arrival(a, Some("phone-1")));
        black_box(arrival(a, None));
    }
    let info = allocation_counter::measure(|| {
        for _ in 0..1_000 {
            for a in addrs {
                black_box(arrival(black_box(a), black_box(Some("phone-1"))));
                black_box(arrival(black_box(a), None));
            }
        }
    });
    assert_eq!(info.count_total, 0, "{info:?}");
}
