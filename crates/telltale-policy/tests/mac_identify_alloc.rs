//! REQ: FLT-006 (ADR-183, spec/02 §3) — identifying a device by a MAC the kernel, a router or a
//! cluster member reports is on the query path: it allocates nothing. Its own test binary: the
//! allocation counter replaces the global allocator.
//!
//! REQ: FLT-018 (ADR-216, spec/02 §3): the same with a node group: placing a device by the node
//! that answers it reads one field of the table.

use std::hint::black_box;
use std::net::IpAddr;

use telltale_policy::{
    ClientTable, GroupOrigin, IdSource, MacTable, Neighbors, NodeIdentity, Pod, Workload,
    WorkloadTable, Workloads,
};

#[test]
fn flt_006_identifying_by_a_router_mac_allocates_nothing() {
    let cfg = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            "[[client]]\nname = \"tv\"\nmatch = [\"aa:bb:cc:00:00:01\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .expect("config")
        .config;
    let clients = ClientTable::from_config(&cfg);
    let tv = [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01];
    let stranger = [0x02, 0, 0, 0, 0, 0x99];
    let ip = |s: &str| -> IpAddr { s.parse().expect("address") };
    let (kernel, router, peer, absent, other) = (
        ip("192.168.1.10"),
        ip("192.168.1.11"),
        ip("::ffff:192.168.1.12"),
        ip("192.168.1.13"),
        ip("192.168.1.14"),
    );
    let neighbors = Neighbors::default();
    neighbors.swap(MacTable::from_sources(
        [(kernel, tv)],
        [(router, tv), (other, stranger)],
        [(peer, tv)],
        0,
    ));
    let source = |ip: IpAddr| {
        clients
            .identify(ip, None, None, &neighbors, Workloads::none())
            .source
    };
    // The first call sets up the shared empty workload table (a one-time allocation); it is
    // not what is measured.
    for ip in [kernel, router, peer, absent, other] {
        black_box(source(ip));
    }
    let info = allocation_counter::measure(|| {
        for _ in 0..1_000 {
            for ip in [kernel, router, peer, absent, other] {
                black_box(source(black_box(ip)));
            }
        }
    });
    assert_eq!(info.count_total, 0, "{info:?}");
    assert_eq!(source(kernel), IdSource::NeighborMac);
    assert_eq!(source(router), IdSource::RouterMac);
    assert_eq!(source(peer), IdSource::RouterMac);
    assert_eq!(source(absent), IdSource::Default);
}

#[test]
fn flt_018_identifying_with_a_node_group_allocates_nothing() {
    let cfg = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            "[[group]]\nname = \"lan\"\nnetworks = [\"192.168.2.0/24\"]\n\
             [[group]]\nname = \"aman\"\nnodes = [\"site:west\", \"kube:valinor\"]\n\
             [[client]]\nname = \"tv\"\nmatch = [\"aa:bb:cc:00:00:01\"]\n\
             [[client]]\nname = \"nas\"\nmatch = [\"10.0.0.6\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .expect("config")
        .config;
    let clients = ClientTable::for_node(
        &cfg,
        &NodeIdentity {
            name: "telltale-resolver-5d8c7-x2k1q".into(),
            kube_node: "valinor".into(),
            ..NodeIdentity::default()
        },
    );
    let ip = |s: &str| -> IpAddr { s.parse().expect("address") };
    let (unknown, mapped, in_network, by_mac, by_ip, pod) = (
        ip("10.9.9.9"),
        ip("::ffff:10.9.9.9"),
        ip("192.168.2.50"),
        ip("10.7.7.7"),
        ip("10.0.0.6"),
        ip("10.42.0.2"),
    );
    let neighbors = Neighbors::default();
    neighbors.replace([(by_mac, [0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01])]);
    let workloads = Workloads::default();
    workloads.replace(WorkloadTable::new(vec![Workload {
        namespace: "media".into(),
        kind: "deploy".into(),
        name: "jellyfin".into(),
        text: Workload::text_of("media", "deploy", "jellyfin").into(),
        key: [1; 16],
        group: None,
        origin: GroupOrigin::None,
        pods: vec![Pod {
            name: "jellyfin-0".into(),
            ips: vec![pod],
            deleted_s: None,
        }],
        labels: Vec::new(),
    }]));
    let group = |ip: IpAddr| {
        let id = clients.identify(ip, None, None, &neighbors, &workloads);
        black_box(clients.group_ids(id));
        black_box(clients.group_names(id));
        &*clients.primary_group(id).name
    };
    let all = [unknown, mapped, in_network, by_mac, by_ip, pod];
    for ip in all {
        black_box(group(ip));
    }
    let info = allocation_counter::measure(|| {
        for _ in 0..1_000 {
            for ip in all {
                black_box(group(black_box(ip)));
            }
        }
    });
    assert_eq!(info.count_total, 0, "{info:?}");
    for ip in [unknown, mapped, by_mac, by_ip, pod] {
        assert_eq!(group(ip), "aman", "{ip}");
    }
    assert_eq!(group(in_network), "lan");
}
