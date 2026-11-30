//! REQ: FLT-006 (ADR-183, spec/02 §3) — identifying a device by a MAC the kernel, a router or a
//! cluster member reports is on the query path: it allocates nothing. Its own test binary: the
//! allocation counter replaces the global allocator.

use std::hint::black_box;
use std::net::IpAddr;

use telltale_policy::{ClientTable, IdSource, MacTable, Neighbors, Workloads};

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

/// A query for `example. A` from a forwarder that names its client `192.168.1.30` in an EDNS
/// Client Subnet option (/32, scope 0).
fn relayed_query() -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    q.extend_from_slice(b"\x07example\x00\x00\x01\x00\x01");
    q.extend_from_slice(&[0, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 12]);
    q.extend_from_slice(&[0, 8, 0, 8, 0, 1, 32, 0, 192, 168, 1, 30]);
    q
}

// REQ: FLT-006 (ADR-212, spec/02 §3) — reading a trusted forwarder's client address from the
// query and identifying the client by it allocates nothing, nor does ignoring an untrusted one.
#[test]
fn flt_006_recovering_an_ecs_address_allocates_nothing() {
    let cfg = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            "[[client]]\nname = \"tv\"\nmatch = [\"192.168.1.30\"]\n\n\
             [clients]\ntrust_edns_ecs_from = [\"10.43.0.10/32\", \"fd00::10/128\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .expect("config")
        .config;
    let clients = ClientTable::from_config(&cfg);
    let wire = relayed_query();
    let query = telltale_proto::parse_query(&wire).expect("query");
    let ip = |s: &str| -> IpAddr { s.parse().expect("address") };
    let (forwarder, stranger) = (ip("10.43.0.10"), ip("10.43.0.11"));
    let neighbors = Neighbors::default();
    let identify = |sock: IpAddr| {
        let client = clients.effective_peer(sock, || {
            query
                .edns
                .as_ref()
                .and_then(telltale_proto::Edns::client_host)
        });
        clients
            .identify_via(client, sock, None, None, &neighbors, Workloads::none())
            .source
    };
    for sock in [forwarder, stranger] {
        black_box(identify(sock));
    }
    let info = allocation_counter::measure(|| {
        for _ in 0..1_000 {
            for sock in [forwarder, stranger] {
                black_box(identify(black_box(sock)));
            }
        }
    });
    assert_eq!(info.count_total, 0, "{info:?}");
    assert_eq!(identify(forwarder), IdSource::Ip);
    assert_eq!(identify(stranger), IdSource::Default);
}
