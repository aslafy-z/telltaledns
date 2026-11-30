//! REQ: FLT-006, DNS-014, DNS-015, OBS-001 (ADR-212): clients behind a trusted forwarder that
//! names them in an EDNS Client Subnet option: identification, the query event, the rate limit,
//! access control, and what reaches an upstream. Through the pipeline, with upstreams on
//! 127.0.0.1.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use telltale_net::{QueryHandler, RequestMeta, Response, Transport};
use telltale_proto::{
    EdnsOut, NameBuf, ResponseBuilder, build_query, opt, parse_query, rcode, rtype,
};
use telltale_telemetry::Status;
use telltale_telemetry::event::{QueryEvent, Record};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::UnboundedReceiver;

use super::tests_support::pipeline_from;
use super::{Handler, Pipeline};

/// How long a test waits for something that should happen well within it.
const PATIENCE: Duration = Duration::from_secs(10);

/// The forwarder every test trusts, and a peer no test trusts.
const FORWARDER: &str = "10.43.0.10";
const STRANGER: &str = "10.43.0.99";
/// A forwarder trusted for both EDNS options, outside the networks some tests allow.
const ACL_BOTH: &str = "172.20.0.11";

const TABLET: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];

/// Devices, groups and trust lists of these tests, then `extra`. The tablet is named by its
/// MAC, the TV by its addresses, the kids' videos are blocked for the `kids` group (the TV's).
fn config(extra: &str) -> telltale_config::Config {
    let toml = format!(
        r#"
[[group]]
name = "kids"

[[client]]
name = "tablet"
match = ["aa:bb:cc:dd:ee:01"]

[[client]]
name = "tv"
match = ["192.168.1.30", "fd00::30"]
groups = ["kids"]

[[rule]]
id = "kids-videos"
action = "block"
domain = "videos.example"
groups = ["kids"]

[[rule]]
id = "everyone-ads"
action = "block"
domain = "ads.example"

[clients]
trust_edns_mac_from = ["{FORWARDER}/32", "{ACL_BOTH}/32"]
trust_edns_ecs_from = ["{FORWARDER}/32", "fd00::10/128", "172.20.0.10/32", "{ACL_BOTH}/32"]

{extra}"#
    );
    telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config
}

/// An ECS option value: FAMILY, SOURCE PREFIX-LENGTH, SCOPE 0, then `addr`'s first bytes.
fn ecs(ip: &str, prefix: u8) -> Vec<u8> {
    let (family, octets): (u16, Vec<u8>) = match ip.parse::<IpAddr>().unwrap() {
        IpAddr::V4(a) => (1, a.octets().to_vec()),
        IpAddr::V6(a) => (2, a.octets().to_vec()),
    };
    let mut v = family.to_be_bytes().to_vec();
    v.extend_from_slice(&[prefix, 0]);
    v.extend_from_slice(&octets[..usize::from(prefix).div_ceil(8)]);
    v
}

/// A query for `name` A with EDNS carrying `options` (code, value).
fn query_with(name: &str, options: &[(u16, &[u8])]) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let len = build_query(&mut buf, 7, &n, rtype::A, 1, true, Some(EdnsOut::new(1232))).unwrap();
    let mut q = buf[..len].to_vec();
    let mut rdata = Vec::new();
    for (code, value) in options {
        rdata.extend_from_slice(&code.to_be_bytes());
        rdata.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        rdata.extend_from_slice(value);
    }
    // The OPT record is last, with an empty RDATA: its RDLENGTH is the last two bytes.
    let at = q.len() - 2;
    q[at..].copy_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    q.extend_from_slice(&rdata);
    q
}

/// A query for `name` A whose EDNS Client Subnet option names `client` at `prefix`.
fn relayed(name: &str, client: &str, prefix: u8) -> Vec<u8> {
    query_with(name, &[(opt::ECS, &ecs(client, prefix))])
}

fn meta(peer: &str) -> RequestMeta {
    let ip: IpAddr = peer.parse().unwrap();
    RequestMeta {
        peer: SocketAddr::new(ip, 1000),
        local: None,
        transport: Transport::Udp,
        client_id: None,
    }
}

/// What the pipeline answers `req` from `peer` (empty for no answer).
async fn ask(p: &Arc<Pipeline>, peer: &str, req: &[u8]) -> Vec<u8> {
    let mut out = [0u8; 4096];
    match Handler(Arc::clone(p)).handle(req, &meta(peer), &mut out) {
        Response::Ready(len) => out[..len].to_vec(),
        Response::Deferred(later) => tokio::time::timeout(PATIENCE, later)
            .await
            .expect("answered within its wait")
            .unwrap_or_default(),
        Response::Drop | Response::Close => Vec::new(),
    }
}

/// The query events emitted so far: name, status, client address, client reference.
fn events(p: &Pipeline) -> Vec<(String, Status, IpAddr, u32)> {
    let mut records = Vec::new();
    p.telemetry.drainer().drain(|r| records.push(r));
    records
        .iter()
        .filter_map(|r| match r {
            Record::Query(e, n) => Some((n.dotted(), e.status, client_ip(e), e.client_ref)),
            Record::Upstream(_) => None,
        })
        .collect()
}

/// [`events`] with each event's primary group.
fn events_with_group(p: &Pipeline) -> Vec<(String, Status, IpAddr, u32, u16)> {
    let mut records = Vec::new();
    p.telemetry.drainer().drain(|r| records.push(r));
    records
        .iter()
        .filter_map(|r| match r {
            Record::Query(e, n) => {
                Some((n.dotted(), e.status, client_ip(e), e.client_ref, e.group))
            }
            Record::Upstream(_) => None,
        })
        .collect()
}

fn client_ip(e: &QueryEvent) -> IpAddr {
    IpAddr::V6(e.client_ip.into()).to_canonical()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The configured client reference (index + 1) of the device named `name`.
fn client_ref(p: &Pipeline, name: &str) -> u32 {
    let st = p.state.load();
    let i = st
        .policy
        .clients
        .clients()
        .iter()
        .position(|c| &*c.name == name)
        .unwrap();
    u32::try_from(i).unwrap() + 1
}

/// An upstream on 127.0.0.1 answering every A question with 192.0.2.7, and the ECS option value
/// of each question it got (`None`: no option).
async fn upstream() -> (SocketAddr, UnboundedReceiver<Option<Vec<u8>>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((len, from)) = sock.recv_from(&mut buf).await {
            let Ok(q) = parse_query(&buf[..len]) else {
                continue;
            };
            let _ = tx.send(q.edns.and_then(|e| e.client_subnet()).map(<[u8]>::to_vec));
            let mut out = [0u8; 512];
            let mut reply = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
            reply.answer_a(60, Ipv4Addr::new(192, 0, 2, 7)).unwrap();
            let size = reply.finish(None).unwrap();
            let _ = sock.send_to(&out[..size], from).await;
        }
    });
    (addr, rx)
}

fn with_upstream(up: SocketAddr, ecs: &str) -> String {
    format!(
        "[[upstream]]\nname = \"u\"\nurl = \"udp://{up}\"\n{ecs}\n\
         [[upstream_group]]\nname = \"default\"\nmembers = [\"u\"]\n"
    )
}

#[tokio::test]
async fn flt_006_ecs_from_a_trusted_forwarder_identifies_the_device() {
    let p = pipeline_from(&config(""));
    ask(
        &p,
        FORWARDER,
        &relayed("videos.example", "192.168.1.30", 32),
    )
    .await;
    let tv = client_ref(&p, "tv");
    assert_eq!(
        events(&p),
        [(
            "videos.example".into(),
            Status::Blocked,
            ip("192.168.1.30"),
            tv
        )]
    );
}

#[tokio::test]
async fn flt_006_ecs_from_an_untrusted_peer_is_ignored() {
    let p = pipeline_from(&config(""));
    ask(&p, STRANGER, &relayed("videos.example", "192.168.1.30", 32)).await;
    let got = events(&p);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].2, got[0].3), (ip(STRANGER), 0));
    assert_ne!(got[0].1, Status::Blocked, "not the TV's group");
}

#[tokio::test]
async fn flt_006_ecs_with_a_short_prefix_falls_back_to_the_forwarder() {
    let p = pipeline_from(&config(""));
    for prefix in [24, 31] {
        ask(
            &p,
            FORWARDER,
            &relayed("videos.example", "192.168.1.30", prefix),
        )
        .await;
    }
    let got = events(&p);
    assert_eq!(got.len(), 2, "{got:?}");
    for (_, status, client, reference) in got {
        assert_eq!((client, reference), (ip(FORWARDER), 0));
        assert_ne!(status, Status::Blocked);
    }
}

#[tokio::test]
async fn flt_006_ecs_ipv6_and_v4_mapped_clients() {
    let p = pipeline_from(&config(""));
    let tv = client_ref(&p, "tv");
    // An IPv6 forwarder, an IPv6 client.
    ask(&p, "fd00::10", &relayed("videos.example", "fd00::30", 128)).await;
    // A forwarder on a dual-stack socket, a client sent as an IPv4-mapped address.
    ask(
        &p,
        "::ffff:10.43.0.10",
        &relayed("videos.example", "::ffff:192.168.1.30", 128),
    )
    .await;
    assert_eq!(
        events(&p),
        [
            ("videos.example".into(), Status::Blocked, ip("fd00::30"), tv),
            (
                "videos.example".into(),
                Status::Blocked,
                ip("192.168.1.30"),
                tv
            ),
        ]
    );
}

#[tokio::test]
async fn flt_006_ecs_client_gets_its_groups_blocking() {
    let p = pipeline_from(&config(""));
    // The TV (group `kids`) is blocked; an unknown client of the same forwarder is not.
    ask(
        &p,
        FORWARDER,
        &relayed("videos.example", "192.168.1.30", 32),
    )
    .await;
    ask(
        &p,
        FORWARDER,
        &relayed("videos.example", "192.168.1.31", 32),
    )
    .await;
    let got: Vec<_> = events(&p).into_iter().map(|e| (e.1, e.2)).collect();
    assert_eq!(got[0], (Status::Blocked, ip("192.168.1.30")));
    assert_ne!(got[1].0, Status::Blocked);
    assert_eq!(got[1].1, ip("192.168.1.31"));
}

#[tokio::test]
async fn flt_006_ecs_and_edns_mac_from_one_forwarder() {
    let p = pipeline_from(&config(""));
    let req = query_with(
        "ads.example",
        &[
            (opt::ECS, &ecs("192.168.1.30", 32)),
            (opt::DNSMASQ_MAC, &TABLET),
        ],
    );
    ask(&p, FORWARDER, &req).await;
    let tablet = client_ref(&p, "tablet");
    assert_eq!(
        events(&p),
        [(
            "ads.example".into(),
            Status::Blocked,
            ip("192.168.1.30"),
            tablet
        )],
        "the MAC names the device, the address is the client's"
    );
}

#[tokio::test]
async fn obs_001_query_event_carries_the_recovered_client_address() {
    let (up, _rx) = upstream().await;
    let p = pipeline_from(&config(&format!(
        "{}\n[ratelimit]\nqueries = 1\nwindow_secs = 60\naction = \"drop\"\n",
        with_upstream(up, "")
    )));
    // Ready (blocked at once), deferred (forwarded), dropped (rate limited).
    ask(&p, FORWARDER, &relayed("ads.example", "192.168.1.40", 32)).await;
    let answer = ask(&p, FORWARDER, &relayed("www.example", "192.168.1.41", 32)).await;
    assert!(answer.len() > 12, "forwarded and answered");
    ask(&p, FORWARDER, &relayed("www.example", "192.168.1.41", 32)).await;
    let got: Vec<_> = events(&p).into_iter().map(|e| (e.1, e.2)).collect();
    assert_eq!(
        got,
        [
            (Status::Blocked, ip("192.168.1.40")),
            (Status::Forwarded, ip("192.168.1.41")),
            (Status::RateLimited, ip("192.168.1.41")),
        ]
    );
}

#[tokio::test]
async fn obs_001_malformed_query_is_logged_under_the_socket_peer() {
    let p = pipeline_from(&config(""));
    let mut req = relayed("www.example", "192.168.1.30", 32);
    // Two questions announced, one present: FORMERR before anything is read from EDNS.
    req[5] = 2;
    let answer = ask(&p, FORWARDER, &req).await;
    assert_eq!(
        answer.get(3).map(|b| u16::from(b & 0x0f)),
        Some(rcode::FORMERR)
    );
    let got = events(&p);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].2, ip(FORWARDER));
}

#[tokio::test]
async fn dns_014_rate_limit_counts_the_recovered_client() {
    let p = pipeline_from(&config("[ratelimit]\nqueries = 2\nwindow_secs = 60\n"));
    for _ in 0..3 {
        ask(&p, FORWARDER, &relayed("ads.example", "192.168.1.30", 32)).await;
    }
    // Another client of the same forwarder has a bucket of its own.
    ask(&p, FORWARDER, &relayed("ads.example", "192.168.1.31", 32)).await;
    let got: Vec<_> = events(&p).into_iter().map(|e| (e.1, e.2)).collect();
    assert_eq!(
        got,
        [
            (Status::Blocked, ip("192.168.1.30")),
            (Status::Blocked, ip("192.168.1.30")),
            (Status::RateLimited, ip("192.168.1.30")),
            (Status::Blocked, ip("192.168.1.31")),
        ]
    );
}

#[tokio::test]
async fn dns_014_rate_limit_exemption_is_the_recovered_clients() {
    // The forwarder is exempt, its clients are not; one client is exempt by its own address.
    let p = pipeline_from(&config(&format!(
        "[ratelimit]\nqueries = 1\nwindow_secs = 60\nexempt = [\"{FORWARDER}/32\", \"192.168.1.31/32\"]\n"
    )));
    for client in [
        "192.168.1.30",
        "192.168.1.30",
        "192.168.1.31",
        "192.168.1.31",
    ] {
        ask(&p, FORWARDER, &relayed("ads.example", client, 32)).await;
    }
    // The forwarder's own queries (no option) stay exempt.
    for _ in 0..2 {
        ask(&p, FORWARDER, &query_with("ads.example", &[])).await;
    }
    let got: Vec<_> = events(&p).into_iter().map(|e| e.1).collect();
    assert_eq!(
        got,
        [
            Status::Blocked,
            Status::RateLimited,
            Status::Blocked,
            Status::Blocked,
            Status::Blocked,
            Status::Blocked,
        ]
    );
}

#[tokio::test]
async fn flt_006_access_control_stays_on_the_forwarder() {
    let p = pipeline_from(&config(
        "[access]\nallowed_networks = [\"10.43.0.0/16\", \"192.168.1.0/24\"]\n",
    ));
    // Allowed forwarder, client outside the allowed networks: answered.
    ask(&p, FORWARDER, &relayed("ads.example", "203.0.113.9", 32)).await;
    // Trusted forwarder outside the allowed networks naming the TV (group `kids`): refused, and
    // the refusal is the forwarder's, its address, device and group, not the TV's.
    ask(
        &p,
        "172.20.0.10",
        &relayed("ads.example", "192.168.1.30", 32),
    )
    .await;
    // The same forwarder, trusted for both options (as `ACL_BOTH` below), names the TV by ECS
    // and the tablet by its MAC: the refusal is the forwarder's, identified by the MAC it added.
    let both = pipeline_from(&config(
        "[access]\nallowed_networks = [\"10.43.0.0/16\", \"192.168.1.0/24\"]\n",
    ));
    let req = query_with(
        "ads.example",
        &[
            (opt::ECS, &ecs("192.168.1.30", 32)),
            (opt::DNSMASQ_MAC, &TABLET),
        ],
    );
    ask(&both, ACL_BOTH, &req).await;
    let default = {
        let st = p.state.load();
        st.policy.clients.group_id("default").unwrap()
    };
    let got: Vec<_> = events_with_group(&p)
        .into_iter()
        .map(|e| (e.1, e.2, e.3, e.4))
        .collect();
    assert_eq!(
        got,
        [
            (Status::Blocked, ip("203.0.113.9"), 0, default),
            (Status::Refused, ip("172.20.0.10"), 0, default),
        ]
    );
    let tablet = client_ref(&both, "tablet");
    let got: Vec<_> = events(&both).into_iter().map(|e| (e.1, e.2, e.3)).collect();
    assert_eq!(got, [(Status::Refused, ip(ACL_BOTH), tablet)]);
}

#[tokio::test]
async fn dns_015_ecs_client_mode_uses_the_recovered_address() {
    let (up, mut rx) = upstream().await;
    let p = pipeline_from(&config(&with_upstream(up, "ecs = \"client\"")));
    ask(&p, FORWARDER, &relayed("cdn.example", "198.51.100.77", 32)).await;
    assert_eq!(
        rx.recv().await.unwrap(),
        Some(vec![0, 1, 24, 0, 198, 51, 100]),
        "the recovered client's /24"
    );
    // A private recovered client: no subnet, and not the client's own option.
    ask(&p, FORWARDER, &relayed("cdn2.example", "192.168.1.30", 32)).await;
    assert_eq!(rx.recv().await.unwrap(), None);
}

#[tokio::test]
async fn dns_015_incoming_ecs_is_not_forwarded() {
    let (up, mut rx) = upstream().await;
    let p = pipeline_from(&config(&with_upstream(up, "")));
    let option = ecs("198.51.100.77", 32);
    for (peer, name) in [(FORWARDER, "a.example"), (STRANGER, "b.example")] {
        let answer = ask(&p, peer, &relayed(name, "198.51.100.77", 32)).await;
        assert!(answer.len() > 12, "an answer");
        assert!(
            !answer.windows(option.len()).any(|w| w == option.as_slice()),
            "not echoed to the client"
        );
        assert_eq!(rx.recv().await.unwrap(), None, "from {peer}");
    }
    // A subnet (not a host) from a trusted forwarder is not forwarded either.
    ask(&p, FORWARDER, &relayed("c.example", "198.51.100.0", 24)).await;
    assert_eq!(rx.recv().await.unwrap(), None);
}

#[tokio::test]
async fn obs_007_dnstap_query_address_is_the_forwarder() {
    let p = pipeline_from(&config(""));
    let (tap, peers) = crate::dnstap::capture();
    p.dnstap.set(tap).unwrap();
    ask(&p, FORWARDER, &relayed("ads.example", "192.168.1.30", 32)).await;
    assert_eq!(
        peers(),
        [ip(FORWARDER)],
        "the message's sender, not the client it names"
    );
    assert_eq!(events(&p)[0].2, ip("192.168.1.30"));
}

#[tokio::test]
async fn clu_014_drill_targets_the_recovered_client() {
    let p = pipeline_from(&config(""));
    p.drill.run_for_test(crate::drill::Targets {
        ips: [ip("192.168.1.30")].into_iter().collect(),
        refused: true,
        ..crate::drill::Targets::default()
    });
    // The targeted client behind the forwarder is refused; another client of the same
    // forwarder, and the forwarder's own queries, are answered.
    for (client, refused) in [
        (Some("192.168.1.30"), true),
        (Some("192.168.1.31"), false),
        (None, false),
    ] {
        let req = client.map_or_else(
            || query_with("ads.example", &[]),
            |c| relayed("ads.example", c, 32),
        );
        let answer = ask(&p, FORWARDER, &req).await;
        let rcode = answer.get(3).map(|b| u16::from(b & 0x0f));
        assert_eq!(rcode == Some(rcode::REFUSED), refused, "{client:?}");
    }
    let got: Vec<_> = events(&p).into_iter().map(|e| (e.1, e.2)).collect();
    assert_eq!(
        got,
        [
            (Status::Drilled, ip("192.168.1.30")),
            (Status::Blocked, ip("192.168.1.31")),
            (Status::Blocked, ip(FORWARDER)),
        ]
    );
}

#[tokio::test]
async fn clu_014_drill_does_not_preempt_the_forwarders_acl() {
    let p = pipeline_from(&config(
        "[access]\nallowed_networks = [\"10.43.0.0/16\", \"192.168.1.0/24\"]\n",
    ));
    p.drill.run_for_test(crate::drill::Targets {
        ips: [ip("192.168.1.30")].into_iter().collect(),
        refused: true,
        ..crate::drill::Targets::default()
    });
    // A forwarder outside the allowed networks names a drill target: access control refuses it
    // as the forwarder, the drill doesn't count it.
    ask(
        &p,
        "172.20.0.10",
        &relayed("ads.example", "192.168.1.30", 32),
    )
    .await;
    // An allowed forwarder naming the same target: the drill takes it.
    ask(&p, FORWARDER, &relayed("ads.example", "192.168.1.30", 32)).await;
    let got: Vec<_> = events(&p).into_iter().map(|e| (e.1, e.2, e.3)).collect();
    assert_eq!(
        got,
        [
            (Status::Refused, ip("172.20.0.10"), 0),
            (Status::Drilled, ip("192.168.1.30"), client_ref(&p, "tv")),
        ]
    );
}
