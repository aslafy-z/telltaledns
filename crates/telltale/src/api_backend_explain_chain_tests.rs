// REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — `GET /api/v1/explain` lists the names the
// answer cached on this node points to (`chain`) and says why it can't (`chainNote`): no cached
// answer, an expired one, and a query-log privacy level that hashes names. Driven through the real
// routes, sign-in and backend (the harness of `local_access_tests`); the answer is put in the node's
// cache as an upstream would have answered. No list is loaded, so no name here is blocked: that is
// decided and tested in `explain/tests.rs`, against the pipeline.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use telltale_proto::{EdnsOut, NameBuf, ResponseBuilder, build_query, parse_query, rcode, rtype};

use super::local_access_tests::Node;

const EXPLAIN: &str = "/api/v1/explain?name=app.example.org&client=127.0.0.1";

/// A node whose query log hides names from `privacy_level` on.
fn node(privacy_level: u8) -> Node {
    let mut cfg = telltale_config::Config::default();
    cfg.telemetry.qlog.privacy_level = privacy_level;
    let n = Node::new(cfg.clone());
    // Any client may ask (the harness's own policy allows no network).
    n.src.pipeline.reload(
        std::sync::Arc::new(telltale_upstream::Router::default()),
        crate::pipeline::Policy {
            allowed: crate::pipeline::Policy::open().allowed,
            ..crate::pipeline::Policy::from_config(&cfg, telltale_policy::LocalData::default())
        },
    );
    n
}

/// Caches `app.example.org A` answered through the CNAME records `via`, as an upstream did `age`
/// ago, with a TTL of 300 seconds.
fn cache_chain(n: &Node, via: &[&str], age: Duration) {
    let qn = NameBuf::from_presentation("app.example.org").unwrap();
    let mut qb = [0u8; 512];
    let qlen = build_query(&mut qb, 7, &qn, rtype::A, 1, true, Some(EdnsOut::new(1232))).unwrap();
    let q = parse_query(&qb[..qlen]).unwrap();
    let mut out = [0u8; 2048];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    let mut owner: Option<NameBuf> = None;
    for t in via {
        let target = NameBuf::from_presentation(t).unwrap();
        b.answer_rdata(owner.as_ref(), rtype::CNAME, 300, target.as_wire())
            .unwrap();
        owner = Some(target);
    }
    b.answer_rdata(owner.as_ref(), rtype::A, 300, &[203, 0, 113, 9])
        .unwrap();
    let len = b.finish(None).unwrap();
    let key = telltale_cache::CacheKey::new(&q, n.src.pipeline.name_hash(qn.as_wire()).unwrap(), 0);
    let at = Instant::now().checked_sub(age).unwrap();
    n.src.cache.insert(&key, &q, &out[..len], at).unwrap();
}

/// REQ: FLT-007, FLT-013 — the chain of a cached answer, in answer order, in the camelCase the API
/// uses; `outcome` is the asked name's, as before; nothing is added to a name without a chain.
#[tokio::test]
async fn flt_007_explain_api_lists_the_cached_chain() {
    let n = node(0);
    // Nothing cached: no chain, and the note says why.
    let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("chain").is_none(), "{v}");
    let note = v["chainNote"].as_str().unwrap_or("");
    assert!(note.contains("no cached answer"), "{v}");
    assert_eq!(v["outcome"], "resolved", "{v}");

    cache_chain(&n, &["cdn.example.net", "edge.example.net"], Duration::ZERO);
    let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "resolved", "{v}");
    assert!(v.get("chainNote").is_none(), "{v}");
    let chain = v["chain"].as_array().unwrap_or_else(|| panic!("{v}"));
    assert_eq!(chain.len(), 2, "{v}");
    assert_eq!(chain[0]["name"], "app.example.org");
    assert_eq!(chain[0]["target"], "cdn.example.net");
    assert_eq!(chain[0]["outcome"], "resolved");
    assert_eq!(chain[1]["name"], "cdn.example.net");
    assert_eq!(chain[1]["target"], "edge.example.net");
    // The records the page shows come from the same entry.
    assert_eq!(v["records"].as_array().map(Vec::len), Some(3), "{v}");
}

/// REQ: FLT-007, FLT-013 — an expired cached answer is not read: the note says to ask again.
#[tokio::test]
async fn flt_007_explain_api_does_not_read_an_expired_answer() {
    let n = node(0);
    cache_chain(&n, &["cdn.example.net"], Duration::from_secs(600));
    let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("chain").is_none(), "{v}");
    assert!(
        v["chainNote"].as_str().unwrap_or("").contains("expired"),
        "{v}"
    );
}

/// REQ: FLT-007, FLT-013 — at query-log privacy level 1 and above, which hash names, no chain is
/// shown, and the note says why.
#[tokio::test]
async fn flt_007_explain_api_chain_is_hidden_where_names_are_hashed() {
    for (level, shown) in [(0, true), (1, false), (2, false), (3, false)] {
        let n = node(level);
        cache_chain(&n, &["cdn.example.net"], Duration::ZERO);
        let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
        assert_eq!(s, StatusCode::OK, "level {level}: {v}");
        assert_eq!(v.get("chain").is_some(), shown, "level {level}: {v}");
        if !shown {
            let note = v["chainNote"].as_str().unwrap_or("");
            assert!(
                note.contains(&format!("privacy level {level}")),
                "level {level}: {v}"
            );
        }
    }
}
