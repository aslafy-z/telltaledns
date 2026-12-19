//! REQ: AGT-001, API-002 (ADR-298) — a write to the state database that SQLite refuses for want of
//! room or rights is answered as `storage_unwritable` (507) with a hint, not as an opaque 500; and
//! every place a state-database error becomes a problem goes through that one conversion.
//!
//! The real SQLite errors are made in `telltale-store`'s own tests (a page limit, `query_only`);
//! here the error values are built by hand, since this crate sits above the database.

use std::path::{Path, PathBuf};

use rusqlite::ffi;
use telltale_api::problem::{Code, Problem};
use telltale_store::state::{ManagedError, StateError};

fn sqlite(code: i32) -> StateError {
    StateError::Db(rusqlite::Error::SqliteFailure(
        ffi::Error::new(code),
        // SQLite's own text, which carries no path; the problem must not repeat it either way.
        Some("database or disk is full".into()),
    ))
}

#[test]
fn agt_001_a_full_volume_is_507_with_a_hint_and_no_path() {
    let p = Problem::from(&sqlite(ffi::SQLITE_FULL));
    assert_eq!(p.code, Code::StorageUnwritable);
    assert_eq!(p.code_status().as_u16(), 507);
    assert_eq!(p.status, 507);
    assert!(p.detail.contains("nothing was saved"), "{}", p.detail);
    assert!(p.detail.contains("is full"), "{}", p.detail);
    let hint = p.hint.as_deref().unwrap_or_default();
    for want in [
        "Free space",
        "persistent volume claim",
        "DNS keeps answering",
    ] {
        assert!(hint.contains(want), "no `{want}` in: {hint}");
    }
    // No path, no SQLite text.
    for text in [p.detail.as_str(), hint] {
        assert!(!text.contains('/'), "{text}");
        assert!(!text.contains("state database"), "{text}");
        assert!(!text.contains("SQLITE"), "{text}");
    }
}

#[test]
fn agt_001_a_data_directory_that_cant_be_written_is_507_too() {
    for code in [ffi::SQLITE_READONLY, ffi::SQLITE_PERM, ffi::SQLITE_CANTOPEN] {
        let p = Problem::from(sqlite(code));
        assert_eq!(p.code, Code::StorageUnwritable, "code {code}");
        assert_eq!(p.status, 507);
        // Not "can't write" as fact for a failure to open (it can be a temporary file).
        assert!(p.detail.contains("can't open or write"), "{}", p.detail);
        let hint = p.hint.as_deref().unwrap_or_default();
        assert!(hint.contains("writable by the user"), "{hint}");
        assert!(hint.contains("read-only"), "{hint}");
    }
}

#[test]
fn agt_001_any_other_state_error_stays_an_internal_500() {
    // A plain I/O error (what a volume remounted read-only under a running node gives) is not
    // recognised: it stays what it was.
    for e in [
        sqlite(ffi::SQLITE_IOERR),
        sqlite(ffi::SQLITE_CONSTRAINT),
        StateError::Db(rusqlite::Error::QueryReturnedNoRows),
        StateError::Duplicate("kim".into()),
    ] {
        let p = Problem::from(e);
        assert_eq!(p.code, Code::Internal);
        assert_eq!(p.status, 500);
        assert!(p.hint.is_none());
    }
}

/// A managed write's database error converts through the same function (the arms in the API
/// backend and the settings import call `Problem::from` on the inner `StateError`).
#[test]
fn agt_001_a_managed_writes_database_error_converts_the_same_way() {
    let ManagedError::State(inner) = ManagedError::State(sqlite(ffi::SQLITE_FULL)) else {
        unreachable!("built just above");
    };
    assert_eq!(Problem::from(inner).code, Code::StorageUnwritable);
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// How many of the lines of `text` hold `needle`, not counting comment lines.
fn lines_with(text: &str, needle: &str) -> usize {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//") && l.contains(needle))
        .count()
}

// (file under crates/, how many lines build `Problem::internal` from an error's text, why)
const OTHER_ERRORS: &[(&str, usize, &str)] = &[
    (
        "telltale-api/src/auth/oidc.rs",
        2,
        "a redirect URL that doesn't parse",
    ),
    (
        "telltale/src/api_backend.rs",
        2,
        "the rollup read; a value that can't become JSON",
    ),
    (
        "telltale/src/drill.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/failover_test.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/federated.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/forward.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/list_now.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/maintenance.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/node_removal.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/node_update.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/rollout/surface.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/settings_import.rs",
        3,
        "the in-memory scratch copy (two) and a body that can't become JSON",
    ),
];

/// REQ: AGT-001, API-002 (ADR-298, review condition 3) — the guard. A state-database error becomes a
/// problem in one place, `Problem::from(StateError)`; a new hand-made `Problem::internal(e.to_string())`
/// of one would put the opaque 500 back. The list is every remaining `Problem::internal(<error text>)`
/// in the API crate and the backend, each of an error that is not a state database's (a URL that
/// doesn't parse, JSON that can't be written, a cluster message that can't be encoded, a rollup read,
/// the throw-away in-memory copy a settings import plans on). If this fails for a new line: an error
/// of the state database goes through `Problem::from(e)`; any other is added here with its reason.
#[test]
fn api_002_no_state_error_becomes_a_problem_by_hand() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    sources(&crates.join("telltale-api/src"), &mut files);
    sources(&crates.join("telltale/src"), &mut files);
    assert!(files.len() > 40, "found {} sources", files.len());
    let mut wrong = Vec::new();
    let mut converted = 0;
    for f in &files {
        let rel = f
            .strip_prefix(&crates)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        let rel = rel.trim_start_matches("./").to_owned();
        let text = std::fs::read_to_string(f).unwrap_or_default();
        let by_hand = lines_with(&text, "Problem::internal(e.to_string())")
            + lines_with(&text, "Problem::internal(format!(\"{e}\"))");
        let allowed = OTHER_ERRORS
            .iter()
            .find(|(p, _, _)| *p == rel)
            .map_or(0, |(_, n, _)| *n);
        if by_hand != allowed {
            wrong.push(format!(
                "{rel}: {by_hand} line(s) build Problem::internal from an error's text, {allowed} allowed"
            ));
        }
        // The two helpers that each turned a StateError into a problem are gone.
        if rel.starts_with("telltale-api/src/auth/") && text.contains("fn db(") {
            wrong.push(format!("{rel}: a `fn db(` helper: use `Problem::from`"));
        }
        converted += lines_with(&text, "ManagedError::State(e) => Problem::from(e)");
        if text.contains("ManagedError::State(e) => Problem::internal") {
            wrong.push(format!(
                "{rel}: ManagedError::State becomes Problem::internal"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // The acknowledgement write keeps its own text for other errors, and classifies the rest.
    let backend =
        std::fs::read_to_string(crates.join("telltale/src/api_backend.rs")).unwrap_or_default();
    assert!(
        backend.contains("if e.storage_fault().is_some()")
            && backend.contains("acknowledgements not saved"),
        "the acknowledgement write classifies a storage fault"
    );
    // The two managed-write arms of the API backend and the settings import's.
    assert_eq!(
        converted, 3,
        "the managed-write arms go through Problem::from"
    );
}
