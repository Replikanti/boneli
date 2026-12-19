//! The adapter on the fake pod: the contract suite, the flows and their
//! failures (ADR-048, D7).

use std::cell::Cell;
use std::io::Read;
use std::sync::{Arc, Barrier, Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::contract;
use boneli_app::{
    DataError, DataSnapshot, DatabaseCopy, ExitStatus, FaultOrigin, SandboxError, SandboxId,
    SnapshotId, SnapshotSource,
};
use boneli_domain::RunId;

use crate::adapter::{Opener, PostgresData};
use crate::config::tests::config;
use crate::config::{DumpFormat, Overridden, RegisteredDump};
use crate::fake::{Call, FakePod, Outcome};
use crate::host_file::Chunks;
use crate::transport::{
    APPEND, CHUNK_BYTES, PREPARE, PSQL, REMOVE, RESTORE_DUMP, RESTORE_REGISTERED,
    RESTORE_REGISTERED_DIRECTORY, RESTORE_SQL, SCRIPTS,
};

/// A seed file of `rows` lines.
fn seed(rows: &[&str]) -> Vec<u8> {
    rows.iter()
        .flat_map(|r| format!("{r}\n").into_bytes())
        .collect()
}

fn adapter(pod: &Arc<FakePod>, prefix: &str) -> PostgresData<FakePod> {
    let mut c = config();
    c.prefix = String::from(prefix);
    PostgresData::new(Arc::clone(pod), c).expect("a valid config")
}

fn src(text: &str) -> SnapshotSource {
    SnapshotSource::new(String::from(text))
}

fn run(text: &str) -> RunId {
    RunId::new(String::from(text))
}

fn detail(result: Result<impl std::fmt::Debug, DataError>) -> String {
    match result {
        Err(DataError::Failed { detail, .. }) => detail,
        other => panic!("expected Failed, got {other:?}"),
    }
}

fn statements(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .filter_map(|c| c.statement().map(String::from))
        .collect()
}

/// Changes and reads a copy through the fake pod's rows.
struct RowProbe(Arc<FakePod>);

impl contract::data::Probe<PostgresData<FakePod>> for RowProbe {
    fn change(&self, _: &PostgresData<FakePod>, copy: &DatabaseCopy) -> Result<(), String> {
        self.0.insert(copy.as_str(), "changed")
    }

    fn changed(&self, _: &PostgresData<FakePod>, copy: &DatabaseCopy) -> Result<bool, String> {
        let rows = self
            .0
            .rows(copy.as_str())
            .ok_or_else(|| format!("no database {}", copy.as_str()))?;
        Ok(rows.iter().any(|r| r == "changed"))
    }

    fn exists(&self, _: &PostgresData<FakePod>, copy: &DatabaseCopy) -> Result<bool, String> {
        Ok(self.0.rows(copy.as_str()).is_some())
    }

    fn workspace(&self, _: &PostgresData<FakePod>, id: &SandboxId) -> Result<Vec<u8>, String> {
        boneli_app::Sandbox::export(&*self.0, id).map_err(|e| e.to_string())
    }
}

#[test]
fn fake_pod_passes_contract() {
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["seed"])));
    let n = Cell::new(0);
    let make = || {
        n.set(n.get() + 1);
        contract::data::Database {
            adapter: adapter(&pod, &format!("k{}", n.get())),
            sandbox: FakePod::id(),
            source: src("sql:seed.sql"),
        }
    };
    assert_eq!(
        contract::data::run(make, &RowProbe(Arc::clone(&pod))),
        Ok(())
    );
    assert_eq!(n.get(), contract::data::CLAUSES.len());
}

#[test]
fn loads_every_form_and_copies_independently() {
    let dump = seed(&["d1", "d2"]);
    let pod = Arc::new(
        FakePod::new()
            .with_file("db/seed.sql", &seed(&["a", "b"]))
            .with_file("seed.dump", &dump)
            .with_database("seeded", &["s1"]),
    );
    let data = adapter(&pod, "f");
    for (source, rows) in [
        ("sql:db/seed.sql", vec!["a", "b"]),
        ("dump:seed.dump", vec!["d1", "d2"]),
        ("database:seeded", vec!["s1"]),
    ] {
        let snapshot = data.load(&FakePod::id(), &src(source)).expect(source);
        assert!(pod.is_closed_template(snapshot.as_str()), "{source}");
        let one = data.copy(&snapshot, &run("bug-1")).expect("copy");
        let two = data.copy(&snapshot, &run("bug-2")).expect("copy");
        assert_eq!(
            pod.rows(one.as_str()),
            Some(rows.iter().map(|r| r.to_string()).collect())
        );
        pod.insert(one.as_str(), "changed").expect("insert");
        assert!(
            !pod.rows(two.as_str())
                .expect("there")
                .contains(&String::from("changed"))
        );
        assert_eq!(data.sandbox_of(&one), Some(FakePod::id()));
    }
    assert!(pod.calls().iter().any(|c| c.script == RESTORE_DUMP));
    assert!(pod.tmp_files().is_empty(), "{:?}", pod.tmp_files());
    // The source database is copied, not changed.
    assert_eq!(pod.rows("seeded"), Some(vec![String::from("s1")]));
}

#[test]
fn names_fit_postgres_identifiers() {
    let longest = format!("{}_s{}", "a".repeat(crate::MAX_PREFIX), u64::MAX - 1);
    assert_eq!(longest.len(), 38);
    assert!(longest.len() <= crate::source::MAX_NAME);
    let pod = Arc::new(FakePod::new().with_database("seeded", &[]));
    let data = adapter(&pod, &"a".repeat(crate::MAX_PREFIX)).starting_at(u64::MAX - 1);
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("the longest name loads");
    assert_eq!(snapshot.as_str(), longest);
}

#[test]
fn counter_exhaustion_fails_closed() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &[]));
    let data = adapter(&pod, "k").starting_at(u64::MAX - 1);
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("the last name");
    assert_eq!(snapshot.as_str(), format!("k_s{}", u64::MAX - 1));
    let before = pod.calls().len();
    let d = detail(data.copy(&snapshot, &run("bug-1")));
    assert!(d.contains("last name"), "{d}");
    assert_eq!(pod.calls().len(), before, "no exec after the counter ended");
    let d = detail(data.load(&FakePod::id(), &src("database:seeded")));
    assert!(d.contains("last name"), "{d}");
    assert!(
        !statements(&pod.calls())
            .iter()
            .any(|s| s.contains("k_s0") || s.contains(&u64::MAX.to_string()))
    );
}

#[test]
fn lost_chunk_fails_closed() {
    let bytes = vec![b'x'; CHUNK_BYTES * 2 + 5];
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &bytes));
    let lost = std::sync::atomic::AtomicUsize::new(0);
    // The last of the three appends is lost on the way.
    pod.fail(
        move |c| c.script == APPEND && lost.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 2,
        Outcome::Lost,
        1,
    );
    let data = adapter(&pod, "k");
    let d = detail(data.load(&FakePod::id(), &src("sql:seed.sql")));
    assert!(d.starts_with("restore: exit code 1"), "{d}");
    assert!(d.contains("expected 196607"), "{d}");
    assert_eq!(pod.calls().iter().filter(|c| c.script == APPEND).count(), 3);
    assert_eq!(pod.rows("k_s1"), None, "dropped");
    assert!(pod.tmp_files().is_empty(), "removed");
    assert!(statements(&pod.calls()).contains(&String::from(
        "DROP DATABASE IF EXISTS \"k_s1\" WITH (FORCE)"
    )));
    assert_eq!(
        data.copy(&SnapshotId::new(String::from("k_s1")), &run("bug-1")),
        Err(DataError::UnknownSnapshot)
    );
}

#[test]
fn empty_sql_source_loads() {
    let pod = Arc::new(FakePod::new().with_file("empty.sql", b""));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("sql:empty.sql"))
        .expect("an empty seed loads");
    let scripts: Vec<String> = pod.calls().iter().map(|c| c.script.clone()).collect();
    assert_eq!(
        scripts,
        [PSQL, PREPARE, PSQL, RESTORE_SQL, PSQL]
            .map(String::from)
            .to_vec()
    );
    let restore = pod
        .calls()
        .into_iter()
        .find(|c| c.script == RESTORE_SQL)
        .expect("a restore");
    assert_eq!(restore.args[1], "0");
    let copy = data.copy(&snapshot, &run("bug-1")).expect("copy");
    assert_eq!(pod.rows(copy.as_str()), Some(vec![]));
}

#[test]
fn malformed_source_runs_nothing() {
    let pod = Arc::new(FakePod::new());
    let data = adapter(&pod, "k");
    for text in ["", "seed.sql", "csv:x", "sql:../x", "database:a b"] {
        detail(data.load(&FakePod::id(), &src(text)));
    }
    assert!(pod.calls().is_empty());
}

#[test]
fn old_server_is_refused() {
    let pod = Arc::new(
        FakePod::new()
            .with_version(b"140025\n")
            .with_database("seeded", &[]),
    );
    let data = adapter(&pod, "k");
    let d = detail(data.load(&FakePod::id(), &src("database:seeded")));
    assert!(
        d.starts_with("version: exit code 0; the server is version 140025; PostgreSQL 15"),
        "{d}"
    );
    assert_eq!(pod.calls().len(), 1);
}

#[test]
fn scripts_are_fixed() {
    let hostile = ["$(touch x)", "`touch x`", "'", "\"", ";", "\n"];
    let mut files = FakePod::new();
    for (k, h) in hostile.iter().enumerate() {
        files = files.with_file(&format!("s{k}{h}.sql"), &seed(&[&format!("row{k}")]));
    }
    let pod = Arc::new(files);
    let data = adapter(&pod, "k");
    for (k, h) in hostile.iter().enumerate() {
        // The path loads; its text never reaches a script.
        let snapshot = data
            .load(&FakePod::id(), &src(&format!("sql:s{k}{h}.sql")))
            .expect("a hostile path is a path");
        let copy = data.copy(&snapshot, &run(h)).expect("copy");
        assert_eq!(pod.rows(copy.as_str()), Some(vec![format!("row{k}")]));
        // Not a database name: refused before any exec.
        detail(data.load(&FakePod::id(), &src(&format!("database:a{h}"))));
    }
    for call in pod.calls() {
        assert!(SCRIPTS.contains(&call.script.as_str()), "{call:?}");
        assert_eq!(call.program, "/bin/sh");
        for arg in &call.args {
            for (k, h) in hostile.iter().enumerate() {
                // The adapter's own statements hold quotes and `;`.
                if !["'", "\"", ";"].contains(h) {
                    assert!(!arg.contains(h), "{h:?} in {arg:?}");
                }
                let path = format!("s{k}{h}.sql");
                assert!(!arg.contains(&path), "{path:?} in {arg:?}");
            }
        }
    }
}

#[test]
fn load_failure_cleans_up() {
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
    pod.fail(
        |c| c.script == RESTORE_SQL,
        Outcome::Status(
            ExitStatus::Code(3),
            b"ERROR: syntax error at or near \"x\"".to_vec(),
        ),
        1,
    );
    let data = adapter(&pod, "k");
    let got = data.load(&FakePod::id(), &src("sql:seed.sql"));
    // The server refused the seed: the workload's (ADR-087).
    assert_eq!(
        got.as_ref().err().map(DataError::origin),
        Some(FaultOrigin::Workload)
    );
    let d = detail(got);
    assert!(
        d.contains("restore: exit code 3; stderr: ERROR: syntax error"),
        "{d}"
    );
    let calls = pod.calls();
    assert!(statements(&calls).contains(&String::from(
        "DROP DATABASE IF EXISTS \"k_s1\" WITH (FORCE)"
    )));
    assert!(
        calls
            .iter()
            .any(|c| c.script == REMOVE && c.args == ["/tmp/boneli-data/k_s1"])
    );
    assert_eq!(pod.rows("k_s1"), None);
    assert_eq!(
        data.copy(&SnapshotId::new(String::from("k_s1")), &run("bug-1")),
        Err(DataError::UnknownSnapshot)
    );
}

/// A database that was there before the load is never dropped: a second
/// adapter with the same prefix fails at its `CREATE` and leaves the
/// first adapter's snapshot as it was.
#[test]
fn prefix_collision_drops_nothing() {
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
    let first = adapter(&pod, "k");
    let snapshot = first
        .load(&FakePod::id(), &src("sql:seed.sql"))
        .expect("load");
    let second = adapter(&pod, "k");
    let d = detail(second.load(&FakePod::id(), &src("sql:seed.sql")));
    assert!(d.contains("already exists"), "{d}");
    assert!(pod.is_closed_template(snapshot.as_str()));
    assert!(
        !statements(&pod.calls())
            .iter()
            .any(|s| s.starts_with("DROP"))
    );
    assert!(first.copy(&snapshot, &run("bug-1")).is_ok());
}

#[test]
fn snapshot_handle_is_not_a_copy() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    let before = pod.calls().len();
    assert_eq!(
        data.remove_copy(&DatabaseCopy::new(String::from(snapshot.as_str()))),
        Err(DataError::UnknownCopy)
    );
    assert_eq!(pod.calls().len(), before, "no DROP");
    assert!(pod.is_closed_template(snapshot.as_str()));
}

#[test]
fn remove_failure_keeps_handle() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    let copy = data.copy(&snapshot, &run("bug-1")).expect("copy");
    pod.fail(
        |c| c.statement().is_some_and(|s| s.starts_with("DROP")),
        Outcome::Status(ExitStatus::TimedOut, vec![]),
        1,
    );
    let d = detail(data.remove_copy(&copy));
    assert!(d.starts_with("remove: timed out after 1000 ms"), "{d}");
    assert_eq!(data.sandbox_of(&copy), Some(FakePod::id()));
    assert_eq!(data.remove_copy(&copy), Ok(()));
    assert_eq!(pod.rows(copy.as_str()), None);
    assert_eq!(data.remove_copy(&copy), Err(DataError::UnknownCopy));
}

#[test]
fn pod_gone_maps_to_unknown() {
    use boneli_app::Sandbox;
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    let copy = data.copy(&snapshot, &run("bug-1")).expect("copy");
    pod.destroy(&FakePod::id()).expect("destroy");
    assert_eq!(
        data.copy(&snapshot, &run("bug-2")),
        Err(DataError::UnknownSnapshot)
    );
    let before = pod.calls().len();
    // Forgotten: no exec the second time.
    assert_eq!(
        data.copy(&snapshot, &run("bug-3")),
        Err(DataError::UnknownSnapshot)
    );
    assert_eq!(pod.calls().len(), before);
    assert_eq!(data.remove_copy(&copy), Ok(()));
    assert_eq!(data.remove_copy(&copy), Err(DataError::UnknownCopy));
    let d = detail(data.load(&FakePod::id(), &src("database:seeded")));
    assert!(d.contains("unknown sandbox"), "{d}");
}

#[test]
fn parallel_copies_are_distinct() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    let barrier = Barrier::new(8);
    let copies: Vec<DatabaseCopy> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|k| {
                let (data, snapshot, barrier) = (&data, &snapshot, &barrier);
                s.spawn(move || {
                    barrier.wait();
                    data.copy(snapshot, &run(&format!("bug-{k}")))
                        .expect("copy")
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("joined"))
            .collect()
    });
    let distinct: std::collections::BTreeSet<&DatabaseCopy> = copies.iter().collect();
    assert_eq!(distinct.len(), 8);
}

#[test]
fn parallel_removes_one_wins() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    for round in 0..20 {
        let copy = data
            .copy(&snapshot, &run(&format!("bug-{round}")))
            .expect("copy");
        let barrier = Barrier::new(2);
        let results: Vec<Result<(), DataError>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let (data, copy, barrier) = (&data, &copy, &barrier);
                    s.spawn(move || {
                        barrier.wait();
                        data.remove_copy(copy)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("joined"))
                .collect()
        });
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert!(
            results.contains(&Err(DataError::UnknownCopy)),
            "{results:?}"
        );
    }
}

#[test]
fn sandbox_errors_map_to_failed() {
    let pod = Arc::new(FakePod::new().with_file_error(
        "link.sql",
        SandboxError::Failed {
            detail: String::from("a symlink at link.sql"),
            origin: FaultOrigin::Workload,
        },
    ));
    let data = adapter(&pod, "k");
    let d = detail(data.load(&FakePod::id(), &src("sql:missing.sql")));
    assert!(
        d.contains("copy_out of \"missing.sql\": the workspace has no file at this path"),
        "{d}"
    );
    let got = data.load(&FakePod::id(), &src("sql:link.sql"));
    // The sandbox's origin is the failure's (ADR-087).
    assert_eq!(
        got.as_ref().err().map(DataError::origin),
        Some(FaultOrigin::Workload)
    );
    let d = detail(got);
    assert!(d.contains("a symlink at link.sql"), "{d}");
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
    pod.fail(
        |c| c.script == PREPARE,
        Outcome::Error(SandboxError::Failed {
            detail: String::from("the pod failed: a service ended"),
            origin: FaultOrigin::Host,
        }),
        1,
    );
    let data = adapter(&pod, "k");
    let got = data.load(&FakePod::id(), &src("sql:seed.sql"));
    assert_eq!(
        got.as_ref().err().map(DataError::origin),
        Some(FaultOrigin::Host)
    );
    let d = detail(got);
    assert_eq!(
        d,
        "prepare: the sandbox failed: the pod failed: a service ended"
    );
    assert!(pod.calls().iter().any(|c| c.script == REMOVE));
    let mut c = config();
    c.container = boneli_app::ContainerName::parse("web").expect("valid");
    let other = PostgresData::new(Arc::clone(&pod), c).expect("valid");
    let d = detail(other.load(&FakePod::id(), &src("database:seeded")));
    assert!(
        d.starts_with("version: the sandbox failed: the pod has no container"),
        "{d}"
    );
}

/// A wall-time kill after the server committed, or while it still runs.
fn late(running: bool) -> Outcome {
    if running {
        Outcome::Running
    } else {
        Outcome::Committed
    }
}

/// Which of these databases the pod has.
fn left(pod: &FakePod, names: &[&str]) -> Vec<String> {
    names
        .iter()
        .filter(|n| pod.rows(n).is_some())
        .map(|n| String::from(*n))
        .collect()
}

/// The OID the `CREATE` of `name` chose, and the cleanup of `name` reads
/// and ends that OID's database and session, not another.
fn cleanup_follows_its_create(calls: &[Call], name: &str) {
    let create = format!("CREATE DATABASE \"{name}\" ");
    let oids: Vec<u32> = calls
        .iter()
        .filter_map(|c| c.statement())
        .filter(|s| s.starts_with(&create))
        .filter_map(|s| s.rsplit_once(" OID ").and_then(|(_, o)| o.parse().ok()))
        .collect();
    assert_eq!(oids.len(), 1, "{name}: {oids:?}");
    let oid = crate::source::DbOid::from_random(u64::from(oids[0] - 16_384));
    let db = crate::source::DbName::parse(name).expect("a name");
    let cleanups: Vec<Vec<&str>> = calls
        .iter()
        .map(Call::statements)
        .filter(|s| s.iter().any(|s| s.contains(&format!("datname = '{name}'"))))
        .collect();
    assert_eq!(cleanups.len(), 1, "{name}: {cleanups:?}");
    let marker = crate::sql::creator(&db, oid);
    assert_eq!(
        cleanups[0][1..4],
        [
            crate::sql::end_creators(&marker).as_str(),
            crate::sql::identify(&db, oid).as_str(),
            crate::sql::require_ours(&db, oid).as_str(),
        ],
        "{name}"
    );
}

/// A copy whose psql is killed at its wall time while the server finishes
/// the `CREATE` (#188 review): every retry of the caller left a whole
/// database no handle reached. Each is removed now, and the snapshot stays.
#[test]
fn late_killed_copy_leaves_no_database() {
    for running in [false, true] {
        let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
        let data = adapter(&pod, "k");
        let snapshot = data
            .load(&FakePod::id(), &src("sql:seed.sql"))
            .expect("load");
        pod.fail(
            |c| {
                c.statement()
                    .is_some_and(|s| s.starts_with("CREATE DATABASE \"k_c"))
            },
            late(running),
            3,
        );
        for k in 0..3 {
            let d = detail(data.copy(&snapshot, &run(&format!("bug-{k}"))));
            assert!(d.starts_with("copy: timed out after 1000 ms"), "{d}");
        }
        assert_eq!(left(&pod, &["k_c2", "k_c3", "k_c4"]), Vec::<String>::new());
        for name in ["k_c2", "k_c3", "k_c4"] {
            cleanup_follows_its_create(&pod.calls(), name);
        }
        assert!(pod.is_closed_template(snapshot.as_str()));
        let copy = data.copy(&snapshot, &run("bug-3")).expect("copy");
        assert_eq!(pod.rows(copy.as_str()), Some(vec![String::from("a")]));
    }
}

/// The same for a load killed at its `CREATE` or at making the template:
/// a half-made template is turned back into a database before the drop,
/// which refuses a template.
#[test]
fn late_killed_load_leaves_no_database() {
    for step in ["CREATE DATABASE \"k_s1\"", "ALTER DATABASE \"k_s1\""] {
        for running in [false, true] {
            let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
            let data = adapter(&pod, "k");
            pod.fail(
                move |c| c.statement().is_some_and(|s| s.starts_with(step)),
                late(running),
                1,
            );
            let d = detail(data.load(&FakePod::id(), &src("sql:seed.sql")));
            assert!(d.contains("timed out after 1000 ms"), "{step}: {d}");
            assert!(!d.contains("may remain"), "{step}: {d}");
            assert_eq!(left(&pod, &["k_s1"]), Vec::<String>::new(), "{step}");
            cleanup_follows_its_create(&pod.calls(), "k_s1");
            assert_eq!(pod.tmp_files(), Vec::<String>::new(), "{step}");
            let snapshot = data
                .load(&FakePod::id(), &src("sql:seed.sql"))
                .expect("a later load");
            assert!(pod.is_closed_template(snapshot.as_str()));
        }
    }
}

/// A `CREATE` the server answered with an error rolled back: nothing to
/// remove, so no cleanup runs (and "already exists" never drops another
/// adapter's database, `prefix_collision_drops_nothing`).
#[test]
fn answered_copy_failure_runs_no_cleanup() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    pod.fail(
        |c| c.statement().is_some_and(|s| s.starts_with("CREATE")),
        Outcome::Status(
            ExitStatus::Code(1),
            b"ERROR: canceling statement due to statement timeout".to_vec(),
        ),
        1,
    );
    let before = pod.calls().len();
    let d = detail(data.copy(&snapshot, &run("bug-1")));
    assert!(d.contains("statement timeout"), "{d}");
    assert_eq!(pod.calls().len(), before + 1, "only the CREATE ran");
}

/// psql's exit 2 is a broken connection, which may have come after the
/// statement reached the server: cleaned up like a kill.
#[test]
fn broken_connection_is_cleaned_up() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    pod.fail(
        |c| c.statement().is_some_and(|s| s.starts_with("CREATE")),
        Outcome::Status(
            ExitStatus::Code(2),
            b"server closed the connection unexpectedly".to_vec(),
        ),
        1,
    );
    let d = detail(data.copy(&snapshot, &run("bug-1")));
    assert!(d.starts_with("copy: exit code 2"), "{d}");
    assert!(
        statements(&pod.calls()).contains(&String::from(
            "DROP DATABASE IF EXISTS \"k_c2\" WITH (FORCE)"
        )),
        "no cleanup of k_c2"
    );
}

/// A cleanup that fails too is named in the detail, with the database it
/// may have left.
#[test]
fn failed_cleanup_is_reported() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    pod.fail(
        |c| c.statement().is_some_and(|s| s.starts_with("CREATE")),
        Outcome::Committed,
        1,
    );
    pod.fail(
        |c| c.statement().is_some_and(|s| s.starts_with("DROP")),
        Outcome::Status(ExitStatus::Code(1), b"ERROR: out of shared memory".to_vec()),
        1,
    );
    let d = detail(data.copy(&snapshot, &run("bug-1")));
    assert!(
        d.starts_with("copy: timed out after 1000 ms;")
            && d.contains("the database k_c2 may remain: cleanup: exit code 1")
            && d.contains("out of shared memory"),
        "{d}"
    );
}

/// Every `CREATE`, `ALTER` and `DROP DATABASE` runs after the server's own
/// bound and the session guard in the same session, named after its
/// database and the OID its `CREATE` chose, so a cleanup can end it; a
/// `PGAPPNAME` of the configuration does not replace that name.
#[test]
fn ddl_runs_under_the_server_timeout() {
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
    let mut c = config();
    c.prefix = String::from("k");
    c.environment
        .push((String::from("PGAPPNAME"), String::from("operator")));
    // k_s1 gets the OID 16,385, k_c2 16,386.
    let data = PostgresData::new(Arc::clone(&pod), c)
        .expect("config")
        .drawing(&[1, 2]);
    let snapshot = data
        .load(&FakePod::id(), &src("sql:seed.sql"))
        .expect("load");
    let copy = data.copy(&snapshot, &run("bug-1")).expect("copy");
    data.remove_copy(&copy).expect("remove");
    let calls = pod.calls();
    let mut ddl = 0;
    for call in &calls {
        let Some(last) = call.statement() else {
            assert_eq!(call.application(), ["boneli-data"], "{call:?}");
            continue;
        };
        let target = [
            "CREATE DATABASE ",
            "ALTER DATABASE ",
            "DROP DATABASE IF EXISTS ",
        ]
        .iter()
        .find_map(|p| last.strip_prefix(p))
        .and_then(|rest| rest.split('"').nth(1));
        match target {
            Some(name) => {
                ddl += 1;
                let oid = if name == "k_s1" { 16_385 } else { 16_386 };
                let marker = format!("boneli-data {name} {oid}");
                let guard = crate::sql::guard(&marker);
                assert_eq!(
                    call.statements(),
                    ["SET statement_timeout = 500", guard.as_str(), last],
                    "{call:?}"
                );
                assert_eq!(call.application(), [marker.as_str()], "{call:?}");
            }
            None => assert_eq!(call.application(), ["boneli-data"], "{call:?}"),
        }
    }
    assert_eq!(ddl, 4, "create, make template, copy, remove");
}

/// Only a handle the adapter issued for a snapshot copies (#188 review):
/// handles shaped like its own that it never issued, or issued for a copy,
/// are `UnknownSnapshot` without an exec, also when such a database exists
/// in the pod (the workload made it).
#[test]
fn never_issued_handles_are_unknown() {
    let pod = Arc::new(
        FakePod::new()
            .with_database("seeded", &["s"])
            .with_database("k_s99", &["planted"]),
    );
    let data = adapter(&pod, "k");
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    assert_eq!(snapshot.as_str(), "k_s1");
    let copy = data.copy(&snapshot, &run("bug-1")).expect("copy");
    let before = pod.calls().len();
    for handle in [
        "k_s2",
        "k_s99",
        "k_s0",
        "k_s01",
        copy.as_str(),
        "K_s1",
        "k_s1 ",
    ] {
        assert_eq!(
            data.copy(&SnapshotId::new(String::from(handle)), &run("bug-2")),
            Err(DataError::UnknownSnapshot),
            "{handle}"
        );
    }
    assert_eq!(pod.calls().len(), before, "an exec ran");
}

/// Every way a step can end without settling whether its `CREATE`
/// committed: the server ran it before the kill (here it answered
/// "already exists"), it still runs, a wall-time kill, psql's exit 2, and
/// an exec the sandbox lost.
fn unsettled() -> Vec<(&'static str, Outcome)> {
    vec![
        ("committed", Outcome::Committed),
        ("running", Outcome::Running),
        ("timed out", Outcome::Status(ExitStatus::TimedOut, vec![])),
        (
            "exit 2",
            Outcome::Status(
                ExitStatus::Code(2),
                b"server closed the connection unexpectedly".to_vec(),
            ),
        ),
        (
            "lost",
            Outcome::Error(SandboxError::Failed {
                detail: String::from("the exec was lost"),
                origin: FaultOrigin::Host,
            }),
        ),
    ]
}

/// A database that already has the name a killed `CREATE` was for is not
/// this call's, and its cleanup leaves it as it was (#191, case 1): another
/// adapter's closed template under a killed load, and a database the
/// workload made under a killed copy.
#[test]
fn existing_name_survives_a_killed_create() {
    for (what, outcome) in unsettled() {
        let pod = Arc::new(
            FakePod::new()
                .with_template("k_s1", &["theirs"])
                .with_database("seeded", &["s"]),
        );
        let oid = pod.oid_of("k_s1");
        pod.fail(
            |c| {
                c.statement()
                    .is_some_and(|s| s.starts_with("CREATE DATABASE \"k_s1\""))
            },
            outcome,
            1,
        );
        let data = adapter(&pod, "k");
        let d = detail(data.load(&FakePod::id(), &src("database:seeded")));
        assert!(d.starts_with("create: "), "{what}: {d}");
        assert!(d.contains("not the one this call created"), "{what}: {d}");
        assert!(!d.contains("may remain"), "{what}: {d}");
        assert_eq!(
            pod.rows("k_s1"),
            Some(vec![String::from("theirs")]),
            "{what}"
        );
        assert!(pod.is_closed_template("k_s1"), "{what}");
        assert_eq!(pod.oid_of("k_s1"), oid, "{what}");
    }
    for (what, outcome) in unsettled() {
        let pod = Arc::new(
            FakePod::new()
                .with_database("seeded", &["s"])
                .with_database("k_c2", &["workload"]),
        );
        let oid = pod.oid_of("k_c2");
        let data = adapter(&pod, "k");
        let snapshot = data
            .load(&FakePod::id(), &src("database:seeded"))
            .expect("load");
        pod.fail(
            |c| {
                c.statement()
                    .is_some_and(|s| s.starts_with("CREATE DATABASE \"k_c2\""))
            },
            outcome,
            1,
        );
        let d = detail(data.copy(&snapshot, &run("bug-1")));
        assert!(d.starts_with("copy: "), "{what}: {d}");
        assert!(d.contains("not the one this call created"), "{what}: {d}");
        assert!(d.contains("prefix k"), "{what}: {d}");
        assert_eq!(
            pod.rows("k_c2"),
            Some(vec![String::from("workload")]),
            "{what}"
        );
        assert_eq!(pod.oid_of("k_c2"), oid, "{what}");
        assert!(pod.is_closed_template(snapshot.as_str()), "{what}");
    }
}

/// A configuration whose service file sets `application_name` would hide
/// a session's `CREATE` from the cleanup (#191, case 2): every session
/// that creates or changes a database checks that the server lists it
/// under the whole marker and stops before its DDL otherwise. Near misses
/// of the marker are refused like any other name.
#[test]
fn overridden_application_name_creates_nothing() {
    // r = 1,000 draws the OID 17,384.
    let marker = "boneli-data k_s1 17384";
    let listed_names = [
        String::from("operator"),
        format!("{marker} "),
        String::from("boneli-data k_s1\u{200B} 17384"),
        String::from("bonel\u{0456}-data k_s1 17384"),
        String::from("boneli-data k_s1"),
    ];
    let configured = |pod: &Arc<FakePod>| {
        let mut c = config();
        c.prefix = String::from("k");
        c.environment
            .push((String::from("PGSERVICE"), String::from("boneli")));
        PostgresData::new(Arc::clone(pod), c)
            .expect("config")
            .drawing(&[1_000])
    };
    for listed in &listed_names {
        let pod = Arc::new(
            FakePod::new()
                .with_file("seed.sql", &seed(&["a"]))
                .with_service("boneli", listed),
        );
        let data = configured(&pod);
        let d = detail(data.load(&FakePod::id(), &src("sql:seed.sql")));
        assert!(d.starts_with("create: exit code 1"), "{listed:?}: {d}");
        let shown = listed.as_bytes().escape_ascii().to_string();
        assert!(d.contains(&shown) && d.contains(marker), "{listed:?}: {d}");
        assert_eq!(left(&pod, &["k_s1"]), Vec::<String>::new(), "{listed:?}");
        assert!(pod.tmp_files().is_empty(), "{listed:?}");
    }
    // A session a kill left running under the override: the cleanup
    // cannot find it by the marker, and its own check stops it.
    let pod = Arc::new(
        FakePod::new()
            .with_file("seed.sql", &seed(&["a"]))
            .with_service("boneli", "operator"),
    );
    pod.fail(
        |c| {
            c.statement()
                .is_some_and(|s| s.starts_with("CREATE DATABASE \"k_s1\""))
        },
        Outcome::Running,
        1,
    );
    let data = configured(&pod);
    let d = detail(data.load(&FakePod::id(), &src("sql:seed.sql")));
    assert!(d.starts_with("create: timed out"), "{d}");
    assert!(!d.contains("may remain"), "{d}");
    // One more exec, after which anything still running has run.
    let _ = data.load(&FakePod::id(), &src("database:absent"));
    assert_eq!(left(&pod, &["k_s1"]), Vec::<String>::new());
}

/// Two sessions create the same name at once (same-prefix adapters, the
/// second's own cleanup failed): the cleanup of one ends only the session
/// that carries its own OID, and the other's `CREATE` commits after it.
#[test]
fn cleanup_ends_only_its_own_creator() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    // k_s1 gets 16,484, k_c2 16,400.
    let data = adapter(&pod, "k").drawing(&[100, 16]);
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    let other = crate::source::DbOid::from_random(116);
    let k_c2 = crate::source::DbName::parse("k_c2").expect("a name");
    let marker = crate::sql::creator(&k_c2, other);
    pod.running(
        &marker,
        &[
            crate::sql::guard(&marker),
            crate::sql::create_from(&k_c2, &k_c2, other).replace(
                "TEMPLATE \"k_c2\"",
                &format!("TEMPLATE \"{}\"", snapshot.as_str()),
            ),
        ],
    );
    pod.fail(
        |c| {
            c.statement()
                .is_some_and(|s| s.starts_with("CREATE DATABASE \"k_c2\""))
        },
        Outcome::Running,
        1,
    );
    let d = detail(data.copy(&snapshot, &run("bug-1")));
    assert!(d.starts_with("copy: timed out"), "{d}");
    assert!(!d.contains("may remain"), "{d}");
    assert_eq!(pod.oid_of("k_c2"), Some(16_500), "the other session ended");
}

/// The OID a call draws may be another database's: the server answers
/// (exit 1), the call fails with its message, and no cleanup runs.
#[test]
fn oid_in_use_is_answered() {
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    assert_eq!(pod.oid_of("seeded"), Some(16_384));
    let data = adapter(&pod, "k").drawing(&[100, 0]);
    let snapshot = data
        .load(&FakePod::id(), &src("database:seeded"))
        .expect("load");
    let before = pod.calls().len();
    let d = detail(data.copy(&snapshot, &run("bug-1")));
    assert!(
        d.starts_with("copy: exit code 1")
            && d.contains("database OID 16384 is already in use by database \\\"seeded\\\""),
        "{d}"
    );
    assert_eq!(pod.calls().len(), before + 1, "a cleanup ran");
    assert_eq!(pod.rows("seeded"), Some(vec![String::from("s")]));
    assert_eq!(left(&pod, &["k_c2"]), Vec::<String>::new());
}

/// The longest marker, a 16-byte prefix, `_s`, `u64::MAX - 1` and the
/// highest OID, is 61 bytes, within PostgreSQL's 63.
#[test]
fn longest_marker_fits() {
    let name = crate::source::DbName::parse(&format!(
        "{}_s{}",
        "a".repeat(crate::MAX_PREFIX),
        u64::MAX - 1
    ))
    .expect("the longest name");
    let oid = crate::source::DbOid::from_random(2_147_467_263);
    assert_eq!(oid.get(), 2_147_483_647);
    let marker = crate::sql::creator(&name, oid);
    assert_eq!(marker.len(), 61, "{marker}");
    assert!(marker.len() <= 63);
}

/// The cleanup's answer is read exactly, and anything but the three
/// known answers is a failed cleanup, never a removal and never a panic.
#[test]
fn cleanup_answer_is_strict() {
    use crate::adapter::{Cleanup, cleanup_answer};
    let answer = |status: ExitStatus, stdout: &[u8]| {
        cleanup_answer(&boneli_app::ExecResult {
            status,
            stdout: stdout.to_vec(),
            stderr: vec![],
            refusals: boneli_app::Refusals::none(),
            throttled: false,
        })
    };
    assert_eq!(
        answer(ExitStatus::Code(0), b"ours\n"),
        Some(Cleanup::Removed)
    );
    assert_eq!(
        answer(ExitStatus::Code(1), b"absent\n"),
        Some(Cleanup::Removed)
    );
    assert_eq!(
        answer(ExitStatus::Code(1), b"other\n"),
        Some(Cleanup::Other)
    );
    for (status, stdout) in [
        (ExitStatus::Code(0), &b""[..]),
        (ExitStatus::Code(0), b"absent\n"),
        (ExitStatus::Code(0), b"ours"),
        (ExitStatus::Code(0), b"ours\nours\n"),
        (ExitStatus::Code(0), b"OURS\n"),
        (ExitStatus::Code(0), b" ours\n"),
        (ExitStatus::Code(0), b"other\n"),
        (ExitStatus::Code(1), b"ours\n"),
        (ExitStatus::Code(1), b""),
        (ExitStatus::Code(2), b"other\n"),
        (ExitStatus::Code(2), b"absent\n"),
        (ExitStatus::TimedOut, b"ours\n"),
        (ExitStatus::Signal(9), b"absent\n"),
    ] {
        assert_eq!(answer(status, stdout), None, "{status:?} {stdout:?}");
    }
}

/// A failure whose cleanup failed too, or found a database of another
/// OID, stays whose it was, with its clock mark (ADR-087, D3 and D6; QA
/// of #317): both arms, both origins.
#[test]
fn a_failed_cleanup_keeps_the_first_origin() {
    use crate::adapter::{Cleanup, with_cleanup};
    let name = crate::source::DbName::parse("k_s1").expect("a name");
    for origin in [FaultOrigin::Host, FaultOrigin::Workload] {
        for timed_out in [false, true] {
            let first = || DataError::Failed {
                detail: String::from("restore: exit 3"),
                origin,
                timed_out,
            };
            for (cleanup, says) in [
                (
                    Err(DataError::Failed {
                        detail: String::from("remove: exit 2"),
                        origin: FaultOrigin::Host,
                        timed_out: false,
                    }),
                    "may remain: remove: exit 2",
                ),
                (Ok(Cleanup::Other), "is not the one this call created"),
            ] {
                let got = with_cleanup(first(), cleanup, &name, "k");
                assert_eq!(got.origin(), origin, "{got:?}");
                assert_eq!(got.timed_out(), timed_out, "{got:?}");
                assert!(got.to_string().contains(says), "{got}");
            }
        }
    }
}

/// A source the caller wrote that does not parse is the workload's
/// (ADR-087, D2; QA of #317), and nothing runs in the pod.
#[test]
fn an_unparsable_source_is_the_workloads() {
    let pod = Arc::new(FakePod::new());
    let data = PostgresData::new(Arc::clone(&pod), config()).expect("config");
    let got = data.load(&FakePod::id(), &src("nonsense"));
    assert!(
        matches!(
            &got,
            Err(DataError::Failed {
                origin: FaultOrigin::Workload,
                timed_out: false,
                ..
            })
        ),
        "{got:?}"
    );
    assert!(pod.calls().is_empty());
}

/// A transport step that ends with a code is the workload's, unmarked
/// (ADR-087, D2; QA of #317). One that ends at its full wall time is
/// judged as a seed write is: the host's when the pod's CPU limit did not
/// hold the pod back, the workload's when it did, both with the clock mark
/// (D6; review run 3 of #317, finding 1).
#[test]
fn an_uncut_transport_failure_is_the_workloads() {
    for (outcome, want) in [
        (
            Outcome::Status(ExitStatus::TimedOut, vec![]),
            FaultOrigin::Host,
        ),
        (Outcome::Throttled, FaultOrigin::Workload),
    ] {
        let dir = HostDir::new("uncut-clock");
        let pod = Arc::new(FakePod::new());
        let mut dump = dir.dump("x", &rows_of(3), DumpFormat::Custom);
        dump.transfer_ms = 12_000;
        let mut c = config();
        c.prefix = String::from("k");
        c.dumps = vec![dump];
        let data = PostgresData::new(Arc::clone(&pod), c).expect("config");
        pod.fail(|c| c.script == APPEND, outcome, 1);
        let e = data
            .load(&FakePod::id(), &src("registered:x"))
            .expect_err("the append fails");
        assert_eq!((e.origin(), e.timed_out()), (want, true), "{e:?}");
        let d = e.to_string();
        assert!(!d.contains("transfer_ms"), "not a cut: {d}");
    }
    let dir = HostDir::new("uncut");
    let pod = Arc::new(FakePod::new());
    let mut dump = dir.dump("x", &rows_of(3), DumpFormat::Custom);
    dump.transfer_ms = 12_000;
    let mut c = config();
    c.prefix = String::from("k");
    c.dumps = vec![dump];
    let data = PostgresData::new(Arc::clone(&pod), c).expect("config");
    pod.fail(
        |c| c.script == APPEND,
        Outcome::Status(ExitStatus::Code(1), vec![]),
        1,
    );
    let got = data.load(&FakePod::id(), &src("registered:x"));
    assert!(
        matches!(
            &got,
            Err(DataError::Failed {
                origin: FaultOrigin::Workload,
                timed_out: false,
                ..
            })
        ),
        "{got:?}"
    );
}

// ------------------------------------------------------- registered dumps

/// A scratch directory at its canonical path, removed on drop.
struct HostDir(std::path::PathBuf);

impl HostDir {
    fn new(tag: &str) -> HostDir {
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("temp dir");
        let dir = base.join(format!(
            "boneli-data-postgres-dumps-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        HostDir(dir)
    }

    /// Writes `bytes` as `name` and registers it with its size and digest.
    fn dump(&self, name: &str, bytes: &[u8], format: DumpFormat) -> RegisteredDump {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).expect("dump");
        RegisteredDump {
            name: String::from(name),
            path,
            bytes: bytes.len() as u64,
            sha256: hex(bytes),
            format,
            transfer_ms: 60_000,
        }
    }
}

impl Drop for HostDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    boneli_https::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A dump of `chunks` transport chunks, the last one short: lines of
/// `row-<k>` padded with `x`, so the fake restores one row per line.
fn rows_of(chunks: usize) -> Vec<u8> {
    let len = CHUNK_BYTES * (chunks - 1) + 1_000;
    let mut out = Vec::with_capacity(len);
    let mut k = 0;
    while out.len() < len {
        k += 1;
        let line = format!("row-{k:06} {}\n", "x".repeat(88));
        out.extend_from_slice(line.as_bytes());
    }
    out.truncate(len - 1);
    out.push(b'\n');
    out
}

fn with_dumps(pod: &Arc<FakePod>, dumps: Vec<RegisteredDump>) -> PostgresData<FakePod> {
    let mut c = config();
    c.prefix = String::from("k");
    c.dumps = dumps;
    PostgresData::new(Arc::clone(pod), c).expect("a valid config")
}

fn scripts_of(calls: &[Call]) -> Vec<&str> {
    calls
        .iter()
        .map(|c| match c.script.as_str() {
            s if s == PSQL => "psql",
            s if s == PREPARE => "prepare",
            s if s == APPEND => "append",
            s if s == RESTORE_REGISTERED => "restore-registered",
            s if s == RESTORE_REGISTERED_DIRECTORY => "restore-directory",
            s if s == REMOVE => "remove",
            _ => "other",
        })
        .collect()
}

/// An unregistered name fails with nothing run, also while the workspace
/// holds a file of that name that `dump:` would load (AC 6: no silent
/// fallback).
#[test]
fn unregistered_dump_never_falls_back() {
    let dir = HostDir::new("fallback");
    let pod = Arc::new(FakePod::new().with_file("x", &seed(&["a"])));
    let data = with_dumps(&pod, vec![dir.dump("other", b"b\n", DumpFormat::Custom)]);
    let d = detail(data.load(&FakePod::id(), &src("registered:x")));
    assert!(d.contains("\"x\" is not registered"), "{d}");
    assert_eq!(pod.copy_outs(), 0);
    assert!(pod.calls().is_empty(), "{:?}", pod.calls());
    // `dump:x` itself still loads, and the name counter was not used.
    let snapshot = data.load(&FakePod::id(), &src("dump:x")).expect("dump:x");
    assert_eq!(snapshot.as_str(), "k_s1");
}

/// Every host file the rules refuse fails before any exec and before a
/// name is issued: missing, a symlink at the path or above it, a `.` in
/// it, a FIFO (without blocking), a directory, a character device, and a
/// size one byte off.
#[test]
fn registered_file_refused_before_any_exec() {
    let dir = HostDir::new("refused");
    let good = dir.dump("good", &seed(&["a"]), DumpFormat::Custom);
    std::os::unix::fs::symlink(&good.path, dir.0.join("link")).expect("symlink");
    std::fs::create_dir(dir.0.join("real")).expect("dir");
    std::fs::copy(&good.path, dir.0.join("real").join("dump")).expect("copy");
    std::os::unix::fs::symlink(dir.0.join("real"), dir.0.join("linked")).expect("dir link");
    let fifo = dir.0.join("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    let at = |path: std::path::PathBuf, bytes: u64| RegisteredDump {
        path,
        bytes,
        ..good.clone()
    };
    let cases = [
        ("missing", at(dir.0.join("absent"), good.bytes)),
        ("symlink", at(dir.0.join("link"), good.bytes)),
        (
            "symlinked directory",
            at(dir.0.join("linked").join("dump"), good.bytes),
        ),
        ("dot", at(dir.0.join(".").join("good"), good.bytes)),
        (
            "dot-dot",
            at(dir.0.join("real").join("..").join("good"), good.bytes),
        ),
        ("fifo", at(fifo, good.bytes)),
        ("directory", at(dir.0.join("real"), good.bytes)),
        (
            "character device",
            at(std::path::PathBuf::from("/dev/null"), good.bytes),
        ),
        ("one byte short", at(good.path.clone(), good.bytes + 1)),
        ("one byte long", at(good.path.clone(), good.bytes - 1)),
    ];
    let started = std::time::Instant::now();
    for (what, dump) in cases {
        let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
        let mut c = config();
        c.prefix = String::from("k");
        c.dumps = vec![RegisteredDump {
            name: String::from("x"),
            ..dump
        }];
        let data = PostgresData::new(Arc::clone(&pod), c).expect("a valid config");
        let d = detail(data.load(&FakePod::id(), &src("registered:x")));
        assert!(
            d.starts_with("open the registered dump \"x\": "),
            "{what}: {d}"
        );
        assert!(pod.calls().is_empty(), "{what}: {:?}", pod.calls());
        let snapshot = data
            .load(&FakePod::id(), &src("database:seeded"))
            .expect("a later load");
        assert_eq!(snapshot.as_str(), "k_s1", "{what}: a name was issued");
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "an open blocked"
    );
    // The registered file itself loads.
    let pod = Arc::new(FakePod::new());
    let data = with_dumps(
        &pod,
        vec![RegisteredDump {
            name: String::from("x"),
            ..good
        }],
    );
    data.load(&FakePod::id(), &src("registered:x"))
        .expect("the good file loads");
}

/// Both formats load: version, prepare, one append per chunk, create,
/// the restore of the format with the registered size and digest, make
/// template; no `copy_out`, nothing left in `/tmp`. A late kill of the
/// restore leaves no database (ADR-052's cleanup, `create` runs first).
#[test]
fn registered_loads_custom_and_directory() {
    let dir = HostDir::new("loads");
    let bytes = rows_of(3);
    let custom = dir.dump("custom", &bytes, DumpFormat::Custom);
    let directory = dir.dump("tar", &bytes, DumpFormat::DirectoryTar);
    for (dump, restore, script) in [
        (custom, RESTORE_REGISTERED, "restore-registered"),
        (directory, RESTORE_REGISTERED_DIRECTORY, "restore-directory"),
    ] {
        let pod = Arc::new(FakePod::new());
        let data = with_dumps(&pod, vec![dump.clone()]);
        let source = format!("registered:{}", dump.name);
        let snapshot = data.load(&FakePod::id(), &src(&source)).expect("loads");
        let calls = pod.calls();
        assert_eq!(
            scripts_of(&calls),
            [
                "psql", "prepare", "append", "append", "append", "psql", script, "psql"
            ],
            "{source}"
        );
        let restored = calls
            .iter()
            .find(|c| c.script == restore)
            .expect("a restore");
        assert_eq!(
            restored.args,
            [
                String::from("/tmp/boneli-data/k_s1"),
                bytes.len().to_string(),
                String::from("k_s1"),
                dump.sha256.clone(),
            ]
        );
        assert_eq!(pod.copy_outs(), 0, "{source}");
        assert!(
            pod.tmp_files().is_empty(),
            "{source}: {:?}",
            pod.tmp_files()
        );
        let copy = data.copy(&snapshot, &run("bug-1")).expect("copy");
        let rows = pod.rows(copy.as_str()).expect("rows");
        assert_eq!(
            rows.join("\n") + "\n",
            String::from_utf8_lossy(&bytes),
            "{source}"
        );

        // The late kill.
        for running in [false, true] {
            let pod = Arc::new(FakePod::new());
            let data = with_dumps(&pod, vec![dump.clone()]);
            pod.fail(move |c| c.script == restore, late(running), 1);
            let d = detail(data.load(&FakePod::id(), &src(&source)));
            assert!(d.starts_with("restore: timed out"), "{source}: {d}");
            assert!(!d.contains("may remain"), "{source}: {d}");
            // One more exec, after which anything still running has run.
            let _ = data.load(&FakePod::id(), &src("database:absent"));
            assert_eq!(left(&pod, &["k_s1"]), Vec::<String>::new(), "{source}");
            cleanup_follows_its_create(&pod.calls(), "k_s1");
            assert!(
                pod.calls()
                    .iter()
                    .any(|c| c.script == REMOVE && c.args == ["/tmp/boneli-data/k_s1"])
            );
        }
    }
}

/// The host file changes while it is carried (before append 2 of 3): one
/// that grew fails at its end, one that shrank at its short read, both
/// before any database; one with other bytes of the same size fails the
/// pod's digest check, so no restore runs and the database is dropped.
#[test]
fn registered_file_changed_during_transport() {
    use std::io::{Seek, SeekFrom, Write};
    let dir = HostDir::new("changed");
    let bytes = rows_of(3);
    type Change = fn(&std::path::Path);
    let cases: [(&str, Change, &str, bool); 3] = [
        (
            "grown",
            |p| {
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(p)
                    .expect("open");
                f.write_all(b"more\n").expect("grow");
            },
            "grew past",
            false,
        ),
        (
            "truncated",
            |p| {
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .open(p)
                    .expect("open");
                f.set_len((CHUNK_BYTES * 2 + 10) as u64).expect("truncate");
            },
            "ended after 196612 bytes",
            false,
        ),
        (
            "other bytes",
            |p| {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .open(p)
                    .expect("open");
                f.seek(SeekFrom::Start((CHUNK_BYTES * 2 + 5) as u64))
                    .expect("seek");
                f.write_all(b"Y").expect("write");
            },
            "has SHA-256",
            true,
        ),
    ];
    for (what, change, says, created) in cases {
        let dump = dir.dump("x", &bytes, DumpFormat::Custom);
        let pod = Arc::new(FakePod::new());
        let data = with_dumps(&pod, vec![dump.clone()]);
        let path = dump.path.clone();
        pod.before_append(2, move || change(&path));
        let d = detail(data.load(&FakePod::id(), &src("registered:x")));
        assert!(d.contains(says), "{what}: {d}");
        let calls = pod.calls();
        assert_eq!(
            calls
                .iter()
                .any(|c| c.statement().is_some_and(|s| s.starts_with("CREATE"))),
            created,
            "{what}"
        );
        assert!(
            !calls.iter().any(|c| c.script == RESTORE_REGISTERED) || created,
            "{what}"
        );
        assert!(
            calls
                .iter()
                .any(|c| c.script == REMOVE && c.args == ["/tmp/boneli-data/k_s1"]),
            "{what}: no REMOVE"
        );
        assert_eq!(left(&pod, &["k_s1"]), Vec::<String>::new(), "{what}");
        assert!(pod.tmp_files().is_empty(), "{what}");
    }
}

/// The transport bound on a fake clock of 3,000 ms per exec, 3 chunks and
/// a configured wall time of 120,000 ms: with `transfer_ms` 9,000 the
/// third append would start at the bound and never runs (inclusive: at
/// elapsed == `transfer_ms` nothing more starts); with 12,000 the load
/// completes, the end check riding on the read of chunk 3. Every
/// transport exec runs with the wall time left. An append killed at its
/// cut wall time names `transfer_ms`. Scaled by 300 from ADR-056's test:
/// the fake milliseconds bound real waits for the reader thread now
/// (ADR-059, D1), so the shortest wait a healthy read gets, the one for
/// chunk 3, is 3,000 ms of real time; 10 ms waits would fail under CI
/// load.
#[test]
fn transfer_deadline_bounds_the_transport() {
    let dir = HostDir::new("deadline");
    let bytes = rows_of(3);
    for (transfer_ms, walls, loads) in [
        (9_000, vec![9_000, 6_000, 3_000], false),
        (12_000, vec![12_000, 9_000, 6_000, 3_000], true),
    ] {
        let pod = Arc::new(FakePod::new().with_exec_ms(3_000));
        let mut dump = dir.dump("x", &bytes, DumpFormat::Custom);
        dump.transfer_ms = transfer_ms;
        let mut c = config();
        c.prefix = String::from("k");
        c.limits.wall_ms = 120_000;
        c.dumps = vec![dump];
        let data = PostgresData::new(Arc::clone(&pod), c)
            .expect("config")
            .with_clock(pod.clock());
        let result = data.load(&FakePod::id(), &src("registered:x"));
        let calls = pod.calls();
        let transport: Vec<u64> = calls
            .iter()
            .filter(|c| c.script == PREPARE || c.script == APPEND)
            .map(|c| c.limits.wall_ms)
            .collect();
        assert_eq!(transport, walls, "{transfer_ms}");
        for call in calls
            .iter()
            .filter(|c| c.script != PREPARE && c.script != APPEND)
        {
            assert_eq!(call.limits.wall_ms, 120_000, "{call:?}");
        }
        if loads {
            result.expect("loads within 12,000 ms");
        } else {
            let d = detail(result);
            assert_eq!(
                d, "transfer of \"x\" passed transfer_ms 9000 after chunk 2 of 3",
                "{d}"
            );
            assert!(calls.iter().any(|c| c.script == REMOVE));
            assert_eq!(left(&pod, &["k_s1"]), Vec::<String>::new());
        }
    }
    // An append killed at its cut wall time: ended by a clock, the host's
    // when the pod's own CPU limit did not hold the pod back meanwhile, the
    // workload's when it did (ADR-087, D6; QA of #317 at c2149514).
    for (outcome, want) in [
        (
            Outcome::Status(ExitStatus::TimedOut, vec![]),
            FaultOrigin::Host,
        ),
        (Outcome::Throttled, FaultOrigin::Workload),
    ] {
        let pod = Arc::new(FakePod::new().with_exec_ms(3_000));
        let mut dump = dir.dump("x", &bytes, DumpFormat::Custom);
        dump.transfer_ms = 12_000;
        let mut c = config();
        c.prefix = String::from("k");
        c.limits.wall_ms = 120_000;
        c.dumps = vec![dump];
        let data = PostgresData::new(Arc::clone(&pod), c)
            .expect("config")
            .with_clock(pod.clock());
        let appends = std::sync::atomic::AtomicUsize::new(0);
        pod.fail(
            move |c| {
                c.script == APPEND && appends.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1
            },
            outcome,
            1,
        );
        let got = data.load(&FakePod::id(), &src("registered:x"));
        let e = got.expect_err("the append is cut");
        assert_eq!((e.origin(), e.timed_out()), (want, true), "{e:?}");
        let d = e.to_string();
        assert!(
            d.contains(
                "append chunk 2 of 3: timed out after 6000 ms; the wall time was cut to what \
                 was left of transfer_ms 12000"
            ),
            "{d}"
        );
    }
}

/// A restore that ends at its full `wall_ms` is the workload's, as its
/// seed is, with the clock mark, so a caller judges it by its clock rule
/// (ADR-087, D6; review run 1 of #317, finding 4). The cleanup after it
/// keeps both. A restore that exits with a code carries no mark.
#[test]
fn a_timed_out_restore_carries_the_clock() {
    for (status, clock) in [
        (ExitStatus::TimedOut, true),
        (ExitStatus::Code(3), false),
        (ExitStatus::Signal(9), false),
    ] {
        let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
        pod.fail(
            |c| c.script == RESTORE_SQL,
            Outcome::Status(status, vec![]),
            1,
        );
        let data = adapter(&pod, "k");
        let got = data.load(&FakePod::id(), &src("sql:seed.sql"));
        let e = got.expect_err("the restore fails");
        assert_eq!(
            (e.origin(), e.timed_out()),
            (FaultOrigin::Workload, clock),
            "{status:?}: {e:?}"
        );
        // A cleanup that fails too keeps the mark.
        let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
        pod.fail(
            |c| c.script == RESTORE_SQL,
            Outcome::Status(status, vec![]),
            1,
        );
        pod.fail(
            |c| c.statement().is_some_and(|s| s.starts_with("DROP")),
            Outcome::Status(ExitStatus::Code(2), vec![]),
            1,
        );
        let data = adapter(&pod, "k");
        let e = data
            .load(&FakePod::id(), &src("sql:seed.sql"))
            .expect_err("the restore fails");
        assert_eq!(
            (e.origin(), e.timed_out()),
            (FaultOrigin::Workload, clock),
            "{status:?} with a failed cleanup: {e:?}"
        );
        assert!(e.to_string().contains("may remain"), "{e}");
    }
}

/// ENOSPC or another failure of an append: the load fails naming the
/// chunk, the file is removed, no database is made.
#[test]
fn registered_append_failure_cleans_up() {
    let dir = HostDir::new("enospc");
    let pod = Arc::new(FakePod::new());
    let data = with_dumps(
        &pod,
        vec![dir.dump("x", &rows_of(3), DumpFormat::DirectoryTar)],
    );
    let appends = std::sync::atomic::AtomicUsize::new(0);
    pod.fail(
        move |c| {
            c.script == APPEND && appends.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1
        },
        Outcome::Status(
            ExitStatus::Code(1),
            b"base64: write error: No space left on device".to_vec(),
        ),
        1,
    );
    let d = detail(data.load(&FakePod::id(), &src("registered:x")));
    assert!(
        d.starts_with("append chunk 2 of 3: exit code 1; stderr: base64: write error: No space"),
        "{d}"
    );
    let calls = pod.calls();
    assert_eq!(calls.iter().filter(|c| c.script == APPEND).count(), 2);
    assert!(
        calls
            .iter()
            .any(|c| c.script == REMOVE && c.args == ["/tmp/boneli-data/k_s1"])
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.statement().is_some_and(|s| s.starts_with("CREATE")))
    );
    assert!(pod.tmp_files().is_empty());
}

/// The contract suite with a registered dump as the source: its clause
/// `load-leaves-workspace` reads the fake's workspace, which a registered
/// load never writes.
#[test]
fn fake_pod_passes_contract_with_a_registered_dump() {
    let dir = HostDir::new("contract");
    let dump = dir.dump("seed", &seed(&["seed"]), DumpFormat::Custom);
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["other"])));
    let n = Cell::new(0);
    let make = || {
        n.set(n.get() + 1);
        let mut c = config();
        c.prefix = format!("k{}", n.get());
        c.dumps = vec![dump.clone()];
        contract::data::Database {
            adapter: PostgresData::new(Arc::clone(&pod), c).expect("a valid config"),
            sandbox: FakePod::id(),
            source: src("registered:seed"),
        }
    };
    assert_eq!(
        contract::data::run(make, &RowProbe(Arc::clone(&pod))),
        Ok(())
    );
    assert_eq!(n.get(), contract::data::CLAUSES.len());
    assert_eq!(pod.copy_outs(), 0);
}

/// The adapter has no network path (ADR-056, D6): its normal dependencies
/// are exactly the domain, the application and the two support crates the
/// host file needs, of which it uses only the file calls (D2), and no
/// source file it ships names a socket type or the HTTP crates. `fake.rs` and `tests.rs`
/// are test-only; in the others only the text before the first
/// `#[cfg(test)]` ships.
#[test]
fn no_network_path() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("manifest");
    let deps: Vec<&str> = manifest
        .split("\n[dependencies]\n")
        .nth(1)
        .expect("a [dependencies] table")
        .split("\n[")
        .next()
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    assert_eq!(
        deps,
        [
            "boneli-domain.workspace = true",
            "boneli-app.workspace = true",
            "boneli-sys.workspace = true",
            "boneli-private-dir.workspace = true"
        ]
    );
    let mut files = 0;
    for entry in std::fs::read_dir(root.join("src")).expect("src") {
        let path = entry.expect("entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name == "fake.rs" || name == "tests.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("source");
        let shipped = text.split("#[cfg(test)]").next().unwrap_or_default();
        for token in [
            "std::net",
            "TcpStream",
            "UdpSocket",
            "UnixStream",
            "UnixDatagram",
            "ToSocketAddrs",
            "boneli_http",
        ] {
            assert!(!shipped.contains(token), "{name} names {token}");
        }
        for (krate, allowed) in [
            (
                "boneli_sys::",
                &[
                    "fs::open_beneath(",
                    "fs::file_system_type(",
                    "fs::{Met, Open}",
                    // A constant table: the refused file systems (ADR-102, D9).
                    "fs::NOT_LOCAL_FILE_SYSTEMS",
                ][..],
            ),
            (
                "boneli_private_dir::",
                &["check_ancestor_dirs(", "Error::Rule {", "Error::Io {"][..],
            ),
        ] {
            for (at, _) in shipped.match_indices(krate) {
                let rest = &shipped[at + krate.len()..];
                assert!(
                    allowed.iter().any(|a| rest.starts_with(a)),
                    "{name} uses {krate}{}",
                    rest.chars().take(40).collect::<String>()
                );
            }
        }
        files += 1;
    }
    assert!(files >= 8, "{files} source files");
}

/// The eight scripts are distinct, and a registered load runs only them.
#[test]
fn registered_scripts_are_fixed() {
    let distinct: std::collections::BTreeSet<&str> = SCRIPTS.iter().copied().collect();
    assert_eq!(distinct.len(), 8);
    let dir = HostDir::new("fixed");
    let pod = Arc::new(FakePod::new());
    let data = with_dumps(
        &pod,
        vec![
            dir.dump("a", &seed(&["a"]), DumpFormat::Custom),
            dir.dump("b", &seed(&["b"]), DumpFormat::DirectoryTar),
        ],
    );
    for source in ["registered:a", "registered:b"] {
        data.load(&FakePod::id(), &src(source)).expect(source);
    }
    for call in pod.calls() {
        assert!(SCRIPTS.contains(&call.script.as_str()), "{call:?}");
        assert!(
            !call
                .args
                .iter()
                .any(|a| a.contains(dir.0.to_str().expect("UTF-8"))),
            "a host path reached the pod: {call:?}"
        );
    }
}

/// The mountinfo of a host whose procfs shows every process to every
/// user, as the dev host's and the CI runners' do, and whose `/` is a
/// local file system.
const OPEN_PROC: &[u8] =
    b"56 48 0:27 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw\n\
1 0 8:1 / / rw - ext4 /dev/sda1 rw\n";

/// A registered load crosses the host as exec arguments, so it is refused
/// unless every procfs mount hides other users' processes (ADR-056, D8;
/// #182 STOP 2): no hidepid, `hidepid=off`, no procfs mount and a
/// mountinfo that does not parse all fail before any exec and before a
/// name is issued, naming the override. `allow_dump_in_argv` lets the
/// first three through and `overridden` reports them; a mountinfo that
/// does not parse refuses under the override too (ADR-059, D4). A hidden
/// host needs no override and reports nothing, also after an overridden
/// load. Workspace and database sources are not gated.
#[test]
fn registered_load_needs_hidden_processes() {
    let dir = HostDir::new("hidepid");
    let dump = dir.dump("x", &seed(&["a"]), DumpFormat::Custom);
    let off = String::from_utf8(OPEN_PROC.to_vec())
        .expect("ASCII")
        .replacen(" rw\n", " rw,hidepid=off\n", 1);
    let cases: [(&str, &[u8], &str, bool); 4] = [
        ("no hidepid", OPEN_PROC, "/proc has no hidepid", true),
        ("hidepid=off", off.as_bytes(), "/proc has hidepid=off", true),
        (
            "no procfs",
            b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
            "lists no procfs mount",
            true,
        ),
        (
            "malformed",
            b"not a mountinfo line\n",
            "cannot be judged",
            false,
        ),
    ];
    for (what, mountinfo, why, overridable) in cases {
        let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
        let data = with_dumps(&pod, vec![dump.clone()]).with_mountinfo(Some(mountinfo));
        let d = detail(data.load(&FakePod::id(), &src("registered:x")));
        assert!(
            d.starts_with("check the host for the registered dump \"x\": "),
            "{what}: {d}"
        );
        assert!(d.contains(why), "{what}: {d}");
        assert!(d.contains("allow_dump_in_argv"), "{what}: {d}");
        assert!(pod.calls().is_empty(), "{what}: {:?}", pod.calls());
        assert!(data.overridden().is_empty(), "{what}");
        let snapshot = data
            .load(&FakePod::id(), &src("database:seeded"))
            .expect("a later load");
        assert_eq!(snapshot.as_str(), "k_s1", "{what}: a name was issued");

        let pod = Arc::new(FakePod::new());
        let mut c = config();
        c.prefix = String::from("k");
        c.dumps = vec![dump.clone()];
        c.allow_dump_in_argv = true;
        let data = PostgresData::new(Arc::clone(&pod), c)
            .expect("a valid config")
            .with_mountinfo(Some(mountinfo));
        let loaded = data.load(&FakePod::id(), &src("registered:x"));
        if !overridable {
            let d = detail(loaded);
            assert!(
                d.contains(why) && d.contains("does not cover"),
                "{what}: {d}"
            );
            assert!(pod.calls().is_empty(), "{what}: {:?}", pod.calls());
            assert!(data.overridden().is_empty(), "{what}");
            continue;
        }
        loaded.expect("loads under the override");
        let reported = data.overridden();
        assert_eq!(reported.len(), 1, "{what}: {reported:?}");
        let Overridden::DumpInArgv { why: said } = &reported[0];
        assert!(said.contains(why), "{what}: {said}");
        assert!(
            reported[0].to_string().starts_with("allow_dump_in_argv: "),
            "{what}"
        );
        // The report is the last registered load's.
        let data = data.with_mountinfo(Some(crate::adapter::HIDDEN_PROC));
        data.load(&FakePod::id(), &src("registered:x"))
            .expect("loads on a hidden host");
        assert!(data.overridden().is_empty(), "{what}");
    }
    // Workspace and database sources carry no registered dump.
    let pod = Arc::new(
        FakePod::new()
            .with_file("x", &seed(&["a"]))
            .with_database("seeded", &["s"]),
    );
    let data = adapter(&pod, "k").with_mountinfo(Some(OPEN_PROC));
    for source in ["sql:x", "dump:x", "database:seeded"] {
        data.load(&FakePod::id(), &src(source)).expect(source);
    }
    assert!(data.overridden().is_empty());
}

/// On this host, the gate reads the runner's real mountinfo, as bytes,
/// and decides as the parser does on it.
#[test]
fn registered_gate_reads_the_real_host() {
    let text = std::fs::read("/proc/self/mountinfo").expect("mountinfo");
    let mounts = crate::host::parse_mountinfo(&text).expect("this host's mountinfo parses");
    let exposed = crate::host::argv_exposure(&mounts);
    let dir = HostDir::new("realhost");
    let pod = Arc::new(FakePod::new());
    let data = with_dumps(&pod, vec![dir.dump("x", &seed(&["a"]), DumpFormat::Custom)])
        .with_mountinfo(None);
    let result = data.load(&FakePod::id(), &src("registered:x"));
    match exposed {
        None => {
            result.expect("a hidden host loads");
        }
        Some(why) => {
            let d = detail(result);
            assert!(d.contains(&why), "{d}");
        }
    }
}

// ------------------------------------------- the reader thread (ADR-059)

/// The hang bound of every load in the tests below: a regression that
/// blocks the load fails the test instead of hanging the suite.
const HANG_BOUND: Duration = Duration::from_secs(60);

/// Runs `f` on its own thread and returns its result, or fails once it
/// has run for [`HANG_BOUND`].
fn bounded<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(HANG_BOUND) {
        Ok(value) => value,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("{what}: still running after {HANG_BOUND:?}")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: panicked"),
    }
}

type Data = Arc<PostgresData<FakePod>>;

/// A registered load of `name` on `data`, under [`bounded`], with how
/// long it took.
fn load_bounded(data: &Data, source: &str) -> (Result<SnapshotId, DataError>, Duration) {
    let data = Arc::clone(data);
    let source = String::from(source);
    let what = source.clone();
    bounded(&what, move || {
        let started = Instant::now();
        let result = data.load(&FakePod::id(), &src(&source));
        (result, started.elapsed())
    })
}

/// The real file of a registration, opened plainly: what a test opener
/// does on the calls it does not hang.
fn plain(dump: &RegisteredDump) -> Result<Chunks<Box<dyn Read + Send>>, String> {
    let file = std::fs::File::open(&dump.path).map_err(|e| e.to_string())?;
    Ok(Chunks::new(Box::new(file), dump.bytes))
}

/// The read end of a pipe whose write end the test holds: a read on it
/// blocks in the kernel until the test drops the writer.
fn hang() -> (std::io::PipeReader, std::io::PipeWriter) {
    std::io::pipe().expect("pipe")
}

/// An adapter over `dumps` whose registered dumps open through `opener`.
fn with_opener(pod: &Arc<FakePod>, dumps: Vec<RegisteredDump>, opener: Opener) -> Data {
    Arc::new(with_dumps(pod, dumps).with_opener(opener))
}

/// An opener whose first call returns `prefix` and then the pipe, whose
/// reads block; later calls open the file.
fn hanging_after(prefix: Vec<u8>, pipe: std::io::PipeReader) -> Opener {
    let pipe = Mutex::new(Some(pipe));
    Arc::new(move |dump: &RegisteredDump| {
        let taken = pipe.lock().unwrap_or_else(PoisonError::into_inner).take();
        match taken {
            Some(pipe) => {
                let reader: Box<dyn Read + Send> =
                    Box::new(std::io::Cursor::new(prefix.clone()).chain(pipe));
                Ok(Chunks::new(reader, dump.bytes))
            }
            None => plain(dump),
        }
    })
}

/// An opener whose first call for `name` blocks in a read of the pipe
/// before any path step, as a lookup through a hung mount does; every
/// other call opens the file.
fn hanging_lookup(name: &'static str, pipe: std::io::PipeReader) -> Opener {
    let pipe = Mutex::new(Some(pipe));
    Arc::new(move |dump: &RegisteredDump| {
        if dump.name == name {
            let taken = pipe.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(mut pipe) = taken {
                let mut byte = [0u8; 1];
                let _ = pipe.read(&mut byte);
                return Err(String::from("released"));
            }
        }
        plain(dump)
    })
}

/// A fake pod whose execs take enough on the fake clock that `before` of
/// them leave 250 ms of a `transfer_ms` of 30,000 for the read after
/// them. The healthy steps cost no real time, so CPU load cannot use the
/// bound up before the hang (a real clock with `transfer_ms` 250 did, in
/// the loaded flake check), and the hung read waits 250 ms of real time.
fn pod_leaving_250_ms(before: u64) -> Arc<FakePod> {
    Arc::new(FakePod::new().with_exec_ms((30_000 - 250) / before))
}

/// A read that hangs fails the load within `transfer_ms`, naming the
/// chunk and the time that was left (ADR-059, D1): at chunk 1 of 1 and at
/// chunk 2 of 2. The file in the pod is removed, no database is made, and
/// the hung read waited at least what was left.
#[test]
fn hung_read_fails_within_transfer_ms() {
    let dir = HostDir::new("hungread");
    for chunks in [1, 2] {
        let bytes = rows_of(chunks);
        let mut dump = dir.dump("x", &bytes, DumpFormat::Custom);
        dump.transfer_ms = 30_000;
        let (pipe, writer) = hang();
        let prefix = bytes[..CHUNK_BYTES * (chunks - 1)].to_vec();
        // The prepare and `chunks - 1` appends run before the hung read.
        let pod = pod_leaving_250_ms(chunks as u64);
        let data = Arc::new(
            with_dumps(&pod, vec![dump])
                .with_clock(pod.clock())
                .with_opener(hanging_after(prefix, pipe)),
        );
        let (result, took) = load_bounded(&data, "registered:x");
        // A host file that does not answer: the host's (ADR-087).
        assert_eq!(
            result.as_ref().err().map(DataError::origin),
            Some(FaultOrigin::Host)
        );
        let d = detail(result);
        let step = format!("append chunk {chunks} of {chunks}");
        assert!(
            d.starts_with(&format!(
                "{step}: no answer from the host within the 250 ms left of transfer_ms 30000"
            )),
            "{d}"
        );
        assert!(took >= Duration::from_millis(250), "{took:?}");
        let calls = pod.calls();
        assert_eq!(
            calls.iter().filter(|c| c.script == APPEND).count(),
            chunks - 1
        );
        assert!(
            calls
                .iter()
                .any(|c| c.script == REMOVE && c.args == ["/tmp/boneli-data/k_s1"])
        );
        assert!(
            !calls
                .iter()
                .any(|c| c.statement().is_some_and(|s| s.starts_with("CREATE")))
        );
        assert!(pod.tmp_files().is_empty());
        drop(writer);
    }
}

/// A lookup that hangs, standing in for one through a stacking mount
/// whose layer is on a hung server (gap 3) or a mount the list misses,
/// fails the load at the open within `transfer_ms`, with nothing run in
/// the pod and no name issued (ADR-059, D1).
#[test]
fn hung_lookup_fails_within_transfer_ms() {
    let dir = HostDir::new("hunglookup");
    let mut dump = dir.dump("x", &seed(&["a"]), DumpFormat::Custom);
    dump.transfer_ms = 250;
    let (pipe, writer) = hang();
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let data = with_opener(&pod, vec![dump], hanging_lookup("x", pipe));
    let (result, took) = load_bounded(&data, "registered:x");
    let d = detail(result);
    assert_eq!(
        d,
        "open the registered dump \"x\": no answer from the host within transfer_ms 250: a \
         lookup or a read on the way to the dump hangs; the reader is left behind (ADR-059, D1)"
    );
    assert!(took >= Duration::from_millis(249), "{took:?}");
    assert!(pod.calls().is_empty(), "{:?}", pod.calls());
    let (snapshot, _) = load_bounded(&data, "database:seeded");
    assert_eq!(snapshot.expect("a later load").as_str(), "k_s1");
    drop(writer);
}

/// Every byte comes, then the end check's read hangs: the load fails at
/// the last chunk's wait within `transfer_ms`, not with "grew past", and
/// the last chunk is never appended.
#[test]
fn hung_end_check_fails_within_transfer_ms() {
    let dir = HostDir::new("hungend");
    let bytes = rows_of(2);
    let mut dump = dir.dump("x", &bytes, DumpFormat::Custom);
    dump.transfer_ms = 30_000;
    let (pipe, writer) = hang();
    // The prepare and append 1 run before the wait for chunk 2.
    let pod = pod_leaving_250_ms(2);
    let data = Arc::new(
        with_dumps(&pod, vec![dump])
            .with_clock(pod.clock())
            .with_opener(hanging_after(bytes, pipe)),
    );
    let (result, took) = load_bounded(&data, "registered:x");
    let d = detail(result);
    assert!(
        d.starts_with(
            "append chunk 2 of 2: no answer from the host within the 250 ms left of \
             transfer_ms 30000"
        ),
        "{d}"
    );
    assert!(!d.contains("grew past"), "{d}");
    assert!(took >= Duration::from_millis(250), "{took:?}");
    assert_eq!(pod.calls().iter().filter(|c| c.script == APPEND).count(), 1);
    drop(writer);
}

/// A read waits only for what is left of `transfer_ms` (ADR-059, D1): the
/// prepare takes 29,700 of 30,000 ms on the fake clock, so the hung read
/// of chunk 1 waits about 300 ms of real time, not 30 s; at 29,999 ms,
/// one below the bound, it still waits, for the 1 ms left.
#[test]
fn read_waits_only_the_time_left() {
    let dir = HostDir::new("timeleft");
    for (prepare_ms, left_ms) in [(29_700, 300), (29_999, 1)] {
        let mut dump = dir.dump("x", &rows_of(1), DumpFormat::Custom);
        dump.transfer_ms = 30_000;
        let (pipe, writer) = hang();
        let pod = Arc::new(FakePod::new().with_exec_ms(prepare_ms));
        let data = Arc::new(
            with_dumps(&pod, vec![dump])
                .with_clock(pod.clock())
                .with_opener(hanging_after(Vec::new(), pipe)),
        );
        let (result, took) = load_bounded(&data, "registered:x");
        let d = detail(result);
        assert!(
            d.starts_with(&format!(
                "append chunk 1 of 1: no answer from the host within the {left_ms} ms left \
                 of transfer_ms 30000"
            )),
            "{d}"
        );
        assert!(took >= Duration::from_millis(left_ms), "{took:?}");
        assert!(took < Duration::from_secs(15), "{took:?}");
        drop(writer);
    }
}

/// Loads `source` until it does not fail with `refusal` in its detail,
/// for up to [`HANG_BOUND`]: the earlier reader ends once the test
/// released its pipe, a moment later. An open that got no answer within
/// a short `transfer_ms` because the host was busy is tried again too:
/// its reader is healthy and ends at once.
fn load_once_ended(data: &Data, source: &str, refusal: &str) -> SnapshotId {
    let started = Instant::now();
    loop {
        match load_bounded(data, source).0 {
            Ok(snapshot) => return snapshot,
            Err(DataError::Failed { detail, .. })
                if detail.contains(refusal) || detail.contains("no answer from the host") =>
            {
                assert!(started.elapsed() < HANG_BOUND, "{detail}");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(other) => panic!("{other:?}"),
        }
    }
}

/// After a hung read (ADR-059, D2; #207 STOP 1): a later load of the same
/// registered dump is refused at once while the abandoned reader has not
/// ended, naming its path, with nothing run and no name issued; another
/// registered dump and a `database:` source keep loading; once the read
/// returns, the dump loads again.
#[test]
fn earlier_stuck_reader_refuses_registered_loads() {
    let dir = HostDir::new("stuck");
    let mut x = dir.dump("x", &seed(&["x"]), DumpFormat::Custom);
    x.transfer_ms = 200;
    let y = dir.dump("y", &seed(&["y"]), DumpFormat::Custom);
    let path_x = x.path.clone();
    let (pipe, writer) = hang();
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    // The fake clock: the transport of the 200 ms dump costs no real time.
    let data = Arc::new(
        with_dumps(&pod, vec![x, y])
            .with_clock(pod.clock())
            .with_opener(hanging_lookup("x", pipe)),
    );
    let (first, took) = load_bounded(&data, "registered:x");
    assert!(detail(first).contains("no answer from the host within transfer_ms 200"));
    assert!(took >= Duration::from_millis(199), "{took:?}");
    let refusal = format!(
        "open the registered dump \"x\": an earlier read of {} got no answer within \
         transfer_ms and has not returned; loads of this file wait until it does (ADR-059, D2)",
        path_x.display()
    );
    let (second, _) = load_bounded(&data, "registered:x");
    assert_eq!(detail(second), refusal);
    assert!(pod.calls().is_empty(), "{:?}", pod.calls());
    let (other, _) = load_bounded(&data, "registered:y");
    assert_eq!(other.expect("another dump loads").as_str(), "k_s1");
    let (seeded, _) = load_bounded(&data, "database:seeded");
    assert_eq!(seeded.expect("a database loads").as_str(), "k_s2");
    let (third, _) = load_bounded(&data, "registered:x");
    assert_eq!(detail(third), refusal);
    drop(writer);
    let snapshot = load_once_ended(&data, "registered:x", "an earlier read of");
    assert_eq!(snapshot.as_str(), "k_s3");
    assert_eq!(pod.rows("k_s3").expect("rows"), ["x"]);
}

/// Two names registered with one path string share the refusal: the key
/// is the path, not the name (ADR-059, D2). A dump at another path loads.
#[test]
fn alias_names_share_the_refusal() {
    let dir = HostDir::new("alias");
    let mut a = dir.dump("a", &seed(&["a"]), DumpFormat::Custom);
    a.transfer_ms = 200;
    let b = RegisteredDump {
        name: String::from("b"),
        transfer_ms: 60_000,
        ..a.clone()
    };
    let c = dir.dump("c", &seed(&["c"]), DumpFormat::Custom);
    let (pipe, writer) = hang();
    let pod = Arc::new(FakePod::new());
    let data = with_opener(&pod, vec![a.clone(), b, c], hanging_lookup("a", pipe));
    let (first, _) = load_bounded(&data, "registered:a");
    assert!(detail(first).contains("no answer from the host within transfer_ms 200"));
    let (alias, took) = load_bounded(&data, "registered:b");
    let d = detail(alias);
    assert!(
        d.starts_with(&format!(
            "open the registered dump \"b\": an earlier read of {} got no answer",
            a.path.display()
        )),
        "{d}"
    );
    assert!(took < Duration::from_secs(30), "{took:?}");
    assert!(pod.calls().is_empty(), "{:?}", pod.calls());
    let (other, _) = load_bounded(&data, "registered:c");
    assert_eq!(other.expect("another path loads").as_str(), "k_s1");
    drop(writer);
    load_once_ended(&data, "registered:b", "an earlier read of");
}

/// The abandoned reader is listed the moment its wait gets no answer, not
/// when its load returns (ADR-059, D2): a load of the same path that
/// starts while the first load still removes its file in the pod is
/// refused at once, and only one reader was ever started on that path.
#[test]
fn abandoned_reader_refuses_loads_during_its_cleanup() {
    let dir = HostDir::new("cleanup");
    let mut dump = dir.dump("x", &rows_of(1), DumpFormat::Custom);
    dump.transfer_ms = 30_000;
    // Every open of the file hangs in its first read; the test holds the
    // writers and drops them at its end, so every reader ends.
    let writers = Arc::new(Mutex::new(Vec::new()));
    let held = Arc::clone(&writers);
    let opener: Opener = Arc::new(move |dump: &RegisteredDump| {
        let (pipe, writer) = hang();
        held.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(writer);
        Ok(Chunks::new(
            Box::new(pipe) as Box<dyn Read + Send>,
            dump.bytes,
        ))
    });
    let started = || writers.lock().unwrap_or_else(PoisonError::into_inner).len();
    // The prepare leaves 250 ms on the fake clock for the hung read.
    let pod = pod_leaving_250_ms(1);
    let data = Arc::new(
        with_dumps(&pod, vec![dump])
            .with_clock(pod.clock())
            .with_opener(opener),
    );
    // The first load's remove of its file waits until the second load
    // has returned.
    let (cleaning, in_cleanup) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    pod.before_remove(move || {
        let _ = cleaning.send(());
        let _ = released.recv();
    });
    let first = {
        let data = Arc::clone(&data);
        std::thread::spawn(move || load_bounded(&data, "registered:x").0)
    };
    in_cleanup
        .recv_timeout(HANG_BOUND)
        .expect("the first load reaches its cleanup");
    assert_eq!(started(), 1);
    let (second, _) = load_bounded(&data, "registered:x");
    let readers = started();
    release.send(()).expect("the first load waits");
    let first = first.join().expect("the first load returns");
    assert_eq!(readers, 1, "readers started on the path");
    assert!(detail(first).starts_with(
        "append chunk 1 of 1: no answer from the host within the 250 ms left of \
             transfer_ms 30000"
    ));
    let d = detail(second);
    assert!(
        d.contains("an earlier read of") && d.contains("got no answer within transfer_ms"),
        "{d}"
    );
    writers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

/// A reader that ends a moment after its load returned is waited for,
/// not refused (ADR-059, D2): 50 consecutive loads of a small dump through
/// the real open all succeed; and 25 loads of a dump of two chunks that
/// fail at the first append, whose readers, still holding the file for
/// chunk 2, close it 50 ms after the load returned, each followed by a
/// load of the same dump, which waits and succeeds. (A reader whose load
/// took its last chunk has closed the file before that answer, so the
/// window is after a load that ended early.)
#[test]
fn back_to_back_registered_loads_do_not_refuse() {
    let dir = HostDir::new("backtoback");
    let dump = dir.dump("x", &seed(&["a"]), DumpFormat::Custom);
    let pod = Arc::new(FakePod::new());
    let data = Arc::new(with_dumps(&pod, vec![dump]));
    for k in 1..=50 {
        let (result, _) = load_bounded(&data, "registered:x");
        assert_eq!(result.expect("loads").as_str(), format!("k_s{k}"));
    }

    /// A file whose close takes 50 ms.
    struct SlowClose(std::fs::File);
    impl Read for SlowClose {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Drop for SlowClose {
        fn drop(&mut self) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let opener: Opener = Arc::new(|dump: &RegisteredDump| {
        let file = std::fs::File::open(&dump.path).map_err(|e| e.to_string())?;
        let reader: Box<dyn Read + Send> = Box::new(SlowClose(file));
        Ok(Chunks::new(reader, dump.bytes))
    });
    let two = dir.dump("y", &rows_of(2), DumpFormat::Custom);
    let pod = Arc::new(FakePod::new());
    let data = with_opener(&pod, vec![two], opener);
    for _ in 0..25 {
        pod.fail(
            |c| c.script == APPEND,
            Outcome::Status(ExitStatus::Code(1), b"boom".to_vec()),
            1,
        );
        let (failed, _) = load_bounded(&data, "registered:y");
        let d = detail(failed);
        assert!(d.starts_with("append chunk 1 of 2: exit code 1"), "{d}");
        let (result, _) = load_bounded(&data, "registered:y");
        result.expect("the next load waits for the closing reader");
    }
}

/// Under `allow_dump_in_argv` the mount check still runs (ADR-059, D3 and
/// D4): a mountinfo that does not parse, one with no mount covering the
/// dump, an NFS mount at a directory whose name is not UTF-8 holding the
/// dump (read from a file, as the runner's is) and a `fuse.\xff` mount
/// above the dump each refuse, with nothing run and no name issued. The
/// same host without the refused mount loads and reports the override.
#[test]
fn override_never_skips_the_mount_check() {
    let dir = HostDir::new("override");
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let mut raw = dir.0.as_os_str().as_bytes().to_vec();
    raw.extend_from_slice(b"/d\xff");
    let holder = std::path::PathBuf::from(std::ffi::OsString::from_vec(raw.clone()));
    std::fs::create_dir(&holder).expect("a directory not in UTF-8");
    let bytes = seed(&["a"]);
    let path = holder.join("x");
    std::fs::write(&path, &bytes).expect("dump");
    let dump = RegisteredDump {
        name: String::from("x"),
        path,
        bytes: bytes.len() as u64,
        sha256: hex(&bytes),
        format: DumpFormat::Custom,
        transfer_ms: 60_000,
    };
    // The mount point as the kernel prints it: blanks, tabs, newlines and
    // backslashes escaped, every other byte raw.
    let printed = |point: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        for &b in point {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\\') {
                out.extend_from_slice(format!("\\{b:03o}").as_bytes());
            } else {
                out.push(b);
            }
        }
        out
    };
    let with_line = |point: &[u8], fs_type: &[u8]| -> Vec<u8> {
        let mut text = OPEN_PROC.to_vec();
        text.extend_from_slice(b"90 1 0:80 / ");
        text.extend_from_slice(&printed(point));
        text.extend_from_slice(b" rw - ");
        text.extend_from_slice(fs_type);
        text.extend_from_slice(b" srv:/x rw\n");
        text
    };
    let fixture = dir.0.join("mountinfo");
    let only_proc: &[u8] =
        b"56 48 0:27 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw\n";
    let cases: [(&str, Vec<u8>, &str); 4] = [
        (
            "malformed",
            b"not a mountinfo line\n".to_vec(),
            "the runner's mountinfo cannot be judged",
        ),
        (
            "no covering mount",
            only_proc.to_vec(),
            "no mount in the runner's mountinfo covers",
        ),
        (
            "NFS at a non-UTF-8 directory",
            with_line(&raw, b"nfs4"),
            "is NFS (nfs4)",
        ),
        (
            "fuse.\\xff above the dump",
            with_line(dir.0.as_os_str().as_bytes(), b"fuse.\xff"),
            "is FUSE (fuse.\\xff)",
        ),
    ];
    let overridden = |pod: &Arc<FakePod>| {
        let mut c = config();
        c.prefix = String::from("k");
        c.dumps = vec![dump.clone()];
        c.allow_dump_in_argv = true;
        PostgresData::new(Arc::clone(pod), c)
            .expect("a valid config")
            .with_mountinfo_file(fixture.clone())
    };
    for (what, text, why) in cases {
        std::fs::write(&fixture, &text).expect("fixture");
        let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
        let data = overridden(&pod);
        let d = detail(data.load(&FakePod::id(), &src("registered:x")));
        assert!(d.contains(why), "{what}: {d}");
        assert!(pod.calls().is_empty(), "{what}: {:?}", pod.calls());
        let snapshot = data
            .load(&FakePod::id(), &src("database:seeded"))
            .expect("a later load");
        assert_eq!(snapshot.as_str(), "k_s1", "{what}: a name was issued");
    }
    std::fs::write(&fixture, OPEN_PROC).expect("fixture");
    let pod = Arc::new(FakePod::new());
    let data = overridden(&pod);
    data.load(&FakePod::id(), &src("registered:x"))
        .expect("loads under the override");
    let reported = data.overridden();
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(reported[0].to_string().contains("/proc has no hidepid"));
}

/// The runner's mountinfo is read as bytes (ADR-059, D3): a mount point
/// with a raw `0xff` elsewhere on the host, which any user can make
/// through `fusermount3`, does not stop a registered load on a hidden
/// host.
#[test]
fn registered_load_reads_raw_mountinfo_bytes() {
    let dir = HostDir::new("rawbytes");
    let dump = dir.dump("x", &seed(&["a"]), DumpFormat::Custom);
    let fixture = dir.0.join("mountinfo");
    let mut text = crate::adapter::HIDDEN_PROC.to_vec();
    text.extend_from_slice(b"95 1 0:90 / /media/u/\xff\\040x rw - fuse.sshfs src rw\n");
    std::fs::write(&fixture, &text).expect("fixture");
    let pod = Arc::new(FakePod::new());
    let data = with_dumps(&pod, vec![dump]).with_mountinfo_file(fixture);
    data.load(&FakePod::id(), &src("registered:x"))
        .expect("loads");
    assert!(data.overridden().is_empty());
}

/// `transfer_ms` at `u64::MAX` overflows no deadline: the waits have no
/// bound, which is what the operator set, and the load succeeds.
#[test]
fn huge_transfer_ms_does_not_overflow() {
    let dir = HostDir::new("huge");
    let mut dump = dir.dump("x", &rows_of(2), DumpFormat::Custom);
    dump.transfer_ms = u64::MAX;
    let pod = Arc::new(FakePod::new());
    let data = Arc::new(with_dumps(&pod, vec![dump]));
    let (result, _) = load_bounded(&data, "registered:x");
    result.expect("loads");
}

/// A reader thread that panics fails the load with its own detail, and
/// the panic never reaches the caller; nothing runs, no name is issued.
#[test]
fn reader_panic_fails_the_load() {
    let dir = HostDir::new("panic");
    let dump = dir.dump("x", &seed(&["a"]), DumpFormat::Custom);
    let pod = Arc::new(FakePod::new().with_database("seeded", &["s"]));
    let opener: Opener = Arc::new(|_: &RegisteredDump| panic!("the opener panics"));
    let data = with_opener(&pod, vec![dump], opener);
    let (result, _) = load_bounded(&data, "registered:x");
    assert_eq!(
        detail(result),
        "open the registered dump \"x\": the reader of the registered dump ended without an \
         answer (ADR-059, D1)"
    );
    assert!(pod.calls().is_empty(), "{:?}", pod.calls());
    let (snapshot, _) = load_bounded(&data, "database:seeded");
    assert_eq!(snapshot.expect("a later load").as_str(), "k_s1");
}

/// Two registered loads at once on one adapter each have their own
/// reader and both succeed, of two dumps and of the same dump.
#[test]
fn parallel_registered_loads() {
    let dir = HostDir::new("parallel");
    let x = dir.dump("x", &rows_of(3), DumpFormat::Custom);
    let y = dir.dump("y", &rows_of(2), DumpFormat::DirectoryTar);
    for (first, second) in [
        ("registered:x", "registered:y"),
        ("registered:x", "registered:x"),
    ] {
        let pod = Arc::new(FakePod::new());
        let data = Arc::new(with_dumps(&pod, vec![x.clone(), y.clone()]));
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = [first, second]
            .into_iter()
            .map(|source| {
                let (data, barrier) = (Arc::clone(&data), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    load_bounded(&data, source).0
                })
            })
            .collect();
        let names: std::collections::BTreeSet<String> = handles
            .into_iter()
            .map(|h| String::from(h.join().expect("joined").expect("both load").as_str()))
            .collect();
        assert_eq!(names.len(), 2, "{first} {second}");
    }
}

/// The adapter's own writes of the seed file at their wall limit (ADR-087,
/// D6; review run 3 of #317, finding 1): the host's when the pod's own CPU
/// limit did not hold the pod back while they ran, the workload's when it
/// did; both with the clock mark and judged without a second exec. Any
/// other end, a FIFO at the file among them (the script refuses it on its
/// own descriptor, `seed_writes_refuse_a_fifo_at_once`), is the
/// container's, unmarked.
#[test]
fn a_timed_out_seed_write_is_judged_by_the_pods_cpu_limit() {
    for (script, outcome, want) in [
        (
            PREPARE,
            Outcome::Status(ExitStatus::TimedOut, vec![]),
            (FaultOrigin::Host, true),
        ),
        (PREPARE, Outcome::Throttled, (FaultOrigin::Workload, true)),
        (
            APPEND,
            Outcome::Status(ExitStatus::TimedOut, vec![]),
            (FaultOrigin::Host, true),
        ),
        (APPEND, Outcome::Throttled, (FaultOrigin::Workload, true)),
        (
            APPEND,
            Outcome::Status(ExitStatus::Code(1), vec![]),
            (FaultOrigin::Workload, false),
        ),
    ] {
        let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
        pod.fail(move |c| c.script == script, outcome, 1);
        let data = adapter(&pod, "k");
        let before = pod.calls().len();
        let e = data
            .load(&FakePod::id(), &src("sql:seed.sql"))
            .expect_err("the write fails");
        assert_eq!((e.origin(), e.timed_out()), want, "{script}: {e:?}");
        let calls = pod.calls();
        let failed = calls[before..]
            .iter()
            .position(|c| c.script == script)
            .expect("the write ran");
        assert!(
            calls[before + failed + 1..]
                .iter()
                .all(|c| c.script != PREPARE && c.script != APPEND),
            "no second look at the file: {calls:?}"
        );
    }
}
