//! The adapter on the fake pod: the contract suite, the flows and their
//! failures (ADR-048, D7).

use std::cell::Cell;
use std::sync::{Arc, Barrier};

use boneli_app::contract;
use boneli_app::{
    DataError, DataSnapshot, DatabaseCopy, ExitStatus, SandboxError, SnapshotId, SnapshotSource,
};
use boneli_domain::RunId;

use crate::adapter::PostgresData;
use crate::config::tests::config;
use crate::fake::{Call, FakePod, Outcome};
use crate::transport::{
    APPEND, CHUNK_BYTES, PREPARE, PSQL, REMOVE, RESTORE_DUMP, RESTORE_SQL, SCRIPTS,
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
        Err(DataError::Failed { detail }) => detail,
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
            .with_version(b"120017\n")
            .with_database("seeded", &[]),
    );
    let data = adapter(&pod, "k");
    let d = detail(data.load(&FakePod::id(), &src("database:seeded")));
    assert!(
        d.starts_with("version: exit code 0; the server is version 120017"),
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
            for h in hostile {
                if h != "'" && h != "\"" {
                    assert!(!arg.contains(h), "{h:?} in {arg:?}");
                }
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
    let d = detail(data.load(&FakePod::id(), &src("sql:seed.sql")));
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
        },
    ));
    let data = adapter(&pod, "k");
    let d = detail(data.load(&FakePod::id(), &src("sql:missing.sql")));
    assert!(
        d.contains("copy_out of \"missing.sql\": the workspace has no file at this path"),
        "{d}"
    );
    let d = detail(data.load(&FakePod::id(), &src("sql:link.sql")));
    assert!(d.contains("a symlink at link.sql"), "{d}");
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
    pod.fail(
        |c| c.script == PREPARE,
        Outcome::Error(SandboxError::Failed {
            detail: String::from("the pod failed: a service ended"),
        }),
        1,
    );
    let data = adapter(&pod, "k");
    let d = detail(data.load(&FakePod::id(), &src("sql:seed.sql")));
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
            ExitStatus::Code(3),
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
        Outcome::Status(ExitStatus::Code(3), b"ERROR: out of shared memory".to_vec()),
        1,
    );
    let d = detail(data.copy(&snapshot, &run("bug-1")));
    assert!(
        d.starts_with("copy: timed out after 1000 ms;")
            && d.contains("the database k_c2 may remain: cleanup: exit code 3")
            && d.contains("out of shared memory"),
        "{d}"
    );
}

/// Every `CREATE`, `ALTER` and `DROP DATABASE` runs after the server's own
/// bound in the same session, named after its database so a cleanup can
/// end it; a `PGAPPNAME` of the configuration does not replace that name.
#[test]
fn ddl_runs_under_the_server_timeout() {
    let pod = Arc::new(FakePod::new().with_file("seed.sql", &seed(&["a"])));
    let mut c = config();
    c.prefix = String::from("k");
    c.environment
        .push((String::from("PGAPPNAME"), String::from("operator")));
    let data = PostgresData::new(Arc::clone(&pod), c).expect("config");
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
                assert_eq!(
                    call.statements(),
                    ["SET statement_timeout = 500", last],
                    "{call:?}"
                );
                assert_eq!(
                    call.application(),
                    [format!("boneli-data {name}").as_str()],
                    "{call:?}"
                );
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
