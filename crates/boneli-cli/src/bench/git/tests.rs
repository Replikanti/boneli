//! The round's git over in-memory roots.

use super::*;

use boneli_domain::CommitSha;

use crate::bench::tests::FRoots;
use crate::case_build::tests::{BASKET, CART, Subject, World};
use crate::log::tests::Lines;

fn sha(subject: &Subject) -> CommitSha {
    CommitSha::parse(subject.commit).expect("a sha")
}

fn repo(subject: &Subject) -> RepoUrl {
    RepoUrl::new(String::from(subject.repo))
}

fn any(_: &RepoUrl) -> Result<std::path::PathBuf, CaseRepoRule> {
    Ok(std::path::PathBuf::from("/resolved"))
}

/// Runs `test` on the git of a round over `CART` and `BASKET`.
fn on(test: impl FnOnce(&World, &FRoots, &RoundGit<'_>)) {
    let w = World::new(&[CART, BASKET]);
    let roots = FRoots::new(&w.f, &w.gits.git);
    let (log, _) = Lines::log();
    let git = RoundGit::new(&roots, &any, &log);
    test(&w, &roots, &git);
}

#[test]
fn a_round_pushes_nothing() {
    on(|w, _, git| {
        git.enter(&CART.id());
        let base = git.fetch_base(&repo(&CART), &sha(&CART)).expect("a fetch");
        let info = CommitInfo::new("a", "a@cases.test", "m").expect("an identity");
        let branch = BranchName::parse("boneli/x").expect("a branch");
        assert!(matches!(
            git.push(&base, &branch, &info),
            Err(GitError::Failed { .. })
        ));
        assert!(!w.f.calls.borrow().contains(&"git.push"));
    });
}

#[test]
fn a_fetch_outside_of_a_case_makes_no_root() {
    on(|_, roots, git| {
        assert!(git.fetch_base(&repo(&CART), &sha(&CART)).is_err());
        assert_eq!(roots.counts.opened.get(), 0);
    });
}

/// The next case removes the root of the one before it, and that case's
/// checkouts are unknown from then on.
#[test]
fn the_next_case_removes_the_root_before_it() {
    on(|_, roots, git| {
        git.enter(&CART.id());
        let first = git.fetch_base(&repo(&CART), &sha(&CART)).expect("a fetch");
        assert!(git.files(&first).is_ok());
        git.enter(&BASKET.id());
        assert_eq!(roots.counts.live.get(), 0);
        assert!(matches!(git.files(&first), Err(GitError::UnknownCheckout)));
        let second = git
            .fetch_base(&repo(&BASKET), &sha(&BASKET))
            .expect("a fetch");
        assert!(matches!(
            git.patch_between(&first, &second),
            Err(GitError::UnknownCheckout)
        ));
        git.finish();
        assert_eq!((roots.counts.live.get(), git.left()), (0, 0));
    });
}

/// A case that waits for its second try keeps its root and its checkouts;
/// checkouts of two cases do not mix; a second failure ends the wait.
#[test]
fn a_waiting_case_keeps_its_root() {
    on(|_, roots, git| {
        git.enter(&CART.id());
        let first = git.fetch_base(&repo(&CART), &sha(&CART)).expect("a fetch");
        git.unopened(FaultOrigin::Host);
        git.enter(&BASKET.id());
        let second = git
            .fetch_base(&repo(&BASKET), &sha(&BASKET))
            .expect("a fetch");
        assert_eq!(roots.counts.live.get(), 2);
        assert!(matches!(
            git.patch_between(&first, &second),
            Err(GitError::UnknownCheckout)
        ));
        git.enter(&CART.id());
        assert_eq!(roots.counts.live.get(), 1);
        assert!(git.files(&first).is_ok());
        git.unopened(FaultOrigin::Host);
        assert_eq!(roots.counts.live.get(), 0);
        assert!(git.files(&first).is_err());
    });
}

/// A case its own files keep from opening is not tried again.
#[test]
fn a_broken_case_does_not_wait() {
    on(|_, roots, git| {
        git.enter(&CART.id());
        git.fetch_base(&repo(&CART), &sha(&CART)).expect("a fetch");
        git.unopened(FaultOrigin::Workload);
        assert_eq!(roots.counts.live.get(), 0);
    });
}

/// A root that cannot be removed is counted and told once.
#[test]
fn a_root_that_stays_is_counted() {
    let w = World::new(&[CART]);
    let roots = FRoots::new(&w.f, &w.gits.git);
    let (log, lines) = Lines::log();
    let git = RoundGit::new(&roots, &any, &log);
    git.enter(&CART.id());
    git.fetch_base(&repo(&CART), &sha(&CART)).expect("a fetch");
    w.f.at.set(w.f.calls.borrow().len() + 1);
    git.finish();
    git.finish();
    assert_eq!(git.left(), 1);
    assert_eq!(lines.events(), ["run.cleanup_failed"]);
}
