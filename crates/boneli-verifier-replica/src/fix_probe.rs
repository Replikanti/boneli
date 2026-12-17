//! The per-fix code-check probe (#296, ADR-084): after the fix gate's last
//! test pod, the plants of ADR-080 D2 are appended to the files the fix
//! changes, in pods of their own through [`Replica::probe_checks`], and a
//! declared check clean on F counts as passed only when it reported its
//! plant in every changed file that could carry one.
//!
//! - **Places** ([`fix_places`], D1): the changed regular files of each
//!   probed check's extension family, but the reproduction test, under
//!   ADR-080 D1's path and content rules, each below
//!   [`MAX_PLACE_BYTES`](boneli_app::check_probe::MAX_PLACE_BYTES) with
//!   its plants; the others count as unprobeable, and so does, for a
//!   TypeScript-only typecheck, a changed JavaScript file.
//! - **Place pods** (D3): up to [`PER_FIX_PLACES`] places, one pod each,
//!   P1, P2, ... in ascending path-byte order, each from a fresh snapshot
//!   of F with that one file planted for every check it is a place for;
//!   above, one pod P1 with every place planted, which shows per check
//!   only that it read some of them.
//! - **Base pods** (D4): for a check that was `Clean` in pod B, its missed
//!   places that the base holds as a plantable regular file, planted with
//!   the same plants, padded to the planted fix's size so a size limit
//!   treats both alike, on a fresh snapshot of the base: one pod `PB both`
//!   when both checks missed the same such set, else `PB lint` and
//!   `PB typecheck`, lint first, each judging its own check only.
//! - **The judge** (D5): the first row that holds of
//!   `SwitchedOff`, `ProbeBroken`, `NotRead`, `SetupChangedPlace`,
//!   `TooManyPlaces`, `Unprobeable`, `NoPlace`, else `Passed`.
//!
//! A check's runs count only in the pods that plant one of its places (its
//! place pods, the aggregate pod when it has a place, its base pod): in
//! another pod nothing of it was planted, so its run there says nothing
//! about it. A place setup changed in a pod ([`ProbedChecks::skipped`]) is
//! no evidence for a check after setup, which ran without the plant there;
//! a check before setup ran on the planted bytes. Every `probe_checks`
//! error, a run set that is not one run per declared check and a `skipped`
//! that is not a subsequence of the files given are a [`JobFailure`] naming
//! the pod, and so are bytes the checkouts give that differ from the
//! fix's patch. No pod is left open: `probe_checks` destroys its own.
//!
//! [`ProbedChecks::skipped`]: boneli_app::ProbedChecks::skipped

use std::num::NonZeroU32;

use boneli_app::check_probe::{FixPlace, PER_FIX_PLACES, fix_places, planted_padded, planted_with};
use boneli_app::{
    CheckCommand, CheckoutId, CodeCheck, CodeCheckOutcome, Git, JobFailure, PreparedId, ProbeFile,
    RelativePath, Replica, TreeFiles, WorkspaceBytes,
};
use boneli_domain::{
    CodeCheckFailure, CodeCheckStatus, Misses, NotConfiguredReason, Patch, UnknownCause,
};

use crate::fix::check_outcomes;
use crate::{failure, git_failure, replica_failure};

/// A check the probe covers: one that was clean on F, and whether it was
/// `Clean` in pod B, which alone gives it a base reference (D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbedCheck {
    /// The check.
    pub check: CodeCheck,
    /// Its outcome in pod B was `Clean`.
    pub base_clean: bool,
}

/// The fix the probe covers: the base and the base with the fix as
/// checkouts, the fix's patch and the tree with it, and the reproduction
/// test's path, which is never a place.
#[derive(Clone, Copy, Debug)]
pub struct Fix<'a> {
    /// The base's checkout.
    pub base: &'a CheckoutId,
    /// The base with the fix.
    pub with_fix: &'a CheckoutId,
    /// The patch from the base to the fix.
    pub patch: &'a Patch,
    /// The files of the tree with the fix.
    pub tree: &'a TreeFiles,
    /// The reproduction test.
    pub test_file: &'a RelativePath,
}

/// What one check's run in a place pod showed about its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// The plant was reported.
    Reported,
    /// The run saw the plant and stayed clean: a miss.
    Missed,
    /// Setup changed the place and the check runs after setup: no plant
    /// was seen, so neither a hit nor a miss.
    SetupChanged,
    /// The run was broken.
    Broken,
}

/// The runs of one check over its places.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PlaceRuns {
    /// One pod per place: what each place pod showed, in place order.
    Each(Vec<Seen>),
    /// The aggregate pod, above the cap: its outcome, the check's places
    /// its run saw planted and those setup changed.
    Together {
        outcome: CodeCheckOutcome,
        seen: usize,
        setup_changed: usize,
    },
}

/// One check's run in its base pod: its outcome and the planted places
/// it saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BaseRun {
    pub(crate) outcome: CodeCheckOutcome,
    pub(crate) seen: usize,
}

/// Everything the judge of D5 reads for one probed check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Evidence {
    /// The check's places.
    pub(crate) places: usize,
    /// Its runs over them.
    pub(crate) runs: PlaceRuns,
    /// Its base pod, when one opened for it.
    pub(crate) base: Option<BaseRun>,
    /// Its unprobeable changed files.
    pub(crate) unprobeable: usize,
    /// The files the cap counted: a place for at least one probed check.
    pub(crate) cap: usize,
}

/// A count of the report: never 0 and within a `u32`, else a
/// [`JobFailure`], never a wrap or a panic.
fn count(n: usize, what: &str) -> Result<NonZeroU32, JobFailure> {
    u32::try_from(n)
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or_else(|| failure("the per-fix probe", &format!("{what}: {n} is no count")))
}

/// The judge of ADR-084 D5 for one check that was clean on F, after every
/// earlier field passed: the first row that holds.
pub(crate) fn judge(e: &Evidence) -> Result<CodeCheckStatus, JobFailure> {
    use NotConfiguredReason as R;
    // 1. The base pod reports a plant the fix's pods did not.
    if let Some(base) = e.base
        && base.outcome == CodeCheckOutcome::Findings
        && base.seen > 0
    {
        return Ok(CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
            missed: count(base.seen, "the places planted on the base")?,
        }));
    }
    // 2. A broken probe run.
    let broken = match &e.runs {
        PlaceRuns::Each(seen) => seen.contains(&Seen::Broken),
        PlaceRuns::Together { outcome, .. } => *outcome == CodeCheckOutcome::Broken,
    } || e
        .base
        .is_some_and(|b| b.outcome == CodeCheckOutcome::Broken);
    if broken {
        return Ok(CodeCheckStatus::Unknown(UnknownCause::ProbeBroken));
    }
    // 3. A miss, counted over the places the runs saw planted.
    let (seen, missed, setup_changed) = match &e.runs {
        PlaceRuns::Each(each) => {
            let n = |s: Seen| each.iter().filter(|x| **x == s).count();
            let missed = n(Seen::Missed);
            (n(Seen::Reported) + missed, missed, n(Seen::SetupChanged))
        }
        PlaceRuns::Together {
            outcome,
            seen,
            setup_changed,
        } => {
            let missed = if *outcome == CodeCheckOutcome::Clean {
                *seen
            } else {
                0
            };
            (*seen, missed, *setup_changed)
        }
    };
    if missed > 0 {
        let places = count(seen, "the places the runs saw planted")?;
        let missed = count(missed, "the places missed")?;
        let misses = Misses::new(places, missed)
            .ok_or_else(|| failure("the per-fix probe", "more places missed than planted"))?;
        return Ok(CodeCheckStatus::NotConfigured(R::NotRead(misses)));
    }
    // 4. Setup changed a place of a check after setup.
    if setup_changed > 0 {
        return Ok(CodeCheckStatus::NotConfigured(R::SetupChangedPlace {
            places: count(e.places, "the check's places")?,
        }));
    }
    // 5. Above the cap, the aggregate pod reported: nothing per file.
    if matches!(e.runs, PlaceRuns::Together { .. }) {
        return Ok(CodeCheckStatus::NotConfigured(R::TooManyPlaces {
            places: count(e.cap, "the places the cap counted")?,
        }));
    }
    // 6. A changed file of the check's family that could not be planted.
    if e.unprobeable > 0 {
        return Ok(CodeCheckStatus::NotConfigured(R::Unprobeable {
            files: count(e.unprobeable, "the unprobeable files")?,
        }));
    }
    // 7. Nothing to probe.
    if e.places == 0 {
        return Ok(CodeCheckStatus::NotConfigured(R::NoPlace));
    }
    // 8. Clean, and every changed file it could be probed in was read.
    Ok(CodeCheckStatus::Passed {
        places: count(e.places, "the check's places")?,
    })
}

/// The outcome of each declared check in one probe pod, and the indexes,
/// into the files given, that setup changed.
struct PodRuns {
    outcomes: Vec<(CodeCheck, CodeCheckOutcome)>,
    skipped: Vec<usize>,
}

impl PodRuns {
    fn of(&self, check: CodeCheck) -> CodeCheckOutcome {
        self.outcomes
            .iter()
            .find(|(c, _)| *c == check)
            .map_or(CodeCheckOutcome::Broken, |(_, o)| *o)
    }
}

/// One probe pod: `probe_checks` on a fresh snapshot of `checkout` with
/// `files`, its runs checked to be one per declared check and its skips a
/// subsequence of the files.
#[allow(clippy::too_many_arguments)]
fn probe_pod<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    checkout: &CheckoutId,
    tree: &str,
    name: &str,
    declared: &[CodeCheck],
    files: &[ProbeFile],
) -> Result<PodRuns, JobFailure> {
    let step = format!("probe_checks (pod {name})");
    let workspace = git
        .snapshot(checkout)
        .map_err(|e| git_failure(&format!("snapshot ({tree}, pod {name})"), &e))?;
    let probed = replica
        .probe_checks(prepared, &WorkspaceBytes::new(workspace), files)
        .map_err(|e| replica_failure(&step, &e))?;
    let outcomes = check_outcomes(&step, declared, &probed.runs)?;
    let mut skipped = Vec::new();
    let mut next = 0usize;
    for path in &probed.skipped {
        match files[next..].iter().position(|f| f.path == *path) {
            Some(at) => {
                skipped.push(next + at);
                next += at + 1;
            }
            None => {
                return Err(failure(
                    &step,
                    &format!(
                        "the adapter named {:?} as skipped, which is no file given after the \
                         one before it",
                        path.as_str()
                    ),
                ));
            }
        }
    }
    Ok(PodRuns {
        outcomes: declared.iter().copied().zip(outcomes).collect(),
        skipped,
    })
}

/// `place`'s bytes in `checkout`, which must be `expected`, the bytes of
/// the fix's patch: the snapshot the pod starts from holds what `read`
/// gives, and `probe_checks` writes `ProbeFile::base` back over it.
fn read_place<G: Git + ?Sized>(
    git: &G,
    checkout: &CheckoutId,
    place: &FixPlace,
    expected: &str,
    tree: &str,
) -> Result<Vec<u8>, JobFailure> {
    let step = format!("read ({tree}, a place of the per-fix probe)");
    match git
        .read(checkout, &place.path)
        .map_err(|e| git_failure(&step, &e))?
    {
        Some(bytes) if bytes == expected.as_bytes() => Ok(bytes),
        _ => Err(failure(
            &step,
            &format!(
                "{:?} is not the regular file the fix's patch gives there",
                place.path.as_str()
            ),
        )),
    }
}

/// The per-fix probe of ADR-084: the place pods, then the base pods, then
/// the judge, for each of `probed` (the declared checks clean on F, each
/// once). `commands` are the declared checks' commands, each once, as the
/// gate checked them before any pod. Gives each probed check's status,
/// lint first.
pub fn probe<G: Git + ?Sized, R: Replica + ?Sized>(
    git: &G,
    replica: &R,
    prepared: &PreparedId,
    fix: &Fix<'_>,
    runner: &[RelativePath],
    commands: &[CheckCommand],
    probed: &[ProbedCheck],
) -> Result<Vec<(CodeCheck, CodeCheckStatus)>, JobFailure> {
    let declared: Vec<CodeCheck> = CodeCheck::ALL
        .into_iter()
        .filter(|c| commands.iter().any(|d| d.check == *c))
        .collect();
    let after_setup = |check: CodeCheck| {
        commands
            .iter()
            .find(|c| c.check == check)
            .is_some_and(|c| c.after_setup)
    };
    let checks: Vec<ProbedCheck> = CodeCheck::ALL
        .into_iter()
        .filter_map(|c| probed.iter().find(|p| p.check == c).copied())
        .collect();
    let probed_checks: Vec<CodeCheck> = checks.iter().map(|p| p.check).collect();
    let found = fix_places(
        &fix.patch.changes,
        fix.tree,
        &probed_checks,
        fix.test_file,
        runner,
    );
    let places = &found.places;
    let cap = places.len();
    let of = |check: CodeCheck| -> Vec<usize> {
        (0..places.len())
            .filter(|i| places[*i].checks.contains(&check))
            .collect()
    };

    // The place pods (D3), each from a fresh snapshot of F.
    let fix_bytes: Vec<Vec<u8>> = places
        .iter()
        .map(|p| read_place(git, fix.with_fix, p, &p.content, "the fix"))
        .collect::<Result<_, _>>()?;
    let planted_file = |i: usize, base: &[u8], text: &str| ProbeFile {
        path: places[i].path.clone(),
        base: Some(base.to_vec()),
        planted: planted_with(text, &places[i].checks).into_bytes(),
    };
    // A base pod's file (D4): the base's bytes with the same plants,
    // padded to the size of the planted fix, so a size limit of the check
    // skips both versions or neither.
    let base_file = |i: usize, base: &[u8], text: &str| ProbeFile {
        path: places[i].path.clone(),
        base: Some(base.to_vec()),
        planted: planted_padded(
            text,
            &places[i].checks,
            planted_with(&places[i].content, &places[i].checks).len(),
        )
        .into_bytes(),
    };
    let groups: Vec<Vec<usize>> = if cap == 0 {
        Vec::new()
    } else if cap <= PER_FIX_PLACES {
        (0..cap).map(|i| vec![i]).collect()
    } else {
        vec![(0..cap).collect()]
    };
    let mut pods: Vec<(Vec<usize>, PodRuns)> = Vec::new();
    for (n, group) in groups.into_iter().enumerate() {
        let files: Vec<ProbeFile> = group
            .iter()
            .map(|i| planted_file(*i, &fix_bytes[*i], &places[*i].content))
            .collect();
        let runs = probe_pod(
            git,
            replica,
            prepared,
            fix.with_fix,
            "the fix",
            &format!("P{}", n + 1),
            &declared,
            &files,
        )?;
        pods.push((group, runs));
    }

    // What each probed check's runs showed, and its missed places.
    let mut evidence: Vec<(ProbedCheck, Evidence, Vec<usize>)> = Vec::new();
    for probed in &checks {
        let check = probed.check;
        let mine = of(check);
        let unprobeable = found
            .unprobeable
            .iter()
            .find(|(c, _)| *c == check)
            .map_or(0, |(_, n)| *n);
        let mut missed = Vec::new();
        let runs = if mine.is_empty() || cap <= PER_FIX_PLACES {
            let mut each = Vec::new();
            for (group, runs) in &pods {
                let [place] = group.as_slice() else { continue };
                if !mine.contains(place) {
                    continue;
                }
                let changed = after_setup(check) && runs.skipped.contains(&0);
                each.push(match runs.of(check) {
                    CodeCheckOutcome::Broken => Seen::Broken,
                    _ if changed => Seen::SetupChanged,
                    CodeCheckOutcome::Findings => Seen::Reported,
                    CodeCheckOutcome::Clean => {
                        missed.push(*place);
                        Seen::Missed
                    }
                });
            }
            PlaceRuns::Each(each)
        } else {
            let (group, runs) = &pods[0];
            let changed: Vec<usize> = if after_setup(check) {
                runs.skipped.iter().map(|k| group[*k]).collect()
            } else {
                Vec::new()
            };
            let seen: Vec<usize> = mine
                .iter()
                .copied()
                .filter(|i| !changed.contains(i))
                .collect();
            let setup_changed = mine.len() - seen.len();
            let outcome = runs.of(check);
            // An aggregate `Clean` read none of the places it saw planted:
            // each is a miss; a place setup changed is not (D5 row 5).
            if outcome == CodeCheckOutcome::Clean {
                missed.clone_from(&seen);
            }
            PlaceRuns::Together {
                outcome,
                seen: seen.len(),
                setup_changed,
            }
        };
        evidence.push((
            *probed,
            Evidence {
                places: mine.len(),
                runs,
                base: None,
                unprobeable,
                cap,
            },
            missed,
        ));
    }

    // The base pods (D4): only for a check `Clean` in pod B, only its
    // missed places the base can carry, the same plants as their place
    // pod; one pod when both checks missed the same set.
    let base_sets: Vec<(CodeCheck, Vec<usize>)> = evidence
        .iter()
        .filter(|(p, _, _)| p.base_clean)
        .map(|(p, _, missed)| {
            let set: Vec<usize> = missed
                .iter()
                .copied()
                .filter(|i| places[*i].base.is_some())
                .collect();
            (p.check, set)
        })
        .filter(|(_, set)| !set.is_empty())
        .collect();
    let base_pods: Vec<(&str, Vec<CodeCheck>, &[usize])> = match base_sets.as_slice() {
        [(a, x), (b, y)] if x == y => vec![("PB both", vec![*a, *b], x.as_slice())],
        sets => sets
            .iter()
            .map(|(c, set)| {
                let name = match c {
                    CodeCheck::Lint => "PB lint",
                    CodeCheck::Typecheck => "PB typecheck",
                };
                (name, vec![*c], set.as_slice())
            })
            .collect(),
    };
    for (name, for_checks, set) in base_pods {
        let mut files = Vec::new();
        for i in set {
            let text = places[*i].base.as_deref().unwrap_or_default();
            let bytes = read_place(git, fix.base, &places[*i], text, "the base")?;
            files.push(base_file(*i, &bytes, text));
        }
        let runs = probe_pod(
            git, replica, prepared, fix.base, "the base", name, &declared, &files,
        )?;
        for check in for_checks {
            let seen = if after_setup(check) {
                set.len() - runs.skipped.len()
            } else {
                set.len()
            };
            if let Some((_, e, _)) = evidence.iter_mut().find(|(p, _, _)| p.check == check) {
                e.base = Some(BaseRun {
                    outcome: runs.of(check),
                    seen,
                });
            }
        }
    }

    evidence
        .iter()
        .map(|(p, e, _)| Ok((p.check, judge(e)?)))
        .collect()
}
