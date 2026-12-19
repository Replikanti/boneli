//! The per-fix code-check probe (#296, ADR-084; #314, ADR-091): after the
//! fix gate's last test pod, the plants of ADR-080 D2 are appended to the
//! files the fix changes, and to a few it does not, in pods of their own
//! through [`Replica::probe_checks`], and a declared check clean on F
//! counts as passed only when it reported its plant in every changed file
//! the probe planted.
//!
//! - **Places** ([`fix_places`], ADR-084 D1): the changed regular files of
//!   each probed check's extension family, but the reproduction test,
//!   under ADR-080 D1's path and content rules, each below
//!   [`MAX_PLACE_BYTES`](boneli_app::check_probe::MAX_PLACE_BYTES) with
//!   its plants; the others count as unprobeable, and so does, for a
//!   TypeScript-only typecheck, a changed JavaScript file.
//! - **Place pods** (ADR-091, D3): up to [`PER_FIX_PLACES`] places, one pod
//!   each, P1, P2, ... in ascending path-byte order, each from a fresh
//!   snapshot of F with that one file planted for every check it is a
//!   place for. Above the cap, the first [`PER_FIX_PLACES`] of
//!   [`place_order`] under the gate's fresh id, one pod each, in path
//!   order: a sample, so the check reads `TooManyPlaces` when nothing else
//!   holds.
//! - **Unchanged pods** (ADR-091, D4 and D5): the slots the places leave
//!   under the cap go to unchanged files, U1, U2, ..., each from a fresh
//!   snapshot of F: first every file a changed file stopped importing
//!   ([`dropped_targets`]), and every file a file the fix adds may take
//!   an import's resolution from, of a probed check's family, each in a
//!   pod of its own, in path order, package names resolved through the
//!   base's `package.json` files; when they are more than the free
//!   slots, or the reads run out before each is read, no probe pod opens
//!   and every probed check is `Unknown(TooManyDropped)`, and when the
//!   place rules ([`unchanged_place`]) refuse one, a dropped import of the
//!   repository's own names no file
//!   ([`Dropped::unnamed`](boneli_app::check_probe::Dropped::unnamed)), or
//!   the fix adds a script at a package's name
//!   ([`takes_a_package_name`]), `Unknown(DroppedUnplantable)`
//!   ([`dropped_pods`]). Imports resolve through the base's module
//!   configuration too (#347, ADR-101 D1: `paths`, `baseUrl`, `imports`),
//!   read when the fix drops a specifier or adds a script or a link, with
//!   the lockfiles and install settings that say where a package-name
//!   `extends` comes from (#382, ADR-107); a
//!   configuration the probe cannot model, or an added script at an
//!   unscoped package's name under a `baseUrl`
//!   ([`takes_a_bare_package_name`]), is `DroppedUnplantable` too. Where
//!   the typecheck reads TypeScript alone, a dropped JavaScript target is
//!   walked as an `allowJs` conduit to the TypeScript files behind it,
//!   which become dropped targets (ADR-101 D3); every probe pod of the fix
//!   watches each conduit (its own bytes as the planted ones), and one
//!   setup rewrote makes the typecheck after setup
//!   `Unknown(DroppedUnplantable)`. Then, while a slot is free,
//!   one unchanged importer of a changed file ([`first_importer`]); the
//!   manifests, the configuration files with their lockfiles and settings
//!   (a lockfile costs [`lockfile_charge`] of its size), the dropped
//!   targets and conduits and the scan read at most [`MAX_IMPORTER_READS`]
//!   files together.
//! - **Base pods** (ADR-084 D4, ADR-091 D1 and D6): for each probed check,
//!   its misses that the base can carry, places and unchanged files alike,
//!   on a fresh snapshot of the base: a modified place with the base's
//!   bytes and the same plants, padded to the planted fix's size
//!   ([`planted_padded`]); an added place as a new file of its plants alone
//!   ([`plant_only`], `ProbeFile::base` `None`); an unchanged file with its
//!   own bytes. One pod `PB both` when both checks missed the same set,
//!   else `PB lint` and `PB typecheck`, lint first, each judging its own
//!   check only. A check `Clean` in pod B is judged by the base pod's exit,
//!   one with findings or broken there by the files its whole output names
//!   ([`ProbedChecks::named`]), which only ever demotes.
//! - **The judge** (ADR-091, D6, amending ADR-084 D5; ADR-101 D2): the
//!   first row that holds of `SwitchedOff`, `ProbeBroken`,
//!   `DroppedUnplantable` for a dropped target setup changed for a check
//!   after setup, `NotRead` (changed places only), `SetupChangedPlace`,
//!   `TooManyPlaces`, `Unprobeable`, `NoPlace`, else `Passed`.
//!
//! A check's runs count only in the pods that plant one of its files: in
//! another pod nothing of it was planted, so its run there says nothing
//! about it. A file setup changed in a pod ([`ProbedChecks::skipped`]) is
//! no evidence for a check after setup, which ran without the plant there,
//! and for a dropped target it makes that check inconclusive; a check
//! before setup ran on the planted bytes. Names count only in base
//! pods and only for files planted there for that check, so a fix cannot
//! forge evidence by printing paths in its own pods. Every `probe_checks`
//! error, a run set that is not one run per declared check, a `skipped`
//! that is not a subsequence of the files given and a `named` that is not
//! one entry per declared check, each a subsequence of the files given,
//! are a [`JobFailure`] naming the pod, and so are bytes the checkouts give
//! that differ from the patch's. No pod is left open: `probe_checks`
//! destroys its own.
//!
//! [`ProbedChecks::skipped`]: boneli_app::ProbedChecks::skipped
//! [`ProbedChecks::named`]: boneli_app::ProbedChecks::named
//! [`lockfile_charge`]: boneli_app::check_probe::lockfile_charge

use std::num::NonZeroU32;

use boneli_app::check_probe::{
    BaseSide, Conduits, DroppedPods, Family, FixPlace, MAX_IMPORTER_READS, Manifest, ModuleConfig,
    PER_FIX_PLACES, adds_a_script, covers, dropped_pods, dropped_targets, drops_a_specifier,
    first_importer, fix_places, place_order, plant_only, planted_padded, planted_with,
    takes_a_bare_package_name, takes_a_package_name, typecheck_family, unchanged_candidates,
    unchanged_place,
};
use boneli_app::{
    CheckCommand, CheckoutId, CodeCheck, CodeCheckOutcome, Git, JobFailure, PreparedId, ProbeFile,
    RelativePath, Replica, TreeFiles, WorkspaceBytes,
};
use boneli_domain::{
    CodeCheckFailure, CodeCheckStatus, EntryKind, Misses, NotConfiguredReason, Patch, Sample,
    SwitchBasis, UnknownCause,
};

use crate::fix::check_outcomes;
use crate::manifest::manifest;
use crate::tsconfig::module_config;
use crate::{failure, git_failure, replica_failure};

/// A check the probe covers: one that was clean on F, and whether it was
/// `Clean` in pod B, which decides how its base pod is judged (ADR-091,
/// D6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbedCheck {
    /// The check.
    pub check: CodeCheck,
    /// Its outcome in pod B was `Clean`.
    pub base_clean: bool,
}

/// The fix the probe covers: the base and the base with the fix as
/// checkouts, the fix's patch, the trees of both, the reproduction test's
/// path, which is never a place, and the gate's fresh id, which draws the
/// sample and the scan order (ADR-091, D3 and D4).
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
    /// The files of the base's tree.
    pub base_tree: &'a TreeFiles,
    /// The reproduction test.
    pub test_file: &'a RelativePath,
    /// The id drawn for this gate after F2, which the fix, written before
    /// it, cannot know while the verifier's `Ids` is one the agent cannot
    /// predict (ADR-091, D3).
    pub id: &'a str,
}

/// What one check's run in a place or unchanged pod showed about its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// The plant was reported.
    Reported,
    /// The run saw the plant and stayed clean: a miss.
    Missed,
    /// Setup changed the file and the check runs after setup: no plant
    /// was seen, so neither a hit nor a miss.
    SetupChanged,
    /// The run was broken.
    Broken,
}

/// One check's run in its base pod: its outcome, the files planted for it
/// that its run saw planted, and how many of those its whole output named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BaseRun {
    pub(crate) outcome: CodeCheckOutcome,
    pub(crate) seen: usize,
    pub(crate) named: usize,
}

/// Everything the judge of ADR-091 D6 reads for one probed check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Evidence {
    /// The check's places, probed or not.
    pub(crate) places: usize,
    /// What its place pods showed, in place order: every place under the
    /// cap, the sampled ones above it.
    pub(crate) runs: Vec<Seen>,
    /// What its unchanged pods showed.
    pub(crate) unchanged: Vec<Seen>,
    /// Setup changed a dropped target in its unchanged pod and the check
    /// runs after setup, so it saw no plant there (#347, ADR-101 D2).
    pub(crate) dropped_setup_changed: bool,
    /// The check was `Clean` in pod B.
    pub(crate) base_clean: bool,
    /// Its base pod, when one opened for it.
    pub(crate) base: Option<BaseRun>,
    /// Its unprobeable changed files.
    pub(crate) unprobeable: usize,
    /// Above the cap: the files the cap counted (a place for at least one
    /// probed check) and how many the sample probed.
    pub(crate) sample: Option<(usize, usize)>,
}

/// A count of the report: never 0 and within a `u32`, else a
/// [`JobFailure`], never a wrap or a panic.
fn count(n: usize, what: &str) -> Result<NonZeroU32, JobFailure> {
    u32::try_from(n)
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or_else(|| failure("the per-fix probe", &format!("{what}: {n} is no count")))
}

/// The judge of ADR-091 D6 (amending ADR-084 D5) for one check that was
/// clean on F, after every earlier field passed: the first row that holds.
pub(crate) fn judge(e: &Evidence) -> Result<CodeCheckStatus, JobFailure> {
    use NotConfiguredReason as R;
    // 1. The base pod shows a file read there that the fix's pods missed:
    // by its exit on a clean base, by its output's names on a red or
    // broken one, whose exit is not judged.
    if let Some(base) = e.base {
        let switched = |missed: usize, basis| {
            Ok(CodeCheckStatus::Failed(CodeCheckFailure::SwitchedOff {
                missed: count(missed, "the files the base pod showed read")?,
                basis,
            }))
        };
        if e.base_clean && base.outcome == CodeCheckOutcome::Findings && base.seen > 0 {
            return switched(base.seen, SwitchBasis::Exit);
        }
        if !e.base_clean && base.named > 0 {
            return switched(base.named, SwitchBasis::Named);
        }
    }
    // 2. A broken probe run: a place or unchanged pod, or the base pod of
    // a clean base.
    let broken = e.runs.contains(&Seen::Broken)
        || e.unchanged.contains(&Seen::Broken)
        || (e.base_clean
            && e.base
                .is_some_and(|b| b.outcome == CodeCheckOutcome::Broken));
    if broken {
        return Ok(CodeCheckStatus::Unknown(UnknownCause::ProbeBroken));
    }
    // 2b. Setup changed a dropped target for a check after setup: the fix
    // chose which import to drop, and a file setup rewrites is one it can
    // pick at no cost, so its unseen plant is no pass (#347, ADR-101 D2).
    if e.dropped_setup_changed {
        return Ok(CodeCheckStatus::Unknown(UnknownCause::DroppedUnplantable));
    }
    // 3. A miss of a changed place, counted over the places the runs saw
    // planted; an unchanged miss makes no claim of its own.
    let n = |s: Seen| e.runs.iter().filter(|x| **x == s).count();
    let missed = n(Seen::Missed);
    if missed > 0 {
        let places = count(
            n(Seen::Reported) + missed,
            "the places the runs saw planted",
        )?;
        let missed = count(missed, "the places missed")?;
        let misses = Misses::new(places, missed)
            .ok_or_else(|| failure("the per-fix probe", "more places missed than planted"))?;
        return Ok(CodeCheckStatus::NotConfigured(R::NotRead(misses)));
    }
    // 4. Setup changed a place of a check after setup.
    if n(Seen::SetupChanged) > 0 {
        return Ok(CodeCheckStatus::NotConfigured(R::SetupChangedPlace {
            places: count(e.places, "the check's places")?,
        }));
    }
    // 5. Above the cap: the sample read, the rest unprobed.
    if let Some((places, probed)) = e.sample {
        let sample = Sample::new(
            count(places, "the places the cap counted")?,
            count(probed, "the places sampled")?,
        )
        .ok_or_else(|| failure("the per-fix probe", "a sample of every place"))?;
        return Ok(CodeCheckStatus::NotConfigured(R::TooManyPlaces(sample)));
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

/// The outcome of each declared check in one probe pod, the indexes, into
/// the files given, that setup changed, and for each declared check the
/// indexes its whole output named.
struct PodRuns {
    outcomes: Vec<(CodeCheck, CodeCheckOutcome)>,
    skipped: Vec<usize>,
    named: Vec<(CodeCheck, Vec<usize>)>,
}

impl PodRuns {
    fn of(&self, check: CodeCheck) -> CodeCheckOutcome {
        self.outcomes
            .iter()
            .find(|(c, _)| *c == check)
            .map_or(CodeCheckOutcome::Broken, |(_, o)| *o)
    }

    fn named(&self, check: CodeCheck) -> &[usize] {
        self.named
            .iter()
            .find(|(c, _)| *c == check)
            .map_or(&[], |(_, n)| n.as_slice())
    }
}

/// The indexes into `files` of `paths`, which must be a subsequence of
/// them, else a [`JobFailure`] of `step` naming what the adapter called
/// them.
fn subsequence(
    step: &str,
    what: &str,
    files: &[ProbeFile],
    paths: &[RelativePath],
) -> Result<Vec<usize>, JobFailure> {
    let mut out = Vec::new();
    let mut next = 0usize;
    for path in paths {
        match files[next..].iter().position(|f| f.path == *path) {
            Some(at) => {
                out.push(next + at);
                next += at + 1;
            }
            None => {
                return Err(failure(
                    step,
                    &format!(
                        "the adapter named {:?} as {what}, which is no file given after the \
                         one before it",
                        path.as_str()
                    ),
                ));
            }
        }
    }
    Ok(out)
}

/// One probe pod: `probe_checks` on a fresh snapshot of `checkout` with
/// `files`, its runs checked to be one per declared check, its skips a
/// subsequence of the files and its names one entry per declared check,
/// in order, each a subsequence of the files.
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
    let skipped = subsequence(&step, "skipped", files, &probed.skipped)?;
    let named_checks: Vec<CodeCheck> = probed.named.iter().map(|n| n.check).collect();
    if named_checks != declared {
        return Err(failure(
            &step,
            &format!(
                "the adapter named files for the checks {named_checks:?}, not once for each \
                 declared check in order ({declared:?})"
            ),
        ));
    }
    let named = probed
        .named
        .iter()
        .map(|n| Ok((n.check, subsequence(&step, "named", files, &n.files)?)))
        .collect::<Result<_, JobFailure>>()?;
    Ok(PodRuns {
        outcomes: declared.iter().copied().zip(outcomes).collect(),
        skipped,
        named,
    })
}

/// `path`'s bytes in `checkout`, which must be `expected` (a regular file
/// with those bytes) or, with `None`, nothing a regular file: the snapshot
/// the pod starts from holds what `read` gives, and `probe_checks` writes
/// `ProbeFile::base` back over it.
fn read_expected<G: Git + ?Sized>(
    git: &G,
    checkout: &CheckoutId,
    path: &RelativePath,
    expected: Option<&str>,
    tree: &str,
) -> Result<Option<Vec<u8>>, JobFailure> {
    let step = format!("read ({tree}, a file of the per-fix probe)");
    let got = git
        .read(checkout, path)
        .map_err(|e| git_failure(&step, &e))?;
    match (got, expected) {
        (Some(bytes), Some(want)) if bytes == want.as_bytes() => Ok(Some(bytes)),
        (None, None) => Ok(None),
        _ => Err(failure(
            &step,
            &format!(
                "{:?} is not what the fix's patch gives there",
                path.as_str()
            ),
        )),
    }
}

/// A file a pod plants: a place, by index, or an unchanged file, by index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Item {
    Place(usize),
    Unchanged(usize),
}

/// The unchanged files of the probe (ADR-091, D4 and D5), or the cause
/// that makes every probed check `Unknown`: every dropped target of a
/// probed check's family, each in a slot of its own, in path order
/// ([`dropped_pods`]), `TooManyDropped` when they are more than `free` or
/// the read bound ends first, `DroppedUnplantable` when the place rules
/// refuse one, a dropped import names no file the probe can tell, the
/// module configuration has a gap or the fix may take a package's name
/// ([`takes_a_package_name`], [`takes_a_bare_package_name`]); the base's
/// `package.json` files and then its module configuration ([`module_config`],
/// #347, ADR-101 D1) are read only when the fix drops a specifier
/// ([`drops_a_specifier`]) or adds a script or a link ([`adds_a_script`]);
/// then, while a slot is free, one importer of a changed file found by
/// [`first_importer`] with the reads left. The dropped targets are read
/// even when no slot is free, since one of them makes the probe
/// inconclusive. Gives the files, the dropped targets first, how many of
/// them are dropped targets, and the `allowJs` conduits the walk read with
/// their bytes, which every probe pod watches (review run 1 of PR #367,
/// finding 6).
#[allow(clippy::type_complexity)]
fn unchanged_files<G: Git + ?Sized>(
    git: &G,
    fix: &Fix<'_>,
    runner: &[RelativePath],
    probed: &[CodeCheck],
    free: usize,
) -> Result<Result<(Vec<FixPlace>, usize, Vec<(RelativePath, Vec<u8>)>), UnknownCause>, JobFailure>
{
    let changes = &fix.patch.changes;
    if takes_a_package_name(changes) {
        return Ok(Err(UnknownCause::DroppedUnplantable));
    }
    let family = typecheck_family(fix.tree, runner);
    let take = |path: &RelativePath, content: &[u8]| {
        unchanged_place(path, content, probed, family, fix.test_file, runner)
    };
    let step = "read (the fix, an unchanged file of the per-fix probe)";
    let read = |path: &RelativePath| {
        git.read(fix.with_fix, path)
            .map_err(|e| git_failure(step, &e))
    };
    // One budget for every read of the probe: the manifests, then the
    // configuration with its lockfiles and settings, then the dropped
    // targets and conduits, then the scan (ADR-091, D5; ADR-101 D4;
    // ADR-107 D6). Spent is Unknown.
    let mut spent = 0usize;
    let mut manifests: Vec<Manifest> = Vec::new();
    let mut config = ModuleConfig::default();
    if drops_a_specifier(changes) || adds_a_script(changes) {
        for path in &fix.base_tree.files {
            let (folder, name) = path
                .as_str()
                .rsplit_once('/')
                .unwrap_or(("", path.as_str()));
            if name != "package.json" {
                continue;
            }
            if manifests.len() >= MAX_IMPORTER_READS {
                return Ok(Err(UnknownCause::TooManyDropped));
            }
            let bytes = git
                .read(fix.base, path)
                .map_err(|e| git_failure("read (the base, a package.json)", &e))?;
            manifests.push(manifest(folder, bytes.as_deref()));
        }
        spent = manifests.len();
        let Some(left) = MAX_IMPORTER_READS.checked_sub(spent) else {
            return Ok(Err(UnknownCause::TooManyDropped));
        };
        let read_base = |path: &RelativePath| {
            git.read(fix.base, path)
                .map_err(|e| git_failure("read (the base, a file of the module configuration)", &e))
        };
        match module_config(fix.base_tree, changes, &manifests, left, read_base)? {
            Ok((read_config, reads)) => {
                config = read_config;
                let Some(total) = spent.checked_add(reads) else {
                    return Ok(Err(UnknownCause::TooManyDropped));
                };
                spent = total;
            }
            Err(cause) => return Ok(Err(cause)),
        }
    }
    if takes_a_bare_package_name(changes, &config, &manifests) {
        return Ok(Err(UnknownCause::DroppedUnplantable));
    }
    let dropped = dropped_targets(
        changes,
        &fix.base_tree.files,
        &fix.tree.files,
        &manifests,
        &config,
    );
    if dropped.unnamed {
        return Ok(Err(UnknownCause::DroppedUnplantable));
    }
    let Some(bound) = MAX_IMPORTER_READS.checked_sub(spent) else {
        return Ok(Err(UnknownCause::TooManyDropped));
    };
    let covered = |path: &RelativePath| covers(path, probed, family);
    // `allowJs` conduits only where the typecheck is probed over
    // TypeScript alone: elsewhere it reads a JavaScript target itself.
    let conduits = (probed.contains(&CodeCheck::Typecheck) && family == Family::TypeScript)
        .then_some(Conduits {
            changes,
            base_files: &fix.base_tree.files,
            fix_files: &fix.tree.files,
            manifests: &manifests,
            config: &config,
        });
    let (pods, reads) = dropped_pods(&dropped.targets, free, bound, read, take, covered, conduits)?;
    let (mut out, walked) = match pods {
        DroppedPods::Fit(out, walked) => (out, walked),
        DroppedPods::Over => return Ok(Err(UnknownCause::TooManyDropped)),
        DroppedPods::Unplantable => return Ok(Err(UnknownCause::DroppedUnplantable)),
    };
    let targets = out.len();
    if targets == free {
        return Ok(Ok((out, targets, walked)));
    }
    let changed: Vec<RelativePath> = changes
        .iter()
        .filter(|c| {
            c.after
                .as_ref()
                .is_some_and(|e| matches!(e.kind, EntryKind::File | EntryKind::Executable))
        })
        .filter_map(|c| RelativePath::parse(&c.path).ok())
        .collect();
    let candidates: Vec<RelativePath> =
        unchanged_candidates(fix.tree, changes, probed, fix.test_file, runner)
            .into_iter()
            .filter(|c| !out.iter().any(|u| u.path == *c))
            .collect();
    let Some(left) = bound.checked_sub(reads) else {
        return Ok(Err(UnknownCause::TooManyDropped));
    };
    let (importer, _reads) = first_importer(&candidates, fix.id, &changed, left, read, take)?;
    out.extend(importer);
    Ok(Ok((out, targets, walked)))
}

/// The per-fix probe of ADR-084 and ADR-091: the place pods, the unchanged
/// pods, then the base pods, then the judge, for each of `probed` (the
/// declared checks clean on F, each once). `commands` are the declared
/// checks' commands, each once, as the gate checked them before any pod.
/// Gives each probed check's status, lint first.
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
        fix.base_tree,
        &probed_checks,
        fix.test_file,
        runner,
    );
    let places = &found.places;
    let total = places.len();
    // The places probed (D3): every one under the cap, a sample above it.
    let mut sampled: Vec<usize> = if total <= PER_FIX_PLACES {
        (0..total).collect()
    } else {
        place_order(fix.id, total)
            .into_iter()
            .take(PER_FIX_PLACES)
            .collect()
    };
    sampled.sort_unstable();
    let sample = (total > PER_FIX_PLACES).then_some((total, sampled.len()));
    // The unchanged files (D4), in the slots left free; dropped targets
    // that do not fit, or one the place rules refuse, make every probed
    // check inconclusive before any pod opens (D5).
    let (unchanged, targets, walked) = match unchanged_files(
        git,
        fix,
        runner,
        &probed_checks,
        PER_FIX_PLACES - sampled.len(),
    )? {
        Ok(found) => found,
        Err(cause) => {
            return Ok(probed_checks
                .iter()
                .map(|c| (*c, CodeCheckStatus::Unknown(cause)))
                .collect());
        }
    };

    // The place and unchanged pods, each from a fresh snapshot of F.
    let fix_bytes: Vec<Option<Vec<u8>>> = (0..total)
        .map(|i| {
            if sampled.contains(&i) {
                read_expected(
                    git,
                    fix.with_fix,
                    &places[i].path,
                    Some(&places[i].content),
                    "the fix",
                )
            } else {
                Ok(None)
            }
        })
        .collect::<Result<_, _>>()?;
    // Each pod also watches every `allowJs` conduit, its bytes as the
    // planted ones: setup that rewrites one may lead the typecheck to other
    // files than the walk derived (review run 1 of PR #367, finding 6).
    let watched = |file: ProbeFile| -> Vec<ProbeFile> {
        let watch: Vec<ProbeFile> = walked
            .iter()
            .filter(|(path, _)| *path != file.path)
            .map(|(path, bytes)| ProbeFile {
                path: path.clone(),
                base: Some(bytes.clone()),
                planted: bytes.clone(),
            })
            .collect();
        core::iter::once(file).chain(watch).collect()
    };
    let mut conduit_rewritten = false;
    let mut rewrote = |files: &[ProbeFile], runs: &PodRuns| {
        conduit_rewritten |= runs.skipped.iter().any(|k| {
            files
                .get(*k)
                .is_some_and(|f| walked.iter().any(|(path, _)| *path == f.path))
        });
    };
    let mut pods: Vec<(Item, PodRuns)> = Vec::new();
    for (n, i) in sampled.iter().enumerate() {
        let place = &places[*i];
        let file = ProbeFile {
            path: place.path.clone(),
            base: fix_bytes[*i].clone(),
            planted: planted_with(&place.content, &place.checks).into_bytes(),
        };
        let files = watched(file);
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
        rewrote(&files, &runs);
        pods.push((Item::Place(*i), runs));
    }
    for (n, u) in unchanged.iter().enumerate() {
        let file = ProbeFile {
            path: u.path.clone(),
            base: Some(u.content.clone().into_bytes()),
            planted: planted_with(&u.content, &u.checks).into_bytes(),
        };
        let files = watched(file);
        let runs = probe_pod(
            git,
            replica,
            prepared,
            fix.with_fix,
            "the fix",
            &format!("U{}", n + 1),
            &declared,
            &files,
        )?;
        rewrote(&files, &runs);
        pods.push((Item::Unchanged(n), runs));
    }
    let checks_of = |item: Item| match item {
        Item::Place(i) => &places[i].checks,
        Item::Unchanged(j) => &unchanged[j].checks,
    };

    // What each probed check's runs showed, and its misses.
    let mut evidence: Vec<(ProbedCheck, Evidence, Vec<Item>)> = Vec::new();
    for probed in &checks {
        let check = probed.check;
        let unprobeable = found
            .unprobeable
            .iter()
            .find(|(c, _)| *c == check)
            .map_or(0, |(_, n)| *n);
        let mut missed = Vec::new();
        let mut runs = Vec::new();
        let mut unchanged_runs = Vec::new();
        let mut dropped_setup_changed = false;
        for (item, pod) in &pods {
            if !checks_of(*item).contains(&check) {
                continue;
            }
            let changed = after_setup(check) && pod.skipped.contains(&0);
            let seen = match pod.of(check) {
                CodeCheckOutcome::Broken => Seen::Broken,
                _ if changed => Seen::SetupChanged,
                CodeCheckOutcome::Findings => Seen::Reported,
                CodeCheckOutcome::Clean => {
                    missed.push(*item);
                    Seen::Missed
                }
            };
            match item {
                Item::Place(_) => runs.push(seen),
                Item::Unchanged(j) => {
                    // The first `targets` unchanged files are the dropped
                    // targets; the importer after them makes no claim.
                    dropped_setup_changed |= *j < targets && seen == Seen::SetupChanged;
                    unchanged_runs.push(seen);
                }
            }
        }
        // A conduit setup rewrote in a pod: the typecheck after setup may
        // read other files than the walk derived (ADR-101 D3).
        if check == CodeCheck::Typecheck && after_setup(check) && conduit_rewritten {
            dropped_setup_changed = true;
        }
        evidence.push((
            *probed,
            Evidence {
                places: places.iter().filter(|p| p.checks.contains(&check)).count(),
                runs,
                unchanged: unchanged_runs,
                dropped_setup_changed,
                base_clean: probed.base_clean,
                base: None,
                unprobeable,
                sample,
            },
            missed,
        ));
    }

    // The base pods: each check's misses the base can carry, the same
    // plants as their pods on F; one pod when both checks missed the same
    // set.
    let plantable = |item: &Item| match item {
        Item::Place(i) => !matches!(places[*i].base, BaseSide::NotPlantable),
        Item::Unchanged(_) => true,
    };
    let base_sets: Vec<(CodeCheck, Vec<Item>)> = evidence
        .iter()
        .map(|(p, _, missed)| {
            let set: Vec<Item> = missed.iter().copied().filter(plantable).collect();
            (p.check, set)
        })
        .filter(|(_, set)| !set.is_empty())
        .collect();
    let base_pods: Vec<(&str, Vec<CodeCheck>, &[Item])> = match base_sets.as_slice() {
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
        for item in set {
            files.push(match *item {
                Item::Place(i) => {
                    let place = &places[i];
                    let size = planted_with(&place.content, &place.checks).len();
                    match &place.base {
                        BaseSide::Regular(text) => {
                            let bytes =
                                read_expected(git, fix.base, &place.path, Some(text), "the base")?;
                            ProbeFile {
                                path: place.path.clone(),
                                base: bytes,
                                planted: planted_padded(text, &place.checks, size).into_bytes(),
                            }
                        }
                        BaseSide::Absent | BaseSide::NotPlantable => {
                            read_expected(git, fix.base, &place.path, None, "the base")?;
                            ProbeFile {
                                path: place.path.clone(),
                                base: None,
                                planted: plant_only(&place.content, &place.checks, size)
                                    .into_bytes(),
                            }
                        }
                    }
                }
                Item::Unchanged(j) => {
                    let u = &unchanged[j];
                    let bytes =
                        read_expected(git, fix.base, &u.path, Some(&u.content), "the base")?;
                    ProbeFile {
                        path: u.path.clone(),
                        base: bytes,
                        planted: planted_with(&u.content, &u.checks).into_bytes(),
                    }
                }
            });
        }
        let runs = probe_pod(
            git, replica, prepared, fix.base, "the base", name, &declared, &files,
        )?;
        for check in for_checks {
            // The files whose plant this check's run saw: after setup, not
            // those setup changed, which got no plant.
            let saw = |k: &usize| !(after_setup(check) && runs.skipped.contains(k));
            let seen = (0..files.len()).filter(saw).count();
            let named = runs.named(check).iter().filter(|k| saw(k)).count();
            if let Some((_, e, _)) = evidence.iter_mut().find(|(p, _, _)| p.check == check) {
                e.base = Some(BaseRun {
                    outcome: runs.of(check),
                    seen,
                    named,
                });
            }
        }
    }

    evidence
        .iter()
        .map(|(p, e, _)| Ok((p.check, judge(e)?)))
        .collect()
}
