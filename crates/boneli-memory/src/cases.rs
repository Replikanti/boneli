//! The in-memory `Cases` adapter (ADR-100, D5).

use std::collections::BTreeMap;
use std::sync::Mutex;

use boneli_app::{
    Built, Case, CaseSource, CaseText, Cases, CasesError, ImageOrigin, ReplicaConfig, SourceStamp,
    change_problem, check_probe_record,
};
use boneli_domain::{CaseId, Probe};

use crate::lock;

/// One stored case as an author wrote it, every value before any rule:
/// the description as [`CaseText`] and the source bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryCase {
    /// The description.
    pub text: CaseText,
    /// The fix, where the author wrote one.
    pub fix: Option<Vec<u8>>,
    /// The injection, where the author wrote one.
    pub injection: Option<Vec<u8>>,
    /// The oracle's bytes.
    pub oracle: Vec<u8>,
    /// The replica configuration's bytes.
    pub replica: Vec<u8>,
}

impl MemoryCase {
    /// The case as its author would write it: the parts of `case`, never
    /// its stamp or build record.
    pub fn of(case: &Case) -> MemoryCase {
        MemoryCase {
            text: CaseText::of(
                &case.visible,
                &case.hidden,
                &case.source.repo,
                case.source.upstream.as_deref(),
                &case.source.commit,
            ),
            fix: case.source.fix.clone(),
            injection: case.source.injection.clone(),
            oracle: case.source.oracle.clone(),
            replica: case.source.replica.bytes.clone(),
        }
    }

    /// The stamp: every stored value, each with its length in front, so
    /// that a change to any of them, a byte moved from one to the next
    /// included, gives another stamp.
    pub fn stamp(&self) -> SourceStamp {
        let mut bytes = b"memory-case-stamp-1".to_vec();
        let mut part = |tag: u8, value: Option<&[u8]>| {
            bytes.push(tag);
            match value {
                Some(value) => {
                    bytes.push(1);
                    bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
                    bytes.extend_from_slice(value);
                }
                None => bytes.push(0),
            }
        };
        part(b't', Some(format!("{:?}", self.text).as_bytes()));
        part(b'f', self.fix.as_deref());
        part(b'i', self.injection.as_deref());
        part(b'o', Some(&self.oracle));
        part(b'r', Some(&self.replica));
        SourceStamp::new(bytes)
    }
}

#[derive(Default)]
struct State {
    cases: BTreeMap<String, MemoryCase>,
    built: BTreeMap<String, (SourceStamp, Built)>,
    /// The records `write_probe` wrote, by case name, then by model.
    probes: BTreeMap<String, BTreeMap<String, Probe>>,
}

/// A case set in memory: stored cases by name and their build records.
/// The name is what the file adapter's directory is; `put` takes any name,
/// so a set can hold one that is no case id, which `ids` then refuses.
#[derive(Default)]
pub struct MemoryCases {
    state: Mutex<State>,
}

impl MemoryCases {
    /// An empty set.
    pub fn new() -> MemoryCases {
        MemoryCases::default()
    }

    /// Stores `case` under `name`, replacing what was there; a build
    /// record stays, so a replaced built case reads as stale.
    pub fn put(&self, name: &str, case: MemoryCase) {
        lock(&self.state).cases.insert(String::from(name), case);
    }

    /// Changes the case stored under `name`; `false` when there is none.
    pub fn update(&self, name: &str, change: impl FnOnce(&mut MemoryCase)) -> bool {
        match lock(&self.state).cases.get_mut(name) {
            Some(case) => {
                change(case);
                true
            }
            None => false,
        }
    }

    /// Stores `probe` as the record of its model beside the case stored
    /// under `name`, replacing one of that model, with none of
    /// `write_probe`'s checks: a record its read judges again, as an
    /// operator's copy of a records directory would be.
    pub fn put_probe(&self, name: &str, probe: Probe) {
        lock(&self.state)
            .probes
            .entry(String::from(name))
            .or_default()
            .insert(String::from(probe.model()), probe);
    }

    /// The case stored under `name`, as stored.
    pub fn stored(&self, name: &str) -> Option<MemoryCase> {
        lock(&self.state).cases.get(name).cloned()
    }

    fn read_stored(
        name: &str,
        stored: &MemoryCase,
        built: Option<&(SourceStamp, Built)>,
        probes: Option<&BTreeMap<String, Probe>>,
    ) -> Result<Case, CasesError> {
        let invalid = |key: String, detail: &str| CasesError::Invalid {
            case: String::from(name),
            key,
            detail: String::from(detail),
        };
        let parts = stored
            .text
            .assemble_as(name)
            .map_err(|p| invalid(p.key, p.detail))?;
        if let Some(p) = change_problem(
            parts.hidden.kind(),
            stored.fix.is_some(),
            stored.injection.is_some(),
        ) {
            return Err(invalid(p.key, p.detail));
        }
        let stamp = stored.stamp();
        let built = match built {
            Some((was, _)) if *was != stamp => {
                return Err(CasesError::Stale(parts.visible.id().clone()));
            }
            Some((_, built)) => Some(built.clone()),
            None => None,
        };
        let probes: Vec<Probe> = probes
            .into_iter()
            .flat_map(|p| p.values().cloned())
            .collect();
        for probe in &probes {
            check_probe_record(&parts.hidden, parts.upstream.as_deref(), probe)
                .map_err(|p| invalid(p.key, p.detail))?;
        }
        Ok(Case {
            visible: parts.visible,
            hidden: parts.hidden,
            source: CaseSource {
                repo: parts.repo,
                upstream: parts.upstream,
                commit: parts.commit,
                fix: stored.fix.clone(),
                injection: stored.injection.clone(),
                oracle: stored.oracle.clone(),
                replica: ReplicaConfig {
                    bytes: stored.replica.clone(),
                    origin: ImageOrigin::Operator,
                },
            },
            stamp,
            built,
            probes,
        })
    }
}

impl Cases for MemoryCases {
    fn ids(&self) -> Result<Vec<CaseId>, CasesError> {
        let state = lock(&self.state);
        state
            .cases
            .keys()
            .map(|name| {
                CaseId::parse(name).map_err(|_| CasesError::Invalid {
                    case: name.clone(),
                    key: String::from("name"),
                    detail: String::from("not a case id"),
                })
            })
            .collect()
    }

    fn read(&self, id: &CaseId) -> Result<Case, CasesError> {
        let state = lock(&self.state);
        let stored = state
            .cases
            .get(id.as_str())
            .ok_or_else(|| CasesError::UnknownId(id.clone()))?;
        MemoryCases::read_stored(
            id.as_str(),
            stored,
            state.built.get(id.as_str()),
            state.probes.get(id.as_str()),
        )
    }

    fn write_built(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        built: &Built,
    ) -> Result<(), CasesError> {
        let mut state = lock(&self.state);
        let stored = state
            .cases
            .get(id.as_str())
            .ok_or_else(|| CasesError::UnknownId(id.clone()))?;
        let case = MemoryCases::read_stored(
            id.as_str(),
            stored,
            state.built.get(id.as_str()),
            state.probes.get(id.as_str()),
        )?;
        if case.built.is_some() {
            return Err(CasesError::AlreadyBuilt(id.clone()));
        }
        if case.stamp != *stamp {
            return Err(CasesError::Stale(id.clone()));
        }
        state
            .built
            .insert(String::from(id.as_str()), (case.stamp, built.clone()));
        Ok(())
    }

    fn write_probe(
        &self,
        id: &CaseId,
        stamp: &SourceStamp,
        probe: &Probe,
    ) -> Result<(), CasesError> {
        let mut state = lock(&self.state);
        let stored = state
            .cases
            .get(id.as_str())
            .ok_or_else(|| CasesError::UnknownId(id.clone()))?;
        let case = MemoryCases::read_stored(
            id.as_str(),
            stored,
            state.built.get(id.as_str()),
            state.probes.get(id.as_str()),
        )?;
        if case.built.is_none() {
            return Err(CasesError::NotBuilt(id.clone()));
        }
        if case.stamp != *stamp {
            return Err(CasesError::Stale(id.clone()));
        }
        // A hit replaces a miss of its model; anything else is refused.
        if case
            .probes
            .iter()
            .any(|p| p.model() == probe.model() && (p.hit() || !probe.hit()))
        {
            return Err(CasesError::AlreadyProbed(id.clone()));
        }
        check_probe_record(&case.hidden, case.source.upstream.as_deref(), probe).map_err(|p| {
            CasesError::Invalid {
                case: String::from(id.as_str()),
                key: p.key,
                detail: String::from(p.detail),
            }
        })?;
        state
            .probes
            .entry(String::from(id.as_str()))
            .or_default()
            .insert(String::from(probe.model()), probe.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use boneli_app::Validation;
    use boneli_app::contract::cases::{
        BROKEN, PARTS, SourcePart, SourcesMut, break_text, edit_sources, hidden_values, list_edits,
        sample,
    };
    use boneli_domain::{CheckStatus, CodeCheckStatus, CommitSha, FixChecks, TestStatus};

    use super::*;

    fn id(text: &str) -> CaseId {
        CaseId::parse(text).expect("id")
    }

    fn case(name: &str, real: bool) -> Case {
        sample(name, 0, real).expect("sample")
    }

    fn edit(stored: &mut MemoryCase, part: SourcePart) {
        let sources = SourcesMut {
            text: &mut stored.text,
            fix: &mut stored.fix,
            injection: &mut stored.injection,
            oracle: &mut stored.oracle,
            replica: &mut stored.replica,
        };
        edit_sources(sources, part);
    }

    fn built() -> Built {
        let gate = FixChecks {
            reproduction_test: TestStatus::Passed,
            reproduction_test_unchanged: CheckStatus::Passed,
            previously_green_tests: CheckStatus::Passed,
            lint: CodeCheckStatus::NotConfigured(boneli_domain::NotConfiguredReason::NotDeclared),
            typecheck: CodeCheckStatus::NotConfigured(
                boneli_domain::NotConfiguredReason::NotDeclared,
            ),
        };
        let sha = |c: char| CommitSha::parse(&c.to_string().repeat(40)).expect("sha");
        Built {
            base: sha('a'),
            fixed: sha('b'),
            validation: Validation {
                reproduction: TestStatus::FailedOnAssertion,
                fix_gates: [gate, gate],
            },
        }
    }

    fn invalid_key(result: Result<Case, CasesError>) -> Option<String> {
        match result {
            Err(CasesError::Invalid { key, .. }) => Some(key),
            _ => None,
        }
    }

    #[test]
    fn a_name_that_is_no_case_id_is_refused_by_ids() {
        let cases = MemoryCases::new();
        cases.put("case-1", MemoryCase::of(&case("case-1", true)));
        cases.put("Not An Id", MemoryCase::of(&case("case-1", true)));
        assert_eq!(
            cases.ids(),
            Err(CasesError::Invalid {
                case: String::from("Not An Id"),
                key: String::from("name"),
                detail: String::from("not a case id"),
            })
        );
    }

    /// `ids` lists a name whose case is broken; `read` of it is the error.
    #[test]
    fn a_broken_case_is_listed_and_refused_by_read() {
        let cases = MemoryCases::new();
        cases.put("case-2", MemoryCase::of(&case("case-1", true)));
        assert_eq!(cases.ids(), Ok(vec![id("case-2")]));
        assert_eq!(
            cases.read(&id("case-2")),
            Err(CasesError::Invalid {
                case: String::from("case-2"),
                key: String::from("id"),
                detail: String::from("differs from the name the case is stored under"),
            })
        );
    }

    #[test]
    fn the_change_must_match_the_kind() {
        let cases = MemoryCases::new();
        let mut real = MemoryCase::of(&case("case-1", true));
        real.injection = Some(b"x".to_vec());
        cases.put("case-1", real);
        assert_eq!(
            invalid_key(cases.read(&id("case-1"))).as_deref(),
            Some("injection.diff")
        );
        let mut injected = MemoryCase::of(&case("case-2", false));
        injected.injection = None;
        cases.put("case-2", injected);
        assert_eq!(
            invalid_key(cases.read(&id("case-2"))).as_deref(),
            Some("injection.diff")
        );
        let mut injected = MemoryCase::of(&case("case-3", false));
        injected.fix = Some(b"x".to_vec());
        cases.put("case-3", injected);
        assert_eq!(
            invalid_key(cases.read(&id("case-3"))).as_deref(),
            Some("fix.diff")
        );
    }

    #[test]
    fn a_byte_moved_between_sources_changes_the_stamp() {
        let mut stored = MemoryCase::of(&case("case-1", true));
        let before = stored.stamp();
        let byte = stored.oracle.pop().expect("oracle byte");
        stored.replica.insert(0, byte);
        assert_ne!(stored.stamp(), before);
        let mut stored = MemoryCase::of(&case("case-1", false));
        let before = stored.stamp();
        stored.injection = None;
        stored.fix = MemoryCase::of(&case("case-1", false)).injection;
        assert_ne!(stored.stamp(), before, "the same bytes as a fix");
    }

    /// Every part and every list edit of the sample's own lists changes
    /// the stamp.
    #[test]
    fn every_part_edit_changes_the_stamp() {
        for real in [true, false] {
            let sample = MemoryCase::of(&case("case-1", real));
            let mut parts = PARTS.to_vec();
            parts.extend(list_edits(&sample.text));
            for part in parts {
                // The injected sample has no fix date.
                if !real && part == SourcePart::FixedOn {
                    continue;
                }
                let mut stored = sample.clone();
                let before = stored.stamp();
                edit(&mut stored, part);
                assert_ne!(stored.stamp(), before, "{part:?}");
            }
        }
    }

    /// Bytes moved from the oracle into the replica together with the
    /// replica's own tag give another stamp: the lengths keep them apart.
    #[test]
    fn the_stamp_keeps_the_parts_apart() {
        let mut first = MemoryCase::of(&case("case-1", true));
        first.oracle = b"ar\x01b".to_vec();
        first.replica = b"c".to_vec();
        let mut second = first.clone();
        second.oracle = b"a".to_vec();
        second.replica = b"br\x01c".to_vec();
        assert_ne!(first.stamp(), second.stamp());
    }

    /// `put` keeps a build record: the same case put again reads built,
    /// another case under the name reads stale.
    #[test]
    fn put_keeps_the_build_record() {
        let cases = MemoryCases::new();
        let first = case("case-1", true);
        cases.put("case-1", MemoryCase::of(&first));
        let stamp = cases.read(&id("case-1")).expect("read").stamp;
        cases
            .write_built(&id("case-1"), &stamp, &built())
            .expect("write");
        cases.put("case-1", MemoryCase::of(&first));
        assert_eq!(
            cases.read(&id("case-1")).expect("read").built,
            Some(built())
        );
        let mut other = MemoryCase::of(&first);
        edit(&mut other, SourcePart::Title);
        cases.put("case-1", other);
        assert_eq!(
            cases.read(&id("case-1")),
            Err(CasesError::Stale(id("case-1")))
        );
    }

    /// `write_built` checks in its documented order: unknown, read
    /// errors, already built, stale.
    #[test]
    fn write_built_checks_in_order() {
        let cases = MemoryCases::new();
        let b = built();
        let unknown = SourceStamp::new(Vec::new());
        assert_eq!(
            cases.write_built(&id("case-1"), &unknown, &b),
            Err(CasesError::UnknownId(id("case-1")))
        );
        let mut broken = MemoryCase::of(&case("case-1", true));
        broken.text.title.clear();
        cases.put("case-1", broken);
        assert!(matches!(
            cases.write_built(&id("case-1"), &unknown, &b),
            Err(CasesError::Invalid { .. })
        ));
        cases.put("case-2", MemoryCase::of(&case("case-2", true)));
        let stamp = cases.read(&id("case-2")).expect("read").stamp;
        assert_eq!(
            cases.write_built(&id("case-2"), &unknown, &b),
            Err(CasesError::Stale(id("case-2")))
        );
        assert_eq!(cases.write_built(&id("case-2"), &stamp, &b), Ok(()));
        // Built and a wrong stamp: already built is named first.
        assert_eq!(
            cases.write_built(&id("case-2"), &unknown, &b),
            Err(CasesError::AlreadyBuilt(id("case-2")))
        );
        // Built and then edited: the read's Stale comes first.
        cases.update("case-2", |c| edit(c, SourcePart::Body));
        assert_eq!(
            cases.write_built(&id("case-2"), &stamp, &b),
            Err(CasesError::Stale(id("case-2")))
        );
    }

    #[test]
    fn no_error_holds_a_hidden_value() {
        let cases = MemoryCases::new();
        for (k, broken) in BROKEN.into_iter().enumerate() {
            let name = format!("case-{k}");
            let mut stored = MemoryCase::of(&sample(&name, k, true).expect("sample"));
            break_text(&mut stored.text, broken);
            cases.put(&name, stored);
            let error = cases.read(&id(&name)).expect_err("broken");
            let shown = format!("{error:?}\n{error}");
            for value in hidden_values(k) {
                assert!(!shown.contains(&value), "{broken:?} shows {value:?}");
            }
        }
    }
}
