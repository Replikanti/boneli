//! The benchmark case set's file adapter and the case repository rule on
//! mounts (#16 part 6, ADR-100 D5; ADR-113), which need a mount namespace
//! of their own. The cases end to end are `boneli-cli`'s
//! `case_build::builds_the_synthetic_set` (ADR-119).

mod files;
mod probe;
