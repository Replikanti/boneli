# ADR-110: Image policy configuration

- Status: accepted
- Date: 2026-12-20

Part 6 of #32. The image store has had a signature policy since ADR-029,
with exemptions for an agent's references (ADR-032), provenance claims
(ADR-031, ADR-036), certificate claims (ADR-034), an opt-in for bundles
without a log (ADR-040) and a list of registries with their redirect
hosts (ADR-009 D10, ADR-035). Only code could set any of it: `boneli`
opened its store with Docker Hub and the policy "off", whatever the
operator wanted. This ADR gives the operator the keys, in the one
configuration file of ADR-093, and says what a file that cannot be
followed does. The keys are in [`docs/cli.md`](../cli.md), "The image
policy".

It also closes two gaps other parts left to this one: the image store's
sweep crossed a mount (ADR-095, "Make every `remove_tree` stop at a
mount"), and `shiftfs` was missing from the list of file systems whose
permission bits say nothing (D8).

## Context

A signature policy fails in one direction that nobody sees. An image that
is wrongly refused stops a run and is found the same day. An image that is
wrongly let through looks like every other pull. So the question about
each key is what happens when it is misspelled, left out, or names
something that is not there, and the answer has to be a refusal.

Two facts shape the rest:

- `boneli trust refresh` reads the same file (ADR-095) and is what writes
  `trusted_root.json`. Before its first run there is none.
- Every pull of `boneli run` goes through one store object: the replica's
  images, the image the Claude Code binary is sealed on, and the database
  image. `boneli check` opens the same store in the same function
  (`startup::start`).

## Decision

**D1: The keys stay close to the libraries' types, and each value goes
through the library's constructor.** `[[images.registries]]` is a
`Registry`, `[[images.signatures.rules]]` a `PolicyRule`,
`[[images.signatures.trusts]]` a `Trust` with its identities, claims and
certificate claims. The reader adds no rule of its own on what a
registry host, a repository, a SAN rule or a claim may be: it calls
`boneli-oci` and `boneli-sigstore` and puts the key in front of their
refusal. A second copy of those rules would drift, and the copy that is
too lax is the one that matters.

- A prefix has a key of its own beside the exact value
  (`repository_prefix`, `uri_prefix`, `ref_prefix`), and at most one of a
  pair may be given. With one key and a trailing `/` as the mark, a
  forgotten `/` would turn a rule for every repository below `library/`
  into a rule for a repository named `library`, which no image has, and
  every image the rule was for would fall to the default. With two keys
  the library refuses the prefix without its `/`.
- A trust has a name and rules refer to it, because the same signer is
  usually asked of several repositories, and a copied trust is one that is
  not changed with the other.
- `predicate_types` keeps the library's meaning, and `docs/cli.md` states
  it: a trust enforces who signed, and what was signed only under
  `claims`. Without `claims`, a plain cosign signature (the `.sig` tag)
  by the trust's signer counts whatever the list says; the list chooses
  only which in-toto bundles count beside it, and `[]` loads and means
  plain cosign signatures alone (`Trust::new`). An operator who wants
  provenance gives the trust a `claims` table: `with_claims` then limits
  the list to the SLSA provenance types, and `verify` refuses a cosign
  layer before any other check (ADR-031). Refusing `[]` or a list without
  `claims` in the reader would be the rule of its own this decision
  avoids, and would still not make the list mean "provenance only".

**D2: The file is read in two steps, the load and the start.** The load
checks everything that needs only the file. The public keys and trusted
roots are read when a command starts its store, before the process makes
any directory, and a file that is missing, broken, too large or writable
by someone else ends the command with exit code 2. Reading them in the
load would be one step less, but `trust refresh` loads the file too: a
file with a keyless trust could then never be refreshed for the first
time, because the trusted root it needs is the one the refresh writes.

`boneli check` runs the same start, so it reports a missing root or key
before a run does.

**D3: Nothing falls back to "off".** Each of these refuses the file:

- an unknown key, at every level (ADR-093, D4);
- `[images.signatures]` without `default`. Whoever writes the table says
  what holds for the images no rule covers;
- `required` without a trust, a trust beside `off`, and a name no trust
  has;
- a trust that no rule and no default names. It is what is left when the
  rule was forgotten, and it would check nothing;
- a rule on a registry that is not listed;
- two rules of one scope, which the library refuses: the order in the
  file would decide;
- two registries an image name could mean either of. The store takes the
  first that serves a host, so a rule on the second one's name would
  never be asked (`Registry::shares_a_host`).

What it cannot see is a rule whose repository is misspelled and valid. Its
images get the default. That is why `docs/cli.md` advises
`default = "required"` with `off` rules for what is known to be unsigned:
then a misspelled rule refuses, and the operator notices.

**D4: Without the new keys nothing changes.** No `registries` is Docker
Hub with the library's hosts, the S3 redirect host of ADR-035 included,
and no `[images.signatures]` is the policy "off" for the operator's
images. Docker Official Images carry no signature (ADR-029), and the
shipped replicas use them, so any other default would refuse every
shipped replica.

`registries` replaces the list and does not add to it, so a file shows
every host an image may come from. An entry named `docker.io` takes Docker
Hub's own hosts for each key it leaves out: its API host is not its name,
and an operator who lists it beside another registry should not have to
know the four hosts. `default_registry` must be one of the list.

**D5: Agent exemptions are a list of preset names, and absent means the
Docker Official Images.** `docker-official-images` is the one preset
(`AgentExemption::docker_official_images`, ADR-032 S4); an empty list is
none. The preset applies only where `docker.io` is listed. `boneli run`
pulls no reference an agent chose today, so the preset admits nothing yet;
it is here because a later command that does must not need a second
reading of the same table. Free scopes are left out: an exemption is the
one key that lets an unchecked image in on purpose, and no case for
another one exists.

**D6: A keyless trust names its root, `sigstore` or `github`, and the file
is `<trust.base>/<root>/trusted_root.json`.** No key takes a path, since a
path could name a file no refresh keeps current. Before the first root is
read, the trust directories are held apart as a refresh holds them
(ADR-095, D3): where the two are one directory, `root = "github"` would
trust Sigstore's signers. The root file and each key file are read under
the rules of the configuration file (ADR-093, D4: a regular file of root's
or the runner's, writable by no one else, below directories nobody else
can change), because who can replace one of them decides whose signature
passes. The size caps are the libraries': 1 MiB for a trusted root
(`MAX_TRUSTED_ROOT_BYTES`) and 8,192 bytes for a key
(`MAX_PUBLIC_KEY_PEM_LEN`); a larger file would be refused by the library
in any case, the cap only bounds the read.

Every start logs `images.policy`: the registries, the default, how many
rules ask for a signature and how many lift it, and the exemptions. A run
that checked nothing says so in its log.

**D7: The image store removes no tree across a mount.** The sweep of a
dead owner's `.tmp-` names, the removal after an eviction and the removal
of a staged layer now go through one function over
`boneli_private_dir::remove_tree_where`: every directory it enters must be
on the mount of the directory the tree lies in. It is the check the sweep
of `work` makes (ADR-095, amendment A2). A store makes no mount,
so one that is there was made by somebody else, and what it shows is not
the store's. The mount id is compared and not `st_dev`, because a bind
mount of a directory on the same file system has the same `st_dev`.

The unit test `no_tree_removal_but_the_one_that_stays_on_its_mount` pins
the one function: it reads `boneli-oci`'s sources and allows a tree
removal of `boneli-private-dir` only there and in `ScratchDir`, a module
only tests build, and `std::fs::remove_dir_all` only where the unpacker
removes a directory a later entry replaces, inside the tree it is
writing. Putting the crossing removal back at any of the call sites
fails it.

The removal was best effort before and still is: what lies before the
mount is removed, the rest stays under its owned name, and the next start
tries again. A file bound over a file is not entered, only its name is
removed, which fails with `EBUSY` while the mount is there.

**D8: `shiftfs` joins `NOT_LOCAL_FILE_SYSTEMS`, the 28th type.** It is the
stacking file system Ubuntu's kernels carried as a patch and LXD mounted
below containers. Its number, `0x6a656a62`, is `SHIFTFS_MAGIC` in
`include/uapi/linux/magic.h` of Ubuntu's jammy kernel tree, and its name is
the `.name` of `fs/shiftfs.c` there, both read on 2026-12-20. Two checks
read the list:

- **Playbooks** (ADR-106, D9) on shiftfs are refused. With the mount
  option `passthrough=1` or `3`, shiftfs answers `statfs` with the type of
  the file system below it, and LXD mounted it with `passthrough=3`, so
  the number alone would miss the usual case. The check therefore also
  compares the name that `/proc/self/mountinfo` gives the mount of the
  open descriptor (`mnt_id` in its `fdinfo`), for every type of the list
  that has a name. A descriptor whose mount cannot be told is refused.
- **Registered dumps** of `boneli-data-postgres` (ADR-056 D5, ADR-059 D5):
  a dump that lies on a shiftfs mount is refused, by the mount's name
  before the open and by the number after it. Like overlayfs, it is not
  refused above the dump: it stacks, so a dump on a local file system
  mounted below it is read from that one. Such a dump loaded before, so a
  runner in an old LXD container that keeps its dumps on the container's
  shiftfs root has to move them to a volume of their own.

## Consequences

- An operator can require signatures without a build of their own, and a
  file that asks for something the program cannot do refuses to start.
- A key or a trusted root that disappears stops every command that pulls,
  also when the images are cached. That is the price of D3.
- The policy is read once per start. A refresh of a trusted root during a
  run takes effect with the next one. A start that reads the root in the
  moment a refresh replaces it can end with "the file was replaced while
  it was read"; started again, it passes.
- Registry and proxy credentials have no key (ADR-039, D3 leaves them to
  the runner of #33).
- `boneli-cli` depends on `boneli-sigstore`, an internal crate it already
  had through `boneli-oci`. No external crate is added.

## Known limits

- A rule for a repository that does not exist is not noticed (D3).
- D7's check looks before it enters. A mount made in between, by root, in
  the store's own private directory is crossed, as ADR-095 states for
  `work`. The unpacker's own removal inside a layer it is writing does not
  look at all, for the same reason: only such a mount could be below it.
- A type of the list without a known mountinfo name (GPFS, ACFS, IBRIX,
  PanFS, StorNext, VMware and Parallels folders) is still recognised by
  its number alone.

## Alternatives considered

- **Read the keys and roots in the load.** Refused in D2: the first
  refresh could not run. Letting only `trust refresh` skip them would give
  two loads of one file with different rules.
- **Warn and go on when a trusted root is missing.** That is the silent
  "off" this ADR is against.
- **Start from a permissive default and log it.** The log line is there
  (D6), but a log line is read after the pull.
- **A policy file of its own.** It would need its own owner rules and its
  own place in the directory checks, and a run would depend on two files
  agreeing. The registries and the trust base are in the first one.
- **Require `[trust.github]` for `root = "github"`.** A root kept current
  by other means, copied to the trust directory, is legitimate; what
  counts is the file that is read.
- **Only the number of shiftfs.** It misses `passthrough=3` (D8).
