//! The screen's rule and its client on fixtures (#15, ADR-078 D10), run
//! by every `cargo test`: every image line form and class, the judgement
//! and its attribution order, the runner signals, the caps, the API
//! failures on a fake GitHub API and a fake clock, the resume of the
//! screen log and the listing date, and preflight's re-judgement. Every
//! repository named here is invented.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;

use crate::support::Scratch;
use crate::support::bench::rule::{
    Check, ImageClass, ImageCounts, Images, Judgement, Line, Listing, Lockfile, MAX_COUNTED_FILES,
    Runner, Skip, Source, Stage, Verdict, Why, image_class, image_line, is_compose, is_workflow,
    judge, license_passes, listing_of, lockfile_names_vitest, read_from, script_runner,
    script_runs,
};
use crate::support::bench::{DRAWN_ROWS, Salt, commitment_of, salted_hash};

use super::screen::{
    Api, Bucket, Call, Clock, Failure, GITHUB_TOKEN_BYTES, LOCKFILE_BYTES, Pool, PoolItem,
    QUERY_BYTES, QUERY_FILES, Reply, ScreenDir, ScreenLine, Screener, Stop, days_before,
    finished_log, list_pool, parse_exclusions, parse_screen_log, pool_query, read_pool, rejudge,
    render_list, sampled, screen_candidate, screen_walk, walk_order, write_pool,
};

// ------------------------------------------------------------ fixtures

/// An invented salt and its commitment (not `DRAW_COMMITMENTS`').
const TEST_SALT: &str = "15e3ab8b7c9f33291ef0281b32e89c2aa0219eaab4f77878e700b59b197ca16e";

fn salt() -> Salt {
    Salt::parse(TEST_SALT, &commitment_of(TEST_SALT)).expect("the invented salt")
}

/// An in-memory source: a listing and the files' bytes.
struct Mem {
    listing: Result<Listing, Why>,
    files: BTreeMap<String, Vec<u8>>,
    reads: Vec<Stage>,
}

impl Mem {
    fn new(files: &[(&str, &str)], others: &[&str]) -> Mem {
        let paths: Vec<&str> = files.iter().map(|(p, _)| *p).collect();
        Mem {
            listing: Ok(listing_of(&paths, others)),
            files: files
                .iter()
                .map(|(p, b)| ((*p).to_owned(), b.as_bytes().to_vec()))
                .collect(),
            reads: Vec::new(),
        }
    }
}

impl Source for Mem {
    type Error = ();

    fn listing(&mut self) -> Result<Result<Listing, Why>, ()> {
        Ok(self.listing.clone())
    }

    fn read(&mut self, stage: Stage, paths: &[String]) -> Result<Result<Vec<Vec<u8>>, Why>, ()> {
        self.reads.push(stage);
        Ok(read_from(&self.files, paths))
    }
}

/// `n` test files by vitest's default names.
fn tests(n: usize) -> Vec<(String, String)> {
    (0..n)
        .map(|k| (format!("src/t{k}.test.ts"), String::new()))
        .collect()
}

const VITEST_PACKAGE: &str = r#"{"scripts": {"test": "TZ=UTC vitest run"}}"#;

/// A candidate that passes: a lockfile, one test file, a workflow with
/// postgres and a root script that runs vitest; `extra` added or replacing.
fn candidate(extra: &[(&str, &str)], drop: &[&str]) -> Mem {
    let mut files: BTreeMap<String, String> = [
        (
            "yarn.lock",
            "# yarn lockfile v1\n\nvitest@^1.0.0:\n  version \"1.0.0\"\n",
        ),
        ("package.json", VITEST_PACKAGE),
        ("src/a.test.ts", ""),
        (
            ".github/workflows/ci.yml",
            "services:\n  db:\n    image: postgres:16\n",
        ),
    ]
    .iter()
    .map(|(p, b)| ((*p).to_owned(), (*b).to_owned()))
    .collect();
    for (p, b) in extra {
        files.insert((*p).to_owned(), (*b).to_owned());
    }
    for p in drop {
        files.remove(*p);
    }
    let list: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_str()))
        .collect();
    Mem::new(&list, &[])
}

fn verdict(mem: &mut Mem) -> Judgement {
    judge(mem).expect("no stop")
}

fn image(line: &str) -> Option<ImageClass> {
    match image_line(line) {
        Line::None => None,
        Line::Undetermined => Some(ImageClass::Undetermined),
        Line::Image(r) => Some(image_class(&r)),
    }
}

// ------------------------------------------------------------ the rule

/// A pnpm 9 lockfile of a Jest project with `@testing-library/jest-dom`
/// 6.4.2, which names vitest as an optional peer.
const JEST_DOM_PNPM: &str = "lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      '@testing-library/jest-dom':
        specifier: ^6.4.2
        version: 6.4.2(jest@29.7.0)
      jest:
        specifier: ^29.7.0
        version: 29.7.0

packages:

  '@testing-library/jest-dom@6.4.2':
    resolution: {integrity: sha512-x}
    engines: {node: '>=14', npm: '>=6', yarn: '>=1'}
    peerDependencies:
      '@jest/globals': '>= 28'
      '@types/jest': '>= 28'
      jest: '>= 28'
      vitest: '>= 0.32'
    peerDependenciesMeta:
      '@jest/globals':
        optional: true
      vitest:
        optional: true

  jest@29.7.0:
    resolution: {integrity: sha512-y}

snapshots:

  '@testing-library/jest-dom@6.4.2(jest@29.7.0)':
    dependencies:
      jest: 29.7.0
    optionalDependencies:
      vitest: 1.0.0

  jest@29.7.0: {}
";

/// A pnpm 9 lockfile whose shared ESLint preset pulls in
/// `@vitest/eslint-plugin`, peer `vitest: '*'`.
const ESLINT_PLUGIN_PNPM: &str = "lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      eslint-config-shared:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  '@vitest/eslint-plugin@1.1.0':
    resolution: {integrity: sha512-z}
    peerDependencies:
      eslint: '>= 8.57.0'
      typescript: '>= 5.0.0'
      vitest: '*'
    peerDependenciesMeta:
      typescript:
        optional: true
      vitest:
        optional: true

  eslint-config-shared@1.0.0:
    resolution: {integrity: sha512-w}

snapshots:

  '@vitest/eslint-plugin@1.1.0':
    dependencies:
      eslint: 9.0.0

  eslint-config-shared@1.0.0:
    dependencies:
      '@vitest/eslint-plugin': 1.1.0
";

/// The same Jest project on Yarn berry.
const JEST_DOM_BERRY: &str = "__metadata:
  version: 8
  cacheKey: 10c0

\"@testing-library/jest-dom@npm:^6.4.2\":
  version: 6.4.2
  resolution: \"@testing-library/jest-dom@npm:6.4.2\"
  peerDependencies:
    \"@jest/globals\": \">= 28\"
    jest: \">= 28\"
    vitest: \">= 0.32\"
  peerDependenciesMeta:
    vitest:
      optional: true
  languageName: node
  linkType: hard

\"jest@npm:^29.7.0\":
  version: 29.7.0
  languageName: node
  linkType: hard

\"root-workspace-0b6124@workspace:.\":
  version: 0.0.0-use.local
  dependencies:
    \"@testing-library/jest-dom\": \"npm:^6.4.2\"
    jest: \"npm:^29.7.0\"
  languageName: unknown
  linkType: soft
";

/// The ESLint preset's plugin on Yarn berry.
const ESLINT_PLUGIN_BERRY: &str = "__metadata:
  version: 8

\"@vitest/eslint-plugin@npm:^1.1.0\":
  version: 1.1.0
  peerDependencies:
    eslint: \">= 8.57.0\"
    vitest: \"*\"
  peerDependenciesMeta:
    vitest:
      optional: true
  languageName: node
  linkType: hard
";

#[test]
fn screen_image_lines() {
    let hex = "a".repeat(64);
    for line in [
        "image: postgres:16".to_owned(),
        "  - image: \"postgres:16-alpine\"".to_owned(),
        format!("    image: 'docker.io/library/postgres@sha256:{hex}'"),
        "image: postgres:16 # mysql later".to_owned(),
        "image: postgres:${{ matrix.pg }}".to_owned(),
        "image: postgres:${PG:-16}".to_owned(),
        "image: postgres:16\r".to_owned(),
        "- - image: postgres:16".to_owned(),
        "-\timage: postgres".to_owned(),
    ] {
        assert_eq!(image(&line), Some(ImageClass::Official), "{line:?}");
    }
    for line in [
        "image:",
        "image: ",
        "image: &pg postgres:16",
        "image: *pg",
        "image: >-",
        "image: |",
        "image: !tag postgres",
        "image: {",
        "image: [postgres]",
        "image: ${{ matrix.image }}",
        "image: ${IMAGE}",
        "image: ${REGISTRY}/postgres:16",
        "image: 'postgres:16' extra",
        "image: \"postgres\\t\"",
        "image: postgres:16 extra",
        "image: 'it''s'",
        "image: \"\"",
        "image: a: b",
        // Extra fail-closed forms: the key spelled otherwise.
        "\"image\": postgres:16",
        "'image': postgres:16",
        "image : postgres:16",
        "? image",
        "  - ? \"image\"",
        // An `image` key in a flow mapping.
        "db: {image: mysql:8}",
        "    db: { image: \"mysql:8\" }",
        "  - {image: mongo:7}",
        "{image: postgres:16}",
        "db: {ports: [\"1:1\"], image: mysql:8}",
        "db: { \"image\": \"mysql:8\" }",
        "db: {'image' : mysql:8}",
        "db: {environment: {A: 'x, y'}, image: mysql:8}",
        "ports: [], image: mysql:8}",
        "{name: it's, image: mysql:8}",
    ] {
        assert_eq!(image(line), Some(ImageClass::Undetermined), "{line:?}");
    }
    for line in [
        "# image: mysql:8",
        "  # image: mysql:8",
        "push-image: mysql:8",
        "image:mysql",
        "images: mysql:8",
        "run: echo image: mysql:8",
        "db: {images: [a]}",
        "db: {push-image: x}",
        "db: {note: \"{image: x}\"}",
        "db: {ports: [1]} # {image: mysql:8}",
        "? imagery",
        "",
    ] {
        assert_eq!(image(line), None, "{line:?}");
    }
    // A `#` inside quotes or a word is no comment.
    assert_eq!(
        image("image: \"post#gres\""),
        Some(ImageClass::Undetermined)
    );
}

#[test]
fn screen_image_classes() {
    for reference in [
        "pоstgres:16",      // Cyrillic о
        "post\u{200b}gres", // zero-width space
        "Postgres:16",
        "postgres@sha256:abc",
        "postgres@sha512:".to_owned().as_str(),
        "postgres:bad tag",
        "GHCR.io/acme/postgres",
        "acme//postgres",
        "acme/-postgres",
    ] {
        assert_eq!(
            image_class(reference),
            ImageClass::Undetermined,
            "{reference:?}"
        );
    }
    for reference in [
        "postgres",
        "postgres:16",
        "library/postgres:17",
        "docker.io/library/postgres:15",
        "index.docker.io/library/postgres",
        // Docker's own short form of the same repository.
        "docker.io/postgres:16",
    ] {
        assert_eq!(
            image_class(reference),
            ImageClass::Official,
            "{reference:?}"
        );
    }
    for reference in [
        "ghcr.io/acme/postgres:16",
        "pgvector/pgvector:pg16",
        "postgis/postgis",
        "timescale/timescaledb:latest-pg16",
        "bitnami/postgresql:16",
        "localhost:5000/postgres:16",
        "registry-1.docker.io/library/postgres",
    ] {
        assert_eq!(image_class(reference), ImageClass::Derived, "{reference:?}");
    }
    for reference in [
        "mysql:8",
        "mongo:7",
        "mariadb",
        "mcr.microsoft.com/mssql/server:2022-latest",
        "clickhouse/clickhouse-server",
        "neo4j:5",
        "percona:8",
        "percona/percona-server:8.0",
        "docker.io/library/percona",
        "mcr.microsoft.com/azure-sql-edge:latest",
    ] {
        assert_eq!(
            image_class(reference),
            ImageClass::OtherDatabase,
            "{reference:?}"
        );
    }
    assert_eq!(image_class("redis"), ImageClass::Other("redis".to_owned()));
    assert_eq!(
        image_class("docker.io/library/redis:7"),
        ImageClass::Other("redis".to_owned())
    );
    assert_eq!(
        image_class("mailhog/mailhog:v1"),
        ImageClass::Other("mailhog/mailhog".to_owned())
    );
    assert_eq!(
        image_class("registry.example.com/acme/app:1"),
        ImageClass::Other("registry.example.com/acme/app".to_owned())
    );
}

#[test]
fn screen_source_files() {
    for path in [
        ".github/workflows/ci.yml",
        ".github/workflows/e2e.yaml",
        "docker-compose.yml",
        "compose.yaml",
        "apps/web/test/docker-compose.yml",
        "docker/testing/compose.yml",
        "compose.override.yml",
        "docker-compose.ci.yaml",
        // The operator's patterns `docker-compose*.y{a,}ml`, `compose*.y{a,}ml`.
        "docker-compose-test.yml",
        "compose-dev.yaml",
        "infra/docker-compose_e2e.yml",
        "compose..yml",
        "composer.yml",
    ] {
        assert!(is_workflow(path) || is_compose(path), "{path}");
    }
    for path in [
        ".github/workflows/sub/ci.yml",
        ".github/workflows/.yml",
        ".github/workflows/ci.json",
        "docs/docker-compose.mdx",
        "node_modules/x/docker-compose.yml",
        "a/node_modules/compose.yml",
        "my-compose.yml",
        "docker-compose.json",
        "x-docker-compose.yml",
    ] {
        assert!(!is_workflow(path) && !is_compose(path), "{path}");
    }
}

#[test]
fn screen_judgement() {
    let judged = |files: &[(&str, &str)]| {
        let extra: Vec<(&str, &str)> = files.to_vec();
        let mut mem = candidate(&extra, &[".github/workflows/ci.yml"]);
        verdict(&mut mem)
    };
    let compose = |images: &[&str]| -> String {
        images
            .iter()
            .map(|i| format!("    image: {i}\n"))
            .collect::<String>()
    };
    let both = compose(&["postgres:16", "ghcr.io/acme/postgres:16"]);
    assert_eq!(
        judged(&[("compose.yml", &both)]).verdict,
        Verdict::Skip(Skip::PostgresImage)
    );
    let derived = compose(&["pgvector/pgvector:pg16"]);
    assert_eq!(
        judged(&[("compose.yml", &derived)]).verdict,
        Verdict::Skip(Skip::PostgresImage)
    );
    let mysql = compose(&["postgres:16", "mysql:8"]);
    assert_eq!(
        judged(&[("compose.yml", &mysql)]).verdict,
        Verdict::Skip(Skip::OtherDatabase)
    );
    let others = compose(&[
        "postgres:16",
        "redis",
        "mailhog/mailhog:v1",
        "mailhog/mailhog:latest",
    ]);
    let pass = judged(&[("compose.yml", &others)]);
    assert_eq!(pass.verdict, Verdict::Pass);
    assert_eq!(pass.images.expect("read").other_images, 2);
    assert_eq!(
        judged(&[("compose.yml", "services: {}\n")]).verdict,
        Verdict::Skip(Skip::NoPostgres)
    );
    assert_eq!(judged(&[]).verdict, Verdict::Skip(Skip::NoPostgres));
    // An undetermined line leaves a criterion open unless a line decides
    // it.
    let open = compose(&["postgres:16", "${IMAGE}"]);
    let j = judged(&[("compose.yml", &open)]);
    assert_eq!(j.verdict, Verdict::Skip(Skip::Undetermined));
    assert_eq!(j.why, Some(Why::Form));
    // A second engine in a flow mapping never passes (review run 1 of
    // #395), nor one in a compose file of any name the patterns take.
    let flow = "services:\n  a:\n    image: postgres:16\n  b: {image: mysql:8}\n";
    let j = judged(&[("compose.yml", flow)]);
    assert_eq!(
        (j.verdict, j.why),
        (Verdict::Skip(Skip::Undetermined), Some(Why::Form))
    );
    for name in ["docker-compose-test.yml", "compose-dev.yaml"] {
        for image in ["percona:8", "mcr.microsoft.com/azure-sql-edge"] {
            let second = compose(&[image]);
            let official = compose(&["postgres:16"]);
            assert_eq!(
                judged(&[("compose.yml", &official), (name, &second)]).verdict,
                Verdict::Skip(Skip::OtherDatabase),
                "{name} {image}"
            );
        }
    }
    let decided = compose(&["ghcr.io/acme/postgres:16", "${IMAGE}"]);
    assert_eq!(
        judged(&[("compose.yml", &decided)]).verdict,
        Verdict::Skip(Skip::PostgresImage)
    );
    let unknown_only = compose(&["${IMAGE}"]);
    assert_eq!(
        judged(&[("compose.yml", &unknown_only)]).verdict,
        Verdict::Skip(Skip::Undetermined)
    );
    let images = Images::scan(&[open.as_bytes()]);
    assert_eq!(
        images.checks().map(|(_, c)| c),
        [
            Check::Pass,
            Check::Unknown(Why::Form),
            Check::Unknown(Why::Form)
        ]
    );
    // A workflow that is a symlink cannot be read: undetermined.
    let mut linked = candidate(&[], &[]);
    linked.listing = Ok(listing_of(
        &[
            "yarn.lock",
            "package.json",
            "src/a.test.ts",
            ".github/workflows/ci.yml",
        ],
        &[".github/workflows/other.yml"],
    ));
    let j = verdict(&mut linked);
    assert_eq!(
        (j.verdict, j.why),
        (Verdict::Skip(Skip::Undetermined), Some(Why::Form))
    );
}

/// `text` under its lockfile's header, if it has none.
fn lockfile(lock: Lockfile, text: &str) -> String {
    match lock {
        Lockfile::Yarn if !text.contains("__metadata:") => format!("# yarn lockfile v1\n\n{text}"),
        Lockfile::Pnpm if !text.contains("lockfileVersion:") => {
            format!("lockfileVersion: '9.0'\n\n{text}")
        }
        _ => text.to_owned(),
    }
}

#[test]
fn screen_runner_signals() {
    for (lock, text) in [
        (Lockfile::Yarn, "vitest@^1.0.0:\n  version \"1.0.0\"\n"),
        (Lockfile::Yarn, "\"vitest@npm:4.1.8\":\n  version: 4.1.8\n"),
        (
            Lockfile::Yarn,
            "\"vite@npm:5\", \"vitest@npm:^4.1.8, vitest@npm:4.1.8\":\n",
        ),
        (Lockfile::Pnpm, "packages:\n  /vitest/0.34.6:\n"),
        (Lockfile::Pnpm, "packages:\n  /vitest@1.0.0:\n"),
        (Lockfile::Pnpm, "packages:\n  vitest@1.2.3:\n"),
        (
            Lockfile::Pnpm,
            "snapshots:\n  vitest@1.2.3(@types/node@20.1.0):\n",
        ),
        (
            Lockfile::Pnpm,
            "importers:\n  .:\n    devDependencies:\n      vitest:\n",
        ),
        (Lockfile::Pnpm, "packages:\n  '/vitest@1.0.0':\n"),
        // Another registry's host before the name (pnpm 5 and 6).
        (
            Lockfile::Pnpm,
            "lockfileVersion: '6.0'\npackages:\n  registry.npmmirror.com/vitest@0.34.6:\n",
        ),
        (
            Lockfile::Pnpm,
            "lockfileVersion: 5.4\npackages:\n  registry.npmmirror.com/vitest/0.34.6_jsdom@22.1.0:\n",
        ),
        (
            Lockfile::Pnpm,
            "lockfileVersion: 5.4\npackages:\n  localhost+4873/vitest/0.34.6:\n",
        ),
        // pnpm 11's two documents, the lockfile in the second.
        (
            Lockfile::Pnpm,
            "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\n---\nlockfileVersion: '9.0'\n\npackages:\n\n  vitest@1.0.0:\n    resolution: {integrity: x}\n",
        ),
        // A key too long for one line, and a message over several lines
        // whose own layout means nothing.
        (
            Lockfile::Pnpm,
            "snapshots:\n\n  ? a@1.0.0(b@1.0.0)\n  : dependencies:\n      b: 1.0.0\n\n  ? vitest@1.0.0(c@1.0.0)\n  : dependencies:\n      c: 1.0.0\n",
        ),
        (
            Lockfile::Pnpm,
            "packages:\n  a@1.0.0:\n    deprecated: |-\n      Use:\n            another\n    bundledDependencies:\n      - b\n  vitest@1.0.0:\n",
        ),
        (
            Lockfile::Pnpm,
            "lockfileVersion: 5.4\ndevDependencies:\n  vitest: 0.34.6\n",
        ),
        (
            Lockfile::Npm,
            "{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"node_modules/vitest\": {}\n  }\n}\n",
        ),
        (
            Lockfile::Npm,
            "{\"lockfileVersion\": 2, \"packages\": {\"node_modules/a/node_modules/vitest\": {}}}",
        ),
        // A one-line lockfile, as npm writes one for an unindented
        // `package.json`.
        (
            Lockfile::Npm,
            "{\"name\":\"x\",\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/vitest\":{\"version\":\"1.0.0\"}}}",
        ),
    ] {
        assert_eq!(
            lockfile_names_vitest(lock, lockfile(lock, text).as_bytes()),
            Some(true),
            "{text:?}"
        );
    }
    for (lock, text) in [
        (Lockfile::Yarn, "\"@vitest/coverage-v8@npm:1.0.0\":\n"),
        (Lockfile::Yarn, "vitest-environment-nuxt@^1.0.0:\n"),
        (
            Lockfile::Yarn,
            "vite@5:\n  dependencies:\n    vitest \"^1\"\n",
        ),
        (Lockfile::Pnpm, "packages:\n  /@vitest/coverage-v8@1.0.0:\n"),
        (
            Lockfile::Pnpm,
            "packages:\n  /x@1.0.0:\n    resolution: vitest@1\n",
        ),
        // A key outside `packages:` and `snapshots:` is no package entry.
        (Lockfile::Pnpm, "  /vitest/0.34.6:\n"),
        // Peer ranges install nothing (review run 1 on #395): jest-dom 6.x
        // and @vitest/eslint-plugin name vitest as a peer.
        (Lockfile::Pnpm, JEST_DOM_PNPM),
        (Lockfile::Pnpm, ESLINT_PLUGIN_PNPM),
        (Lockfile::Yarn, JEST_DOM_BERRY),
        (Lockfile::Yarn, ESLINT_PLUGIN_BERRY),
        (
            Lockfile::Pnpm,
            "importers:\n  .:\n    optionalDependencies:\n      vitest:\n        specifier: ^1\n",
        ),
        (
            Lockfile::Pnpm,
            "importers:\n  .:\n    peerDependencies:\n      vitest:\n        specifier: ^1\n",
        ),
        (
            Lockfile::Npm,
            "{\"lockfileVersion\": 3, \"packages\": {\"node_modules/@vitest/coverage-v8\": {}}}",
        ),
        (
            Lockfile::Npm,
            "{\"lockfileVersion\": 3, \"packages\": {\"node_modules/vitest-environment-nuxt\": {}}}",
        ),
        (
            Lockfile::Npm,
            "{\"lockfileVersion\": 3, \"packages\": {\"node_modules/vite\": {\"peerDependencies\": {\"vitest\": \"*\"}}}}",
        ),
    ] {
        assert_eq!(
            lockfile_names_vitest(lock, lockfile(lock, text).as_bytes()),
            Some(false),
            "{text:?}"
        );
    }
    // Git dependencies and other packages of a host that only look like it.
    for key in [
        "github.com/vitest/example/0123456789abcdef",
        "github.com/vitest/2048/0123456789abcdef",
        "registry.npmmirror.com/@vitest/ui@0.34.6",
        "registry.npmmirror.com/vitest-mock@0.34.6",
        "file:vendor/vitest@1.0.0",
    ] {
        let text = format!("lockfileVersion: '6.0'\npackages:\n  {key}:\n");
        assert_eq!(
            lockfile_names_vitest(Lockfile::Pnpm, text.as_bytes()),
            Some(false),
            "{key}"
        );
    }
    // A file the rule does not recognise decides nothing, whether it names
    // vitest or not (review run 2 of #395).
    let lfs = "version https://git-lfs.github.com/spec/v1\noid sha256:0123\nsize 1498966\n";
    let reindented = "lockfileVersion: '9.0'\n\nimporters:\n    .:\n        devDependencies:\n            vitest:\n                specifier: ^1\n                version: 1.0.0\n\npackages:\n    vitest@1.0.0:\n        resolution: {integrity: x}\n";
    for (lock, text) in [
        (Lockfile::Yarn, ""),
        (Lockfile::Pnpm, ""),
        (Lockfile::Npm, ""),
        (Lockfile::Yarn, lfs),
        (Lockfile::Pnpm, lfs),
        (Lockfile::Npm, lfs),
        (Lockfile::Yarn, "vitest@^1.0.0:\n  version \"1.0.0\"\n"),
        (Lockfile::Yarn, "vite@^5.0.0:\n  version \"5.0.0\"\n"),
        (Lockfile::Yarn, "# yarn lockfile v2\nvite@5:\n"),
        (Lockfile::Yarn, "__metadata:\n  version: 3\n"),
        (Lockfile::Yarn, "__metadata:\n  version: 11\n"),
        (Lockfile::Yarn, "__metadata:\n  cacheKey: 10\n"),
        (
            Lockfile::Yarn,
            "# yarn lockfile v1\nvite@5:\n    version \"5.0.0\"\n",
        ),
        (
            Lockfile::Yarn,
            "# yarn lockfile v1\nvite@5:\n  \tversion \"5.0.0\"\n",
        ),
        (
            Lockfile::Yarn,
            "# yarn lockfile v1\n<<<<<<< HEAD\nvite@5:\n  version \"5.0.0\"\n",
        ),
        (Lockfile::Pnpm, "packages:\n  vite@5.0.0:\n"),
        (
            Lockfile::Pnpm,
            "lockfileVersion: '10.0'\npackages:\n  vite@5.0.0:\n",
        ),
        (Lockfile::Pnpm, "lockfileVersion: 5.4-inlineSpecifiers\n"),
        (Lockfile::Pnpm, "packages:\n  lockfileVersion: '9.0'\n"),
        (
            Lockfile::Pnpm,
            "lockfileVersion: '9.0'\n---\npackages:\n  vite@5.0.0:\n",
        ),
        (Lockfile::Pnpm, reindented),
        (
            Lockfile::Pnpm,
            "lockfileVersion: '9.0'\npackages:\n- vite\n",
        ),
        (Lockfile::Pnpm, "{\"lockfileVersion\": \"9.0\"}\n"),
    ] {
        assert_eq!(
            lockfile_names_vitest(lock, text.as_bytes()),
            None,
            "{text:?}"
        );
    }
    // Through the judgement: undetermined, not `runner`.
    let mut pointer = candidate(&[("package.json", "{}"), ("yarn.lock", lfs)], &[]);
    let j = verdict(&mut pointer);
    assert_eq!(
        (j.verdict, j.why),
        (Verdict::Skip(Skip::Undetermined), Some(Why::Form))
    );
    // An npm lockfile of version 1 keys packages by bare name: undecided,
    // also on one line; and so is one the rule cannot read as JSON.
    for text in [
        "{\n  \"lockfileVersion\": 1,\n  \"dependencies\": {\"vitest\": {}}\n}\n",
        "{\"lockfileVersion\":1,\"dependencies\":{\"vitest\":{\"version\":\"1.0.0\"}}}",
        "{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"node_modules/vitest\": {\n",
        "{\"lockfileVersion\": 4, \"packages\": {}}",
        "{\"packages\": {\"node_modules/vitest\": {}}}",
        "[]",
    ] {
        assert_eq!(
            lockfile_names_vitest(Lockfile::Npm, text.as_bytes()),
            None,
            "{text:?}"
        );
    }
    assert_eq!(script_runs("node --test"), Some(Runner::NodeTest));
    assert_eq!(
        script_runs("node --test-reporter=spec --test test/"),
        Some(Runner::NodeTest)
    );
    assert_eq!(script_runs("TZ=UTC vitest run"), Some(Runner::Vitest));
    assert_eq!(script_runs("npx vitest"), Some(Runner::Vitest));
    assert_eq!(
        script_runs("yarn build && ./node_modules/.bin/vitest"),
        Some(Runner::Vitest)
    );
    assert_eq!(script_runs("node scripts/x.js; echo --test"), None);
    assert_eq!(script_runs("vitest-preview"), None);
    assert_eq!(script_runs("turbo run test"), None);
    assert_eq!(
        script_runner(br#"{"scripts": {"t": "node --test"}}"#),
        Ok(Some(Runner::NodeTest))
    );
    assert_eq!(script_runner(br#"{"name": "x"}"#), Ok(None));
    assert_eq!(script_runner(br#"{"scripts": {"t": 1}}"#), Err(Why::Form));
    assert_eq!(script_runner(br#"{"scripts": []}"#), Err(Why::Form));
    assert_eq!(script_runner(b"[]"), Err(Why::Form));
    assert_eq!(script_runner(b"{"), Err(Why::Form));
    // The runner through the judgement: a root script decides without the
    // lockfile; otherwise the lockfile does, read alone.
    let mut scripted = candidate(&[], &[]);
    assert_eq!(verdict(&mut scripted).verdict, Verdict::Pass);
    assert_eq!(scripted.reads, [Stage::Files]);
    let mut locked = candidate(&[("package.json", "{}")], &[]);
    assert_eq!(verdict(&mut locked).verdict, Verdict::Pass);
    assert_eq!(locked.reads, [Stage::Files, Stage::Lockfile]);
    let mut neither = candidate(
        &[
            ("package.json", "{}"),
            ("yarn.lock", "# yarn lockfile v1\nvite@5:\n"),
        ],
        &[],
    );
    assert_eq!(verdict(&mut neither).verdict, Verdict::Skip(Skip::Runner));
    // Extra: two root lockfiles and no deciding script.
    let mut two = candidate(&[("package.json", "{}"), ("package-lock.json", "{}")], &[]);
    let j = verdict(&mut two);
    assert_eq!(
        (j.verdict, j.why),
        (Verdict::Skip(Skip::Undetermined), Some(Why::Form))
    );
    // Two lockfiles, but a root script decides: passes.
    let mut decided = candidate(&[("package-lock.json", "{}")], &[]);
    assert_eq!(verdict(&mut decided).verdict, Verdict::Pass);
}

#[test]
fn screen_counts_once_in_order() {
    // No lockfile and no postgres: counted under `lockfile` only, with
    // nothing read.
    let mut mem = candidate(&[], &["yarn.lock", ".github/workflows/ci.yml"]);
    assert_eq!(verdict(&mut mem).verdict, Verdict::Skip(Skip::Lockfile));
    assert!(mem.reads.is_empty());
    // 513 test files and mysql:8: `test_files`.
    let many = tests(MAX_COUNTED_FILES + 1);
    let mut extra: Vec<(&str, &str)> = many.iter().map(|(p, b)| (p.as_str(), b.as_str())).collect();
    extra.push(("compose.yml", "    image: mysql:8\n"));
    let mut mem = candidate(&extra, &[]);
    let j = verdict(&mut mem);
    assert_eq!(j.verdict, Verdict::Skip(Skip::TestFiles));
    assert_eq!(j.test_files, Some(MAX_COUNTED_FILES as u64 + 2));
    // 512 in all passes, 0 fails.
    let many = tests(MAX_COUNTED_FILES - 1);
    let extra: Vec<(&str, &str)> = many.iter().map(|(p, b)| (p.as_str(), b.as_str())).collect();
    assert_eq!(verdict(&mut candidate(&extra, &[])).verdict, Verdict::Pass);
    assert_eq!(
        verdict(&mut candidate(&[], &["src/a.test.ts"])).verdict,
        Verdict::Skip(Skip::TestFiles)
    );
    // A lockfile that is a symlink, and no other: undetermined.
    let mut linked = candidate(&[], &["yarn.lock"]);
    linked.listing = Ok(listing_of(
        &["package.json", "src/a.test.ts", ".github/workflows/ci.yml"],
        &["yarn.lock"],
    ));
    assert_eq!(
        verdict(&mut linked).verdict,
        Verdict::Skip(Skip::Undetermined)
    );
    // A listing the source could not give whole: undetermined, bound.
    let mut truncated = candidate(&[], &[]);
    truncated.listing = Err(Why::Bound);
    let j = verdict(&mut truncated);
    assert_eq!(
        (j.verdict, j.why),
        (Verdict::Skip(Skip::Undetermined), Some(Why::Bound))
    );
}

#[test]
fn screen_licenses() {
    for id in [
        "MIT",
        "Apache-2.0",
        "AGPL-3.0",
        "GPL-3.0",
        "BSD-3-Clause",
        "ISC",
        "MPL-2.0",
    ] {
        assert!(license_passes(Some(id)), "{id}");
    }
    for id in [
        None,
        Some("NOASSERTION"),
        Some("CC0-1.0"),
        Some("WTFPL"),
        Some("BSD-4-Clause"),
        Some("mit"),
        Some("Elastic-2.0"),
        Some("BUSL-1.1"),
    ] {
        assert!(!license_passes(id), "{id:?}");
    }
}

// ------------------------------------------------------------ the client

/// A fake GitHub API: answers in order, every call recorded.
struct Fake {
    answers: RefCell<VecDeque<Result<Reply, Failure>>>,
    calls: RefCell<Vec<Call>>,
}

impl Fake {
    fn new(answers: Vec<Result<Reply, Failure>>) -> Fake {
        Fake {
            answers: RefCell::new(answers.into()),
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl Api for Fake {
    fn call(&self, call: &Call) -> Result<Reply, Failure> {
        self.calls.borrow_mut().push(call.clone());
        self.answers
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| panic!("no answer left for {}", call.target))
    }
}

/// A fake clock: sleeping moves it.
struct FakeClock(Cell<u64>);

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
    fn sleep_ms(&self, ms: u64) {
        self.0.set(self.0.get() + ms);
    }
}

fn ok(body: &str) -> Result<Reply, Failure> {
    Ok(Reply {
        status: 200,
        remaining: None,
        reset: None,
        retry_after: None,
        location: None,
        body: body.as_bytes().to_vec(),
    })
}

fn status(code: u16) -> Result<Reply, Failure> {
    Ok(Reply {
        status: code,
        remaining: None,
        reset: None,
        retry_after: None,
        location: None,
        body: b"{}".to_vec(),
    })
}

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn item(owner: &str, name: &str) -> PoolItem {
    PoolItem {
        owner: owner.to_owned(),
        name: name.to_owned(),
        default_branch: "main".to_owned(),
        license: Some("MIT".to_owned()),
        template: false,
    }
}

fn commits() -> Result<Reply, Failure> {
    ok(&format!("[{{\"sha\": \"{SHA}\"}}]"))
}

/// A tree of `entries` (path, size).
fn tree(entries: &[(&str, u64)], truncated: bool) -> Result<Reply, Failure> {
    let items: Vec<String> = entries
        .iter()
        .map(|(p, s)| {
            format!("{{\"path\": \"{p}\", \"mode\": \"100644\", \"type\": \"blob\", \"sha\": \"{SHA}\", \"size\": {s}}}")
        })
        .collect();
    ok(&format!(
        "{{\"sha\": \"{SHA}\", \"truncated\": {truncated}, \"tree\": [{}]}}",
        items.join(",")
    ))
}

/// A GraphQL answer with one blob per text.
fn blobs(texts: &[&str]) -> Result<Reply, Failure> {
    let fields: Vec<String> = texts
        .iter()
        .enumerate()
        .map(|(k, t)| {
            let text = boneli_json::to_string(&boneli_json::Value::from(*t)).expect("json");
            format!(
                "\"f{k}\": {{\"byteSize\": {}, \"isBinary\": false, \"isTruncated\": false, \"text\": {text}}}",
                t.len()
            )
        })
        .collect();
    ok(&format!(
        "{{\"data\": {{\"rateLimit\": {{\"cost\": 1}}, \"repository\": {{{}}}}}}}",
        fields.join(",")
    ))
}

const WORKFLOW: &str = "jobs:\n  t:\n    services:\n      db:\n        image: postgres:16\n";

/// The draw date of every fixture.
const DATE: &str = "2026-12-20";

/// `item` screened with no exclusion and no other candidate.
fn screened(s: &mut Screener<'_>, item: &PoolItem) -> Result<ScreenLine, Stop> {
    screen_candidate(s, item, &[], &[], &BTreeSet::new())
}

fn screener<'a>(api: &'a Fake, clock: &'a FakeClock) -> Screener<'a> {
    Screener::new(api, clock, DATE.to_owned())
}

/// The standard passing candidate's tree.
fn passing_tree() -> Result<Reply, Failure> {
    tree(
        &[
            (".github/workflows/ci.yml", WORKFLOW.len() as u64),
            ("package.json", VITEST_PACKAGE.len() as u64),
            ("src/a.test.ts", 1),
            ("yarn.lock", 10),
        ],
        false,
    )
}

#[test]
fn screen_screens_a_candidate_through_the_api() {
    let api = Fake::new(vec![
        commits(),
        passing_tree(),
        blobs(&[WORKFLOW, VITEST_PACKAGE]),
    ]);
    let clock = FakeClock(Cell::new(1_000_000));
    let mut s = screener(&api, &clock);
    let line = screened(&mut s, &item("acme", "app")).expect("screened");
    assert_eq!(line.verdict, Verdict::Pass);
    assert_eq!(line.commit.as_deref(), Some(SHA));
    assert_eq!(line.test_files, Some(1));
    assert_eq!(
        line.images,
        Some(ImageCounts {
            official: 1,
            ..ImageCounts::default()
        })
    );
    assert_eq!((line.rest, line.graphql), (2, 1));
    let calls = api.calls.borrow();
    assert!(
        calls[0]
            .target
            .starts_with("/repos/acme/app/commits?sha=main&until=2026-12-20T00:00:00Z&per_page=1")
    );
    assert!(
        calls[1]
            .target
            .starts_with(&format!("/repos/acme/app/git/trees/{SHA}?recursive=1"))
    );
    assert_eq!(calls[2].bucket, Bucket::Graphql);
    // The paths go as variables, never into the query text.
    let body = String::from_utf8(calls[2].body.clone().expect("a body")).expect("utf-8");
    assert!(body.contains(&format!("{SHA}:.github/workflows/ci.yml")));
    // Excluded and license skips call nothing.
    let excluded = screen_candidate(
        &mut s,
        &item("Acme", "App"),
        &[("acme".into(), "app".into())],
        &[],
        &BTreeSet::new(),
    )
    .expect("screened");
    assert_eq!(excluded.verdict, Verdict::Skip(Skip::Excluded));
    let mut template = item("x", "y");
    template.template = true;
    assert_eq!(
        screened(&mut s, &template).expect("screened").verdict,
        Verdict::Skip(Skip::Excluded)
    );
    let mut unlicensed = item("x", "y");
    unlicensed.license = Some("NOASSERTION".to_owned());
    assert_eq!(
        screened(&mut s, &unlicensed).expect("screened").verdict,
        Verdict::Skip(Skip::License)
    );
    assert_eq!(api.calls.borrow().len(), 3);
}

#[test]
fn screen_caps() {
    let clock = FakeClock(Cell::new(0));
    // QUERY_FILES workflow files are read in one query, one more is not.
    let names: Vec<String> = (0..=QUERY_FILES)
        .map(|k| format!(".github/workflows/w{k:03}.yml"))
        .collect();
    // package.json decides nothing, so the lockfile is read too.
    let run = |n_workflows: usize, sizes: u64, lock: u64| -> (Judgement, usize) {
        let mut entries: Vec<(&str, u64)> = names[..n_workflows]
            .iter()
            .map(|p| (p.as_str(), sizes))
            .collect();
        entries.extend([
            ("package.json", 2),
            ("src/a.test.ts", 1),
            ("yarn.lock", lock),
        ]);
        let mut answers = vec![tree(&entries, false)];
        // package.json is one of the query's files.
        if n_workflows < QUERY_FILES && sizes * n_workflows as u64 + 2 <= QUERY_BYTES {
            let mut texts = vec!["image: postgres"; n_workflows];
            texts.push("{}");
            answers.push(blobs(&texts));
            if lock <= LOCKFILE_BYTES {
                answers.push(ok("# yarn lockfile v1\nvitest@^1.0.0:\n"));
            }
        }
        let api = Fake::new(answers);
        let mut s = screener(&api, &clock);
        let j = s.judge_commit(&item("a", "b"), SHA).expect("no stop");
        let n = api.calls.borrow().len();
        (j, n)
    };
    let bound = (Verdict::Skip(Skip::Undetermined), Some(Why::Bound));
    // 99 workflows + package.json = 100 files: read.
    let (j, n) = run(QUERY_FILES - 1, 1, 1);
    assert_eq!((j.verdict, n), (Verdict::Pass, 3));
    // 100 workflows + package.json = 101: undetermined, no query sent.
    let (j, n) = run(QUERY_FILES, 1, 1);
    assert_eq!(((j.verdict, j.why), n), (bound, 1));
    // 4 MiB in all: read; one byte more: undetermined.
    let (j, n) = run(2, (QUERY_BYTES - 2) / 2, 1);
    assert_eq!((j.verdict, n), (Verdict::Pass, 3));
    let (j, n) = run(2, (QUERY_BYTES - 2) / 2 + 1, 1);
    assert_eq!(((j.verdict, j.why), n), (bound, 1));
    // A 64 MiB lockfile is read, one byte more is not.
    let (j, n) = run(1, 1, LOCKFILE_BYTES);
    assert_eq!((j.verdict, n), (Verdict::Pass, 3));
    let (j, n) = run(1, 1, LOCKFILE_BYTES + 1);
    assert_eq!(((j.verdict, j.why), n), (bound, 2));
    // A truncated tree.
    let api = Fake::new(vec![tree(&[("yarn.lock", 1)], true)]);
    let mut s = screener(&api, &clock);
    let j = s.judge_commit(&item("a", "b"), SHA).expect("no stop");
    assert_eq!(
        (j.verdict, j.why),
        (Verdict::Skip(Skip::Undetermined), Some(Why::Bound))
    );
    // A binary blob: the source's bound, which preflight does not sample,
    // since git gives the bytes the API withholds.
    let binary = ok(
        "{\"data\": {\"rateLimit\": {\"cost\": 1}, \"repository\": {\"f0\": {\"byteSize\": 9, \"isBinary\": true, \"isTruncated\": false, \"text\": null}, \"f1\": {\"byteSize\": 2, \"isBinary\": false, \"isTruncated\": false, \"text\": \"{}\"}}}}",
    );
    let api = Fake::new(vec![commits(), passing_tree(), binary]);
    let mut s = screener(&api, &clock);
    let line = screened(&mut s, &item("a", "b")).expect("a line");
    assert_eq!((line.verdict, line.why), bound);
    assert!(!sampled(&line));
    // A truncated blob.
    let truncated = ok(
        "{\"data\": {\"rateLimit\": {\"cost\": 1}, \"repository\": {\"f0\": {\"byteSize\": 9, \"isBinary\": false, \"isTruncated\": true, \"text\": \"x\"}, \"f1\": {\"byteSize\": 2, \"isBinary\": false, \"isTruncated\": false, \"text\": \"{}\"}}}}",
    );
    let api = Fake::new(vec![
        tree(
            &[
                (".github/workflows/a.yml", 9),
                ("package.json", 2),
                ("src/a.test.ts", 1),
                ("yarn.lock", 1),
            ],
            false,
        ),
        truncated,
    ]);
    let mut s = screener(&api, &clock);
    let j = s.judge_commit(&item("a", "b"), SHA).expect("no stop");
    assert_eq!(
        (j.verdict, j.why),
        (Verdict::Skip(Skip::Undetermined), Some(Why::Bound))
    );
}

#[test]
fn screen_api_failures_never_skip() {
    // A 5xx, then 200: judged.
    let api = Fake::new(vec![
        status(502),
        commits(),
        passing_tree(),
        blobs(&[WORKFLOW, VITEST_PACKAGE]),
    ]);
    let clock = FakeClock(Cell::new(0));
    let mut s = screener(&api, &clock);
    let line = screened(&mut s, &item("a", "b")).expect("judged");
    assert_eq!(line.verdict, Verdict::Pass);
    assert_eq!(line.rest, 3);
    // A connection failure, then 200: judged.
    let api = Fake::new(vec![
        Err(Failure::Connection),
        commits(),
        passing_tree(),
        blobs(&[WORKFLOW, VITEST_PACKAGE]),
    ]);
    let mut s = screener(&api, &clock);
    assert!(screened(&mut s, &item("a", "b")).is_ok());
    // A 5xx twice: the screen stops, no line.
    for second in [status(500), Err(Failure::Connection)] {
        let api = Fake::new(vec![commits(), status(503), second]);
        let mut s = screener(&api, &clock);
        assert!(matches!(
            screened(&mut s, &item("a", "b")),
            Err(Stop::Failed { .. })
        ));
    }
    // A 401 or a 403 without a rate limit stops at once.
    for code in [401, 403, 422] {
        let api = Fake::new(vec![status(code)]);
        let mut s = screener(&api, &clock);
        assert!(screened(&mut s, &item("a", "b")).is_err(), "{code}");
        assert_eq!(api.calls.borrow().len(), 1);
    }
    // A repository gone between the listing and its screen: its state.
    for code in [404, 409, 451] {
        let api = Fake::new(vec![status(code)]);
        let mut s = screener(&api, &clock);
        let line = screened(&mut s, &item("a", "b")).expect("a line");
        assert_eq!(
            (line.verdict, line.why),
            (Verdict::Skip(Skip::Undetermined), Some(Why::State))
        );
    }
    // A repository GitHub blocks, by a 451 or a 403 that holds the block:
    // its state, also when the answer carries an exhausted rate limit. The
    // next call goes on.
    let block = r#"{"message": "Repository access blocked", "block": {"reason": "tos", "created_at": "2026-12-01T00:00:00Z", "html_url": null}}"#;
    for code in [403, 451] {
        let reply = ok(block).map(|r| Reply {
            status: code,
            remaining: Some(0),
            reset: Some(1_600),
            ..r
        });
        let api = Fake::new(vec![
            reply,
            commits(),
            passing_tree(),
            blobs(&[WORKFLOW, VITEST_PACKAGE]),
        ]);
        let mut s = screener(&api, &clock);
        let before = clock.now_ms();
        let line = screened(&mut s, &item("a", "b")).expect("a line");
        assert_eq!(
            (line.verdict, line.why),
            (Verdict::Skip(Skip::Undetermined), Some(Why::State)),
            "{code}"
        );
        assert!(clock.now_ms() < before + 10_000, "no wait for a limit");
        let next = screened(&mut s, &item("c", "d")).expect("a line");
        assert_eq!(next.verdict, Verdict::Pass);
    }
    // A repository whose owner admits only listed IP addresses: its state
    // too, by the REST message and by the GraphQL error.
    let allow_list = r#"{"message": "Although you appear to have the correct authorization credentials, the `x` organization has an IP allow list enabled, and your IP address is not permitted to access this resource.", "documentation_url": "https://docs.github.com/rest"}"#;
    let refused = |extension: &str| {
        ok(&format!(
            r#"{{"data": {{"repository": null}}, "errors": [{{"type": "FORBIDDEN", "path": ["repository"], "extensions": {{"saml_failure": false, "ip_allow_list_failure": {extension}}}, "message": "x"}}]}}"#
        ))
    };
    for (answers, state) in [
        (
            vec![ok(allow_list).map(|r| Reply { status: 403, ..r })],
            true,
        ),
        (vec![commits(), passing_tree(), refused("true")], true),
        (vec![commits(), passing_tree(), refused("false")], false),
        (vec![commits(), passing_tree(), refused("\"true\"")], false),
        (
            vec![
                commits(),
                passing_tree(),
                ok(
                    r#"{"data": {"repository": null}, "errors": [{"type": "NOT_FOUND", "message": "x"}]}"#,
                ),
            ],
            true,
        ),
        (
            vec![
                commits(),
                passing_tree(),
                ok(
                    r#"{"data": {"repository": null}, "errors": [{"type": "NOT_FOUND", "message": "x"}, {"type": "INTERNAL", "message": "x"}]}"#,
                ),
            ],
            false,
        ),
    ] {
        let mut answers = answers;
        answers.extend([
            commits(),
            passing_tree(),
            blobs(&[WORKFLOW, VITEST_PACKAGE]),
        ]);
        let api = Fake::new(answers);
        let mut s = screener(&api, &clock);
        match screened(&mut s, &item("a", "b")) {
            Ok(line) if state => {
                assert_eq!(
                    (line.verdict, line.why),
                    (Verdict::Skip(Skip::Undetermined), Some(Why::State))
                );
                let next = screened(&mut s, &item("c", "d")).expect("a line");
                assert_eq!(next.verdict, Verdict::Pass);
            }
            Err(_) if !state => {}
            other => panic!("{state}: {:?}", other.map(|l| l.render())),
        }
    }
    // Any other 403 stops, whatever it says of a block.
    for body in [
        r#"{"message": "Resource not accessible by integration"}"#,
        r#"{"message": "the organization has an IP allow list enabled"}"#,
        r#"{"message": ["IP allow list enabled, not permitted to access this resource"]}"#,
        r#"{"message": "Repository access blocked"}"#,
        r#"{"message": "x", "block": null}"#,
        r#"{"message": "x", "block": "tos"}"#,
        "Repository access blocked",
    ] {
        let api = Fake::new(vec![ok(body).map(|r| Reply { status: 403, ..r })]);
        let mut s = screener(&api, &clock);
        assert!(screened(&mut s, &item("a", "b")).is_err(), "{body}");
    }
    // No commit at the cut: its state.
    let api = Fake::new(vec![ok("[]")]);
    let mut s = screener(&api, &clock);
    let line = screened(&mut s, &item("a", "b")).expect("a line");
    assert_eq!(line.why, Some(Why::State));
    // A 403 with a reset waits on the clock until the reset, then goes on.
    let clock = FakeClock(Cell::new(1_000_000));
    let limited = Ok(Reply {
        status: 403,
        remaining: Some(0),
        reset: Some(1_600),
        retry_after: None,
        location: None,
        body: b"{}".to_vec(),
    });
    let api = Fake::new(vec![
        limited,
        commits(),
        passing_tree(),
        blobs(&[WORKFLOW, VITEST_PACKAGE]),
    ]);
    let mut s = screener(&api, &clock);
    let line = screened(&mut s, &item("a", "b")).expect("judged");
    assert_eq!(line.verdict, Verdict::Pass);
    assert!(clock.now_ms() >= 1_601_000, "{}", clock.now_ms());
    // A 429 with retry-after waits that long.
    let clock = FakeClock(Cell::new(0));
    let api = Fake::new(vec![
        Ok(Reply {
            status: 429,
            remaining: None,
            reset: None,
            retry_after: Some(60),
            location: None,
            body: Vec::new(),
        }),
        commits(),
        passing_tree(),
        blobs(&[WORKFLOW, VITEST_PACKAGE]),
    ]);
    let mut s = screener(&api, &clock);
    assert!(screened(&mut s, &item("a", "b")).is_ok());
    assert!(clock.now_ms() >= 60_000);
    // GraphQL's rate limit answers 200 with an error.
    let clock = FakeClock(Cell::new(0));
    let api = Fake::new(vec![
        commits(),
        passing_tree(),
        Ok(Reply {
            status: 200,
            remaining: Some(0),
            reset: Some(100),
            retry_after: None,
            location: None,
            body: br#"{"errors": [{"type": "RATE_LIMITED", "message": "x"}]}"#.to_vec(),
        }),
        blobs(&[WORKFLOW, VITEST_PACKAGE]),
    ]);
    let mut s = screener(&api, &clock);
    assert_eq!(
        screened(&mut s, &item("a", "b")).expect("judged").verdict,
        Verdict::Pass
    );
    assert!(clock.now_ms() >= 101_000);
}

/// A 301 to `location`.
fn moved(location: Option<&str>) -> Result<Reply, Failure> {
    status(301).map(|r| Reply {
        location: location.map(str::to_owned),
        ..r
    })
}

/// The commits answer of `owner/name`, as GitHub names it now.
fn commits_of(repository: &str) -> Result<Reply, Failure> {
    ok(&format!(
        "[{{\"sha\": \"{SHA}\", \"url\": \"https://api.github.com/repos/{repository}/commits/{SHA}\"}}]"
    ))
}

const MOVED: &str = "https://api.github.com/repositories/42/commits?sha=main&per_page=1";

#[test]
fn screen_follows_a_rename_once() {
    let clock = FakeClock(Cell::new(0));
    for location in [
        MOVED,
        "https://api.github.com/repos/new-co/app.js/commits?per_page=1",
    ] {
        let api = Fake::new(vec![
            moved(Some(location)),
            commits_of("new-co/app.js"),
            passing_tree(),
            blobs(&[WORKFLOW, VITEST_PACKAGE]),
        ]);
        let mut s = screener(&api, &clock);
        let line = screened(&mut s, &item("acme", "app")).expect("screened");
        assert_eq!(line.verdict, Verdict::Pass);
        assert_eq!(
            (line.owner.as_str(), line.name.as_str()),
            ("new-co", "app.js")
        );
        assert_eq!(line.listed_as(), ("acme", "app"));
        assert_eq!((line.rest, line.graphql), (3, 1));
        let calls = api.calls.borrow();
        // The location's path with the screen's own query, then every call
        // under the new name.
        let path = location
            .strip_prefix("https://api.github.com")
            .and_then(|l| l.split('?').next())
            .expect("a path");
        assert_eq!(
            calls[1].target,
            format!("{path}?sha=main&until={DATE}T00:00:00Z&per_page=1")
        );
        assert!(
            calls[2]
                .target
                .starts_with("/repos/new-co/app.js/git/trees/")
        );
        let body = String::from_utf8(calls[3].body.clone().expect("a body")).expect("utf-8");
        assert!(
            body.contains("new-co") && !body.contains("acme"),
            "the old name is asked for"
        );
        // The log keeps both names.
        let mut numbered = line.clone();
        numbered.position = 1;
        let text = format!("{}{}", header(), numbered.render());
        assert_eq!(
            parse_screen_log(text.as_bytes(), DATE).expect("parsed").0,
            vec![numbered]
        );
    }
    // A repeated redirect, and a redirect of any later call, stop the
    // screen: no line.
    for answers in [
        vec![moved(Some(MOVED)), moved(Some(MOVED))],
        vec![
            moved(Some(MOVED)),
            commits_of("new-co/app"),
            moved(Some(MOVED)),
        ],
        vec![commits(), moved(Some(MOVED))],
        vec![commits(), passing_tree(), moved(Some(MOVED))],
    ] {
        let n = answers.len();
        let api = Fake::new(answers);
        let mut s = screener(&api, &clock);
        assert!(matches!(
            screened(&mut s, &item("acme", "app")),
            Err(Stop::Failed { .. })
        ));
        assert_eq!(api.calls.borrow().len(), n);
    }
    // So does one that names anything but a repository of api.github.com,
    // before another call is made, and every other redirect status.
    for location in [
        None,
        Some("https://example.com/repositories/42/commits"),
        Some("http://api.github.com/repositories/42/commits"),
        Some("https://api.github.com.example.com/repositories/42/commits"),
        Some("https://api.github.com@example.com/repositories/42/commits"),
        Some("/repositories/42/commits"),
        Some("https://api.github.com/repositories/42/pulls"),
        Some("https://api.github.com/repositories/4x/commits"),
        Some("https://api.github.com/repositories//commits"),
        Some("https://api.github.com/repos/a/b/c/commits"),
        Some("https://api.github.com/user/commits"),
    ] {
        let api = Fake::new(vec![moved(location)]);
        let mut s = screener(&api, &clock);
        assert!(
            screened(&mut s, &item("acme", "app")).is_err(),
            "{location:?}"
        );
        assert_eq!(api.calls.borrow().len(), 1, "{location:?}");
    }
    for code in [302, 303, 307, 308] {
        let redirect = moved(Some(MOVED)).map(|r| Reply { status: code, ..r });
        let api = Fake::new(vec![redirect]);
        let mut s = screener(&api, &clock);
        assert!(screened(&mut s, &item("acme", "app")).is_err(), "{code}");
        assert_eq!(api.calls.borrow().len(), 1, "{code}");
    }
    // A search is never redirected.
    let api = Fake::new(vec![moved(Some(MOVED))]);
    assert!(list_pool(&mut screener(&api, &clock), 0).is_err());
    // The new repository's commit must name it.
    let api = Fake::new(vec![moved(Some(MOVED)), commits()]);
    let mut s = screener(&api, &clock);
    assert!(screened(&mut s, &item("acme", "app")).is_err());
    // Gone, or without a commit at the cut, behind the redirect: its state.
    for answer in [status(404), ok("[]")] {
        let api = Fake::new(vec![moved(Some(MOVED)), answer]);
        let mut s = screener(&api, &clock);
        let line = screened(&mut s, &item("acme", "app")).expect("a line");
        assert_eq!(line.why, Some(Why::State));
        assert_eq!(line.owner, "acme");
    }
}

#[test]
fn screen_judges_a_renamed_repository_by_its_new_name() {
    let clock = FakeClock(Cell::new(0));
    let answers = || vec![moved(Some(MOVED)), commits_of("New-Co/App")];
    // Renamed to an excluded repository, the operator's or a public row.
    let new = [("new-co".to_owned(), "app".to_owned())];
    for (excluded, public) in [(&new[..], &[][..]), (&[][..], &new[..])] {
        let api = Fake::new(answers());
        let mut s = screener(&api, &clock);
        let line = screen_candidate(
            &mut s,
            &item("acme", "app"),
            excluded,
            public,
            &BTreeSet::new(),
        )
        .expect("screened");
        assert_eq!(line.verdict, Verdict::Skip(Skip::Excluded));
        assert_eq!(api.calls.borrow().len(), 2);
    }
    // Renamed to a candidate the walk holds under its own name: it is
    // screened there, not twice.
    let api = Fake::new(answers());
    let mut s = screener(&api, &clock);
    let known = BTreeSet::from(["acme/app".to_owned(), "new-co/app".to_owned()]);
    let line = screen_candidate(&mut s, &item("acme", "app"), &[], &[], &known).expect("screened");
    assert_eq!(
        (line.verdict, line.why),
        (Verdict::Skip(Skip::Undetermined), Some(Why::State))
    );
    assert_eq!(api.calls.borrow().len(), 2);

    // A whole draw in which every candidate was renamed, two of them to one
    // repository: the second is no row, the list keeps the pool's order by
    // the listed names, and the pool is not changed.
    let salt = salt();
    let owners: Vec<String> = (0..DRAWN_ROWS + 1).map(|k| format!("p{k}")).collect();
    let names: Vec<&str> = owners.iter().map(String::as_str).collect();
    let mut pools = vec![bare_pool(&names), bare_pool(&names), bare_pool(&names)];
    for i in pools.iter_mut().flat_map(|p| &mut p.items) {
        i.license = Some("MIT".to_owned());
    }
    let before = pools.clone();
    let mut answers = Vec::new();
    // New names in descending order of their hash, so that an order by the
    // new names would break.
    let mut new_names: Vec<String> = (0..DRAWN_ROWS).map(|k| format!("q{k}")).collect();
    new_names.sort_by_key(|n| std::cmp::Reverse(salted_hash(&salt, n, "r")));
    new_names.insert(1, new_names[0].clone());
    for (k, name) in new_names.iter().enumerate() {
        answers.push(moved(Some(MOVED)));
        answers.push(commits_of(&format!("{name}/r")));
        if k != 1 {
            answers.push(passing_tree());
            answers.push(blobs(&[WORKFLOW, VITEST_PACKAGE]));
        }
    }
    let api = Fake::new(answers);
    let mut s = screener(&api, &clock);
    let scratch = Scratch::new("screen-renamed");
    let dir = screen_dir(&scratch, "renamed");
    let drawn = screen_walk(&mut s, &dir, &salt, &pools, &[], &[]).expect("walked");
    assert_eq!(pools, before);
    assert!(!drawn.exhausted);
    assert_eq!(drawn.lines.len(), DRAWN_ROWS + 1);
    assert_eq!(drawn.lines[1].why, Some(Why::State));
    let text = render_list(
        &salt,
        1,
        DATE,
        "sha256-0123456789abcdef",
        &drawn.lines,
        &drawn.unions,
        false,
    );
    let commitment = commitment_of(TEST_SALT);
    let parse = |text: &str, public: &[(String, String)]| {
        crate::support::bench::inputs::parse_list(text, public, &[commitment.as_str()])
    };
    let list = parse(&text, &[]).expect("the harness reads the list");
    assert_eq!(list.rows.len(), DRAWN_ROWS);
    for row in &list.rows {
        assert!(row.owner.starts_with('q'), "the row has its new name");
        assert!(row.drawn_as().0.starts_with('p'), "and the listed one");
        assert!(row.url().contains("/q"));
        let identity = crate::support::bench::aggregate::Identity::of(&list);
        assert!(identity.named_in(&format!("x {}/r", row.drawn_as().0)));
    }
    // Preflight finds the rows in the log, and asks git for the new names.
    let failures = super::preflight_judgements(&list, &drawn.lines, &mut |owner, _, _| {
        let l = drawn.lines.iter().find(|l| l.owner == owner);
        super::GitJudged::Judged(judged_as(l.expect("a line by its new name")))
    });
    assert_eq!(failures, Vec::<String>::new());
    // The walk resumes over renamed lines by their listed names.
    let again = screen_walk(&mut s, &dir, &salt, &pools, &[], &[]).expect("walked");
    assert_eq!(again.lines, drawn.lines);
    // The list's rules of `listed`: another name than the url's, by
    // GitHub's name rules, no public row's, none twice, and in the order.
    let first = list.rows[0].drawn_as().0.to_owned();
    let second = list.rows[1].drawn_as().0.to_owned();
    let listed = |owner: &str| format!("listed = \"{owner}/r\"\n");
    for bad in [
        text.replace(&listed(&first), &listed(&list.rows[0].owner)),
        text.replace(&listed(&first), "listed = \"acme\"\n"),
        text.replace(&listed(&first), "listed = 1\n"),
        text.replace(&listed(&second), &listed(&first)),
        text.replace(&listed(&first), ""),
    ] {
        assert_ne!(bad, text);
        assert!(parse(&bad, &[]).is_err(), "{bad}");
    }
    assert!(parse(&text, &[(first, "r".to_owned())]).is_err());
}

/// The repository answer of `owner/name`, as GitHub names it now.
fn repository(owner: &str, name: &str) -> Result<Reply, Failure> {
    ok(&format!(
        "{{\"name\": \"{name}\", \"owner\": {{\"login\": \"{owner}\"}}}}"
    ))
}

#[test]
fn screen_excludes_both_names_of_a_renamed_repository() {
    let clock = FakeClock(Cell::new(0));
    let names = |names: &[(&str, &str)]| -> Vec<(String, String)> {
        names
            .iter()
            .map(|(o, n)| ((*o).to_owned(), (*n).to_owned()))
            .collect()
    };
    let moved_repository = "https://api.github.com/repositories/42";
    let given = names(&[
        ("old-co", "old"),
        ("same", "r"),
        ("gone", "r"),
        ("taken", "r"),
    ]);
    let api = Fake::new(vec![
        moved(Some(moved_repository)),
        repository("new-co", "new"),
        // Its own name in another case is no second name.
        repository("Same", "R"),
        status(404),
        status(451),
    ]);
    let mut s = screener(&api, &clock);
    let current = s.with_current_names(&given).expect("resolved");
    let mut expected = given.clone();
    expected.extend(names(&[("new-co", "new")]));
    assert_eq!(current, expected);
    let calls: Vec<String> = api
        .calls
        .borrow()
        .iter()
        .map(|c| c.target.clone())
        .collect();
    assert_eq!(
        calls,
        [
            "/repos/old-co/old",
            "/repositories/42",
            "/repos/same/r",
            "/repos/gone/r",
            "/repos/taken/r"
        ]
    );
    // The pool lists the new name, with no 301 to follow: excluded with no
    // call, the operator's name and a public row's alike; and so is the old.
    for (owner, name) in [("New-Co", "new"), ("old-co", "old"), ("gone", "r")] {
        for (excluded, public) in [(&current[..], &[][..]), (&[][..], &current[..])] {
            let line = screen_candidate(
                &mut s,
                &item(owner, name),
                excluded,
                public,
                &BTreeSet::new(),
            )
            .expect("screened");
            assert_eq!(line.verdict, Verdict::Skip(Skip::Excluded), "{owner}");
        }
    }
    assert_eq!(api.calls.borrow().len(), 5);
    // Everything else stops the screen, and names no repository.
    for answers in [
        vec![status(500), status(500)],
        vec![status(403)],
        vec![status(409)],
        vec![moved(None)],
        vec![moved(Some("https://example.com/repositories/42"))],
        vec![moved(Some(MOVED))],
        vec![moved(Some(moved_repository)), moved(Some(moved_repository))],
        vec![ok("{}")],
        vec![ok("[]")],
        vec![repository("new co", "x")],
    ] {
        let api = Fake::new(answers);
        let mut s = screener(&api, &clock);
        let stop = s
            .with_current_names(&names(&[("hidden-owner", "hidden-name")]))
            .expect_err("stopped");
        assert!(!stop.to_string().contains("hidden"), "{stop}");
        assert!(api.answers.borrow().is_empty());
    }
}

#[test]
fn screen_paces_its_calls() {
    // Three candidates' worth of REST calls take at least the pace.
    let mut answers = Vec::new();
    for _ in 0..3 {
        answers.extend([
            commits(),
            passing_tree(),
            blobs(&[WORKFLOW, VITEST_PACKAGE]),
        ]);
    }
    let api = Fake::new(answers);
    let clock = FakeClock(Cell::new(0));
    let mut s = screener(&api, &clock);
    for _ in 0..3 {
        screened(&mut s, &item("a", "b")).expect("judged");
    }
    // 6 REST calls, 5 gaps of 800 ms at least.
    assert!(clock.now_ms() >= 5 * 800, "{}", clock.now_ms());
}

// ------------------------------------------------------------ the pool

fn search_page(total: u64, names: &[(&str, &str)]) -> Result<Reply, Failure> {
    let items: Vec<String> = names
        .iter()
        .map(|(o, n)| {
            format!(
                "{{\"name\": \"{n}\", \"owner\": {{\"login\": \"{o}\"}}, \"default_branch\": \"main\", \"is_template\": false, \"license\": {{\"spdx_id\": \"MIT\"}}}}"
            )
        })
        .collect();
    ok(&format!(
        "{{\"total_count\": {total}, \"incomplete_results\": false, \"items\": [{}]}}",
        items.join(",")
    ))
}

#[test]
fn screen_slices_the_pool() {
    let clock = FakeClock(Cell::new(0));
    // The whole query holds 1,500: over the search's 1,000, so it is cut
    // by stars. Here the fake answers: whole count 1,500; [500, 999] 900
    // (read in 9 pages of 100); [1000, ∞) 600 (6 pages).
    let mut answers = vec![search_page(1_500, &[])];
    answers.push(search_page(900, &[]));
    let names: Vec<(String, String)> = (0..1_500)
        .map(|k| ("o".to_owned(), format!("r{k}")))
        .collect();
    for page in 0..9 {
        let slice: Vec<(&str, &str)> = names[page * 100..(page + 1) * 100]
            .iter()
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .collect();
        answers.push(search_page(900, &slice));
    }
    answers.push(search_page(600, &[]));
    for page in 0..6 {
        let slice: Vec<(&str, &str)> = names[900 + page * 100..900 + (page + 1) * 100]
            .iter()
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .collect();
        answers.push(search_page(600, &slice));
    }
    let api = Fake::new(answers);
    let mut s = screener(&api, &clock);
    let pool = list_pool(&mut s, 0).expect("listed");
    assert_eq!(pool.total, 1_500);
    assert_eq!(pool.items.len(), 1_500);
    let calls = api.calls.borrow();
    assert!(calls.iter().all(|c| c.bucket == Bucket::Search));
    assert!(
        calls[1].target.contains("stars%3A500..999"),
        "{}",
        calls[1].target
    );
    // 25 searches a minute at most.
    assert!(clock.now_ms() >= (calls.len() as u64 - 1) * 2_400);
    drop(calls);
    // A slice whose union falls one short of the total is read again.
    let mut answers = vec![search_page(3, &[])];
    answers.push(search_page(3, &[("o", "a"), ("o", "b")]));
    // The whole count read again: still 3. The slice's recount: 3, not
    // the 2 read, so read again.
    answers.push(search_page(3, &[]));
    answers.push(search_page(3, &[]));
    answers.push(search_page(3, &[("o", "a"), ("o", "b"), ("o", "c")]));
    let api = Fake::new(answers);
    let mut s = screener(&api, &clock);
    let pool = list_pool(&mut s, 0).expect("listed");
    assert_eq!(pool.items.len(), 3);
    // The query of each step.
    assert_eq!(
        pool_query(0, "2026-12-20"),
        "language:TypeScript stars:>=500 pushed:>=2026-09-21 archived:false fork:false"
    );
    assert_eq!(
        pool_query(2, "2026-12-20"),
        "language:TypeScript stars:>=200 pushed:>=2025-12-20 archived:false fork:false"
    );
    assert_eq!(days_before("2024-03-01", 1), "2024-02-29");
}

/// A fake search over a pool that moves while it is read: repositories
/// by star count, answered by the query's star range and page; after the
/// k-th answer to the whole query, `drift[k]` repositories join the pool
/// (`[1000, ∞)` slice) or, when negative, leave it.
struct Drifting {
    repos: RefCell<Vec<(u64, String)>>,
    drift: Vec<i64>,
    whole_reads: Cell<usize>,
    joined: Cell<usize>,
    calls: RefCell<Vec<Call>>,
}

impl Drifting {
    /// 900 repositories in `[500, 999]` and 600 in `[1000, ∞)`: step 0's
    /// pool is cut once by stars.
    fn new(drift: Vec<i64>) -> Drifting {
        let mut repos = Vec::new();
        for k in 0..900 {
            repos.push((500 + k % 500, format!("a{k}")));
        }
        for k in 0..600 {
            repos.push((1_000 + k, format!("b{k}")));
        }
        Drifting {
            repos: RefCell::new(repos),
            drift,
            whole_reads: Cell::new(0),
            joined: Cell::new(0),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn param<'t>(target: &'t str, key: &str) -> &'t str {
        let query = target.split_once('?').expect("a query").1;
        query
            .split('&')
            .find_map(|p| p.strip_prefix(key)?.strip_prefix('='))
            .expect("a parameter")
    }
}

impl Api for Drifting {
    fn call(&self, call: &Call) -> Result<Reply, Failure> {
        self.calls.borrow_mut().push(call.clone());
        let q = Drifting::param(&call.target, "q");
        let stars = q
            .split('+')
            .find_map(|t| t.strip_prefix("stars%3A"))
            .expect("a star range");
        let whole = stars == "%3E%3D500";
        let (lo, hi) = if let Some(lo) = stars.strip_prefix("%3E%3D") {
            (lo.parse::<u64>().expect("stars"), u64::MAX)
        } else if let Some((lo, hi)) = stars.split_once("..") {
            (lo.parse().expect("stars"), hi.parse().expect("stars"))
        } else {
            let n = stars.parse().expect("stars");
            (n, n)
        };
        let per_page: usize = Drifting::param(&call.target, "per_page")
            .parse()
            .expect("n");
        let page: usize = Drifting::param(&call.target, "page").parse().expect("n");
        let mut hits: Vec<(u64, String)> = self
            .repos
            .borrow()
            .iter()
            .filter(|(s, _)| (lo..=hi).contains(s))
            .cloned()
            .collect();
        hits.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let names: Vec<(&str, &str)> = hits
            .iter()
            .skip((page - 1) * per_page)
            .take(per_page)
            .map(|(_, n)| ("o", n.as_str()))
            .collect();
        let answer = search_page(hits.len() as u64, &names);
        if whole {
            let k = self.whole_reads.get();
            self.whole_reads.set(k + 1);
            let delta = self.drift.get(k).copied().unwrap_or(0);
            let mut repos = self.repos.borrow_mut();
            for _ in 0..delta.max(0) {
                let j = self.joined.get();
                self.joined.set(j + 1);
                repos.push((5_000 + j as u64, format!("new{j}")));
            }
            for _ in 0..(-delta).max(0) {
                let at = repos.iter().position(|(s, _)| *s >= 1_000).expect("one");
                repos.remove(at);
            }
        }
        answer
    }
}

fn whole_counts(api: &Drifting) -> usize {
    api.calls
        .borrow()
        .iter()
        .filter(|c| c.target.contains("stars%3A%3E%3D500+") && c.target.contains("per_page=1&"))
        .count()
}

#[test]
fn screen_lists_a_pool_that_moved_once() {
    let clock = FakeClock(Cell::new(0));
    // A repository joins, or leaves, the pool after its count is read and
    // before its slices are: the slices hold one more, or one fewer, than
    // that count. The count read again agrees with them, so that pool is
    // listed, with the count of the reading it agrees with.
    for (delta, total) in [(1, 1_501), (-1, 1_499)] {
        let api = Drifting::new(vec![delta]);
        let pool = list_pool(&mut Screener::new(&api, &clock, DATE.to_owned()), 0).expect("listed");
        assert_eq!(pool.total, total, "{delta}");
        assert_eq!(pool.items.len() as u64, total, "{delta}");
        assert_eq!(whole_counts(&api), 2, "{delta}");
    }
    // An unmoved pool is listed at its first count, which is read once.
    let api = Drifting::new(Vec::new());
    let pool = list_pool(&mut Screener::new(&api, &clock, DATE.to_owned()), 0).expect("listed");
    assert_eq!(pool.total, 1_500);
    assert_eq!(pool.items.len(), 1_500);
    assert_eq!(whole_counts(&api), 1);
}

#[test]
fn screen_refuses_a_pool_that_keeps_moving() {
    let clock = FakeClock(Cell::new(0));
    // A repository joins after every count of the whole query: no reading
    // of the count agrees with the slices read after it, so the listing
    // stops after its rereads.
    let api = Drifting::new(vec![1; 8]);
    let stop =
        list_pool(&mut Screener::new(&api, &clock, DATE.to_owned()), 0).expect_err("refused");
    assert!(stop.to_string().contains("after 3 rereads"), "{stop}");
    assert_eq!(whole_counts(&api), 4);
    // A slice that grows over 1,000 while the pool is read again stops it
    // at once: 401 join `[1000, ∞)`, which held 601, before its count is
    // read again.
    let api = Drifting::new(vec![1, 401]);
    let stop =
        list_pool(&mut Screener::new(&api, &clock, DATE.to_owned()), 0).expect_err("refused");
    assert!(stop.to_string().contains("grew over 1,000"), "{stop}");
}

#[test]
fn screen_lists_only_on_the_draw_date() {
    let scratch = Scratch::new("screen-date");
    let dir = scratch.path("screen");
    fs::create_dir(&dir).expect("dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
    let screen = ScreenDir::at(&dir);
    let clock = FakeClock(Cell::new(0));
    let api = Fake::new(vec![]);
    // The clock reads 1970-01-01: another date than the draw's.
    let mut s = screener(&api, &clock);
    match screen.pool(&mut s, 0) {
        Err(Stop::NotTheDrawDate) => {}
        other => panic!("{:?}", other.map(|p| p.total)),
    }
    assert!(api.calls.borrow().is_empty());
    // A pool written on the date is read back on any later day.
    let pool = super::screen::Pool {
        total: 2,
        items: vec![item("o", "a"), item("o", "b")],
    };
    write_pool(&dir.join("pool-0.tsv"), DATE, 0, &pool).expect("written");
    let mode = fs::metadata(dir.join("pool-0.tsv"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(screen.pool(&mut s, 0).expect("read").items, pool.items);
    let path = dir.join("pool-0.tsv");
    assert_eq!(read_pool(&path, DATE, 0).expect("read"), pool);
    // Another draw date and another step's query are refused, and a run
    // of another date stops on the file.
    let err = read_pool(&path, "2026-12-21", 0).expect_err("refused");
    assert!(err.contains("BONELI_BENCH_DRAW_DATE"), "{err}");
    let err = read_pool(&path, DATE, 1).expect_err("refused");
    assert!(err.contains("query"), "{err}");
    let mut next_day = Screener::new(&api, &clock, "2026-12-21".to_owned());
    assert!(matches!(
        screen.pool(&mut next_day, 0),
        Err(Stop::Failed { .. })
    ));
    // A pool file whose lines are not its total, and one without a date,
    // are refused.
    let text = fs::read_to_string(&path).expect("read");
    fs::write(&path, text.replace("total\t2", "total\t3")).expect("write");
    let err = read_pool(&path, DATE, 0).expect_err("refused");
    assert!(err.contains("total"), "{err}");
    fs::write(&path, "total\t1\no\ta\tmain\tMIT\t0\n").expect("write");
    let err = read_pool(&path, DATE, 0).expect_err("refused");
    assert!(err.contains("no draw date"), "{err}");
}

/// The first line of a screen log drawn on [`DATE`].
fn header() -> String {
    format!("date\t{DATE}\n")
}

fn line(position: u64, owner: &str, verdict: Verdict) -> ScreenLine {
    ScreenLine {
        step: 0,
        position,
        owner: owner.to_owned(),
        name: "r".to_owned(),
        listed: None,
        commit: Some(SHA.to_owned()),
        verdict,
        why: None,
        test_files: Some(3),
        images: Some(ImageCounts::default()),
        rest: 2,
        graphql: 1,
    }
}

#[test]
fn screen_resumes() {
    let a = line(1, "a", Verdict::Pass);
    let mut b = line(2, "b", Verdict::Skip(Skip::Runner));
    b.listed = Some(("old".to_owned(), "r.old".to_owned()));
    let head = header();
    let text = format!("{head}{}{}", a.render(), b.render());
    assert_eq!(
        parse_screen_log(text.as_bytes(), DATE).expect("parsed"),
        (vec![a.clone(), b.clone()], text.len())
    );
    // A torn last line is dropped: the log is good up to the line before,
    // and a torn header leaves nothing.
    let torn = format!("{head}{}{}", a.render(), &b.render()[..10]);
    assert_eq!(
        parse_screen_log(torn.as_bytes(), DATE).expect("parsed"),
        (vec![a.clone()], head.len() + a.render().len())
    );
    assert_eq!(
        parse_screen_log(&head.as_bytes()[..8], DATE).expect("parsed"),
        (Vec::new(), 0)
    );
    // A bad complete line is refused, naming its number.
    let bad = format!("{head}{}x\ty\n", a.render());
    assert!(
        parse_screen_log(bad.as_bytes(), DATE)
            .expect_err("refused")
            .contains("line 3")
    );
    // On disk: the torn tail is cut away and the candidate screened again.
    let scratch = Scratch::new("screen-resume");
    let screen = screen_dir(&scratch, "screen");
    let log = screen.path().join("screen.tsv");
    fs::write(&log, &torn).expect("write");
    let lines = screen.resume(DATE).expect("resumed");
    assert_eq!(lines, vec![a.clone()]);
    assert_eq!(
        fs::read(&log).expect("read"),
        format!("{head}{}", a.render()).as_bytes()
    );
    screen.append(DATE, &b).expect("appended");
    assert_eq!(
        screen.resume(DATE).expect("resumed"),
        vec![a.clone(), b.clone()]
    );
    // A torn header is cut away too, and the next line writes it whole.
    fs::write(&log, &head[..8]).expect("write");
    assert_eq!(screen.resume(DATE).expect("resumed"), Vec::new());
    screen.append(DATE, &a).expect("appended");
    assert_eq!(
        fs::read(&log).expect("read"),
        format!("{head}{}", a.render()).as_bytes()
    );
}

/// A screen directory belongs to one draw date (finding 4 of review run 1
/// on #395): a rerun on the next day would mix commits of two cuts.
#[test]
fn screen_refuses_a_directory_of_another_date() {
    let other = "2026-12-21";
    let a = line(1, "a", Verdict::Pass);
    let text = format!("{}{}", header(), a.render());
    let err = parse_screen_log(text.as_bytes(), other).expect_err("refused");
    assert!(err.contains("BONELI_BENCH_DRAW_DATE"), "{err}");
    let err = parse_screen_log(a.render().as_bytes(), DATE).expect_err("refused");
    assert!(err.contains("no draw date"), "{err}");
    // A whole directory, as the screen leaves it and preflight reads it.
    let scratch = Scratch::new("screen-other-date");
    let dir = screen_dir(&scratch, "screen");
    let pools = [bare_pool(&["a"]), bare_pool(&["a"]), bare_pool(&["a"])];
    for (step, pool) in pools.iter().enumerate() {
        let path = dir.path().join(format!("pool-{step}.tsv"));
        write_pool(&path, DATE, step as u8, pool).expect("written");
    }
    dir.append(DATE, &a).expect("appended");
    assert_eq!(
        finished_log(dir.path(), DATE, &salt()).expect("read"),
        vec![a.clone()]
    );
    assert!(finished_log(dir.path(), other, &salt()).is_err());
    assert!(matches!(dir.resume(other), Err(Stop::Failed { .. })));
    // The walk of another date stops before it screens anything.
    let api = Fake::new(Vec::new());
    let clock = FakeClock(Cell::new(0));
    let mut s = Screener::new(&api, &clock, other.to_owned());
    assert!(matches!(
        screen_walk(&mut s, &dir, &salt(), &pools, &[], &[]),
        Err(Stop::Failed { .. })
    ));
    assert_eq!(
        fs::read_to_string(dir.path().join("screen.tsv")).expect("read"),
        text
    );
    // One pool file of another date among three, a log of another date
    // beside three good pools, and a torn log: each refused.
    let pool1 = dir.path().join("pool-1.tsv");
    write_pool(&pool1, other, 1, &pools[1]).expect("written");
    let err = finished_log(dir.path(), DATE, &salt()).expect_err("refused");
    assert!(err.contains("pool-1.tsv"), "{err}");
    write_pool(&pool1, DATE, 1, &pools[1]).expect("written");
    let log = dir.path().join("screen.tsv");
    fs::write(&log, text.replace(DATE, other)).expect("write");
    let err = finished_log(dir.path(), DATE, &salt()).expect_err("refused");
    assert!(err.contains("screen.tsv"), "{err}");
    fs::write(&log, &text[..text.len() - 1]).expect("write");
    let err = finished_log(dir.path(), DATE, &salt()).expect_err("refused");
    assert!(err.contains("torn"), "{err}");
    // A line that is not the pools' candidate at its place (a hand-edited
    // log) is refused, also when the list would take it.
    for wrong in [
        ScreenLine {
            owner: "someone-else".to_owned(),
            ..a.clone()
        },
        ScreenLine {
            listed: Some(("invented".to_owned(), "r".to_owned())),
            ..a.clone()
        },
        ScreenLine {
            position: 2,
            ..a.clone()
        },
    ] {
        fs::write(&log, format!("{}{}", header(), wrong.render())).expect("write");
        let err = finished_log(dir.path(), DATE, &salt()).expect_err("refused");
        assert!(err.contains("not this walk's candidate"), "{err}");
        assert!(!err.contains("someone") && !err.contains("invented"));
    }
    let two = line(2, "b", Verdict::Pass);
    fs::write(&log, format!("{text}{}", two.render())).expect("write");
    let err = finished_log(dir.path(), DATE, &salt()).expect_err("refused");
    assert!(err.contains("more lines"), "{err}");
    // Two candidates in another order than their salted hashes'.
    let pair = bare_pool(&["a", "b"]);
    for step in 0..=2 {
        let path = dir.path().join(format!("pool-{step}.tsv"));
        write_pool(&path, DATE, step, &pair).expect("written");
    }
    let mut order = ["a", "b"];
    order.sort_by_key(|o| salted_hash(&salt(), o, "r"));
    let log_of = |owners: [&str; 2]| {
        format!(
            "{}{}{}",
            header(),
            line(1, owners[0], Verdict::Pass).render(),
            line(2, owners[1], Verdict::Pass).render()
        )
    };
    fs::write(&log, log_of(order)).expect("write");
    assert!(finished_log(dir.path(), DATE, &salt()).is_ok());
    fs::write(&log, log_of([order[1], order[0]])).expect("write");
    assert!(finished_log(dir.path(), DATE, &salt()).is_err());
    // The list's own date.
    let (_, list) = drawn_log();
    assert!(list.drawn_on(DATE).is_ok());
    assert!(list.drawn_on(other).is_err());
}

/// A pool of candidates the search lists with no license, so each is
/// skipped at once and no call is made for it.
fn bare_pool(owners: &[&str]) -> Pool {
    Pool {
        total: owners.len() as u64,
        items: owners
            .iter()
            .map(|o| PoolItem {
                license: None,
                ..item(o, "r")
            })
            .collect(),
    }
}

fn screen_dir(scratch: &Scratch, name: &str) -> ScreenDir {
    let dir = scratch.path(name);
    fs::create_dir(&dir).expect("dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
    ScreenDir::at(&dir)
}

#[test]
fn screen_walks_the_steps_in_salted_order() {
    let salt = salt();
    // Each step's pool holds the previous one's (ADR-078 D3): step 1 adds
    // `b0` and `b1` (and names `a1` in another case), step 2 adds `c0`, `c1`.
    let pools = vec![
        bare_pool(&["a0", "a1", "a2"]),
        bare_pool(&["a0", "A1", "a2", "b0", "b1"]),
        bare_pool(&["a0", "a1", "a2", "b0", "b1", "c0", "c1"]),
    ];
    let (steps, unions) = walk_order(&salt, &pools);
    assert_eq!(unions, vec![3, 5, 7]);
    let owners =
        |step: &Vec<PoolItem>| -> Vec<String> { step.iter().map(|i| i.owner.clone()).collect() };
    let by_hash = |names: &[&str]| -> Vec<String> {
        let mut names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        names.sort_by_key(|n| salted_hash(&salt, n, "r"));
        names
    };
    // A step walks only the candidates no earlier step holds, by ascending
    // salted hash.
    assert_eq!(owners(&steps[0]), by_hash(&["a0", "a1", "a2"]));
    assert_eq!(owners(&steps[1]), by_hash(&["b0", "b1"]));
    assert_eq!(owners(&steps[2]), by_hash(&["c0", "c1"]));

    // The walk screens every step in that order, with no pass: exhausted.
    let scratch = Scratch::new("screen-walk");
    let dir = screen_dir(&scratch, "walk");
    let api = Fake::new(Vec::new());
    let clock = FakeClock(Cell::new(0));
    let mut s = screener(&api, &clock);
    let drawn = screen_walk(&mut s, &dir, &salt, &pools, &[], &[]).expect("walked");
    assert!(drawn.exhausted);
    assert_eq!(drawn.unions, vec![3, 5, 7]);
    let walked: Vec<(u8, u64, String)> = drawn
        .lines
        .iter()
        .map(|l| (l.step, l.position, l.owner.clone()))
        .collect();
    let expected: Vec<(u8, u64, String)> = steps
        .iter()
        .enumerate()
        .flat_map(|(k, step)| {
            step.iter()
                .enumerate()
                .map(move |(p, i)| (k as u8, p as u64 + 1, i.owner.clone()))
        })
        .collect();
    assert_eq!(walked.len(), 7);
    assert_eq!(walked, expected);
    assert!(
        drawn
            .lines
            .iter()
            .all(|l| l.verdict == Verdict::Skip(Skip::License))
    );
    assert!(api.calls.borrow().is_empty());
    // A second run resumes from the whole log: the same lines, no new line.
    let log = fs::read(dir.path().join("screen.tsv")).expect("log");
    let again = screen_walk(&mut s, &dir, &salt, &pools, &[], &[]).expect("walked");
    assert_eq!(again.lines, drawn.lines);
    assert_eq!(fs::read(dir.path().join("screen.tsv")).expect("log"), log);
    // A log that is not this walk's prefix stops the run.
    let other = screen_dir(&scratch, "other");
    let mut wrong = drawn.lines[0].clone();
    wrong.owner = "someone-else".to_owned();
    other.append(DATE, &wrong).expect("appended");
    assert!(matches!(
        screen_walk(&mut s, &other, &salt, &pools, &[], &[]),
        Err(Stop::Failed { .. })
    ));
}

#[test]
fn screen_stops_at_the_eighteenth_pass() {
    let salt = salt();
    let owners: Vec<String> = (0..DRAWN_ROWS + 2).map(|k| format!("p{k}")).collect();
    let names: Vec<&str> = owners.iter().map(String::as_str).collect();
    // Every candidate has a license, so each one costs its three calls.
    let mut pools = vec![bare_pool(&names), bare_pool(&names), bare_pool(&names)];
    for pool in &mut pools {
        for i in &mut pool.items {
            i.license = Some("MIT".to_owned());
        }
    }
    let mut answers = Vec::new();
    for _ in 0..DRAWN_ROWS {
        answers.push(commits());
        answers.push(passing_tree());
        answers.push(blobs(&[WORKFLOW, VITEST_PACKAGE]));
    }
    let api = Fake::new(answers);
    let clock = FakeClock(Cell::new(0));
    let mut s = screener(&api, &clock);
    let scratch = Scratch::new("screen-stop");
    let dir = screen_dir(&scratch, "stop");
    let drawn = screen_walk(&mut s, &dir, &salt, &pools, &[], &[]).expect("walked");
    // It stops at the 18th pass: the 19th and 20th are never screened and
    // no later step is walked.
    assert!(!drawn.exhausted);
    assert_eq!(drawn.lines.len(), DRAWN_ROWS);
    assert!(drawn.lines.iter().all(|l| l.verdict == Verdict::Pass));
    assert!(drawn.lines.iter().all(|l| l.step == 0));
    assert_eq!(api.calls.borrow().len(), 3 * DRAWN_ROWS);
    let log = fs::read(dir.path().join("screen.tsv")).expect("log");
    assert_eq!(
        parse_screen_log(&log, DATE).expect("parsed").0,
        drawn.lines,
        "every line is in the log"
    );
}

#[test]
fn screen_writes_a_list_the_harness_reads() {
    let salt = salt();
    let commitment = commitment_of(TEST_SALT);
    let mut lines = Vec::new();
    // 18 passes in salted order and a few skips.
    let mut owners: Vec<String> = (0..30).map(|k| format!("acme{k}")).collect();
    owners.sort_by_key(|o| crate::support::bench::salted_hash(&salt, o, "r"));
    for (k, owner) in owners.iter().enumerate() {
        let verdict = if k % 5 == 4 {
            Verdict::Skip(Skip::Runner)
        } else {
            Verdict::Pass
        };
        lines.push(line(k as u64 + 1, owner, verdict));
        if lines.iter().filter(|l| l.verdict == Verdict::Pass).count() == 18 {
            break;
        }
    }
    let text = render_list(
        &salt,
        1,
        DATE,
        "sha256-0123456789abcdef",
        &lines,
        &[6_828, 11_887, 15_924],
        false,
    );
    let list = crate::support::bench::inputs::parse_list(&text, &[], &[commitment.as_str()])
        .expect("the harness reads the list");
    assert_eq!(list.rows.len(), 18);
    assert_eq!(list.screen.runner, (lines.len() - 18) as u64);
    assert_eq!(list.screen.pool, 6_828);
    assert!(!text.contains(TEST_SALT) || text.contains(&format!("salt = \"{TEST_SALT}\"")));
    // The exclusion file's form.
    assert_eq!(
        parse_exclusions("acme/app\nO-w-n/na.me_x\n").expect("parsed"),
        vec![
            ("acme".to_owned(), "app".to_owned()),
            ("o-w-n".to_owned(), "na.me_x".to_owned())
        ]
    );
    for bad in [
        "acme",
        "acme/app/x",
        "https://github.com/acme/app",
        " acme/app",
        "acme/..",
    ] {
        assert!(parse_exclusions(bad).is_err(), "{bad:?}");
    }
    // A classic token, and an Actions token of more than 255 bytes.
    assert!(GITHUB_TOKEN_BYTES.contains(&40) && GITHUB_TOKEN_BYTES.contains(&300));
}

// ------------------------------------------------------------ preflight

#[test]
fn preflight_rejudges_by_git() {
    let pass = line(1, "a", Verdict::Pass);
    // The git tree gives `other_database`: refused, naming the row.
    let mut mem = candidate(&[("compose.yml", "    image: mysql:8\n")], &[]);
    let judged = verdict(&mut mem);
    let err = rejudge("p01", &pass, &judged).expect_err("refused");
    assert!(err.contains("p01"), "{err}");
    // 499 test files where the screen counted 500: refused.
    let mut screened = pass.clone();
    screened.test_files = Some(500);
    let many = tests(498);
    let extra: Vec<(&str, &str)> = many.iter().map(|(p, b)| (p.as_str(), b.as_str())).collect();
    let judged = verdict(&mut candidate(&extra, &[]));
    assert_eq!(judged.test_files, Some(499));
    let err = rejudge("p01", &screened, &judged).expect_err("refused");
    assert!(err.contains("test files"), "{err}");
    // Equal: accepted.
    let judged = verdict(&mut candidate(&[], &[]));
    let mut same = pass.clone();
    same.test_files = judged.test_files;
    same.images = judged.images;
    rejudge("p01", &same, &judged).expect("agrees");
    // A sampled skip whose git verdict differs: refused, naming the class.
    let skip = line(2, "b", Verdict::Skip(Skip::Runner));
    let err = rejudge("sample", &skip, &judged).expect_err("refused");
    assert!(err.contains("runner"), "{err}");
}

/// A screen log of 18 passes in salted order with skips among them, and
/// the list rendered from it.
fn drawn_log() -> (Vec<ScreenLine>, crate::support::bench::inputs::List) {
    let salt = salt();
    let mut owners: Vec<String> = (0..26).map(|k| format!("acme{k}")).collect();
    owners.sort_by_key(|o| crate::support::bench::salted_hash(&salt, o, "r"));
    let skips = [
        (2, Skip::Runner),
        (5, Skip::Runner),
        (7, Skip::Runner),
        (9, Skip::Excluded),
        (11, Skip::Lockfile),
        (13, Skip::Undetermined),
        (15, Skip::Undetermined),
        (17, Skip::License),
    ];
    let lines: Vec<ScreenLine> = owners
        .iter()
        .enumerate()
        .map(|(k, owner)| {
            let verdict = skips
                .iter()
                .find(|(at, _)| *at == k)
                .map_or(Verdict::Pass, |(_, s)| Verdict::Skip(*s));
            let mut l = line(k as u64 + 1, owner, verdict);
            if k == 13 {
                l.why = Some(Why::Bound);
            }
            if k == 15 {
                l.why = Some(Why::Form);
            }
            l
        })
        .collect();
    let text = render_list(
        &salt,
        1,
        DATE,
        "sha256-0123456789abcdef",
        &lines,
        &[26],
        false,
    );
    let list =
        crate::support::bench::inputs::parse_list(&text, &[], &[commitment_of(TEST_SALT).as_str()])
            .expect("the list");
    (lines, list)
}

fn judged_as(line: &ScreenLine) -> Judgement {
    let mut j = Judgement::skipped(Skip::Runner);
    j.verdict = line.verdict;
    j.why = line.why;
    j.test_files = line.test_files;
    j.images = line.images;
    j
}

#[test]
fn preflight_judges_rows_and_samples_by_class() {
    let (lines, list) = drawn_log();
    assert_eq!(list.rows.len(), 18);
    // Git agrees with every line: no failure; the passes and 2 runner
    // skips, 1 lockfile skip and 1 undetermined of form are judged, never
    // an excluded, license or bound line.
    let mut asked = Vec::new();
    let failures = super::preflight_judgements(&list, &lines, &mut |owner, _, _| {
        asked.push(owner.to_owned());
        let l = lines.iter().find(|l| l.owner == owner).expect("a line");
        super::GitJudged::Judged(judged_as(l))
    });
    assert_eq!(failures, Vec::<String>::new());
    assert_eq!(asked.len(), 18 + 2 + 1 + 1);
    // A row whose listed name is not its pass's (QA round 2 of #395).
    for listed in [Some(("other".to_owned(), "r".to_owned())), None] {
        let mut wrong = list.clone();
        wrong.rows[0].listed = listed.clone();
        if wrong.rows[0].listed == lines[0].listed {
            wrong.rows[0].listed = Some((lines[0].owner.clone(), "renamed".to_owned()));
        }
        let failures = super::preflight_judgements(&wrong, &lines, &mut |owner, _, _| {
            let l = lines.iter().find(|l| l.owner == owner).expect("a line");
            super::GitJudged::Judged(judged_as(l))
        });
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].contains("the list's row is not the screen log's pass"),
            "{failures:?}"
        );
    }
    for k in [7, 9, 13, 17] {
        assert!(!asked.contains(&lines[k].owner), "line {k} was sampled");
    }
    // The second runner skip's tree is over the workspace's cap: the third
    // replaces it.
    let mut asked = Vec::new();
    let second = lines[5].owner.clone();
    let failures = super::preflight_judgements(&list, &lines, &mut |owner, _, _| {
        asked.push(owner.to_owned());
        if owner == second {
            return super::GitJudged::TooLarge;
        }
        let l = lines.iter().find(|l| l.owner == owner).expect("a line");
        super::GitJudged::Judged(judged_as(l))
    });
    assert_eq!(failures, Vec::<String>::new());
    assert!(asked.contains(&lines[7].owner));
    // A sample git cannot fetch, or whose commit is gone, is replaced too
    // (review run 2 of #395): one lost repository does not fail every run.
    let by_owner = |owner: &str| {
        let l = lines.iter().find(|l| l.owner == owner).expect("a line");
        super::GitJudged::Judged(judged_as(l))
    };
    let failing = |owners: &[usize], failure: fn() -> super::GitJudged| {
        let lost: Vec<&str> = owners.iter().map(|k| lines[*k].owner.as_str()).collect();
        let mut samples = Vec::new();
        let failures = super::preflight_judgements(&list, &lines, &mut |owner, _, _| {
            if !list.rows.iter().any(|r| r.owner == owner) {
                samples.push(owner.to_owned());
            }
            if lost.contains(&owner) {
                return failure();
            }
            by_owner(owner)
        });
        (failures, samples)
    };
    // The runner skips are lines 2, 5 and 7, the lockfile skip 11, the
    // undetermined one of form 15.
    for failure in [|| super::GitJudged::Fetch, || super::GitJudged::Unknown] {
        let (failures, samples) = failing(&[5], failure);
        assert_eq!(failures, Vec::<String>::new());
        assert!(samples.contains(&lines[7].owner));
        // MAX_REPLACED of them, the class's third judged alone: min(2, 3
        // candidates less 2 replaced).
        let (failures, samples) = failing(&[2, 5], failure);
        assert_eq!(failures, Vec::<String>::new());
        assert!(samples.contains(&lines[7].owner));
        // One more is an outage: refused at once, with no further fetch
        // (the lockfile skip was judged before them).
        let (failures, samples) = failing(&[2, 5, 7], failure);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("outage"), "{failures:?}");
        assert_eq!(samples.len(), 4, "{samples:?}");
        // The network drops after the drawn rows: every sample fails, the
        // only lockfile skip and two runner skips, and no more is asked.
        let (failures, samples) = failing(&[2, 5, 7, 11, 15], failure);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[1].contains("outage"), "{failures:?}");
        assert_eq!(samples.len(), super::screen::MAX_REPLACED + 1);
        // A class left with none judged is refused, by class.
        let (failures, _) = failing(&[11], failure);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("no lockfile skip"), "{failures:?}");
        assert!(
            failures[0].contains("1 of them not fetched"),
            "{failures:?}"
        );
    }
    // Trees over the cap are no outage: replaced without counting, also
    // beside as many failed fetches as may be replaced.
    let failures = super::preflight_judgements(&list, &lines, &mut |owner, _, _| {
        if owner == lines[11].owner {
            return super::GitJudged::TooLarge;
        }
        if [2, 5].iter().any(|k| lines[*k].owner == owner) {
            return super::GitJudged::Fetch;
        }
        by_owner(owner)
    });
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("no lockfile skip"), "{failures:?}");
    assert!(
        failures[0].contains("0 of them not fetched"),
        "{failures:?}"
    );
    let (failures, _) = failing(&[2, 5], || super::GitJudged::TooLarge);
    assert_eq!(failures, Vec::<String>::new());
    let (failures, samples) = failing(&[2, 5, 7, 11, 15], || super::GitJudged::TooLarge);
    assert_eq!(failures.len(), 3, "{failures:?}");
    assert_eq!(samples.len(), 5);
    assert!(failures.iter().all(|f| !f.contains("acme")), "{failures:?}");
    // The cap is the workspace's, over the nodes the agent pod's copy-in
    // counts: entries, implied directories, the generated `.git`'s 12 and
    // the binary layer's mount point.
    let cap = boneli_workspace::DEFAULT_MAX_NODES;
    let top = |n: usize| boneli_app::TreeFiles {
        files: (0..n)
            .map(|k| boneli_app::RelativePath::parse(&format!("f{k:06}")).expect("a path"))
            .collect(),
        ..Default::default()
    };
    assert!(!super::over_node_cap(&top(cap - 13)));
    assert!(super::over_node_cap(&top(cap - 12)));
    // Half the cap in entries, each in a directory of its own: under the
    // cap by entries alone, over it as the snapshot counts.
    let nested = boneli_app::TreeFiles {
        files: (0..cap / 2)
            .map(|k| boneli_app::RelativePath::parse(&format!("d{k:06}/f")).expect("a path"))
            .collect(),
        ..Default::default()
    };
    assert!(nested.files.len() + nested.others.len() <= cap);
    assert!(super::over_node_cap(&nested));
    // A drawn row git judges `other_database`, and a runner skip git
    // passes: both refused, by row id and by class, naming no owner.
    let row = lines[0].owner.clone();
    let skip = lines[2].owner.clone();
    let failures = super::preflight_judgements(&list, &lines, &mut |owner, _, _| {
        let l = lines.iter().find(|l| l.owner == owner).expect("a line");
        let mut j = judged_as(l);
        if owner == row {
            j.verdict = Verdict::Skip(Skip::OtherDatabase);
        }
        if owner == skip {
            j.verdict = Verdict::Pass;
        }
        super::GitJudged::Judged(j)
    });
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert!(failures[0].starts_with("p01:"), "{failures:?}");
    assert!(failures[1].contains("runner"), "{failures:?}");
    assert!(failures.iter().all(|f| !f.contains("acme")), "{failures:?}");
    // A drawn row whose commit git does not fetch fails; a log whose
    // passes are not the list's rows fails before any fetch.
    let failures = super::preflight_judgements(&list, &lines, &mut |owner, _, _| {
        if owner == row {
            return super::GitJudged::Fetch;
        }
        let l = lines.iter().find(|l| l.owner == owner).expect("a line");
        super::GitJudged::Judged(judged_as(l))
    });
    assert_eq!(failures, ["p01: the commit could not be fetched"]);
    let failures = super::preflight_judgements(&list, &lines, &mut |owner, _, _| {
        if owner == row {
            return super::GitJudged::TooLarge;
        }
        let l = lines.iter().find(|l| l.owner == owner).expect("a line");
        super::GitJudged::Judged(judged_as(l))
    });
    assert_eq!(failures, ["p01: the tree is over the workspace's cap"]);
    let mut fewer = lines.clone();
    fewer.retain(|l| l.owner != row);
    let failures = super::preflight_judgements(&list, &fewer, &mut |_, _, _| {
        panic!("no fetch before the log matches the list")
    });
    assert_eq!(failures.len(), 1, "{failures:?}");
}
