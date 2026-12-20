// The jest fixture's configuration (ADR-077): Node's environment, no
// transform (the tests are plain CommonJS), and every `.test.js` under
// the workspace root as a test file. One `moduleNameMapper` entry, in
// the form Twenty's server uses for `src/` (ADR-096, D1): a `mapped/`
// path loads from `scratch/`, so a scratch file can load a mapped module
// that is not there. A snapshot resolver (#375): a test file directly in
// a `resolved/` folder keeps its snapshots in a file of the repository
// beside it, as a project's own resolver may.
module.exports = {
  rootDir: ".",
  testEnvironment: "node",
  transform: {},
  testRegex: "\\.test\\.js$",
  snapshotResolver: "<rootDir>/snapshot-resolver.js",
  moduleNameMapper: { "^mapped/(.*)": "<rootDir>/scratch/$1" },
};
