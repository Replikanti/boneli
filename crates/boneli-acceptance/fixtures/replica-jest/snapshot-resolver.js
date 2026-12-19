// The jest fixture's snapshot resolver (#375): a test file directly in a
// `resolved/` folder keeps its snapshots in `<name>.expected.txt` beside
// it, every other test at jest's default path. It stands in for a
// project's own resolver that maps snapshots onto a file the repository
// already holds, which a fix can rewrite.
const path = require("path");

const TEST = ".test.js";
const EXPECTED = ".expected.txt";
const resolved = (p) => path.basename(path.dirname(p)) === "resolved";

module.exports = {
  resolveSnapshotPath: (testPath, extension) =>
    resolved(testPath) && testPath.endsWith(TEST)
      ? testPath.slice(0, -TEST.length) + EXPECTED
      : path.join(path.dirname(testPath), "__snapshots__", path.basename(testPath) + extension),
  resolveTestPath: (snapshotPath, extension) =>
    resolved(snapshotPath) && snapshotPath.endsWith(EXPECTED)
      ? snapshotPath.slice(0, -EXPECTED.length) + TEST
      : path.resolve(path.dirname(snapshotPath), "..", path.basename(snapshotPath, extension)),
  testPathForConsistencyCheck: "resolved/consistency.test.js",
};
