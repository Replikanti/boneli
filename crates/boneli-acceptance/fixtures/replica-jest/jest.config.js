// The jest fixture's configuration (ADR-077): Node's environment, no
// transform (the tests are plain CommonJS), and every `.test.js` under
// the workspace root as a test file.
module.exports = {
  rootDir: ".",
  testEnvironment: "node",
  transform: {},
  testRegex: "\\.test\\.js$",
};
