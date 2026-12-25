// The configuration of the fixture's second suite (#292), as a repository
// writes one for tests that need its running app: a `globalSetup` starts
// the app and leaves it in a global. jest runs that in its own process,
// and the tests in a worker, so with a worker the global is not there
// (ADR-125, D3). `fixtures/replica-jest-app.toml` wraps this
// configuration.
module.exports = {
  rootDir: "..",
  testEnvironment: "node",
  transform: {},
  // A first request can take longer than jest's 5 s where the processor is
  // shared by many. The suite's own limit is 300 s.
  testTimeout: 60000,
  testRegex: "\\.app-spec\\.js$",
  globalSetup: "<rootDir>/app/setup.js",
  globalTeardown: "<rootDir>/app/teardown.js",
};
