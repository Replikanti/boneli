// Starts the fixture's app (#292): a server on a free port, left in a
// global. Each start adds its process id to a file, and a process that
// ends because nothing is left to do adds a line to another: Node sends
// `beforeExit` then, and not after a `process.exit()`. `faults.json` says
// what goes wrong; the pod test writes it.
const fs = require("fs");
const http = require("http");
const path = require("path");

module.exports = async () => {
  const faults = JSON.parse(fs.readFileSync(path.join(__dirname, "faults.json"), "utf8"));
  fs.appendFileSync("/tmp/boneli-app-boots", `${process.pid}\n`);
  if (faults.boot) throw new Error("the app does not start");
  const server = http.createServer((request, response) => {
    // No connection is kept: Node's server ends an idle one after 5 s, and
    // on a slow machine the next file's request then fails on it.
    response.setHeader("Connection", "close");
    response.end(JSON.stringify({ pid: process.pid, path: request.url }));
  });
  await new Promise((done, failed) => {
    server.once("error", failed);
    server.listen(0, "127.0.0.1", done);
  });
  process.once("beforeExit", () => fs.appendFileSync("/tmp/boneli-app-ends", "by itself\n"));
  globalThis.app = {
    faults,
    server,
    url: `http://127.0.0.1:${server.address().port}`,
    crash: () => process.reallyExit(1),
  };
};
