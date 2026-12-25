// Writes down which test file runs, in the order they run.
const fs = require("fs");
const path = require("path");

module.exports = (file) => fs.appendFileSync("/tmp/boneli-app-order", `${path.basename(file)}\n`);
