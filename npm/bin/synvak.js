#!/usr/bin/env node
// Runs the native synvak binary from the package for this platform.
// Nothing here runs at install time: the packages have no lifecycle scripts.
"use strict";

const { spawnSync } = require("node:child_process");

const name = `@synvak/${process.platform}-${process.arch}`;
const file = process.platform === "win32" ? "synvak.exe" : "synvak";

// Exit code 3 is the environment error of ADR-0009.
function fail(message) {
  console.error(`error: ${message}`);
  process.exit(3);
}

let binary;
try {
  // Resolved from this file, never from the directory being analyzed.
  binary = require.resolve(`${name}/bin/${file}`);
} catch {
  fail(
    `the package ${name} is not installed. Either synvak has no npm build for ` +
      "this platform, or optional dependencies were skipped. " +
      "Other ways to install: https://github.com/synvak/synvak#installation",
  );
}

const result = spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  fail(`cannot run ${binary}: ${result.error.message}`);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exitCode = result.status ?? 3;
