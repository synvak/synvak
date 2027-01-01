#!/usr/bin/env node
// Runs the native synvak binary from the package for this platform.
// Nothing here runs at install time: the packages have no lifecycle scripts.
"use strict";

const { spawn } = require("node:child_process");
const path = require("node:path");

const name = `@synvak/${process.platform}-${process.arch}`;
const file = process.platform === "win32" ? "synvak.exe" : "synvak";

// Exit code 3 is the environment error of ADR-0009.
function fail(message) {
  console.error(`error: ${message}`);
  process.exit(3);
}

// Node also looks for packages in NODE_PATH. A relative entry would point into
// the current directory, which can be the hostile repository.
const nodePath = (process.env.NODE_PATH ?? "").split(path.delimiter);
if (nodePath.some((entry) => entry !== "" && !path.isAbsolute(entry))) {
  fail("NODE_PATH has a relative path, which could run code from this directory");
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

const child = spawn(binary, process.argv.slice(2), { stdio: "inherit" });
const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
const forward = (signal) => child.kill(signal);
for (const signal of signals) {
  process.on(signal, forward);
}
child.on("error", (error) => fail(`cannot run ${binary}: ${error.message}`));
child.on("exit", (code, signal) => {
  process.exitCode = code ?? 3;
  if (signal) {
    // Without the handlers, the same signal ends this process too.
    for (const name of signals) {
      process.off(name, forward);
    }
    process.kill(process.pid, signal);
  }
});
