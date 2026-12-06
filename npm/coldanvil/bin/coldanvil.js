#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { resolveBinary } from "../index.mjs";

let binPath;
try {
  binPath = resolveBinary();
} catch (err) {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`coldanvil: ${msg}\n`);
  process.exit(127);
}

const result = spawnSync(binPath, process.argv.slice(2), {
  stdio: "inherit",
});

if (result.error) {
  process.stderr.write(`coldanvil: failed to execute ${binPath}: ${result.error.message}\n`);
  process.exit(1);
}

if (result.signal) {
  process.stderr.write(`coldanvil: terminated by signal ${result.signal}\n`);
  process.exit(128);
}

process.exit(result.status ?? 1);
