import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import coldanvil, {
  bench,
  demo,
  freeze,
  hygiene,
  resolveBinary,
  version,
} from "./index.mjs";

const PKG_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(PKG_DIR, "..", "..");
const BIN_SHIM = join(PKG_DIR, "bin", "coldanvil.js");

test("resolveBinary locates the compiled coldanvil binary", () => {
  const binPath = resolveBinary();
  assert.ok(binPath.endsWith("coldanvil") || binPath.endsWith("coldanvil.exe"));
  assert.equal(coldanvil.resolveBinary(), binPath);
});

test("version reports coldanvil 0.2.0", () => {
  const out = version();
  assert.match(out, /^coldanvil\s+0\.2\.0$/);
});

test("freeze computes deterministic O_NOFOLLOW Merkle digest and detects edits", () => {
  const dir = mkdtempSync(join(tmpdir(), "coldanvil-npm-freeze-"));
  try {
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src", "app.js"), "export const v = 1;\n");
    writeFileSync(join(dir, "README.md"), "hello\n");

    const snap1 = freeze(dir);
    const snap2 = freeze(dir);
    assert.match(snap1.digest, /^sha256:[0-9a-f]{64}$/);
    assert.equal(snap1.digest, snap2.digest);
    assert.equal(snap1.entries.length, 2);

    const scoped = freeze(dir, { scope: ["src/**"] });
    assert.equal(scoped.entries.length, 1);
    assert.equal(scoped.entries[0].path, "src/app.js");

    writeFileSync(join(dir, "src", "app.js"), "export const v = 2;\n");
    const snap3 = freeze(dir);
    assert.notEqual(snap1.digest, snap3.digest);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("hygiene passes cleanly on the repository and catches synthetic leaks", () => {
  const repoResult = hygiene(REPO_ROOT);
  assert.equal(repoResult.clean, true);
  assert.equal(repoResult.count, 0);
  assert.deepEqual(repoResult.findings, []);

  const dir = mkdtempSync(join(tmpdir(), "coldanvil-npm-hygiene-"));
  try {
    const git = (args) => {
      const r = spawnSync("git", ["-C", dir, ...args], {
        env: {
          ...process.env,
          GIT_CONFIG_GLOBAL: "/dev/null",
          GIT_CONFIG_SYSTEM: "/dev/null",
        },
        encoding: "utf8",
      });
      assert.equal(r.status, 0, r.stderr);
    };

    git(["init", "-q", "-b", "main"]);
    const fakeHome = ["", "home", "alice", "secrets.env"].join("/");
    writeFileSync(join(dir, "leak.txt"), `path=${fakeHome}\n`);
    git(["add", "leak.txt"]);

    const leakyResult = hygiene(dir);
    assert.equal(leakyResult.clean, false);
    assert.equal(leakyResult.count, 1);
    assert.match(leakyResult.findings[0], /home-path/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("demo runs The Three Lies and verifies the signed receipt", () => {
  const res = demo();
  assert.equal(res.exitCode, 0);
  assert.equal(res.trapsCaught, 3);
  assert.equal(res.receiptVerified, true);
  assert.ok(res.output.includes("ACT IV:"));
  assert.ok(res.output.includes("-----BEGIN COLDANVIL RECEIPT-----"));
});

test("bench returns sub-5ms structured latency metrics", () => {
  const res = bench({ iters: 50 });
  assert.equal(res.exitCode, 0);
  assert.equal(res.iters, 50);
  assert.ok(Number.isFinite(res.meanUs) && res.meanUs > 0 && res.meanUs < 5000);
  assert.ok(Number.isFinite(res.p50Us) && res.p50Us > 0);
  assert.ok(Number.isFinite(res.p99Us) && res.p99Us > 0);
});

test("CLI bin shim forwards arguments and exit status cleanly", () => {
  const ver = spawnSync(process.execPath, [BIN_SHIM, "--version"], {
    encoding: "utf8",
  });
  assert.equal(ver.status, 0);
  assert.match(ver.stdout.trim(), /^coldanvil\s+0\.2\.0$/);

  const bad = spawnSync(process.execPath, [BIN_SHIM, "no-such-subcommand"], {
    encoding: "utf8",
  });
  assert.equal(bad.status, 2);
});
