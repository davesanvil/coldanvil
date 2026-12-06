import { spawnSync } from "node:child_process";
import { accessSync, constants as fsConstants, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PKG_DIR = dirname(fileURLToPath(import.meta.url));
const EXE_NAME = process.platform === "win32" ? "coldanvil.exe" : "coldanvil";

export class ColdanvilError extends Error {
  /**
   * @param {string} message
   * @param {{ exitCode?: number, stdout?: string, stderr?: string }} [details]
   */
  constructor(message, details = {}) {
    super(message);
    this.name = "ColdanvilError";
    this.exitCode = details.exitCode ?? null;
    this.stdout = details.stdout ?? "";
    this.stderr = details.stderr ?? "";
  }
}

function isExecutableFile(candidatePath) {
  try {
    accessSync(candidatePath, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findOnPath(exeName) {
  const pathEnv = process.env.PATH || "";
  const sep = process.platform === "win32" ? ";" : ":";
  let selfBin = null;
  try {
    selfBin = realpathSync(join(PKG_DIR, "bin", "coldanvil.js"));
  } catch {
    selfBin = null;
  }
  for (const dir of pathEnv.split(sep)) {
    if (!dir) continue;
    const candidate = join(dir, exeName);
    if (!isExecutableFile(candidate)) continue;
    try {
      if (selfBin && realpathSync(candidate) === selfBin) continue;
    } catch {
      // Ignore unresolvable symlinks and keep checking PATH.
    }
    return candidate;
  }
  return null;
}

/**
 * Resolve the native `coldanvil` binary path.
 * Search order: explicit override -> COLDANVIL_BIN -> bundled vendor binary ->
 * repo target/release -> repo target/debug -> PATH.
 *
 * @param {string} [overridePath]
 * @returns {string}
 */
export function resolveBinary(overridePath) {
  if (overridePath) {
    const resolved = resolve(overridePath);
    if (!isExecutableFile(resolved)) {
      throw new ColdanvilError(`Configured coldanvil binary is not executable: ${resolved}`);
    }
    return resolved;
  }

  if (process.env.COLDANVIL_BIN) {
    const envBin = resolve(process.env.COLDANVIL_BIN);
    if (!isExecutableFile(envBin)) {
      throw new ColdanvilError(`COLDANVIL_BIN is not executable: ${envBin}`);
    }
    return envBin;
  }

  const candidates = [
    join(PKG_DIR, "vendor", `${process.platform}-${process.arch}`, EXE_NAME),
    resolve(PKG_DIR, "..", "..", "target", "release", EXE_NAME),
    resolve(PKG_DIR, "..", "..", "target", "debug", EXE_NAME),
  ];

  for (const candidate of candidates) {
    if (isExecutableFile(candidate)) {
      return candidate;
    }
  }

  const onPath = findOnPath(EXE_NAME);
  if (onPath) {
    return onPath;
  }

  throw new ColdanvilError(
    "Unable to locate the native `coldanvil` binary. Build with `cargo build --release`, install it on PATH, or set COLDANVIL_BIN."
  );
}

/**
 * Execute `coldanvil` directly with argv (shell: false) and return captured output.
 *
 * @param {string[]} args
 * @param {{ bin?: string, cwd?: string, env?: Record<string, string | undefined>, input?: string, timeoutMs?: number }} [options]
 */
export function execColdanvil(args, options = {}) {
  const binary = resolveBinary(options.bin);
  const res = spawnSync(binary, args, {
    cwd: options.cwd,
    env: options.env ? { ...process.env, ...options.env } : process.env,
    input: options.input,
    timeout: options.timeoutMs,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });

  if (res.error) {
    throw new ColdanvilError(`Failed to spawn coldanvil (${binary}): ${res.error.message}`);
  }

  return {
    binary,
    exitCode: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

/**
 * Return the CLI version banner (e.g. "coldanvil 0.2.0").
 *
 * @param {{ bin?: string, cwd?: string, env?: Record<string, string | undefined> }} [options]
 */
export function version(options = {}) {
  const res = execColdanvil(["--version"], options);
  if (res.exitCode !== 0) {
    throw new ColdanvilError(res.stderr.trim() || "coldanvil --version failed", res);
  }
  return res.stdout.trim();
}

/**
 * Compute an O_NOFOLLOW SHA-256 Merkle workspace snapshot.
 *
 * @param {string} [root="."]
 * @param {{ scope?: string[], bin?: string, cwd?: string, env?: Record<string, string | undefined> }} [options]
 */
export function freeze(root = ".", options = {}) {
  const args = ["freeze", "--root", root, "--json"];
  if (options.scope && options.scope.length > 0) {
    args.push("--scope", options.scope.join(","));
  }
  const res = execColdanvil(args, options);
  if (res.exitCode !== 0) {
    throw new ColdanvilError(res.stderr.trim() || "coldanvil freeze failed", res);
  }
  const parsed = JSON.parse(res.stdout);
  return {
    digest: parsed.digest,
    entries: parsed.entries,
    raw: parsed,
  };
}

/**
 * Scan tracked git files and HEAD commit metadata for secrets, IPs, home paths, and banned trailers.
 *
 * @param {string} [root="."]
 * @param {{ denylist?: string, bin?: string, cwd?: string, env?: Record<string, string | undefined> }} [options]
 */
export function hygiene(root = ".", options = {}) {
  const args = ["hygiene"];
  if (options.denylist) {
    args.push("--denylist", options.denylist);
  }
  args.push(root);

  const res = execColdanvil(args, options);
  if (res.exitCode !== 0 && res.exitCode !== 1) {
    throw new ColdanvilError(res.stderr.trim() || "coldanvil hygiene failed", res);
  }

  const lines = res.stdout
    .split(/\r?\n/)
    .map((line) => line.trimEnd())
    .filter((line) => line.length > 0);

  let count = 0;
  let findings = lines;
  const lastLine = lines.at(-1) ?? "";
  const countMatch = /^(\d+)\s+finding\(s\)$/.exec(lastLine);
  if (countMatch) {
    count = Number.parseInt(countMatch[1], 10);
    findings = lines.slice(0, -1);
  } else {
    count = lines.length;
  }

  return {
    clean: res.exitCode === 0 && count === 0,
    count,
    findings,
    output: res.stdout,
    exitCode: res.exitCode,
  };
}

/**
 * Run "The Three Lies" live fault-injection demo and receipt verification.
 *
 * @param {{ color?: boolean, bin?: string, cwd?: string, env?: Record<string, string | undefined> }} [options]
 */
export function demo(options = {}) {
  const args = ["demo"];
  if (!options.color) {
    args.push("--no-color");
  }
  const res = execColdanvil(args, options);
  if (res.exitCode !== 0) {
    throw new ColdanvilError(res.stderr.trim() || "coldanvil demo failed", res);
  }

  const trapsCaught = ["TRAP 1:", "TRAP 2:", "TRAP 3:"].filter((marker) =>
    res.stdout.includes(marker)
  ).length;
  const receiptVerified =
    res.stdout.includes("HMAC-SHA256=VERIFIED") &&
    res.stdout.includes("-----BEGIN COLDANVIL RECEIPT-----");

  return {
    output: res.stdout,
    exitCode: res.exitCode,
    trapsCaught,
    receiptVerified,
  };
}

/**
 * Benchmark end-to-end Merkle freeze + scope-glob + cross-family gate + JSON hook parsing.
 *
 * @param {{ iters?: number, bin?: string, cwd?: string, env?: Record<string, string | undefined> }} [options]
 */
export function bench(options = {}) {
  const args = ["bench"];
  if (options.iters !== undefined) {
    args.push("--iters", String(options.iters));
  }
  const res = execColdanvil(args, options);
  if (res.exitCode !== 0) {
    throw new ColdanvilError(res.stderr.trim() || "coldanvil bench failed", res);
  }

  const itersMatch = /Benchmark\s+\((\d+)\s+iterations/i.exec(res.stdout);
  const statsMatch =
    /mean\s*=\s*([0-9.]+)\s*µs\s*\(([0-9.]+)\s*ms\)\s*\|\s*p50\s*=\s*([0-9.]+)\s*µs\s*\|\s*p99\s*=\s*([0-9.]+)\s*µs/.exec(
      res.stdout
    );

  if (!statsMatch) {
    throw new ColdanvilError(`Unable to parse coldanvil bench output:\n${res.stdout}`, res);
  }

  return {
    iters: itersMatch ? Number.parseInt(itersMatch[1], 10) : (options.iters ?? 500),
    meanUs: Number.parseFloat(statsMatch[1]),
    meanMs: Number.parseFloat(statsMatch[2]),
    p50Us: Number.parseFloat(statsMatch[3]),
    p99Us: Number.parseFloat(statsMatch[4]),
    output: res.stdout,
    exitCode: res.exitCode,
  };
}

/**
 * Evaluate a harness lifecycle hook payload via stdin/stdout JSON.
 *
 * @param {"claude" | "agy" | "codex"} harness
 * @param {"session-start" | "pre-tool" | "post-tool" | "stop"} event
 * @param {Record<string, unknown>} payload
 * @param {{ root?: string, bin?: string, cwd?: string, env?: Record<string, string | undefined> }} [options]
 */
export function hook(harness, event, payload, options = {}) {
  const args = ["hook", harness, event];
  if (options.root) {
    args.push("--root", options.root);
  }
  const res = execColdanvil(args, {
    ...options,
    input: JSON.stringify(payload),
  });
  if (res.exitCode !== 0) {
    throw new ColdanvilError(res.stderr.trim() || "coldanvil hook failed", res);
  }
  return {
    decision: JSON.parse(res.stdout),
    output: res.stdout,
    exitCode: res.exitCode,
  };
}

const coldanvil = {
  ColdanvilError,
  resolveBinary,
  execColdanvil,
  version,
  freeze,
  hygiene,
  demo,
  bench,
  hook,
};

export default coldanvil;
