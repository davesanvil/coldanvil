export class ColdanvilError extends Error {
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;

  constructor(
    message: string,
    details?: { exitCode?: number; stdout?: string; stderr?: string }
  );
}

export interface ColdanvilOptions {
  bin?: string;
  cwd?: string;
  env?: Record<string, string | undefined>;
  timeoutMs?: number;
}

export interface ExecOptions extends ColdanvilOptions {
  input?: string;
}

export interface ExecResult {
  binary: string;
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface FreezeEntry {
  path: string;
  kind: "F" | "L";
  mode: number;
  size: number;
  content_digest: string;
}

export interface FreezeOptions extends ColdanvilOptions {
  scope?: string[];
}

export interface FreezeResult {
  digest: string;
  entries: FreezeEntry[];
  raw: {
    digest: string;
    entries: FreezeEntry[];
  };
}

export interface HygieneOptions extends ColdanvilOptions {
  denylist?: string;
}

export interface HygieneResult {
  clean: boolean;
  count: number;
  findings: string[];
  output: string;
  exitCode: number;
}

export interface DemoOptions extends ColdanvilOptions {
  color?: boolean;
}

export interface DemoResult {
  output: string;
  exitCode: number;
  trapsCaught: number;
  receiptVerified: boolean;
}

export interface BenchOptions extends ColdanvilOptions {
  iters?: number;
}

export interface BenchResult {
  iters: number;
  meanUs: number;
  meanMs: number;
  p50Us: number;
  p99Us: number;
  output: string;
  exitCode: number;
}

export type HarnessName = "claude" | "agy" | "codex";
export type HookEventName = "session-start" | "pre-tool" | "post-tool" | "stop";

export interface HookOptions extends ColdanvilOptions {
  root?: string;
}

export interface HookResult {
  decision: Record<string, unknown>;
  output: string;
  exitCode: number;
}

export function resolveBinary(overridePath?: string): string;
export function execColdanvil(args: string[], options?: ExecOptions): ExecResult;
export function version(options?: ColdanvilOptions): string;
export function freeze(root?: string, options?: FreezeOptions): FreezeResult;
export function hygiene(root?: string, options?: HygieneOptions): HygieneResult;
export function demo(options?: DemoOptions): DemoResult;
export function bench(options?: BenchOptions): BenchResult;
export function hook(
  harness: HarnessName,
  event: HookEventName,
  payload: Record<string, unknown>,
  options?: HookOptions
): HookResult;

declare const coldanvil: {
  ColdanvilError: typeof ColdanvilError;
  resolveBinary: typeof resolveBinary;
  execColdanvil: typeof execColdanvil;
  version: typeof version;
  freeze: typeof freeze;
  hygiene: typeof hygiene;
  demo: typeof demo;
  bench: typeof bench;
  hook: typeof hook;
};

export default coldanvil;
