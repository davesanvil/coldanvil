"""Zero-dependency typed Python wrapper and CLI shim for the `coldanvil` binary."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Literal

__version__ = "0.2.0"
__all__ = [
    "__version__",
    "BenchResult",
    "ColdanvilError",
    "ColdanvilNotFoundError",
    "DemoResult",
    "ExecResult",
    "FreezeEntry",
    "FreezeResult",
    "HarnessName",
    "HookEventName",
    "HookResult",
    "HygieneResult",
    "bench",
    "demo",
    "freeze",
    "hook",
    "hygiene",
    "main",
    "resolve_binary",
    "run",
    "version",
]

HarnessName = Literal["claude", "agy", "codex"]
HookEventName = Literal["session-start", "pre-tool", "post-tool", "stop"]

_EXE_NAME = "coldanvil.exe" if os.name == "nt" else "coldanvil"
_HYGIENE_COUNT_RE = re.compile(r"^(\d+)\s+finding\(s\)$")
_BENCH_ITERS_RE = re.compile(r"Benchmark\s+\((\d+)\s+iterations", re.IGNORECASE)
_BENCH_STATS_RE = re.compile(
    r"mean\s*=\s*([0-9.]+)\s*µs\s*\(([0-9.]+)\s*ms\)\s*\|\s*"
    r"p50\s*=\s*([0-9.]+)\s*µs\s*\|\s*p99\s*=\s*([0-9.]+)\s*µs"
)


class ColdanvilError(RuntimeError):
    """Raised when the `coldanvil` CLI cannot be located, executed, or parsed."""

    def __init__(
        self,
        message: str,
        *,
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class ColdanvilNotFoundError(ColdanvilError):
    """Raised when no executable `coldanvil` binary can be found."""


@dataclass(frozen=True, slots=True)
class ExecResult:
    binary: Path
    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True, slots=True)
class FreezeEntry:
    path: str
    kind: str
    mode: int
    size: int
    content_digest: str


@dataclass(frozen=True, slots=True)
class FreezeResult:
    digest: str
    entries: tuple[FreezeEntry, ...]
    raw: dict[str, Any]


@dataclass(frozen=True, slots=True)
class HygieneResult:
    clean: bool
    count: int
    findings: tuple[str, ...]
    output: str
    exit_code: int


@dataclass(frozen=True, slots=True)
class DemoResult:
    output: str
    exit_code: int
    traps_caught: int
    receipt_verified: bool


@dataclass(frozen=True, slots=True)
class BenchResult:
    iters: int
    mean_us: float
    mean_ms: float
    p50_us: float
    p99_us: float
    output: str
    exit_code: int


@dataclass(frozen=True, slots=True)
class HookResult:
    decision: dict[str, Any]
    output: str
    exit_code: int


def _is_executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def resolve_binary(binary: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the native `coldanvil` binary path.

    Search order: explicit `binary` -> `COLDANVIL_BIN` -> package-bundled `bin/` ->
    repo `target/release/` -> repo `target/debug/` -> `PATH`.
    """
    if binary is not None:
        explicit = Path(binary).resolve()
        if not _is_executable(explicit):
            raise ColdanvilNotFoundError(
                f"Configured coldanvil binary is not executable: {explicit}"
            )
        return explicit

    env_bin = os.environ.get("COLDANVIL_BIN")
    if env_bin:
        resolved = Path(env_bin).resolve()
        if not _is_executable(resolved):
            raise ColdanvilNotFoundError(
                f"COLDANVIL_BIN is not executable: {resolved}"
            )
        return resolved

    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parents[2] if len(pkg_dir.parents) >= 3 else pkg_dir
    candidates = [
        pkg_dir / "bin" / _EXE_NAME,
        repo_root / "target" / "release" / _EXE_NAME,
        repo_root / "target" / "debug" / _EXE_NAME,
    ]
    for candidate in candidates:
        if _is_executable(candidate):
            return candidate

    self_entry: Path | None = None
    if sys.argv and sys.argv[0]:
        try:
            argv_path = Path(sys.argv[0])
            if argv_path.exists():
                self_entry = argv_path.resolve()
        except OSError:
            self_entry = None

    for raw_dir in os.environ.get("PATH", "").split(os.pathsep):
        if not raw_dir:
            continue
        candidate = Path(raw_dir) / _EXE_NAME
        if not _is_executable(candidate):
            continue
        try:
            resolved_candidate = candidate.resolve()
        except OSError:
            continue
        if self_entry is not None and resolved_candidate == self_entry:
            continue
        return resolved_candidate

    raise ColdanvilNotFoundError(
        "Unable to locate the native `coldanvil` binary. Build with "
        "`cargo build --release`, install it on PATH, or set COLDANVIL_BIN."
    )


def run(
    args: Sequence[str],
    *,
    binary: str | os.PathLike[str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    input_text: str | None = None,
    timeout: float | None = None,
) -> ExecResult:
    """Execute `coldanvil` directly with argv (`shell=False`) and capture output."""
    bin_path = resolve_binary(binary)
    merged_env = {**os.environ, **env} if env is not None else None
    try:
        proc = subprocess.run(
            [str(bin_path), *args],
            cwd=cwd,
            env=merged_env,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=timeout,
        )
    except OSError as exc:
        raise ColdanvilError(f"Failed to spawn coldanvil ({bin_path}): {exc}") from exc

    return ExecResult(
        binary=bin_path,
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def version(
    *,
    binary: str | os.PathLike[str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Return the CLI version banner (e.g. `coldanvil 0.2.0`)."""
    res = run(["--version"], binary=binary, cwd=cwd, env=env)
    if res.exit_code != 0:
        raise ColdanvilError(
            res.stderr.strip() or "coldanvil --version failed",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
        )
    return res.stdout.strip()


def freeze(
    root: str | os.PathLike[str] = ".",
    *,
    scope: Sequence[str] | None = None,
    binary: str | os.PathLike[str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> FreezeResult:
    """Compute a deterministic O_NOFOLLOW SHA-256 Merkle workspace snapshot."""
    args: list[str] = ["freeze", "--root", os.fspath(root), "--json"]
    if scope:
        args.extend(["--scope", ",".join(scope)])

    res = run(args, binary=binary, cwd=cwd, env=env)
    if res.exit_code != 0:
        raise ColdanvilError(
            res.stderr.strip() or "coldanvil freeze failed",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
        )

    raw_obj: Any = json.loads(res.stdout)
    if not isinstance(raw_obj, dict):
        raise ColdanvilError("Unexpected non-object JSON from coldanvil freeze")

    digest = str(raw_obj["digest"])
    raw_entries = raw_obj.get("entries", [])
    if not isinstance(raw_entries, list):
        raise ColdanvilError("Unexpected non-list entries from coldanvil freeze")

    entries = tuple(
        FreezeEntry(
            path=str(item["path"]),
            kind=str(item["kind"]),
            mode=int(item["mode"]),
            size=int(item["size"]),
            content_digest=str(item["content_digest"]),
        )
        for item in raw_entries
    )
    return FreezeResult(digest=digest, entries=entries, raw=raw_obj)


def hygiene(
    root: str | os.PathLike[str] = ".",
    *,
    denylist: str | os.PathLike[str] | None = None,
    binary: str | os.PathLike[str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> HygieneResult:
    """Scan tracked git files and HEAD commit metadata for secrets, IPs, and leaks."""
    args: list[str] = ["hygiene"]
    if denylist is not None:
        args.extend(["--denylist", os.fspath(denylist)])
    args.append(os.fspath(root))

    res = run(args, binary=binary, cwd=cwd, env=env)
    if res.exit_code not in (0, 1):
        raise ColdanvilError(
            res.stderr.strip() or "coldanvil hygiene failed",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
        )

    lines = [line.rstrip() for line in res.stdout.splitlines() if line.strip()]
    count = len(lines)
    findings = tuple(lines)
    if lines:
        match = _HYGIENE_COUNT_RE.match(lines[-1])
        if match is not None:
            count = int(match.group(1))
            findings = tuple(lines[:-1])

    return HygieneResult(
        clean=(res.exit_code == 0 and count == 0),
        count=count,
        findings=findings,
        output=res.stdout,
        exit_code=res.exit_code,
    )


def demo(
    *,
    color: bool = False,
    binary: str | os.PathLike[str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> DemoResult:
    """Run 'The Three Lies' live fault-injection demo and signed receipt check."""
    args = ["demo"] if color else ["demo", "--no-color"]
    res = run(args, binary=binary, cwd=cwd, env=env)
    if res.exit_code != 0:
        raise ColdanvilError(
            res.stderr.strip() or "coldanvil demo failed",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
        )

    traps_caught = sum(
        1 for marker in ("TRAP 1:", "TRAP 2:", "TRAP 3:") if marker in res.stdout
    )
    receipt_verified = (
        "HMAC-SHA256=VERIFIED" in res.stdout
        and "-----BEGIN COLDANVIL RECEIPT-----" in res.stdout
    )
    return DemoResult(
        output=res.stdout,
        exit_code=res.exit_code,
        traps_caught=traps_caught,
        receipt_verified=receipt_verified,
    )


def bench(
    *,
    iters: int = 500,
    binary: str | os.PathLike[str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> BenchResult:
    """Benchmark Merkle freeze + scope-glob + cross-family gate + JSON hook latency."""
    res = run(["bench", "--iters", str(iters)], binary=binary, cwd=cwd, env=env)
    if res.exit_code != 0:
        raise ColdanvilError(
            res.stderr.strip() or "coldanvil bench failed",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
        )

    stats = _BENCH_STATS_RE.search(res.stdout)
    if stats is None:
        raise ColdanvilError(
            f"Unable to parse coldanvil bench output:\n{res.stdout}",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
        )

    iters_match = _BENCH_ITERS_RE.search(res.stdout)
    parsed_iters = int(iters_match.group(1)) if iters_match is not None else iters
    return BenchResult(
        iters=parsed_iters,
        mean_us=float(stats.group(1)),
        mean_ms=float(stats.group(2)),
        p50_us=float(stats.group(3)),
        p99_us=float(stats.group(4)),
        output=res.stdout,
        exit_code=res.exit_code,
    )


def hook(
    harness: HarnessName,
    event: HookEventName,
    payload: Mapping[str, Any],
    *,
    root: str | os.PathLike[str] = ".",
    binary: str | os.PathLike[str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> HookResult:
    """Evaluate a harness lifecycle hook payload via stdin/stdout JSON."""
    res = run(
        ["hook", harness, event, "--root", os.fspath(root)],
        binary=binary,
        cwd=cwd,
        env=env,
        input_text=json.dumps(dict(payload)),
    )
    if res.exit_code != 0:
        raise ColdanvilError(
            res.stderr.strip() or "coldanvil hook failed",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
        )

    parsed: Any = json.loads(res.stdout)
    if not isinstance(parsed, dict):
        raise ColdanvilError("Unexpected non-object JSON from coldanvil hook")
    return HookResult(decision=parsed, output=res.stdout, exit_code=res.exit_code)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI shim entry point (`uvx coldanvil ...` / `python -m coldanvil ...`)."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        bin_path = resolve_binary()
    except ColdanvilNotFoundError as exc:
        sys.stderr.write(f"coldanvil: {exc}\n")
        return 127

    proc = subprocess.run([str(bin_path), *args], check=False)
    return proc.returncode
