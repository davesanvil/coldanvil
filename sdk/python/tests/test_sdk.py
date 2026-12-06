"""Unit tests for the zero-dependency `coldanvil` Python SDK against the real binary."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

_SDK_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_SDK_DIR) not in sys.path:
    sys.path.insert(0, str(_SDK_DIR))

import coldanvil  # noqa: E402


class ColdanvilSdkTest(unittest.TestCase):
    def test_resolve_binary_and_version(self) -> None:
        bin_path = coldanvil.resolve_binary()
        self.assertTrue(bin_path.is_file())
        self.assertRegex(coldanvil.version(), r"^coldanvil\s+0\.2\.0$")

    def test_freeze_deterministic_scope_and_mutation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="coldanvil-py-freeze-") as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "router.py").write_text("STATUS = 200\n", encoding="utf-8")
            (root / "README.md").write_text("docs\n", encoding="utf-8")

            snap1 = coldanvil.freeze(root)
            snap2 = coldanvil.freeze(root)
            self.assertRegex(snap1.digest, r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(snap1.digest, snap2.digest)
            self.assertEqual(len(snap1.entries), 2)

            scoped = coldanvil.freeze(root, scope=["src/**"])
            self.assertEqual(len(scoped.entries), 1)
            self.assertEqual(scoped.entries[0].path, "src/router.py")

            (root / "src" / "router.py").write_text("STATUS = 404\n", encoding="utf-8")
            snap3 = coldanvil.freeze(root)
            self.assertNotEqual(snap1.digest, snap3.digest)

    def test_hygiene_clean_repo_and_synthetic_leak(self) -> None:
        clean_res = coldanvil.hygiene(_REPO_ROOT)
        self.assertTrue(clean_res.clean, f"unexpected findings: {clean_res.findings}")
        self.assertEqual(clean_res.count, 0)
        self.assertEqual(clean_res.findings, ())

        with tempfile.TemporaryDirectory(prefix="coldanvil-py-hygiene-") as tmp:
            repo = Path(tmp)
            git_env = {
                **os.environ,
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_SYSTEM": "/dev/null",
            }
            subprocess.run(
                ["git", "-C", str(repo), "init", "-q", "-b", "main"],
                env=git_env,
                check=True,
            )
            fake_home = "/".join(["", "home", "alice", "token.txt"])
            (repo / "leak.txt").write_text(f"path={fake_home}\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(repo), "add", "leak.txt"],
                env=git_env,
                check=True,
            )

            leaky = coldanvil.hygiene(repo)
            self.assertFalse(leaky.clean)
            self.assertEqual(leaky.count, 1)
            self.assertTrue(any("home-path" in item for item in leaky.findings))

    def test_demo_catches_all_three_lies_and_verifies_receipt(self) -> None:
        res = coldanvil.demo()
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.traps_caught, 3)
        self.assertTrue(res.receipt_verified)
        self.assertIn("ACT IV:", res.output)
        self.assertIn("-----BEGIN COLDANVIL RECEIPT-----", res.output)

    def test_bench_reports_sub_5ms_metrics(self) -> None:
        res = coldanvil.bench(iters=50)
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.iters, 50)
        self.assertGreater(res.mean_us, 0.0)
        self.assertLess(res.mean_us, 5000.0)
        self.assertGreater(res.p50_us, 0.0)
        self.assertGreater(res.p99_us, 0.0)

    def test_cli_main_entrypoint(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "coldanvil", "--version"],
            cwd=str(_SDK_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIsNotNone(re.match(r"^coldanvil\s+0\.2\.0$", proc.stdout.strip()))


if __name__ == "__main__":
    unittest.main()
