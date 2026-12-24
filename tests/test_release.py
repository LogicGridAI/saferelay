"""Run against an INSTALLED package:  python -m unittest tests/test_release.py"""
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from saferelay import SafeRelayClient
from saferelay.client import protect_relay_text

HERE = Path(__file__).parent
OFF = {"basicProtection": False, "devsec": False, "fintech": False, "corporate": False,
       "civic": False, "gov_cui": False, "customTerms": True}


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / ".saferelay"

    def run_cli(self, *args, text="", **env):
        e = {**os.environ, "HOME": self.tmp.name, "USERPROFILE": self.tmp.name,
             "PYTHONIOENCODING": "utf-8", **env}
        return subprocess.run([sys.executable, "-W", "ignore", "-m", "saferelay", *args],
                              input=text, capture_output=True, encoding="utf-8",
                              env=e, cwd=self.tmp.name)

    def mask(self, text):
        r = self.run_cli("--pro", "--no-emoji", text=text)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def unmask(self, ph):
        return self.run_cli("--unmask", ph)

    def test_each_run_keeps_its_own_value(self):
        a, b = self.mask("SSN 234-56-7890"), self.mask("SSN 345-67-8901")
        self.assertEqual((a, b), ("SSN [US_SSN_1]", "SSN [US_SSN_2]"))
        self.assertEqual(self.unmask("[US_SSN_1]").stdout.strip(), "234-56-7890")
        self.assertEqual(self.unmask("[US_SSN_2]").stdout.strip(), "345-67-8901")
        self.assertEqual(self.mask("again 234-56-7890"), "again [US_SSN_1]")

    def test_numbers_are_not_reused_after_clearing(self):
        self.mask("SSN 234-56-7890")
        self.run_cli("--clear-vault")
        self.assertEqual(self.mask("SSN 345-67-8901"), "SSN [US_SSN_2]")
        self.assertEqual(self.unmask("[US_SSN_1]").returncode, 1)

    def test_existing_vault_from_an_older_version_is_kept(self):
        self.dir.mkdir()
        (self.dir / "vault.json").write_text(json.dumps({"[US_SSN_4]": "234-56-7890"}))
        self.assertEqual(self.mask("SSN 345-67-8901"), "SSN [US_SSN_5]")
        self.assertEqual(self.unmask("US_SSN_4").stdout.strip(), "234-56-7890")

    def test_parallel_runs(self):
        nums = [f"234-56-{1000 + i}" for i in range(12)]
        with ThreadPoolExecutor(6) as ex:
            outs = list(ex.map(self.mask, nums))
        self.assertEqual(len(set(outs)), len(nums))
        for n, ph in zip(nums, outs):
            self.assertEqual(self.unmask(ph).stdout.strip(), n)

    def test_damaged_files_stop_the_run(self):
        for name in ("vault.json", "config.json"):
            self.dir.mkdir(exist_ok=True)
            (self.dir / name).write_text("{broken")
            r = self.run_cli("--pro", text="SSN 234-56-7890")
            self.assertEqual((r.returncode, r.stdout), (2, ""))
            self.assertEqual((self.dir / name).read_text(), "{broken")
            (self.dir / name).unlink()

    def test_clear_recovers_from_a_damaged_vault(self):
        self.dir.mkdir()
        (self.dir / "vault.json").write_text("{broken")
        self.assertEqual(self.run_cli("--clear-vault").returncode, 0)
        self.assertRegex(self.mask("SSN 234-56-7890"), r"\[US_SSN_\d{10}\]")

    def test_unavailable_redis_is_not_replaced_by_the_local_file(self):
        r = self.run_cli("--pro", text="SSN 234-56-7890",
                         SAFEPASTE_REDIS_URL="redis://127.0.0.1:1/0")
        self.assertEqual((r.returncode, r.stdout), (2, ""))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_files_are_private(self):
        self.mask("SSN 234-56-7890")
        for name in ("vault.json", "vault_counters.json"):
            self.assertEqual(stat.S_IMODE((self.dir / name).stat().st_mode), 0o600)

    def test_free_and_bulk_behaviour_unchanged(self):
        self.assertEqual(self.run_cli("--no-emoji", text="AKIAIOSFODNN7EXAMPLE").stdout, "[AWS_KEY_1]")
        r = self.run_cli("--pro", text="234-56-7890 345-67-8901 456-78-9012")
        self.assertEqual((r.returncode, r.stdout), (2, ""))


class Library(unittest.TestCase):
    def test_caller_vault_is_never_overwritten(self):
        vault = {}
        a = protect_relay_text("SSN 234-56-7890", {}, vault=vault)["text"]
        b = protect_relay_text("SSN 345-67-8901", {}, vault=vault)["text"]
        self.assertEqual((a, b), ("SSN [US_SSN_1]", "SSN [US_SSN_2]"))
        self.assertEqual(vault, {"[US_SSN_1]": "234-56-7890", "[US_SSN_2]": "345-67-8901"})

    def test_output_without_a_vault_is_unchanged(self):
        c = SafeRelayClient()
        for _ in range(2):
            self.assertEqual(c.redact("a@b.co a@b.co", emoji=False), "[EMAIL_1] [EMAIL_2]")

    def test_shared_term_rule(self):
        for case in json.loads((HERE / "protected_term_cases.json").read_text(encoding="utf-8"))["cases"]:
            vault = {}
            out = protect_relay_text(case["text"], OFF, vault=vault, custom_terms=[case["term"]])["text"]
            got = [vault[p] for p in re.findall(r"\[CUSTOM_TERM_\d+\]", out)]
            self.assertEqual(got, case["found"], case["text"])


if __name__ == "__main__":
    unittest.main()
