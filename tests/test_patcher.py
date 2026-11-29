"""End-to-end and UAC elevation tests for patch_streamdock.py and Patch-StreamDock.ps1."""

from __future__ import annotations

import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

import patch_streamdock  # noqa: E402

PY_SCRIPT = PROJECT_DIR / "patch_streamdock.py"
PS_SCRIPT = PROJECT_DIR / "Patch-StreamDock.ps1"
PS_GUI_SCRIPT = PROJECT_DIR / "Patch-StreamDock-GUI.ps1"
CMD_LAUNCHER = PROJECT_DIR / "StreamDock-Patcher.cmd"
INSTALLED_EXE = Path(r"C:\Program Files (x86)\StreamDock\StreamDock.exe")

REGION_OFFSET = 0x3D1471
REGION_VA = 0x1403D2071
K1PRO_OFFSET = 0x36F210
K1PRO_VA = 0x14036FE10


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_ps_shell() -> str:
    for candidate in ("pwsh", "powershell"):
        found = shutil.which(candidate)
        if found:
            return found
    raise RuntimeError("Neither pwsh nor powershell found on PATH.")


@unittest.skipUnless(INSTALLED_EXE.is_file(), f"Installed binary missing: {INSTALLED_EXE}")
class PatcherEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ps_shell = find_ps_shell()
        raw = bytearray(INSTALLED_EXE.read_bytes())
        _, statuses = patch_streamdock.inspect_all(bytes(raw), include_k1pro=True)
        for st in statuses:
            if st.state == "patched":
                raw[st.file_offset] = st.spec.unpatched_byte
        cls.orig_bytes = bytes(raw)
        cls.orig_hash = hashlib.sha256(cls.orig_bytes).hexdigest()

    def make_temp_copy(self, tmp_dir: str) -> Path:
        copy_path = Path(tmp_dir) / "StreamDock.exe"
        copy_path.write_bytes(self.orig_bytes)
        return copy_path

    def run_py(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(PY_SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def run_ps(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.ps_shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PS_SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_single_region_diff(self, patched_path: Path) -> None:
        patched_bytes = patched_path.read_bytes()
        diffs = [i for i in range(len(self.orig_bytes)) if self.orig_bytes[i] != patched_bytes[i]]
        self.assertEqual(diffs, [REGION_OFFSET])
        self.assertEqual(self.orig_bytes[REGION_OFFSET], 0x01)
        self.assertEqual(patched_bytes[REGION_OFFSET], 0x00)

    def assert_region_and_k1pro_diffs(self, patched_path: Path) -> None:
        patched_bytes = patched_path.read_bytes()
        diffs = [i for i in range(len(self.orig_bytes)) if self.orig_bytes[i] != patched_bytes[i]]
        self.assertEqual(sorted(diffs), sorted([K1PRO_OFFSET, REGION_OFFSET]))
        self.assertEqual(self.orig_bytes[REGION_OFFSET], 0x01)
        self.assertEqual(patched_bytes[REGION_OFFSET], 0x00)
        self.assertEqual(self.orig_bytes[K1PRO_OFFSET], 0x74)
        self.assertEqual(patched_bytes[K1PRO_OFFSET], 0xEB)

    def test_python_check_apply_idempotent_revert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)
            bak = target.with_name("StreamDock.exe.bak")

            res = self.run_py("--target", str(target), "--check", "--include-k1pro")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("state=unpatched", res.stdout)
            self.assertIn(hex(REGION_VA), res.stdout.lower())
            self.assertIn(hex(REGION_OFFSET), res.stdout.lower())
            self.assertIn(hex(K1PRO_VA), res.stdout.lower())
            self.assertIn(hex(K1PRO_OFFSET), res.stdout.lower())

            res = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(bak.is_file())
            self.assertEqual(sha256_file(bak), self.orig_hash)
            self.assert_single_region_diff(target)
            patched_hash = sha256_file(target)

            bak_mtime_before = bak.stat().st_mtime_ns
            res2 = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn("Already patched", res2.stdout)
            self.assertEqual(sha256_file(target), patched_hash)
            self.assertEqual(bak.stat().st_mtime_ns, bak_mtime_before)

            res_rev = self.run_py("--target", str(target), "--revert", "--no-elevate")
            self.assertEqual(res_rev.returncode, 0, res_rev.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_rev2 = self.run_py("--target", str(target), "--revert", "--no-elevate")
            self.assertEqual(res_rev2.returncode, 0, res_rev2.stderr)
            self.assertIn("Already unpatched", res_rev2.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_powershell_check_apply_idempotent_revert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)
            bak = target.with_name("StreamDock.exe.bak")

            res = self.run_ps("-Target", str(target), "-Mode", "Check", "-IncludeK1Pro")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("state=unpatched", res.stdout)
            self.assertIn(hex(REGION_VA), res.stdout.lower())
            self.assertIn(hex(REGION_OFFSET), res.stdout.lower())
            self.assertIn(hex(K1PRO_VA), res.stdout.lower())
            self.assertIn(hex(K1PRO_OFFSET), res.stdout.lower())

            res = self.run_ps("-Target", str(target), "-Mode", "Apply", "-NoElevate")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(bak.is_file())
            self.assertEqual(sha256_file(bak), self.orig_hash)
            self.assert_single_region_diff(target)
            patched_hash = sha256_file(target)

            bak_mtime_before = bak.stat().st_mtime_ns
            res2 = self.run_ps("-Target", str(target), "-Mode", "Apply", "-NoElevate")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn("Already patched", res2.stdout)
            self.assertEqual(sha256_file(target), patched_hash)
            self.assertEqual(bak.stat().st_mtime_ns, bak_mtime_before)

            res_rev = self.run_ps("-Target", str(target), "-Mode", "Revert", "-NoElevate")
            self.assertEqual(res_rev.returncode, 0, res_rev.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_rev2 = self.run_ps("-Target", str(target), "-Mode", "Revert", "-NoElevate")
            self.assertEqual(res_rev2.returncode, 0, res_rev2.stderr)
            self.assertIn("Already unpatched", res_rev2.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_include_k1pro_and_from_backup_both_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)

            res = self.run_py("--target", str(target), "--apply", "--include-k1pro", "--no-elevate")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assert_region_and_k1pro_diffs(target)

            res_rev = self.run_py("--target", str(target), "--revert", "--include-k1pro", "--no-elevate")
            self.assertEqual(res_rev.returncode, 0, res_rev.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_ps = self.run_ps("-Target", str(target), "-Mode", "Apply", "-IncludeK1Pro", "-NoElevate")
            self.assertEqual(res_ps.returncode, 0, res_ps.stderr)
            self.assert_region_and_k1pro_diffs(target)

            res_ps_bak = self.run_ps("-Target", str(target), "-Mode", "Revert", "-FromBackup", "-NoElevate")
            self.assertEqual(res_ps_bak.returncode, 0, res_ps_bak.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

            res_py_app = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res_py_app.returncode, 0, res_py_app.stderr)
            res_py_bak = self.run_py("--target", str(target), "--revert", "--from-backup", "--no-elevate")
            self.assertEqual(res_py_bak.returncode, 0, res_py_bak.stderr)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_fail_closed_when_anchor_or_opcode_corrupted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target_anchor = self.make_temp_copy(tmp)
            buf = bytearray(self.orig_bytes)
            idx = buf.find(b"This device is %1 version")
            self.assertGreater(idx, 0)
            buf[idx : idx + 4] = b"XXXX"
            target_anchor.write_bytes(bytes(buf))
            corrupted_hash = sha256_file(target_anchor)

            res_py = self.run_py("--target", str(target_anchor), "--apply", "--no-elevate")
            self.assertNotEqual(res_py.returncode, 0)
            self.assertEqual(sha256_file(target_anchor), corrupted_hash)

            res_ps = self.run_ps("-Target", str(target_anchor), "-Mode", "Apply", "-NoElevate")
            self.assertNotEqual(res_ps.returncode, 0)
            self.assertEqual(sha256_file(target_anchor), corrupted_hash)

            buf2 = bytearray(self.orig_bytes)
            buf2[REGION_OFFSET] = 0x02
            target_anchor.write_bytes(bytes(buf2))
            corrupted_hash2 = sha256_file(target_anchor)

            res_py2 = self.run_py("--target", str(target_anchor), "--apply", "--no-elevate")
            self.assertNotEqual(res_py2.returncode, 0)
            self.assertEqual(sha256_file(target_anchor), corrupted_hash2)

            res_ps2 = self.run_ps("-Target", str(target_anchor), "-Mode", "Apply", "-NoElevate")
            self.assertNotEqual(res_ps2.returncode, 0)
            self.assertEqual(sha256_file(target_anchor), corrupted_hash2)

    def test_python_uac_elevation_trigger_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)
            seen_calls: list[list[str]] = []

            def fake_relaunch(argv_args: list[str], output_log: Path) -> int:
                seen_calls.append(argv_args)
                output_log.write_text("Applied 1 byte change(s).\n", encoding="utf-8")
                return 0

            # 1. --apply triggers relaunch_elevated when not admin and replays log
            with (
                mock.patch.object(patch_streamdock, "is_admin", return_value=False),
                mock.patch.object(patch_streamdock, "relaunch_elevated", side_effect=fake_relaunch),
            ):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = patch_streamdock.main(["--target", str(target), "--apply", "--include-k1pro"])
                self.assertEqual(rc, 0)
                self.assertIn("Applied 1 byte change(s).", out.getvalue())
                self.assertEqual(len(seen_calls), 1)
                self.assertIn("--apply", seen_calls[0])
                self.assertIn("--include-k1pro", seen_calls[0])

                # 2. --revert also triggers relaunch_elevated when not admin
                out2, err2 = io.StringIO(), io.StringIO()
                with redirect_stdout(out2), redirect_stderr(err2):
                    rc2 = patch_streamdock.main(["--target", str(target), "--revert", "--from-backup"])
                self.assertEqual(rc2, 0)
                self.assertEqual(len(seen_calls), 2)
                self.assertIn("--revert", seen_calls[1])
                self.assertIn("--from-backup", seen_calls[1])

                # 3. --check does NOT trigger relaunch_elevated
                out3, err3 = io.StringIO(), io.StringIO()
                with redirect_stdout(out3), redirect_stderr(err3):
                    rc3 = patch_streamdock.main(["--target", str(target), "--check"])
                self.assertEqual(rc3, 0)
                self.assertEqual(len(seen_calls), 2)

                # 4. --no-elevate does NOT trigger relaunch_elevated
                out4, err4 = io.StringIO(), io.StringIO()
                with redirect_stdout(out4), redirect_stderr(err4):
                    rc4 = patch_streamdock.main(["--target", str(target), "--apply", "--no-elevate"])
                self.assertEqual(rc4, 0)
                self.assertEqual(len(seen_calls), 2)

                # 5. --elevated-child when still non-admin fails closed (no infinite loop)
                out5, err5 = io.StringIO(), io.StringIO()
                with redirect_stdout(out5), redirect_stderr(err5):
                    rc5 = patch_streamdock.main(["--target", str(target), "--apply", "--elevated-child"])
                self.assertEqual(rc5, 1)
                self.assertIn("UAC elevation failed", err5.getvalue())
                self.assertEqual(len(seen_calls), 2)

            # 6. Canceled UAC prompt returns exit code 1 cleanly
            with (
                mock.patch.object(patch_streamdock, "is_admin", return_value=False),
                mock.patch.object(
                    patch_streamdock,
                    "relaunch_elevated",
                    side_effect=patch_streamdock.PatchError("UAC elevation was canceled by the user."),
                ),
            ):
                out6, err6 = io.StringIO(), io.StringIO()
                with redirect_stdout(out6), redirect_stderr(err6):
                    rc6 = patch_streamdock.main(["--target", str(target), "--apply"])
                self.assertEqual(rc6, 1)
                self.assertIn("canceled by the user", err6.getvalue())

    def test_powershell_uac_loop_guard(self) -> None:
        if patch_streamdock.is_admin():
            self.skipTest("Already running as Administrator; non-admin loop guard not applicable.")
        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)
            res = self.run_ps("-Target", str(target), "-Mode", "Apply", "-ElevatedChild")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("UAC elevation failed", res.stderr + res.stdout)
            self.assertEqual(sha256_file(target), self.orig_hash)

    def test_gui_selftest_unpatched_and_patched(self) -> None:
        self.assertTrue(CMD_LAUNCHER.is_file(), f"Missing launcher: {CMD_LAUNCHER}")
        cmd_text = CMD_LAUNCHER.read_text(encoding="utf-8")
        self.assertIn("Patch-StreamDock-GUI.ps1", cmd_text)
        self.assertIn("-STA", cmd_text)
        self.assertIn("-ExecutionPolicy Bypass", cmd_text)

        shells = [shutil.which(s) for s in ("powershell", "pwsh") if shutil.which(s)]
        self.assertTrue(shells, "No PowerShell executable found.")

        with tempfile.TemporaryDirectory() as tmp:
            target = self.make_temp_copy(tmp)

            for shell in shells:
                res_unpatched = subprocess.run(
                    [
                        shell,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-STA",
                        "-File",
                        str(PS_GUI_SCRIPT),
                        "-SelfTest",
                        "-Target",
                        str(target),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_unpatched.returncode, 0, res_unpatched.stderr)
                self.assertIn("GUI_STATUS=Status: Unpatched", res_unpatched.stdout)
                self.assertIn("GUI_PATCH_ENABLED=True", res_unpatched.stdout)
                self.assertIn("GUI_RESTORE_ENABLED=False", res_unpatched.stdout)

            res_apply = self.run_py("--target", str(target), "--apply", "--no-elevate")
            self.assertEqual(res_apply.returncode, 0, res_apply.stderr)

            for shell in shells:
                res_patched = subprocess.run(
                    [
                        shell,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-STA",
                        "-File",
                        str(PS_GUI_SCRIPT),
                        "-SelfTest",
                        "-Target",
                        str(target),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_patched.returncode, 0, res_patched.stderr)
                self.assertIn("GUI_STATUS=Status: Patched", res_patched.stdout)
                self.assertIn("GUI_PATCH_ENABLED=False", res_patched.stdout)
                self.assertIn("GUI_RESTORE_ENABLED=True", res_patched.stdout)


if __name__ == "__main__":
    unittest.main()
