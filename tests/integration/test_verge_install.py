"""Offline Alpha staging tests. All files are synthetic and all commands mocked."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import verge_install as install


class Install(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name).resolve()
        self.alpha = root / "app/Contents/MacOS/alpha"
        self.installer = root / "app/Contents/Resources/resources/clash-verge-service-install"
        self.candidate = root / "target/release/seoto"
        self.backup = root / "private/backup"
        self.checksum = root / "private/original.sha256"
        self.receipt = root / "private/installed.sha256"
        for path, data in ((self.alpha, b"working"), (self.installer, b"installer"),
                           (self.candidate, b"candidate"), (self.backup, b"original"),
                           (self.checksum, b"")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.alpha.chmod(0o751)
        self.backup.parent.chmod(0o700)
        self.checksum.write_text(install.digest(self.backup))
        self.old = (install.digest(self.alpha) + "\r\n").encode()
        self.new = (install.digest(self.candidate) + "\n").encode()
        self.receipt.write_bytes(self.old)
        self.errors = StringIO()
        for mock in (patch.multiple(install, HERE=self.candidate.parent, ALPHA=self.alpha, BACKUP=self.backup,
                                    CHECKSUM=self.checksum, STATE=self.backup.parent, RECEIPT=self.receipt),
                     patch.object(install.sys, "platform", "darwin"),
                     patch.object(install.subprocess, "check_output", return_value="seoto 0.1.6"),
                     patch.object(install.os, "geteuid", return_value=501),
                     patch.object(install.subprocess, "run", side_effect=self.command)):
            mock.start()
            self.addCleanup(mock.stop)
        self.on_approval = lambda: None
        self.failure = subprocess.CalledProcessError(1, "mock-installer")
        self.approvals = 0

    def command(self, args, *, check):
        self.assertTrue(check)
        if args[0] == str(self.installer):
            self.assertEqual(args[1:3], ["--prepare-install", "--core-only"])
            self.assertEqual(args[-1], str(self.alpha))
            self.approvals += 1
            self.on_approval()
            if self.failure:
                raise self.failure
        else:
            self.assertIn(args[0], ["/usr/bin/codesign", str(self.candidate)])

    def invoke(self, action, *args):
        with patch.object(sys, "argv", ["verge_install.py", action, *args]), \
                redirect_stdout(StringIO()), redirect_stderr(self.errors):
            install.main()

    def failed(self, action="install"):
        with self.assertRaises(type(self.failure)) as caught:
            self.invoke(action, "--service")
        self.assertIs(caught.exception, self.failure)
        self.assertIn("Verify the service", self.errors.getvalue())

    def test_service_failure_restores_exact_pre_operation_state(self):
        original = self.alpha.stat()
        original_receipt = self.receipt.stat()
        for action, source in (("install", self.candidate),
                               ("restore", self.backup)):
            with self.subTest(action=action):
                def check_staged():
                    self.assertEqual(self.alpha.read_bytes(), source.read_bytes())
                    expected = self.old if action == "restore" else (install.digest(source)+"\n").encode()
                    self.assertEqual(self.receipt.read_bytes(), expected)

                self.on_approval = check_staged
                self.failed(action)
                self.assertEqual(self.alpha.read_bytes(), b"working")
                self.assertEqual(self.alpha.stat().st_ino, original.st_ino)
                self.assertEqual(self.alpha.stat().st_mode, original.st_mode)
                self.assertEqual(self.receipt.read_bytes(), self.old)
                self.assertEqual(self.receipt.stat().st_ino, original_receipt.st_ino)
                self.assertEqual(self.receipt.stat().st_mode, original_receipt.st_mode)
                self.assertEqual(list(self.alpha.parent.iterdir()), [self.alpha])
                self.assertEqual(set(self.receipt.parent.iterdir()),
                                 {self.receipt, self.checksum, self.backup})

    def test_cancel_first_install_does_not_create_an_empty_receipt(self):
        self.alpha.write_bytes(self.backup.read_bytes())
        self.receipt.unlink()
        self.failure = KeyboardInterrupt()
        self.failed()
        self.assertEqual(self.alpha.read_bytes(), b"original")
        self.assertFalse(self.receipt.exists())

    def test_another_alpha_update_prevents_rollback_of_either_file(self):
        self.on_approval = lambda: self.alpha.write_bytes(b"newer")
        self.failed()
        self.assertEqual(self.alpha.read_bytes(), b"newer")
        self.assertEqual(self.receipt.read_bytes(), self.new)
        self.assertIn("unsafe or incomplete", self.errors.getvalue())

    def test_different_receipt_prevents_rollback_of_either_file(self):
        self.on_approval = lambda: self.receipt.write_bytes(b"external")
        self.failed()
        self.assertEqual(self.alpha.read_bytes(), b"candidate")
        self.assertEqual(self.receipt.read_bytes(), b"external")

    def test_same_bytes_replaced_by_another_writer_are_left_alone(self):
        def replace():
            other = self.alpha.with_name("other")
            other.write_bytes(b"candidate")
            other.replace(self.alpha)

        self.on_approval = replace
        self.failed()
        self.assertEqual(self.alpha.read_bytes(), b"candidate")
        self.assertEqual(self.receipt.read_bytes(), self.new)

    def test_never_follow_changed_receipt_symlink(self):
        def replace():
            self.receipt.unlink()
            self.receipt.symlink_to(self.backup)

        self.on_approval = replace
        self.failed("restore")
        self.assertEqual(self.alpha.read_bytes(), b"original")
        self.assertTrue(self.receipt.is_symlink())
        self.assertEqual(self.backup.read_bytes(), b"original")

    def test_success_and_unchanged_retry_keep_the_selected_build(self):
        self.failure = None
        self.invoke("install", "--service", "--sha256", install.digest(self.candidate))
        self.assertEqual(self.approvals, 1)
        self.assertEqual(self.alpha.read_bytes(), b"candidate")
        self.assertEqual(self.receipt.read_bytes(), self.new)
        self.failure = OSError("mock")
        self.failed()
        self.assertEqual(self.approvals, 2)
        self.assertEqual(self.alpha.read_bytes(), b"candidate")
        self.assertEqual(self.receipt.read_bytes(), self.new)

    def test_no_service_and_verify(self):
        self.invoke("check")
        self.assertEqual(self.alpha.read_bytes(), b"working")
        self.invoke("restore")
        self.assertEqual(self.alpha.read_bytes(), b"original")
        self.invoke("check")
        self.assertEqual(self.approvals, 0)

    def test_first_install_then_restore_from_unrelated_working_directory(self):
        for p in (self.checksum, self.backup, self.receipt):
            p.unlink()
        self.failure = None
        self.invoke("check", "--service")
        self.assertFalse(self.backup.exists())
        self.invoke("install", "--service")
        self.assertEqual(self.backup.read_bytes(), b"working")
        self.assertEqual(self.alpha.read_bytes(), b"candidate")
        self.invoke("restore", "--service")
        self.assertEqual(self.alpha.read_bytes(), b"working")

    def test_external_update_and_damaged_backup_are_not_overwritten(self):
        self.alpha.write_bytes(b"newer")
        with self.assertRaises(SystemExit):
            self.invoke("install", "--service")
        self.alpha.write_bytes(b"working")
        self.backup.write_bytes(b"tampered")
        with self.assertRaises(SystemExit):
            self.invoke("restore", "--service")
        self.assertEqual(self.alpha.read_bytes(), b"working")
        self.assertEqual(self.approvals, 0)

    def test_bundled_checksum_precedes_execution(self):
        (self.candidate.parent / "seoto.sha256").write_text("0" * 64 + "  seoto\n")
        with self.assertRaises(SystemExit):
            self.invoke("install", "--service")
        install.subprocess.check_output.assert_not_called()
        self.assertEqual(self.alpha.read_bytes(), b"working")

    def test_unexpected_binary_is_not_installed(self):
        install.subprocess.check_output.return_value = "another program"
        with self.assertRaises(SystemExit):
            self.invoke("install", "--service")
        self.assertEqual(self.approvals, 0)
        self.assertEqual(self.alpha.read_bytes(), b"working")

    def test_missing_installer_is_rejected_before_staging(self):
        self.installer.unlink()
        with self.assertRaises(SystemExit):
            self.invoke("install", "--service")
        self.assertEqual(self.alpha.read_bytes(), b"working")
        self.assertEqual(self.receipt.read_bytes(), self.old)

    def test_failed_stage_restores_the_receipt_before_approval(self):
        with patch.object(install, "put", side_effect=OSError("not enough space")):
            with self.assertRaisesRegex(OSError, "not enough space"):
                self.invoke("install", "--service")
        self.assertEqual(self.alpha.read_bytes(), b"working")
        self.assertEqual(self.receipt.read_bytes(), self.old)
        self.assertEqual(self.approvals, 0)


if __name__ == "__main__":
    unittest.main()
