"""Alpha installation tests using a synthetic, disposable Verge directory."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import verge_desktop as installer


class Installation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "package"
        self.source.mkdir()
        self.alpha = self.root / installer.ALPHA
        self.alpha.write_bytes(b"original")
        (self.root / installer.STABLE).write_bytes(b"stable")
        self.package(b"new")
        # The test directories are disposable even on a privileged CI runner.
        guard = patch.object(installer, "trusted_directory")
        guard.start()
        self.addCleanup(guard.stop)
        if installer.WIN:
            dll = b"driver"
            (self.source / "wintun.dll").write_bytes(dll)
            checksum = patch.object(installer, "DLL_HASH", installer.digest(dll))
            checksum.start()
            self.addCleanup(checksum.stop)
            env = patch.dict(installer.os.environ, {"ProgramFiles": str(self.root)})
            env.start()
            self.addCleanup(env.stop)

    def package(self, value):
        filename = "seoto" + installer.EXT
        (self.source / filename).write_bytes(value)
        (self.source / "seoto.sha256").write_text(installer.digest(value) + "  " + filename)

    def run_action(self, action, service=False):
        installer.stage(self.root, self.source, action, service)

    def test_repeated_update_and_restore(self):
        self.run_action("check")
        self.assertFalse((self.root / ".seoto-verge").exists())
        self.run_action("install")
        self.package(b"second")
        self.run_action("install")
        self.assertEqual(self.alpha.read_bytes(), b"second")
        self.run_action("restore")
        self.assertEqual(self.alpha.read_bytes(), b"original")
        self.assertEqual((self.root / installer.STABLE).read_bytes(), b"stable")
        self.assertFalse((self.root / installer.DRIVER).exists())

    def test_fail_closed(self):
        (self.source / "seoto.sha256").write_text("wrong")
        with self.assertRaises(ValueError):
            self.run_action("install")
        self.assertEqual(self.alpha.read_bytes(), b"original")
        self.package(b"valid")
        self.run_action("install")
        self.alpha.write_bytes(b"other")
        with self.assertRaises(ValueError):
            self.run_action("restore")
        self.assertEqual(self.alpha.read_bytes(), b"other")

    def test_service_refusal_rolls_back(self):
        with patch.object(installer, "service_args", return_value=["mock"]), \
             patch.object(subprocess, "run", side_effect=subprocess.CalledProcessError(1, "mock")):
            with self.assertRaises(subprocess.CalledProcessError):
                self.run_action("install", True)
        self.assertEqual(self.alpha.read_bytes(), b"original")
        self.assertFalse((self.root / ".seoto-verge" / "receipt.json").exists())
        self.assertFalse((self.root / "Seoto" / installer.DRIVER).exists())

    def test_changed_stable_invalidates_backup(self):
        self.run_action("install")
        (self.root / installer.STABLE).write_bytes(b"upgraded")
        with self.assertRaises(ValueError):
            self.run_action("restore")
        self.assertEqual(self.alpha.read_bytes(), b"new")

    @unittest.skipIf(installer.WIN, "Creating symlinks can require administrator privileges")
    def test_symlink(self):
        self.alpha.unlink()
        self.alpha.symlink_to(self.root / installer.STABLE)
        with self.assertRaises(ValueError):
            self.run_action("install")
        self.assertEqual((self.root / installer.STABLE).read_bytes(), b"stable")


if __name__ == "__main__":
    unittest.main()
