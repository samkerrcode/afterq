"""Files and keys go both ways between the package and the `afterq` command.

AFTERQ_CLI names the command. Without it these tests are skipped. In CI, `cargo xtask python` and
the `test` jobs of python.yml set it; the container and source-install jobs don't.
"""

import os
import subprocess
import unittest

import afterq
from support import FileTestCase

CLI = os.environ.get("AFTERQ_CLI")


@unittest.skipUnless(CLI, "AFTERQ_CLI does not name the afterq command")
class CommandLine(FileTestCase):
    def cli(self, *args):
        return subprocess.run([CLI, *args], cwd=self.dir, check=True, capture_output=True)

    def setUp(self):
        super().setUp()
        self.data = os.urandom(200_000)
        (self.dir / "plain").write_bytes(self.data)
        self.cli("keygen", "-o", "cli.key")
        self.cli_key = afterq.SecretKey.from_armor((self.dir / "cli.key").read_bytes())
        self.py_key = afterq.SecretKey.generate(afterq.Suite.EMBEDDED)
        (self.dir / "py.key").write_bytes(self.py_key.to_armor())
        (self.dir / "py.key.pub").write_bytes(self.py_key.public_key.to_armor())

    def test_same_release(self):
        # The wheel wraps a release of the crate; the command is of the same Rust minor.
        version = self.cli("--version").stdout.decode().split()[1]
        self.assertEqual(version.split(".")[:2], afterq.rust_version.split(".")[:2])

    def test_keys_are_the_same(self):
        public = (self.dir / "cli.key.pub").read_bytes()
        self.assertEqual(self.cli_key.public_key.to_armor(), public)
        self.assertEqual(self.cli_key.to_armor(), (self.dir / "cli.key").read_bytes())
        shown = self.cli("inspect", "py.key.pub").stdout.decode()
        self.assertIn(str(self.py_key.fingerprint), shown)

    def test_from_python_to_the_command(self):
        afterq.seal_file(
            self.dir / "plain",
            self.dir / "sealed",
            [self.py_key.public_key, self.cli_key.public_key],
            context=b"reports/q4",
            allow_experimental=True,
        )
        for name in ("py.key", "cli.key"):
            self.cli("open", "-k", name, "-c", "reports/q4", "-o", f"{name}.out", "sealed")
            self.assertEqual((self.dir / f"{name}.out").read_bytes(), self.data)

    def test_from_the_command_to_python(self):
        recipients = ("-r", "py.key.pub", "-r", "cli.key.pub")
        options = ("-c", "reports/q4", "--allow-experimental", "-o", "sealed", "plain")
        self.cli("seal", *recipients, *options)
        for key in (self.py_key, self.cli_key):
            opened = self.dir / "opened"
            afterq.open_file(
                self.dir / "sealed", opened, key, context=b"reports/q4", overwrite=True
            )
            self.assertEqual(opened.read_bytes(), self.data)


if __name__ == "__main__":
    unittest.main()
