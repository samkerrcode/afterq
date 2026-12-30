"""Shared by the tests. Standard library only, so that a wheel can be tested offline."""

import pathlib
import sys
import tempfile
import unittest

import afterq

REPOSITORY = pathlib.Path(__file__).resolve().parents[3]
SUITES = (
    afterq.Suite.DEFAULT,
    afterq.Suite.DEFAULT_XCHACHA,
    afterq.Suite.CNSA2,
    afterq.Suite.EMBEDDED,
)

# The tests are for an installed package, never for the source tree.
assert pathlib.Path(afterq.__file__).is_relative_to(sys.prefix), afterq.__file__


class FileTestCase(unittest.TestCase):
    """A test with an empty directory, `self.dir`."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)

    def names(self):
        return sorted(path.name for path in self.dir.iterdir())
