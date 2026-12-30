"""The Python code in README.md runs, and its links work on PyPI."""

import contextlib
import io
import os
import pathlib
import re
import unittest

from support import FileTestCase

README = pathlib.Path(__file__).parents[1] / "README.md"


class Readme(FileTestCase):
    def test_the_code_runs(self):
        text = README.read_text(encoding="utf-8")
        blocks = re.findall(r"^```python\n(.*?)^```$", text, re.MULTILINE | re.DOTALL)
        self.assertGreater(len(blocks), 3)
        previous = os.getcwd()
        os.chdir(self.dir)
        self.addCleanup(os.chdir, previous)
        namespace = {}
        with contextlib.redirect_stdout(io.StringIO()):
            for block in blocks:
                exec(compile(block, "README.md", "exec"), namespace)

    def test_links_are_absolute(self):
        links = re.findall(r"\]\(([^)]*)\)", README.read_text(encoding="utf-8"))
        self.assertGreater(len(links), 3)
        for link in links:
            self.assertTrue(link.startswith("https://"), link)


if __name__ == "__main__":
    unittest.main()
