"""The Python code in README.md runs, and its links work on PyPI."""

import contextlib
import io
import os
import pathlib
import re
import unittest

from support import FileTestCase

README = pathlib.Path(__file__).parents[1] / "README.md"
TEXT = README.read_text(encoding="utf-8")


class Readme(FileTestCase):
    def test_each_example_runs_by_itself(self):
        blocks = re.findall(r"^```python\n(.*?)^```$", TEXT, re.MULTILINE | re.DOTALL)
        self.assertGreater(len(blocks), 5)
        self.addCleanup(os.chdir, os.getcwd())
        for number, block in enumerate(blocks, 1):
            directory = self.dir / str(number)
            directory.mkdir()
            os.chdir(directory)
            with self.subTest(block=block), contextlib.redirect_stdout(io.StringIO()):
                exec(compile(block, f"README.md, example {number}", "exec"), {})

    def test_links(self):
        headings = re.findall(r"^#+ (.*)$", TEXT, re.MULTILINE)
        anchors = {f"#{heading.lower().replace(' ', '-')}" for heading in headings}
        links = re.findall(r"\]\(([^)]*)\)", TEXT)
        self.assertGreater(len(links), 5)
        for link in links:
            self.assertTrue(link in anchors or link.startswith("https://"), link)

    def test_images(self):
        # The HTML ones: `test_links` covers those in Markdown. PyPI resolves no relative path.
        images = re.findall(r"""\b(?:src|srcset)=["']?([^"'\s>]*)""", TEXT)
        self.assertGreater(len(images), 0)
        for image in images:
            self.assertTrue(image.startswith("https://"), image)


if __name__ == "__main__":
    unittest.main()
