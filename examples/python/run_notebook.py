"""Runs the code cells of a notebook in order, without Jupyter. Any exception fails the run.

    python examples/python/run_notebook.py examples/python/demo.ipynb [--write]

--write stores what the cells printed in the notebook, as Jupyter would. CI runs this against the
built wheel. Standard library only.
"""

import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile


def main(path, write):
    notebook = json.loads(path.read_text(encoding="utf-8"))
    cells = [cell for cell in notebook["cells"] if cell["cell_type"] == "code"]
    namespace = {"__name__": "__main__"}
    with tempfile.TemporaryDirectory() as directory:
        os.chdir(directory)
        for number, cell in enumerate(cells, 1):
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                exec(compile("".join(cell["source"]), f"cell {number}", "exec"), namespace)
            text = printed.getvalue()
            print(f"[{number}] {text}", end="" if text.endswith("\n") else "\n")
            cell["execution_count"] = number
            cell["outputs"] = [
                {"name": "stdout", "output_type": "stream", "text": text.splitlines(keepends=True)}
            ] if text else []
        os.chdir(path.parent)
    if write:
        text = json.dumps(notebook, indent=1, ensure_ascii=False) + "\n"
        path.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]).resolve(), "--write" in sys.argv[2:])
