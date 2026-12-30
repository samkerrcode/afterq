"""Checks the Python package's metadata (docs/RELEASING.md › The Python package).

    python3 tools/release_check.py                       on every change
    python3 tools/release_check.py X.Y.Z                 on a release PR and on the tag py-vX.Y.Z
    python3 tools/release_check.py [X.Y.Z] --dist DIR    DIR holds exactly the files to publish,
                                                         with the right metadata and contents

It changes nothing. Standard library only; needs Python 3.11 or later.
"""

import argparse
import datetime
import email
import pathlib
import re
import sys
import tarfile
import tomllib
import zipfile

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
REPOSITORY = PACKAGE.parents[1]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# Decision D7.2-Py. The build jobs of .github/workflows/python.yml make one each.
PLATFORMS = (
    "macosx_11_0_arm64",
    "macosx_11_0_x86_64",
    "manylinux_2_28_aarch64",
    "manylinux_2_28_x86_64",
    "win_amd64",
)

problems = []


def check(condition, problem):
    if not condition:
        problems.append(problem)


def read(name):
    return (PACKAGE / name).read_text(encoding="utf-8")


def check_versions():
    manifest = tomllib.loads(read("Cargo.toml"))
    version = manifest["package"]["version"]
    check(re.fullmatch(r"\d+\.\d+\.\d+", version), f"Cargo.toml: version {version} is not X.Y.Z")
    check(manifest["package"].get("publish") is False, "Cargo.toml: publish must be false")
    for name, dependency in manifest["dependencies"].items():
        check("path" not in dependency, f"Cargo.toml: {name} must come from crates.io")
        check(dependency["version"].startswith("="), f"Cargo.toml: {name} needs an exact `=` pin")
    rust = manifest["dependencies"]["afterq"]["version"].removeprefix("=")
    check(
        rust.split(".")[:2] == version.split(".")[:2],
        f"Cargo.toml: version {version} does not have the minor of afterq {rust}",
    )
    locked = {p["name"]: p for p in tomllib.loads(read("Cargo.lock"))["package"]}
    check(locked["afterq-py"]["version"] == version, f"Cargo.lock: afterq-py is not at {version}")
    check(
        (locked["afterq"]["version"], locked["afterq"].get("source")) == (rust, CRATES_IO),
        f"Cargo.lock: afterq is not {rust} from crates.io",
    )
    return version


def check_build_tool():
    project = tomllib.loads(read("pyproject.toml"))
    (maturin,) = project["build-system"]["requires"]
    check(re.fullmatch(r"maturin==\d+\.\d+\.\d+", maturin), "pyproject.toml: pin maturin exactly")
    for name in ("requirements/build.in", "requirements/build.txt"):
        pins = re.findall(r"^maturin==[\d.]+", read(name), re.MULTILINE)
        check(pins == [maturin], f"{name}: has {pins}, but pyproject.toml requires {maturin}")


def check_readme(release):
    """README.md is the page on PyPI, and can't be changed there after a release."""
    readme = read("README.md")
    rust = tomllib.loads(read("Cargo.toml"))["package"]["rust-version"]
    check(f"Rust {rust} or later" in readme, f"README.md: does not ask for Rust {rust} or later")
    if release:
        note = "not on PyPI yet" in readme
        check(not note, "README.md: remove the note that the package is not on PyPI yet")


def check_license_files():
    for name in ("LICENSE-MIT", "LICENSE-APACHE"):
        same = (PACKAGE / name).read_bytes() == (REPOSITORY / name).read_bytes()
        check(same, f"{name}: differs from the repository's")


def sections():
    """The `## ` sections of the changelog: (heading, notes), in order."""
    parts = re.split(r"^## (.*)$", read("CHANGELOG.md"), flags=re.MULTILINE)[1:]
    return [(heading, notes.strip()) for heading, notes in zip(parts[::2], parts[1::2])]


def check_changelog(version, release):
    found = sections()
    check(found and found[0][0] == "[Unreleased]", "CHANGELOG.md: [Unreleased] must come first")
    released = [re.fullmatch(r"\[(\d+\.\d+\.\d+)\] - (\d{4}-\d\d-\d\d)", h) for h, _ in found[1:]]
    if not all(released):
        problems.append("CHANGELOG.md: a section is not headed `## [X.Y.Z] - YYYY-MM-DD`")
        return
    versions = [tuple(map(int, match[1].split("."))) for match in released]
    check(versions == sorted(set(versions), reverse=True), "CHANGELOG.md: sections out of order")
    if not release:
        return
    if not released or released[0][1] != version:
        problems.append(f"CHANGELOG.md: the newest section is not [{version}]")
        return
    check(found[1][1], f"CHANGELOG.md: [{version}] has no notes")
    check(not found[0][1], f"CHANGELOG.md: move the notes under [Unreleased] into [{version}]")
    date = datetime.date.fromisoformat(released[0][2])
    tomorrow = datetime.datetime.now(datetime.UTC).date() + datetime.timedelta(days=1)
    check(date <= tomorrow, f"CHANGELOG.md: [{version}] is dated in the future")


def check_names(where, found, expected):
    for name in sorted(expected - found):
        problems.append(f"{where}: {name} is missing")
    for name in sorted(found - expected):
        problems.append(f"{where}: {name} is not expected")


def check_metadata(where, text, version):
    """What PyPI shows and pip goes by is what pyproject.toml and README.md say."""
    project = tomllib.loads(read("pyproject.toml"))["project"]
    metadata = email.message_from_string(text)
    for field, expected in {
        "Name": [project["name"]],
        "Version": [version],
        "Summary": [project["description"]],
        "Requires-Python": [project["requires-python"]],
        "Requires-Dist": [],  # no other Python package (decision D7.2-Py)
        "License-Expression": [project["license"]],
        "License-File": project["license-files"],
        "Classifier": project["classifiers"],
        "Project-URL": [f"{name}, {url}" for name, url in project["urls"].items()],
    }.items():
        found = metadata.get_all(field, [])
        check(sorted(found) == sorted(expected), f"{where}: {field} is {found}, not {expected}")
    kind = metadata.get("Description-Content-Type", "")
    check(kind.startswith("text/markdown"), f"{where}: the description is {kind or 'untyped'}")
    same = metadata.get_payload().rstrip() == read("README.md").rstrip()  # maturin adds a newline
    check(same, f"{where}: the description is not README.md")


def check_contents(where, contents, sources):
    """`contents` (name to bytes) has the files of this directory that `sources` names."""
    for name, source in sources.items():
        same = contents.get(name) in (None, (PACKAGE / source).read_bytes())  # None: reported
        check(same, f"{where}: {name} differs from {source}")


def check_wheel(path, version, platform):
    with zipfile.ZipFile(path) as wheel:
        contents = {name: wheel.read(name) for name in wheel.namelist()}
    info = f"afterq-{version}.dist-info"
    sources = {f"afterq/{n}": f"python/afterq/{n}" for n in ("__init__.py", "_native.pyi", "py.typed")}
    licenses = tomllib.loads(read("pyproject.toml"))["project"]["license-files"]
    sources |= {f"{info}/licenses/{name}": name for name in licenses}
    module = "afterq/_native.pyd" if platform.startswith("win") else "afterq/_native.abi3.so"
    generated = {f"{info}/{n}" for n in ("METADATA", "RECORD", "WHEEL", "sboms/afterq-py.cyclonedx.json")}
    check_names(path.name, contents.keys(), sources.keys() | generated | {module})
    check_contents(path.name, contents, sources)
    check_metadata(path.name, contents.get(f"{info}/METADATA", b"").decode(), version)
    tags = email.message_from_bytes(contents.get(f"{info}/WHEEL", b"")).get_all("Tag")
    check(tags == [f"cp311-abi3-{platform}"], f"{path.name}: its tags are {tags}")


def check_sdist(path, version):
    with tarfile.open(path) as sdist:
        contents = {file.name: sdist.extractfile(file).read() for file in sdist if file.isfile()}
        links = [file.name for file in sdist if not (file.isfile() or file.isdir())]
    check(not links, f"{path.name}: {links} are not ordinary files")
    names = [
        "CHANGELOG.md", "Cargo.lock", "Cargo.toml", "LICENSE-APACHE", "LICENSE-MIT",
        "LICENSE-THIRD-PARTY.txt", "README.md", "pyproject.toml", "python/afterq/__init__.py",
        "python/afterq/_native.pyi", "python/afterq/py.typed",
    ]
    names += [f"src/{file.name}" for file in (PACKAGE / "src").glob("*.rs")]
    sources = {f"afterq-{version}/{name}": name for name in names}
    metadata = f"afterq-{version}/PKG-INFO"
    check_names(path.name, contents.keys(), sources.keys() | {metadata})
    check_contents(path.name, contents, sources)
    check_metadata(path.name, contents.get(metadata, b"").decode(), version)


def check_files(directory, version):
    sdist = f"afterq-{version}.tar.gz"
    wheels = {f"afterq-{version}-cp311-abi3-{platform}.whl": platform for platform in PLATFORMS}
    found = {path.name for path in directory.iterdir()}
    check_names(directory, found, {sdist, *wheels})
    if sdist in found:
        check_sdist(directory / sdist, version)
    for name in sorted(found & wheels.keys()):
        check_wheel(directory / name, version, wheels[name])


def main():
    parser = argparse.ArgumentParser(description="Checks the metadata of the Python package.")
    parser.add_argument("release", nargs="?", metavar="X.Y.Z")
    parser.add_argument("--dist", type=pathlib.Path, metavar="DIR")
    args = parser.parse_args()

    version = check_versions()
    check_build_tool()
    check_readme(release=args.release is not None)
    check_license_files()
    check(args.release in (None, version), f"Cargo.toml has version {version}, not {args.release}")
    check_changelog(version, release=args.release is not None)
    if args.dist:
        check_files(args.dist, version)

    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        sys.exit(1)
    print(f"afterq {version} (Python): metadata is consistent")


if __name__ == "__main__":
    main()
