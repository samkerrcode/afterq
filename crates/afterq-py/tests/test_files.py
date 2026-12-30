"""`seal_file` and `open_file`."""

import errno
import os
import pathlib
import signal
import stat
import subprocess
import sys
import threading
import time
import unittest
import warnings

import afterq
from support import FileTestCase

KEY = afterq.SecretKey.generate()
OTHER = afterq.SecretKey.generate()


def seal_file(source, destination, keys=KEY.public_key, **options):
    return afterq.seal_file(source, destination, keys, allow_experimental=True, **options)


def symlink(link, target):
    try:
        link.symlink_to(target)
    except OSError as error:  # Windows, without the privilege
        raise unittest.SkipTest(f"no symbolic links: {error}") from error


class Files(FileTestCase):
    def setUp(self):
        super().setUp()
        self.plain = self.dir / "plain"
        self.sealed = self.dir / "sealed"
        self.opened = self.dir / "opened"
        self.plain.write_bytes(b"data")
        seal_file(self.plain, self.sealed)

    def check_failure(self, exception, call, *args, **options):
        """`call` raises exactly `exception` and changes nothing in the directory."""
        before = {name: (self.dir / name).lstat().st_mtime_ns for name in self.names()}
        with self.assertRaises(exception) as caught:
            call(*args, **options)
        self.assertIs(type(caught.exception), exception)
        after = {name: (self.dir / name).lstat().st_mtime_ns for name in self.names()}
        self.assertEqual(before, after)
        return caught.exception

    def test_round_trip(self):
        self.assertIsNone(afterq.open_file(self.sealed, self.opened, KEY))
        self.assertEqual(self.opened.read_bytes(), b"data")
        self.assertEqual(self.names(), ["opened", "plain", "sealed"])

    def test_the_file_and_the_one_shot_functions_agree(self):
        self.assertEqual(afterq.open(self.sealed.read_bytes(), KEY), b"data")
        self.sealed.write_bytes(
            afterq.seal(b"other", KEY.public_key, context=b"name", allow_experimental=True)
        )
        afterq.open_file(str(self.sealed), str(self.opened), [OTHER, KEY], context=b"name")
        self.assertEqual(self.opened.read_bytes(), b"other")

    def test_sizes_around_the_chunk_size(self):
        for size in (0, 1, 65535, 65536, 65537, 3 * 65536):
            data = os.urandom(size)
            self.plain.write_bytes(data)
            seal_file(self.plain, self.sealed, overwrite=True)
            afterq.open_file(self.sealed, self.opened, KEY, overwrite=True)
            self.assertEqual(self.opened.read_bytes(), data)

    def test_paths(self):
        name = "naïve ☃ file"
        os.chdir(self.dir)
        self.addCleanup(os.chdir, pathlib.Path(__file__).parent)
        seal_file("plain", name)
        afterq.open_file(pathlib.PurePath(name), "opened", KEY)
        self.assertEqual(self.opened.read_bytes(), b"data")
        for wrong in (b"plain", 3, None):
            with self.assertRaises(TypeError):
                seal_file(wrong, "x")
            with self.assertRaises(TypeError):
                seal_file("plain", wrong)
        self.check_failure(ValueError, seal_file, "plain", "with\0nul")

    def test_an_existing_destination_is_refused(self):
        self.opened.write_bytes(b"mine")
        for call, source, key in (
            (seal_file, self.plain, KEY.public_key),
            (afterq.open_file, self.sealed, KEY),
        ):
            error = self.check_failure(FileExistsError, call, source, self.opened, key)
            self.assertEqual((error.errno, error.filename), (errno.EEXIST, str(self.opened)))
            call(source, self.opened, key, overwrite=True)
            self.assertNotEqual(self.opened.read_bytes(), b"mine")

    def test_overwrite_takes_only_a_bool(self):
        for value in (1, "no", None):
            self.check_failure(TypeError, seal_file, self.plain, self.sealed, overwrite=value)
            with self.assertRaises(TypeError):
                afterq.open_file(self.sealed, self.opened, KEY, overwrite=value)

    def test_source_and_destination_must_differ(self):
        os.link(self.plain, self.dir / "hard")
        names = [self.plain, self.dir / "." / "plain", self.dir / "hard"]
        for name in names:
            for overwrite in (False, True):
                self.check_failure(ValueError, seal_file, self.plain, name, overwrite=overwrite)
        for overwrite in (False, True):
            self.check_failure(
                ValueError, afterq.open_file, self.sealed, self.sealed, KEY, overwrite=overwrite
            )

    def test_a_symbolic_link_to_the_source_is_the_source(self):
        link = self.dir / "link"
        symlink(link, self.plain)
        self.check_failure(ValueError, seal_file, self.plain, link, overwrite=True)
        self.check_failure(ValueError, seal_file, link, self.plain, overwrite=True)

    def test_a_dangling_link_is_an_existing_destination(self):
        link = self.dir / "link"
        symlink(link, self.dir / "nothing")
        self.check_failure(FileExistsError, seal_file, self.plain, link)

    def test_missing_files(self):
        missing = self.dir / "missing"
        for source, destination, named in (
            (missing, self.opened, missing),
            (self.plain, missing / "file", missing / "file"),
        ):
            error = self.check_failure(FileNotFoundError, seal_file, source, destination)
            self.assertEqual((error.errno, error.filename), (errno.ENOENT, str(named)))
            self.assertNotIn("os error", str(error))
        error = self.check_failure(FileNotFoundError, afterq.open_file, missing, self.opened, KEY)
        self.assertEqual(error.filename, str(missing))

    def test_a_directory_as_source(self):
        # What Python's own open() raises for one.
        with self.assertRaises(OSError) as expected:
            open(self.dir, "rb")
        for call, key in ((seal_file, KEY.public_key), (afterq.open_file, KEY)):
            error = self.check_failure(type(expected.exception), call, self.dir, self.opened, key)
            self.assertEqual(error.filename, str(self.dir))

    @unittest.skipIf(os.name == "nt" or os.getuid() == 0, "needs Unix permissions")
    def test_permissions(self):
        self.plain.chmod(0)
        error = self.check_failure(PermissionError, seal_file, self.plain, self.opened)
        self.assertEqual(error.filename, str(self.plain))
        locked = self.dir / "locked"
        locked.mkdir(0o500)
        error = self.check_failure(
            PermissionError, afterq.open_file, self.sealed, locked / "file", KEY
        )
        self.assertEqual(error.filename, str(locked / "file"))

    @unittest.skipIf(os.name == "nt", "needs Unix permissions")
    def test_a_decrypted_file_is_for_its_owner_only(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        self.opened.write_bytes(b"")
        self.opened.chmod(0o666)
        afterq.open_file(self.sealed, self.opened, KEY, overwrite=True)
        self.assertEqual(stat.S_IMODE(self.opened.stat().st_mode), 0o600)
        seal_file(self.plain, self.sealed, overwrite=True)
        self.assertEqual(stat.S_IMODE(self.sealed.stat().st_mode), 0o644)

    def test_afterq_errors_are_not_os_errors(self):
        good = self.sealed.read_bytes()
        cases = (
            (afterq.CryptoError, good[:-1] + bytes([good[-1] ^ 1]), KEY, b""),
            (afterq.CryptoError, good[:-1], KEY, b""),
            (afterq.CryptoError, good, KEY, b"wrong"),
            (afterq.CryptoError, good, [KEY, OTHER], b"wrong"),
            (afterq.NoRecipientError, good, OTHER, b""),
            (afterq.MalformedError, b"not an envelope, but long enough to hold a header", KEY, b""),
            (afterq.InvalidLengthError, good, KEY, b"x" * 4097),
        )
        for overwrite in (False, True):
            if overwrite:
                self.opened.write_bytes(b"mine")
            for exception, data, keys, context in cases:
                self.sealed.write_bytes(data)
                error = self.check_failure(
                    exception, afterq.open_file, self.sealed, self.opened, keys,
                    context=context, overwrite=overwrite,
                )
                self.assertNotIsInstance(error, OSError)

    def test_the_opt_in(self):
        error = self.check_failure(
            afterq.PolicyError, afterq.seal_file, self.plain, self.opened, KEY.public_key
        )
        self.assertIn("allow_experimental is False", str(error))
        with self.assertRaises(TypeError):
            afterq.seal_file(self.plain, self.opened, KEY.public_key, allow_experimental="false")
        self.check_failure(
            afterq.PolicyError, seal_file, self.plain, self.opened, suite=afterq.Suite.CNSA2
        )

    @unittest.skipUnless(sys.platform == "darwin", "makes the removal fail with a macOS ACL")
    def test_a_leftover_hidden_name_is_a_warning(self):
        # Files can be created and linked in this directory, but not removed.
        out = self.dir / "out"
        out.mkdir()
        rule = "everyone deny delete_child"
        subprocess.run(["chmod", "+a", rule, out], check=True)
        self.addCleanup(subprocess.run, ["chmod", "-N", out], check=True)
        for call, source, key in (
            (seal_file, self.plain, KEY.public_key),
            (afterq.open_file, self.sealed, KEY),
        ):
            destination = out / call.__name__
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                call(source, destination, key)
            self.assertTrue(destination.exists())
            (warning,) = caught
            self.assertIs(warning.category, RuntimeWarning)
            hidden = [p for p in out.iterdir() if p.name.startswith(f".{call.__name__}.afterq-")]
            self.assertEqual(len(hidden), 1)
            self.assertIn(str(hidden[0]), str(warning.message))


class LongCalls(FileTestCase):
    def setUp(self):
        super().setUp()
        self.plain = self.dir / "plain"
        self.sealed = self.dir / "sealed"

    def big_file(self, mebibytes):
        with open(self.plain, "wb") as file:
            file.truncate(mebibytes << 20)  # sparse where the file system can

    def test_another_thread_keeps_running(self):
        self.big_file(64)
        ticks, done = [], threading.Event()

        def tick():
            while not done.wait(0.001):
                ticks.append(time.monotonic())

        thread = threading.Thread(target=tick)
        thread.start()
        start = time.monotonic()
        seal_file(self.plain, self.sealed)
        end = time.monotonic()
        done.set()
        thread.join()
        # A smoke test: without releasing the lock there would be none.
        self.assertGreater(sum(start < t < end for t in ticks), 3)

    def test_an_exception_from_a_signal_stops_the_call(self):
        class Stop(Exception):
            pass

        def stop(*_):
            raise Stop

        self.big_file(512)
        previous = signal.signal(signal.SIGINT, stop)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        timer = threading.Timer(0.05, signal.raise_signal, [signal.SIGINT])
        timer.start()
        with self.assertRaises(Stop):
            seal_file(self.plain, self.sealed)
        timer.join()
        # Stopped early: nothing was published, and the hidden file is gone.
        self.assertEqual(self.names(), ["plain"])

    @unittest.skipIf(os.name == "nt", "needs the resource module")
    def test_memory_does_not_grow_with_the_file(self):
        self.big_file(256)
        script = """if True:
            import resource, sys, afterq
            unit = 1 if sys.platform == "darwin" else 1024
            peak = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * unit
            plain, sealed, opened = sys.argv[1:]
            key = afterq.SecretKey.generate()
            before = peak()
            afterq.seal_file(plain, sealed, key.public_key, allow_experimental=True)
            afterq.open_file(sealed, opened, key)
            print(peak() - before)
        """
        command = [sys.executable, "-I", "-c", script, self.plain, self.sealed, self.dir / "opened"]
        output = subprocess.run(command, check=True, capture_output=True, text=True).stdout
        self.assertLess(int(output), 32 << 20)


if __name__ == "__main__":
    unittest.main()
