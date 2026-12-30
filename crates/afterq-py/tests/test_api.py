"""Keys, `seal` and `open`, argument types, exceptions and version information."""

import copy
import inspect
import pathlib
import pickle
import re
import tomllib
import unittest

import afterq
from support import SUITES

KEY = afterq.SecretKey.generate()
OTHER = afterq.SecretKey.generate()


def sealed(data=b"data", keys=KEY.public_key, **options):
    return afterq.seal(data, keys, allow_experimental=True, **options)


class Version(unittest.TestCase):
    def test_versions_are_those_of_the_manifest(self):
        path = pathlib.Path(__file__).parents[1] / "Cargo.toml"
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(afterq.__version__, manifest["package"]["version"])
        self.assertEqual("=" + afterq.rust_version, manifest["dependencies"]["afterq"]["version"])
        self.assertEqual(afterq.supported_formats, ("PQE1",))

    def test_all_names_exist_and_have_documentation(self):
        for name in afterq.__all__:
            value = getattr(afterq, name)
            if inspect.isclass(value) or inspect.isbuiltin(value):
                self.assertTrue(value.__doc__, name)


class Keys(unittest.TestCase):
    def test_every_suite_round_trips_through_armor(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                key = afterq.SecretKey.generate(suite)
                secret, public = key.to_armor(), key.public_key.to_armor()
                self.assertTrue(secret.startswith(b"-----BEGIN AFTERQ SECRET KEY-----\n"))
                self.assertTrue(public.startswith(b"-----BEGIN AFTERQ PUBLIC KEY-----\n"))
                for form in (bytes, bytes.decode):
                    again = afterq.SecretKey.from_armor(form(secret))
                    self.assertEqual(again.to_armor(), secret)
                    self.assertEqual(again.public_key, key.public_key)
                    self.assertEqual(afterq.PublicKey.from_armor(form(public)), key.public_key)

    def test_fingerprint(self):
        fingerprint = KEY.fingerprint
        self.assertEqual(fingerprint, KEY.public_key.fingerprint)
        self.assertNotEqual(fingerprint, OTHER.fingerprint)
        self.assertRegex(str(fingerprint), r"\A[0-9a-f]{64}\Z")
        self.assertEqual(bytes(fingerprint).hex(), str(fingerprint))
        self.assertIn(str(fingerprint), repr(fingerprint))

    def test_equality_and_hashing(self):
        again = afterq.PublicKey.from_armor(KEY.public_key.to_armor())
        self.assertEqual(len({KEY.public_key, again, OTHER.public_key}), 2)
        self.assertEqual(len({KEY.fingerprint, again.fingerprint, OTHER.fingerprint}), 2)
        self.assertNotEqual(KEY.public_key, "a string")
        # A secret key is equal only to itself, so comparing two says nothing about them.
        self.assertNotEqual(KEY, afterq.SecretKey.from_armor(KEY.to_armor()))

    def test_a_secret_key_does_not_show_itself(self):
        body = KEY.to_armor().decode().splitlines()[1]
        for text in (repr(KEY), str(KEY), f"{KEY}", "%r" % [KEY]):
            self.assertIn("REDACTED", text)
            self.assertNotIn(body[8:24], text)

    def test_keys_cannot_be_pickled_or_copied(self):
        for value in (KEY, KEY.public_key, KEY.fingerprint):
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.assertRaisesRegex(TypeError, "cannot pickle"):
                    pickle.dumps(value, protocol)
            for duplicate in (copy.copy, copy.deepcopy):
                with self.assertRaisesRegex(TypeError, "cannot pickle"):
                    duplicate(value)

    def test_objects_are_immutable_and_only_made_by_their_constructors(self):
        for value in (KEY, KEY.public_key, KEY.fingerprint, afterq.Suite.DEFAULT):
            with self.assertRaises(AttributeError):
                value.note = "x"
            with self.assertRaises(TypeError):
                type(value)()
            with self.assertRaises(TypeError):
                type("Sub", (type(value),), {})
        with self.assertRaises(AttributeError):
            KEY.public_key = OTHER.public_key

    def test_malformed_keys(self):
        for text in ("", b"", "no key", "é", KEY.public_key.to_armor(), b"\0" * 100):
            with self.assertRaises(afterq.MalformedError):
                afterq.SecretKey.from_armor(text)
        # The strict form: what Python's text mode would write on Windows.
        crlf = KEY.public_key.to_armor().replace(b"\n", b"\r\n")
        with self.assertRaises(afterq.MalformedError):
            afterq.PublicKey.from_armor(crlf)
        for wrong in (None, 1, bytearray(KEY.to_armor())):
            with self.assertRaises(TypeError):
                afterq.SecretKey.from_armor(wrong)


class SealAndOpen(unittest.TestCase):
    def test_every_suite(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                key = afterq.SecretKey.generate(suite)
                envelope = sealed(b"data", key.public_key, suite=suite, context=b"name")
                self.assertTrue(envelope.startswith(b"PQE1"))
                self.assertEqual(afterq.open(envelope, key, context=b"name"), b"data")

    def test_arbitrary_bytes(self):
        every_byte = bytes(range(256))
        for data in (b"", b"\0", every_byte, every_byte * 1025):
            for context in (b"", b"\0", every_byte * 16):
                envelope = sealed(data, context=context)
                self.assertEqual(afterq.open(envelope, KEY, context=context), data)

    def test_several_recipients(self):
        keys = [afterq.SecretKey.generate(suite) for suite in SUITES]
        publics = [key.public_key for key in keys]
        for recipients in (publics, tuple(publics), iter(publics), publics + publics):
            envelope = sealed(keys=recipients)
            for key in keys:
                self.assertEqual(afterq.open(envelope, key), b"data")
            with self.assertRaises(afterq.NoRecipientError):
                afterq.open(envelope, OTHER)

    def test_several_keys(self):
        envelope = sealed()
        for keys in ([KEY], [OTHER, KEY], (KEY, OTHER), iter([OTHER, KEY]), [KEY, KEY, OTHER]):
            self.assertEqual(afterq.open(envelope, keys), b"data")
        for keys in ([], [OTHER], [OTHER, afterq.SecretKey.generate()]):
            with self.assertRaises(afterq.NoRecipientError):
                afterq.open(envelope, keys)

    def test_number_of_recipients(self):
        for recipients in ([], [KEY.public_key] * 257):
            with self.assertRaises(afterq.InvalidLengthError):
                sealed(keys=recipients)
        envelope = sealed(keys=iter([KEY.public_key] * 256))
        self.assertEqual(afterq.open(envelope, KEY), b"data")

    def test_an_endless_iterable_of_recipients(self):
        taken = 0

        def endless():
            nonlocal taken
            while taken < 10_000:
                taken += 1
                yield KEY.public_key

        with self.assertRaises(afterq.InvalidLengthError):
            sealed(keys=endless())
        self.assertEqual(taken, 257)

    def test_the_limit_is_not_for_secret_keys(self):
        self.assertEqual(afterq.open(sealed(), [OTHER] * 300 + [KEY]), b"data")

    def test_context_length(self):
        with self.assertRaises(afterq.InvalidLengthError):
            sealed(context=b"x" * 4097)

    def test_the_opt_in_is_needed_for_every_suite(self):
        for suite in SUITES:
            key = afterq.SecretKey.generate(suite).public_key
            for options in ({}, {"allow_experimental": False}):
                with self.assertRaisesRegex(afterq.PolicyError, "allow_experimental is False"):
                    afterq.seal(b"data", key, suite=suite, **options)

    def test_a_suite_restricts_its_recipients(self):
        with self.assertRaises(afterq.PolicyError) as caught:
            sealed(suite=afterq.Suite.CNSA2)
        self.assertNotIn("allow_experimental", str(caught.exception))

    def test_a_failed_decryption_does_not_say_why(self):
        envelope = sealed(context=b"right")
        flipped = envelope[:-1] + bytes([envelope[-1] ^ 1])
        texts = set()
        for data, context in ((envelope, b"wrong"), (flipped, b"right"), (envelope[:-1], b"right")):
            with self.assertRaises(afterq.CryptoError) as caught:
                afterq.open(data, KEY, context=context)
            texts.add((str(caught.exception), caught.exception.args))
        self.assertEqual(len(texts), 1)


class Arguments(unittest.TestCase):
    def test_the_opt_in_takes_only_a_bool(self):
        for value in (1, 0, None, "true", "false", [True]):
            with self.assertRaises(TypeError):
                afterq.seal(b"data", KEY.public_key, allow_experimental=value)

    def test_data_and_context_take_only_bytes(self):
        envelope = sealed()
        for wrong in ("text", bytearray(b"data"), memoryview(b"data"), None, 4):
            with self.assertRaises(TypeError):
                sealed(wrong)
            with self.assertRaises(TypeError):
                sealed(context=wrong)
            with self.assertRaises(TypeError):
                afterq.open(wrong, KEY)
            with self.assertRaises(TypeError):
                afterq.open(envelope, KEY, context=wrong)

    def test_keys_of_the_wrong_kind(self):
        envelope = sealed()
        for wrong in (None, "key", KEY, [KEY], [KEY.public_key, None], KEY.public_key.to_armor()):
            with self.assertRaisesRegex(TypeError, "PublicKey"):
                sealed(keys=wrong)
        for wrong in (None, "key", KEY.public_key, [KEY, KEY.public_key]):
            with self.assertRaisesRegex(TypeError, "SecretKey"):
                afterq.open(envelope, wrong)

    def test_an_exception_from_the_iterable_passes_through(self):
        def broken():
            yield KEY.public_key
            raise LookupError("mine")

        with self.assertRaisesRegex(LookupError, "mine"):
            sealed(keys=broken())

        class Broken:
            def __iter__(self):
                raise self.error

        for Broken.error in (LookupError("mine"), TypeError("mine")):
            with self.assertRaisesRegex(type(Broken.error), "^mine$"):
                sealed(keys=Broken())
            with self.assertRaisesRegex(type(Broken.error), "^mine$"):
                afterq.open(sealed(), Broken())

    def test_the_suite_takes_only_a_suite(self):
        for wrong in ("DEFAULT", 0, None):
            with self.assertRaises(TypeError):
                sealed(suite=wrong)
            with self.assertRaises(TypeError):
                afterq.SecretKey.generate(wrong)

    def test_options_are_keywords_only(self):
        with self.assertRaises(TypeError):
            afterq.seal(b"data", KEY.public_key, b"context")
        with self.assertRaises(TypeError):
            afterq.open(sealed(), KEY, b"")


class Exceptions(unittest.TestCase):
    def test_one_exception_for_each_rust_error(self):
        # From SPEC.md's error classes, as afterq::Error names them.
        errors = "UnknownAlgorithm Unsupported InvalidLength InvalidPublicKey Policy Rng Malformed"
        expected = {f"{name}Error" for name in f"{errors} NoRecipient Crypto".split()}
        found = {
            name
            for name in afterq.__all__
            if inspect.isclass(getattr(afterq, name))
            and issubclass(getattr(afterq, name), afterq.AfterQError)
        }
        self.assertEqual(found, expected | {"AfterQError"})
        for name in expected:
            cls = getattr(afterq, name)
            self.assertEqual(cls.__bases__, (afterq.AfterQError,))
            self.assertEqual(cls.__module__, "afterq")
            self.assertIsInstance(pickle.loads(pickle.dumps(cls("x"))), cls)

    def test_no_exception_shows_a_secret(self):
        armor = KEY.to_armor().decode()
        body = re.sub(r"-----.*-----|\n", "", armor)
        for text in (armor[:-1], armor.replace("SECRET", "PUBLIC"), armor.replace("\n", "\r\n")):
            with self.assertRaises(afterq.AfterQError) as caught:
                afterq.SecretKey.from_armor(text)
            self.assertNotIn(body[8:24], repr(caught.exception))
        with self.assertRaises(TypeError) as caught:
            sealed(keys=[KEY])
        self.assertNotIn(body[8:24], repr(caught.exception))


if __name__ == "__main__":
    unittest.main()
