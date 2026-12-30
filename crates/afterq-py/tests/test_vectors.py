"""The committed `PQE1` golden vectors, as far as the package's API can express them.

Every entry is either run or skipped for one of the reasons in SKIPPED. The number of entries
for each reason is fixed here, so a new entry can't be skipped unnoticed.
"""

import collections
import json
import unittest

import afterq
from support import REPOSITORY

PATH = REPOSITORY / "tests" / "vectors" / "pqe1" / "vectors.json"
VECTORS = json.loads(PATH.read_text(encoding="utf-8"))
DEFAULT_POLICY = {"minimum_status": "Deprecated", "max_unwrap_attempts": 16}

SKIPPED = {
    "needs a detached header": 7,
    "needs another open policy": 6,
    "needs a binary key record": 9,
}


def armor(lines):
    return "".join(line + "\n" for line in lines).encode("ascii")


def reason_to_skip(entry):
    if entry.get("form") == "record":
        return "needs a binary key record"
    if entry.get("placement") == "detached":
        return "needs a detached header"
    if entry.get("policy", DEFAULT_POLICY) != DEFAULT_POLICY:
        return "needs another open policy"
    return None


class GoldenVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = {
            key["name"]: afterq.SecretKey.from_armor(armor(key["secret_key_armor"]))
            for key in VECTORS["keys"]
        }

    def expect(self, entry, call):
        """Checks a rejection: exactly the exception for the vector's Rust error."""
        expected = getattr(afterq, entry["expected"] + "Error")
        with self.assertRaises(expected) as caught:
            call()
        self.assertIs(type(caught.exception), expected)

    def test_format(self):
        self.assertEqual((VECTORS["format"],), afterq.supported_formats)

    def test_keys(self):
        for entry in VECTORS["keys"]:
            with self.subTest(entry["name"]):
                key = self.keys[entry["name"]]
                self.assertEqual(key.to_armor(), armor(entry["secret_key_armor"]))
                self.assertEqual(key.public_key.to_armor(), armor(entry["public_key_armor"]))
                self.assertEqual(str(key.fingerprint), entry["fingerprint"])

    def test_every_other_entry(self):
        skipped = collections.Counter()
        for entry in VECTORS["vectors"] + VECTORS["key_rejects"]:
            reason = reason_to_skip(entry)
            if reason:
                skipped[reason] += 1
                continue
            with self.subTest(entry["name"]):
                if "input" in entry:
                    self.run_key_reject(entry)
                else:
                    self.run_vector(entry)
        self.assertEqual(skipped, SKIPPED)

    def run_key_reject(self, entry):
        kind = {"public": afterq.PublicKey, "secret": afterq.SecretKey}[entry["kind"]]
        self.expect(entry, lambda: kind.from_armor(bytes.fromhex(entry["input"])))

    def run_vector(self, entry):
        envelope = bytes.fromhex(entry["envelope"])
        context = bytes.fromhex(entry["context"])
        key = self.keys[entry["key"]]

        def call():
            return afterq.open(envelope, key, context=context)

        if entry["expected"] == "ok":
            self.assertEqual(call(), bytes.fromhex(entry["plaintext"]))
        else:
            self.expect(entry, call)


if __name__ == "__main__":
    unittest.main()
