#!/usr/bin/env python3
"""Black-box tests for the NASM ChaCha20 command-line program."""

from pathlib import Path
import hashlib
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else Path("./chacha").resolve()


class ChaChaCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.key = self.root / "key.bin"
        self.nonce = self.root / "nonce.bin"
        self.key.write_bytes(bytes(range(32)))
        nonce = hashlib.sha256(self.id().encode("utf-8")).digest()[:12]
        self.nonce.write_bytes(nonce)

    def tearDown(self):
        self.temp.cleanup()

    def run_tool(self, mode, source, output):
        return subprocess.run(
            [str(BINARY), mode, str(self.key), str(self.nonce), str(source), str(output)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_rfc8439_block_function_vector(self):
        plain = self.root / "plain.bin"
        encrypted = self.root / "encrypted.bin"
        recovered = self.root / "recovered.bin"
        self.nonce.write_bytes(bytes.fromhex("000000090000004a00000000"))
        plain.write_bytes(bytes(64))

        result = self.run_tool("e", plain, encrypted)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        expected = bytes.fromhex(
            "10f1e7e4d13b5915500fdd1fa32071c4"
            "c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2"
            "b5129cd1de164eb9cbd083e8a2503c4e"
        )
        self.assertEqual(encrypted.read_bytes(), expected)

        result = self.run_tool("d", encrypted, recovered)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(recovered.read_bytes(), bytes(64))

    def test_round_trip_across_multiple_read_chunks(self):
        plain = self.root / "plain.bin"
        encrypted = self.root / "encrypted.bin"
        recovered = self.root / "recovered.bin"
        payload = bytes((index * 37) & 0xFF for index in range(10_000))
        plain.write_bytes(payload)

        result = self.run_tool("e", plain, encrypted)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        result = self.run_tool("d", encrypted, recovered)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(recovered.read_bytes(), payload)

    def test_empty_file(self):
        plain = self.root / "empty.bin"
        encrypted = self.root / "empty.enc"
        plain.write_bytes(b"")
        result = self.run_tool("e", plain, encrypted)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(encrypted.read_bytes(), b"")

    def test_rejects_short_or_long_key_and_nonce(self):
        plain = self.root / "plain.bin"
        plain.write_bytes(b"data")

        self.key.write_bytes(b"K" * 31)
        output = self.root / "short-key.enc"
        self.assertNotEqual(self.run_tool("e", plain, output).returncode, 0)
        self.assertFalse(output.exists())

        self.key.write_bytes(b"K" * 32)
        self.nonce.write_bytes(b"N" * 13)
        output = self.root / "long-nonce.enc"
        self.assertNotEqual(self.run_tool("e", plain, output).returncode, 0)
        self.assertFalse(output.exists())

    def test_never_overwrites_existing_output(self):
        plain = self.root / "plain.bin"
        output = self.root / "existing.enc"
        plain.write_bytes(b"payload")
        output.write_bytes(b"keep this file")
        result = self.run_tool("e", plain, output)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(output.read_bytes(), b"keep this file")

    def test_same_input_and_output_is_rejected_without_data_loss(self):
        source = self.root / "same.bin"
        original = b"do not truncate this input"
        source.write_bytes(original)
        result = self.run_tool("e", source, source)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(source.read_bytes(), original)

    def test_output_permissions_are_private(self):
        plain = self.root / "plain.bin"
        encrypted = self.root / "private.enc"
        plain.write_bytes(b"permission test")
        result = self.run_tool("e", plain, encrypted)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(encrypted.stat().st_mode & 0o777, 0o600)
    def test_rejects_unknown_mode(self):
        plain = self.root / "plain.bin"
        output = self.root / "bad-mode.enc"
        plain.write_bytes(b"payload")
        result = self.run_tool("x", plain, output)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.argv = [sys.argv[0]]
    unittest.main()
