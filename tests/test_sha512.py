import hashlib
import tempfile
import unittest
from pathlib import Path

from sha512 import SHA512, _sha512_cy, hash_file


class SHA512Tests(unittest.TestCase):
    def test_known_empty_and_abc_digests(self):
        self.assertEqual(
            SHA512().hexdigest(),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        )
        self.assertEqual(
            SHA512().update(b"abc").hexdigest(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )

    def test_incremental_bytes_like_updates(self):
        message = bytes(range(256)) * 5
        hasher = SHA512()
        hasher.update(bytearray(message[:333]))
        hasher.update(memoryview(message[333:]))
        self.assertEqual(hasher.hexdigest(), hashlib.sha512(message).hexdigest())

    def test_hash_file_with_small_chunks(self):
        message = b"a file split into many small chunks"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.txt"
            path.write_bytes(message)
            self.assertEqual(
                hash_file(path, chunk_size=3),
                hashlib.sha512(message).hexdigest(),
            )

    def test_hash_file_rejects_nonpositive_chunk_size(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.txt"
            path.write_bytes(b"not empty")
            for chunk_size in (0, -1):
                with self.subTest(chunk_size=chunk_size):
                    with self.assertRaises(ValueError):
                        hash_file(path, chunk_size=chunk_size)

    def test_update_rejects_integer_input(self):
        with self.assertRaises(TypeError):
            SHA512().update(3)

    @unittest.skipIf(_sha512_cy is None, "Cython extension is not built")
    def test_cython_batch_rejects_unaligned_input(self):
        for data in (b"x", b"x" * 129):
            with self.subTest(length=len(data)):
                with self.assertRaises(ValueError):
                    _sha512_cy.compress_many([0] * 8, data)


if __name__ == "__main__":
    unittest.main()
