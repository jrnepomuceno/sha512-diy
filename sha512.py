#!/usr/bin/env python3
"""A from-scratch, streaming SHA-512 implementation in Python 3.

SHA-512 accepts any sequence of bytes and returns a 512-bit (64-byte) digest.
It is a one-way hash function. It does not encrypt or compress the input, and
there is no decryption operation that can recover the original bytes.

How this program hashes a file, step by step
============================================
1. ``main`` reads the file path from the command line and calls ``hash_file``.
2. ``hash_file`` opens the file in binary mode and reads it in 1 MiB chunks.
   Reading chunks keeps memory use bounded, even for a very large file.
3. Each chunk is passed to ``SHA512.update``. That method keeps any leftover
   bytes from the previous chunk, then sends each complete 128-byte block to
   ``_compress``. Any incomplete block stays in a small buffer for later.
4. ``_compress`` reads a block as sixteen big-endian 64-bit words. It expands
   those words into an 80-word message schedule and performs SHA-512's 80
   rounds of bit operations and 64-bit modular additions.
5. After the file ends, ``hexdigest`` calls ``digest``. ``digest`` copies the
   current state, adds the required 1 bit and zero padding, and appends the
   original message length as a 128-bit big-endian value. It compresses the
   padded block or blocks, then returns eight state words as 64 bytes.
6. ``hexdigest`` converts those 64 bytes to 128 hexadecimal characters. The
   command-line program prints the digest and the file name.

Command line
============
Run ``python3 MP1/sha512.py path/to/file`` from the project folder to print a
file's digest. For the included sample, run
``python3 MP1/sha512.py MP1/test_data/sha512_test_100MiB.txt``. Progress output
is off by default. Add ``--progress`` to show a progress bar while the file is
read. Add ``--debug`` to print per-function profiling statistics to stderr.
The progress bar and profile both write to stderr. Use ``--debug --progress``
to see both during one run. Profiling adds overhead, so use a normal run to
measure regular speed.

To verify the result, hash the same file with a trusted SHA-512 program and
compare the 128 hexadecimal characters. For example, macOS provides
``shasum -a 512 MP1/test_data/sha512_test_100MiB.txt``. The system program is
useful as a reference check. The hashing performed by this file is implemented
below in Python.

The source includes comments explaining the constants, word operations,
message schedule, compression rounds, buffering, and padding.
"""

import argparse
import cProfile
import os
import pstats
import struct
import sys
import time

try:
    import _sha512_cy
except ImportError:
    # Running directly from source remains supported without a C compiler.
    _sha512_cy = None

# SHA-512 words are 64 bits wide. AND with MASK keeps sums within 64 bits,
# which is the same as reducing a number modulo 2**64.
MASK = (1 << 64) - 1

# 1024 bits / 8 bits per byte = 128 bytes in each message block.
BLOCK_SIZE = 128


def _nth_root_floor(n: int, k: int) -> int:
    """Return floor(n ** (1/k)) using integer arithmetic only.

    Integer arithmetic avoids floating-point rounding when deriving the
    standard SHA-512 constants from prime roots.
    """
    if n < 2:
        return n
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * x + n // (x ** (k - 1))) // k
        if y >= x:
            return x
        x = y


def _primes(count: int) -> list[int]:
    """Return the first ``count`` prime numbers."""
    result = []
    candidate = 2
    while len(result) < count:
        if all(candidate % p for p in result if p * p <= candidate):
            result.append(candidate)
        candidate += 1
    return result


# SHA-512 defines its initial state and round constants from prime roots.
# The fractional parts of sqrt(first 8 primes) give the initial state.
# The fractional parts of cbrt(first 80 primes) give the 80 round constants.
# Shifting by 64 fractional bits and masking removes each integer part.
_P = _primes(80)
_IV = tuple(_nth_root_floor(p << 128, 2) & MASK for p in _P[:8])
_K = tuple((_nth_root_floor(p << 192, 3) & MASK) for p in _P)


def _rotr(x: int, n: int) -> int:
    """Rotate a 64-bit word right by ``n`` bit positions."""
    return ((x >> n) | (x << (64 - n))) & MASK


class SHA512:
    """Incremental SHA-512 state.

    Call update() as many times as needed, then call digest() or hexdigest().
    Keeping the unprocessed bytes in a small buffer lets large files be read
    in chunks instead of being loaded entirely into memory.
    """

    def __init__(self) -> None:
        self._state = list(_IV)  # The eight 64-bit starting state words.
        self._buffer = bytearray()  # At most 127 message bytes between calls.
        self._length = 0  # Original message length in bits, modulo 2**128.

    def update(self, data: bytes) -> "SHA512":
        # Count only the original message bytes. Padding is added later and
        # must not be included in the length encoded at the end.
        # memoryview accepts bytes-like inputs while rejecting values such as
        # integers that bytes(value) would silently turn into zero bytes.
        data = memoryview(data).tobytes()
        self._length = (self._length + len(data) * 8) & ((1 << 128) - 1)

        # Join any previous leftover bytes with this input. Compress every
        # complete 128-byte block and keep the final incomplete piece.
        data = bytes(self._buffer) + data
        complete_length = len(data) - (len(data) % BLOCK_SIZE)
        data_view = memoryview(data)
        if _sha512_cy is not None and complete_length:
            # Send all whole blocks from this input chunk through one Cython
            # call rather than crossing the Python/C boundary per block.
            self._state = list(_sha512_cy.compress_many(self._state, data_view[:complete_length]))
        else:
            for offset in range(0, complete_length, BLOCK_SIZE):
                # A memoryview slice refers to the original bytes without copying
                # a new 128-byte object for every block.
                self._compress(data_view[offset:offset + BLOCK_SIZE])
        self._buffer = bytearray(data[complete_length:])
        return self

    def _compress(self, block: bytes | memoryview) -> None:
        if _sha512_cy is not None:
            self._state = list(_sha512_cy.compress(self._state, block))
            return

        # SHA-512 reads each group of 8 bytes as one big-endian 64-bit word.
        # A block starts with 16 words, then the schedule is expanded to 80.
        # struct.unpack reads all sixteen big-endian 64-bit words in C.
        w = list(struct.unpack(">16Q", block))
        mask = MASK
        for i in range(16, 80):
            x, y = w[i - 15], w[i - 2]
            # Small sigma functions mix earlier schedule words using rotate
            # and shift operations. Inline rotations avoid a Python function
            # call for each rotation, which matters across millions of rounds.
            s0 = ((x >> 1) | (x << 63)) ^ ((x >> 8) | (x << 56)) ^ (x >> 7)
            s1 = ((y >> 19) | (y << 45)) ^ ((y >> 61) | (y << 3)) ^ (y >> 6)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & mask)

        # Work on temporary copies. The running hash state is updated only
        # after all 80 rounds have finished.
        a, b, c, d, e, f, g, h = self._state
        constants = _K
        for i in range(80):
            # Ch chooses bits from f or g based on e. Maj returns the bit
            # value shared by at least two of a, b, and c.
            # Big sigma functions use different rotations to mix each word.
            big1 = ((e >> 14) | (e << 50)) ^ ((e >> 18) | (e << 46)) ^ ((e >> 41) | (e << 23))
            choose = (e & f) ^ (~e & g)
            # Keep these intermediate sums unbounded. The values are reduced
            # to 64 bits when they are placed into next_a and next_e below.
            t1 = h + big1 + choose + constants[i] + w[i]
            big0 = ((a >> 28) | (a << 36)) ^ ((a >> 34) | (a << 30)) ^ ((a >> 39) | (a << 25))
            majority = (a & b) ^ (a & c) ^ (b & c)
            t2 = big0 + majority
            # Shift the working words and feed this round's results into a/e.
            next_a = (t1 + t2) & mask
            next_e = (d + t1) & mask
            h, g, f, e, d, c, b, a = g, f, e, next_e, c, b, a, next_a


        # Add the round result back into the running state modulo 2**64.
        old_state = self._state
        self._state = [
            (old_state[0] + a) & mask,
            (old_state[1] + b) & mask,
            (old_state[2] + c) & mask,
            (old_state[3] + d) & mask,
            (old_state[4] + e) & mask,
            (old_state[5] + f) & mask,
            (old_state[6] + g) & mask,
            (old_state[7] + h) & mask,
        ]

    def digest(self) -> bytes:
        # Finalizing a copy means callers can request a digest without
        # changing this object or preventing additional update() calls.
        copy = SHA512.__new__(SHA512)
        copy._state = self._state.copy()
        copy._buffer = self._buffer.copy()
        copy._length = self._length
        # Append a single 1 bit (0x80), then zeros until the final 16 bytes
        # of the padded block can hold the original 128-bit message length.
        padding = b"\x80" + b"\0" * ((111 - len(copy._buffer)) % 128) + copy._length.to_bytes(16, "big")
        copy.update(padding)
        # The eight 64-bit state words form the 512-bit (64-byte) digest.
        # Pack the eight final 64-bit words into the 64-byte digest in C.
        return struct.pack(">8Q", *copy._state)

    def hexdigest(self) -> str:
        return self.digest().hex()


def hash_file(path: str, chunk_size: int = 1024 * 1024, show_progress: bool = False) -> str:
    """Hash a file using bounded memory and return its hexadecimal digest."""
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool):
        raise TypeError("chunk_size must be an integer")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    hasher = SHA512()
    total_size = os.path.getsize(path)  # Used to calculate progress percentage.
    processed = 0
    bar_width = 30

    with open(path, "rb") as source:
        while chunk := source.read(chunk_size):
            hasher.update(chunk)
            processed += len(chunk)
            if show_progress:
                # Print to stderr so stdout can still be redirected to a file
                # containing only the final digest.
                percent = processed / total_size if total_size else 1.0
                filled = int(bar_width * percent)
                bar = "=" * filled + "-" * (bar_width - filled)
                print(
                    f"\rHashing [{bar}] {percent:6.1%} "
                    f"({processed:,}/{total_size:,} bytes)",
                    end="",
                    file=sys.stderr,
                    flush=True,
                )

    if show_progress:
        print(file=sys.stderr)
    return hasher.hexdigest()


def main() -> None:
    """Command-line entry point for hashing one file."""
    parser = argparse.ArgumentParser(description="Hash a file with a Python SHA-512 implementation.")
    parser.add_argument("file", help="file to hash")
    parser.add_argument(
        "--progress",
        action="store_true",
        help="show hashing progress on stderr",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="hide the progress bar",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="print per-function timing statistics to stderr",
    )
    args = parser.parse_args()
    show_progress = args.progress and not args.no_progress
    start_time = time.perf_counter()
    if args.debug:
        backend = "Cython fixed-width" if _sha512_cy is not None else "Python"
        print(f"Compression backend: {backend}", file=sys.stderr)
        profiler = cProfile.Profile()
        digest = profiler.runcall(hash_file, args.file, show_progress=show_progress)
        print("\nFunction timing breakdown (profiled run):", file=sys.stderr)
        pstats.Stats(profiler, stream=sys.stderr).strip_dirs().sort_stats("cumulative").print_stats()
    else:
        digest = hash_file(args.file, show_progress=show_progress)
    print(f"{digest}  {args.file}")
    elapsed = time.perf_counter() - start_time
    print(f"Runtime: {elapsed:.3f} seconds")


if __name__ == "__main__":
    main()
