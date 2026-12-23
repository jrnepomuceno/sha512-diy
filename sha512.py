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
``python3 MP1/sha512.py MP1/test_data/sha512_test_100MiB.txt``. In a terminal,
a progress bar is shown while the file is read. Use ``--progress`` to force
progress output when stderr is redirected, or ``--no-progress`` to hide it in
a terminal.

To verify the result, hash the same file with a trusted SHA-512 program and
compare the 128 hexadecimal characters. For example, macOS provides
``shasum -a 512 MP1/test_data/sha512_test_100MiB.txt``. The system program is
useful as a reference check. The hashing performed by this file is implemented
below in Python.

The source includes comments explaining the constants, word operations,
message schedule, compression rounds, buffering, and padding.
"""

import argparse
import os
import sys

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
        data = bytes(data)
        self._length = (self._length + len(data) * 8) & ((1 << 128) - 1)

        # Join any previous leftover bytes with this input. Compress every
        # complete 128-byte block and keep the final incomplete piece.
        data = bytes(self._buffer) + data
        complete_length = len(data) - (len(data) % BLOCK_SIZE)
        for offset in range(0, complete_length, BLOCK_SIZE):
            self._compress(data[offset:offset + BLOCK_SIZE])
        self._buffer = bytearray(data[complete_length:])
        return self

    def _compress(self, block: bytes) -> None:
        # SHA-512 reads each group of 8 bytes as one big-endian 64-bit word.
        # A block starts with 16 words, then the schedule is expanded to 80.
        w = [int.from_bytes(block[i:i + 8], "big") for i in range(0, 128, 8)]
        for i in range(16, 80):
            x, y = w[i - 15], w[i - 2]
            # Small sigma functions mix earlier schedule words using rotate
            # and shift operations. XOR combines the resulting bit patterns.
            s0 = _rotr(x, 1) ^ _rotr(x, 8) ^ (x >> 7)
            s1 = _rotr(y, 19) ^ _rotr(y, 61) ^ (y >> 6)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK)

        # Work on temporary copies. The running hash state is updated only
        # after all 80 rounds have finished.
        a, b, c, d, e, f, g, h = self._state
        for i in range(80):
            # Ch chooses bits from f or g based on e. Maj returns the bit
            # value shared by at least two of a, b, and c.
            # Big sigma functions use different rotations to mix each word.
            big1 = _rotr(e, 14) ^ _rotr(e, 18) ^ _rotr(e, 41)
            choose = (e & f) ^ (~e & g)
            t1 = (h + big1 + choose + _K[i] + w[i]) & MASK
            big0 = _rotr(a, 28) ^ _rotr(a, 34) ^ _rotr(a, 39)
            majority = (a & b) ^ (a & c) ^ (b & c)
            t2 = (big0 + majority) & MASK
            # Shift the working words and feed this round's results into a/e.
            a, b, c, d, e, f, g, h = (t1 + t2) & MASK, a, b, c, (d + t1) & MASK, e, f, g

        # Add the round result back into the running state modulo 2**64.
        self._state = [(x + y) & MASK for x, y in zip(self._state, (a, b, c, d, e, f, g, h))]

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
        return b"".join(x.to_bytes(8, "big") for x in copy._state)

    def hexdigest(self) -> str:
        return self.digest().hex()


def hash_file(path: str, chunk_size: int = 1024 * 1024, show_progress: bool = False) -> str:
    """Hash a file using bounded memory and return its hexadecimal digest."""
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
        help="show hashing progress even when output is redirected",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="hide the progress bar",
    )
    args = parser.parse_args()
    show_progress = args.progress or (sys.stderr.isatty() and not args.no_progress)
    print(f"{hash_file(args.file, show_progress=show_progress)}  {args.file}")


if __name__ == "__main__":
    main()
