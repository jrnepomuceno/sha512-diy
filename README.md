# MP1 — SHA-512 in Python

This project implements SHA-512 directly in Python and includes a 100 MiB text file for testing file hashing. SHA-512 produces a 512-bit digest from a message. It is a one-way hash function, so it does not encrypt files and has no decryption step.

## Project files

- `sha512.py` contains the implementation and command-line interface.
- `test_data/sha512_test_100MiB.txt` is a deterministic ASCII test file of exactly 104,857,600 bytes (100 MiB).

## Run it

From the parent `Masters` folder:

```bash
python3 MP1/sha512.py MP1/test_data/sha512_test_100MiB.txt
```

From inside `MP1`:

```bash
python3 sha512.py test_data/sha512_test_100MiB.txt
```

The command prints the digest, file path, and elapsed runtime. In a terminal it also shows a progress bar. Use `--progress` to force the bar when stderr is redirected, or `--no-progress` to hide it.

To compare the digest with macOS's SHA-512 utility:

```bash
shasum -a 512 test_data/sha512_test_100MiB.txt
```

The two 128-character hexadecimal digests should match. `shasum` is a reference check. The implementation in `sha512.py` performs the hashing itself.

## How the implementation works

1. `hash_file()` reads the file in 1 MiB chunks, so the entire file does not need to fit in memory.
2. `SHA512.update()` combines each chunk with any leftover bytes and processes every complete 128-byte block.
3. `_compress()` reads a block as sixteen big-endian 64-bit words, expands them into an 80-word message schedule, then applies SHA-512's 80 rounds to the eight-word state.
4. `digest()` copies the current state, appends the required padding and original 128-bit message length, and processes the final block or blocks.
5. `hexdigest()` formats the resulting 64-byte digest as 128 hexadecimal characters.

The initial state and round constants are calculated from prime roots using integer arithmetic. The source comments explain the implementation details alongside the code.

## Development journey

### Initial implementation

The first version established the complete SHA-512 flow: constant setup, incremental input, block compression, final padding, digest formatting, and a command-line file interface. A repeating 100 MiB test input was created to match the assignment's large-file check. It was later changed from a binary file to readable ASCII text.

### Usability and memory handling

A progress bar was added so long file runs show how many bytes have been processed. The command also reports total runtime. The block buffering code was changed to process complete blocks by offset instead of repeatedly deleting bytes from the front of the buffer. This avoids repeated shifting of buffered data.

### First compression-loop optimization

The rotate operations were inlined in `_compress()` to avoid Python helper-function calls in the inner rounds. The mask and constants were bound to local variables, and the state update was made explicit. On the same 1 MiB prefix of the test file, measured runtime changed from 1.972 seconds to 1.406 seconds.

### C-backed word conversion and output packing

`struct.unpack(">16Q", ...)` now reads a block's sixteen 64-bit words in C. `memoryview` provides block slices without allocating a new bytes object for every block, and `struct.pack(">8Q", ...)` formats the final state. The same 1 MiB timing changed from 1.406 seconds to 1.393 seconds.

### Deferred masking

The round's intermediate `T1` and `T2` values now remain unmasked until the updated state words are assigned. Those state assignments still reduce values modulo 2^64, as required by SHA-512. The same 1 MiB timing changed from 1.393 seconds to 1.349 seconds.

## Verification and performance notes

Known-answer checks for the empty message and `abc`, plus checks for 1,000 bytes and a 1 MiB sample from the included text file, matched Python's `hashlib.sha512` reference.

The timing figures above were measured on the same environment using the first 1 MiB of the included test file. They are local comparison measurements, not a general benchmark. The complete 100 MiB implementation-versus-reference comparison has not yet been recorded as completed.

Pure Python remains much slower than native SHA-512 implementations. The main cost is the large number of interpreted operations in the 80-round compression loop. The optimizations above reduce some Python overhead while keeping the SHA-512 algorithm implemented in this project.

## References

- NIST, [FIPS PUB 180-4 — Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- [SHA-2 overview](https://en.wikipedia.org/wiki/SHA-2)
- The assignment also lists SHA-1 material as background on an earlier SHA design. SHA-1 uses different parameters and is not the algorithm implemented here.
