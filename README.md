# MP1 — SHA-512 in Python

This project implements SHA-512 directly in Python and includes a 100 MiB text file for testing file hashing. SHA-512 produces a 512-bit digest from a message. It is a one-way hash function, so it does not encrypt files and has no decryption step.

## Project files

- `sha512.py` contains the implementation and command-line interface.
- `test_data/sha512_test_100MiB.txt` is a deterministic ASCII test file of exactly 104,857,600 bytes (100 MiB).

## Run it

The project metadata is in `pyproject.toml`. The readable implementation uses the Python standard library. During package builds, Cython compiles the fixed-width compression function in `_sha512_cy.pyx`. If that extension is unavailable, `sha512.py` uses its pure Python implementation. `requirements.txt` documents the runtime and build requirements. `.python-version` selects PyPy 3.12 for uv. PyPy is an interpreter, so it is installed separately from pip requirements. On macOS with Homebrew, install it with `brew install pypy3.12`.

Run through uv from inside `MP1`. uv uses the interpreter selected in `.python-version`:

```bash
uv run python sha512.py test_data/sha512_test_100MiB.txt
```

To build a distributable wheel and source archive:

```bash
uv build
```

Run the unit tests after setup or a rebuild with:

```bash
uv run python -m unittest discover -s tests -v
```

After installing the built package, the command-line entry point is `mp1-sha512`.

From the parent `Masters` folder:

```bash
python3 MP1/sha512.py MP1/test_data/sha512_test_100MiB.txt
```

From inside `MP1`:

```bash
python3 sha512.py test_data/sha512_test_100MiB.txt
```

The command prints the digest, file path, and elapsed runtime. Progress is off by default. Add `--progress` to show the bar, including when stderr is redirected. `--no-progress` explicitly hides it.

To force the bar explicitly, run:

```bash
uv run python sha512.py --progress test_data/sha512_test_100MiB.txt
```

The bar is written to stderr, while the digest and runtime are written to stdout. This keeps the digest output usable when stdout is redirected. Add `--debug --progress` to see both the bar and the function profile. Avoid `--no-progress` when you want the bar.

Add `--debug` to print a `cProfile` breakdown by function to stderr. The table includes direct time (`tottime`) and cumulative time (`cumtime`), which includes time in functions called by that function. Profiling adds overhead, so use a regular run for normal runtime measurements.

For example, to inspect function costs on the included file, run this from inside `MP1`:

```bash
python3 sha512.py --debug test_data/sha512_test_100MiB.txt
```

Sort the report by `cumtime` to see which functions account for the most total time. Use `tottime` to find functions with high direct cost, excluding their child calls.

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

`SHA512.update()` accepts bytes-like input and rejects non-bytes values. `hash_file()` requires a positive integer chunk size. The Cython batch function checks that its input length is block-aligned before processing it.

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

### Timing summary

All figures below are for the same 1 MiB input. Each step was measured locally as a single run, so small differences may be affected by normal timing variation.

| Version | Change | Runtime | Improvement from previous step | Improvement from baseline |
| --- | --- | ---: | ---: | ---: |
| Baseline | Before compression-loop optimizations | 1.972 s | — | — |
| Step 1 | Inline rotations and simplify state updates | 1.406 s | 0.566 s (28.7%) | 0.566 s (28.7%) |
| Step 2 | Add `struct` conversion and memoryview block slices | 1.393 s | 0.013 s (0.9%) | 0.579 s (29.4%) |
| Step 3 | Defer masks for intermediate round sums | 1.349 s | 0.044 s (3.2%) | 0.623 s (31.6%) |

## Verification and performance notes

Known-answer checks for the empty message and `abc`, plus checks for 1,000 bytes and a 1 MiB sample from the included text file, matched Python's `hashlib.sha512` reference.

The timing figures above were measured on the same environment using the first 1 MiB of the included test file. They are local comparison measurements, not a general benchmark. The complete 100 MiB file was also hashed and compared with macOS `shasum -a 512`.

The pure Python implementation remains much slower than native SHA-512 implementations. The main cost is the large number of interpreted operations in the 80-round compression loop. The Cython accelerator keeps the SHA-512 algorithm in this project while using fixed-width C arithmetic for the compression rounds.

To see which compression backend is active, use `--debug`. The command prints either `Cython fixed-width` or `Python` before the function profile.

### 100 MiB runtime comparison

Both interpreters hashed the complete 100 MiB test file and produced the reference digest `025f7a953a847beae7ff6a97a5e904f777a39e08680526c25e4df92cd678762ab8c30d90ddb462b09a571e4beb34d428b141e2c94e9abc9639aac37afc7cccf8`.

| Interpreter | Compression backend | Runtime |
| --- | --- | ---: |
| CPython | Pure Python | 133.217 seconds |
| PyPy 3.12 | Pure Python | 67.389 seconds |
| PyPy 3.12 | Cython fixed-width, one block per call | 14.471 seconds |
| PyPy 3.12 | Cython fixed-width, batched blocks, progress hidden | 0.473 seconds |
| PyPy 3.12 | Cython fixed-width, batched blocks, progress shown | 0.716 seconds |

PyPy completed the pure Python run in about half the CPython time. The 0.716-second result was reported from a terminal run with progress shown. No-progress runs measured 0.473 and 0.477 seconds in my runs and 0.545 seconds in the user's run. These are local measurements from the same machine, and output mode and system load can affect elapsed time. `cProfile` debug runs are slower and are not used for this comparison.

### Batched Cython compression

The first Cython version crossed from Python into the extension once per 128-byte block. The revised version sends all complete blocks in each 1 MiB input chunk through one Cython call and parses the block words directly from a memoryview. The 100 MiB runtime fell from **14.471 seconds** to **0.473 seconds** with progress hidden. A repeat run took **0.477 seconds**, and a user run without progress took **0.545 seconds**. A terminal run with progress shown took **0.716 seconds**. All runs produced the same digest as the pure Python versions and `shasum`.

The batched version was about **30.6× faster** than the earlier Cython version, **142× faster** than pure Python on PyPy, and **282× faster** than pure Python on CPython in these local runs. The compiled function uses fixed-width `uint64_t` values for the schedule and round arithmetic. The pure Python implementation remains available as a fallback.

The build step needs Cython and a C compiler. `uv build` compiles the extension for the selected interpreter. The resulting wheel targets that interpreter and platform, so a PyPy wheel and a CPython wheel are separate builds.

## References

- NIST, [FIPS PUB 180-4 — Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- [SHA-2 overview](https://en.wikipedia.org/wiki/SHA-2)
- The assignment also lists SHA-1 material as background on an earlier SHA design. SHA-1 uses different parameters and is not the algorithm implemented here.
