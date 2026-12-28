# Changelog

This timeline follows the repository's Git commit history. Work not yet
committed is listed under **Unreleased**.

## Unreleased

### Fixed

- Reject nonpositive file chunk sizes instead of silently returning the empty digest or reading the whole file at once.
- Reject non-bytes input to `SHA512.update()` instead of converting integers to zero-filled bytes.
- Validate Cython batch lengths before the bounds-check-free block loop.

### Tests

- Added standard-library `unittest` coverage for known digests, incremental bytes-like input, file hashing, invalid inputs, and Cython block alignment.

### Added

- `--debug` profiling output with per-function self time and cumulative time.
- Documented explicit progress-bar usage and clarified that progress and profiling output go to stderr.
- Optional Cython fixed-width compression accelerator with a pure Python fallback.
- `pyproject.toml`, `requirements.txt`, `.python-version`, and `uv.lock` for uv project setup and packaging.
- Wheel and source distribution build configuration. `uv build` produced both artifacts.
- README documentation for usage, algorithm flow, profiling, and interpreter setup.

### Performance observations

- The complete 100 MiB test file hashed in 133.217 seconds with CPython and 67.389 seconds with PyPy 3.12. Both digests matched macOS `shasum -a 512`.
- The Cython fixed-width compression extension hashed the same file under PyPy 3.12 in 14.471 seconds, with the same digest.
- Cython measured about 4.7× faster than pure Python under PyPy and 9.2× faster than pure Python under CPython in these runs.
- Batched compression so one Cython call processes every complete block in an input chunk. Runtime fell from 14.471 seconds to 0.473 seconds with progress hidden, with a repeat run at 0.477 seconds. The user's terminal run with progress shown took 0.716 seconds. All digests matched `shasum -a 512`.
- Progress-bar display is now off by default and enabled explicitly with `--progress`.
- Batched Cython measured about 30.6× faster than the earlier Cython version, 142× faster than pure Python under PyPy, and 282× faster than pure Python under CPython in these local runs.
- These are single local measurements and can vary by machine and system load.

## 2026-12-23 — `1839c81` — document SHA-512 journey and optimizations

### Added

- README with the implementation walkthrough, usage instructions, and recorded optimization measurements.

### Changed

- Deferred masking of intermediate round sums until updated state words are reduced to 64 bits.
- Verified empty input, `abc`, 1,000-byte input, and a 1 MiB sample against Python's `hashlib.sha512` reference.
- On the same 1 MiB input, runtime changed from 1.393 seconds to 1.349 seconds, a reduction of 0.044 seconds (3.2%).
- Total reduction from the 1.972-second baseline was 0.623 seconds (31.6%).

## 2026-12-23 — `57a746a` — optimize SHA-512 compression

### Changed

- Inlined rotate operations in the message schedule and compression rounds.
- Bound frequently used values locally and made the compression state update explicit.
- Used `struct.unpack`, memoryview block slices, and `struct.pack` for word conversion and digest formatting.
- Changed block buffering to process complete blocks by offset rather than repeatedly deleting from the front of the buffer.
- The first compression-loop optimization reduced the 1 MiB runtime from 1.972 seconds to 1.406 seconds, a reduction of 0.566 seconds (28.7%).
- `struct` conversion and memoryview slices reduced it further from 1.406 seconds to 1.393 seconds, a reduction of 0.013 seconds (0.9%).
- Total reduction from the 1.972-second baseline after this commit was 0.579 seconds (29.4%).

## 2026-12-23 — `19aeae6` — initial commit

### Added

- From-scratch, incremental SHA-512 implementation in Python with file hashing.
- Deterministic ASCII test file of exactly 100 MiB (104,857,600 bytes).

The 1.972-second 1 MiB baseline was measured later, before the compression-loop optimization documented in commit `57a746a`.
