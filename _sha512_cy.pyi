from collections.abc import Sequence


def compress_many(
    state: Sequence[int],
    data: bytes | bytearray | memoryview,
) -> tuple[int, ...]: ...


def compress(
    state: Sequence[int],
    block: bytes | bytearray | memoryview,
) -> tuple[int, ...]: ...
