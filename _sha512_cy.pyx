# cython: boundscheck=False, wraparound=False, initializedcheck=False
"""Fixed-width SHA-512 block compression, compiled by Cython."""

from libc.stdint cimport uint64_t
import struct


cdef uint64_t K[80]
cdef int _k_index

_K_VALUES = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
]

for _k_index in range(80):
    K[_k_index] = _K_VALUES[_k_index]


cdef inline uint64_t _rotr(uint64_t value, unsigned int count) noexcept nogil:
    return (value >> count) | (value << (64 - count))


cdef void _compress_words(uint64_t state[8], uint64_t w[80]) noexcept nogil:
    cdef uint64_t a = state[0]
    cdef uint64_t b = state[1]
    cdef uint64_t c = state[2]
    cdef uint64_t d = state[3]
    cdef uint64_t e = state[4]
    cdef uint64_t f = state[5]
    cdef uint64_t g = state[6]
    cdef uint64_t h = state[7]
    cdef uint64_t s0, s1, big0, big1, choose, majority, t1, t2
    cdef int i

    for i in range(16, 80):
        s0 = _rotr(w[i - 15], 1) ^ _rotr(w[i - 15], 8) ^ (w[i - 15] >> 7)
        s1 = _rotr(w[i - 2], 19) ^ _rotr(w[i - 2], 61) ^ (w[i - 2] >> 6)
        w[i] = w[i - 16] + s0 + w[i - 7] + s1

    for i in range(80):
        big1 = _rotr(e, 14) ^ _rotr(e, 18) ^ _rotr(e, 41)
        choose = (e & f) ^ ((~e) & g)
        t1 = h + big1 + choose + K[i] + w[i]
        big0 = _rotr(a, 28) ^ _rotr(a, 34) ^ _rotr(a, 39)
        majority = (a & b) ^ (a & c) ^ (b & c)
        t2 = big0 + majority
        h, g, f, e, d, c, b, a = g, f, e, d + t1, c, b, a, t1 + t2

    state[0] += a
    state[1] += b
    state[2] += c
    state[3] += d
    state[4] += e
    state[5] += f
    state[6] += g
    state[7] += h


cdef void _compress_many_bytes(
    uint64_t state[8],
    uint64_t w[80],
    const unsigned char[:] data,
    Py_ssize_t data_length,
) noexcept nogil:
    cdef Py_ssize_t block_offset, byte_offset
    cdef int i

    for block_offset in range(0, data_length, 128):
        # Parse each 8-byte group directly from the chunk without making a
        # Python bytes slice or calling struct.unpack for every block.
        for i in range(16):
            byte_offset = block_offset + i * 8
            w[i] = (
                (<uint64_t>data[byte_offset] << 56)
                | (<uint64_t>data[byte_offset + 1] << 48)
                | (<uint64_t>data[byte_offset + 2] << 40)
                | (<uint64_t>data[byte_offset + 3] << 32)
                | (<uint64_t>data[byte_offset + 4] << 24)
                | (<uint64_t>data[byte_offset + 5] << 16)
                | (<uint64_t>data[byte_offset + 6] << 8)
                | <uint64_t>data[byte_offset + 7]
            )
        _compress_words(state, w)


def compress_many(state, data):
    """Compress a multiple-of-128-byte buffer in one Python-to-C call."""
    cdef uint64_t state_words[8]
    cdef uint64_t schedule[80]
    cdef const unsigned char[:] data_view = data
    cdef int i

    # The unchecked C loop below reads complete 128-byte blocks. Reject bad
    # lengths before releasing the GIL so it cannot read beyond the buffer.
    if data_view.shape[0] % 128 != 0:
        raise ValueError("data length must be a multiple of 128 bytes")

    for i in range(8):
        state_words[i] = state[i]

    with nogil:
        _compress_many_bytes(state_words, schedule, data_view, data_view.shape[0])

    return tuple(state_words[i] for i in range(8))


def compress(state, block):
    """Compress one 128-byte block and return the new eight-word state."""
    cdef uint64_t state_words[8]
    cdef uint64_t schedule[80]
    cdef tuple input_words = struct.unpack(">16Q", block)
    cdef int i

    for i in range(8):
        state_words[i] = state[i]
    for i in range(16):
        schedule[i] = input_words[i]

    with nogil:
        _compress_words(state_words, schedule)

    return tuple(state_words[i] for i in range(8))
