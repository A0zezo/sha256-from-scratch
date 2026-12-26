"""SHA-256 from the specification, with nothing imported that does the work.

The message is padded to a multiple of 64 bytes, split into blocks, and each block is expanded to 64
words and pushed through 64 rounds of additions, rotations and bitwise choices. The constants are the
standard ones: the first 32 bits of the fractional parts of the square and cube roots of the first
primes. Output is checked against hashlib in the tests, which is the only claim worth making about a
hash function written by hand.
"""
from __future__ import annotations

_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

_INITIAL = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

_MASK = 0xFFFFFFFF


def _rotr(value: int, bits: int) -> int:
    return ((value >> bits) | (value << (32 - bits))) & _MASK


def _pad(data: bytes) -> bytes:
    length = len(data)
    padding = b"\x80" + b"\x00" * ((56 - (length + 1) % 64) % 64)
    return data + padding + (length * 8).to_bytes(8, "big")


def _compress(state: list[int], block: bytes) -> list[int]:
    words = [int.from_bytes(block[index:index + 4], "big") for index in range(0, 64, 4)]
    for index in range(16, 64):
        first = words[index - 15]
        second = words[index - 2]
        sigma0 = _rotr(first, 7) ^ _rotr(first, 18) ^ (first >> 3)
        sigma1 = _rotr(second, 17) ^ _rotr(second, 19) ^ (second >> 10)
        words.append((words[index - 16] + sigma0 + words[index - 7] + sigma1) & _MASK)

    a, b, c, d, e, f, g, h = state
    for index in range(64):
        sigma1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        choice = (e & f) ^ (~e & g)
        temp1 = (h + sigma1 + choice + _K[index] + words[index]) & _MASK
        sigma0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (sigma0 + majority) & _MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + temp1) & _MASK, c, b, a, (temp1 + temp2) & _MASK
    return [(value + addition) & _MASK for value, addition in zip(state, [a, b, c, d, e, f, g, h])]


def sha256(data: bytes) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("sha256 takes bytes")
    payload = bytes(data)
    state = list(_INITIAL)
    padded = _pad(payload)
    for offset in range(0, len(padded), 64):
        state = _compress(state, padded[offset:offset + 64])
    return b"".join(value.to_bytes(4, "big") for value in state)


def hexdigest(data: bytes) -> str:
    return sha256(data).hex()


def sha256_file(path: str) -> str:
    with open(path, "rb") as handle:
        return hexdigest(handle.read())
