import hashlib
import random

import pytest

from sha256lite import hexdigest, sha256, sha256_file


def test_known_vectors():
    assert hexdigest(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert hexdigest(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hexdigest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") == \
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"


def test_matches_hashlib_on_random_input():
    rng = random.Random(11)
    for _ in range(50):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
        assert sha256(data) == hashlib.sha256(data).digest()


def test_length_boundaries_around_the_padding_block():
    for length in (0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128):
        data = b"a" * length
        assert hexdigest(data) == hashlib.sha256(data).hexdigest()


def test_returns_bytes_of_the_right_length():
    digest = sha256(b"x")
    assert isinstance(digest, bytes) and len(digest) == 32


def test_file_helper(tmp_path):
    path = tmp_path / "sample.bin"
    payload = b"the quick brown fox" * 100
    path.write_bytes(payload)
    assert sha256_file(str(path)) == hashlib.sha256(payload).hexdigest()


def test_validation():
    with pytest.raises(TypeError):
        sha256("a string")
    assert sha256(bytearray(b"abc")) == sha256(b"abc")
