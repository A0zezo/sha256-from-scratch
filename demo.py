"""Hash a few inputs, compare against hashlib, and time both on the same buffer."""
import hashlib
import os
import time

from sha256lite import hexdigest

vectors = [
    (b"", "empty string"),
    (b"abc", "abc"),
    (b"a" * 1000, "1000 x 'a'"),
    ("الاسكندرية".encode(), "utf-8 arabic"),
]
print("digest checks against hashlib")
for data, label in vectors:
    mine = hexdigest(data)
    theirs = hashlib.sha256(data).hexdigest()
    print(f"  {label:<16} {mine[:32]}... match={mine == theirs}")

payload = os.urandom(2_000_000)
start = time.perf_counter()
hexdigest(payload)
mine_seconds = time.perf_counter() - start
start = time.perf_counter()
hashlib.sha256(payload).hexdigest()
theirs_seconds = time.perf_counter() - start
print()
print("speed on 2 MB")
print(f"  this implementation {mine_seconds:.3f} s  ({2 / mine_seconds:.2f} MB/s)")
print(f"  hashlib (C, OpenSSL) {theirs_seconds:.4f} s  ({2 / theirs_seconds:.1f} MB/s)")
print(f"  ratio {mine_seconds / theirs_seconds:.1f}x slower")
