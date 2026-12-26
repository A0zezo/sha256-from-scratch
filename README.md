# sha256-from-scratch

SHA-256 written from the FIPS 180-4 description, with no library doing the work and no shortcuts: the
message is padded, split into 64-byte blocks, expanded to 64 words per block, and pushed through 64
rounds of rotations, choices and additions. The only claim worth making about a hand-written hash
function is that its output matches the reference, so the tests compare against `hashlib` on several
inputs instead of against remembered digests.

## Layout

```
sha256lite/core.py     padding, message schedule, compression function, sha256/hexdigest/sha256_file
tests/test_core.py     known vectors, comparison with hashlib, padding boundaries, error cases
demo.py                digest checks against hashlib plus a speed measurement on 2 MB
```

## Run it

```
python3 -m pytest -q
python3 demo.py
```

## Real output

```
digest checks against hashlib
  empty string     e3b0c44298fc1c149afbf4c8996fb924... match=True
  abc              ba7816bf8f01cfea414140de5dae2223... match=True
  1000 x 'a'       41edece42d63e8d9bf515a9ba6932e1c... match=True
  utf-8 arabic     5288e5900557b7a570ea74a660b1edf3... match=True

speed on 2 MB
  this implementation 2.609 s  (0.77 MB/s)
  hashlib (C, OpenSSL) 0.0010 s  (2059.1 MB/s)
  ratio 2686.6x slower
```

Tests:

```
......                                                                   [100%]
6 passed in 0.03s
```

## What the numbers say

- Every digest matches `hashlib`, including the two cases that break naive padding: the empty string and
  a 1000-byte input, which needs an extra block because the length field no longer fits in the last one.
- It runs at about 0.8 MB/s. `hashlib` does the same work at about 2 GB/s because it is C calling OpenSSL
  with the round function compiled and often vectorised. The ratio here is roughly 2700x, and that gap is
  the whole point of not writing your own hash in production.

## Limits

- Speed is the obvious one. This is a teaching implementation, not something to put in front of a
  network socket.
- There is no streaming interface: `sha256` takes the whole buffer at once, so hashing a file larger than
  memory is not possible without changing the API. `sha256_file` reads the file in one go.
- Only SHA-256 is implemented. No HMAC, no SHA-1, no SHA-512.
- The speed figure depends on the machine and on `os.urandom` for the payload, so treat the number as an
  order of magnitude, not a benchmark.
