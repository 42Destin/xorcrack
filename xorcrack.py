#!/usr/bin/env python3
import argparse
import base64
import binascii
import string
import sys
from itertools import cycle

FREQ = {
    "a": 8.2, "b": 1.5, "c": 2.8, "d": 4.3, "e": 12.7, "f": 2.2, "g": 2.0, "h": 6.1, "i": 7.0,
    "j": 0.15, "k": 0.77, "l": 4.0, "m": 2.4, "n": 6.7, "o": 7.5, "p": 1.9, "q": 0.1, "r": 6.0,
    "s": 6.3, "t": 9.1, "u": 2.8, "v": 1.0, "w": 2.4, "x": 0.15, "y": 2.0, "z": 0.07, " ": 13.0,
}
PRINTABLE = set(string.printable.encode())
BIGRAMS = {b"th", b"he", b"in", b"er", b"an", b"re", b"on", b"at", b"en", b"nd", b"ti", b"es", b"or",
           b"te", b"of", b"ed", b"is", b"it", b"al", b"ar", b"st", b"to", b"nt", b"ng", b"se", b"ha",
           b"ou", b"io", b"le", b"ve", b"co", b"me", b"de", b"hi", b"ri", b"ro", b"ic", b"ne", b"ea"}


def score(data: bytes) -> float:
    s = 0.0
    for b in data:
        c = chr(b).lower()
        if c in FREQ:
            s += FREQ[c]
        elif b not in PRINTABLE:
            s -= 20
    return s / max(len(data), 1)


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, cycle(key)))


def best_single(data: bytes):
    return max(((k, score(xor(data, bytes([k])))) for k in range(256)), key=lambda t: t[1])


def score2(data: bytes) -> float:
    low = data.lower()
    pairs = sum(1 for i in range(len(low) - 1) if low[i:i + 2] in BIGRAMS)
    return score(data) + 25 * pairs / max(len(data), 1)


def refine(data: bytes, key: bytes) -> bytes:
    key = bytearray(key)
    for _ in range(2):
        for i in range(len(key)):
            best = max(range(256), key=lambda k: score2(xor(data, bytes(key[:i]) + bytes([k]) + bytes(key[i + 1:]))))
            key[i] = best
    return bytes(key)


def period(key: bytes) -> bytes:
    for n in range(1, len(key) + 1):
        if len(key) % n == 0 and key[:n] * (len(key) // n) == key:
            return key[:n]
    return key


def crack_repeating(data: bytes, max_size: int):
    candidates = []
    for size in range(1, min(max_size, len(data) // 4) + 1):
        key = bytes(best_single(data[i::size])[0] for i in range(size))
        candidates.append((size, score(xor(data, key)), key))
    if not candidates:
        return bytes([best_single(data)[0]])
    best = max(s for _, s, _ in candidates)
    floor = best * 0.85
    return period(refine(data, period(next(k for _, s, k in candidates if s >= floor))))


def load(args) -> bytes:
    raw = open(args.file, "rb").read() if args.file else (args.data or sys.stdin.read()).encode()
    if args.file and args.format == "raw":
        return raw
    text = raw.strip()
    fmt = args.format
    if fmt == "auto":
        try:
            return binascii.unhexlify(text)
        except (binascii.Error, ValueError):
            pass
        try:
            return base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            return raw
    if fmt == "hex":
        return binascii.unhexlify(text)
    if fmt == "b64":
        return base64.b64decode(text)
    return raw


def show(data: bytes) -> str:
    return "".join(chr(b) if b in PRINTABLE and b not in b"\x0b\x0c" else "." for b in data)


def main():
    p = argparse.ArgumentParser(description="recover XOR keys from ciphertext (CTF / crypto challenges)")
    p.add_argument("data", nargs="?", help="ciphertext (hex or base64), or stdin")
    p.add_argument("-f", "--file", help="read ciphertext from a file")
    p.add_argument("--format", choices=["auto", "hex", "b64", "raw"], default="auto")
    p.add_argument("-k", "--key", help="known key (text) to decrypt directly")
    p.add_argument("--max-keysize", type=int, default=40)
    p.add_argument("--crib", help="known plaintext prefix, e.g. 'flag{' to derive the key")
    args = p.parse_args()

    data = load(args)
    if not data:
        p.error("empty input")

    if args.key:
        key = args.key.encode()
    elif args.crib:
        crib = args.crib.encode()
        stream = xor(data[:len(crib)], crib)
        size = next((n for n in range(1, len(stream) + 1) if all(stream[i] == stream[i % n] for i in range(len(stream)))), len(stream))
        key = stream[:size]
        print(f"\033[36m[*]\033[0m keystream from crib: {stream.hex()}")
    else:
        key = crack_repeating(data, args.max_keysize)

    plain = xor(data, key)
    print(f"\033[36m[*]\033[0m key ({len(key)} bytes): \033[1;32m{key!r}\033[0m  hex={key.hex()}")
    print(f"\033[36m[*]\033[0m score: {score(plain):.2f}")
    print(f"\n{show(plain)}")


if __name__ == "__main__":
    main()
