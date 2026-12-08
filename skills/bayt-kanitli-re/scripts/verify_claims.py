#!/usr/bin/env python3
"""Check reverse-engineering claims against the bytes of a file. Standard library only."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


def parse_pattern(text):
    """'4D 5A ?? 00' -> [77, 90, None, 0]"""
    tokens = text.split()
    if not tokens or not all(re.fullmatch(r"[0-9A-Fa-f]{2}|\?\?", t) for t in tokens):
        raise ValueError(f"bad byte pattern: {text!r}")
    return [None if t == "??" else int(t, 16) for t in tokens]


def find(data, pattern):
    regex = b"".join(b"." if value is None else re.escape(bytes([value])) for value in pattern)
    return [match.start() for match in re.finditer(b"(?=" + regex + b")", data, re.S)]


def expected_pattern(claim):
    kinds = [kind for kind in ("bytes", "ascii", "utf16le") if kind in claim]
    if len(kinds) != 1:
        raise ValueError(f"claim {claim.get('name')!r} needs exactly one of bytes, ascii, utf16le")
    kind = kinds[0]
    if kind == "bytes":
        return parse_pattern(claim[kind])
    encoded = list(claim[kind].encode("ascii" if kind == "ascii" else "utf-16-le"))
    if not encoded:
        raise ValueError(f"claim {claim.get('name')!r} is empty")
    return encoded


def verify(data, spec):
    """Return (verified, label, detail) for every claim."""
    results = []
    if "sha256" in spec:
        actual = hashlib.sha256(data).hexdigest()
        results.append((actual == spec["sha256"].lower(), "sha256", actual))
    for claim in spec["claims"]:
        pattern = expected_pattern(claim)
        offset = int(str(claim["offset"]), 0)
        chunk = data[offset:offset + len(pattern)] if offset >= 0 else b""
        ok = len(chunk) == len(pattern) and all(w is None or w == g for w, g in zip(pattern, chunk))
        detail = f"offset {offset:#x} has {chunk.hex(' ').upper() or 'nothing'}"
        results.append((ok, claim["name"], detail))
    return results


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify", help="check a claims JSON file")
    check.add_argument("target")
    check.add_argument("claims")
    search = sub.add_parser("find", help="print file offsets of a byte pattern")
    search.add_argument("target")
    search.add_argument("pattern")
    args = parser.parse_args(argv)
    try:
        data = Path(args.target).read_bytes()
        if args.command == "find":
            offsets = find(data, parse_pattern(args.pattern))
            print("\n".join(f"{offset:#x}" for offset in offsets) or "no match")
            return 0 if offsets else 1
        spec = json.loads(Path(args.claims).read_text(encoding="utf-8-sig"))
        if not spec["claims"]:
            raise ValueError("no claims")
        results = verify(data, spec)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for ok, label, detail in results:
        print(f"{'OK  ' if ok else 'FAIL'} {label}: {detail}")
    return 0 if all(ok for ok, _, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
