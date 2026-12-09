#!/usr/bin/env python3
"""Check reverse-engineering claims against the bytes of a file, and apply verified patches to a copy.

Standard library only. Files are streamed or memory-mapped, never read whole into memory.
"""
import argparse
import hashlib
import json
import mmap
import os
import re
import sys
import tempfile
from pathlib import Path

CHUNK = 1 << 20


class Refused(ValueError):
    """Evidence did not match (wrong bytes, pinned hash, read-back): exit 1, not bad input."""
INT_TYPE = re.compile(r"([iu])(8|16|32|64)(le|be)?")


def parse_pattern(text):
    """'4D 5A ?? 00', '4d5a??00', '0x4D,0x5A', '\\x4D\\x5A' -> [77, 90, None, 0]"""
    cleaned = re.sub(r"0x|\\x|[,;]", " ", str(text), flags=re.I)
    pattern = []
    for token in cleaned.split():
        if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}|\?\??)+", token):
            raise ValueError(f"bad byte pattern: {text!r}")
        pattern += [None if part.startswith("?") else int(part, 16)
                    for part in re.findall(r"[0-9A-Fa-f]{2}|\?\??", token)]
    if not pattern:
        raise ValueError(f"bad byte pattern: {text!r}")
    return pattern


def parse_int(value):
    """Offsets and values: 26, '26', '0x1A', '0016' (decimal, not octal)."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"bad number: {value!r}")
    if isinstance(value, int):
        return value
    text = str(value).strip().replace("_", "")
    if re.fullmatch(r"[+-]?\d+", text):
        return int(text, 10)
    try:
        return int(text, 0)
    except ValueError:
        raise ValueError(f"bad number: {value!r}") from None


def find(data, pattern, limit=None):
    """Offsets of every (overlapping) match; `data` is bytes or an mmap."""
    offsets = []
    if None not in pattern:
        needle, start = bytes(pattern), 0
        while limit is None or len(offsets) < limit:
            start = data.find(needle, start)
            if start < 0:
                break
            offsets.append(start)
            start += 1
        return offsets
    regex = re.compile(b"(?=" + b"".join(b"." if v is None else re.escape(bytes([v])) for v in pattern) + b")", re.S)
    for match in regex.finditer(data):
        offsets.append(match.start())
        if limit is not None and len(offsets) >= limit:
            break
    return offsets


def find_in_file(path, pattern, limit=None):
    with open(path, "rb") as handle:
        if os.fstat(handle.fileno()).st_size == 0:
            return []
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as view:
            return find(view, pattern, limit)


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def int_bytes(kind, value):
    """Expected bytes of an integer claim such as u16le, i32be, u8 (endianness defaults to little)."""
    match = INT_TYPE.fullmatch(str(kind).lower())
    if not match:
        raise ValueError(f"bad int type: {kind!r} (use u8/i8/u16le/u32be/i64le ...)")
    sign, bits, endian = match.groups()
    size = int(bits) // 8
    try:
        return parse_int(value).to_bytes(size, "big" if endian == "be" else "little", signed=sign == "i")
    except OverflowError:
        raise ValueError(f"value {value!r} does not fit {kind}") from None


def expected_pattern(claim):
    kinds = [kind for kind in ("bytes", "ascii", "utf16le", "int") if kind in claim]
    if len(kinds) != 1:
        raise ValueError(f"claim {claim.get('name')!r} needs exactly one of bytes, ascii, utf16le, int")
    kind = kinds[0]
    if kind == "bytes":
        return parse_pattern(claim[kind])
    if kind == "int":
        if "value" not in claim:
            raise ValueError(f"claim {claim.get('name')!r} with int needs value")
        return list(int_bytes(claim["int"], claim["value"]))
    encoded = list(str(claim[kind]).encode("ascii" if kind == "ascii" else "utf-16-le"))
    if not encoded:
        raise ValueError(f"claim {claim.get('name')!r} is empty")
    return encoded


def verify(path, spec):
    """Return (verified, label, detail) for every claim. Reads only the claimed ranges."""
    results = []
    size = os.path.getsize(path)
    if "sha256" in spec:
        wanted = str(spec["sha256"]).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", wanted):
            raise ValueError("sha256 must be 64 hex characters")
        actual = file_sha256(path)
        results.append((actual == wanted, "sha256", actual))
    with open(path, "rb") as handle:
        for number, claim in enumerate(spec["claims"], 1):
            if not isinstance(claim, dict) or "offset" not in claim:
                raise ValueError(f"claim #{number} needs an offset")
            pattern = expected_pattern(claim)
            offset = parse_int(claim["offset"])
            chunk = b""
            if 0 <= offset < size:
                handle.seek(offset)
                chunk = handle.read(len(pattern))
            ok = len(chunk) == len(pattern) and all(w is None or w == g for w, g in zip(pattern, chunk))
            detail = f"offset {offset:#x} has {chunk.hex(' ').upper() or 'nothing'}"
            if not ok and offset >= size:
                detail += f" (file is {size} bytes)"
            results.append((ok, claim.get("name", f"claim #{number}"), detail))
    return results


def sha256_with_patches(path, patches):
    """SHA-256 the file would have after the patches, computed from the original without writing."""
    digest, position = hashlib.sha256(), 0
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            buffer = bytearray(block)
            for offset, new in patches:
                low, high = max(offset, position), min(offset + len(new), position + len(buffer))
                if low < high:
                    buffer[low - position:high - position] = new[low - offset:high - offset]
            digest.update(buffer)
            position += len(buffer)
    return digest.hexdigest()


def plan_patches(path, spec):
    """Validate patch entries against the file; return sorted [(offset, expect_bytes, new_bytes, name)]."""
    size = os.path.getsize(path)
    entries = spec.get("patches")
    if not isinstance(entries, list) or not entries:
        raise ValueError("no patches")
    plan = []
    with open(path, "rb") as handle:
        for number, entry in enumerate(entries, 1):
            name = entry.get("name", f"patch #{number}")
            if "expect" not in entry or "write" not in entry or "offset" not in entry:
                raise ValueError(f"{name}: needs offset, expect and write")
            new = bytes(parse_pattern(entry["write"])) if None not in parse_pattern(entry["write"]) else None
            if new is None:
                raise ValueError(f"{name}: write cannot contain wildcards")
            expect = parse_pattern(entry["expect"])
            offset = parse_int(entry["offset"])
            if len(expect) != len(new):
                raise ValueError(f"{name}: expect and write must have the same length")
            if offset < 0 or offset + len(new) > size:
                raise ValueError(f"{name}: range {offset:#x}+{len(new)} is outside the file ({size} bytes)")
            handle.seek(offset)
            current = handle.read(len(new))
            if not all(w is None or w == g for w, g in zip(expect, current)):
                raise Refused(f"{name}: bytes at {offset:#x} are {current.hex(' ').upper()}, "
                                 f"not the expected {entry['expect']}")
            plan.append((offset, current, new, name))
    plan.sort()
    for (a, _, a_new, a_name), (b, _, _, b_name) in zip(plan, plan[1:]):
        if a + len(a_new) > b:
            raise ValueError(f"patches overlap: {a_name} and {b_name}")
    return plan


def apply_patches(target, spec, out, overwrite=False):
    """Write a patched COPY of target to out. Stops, leaving no output, if any read-back differs."""
    target, out = Path(target), Path(out)
    if out.exists() and (out.samefile(target) or not overwrite):
        raise ValueError(f"refusing to write {out}: " + ("it is the target" if out.samefile(target)
                                                         else "exists, pass --overwrite"))
    before = file_sha256(target)
    pinned = spec.get("sha256_before")
    if pinned and str(pinned).strip().lower() != before:
        raise Refused(f"target sha256 is {before}, not the pinned {pinned}")
    plan = plan_patches(target, spec)
    expected = sha256_with_patches(target, [(offset, new) for offset, _, new, _ in plan])
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=out.name + ".", suffix=".tmp", dir=out.parent)
    os.close(fd)
    temp = Path(temp_name)
    try:
        with open(target, "rb") as source, open(temp, "wb") as copy:
            for block in iter(lambda: source.read(CHUNK), b""):
                copy.write(block)
        with open(temp, "r+b") as copy:
            for offset, _, new, _ in plan:
                copy.seek(offset)
                copy.write(new)
            copy.flush()
            os.fsync(copy.fileno())
        with open(temp, "rb") as copy:
            for offset, _, new, name in plan:
                copy.seek(offset)
                if copy.read(len(new)) != new:
                    raise Refused(f"read-back differs at {offset:#x} ({name})")
        after = file_sha256(temp)
        if after != expected:
            raise Refused(f"read-back sha256 {after} differs from the expected {expected}")
        os.replace(temp, out)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    return before, after, plan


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
    search.add_argument("--limit", type=int, default=1000, help="stop after this many matches (0 = all)")
    patch = sub.add_parser("patch", help="apply a patches JSON to a copy, then read it back")
    patch.add_argument("target")
    patch.add_argument("patches")
    patch.add_argument("--out", required=True, help="patched copy; the target is never modified")
    patch.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "find":
            offsets = find_in_file(args.target, parse_pattern(args.pattern), args.limit or None)
            print("\n".join(f"{offset:#x}" for offset in offsets) or "no match")
            if args.limit and len(offsets) >= args.limit:
                print(f"(stopped at --limit {args.limit})", file=sys.stderr)
            return 0 if offsets else 1
        spec = json.loads(Path(args.claims if args.command == "verify" else args.patches)
                          .read_text(encoding="utf-8-sig"))
        if not isinstance(spec, dict):
            raise ValueError("JSON root must be an object")
        if args.command == "patch":
            before, after, plan = apply_patches(args.target, spec, args.out, args.overwrite)
            for offset, old, new, name in plan:
                print(f"OK   {name}: offset {offset:#x} {old.hex(' ').upper()} -> {new.hex(' ').upper()}")
            print(f"sha256 before {before}\nsha256 after  {after}\nwrote {args.out}")
            return 0
        if not spec.get("claims"):
            raise ValueError("no claims")
        results = verify(args.target, spec)
    except Refused as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for ok, label, detail in results:
        print(f"{'OK  ' if ok else 'FAIL'} {label}: {detail}")
    return 0 if all(ok for ok, _, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
