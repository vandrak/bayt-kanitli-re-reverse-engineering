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
import struct
import sys
import tempfile
import zlib
from pathlib import Path

__version__ = "1.0.0"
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


HASH_KINDS = ("crc32", "adler32", "md5", "sha1", "sha256", "sum8", "xor8")
SHORT_SUMS = {"crc32": 32, "adler32": 32, "sum8": 8, "xor8": 8}


def read_map(path):
    """Address map of an ELF, PE or little-endian Mach-O file.

    Returns (format, entries); each entry is {name, va, off, size} for bytes that really sit in the file.
    """
    with open(path, "rb") as handle:
        def at(offset, count):
            handle.seek(offset)
            data = handle.read(count)
            if offset < 0 or len(data) != count:
                raise ValueError("truncated or inconsistent header")
            return data

        head = at(0, 4) if os.path.getsize(path) >= 4 else b""
        if head == b"\x7fELF":
            return "ELF", _elf_map(at)
        if head[:2] == b"MZ":
            return "PE", _pe_map(at)
        if head in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
            return "Mach-O", _macho_map(at, head[0] == 0xCF)
        raise ValueError("not an ELF, PE or little-endian Mach-O file (fat and big-endian files are not supported)")


def _cstr(blob, start):
    end = blob.find(b"\0", start)
    return blob[start:end if end >= 0 else len(blob)].decode("latin-1")


def _elf_map(at):
    ident = at(0, 16)
    if ident[5] != 1:
        raise ValueError("big-endian ELF is not supported")
    is64 = ident[4] == 2
    if is64:
        phoff, shoff = struct.unpack("<QQ", at(0x20, 16))
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack("<5H", at(0x36, 10))
        shfmt, phfmt = "<IIQQQQ", "<IIQQQQ"
    else:
        phoff, shoff = struct.unpack("<II", at(0x1C, 8))
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack("<5H", at(0x2A, 10))
        shfmt, phfmt = "<IIIIII", "<IIIIII"
    raw = []
    for index in range(shnum if shoff else 0):
        name, kind, _flags, addr, off, size = struct.unpack(shfmt, at(shoff + index * shentsize, struct.calcsize(shfmt)))
        raw.append((name, kind, addr, off, size))
    names = b""
    if shstrndx < len(raw):
        names = at(raw[shstrndx][3], min(raw[shstrndx][4], 1 << 20))
    entries = [{"name": _cstr(names, name), "va": addr, "off": off, "size": size}
               for name, kind, addr, off, size in raw if addr and size and kind not in (0, 8)]
    if entries:
        return entries
    for index in range(phnum if phoff else 0):
        fields = struct.unpack(phfmt, at(phoff + index * phentsize, struct.calcsize(phfmt)))
        if is64:
            kind, _flags, off, vaddr, _paddr, filesz = fields
        else:
            kind, off, vaddr, _paddr, filesz, _memsz = fields
        if kind == 1 and filesz:
            entries.append({"name": f"LOAD#{index}", "va": vaddr, "off": off, "size": filesz})
    return entries


def _pe_map(at):
    pe = struct.unpack("<I", at(0x3C, 4))[0]
    if at(pe, 4) != b"PE\0\0":
        raise ValueError("MZ file without a PE header")
    _machine, count, _ts, _sym, _nsym, optsize, _chars = struct.unpack("<HHIIIHH", at(pe + 4, 20))
    opt = pe + 24
    magic = struct.unpack("<H", at(opt, 2))[0]
    if magic == 0x20B:
        base = struct.unpack("<Q", at(opt + 24, 8))[0]
    elif magic == 0x10B:
        base = struct.unpack("<I", at(opt + 28, 4))[0]
    else:
        raise ValueError("unknown PE optional header")
    entries = []
    for index in range(count):
        raw = at(opt + optsize + index * 40, 40)
        vsize, rva, rawsize, rawptr = struct.unpack("<IIII", raw[8:24])
        size = min(vsize, rawsize) if vsize else rawsize
        if rawptr and size:
            entries.append({"name": raw[:8].rstrip(b"\0").decode("latin-1"), "va": base + rva, "off": rawptr, "size": size})
    return entries


def _macho_map(at, is64):
    ncmds, _sizeofcmds = struct.unpack("<II", at(16, 8))
    position = 32 if is64 else 28
    entries = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", at(position, 8))
        if cmd in (0x1, 0x19):
            seg64 = cmd == 0x19
            body = at(position + 8, 64 if seg64 else 48)
            nsects = struct.unpack("<I", body[56:60] if seg64 else body[40:44])[0]
            first = position + (72 if seg64 else 56)
            for index in range(nsects):
                if seg64:
                    raw = at(first + index * 80, 80)
                    addr, size, off = struct.unpack("<QQI", raw[32:52])
                else:
                    raw = at(first + index * 68, 68)
                    addr, size, off = struct.unpack("<III", raw[32:44])
                if off and size:
                    entries.append({"name": f"{_cstr(raw[16:32], 0)},{_cstr(raw[:16], 0)}", "va": addr, "off": off, "size": size})
        if cmdsize < 8:
            raise ValueError("bad Mach-O load command")
        position += cmdsize
    return entries


def va_to_offset(entries, address):
    for entry in entries:
        if entry["va"] <= address < entry["va"] + entry["size"]:
            return entry["off"] + address - entry["va"], entry["name"]
    raise ValueError(f"address {address:#x} is not backed by file bytes in any section")


def offset_to_va(entries, offset):
    return [(entry["va"] + offset - entry["off"], entry["name"]) for entry in entries
            if entry["off"] <= offset < entry["off"] + entry["size"]]


def int_size(kind):
    match = INT_TYPE.fullmatch(str(kind).lower())
    if not match:
        raise ValueError(f"bad int type: {kind!r} (use u8/i8/u16le/u32be/i64le ...)")
    return int(match.group(2)) // 8


def range_digest(handle, offset, length, algo):
    """Value of a checksum or digest over file bytes [offset, offset+length): int for short sums, hex text for hashes."""
    handle.seek(offset)
    left = length
    state = hashlib.new(algo) if algo in ("md5", "sha1", "sha256") else None
    number = 1 if algo == "adler32" else 0
    while left:
        block = handle.read(min(CHUNK, left))
        if not block:
            raise ValueError("range is outside the file")
        left -= len(block)
        if state:
            state.update(block)
        elif algo == "crc32":
            number = zlib.crc32(block, number)
        elif algo == "adler32":
            number = zlib.adler32(block, number)
        elif algo == "sum8":
            number = (number + sum(block)) & 0xFF
        else:
            for byte in block:
                number ^= byte
    return state.hexdigest() if state else number


def build_items(spec, entries_loader):
    """Flatten claims (plain, struct, checksum) into checkable items with absolute file offsets."""
    items = []
    for number, claim in enumerate(spec["claims"], 1):
        if not isinstance(claim, dict):
            raise ValueError(f"claim #{number} must be an object")
        label = claim.get("name", f"claim #{number}")
        if "va" in claim:
            base, _ = va_to_offset(entries_loader(), parse_int(claim["va"]))
        elif "offset" in claim:
            base = parse_int(claim["offset"])
        else:
            raise ValueError(f"claim #{number} needs an offset or a va")
        hashes = [kind for kind in HASH_KINDS if kind in claim]
        if "struct" in claim:
            items.extend(_struct_items(claim, label, base))
        elif hashes:
            if len(hashes) != 1 or "length" not in claim:
                raise ValueError(f"claim {label!r} needs exactly one of {', '.join(HASH_KINDS)} plus length")
            items.append({"label": label, "offset": base, "length": parse_int(claim["length"]),
                          "hash": (hashes[0], claim[hashes[0]])})
        else:
            pattern = expected_pattern(claim)
            items.append({"label": label, "offset": base, "length": len(pattern), "pattern": pattern})
    return items


def _struct_items(claim, label, base):
    fields = claim["struct"]
    if not isinstance(fields, list) or not fields:
        raise ValueError(f"claim {label!r}: struct needs a list of fields")
    endian = str(claim.get("endian", "le")).lower()
    if endian not in ("le", "be"):
        raise ValueError(f"claim {label!r}: endian must be le or be")
    aligned = bool(claim.get("align"))
    position, items = base, []
    for number, field in enumerate(fields, 1):
        name = f"{label}.{field.get('name', f'field #{number}')}"
        problem = None
        if "skip" in field:
            size, pattern = parse_int(field["skip"]), None
        elif "int" in field:
            kind = str(field["int"]).lower()
            if kind not in ("u8", "i8") and not kind.endswith(("le", "be")):
                kind += endian
            size = int_size(kind)
            if aligned and (position - base) % size:
                position += size - (position - base) % size
            pattern = list(int_bytes(kind, field["value"])) if "value" in field else [None] * size
        else:
            pattern = expected_pattern(field)
            size = len(pattern)
        if "at" in field and parse_int(field["at"]) != position - base:
            problem = f"layout: field sits at +{position - base:#x}, claim says +{parse_int(field['at']):#x}"
        items.append({"label": name, "offset": position, "length": size, "pattern": pattern, "problem": problem})
        position += size
    if "size" in claim and parse_int(claim["size"]) != position - base:
        items.append({"label": f"{label} (total size)", "offset": base, "length": position - base, "pattern": None,
                      "problem": f"layout: fields add up to {position - base:#x} bytes, claim says {parse_int(claim['size']):#x}"})
    return items


def verify(path, spec):
    """Return (verified, label, detail, offset, length) for every claim. Reads only the claimed ranges."""
    results = []
    size = os.path.getsize(path)
    cache = []

    def entries():
        if not cache:
            cache.append(read_map(path)[1])
        return cache[0]

    if "sha256" in spec:
        wanted = str(spec["sha256"]).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", wanted):
            raise ValueError("sha256 must be 64 hex characters")
        actual = file_sha256(path)
        results.append((actual == wanted, "sha256", actual, None, None))
    with open(path, "rb") as handle:
        for item in build_items(spec, entries):
            offset, length, label = item["offset"], item["length"], item["label"]
            if item.get("problem"):
                results.append((False, label, item["problem"], offset, length))
            elif "hash" in item:
                algo, wanted = item["hash"]
                if length <= 0 or offset < 0 or offset + length > size:
                    results.append((False, label, f"range {offset:#x}+{length} is outside the file ({size} bytes)", offset, length))
                    continue
                actual = range_digest(handle, offset, length, algo)
                if algo in SHORT_SUMS:
                    wanted = wanted if isinstance(wanted, int) else int(str(wanted).strip().lower().replace("0x", ""), 16)
                    shown = f"{actual:#0{SHORT_SUMS[algo] // 4 + 2}x}"
                    ok = actual == wanted
                else:
                    wanted, shown = str(wanted).strip().lower(), actual
                    ok = actual == wanted
                results.append((ok, label, f"{algo} of {length} bytes at {offset:#x} is {shown}", offset, length))
            else:
                pattern = item["pattern"]
                if pattern is None:
                    results.append((offset >= 0 and offset + length <= size, label,
                                    f"{length} bytes at {offset:#x} (not checked)", offset, length))
                    continue
                chunk = b""
                if 0 <= offset < size:
                    handle.seek(offset)
                    chunk = handle.read(len(pattern))
                ok = len(chunk) == len(pattern) and all(w is None or w == g for w, g in zip(pattern, chunk))
                detail = f"offset {offset:#x} has {chunk.hex(' ').upper() or 'nothing'}"
                if not ok and offset >= size:
                    detail += f" (file is {size} bytes)"
                results.append((ok, label, detail, offset, length))
    return results


def to_json(target, results):
    return {"tool": "verify_claims", "version": __version__, "target": Path(target).name,
            "ok": all(r[0] for r in results),
            "results": [{"name": label, "status": "verified" if ok else "failed", "detail": detail,
                         "offset": offset, "length": length} for ok, label, detail, offset, length in results]}


def to_sarif(target, results):
    findings = []
    for ok, label, detail, offset, length in results:
        if ok:
            continue
        physical = {"artifactLocation": {"uri": Path(target).name}}
        if offset is not None and offset >= 0:
            physical["region"] = {"byteOffset": offset, "byteLength": max(length or 1, 1)}
        findings.append({"ruleId": "claim-mismatch", "level": "error",
                         "message": {"text": f"{label}: {detail}"}, "locations": [{"physicalLocation": physical}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "verify_claims", "version": __version__,
                                          "rules": [{"id": "claim-mismatch",
                                                     "shortDescription": {"text": "A claim does not match the file bytes"}}]}},
                      "results": findings}]}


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
    check.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="report format on stdout")
    parts = sub.add_parser("sections", help="list sections with file offsets and virtual addresses (ELF, PE, Mach-O)")
    parts.add_argument("target")
    addr = sub.add_parser("addr", help="convert a virtual address to a file offset, or back with --offset")
    addr.add_argument("target")
    addr.add_argument("number")
    addr.add_argument("--offset", action="store_true", help="the number is a file offset; print virtual addresses")
    parser.add_argument("--version", action="version", version=f"verify_claims {__version__}")
    args = parser.parse_args(argv)
    try:
        if args.command == "find":
            offsets = find_in_file(args.target, parse_pattern(args.pattern), args.limit or None)
            print("\n".join(f"{offset:#x}" for offset in offsets) or "no match")
            if args.limit and len(offsets) >= args.limit:
                print(f"(stopped at --limit {args.limit})", file=sys.stderr)
            return 0 if offsets else 1
        if args.command == "sections":
            kind, entries = read_map(args.target)
            print(f"{kind}: {len(entries)} sections with file bytes")
            for entry in entries:
                print(f"{entry['name']:<24} offset {entry['off']:#010x}  size {entry['size']:#08x}  va {entry['va']:#x}")
            return 0
        if args.command == "addr":
            entries = read_map(args.target)[1]
            number = parse_int(args.number)
            if args.offset:
                found = offset_to_va(entries, number)
                print("\n".join(f"offset {number:#x} -> va {va:#x} ({name})" for va, name in found) or "no section covers this offset")
                return 0 if found else 1
            offset, name = va_to_offset(entries, number)
            print(f"va {number:#x} -> offset {offset:#x} ({name})")
            return 0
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
    if args.format != "text":
        print(json.dumps((to_json if args.format == "json" else to_sarif)(args.target, results), indent=2))
        return 0 if all(r[0] for r in results) else 1
    for ok, label, detail, _offset, _length in results:
        print(f"{'OK  ' if ok else 'FAIL'} {label}: {detail}")
    return 0 if all(r[0] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
