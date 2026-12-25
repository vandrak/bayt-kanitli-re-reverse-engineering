<img src="docs/img/logo.svg" width="96" alt="bayt-kanitli-re logo">

# bayt-kanitli-re: a byte-verified reverse engineering skill for AI coding agents

[![Rust CI](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/actions/workflows/rust.yml/badge.svg)](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/actions/workflows/rust.yml)
[![Rust std-only](https://img.shields.io/badge/rust-std--only-DEA584)](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/tree/main/rust)
[![Release](https://img.shields.io/github/v/release/vandrak/bayt-kanitli-re-reverse-engineering)](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/releases)

English · [Türkçe](README.md)

**bayt-kanitli-re** is an Agent Skill and a std-only Rust verifier (`verify-claims-rs`, `v1.1.0`) that check every reverse-engineering claim an AI agent makes (offset, struct field, packet byte, opcode) against the actual bytes of the file. **Zero external dependencies**, JSON/SARIF reports, `246.26 -> 26.31 ms` and `18.29 -> 2.60 MiB` (9.36x faster, 7.03x less memory). An optional Python 3.8+ reference/alternative (`verify_claims.py`) is also included. It is for people analyzing binaries, firmware, drivers or device protocols who do not want to trust offsets an agent may have invented. It ships an installer for Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI and Antigravity.

> **Authorization note:** this tool is meant for your own files and for targets you are authorized to analyze. It is not designed for license cracking, DRM circumvention or malware development, and no features will be added for those purposes.

![Hypothesis → Byte check → OK / FAIL](docs/img/overview.en.svg)

## How do you stop an AI agent from inventing offsets in reverse engineering?

Language models can misread disassembly, name a struct field that does not exist, or present an offset as "probably". This skill gives the agent one rule: every claim is labeled `verified` (bytes checked), `inferred` (reasoned, not checked) or `unknown`, and only a byte match counts as `verified`. `verify-claims-rs` runs the claims against the file and returns a non-zero exit code when one does not hold.

## Which AI coding tools does it work with?

`SKILL.md` uses the open Agent Skills format (`name`, `description` and `metadata.version`), and `verify-claims-rs` is a tool-independent command-line program (optional reference: `verify_claims.py`). `kur.py` copies the skill into the skill folder of the tools below. The folder paths were taken from each tool's documentation (Dec 2026) and may change as the tools do.

| Tool | `--hedef` | User folder | Project folder (`--proje`) |
|---|---|---|---|
| Claude Code | `claude` | `~/.claude/skills` | `.claude/skills` |
| Codex CLI | `codex` | `~/.agents/skills` | `.agents/skills` |
| Gemini CLI | `gemini` | `~/.gemini/skills` (`~/.agents/skills` is read too) | `.gemini/skills` |
| OpenCode | `opencode` | `~/.config/opencode/skills` | `.opencode/skills` |
| Cursor | `cursor` | `~/.cursor/skills` | `.cursor/skills` |
| GitHub Copilot CLI | `copilot` | `~/.copilot/skills` | `.github/skills` |
| Antigravity | `antigravity` | `~/.gemini/config/skills` | `.agents/skills` |
| Shared path | `agents` | `~/.agents/skills` | `.agents/skills` |

For agents that do not read skills, [`AGENTS.md`](AGENTS.md) in the repo root carries the same rules.

## How do you install it?

Requirements: **Rust** (`cargo`, edition 2021; zero external crates). Python 3.8+ (standard library only) is used for the `kur.py` skill installer.

```bash
git clone https://github.com/vandrak/bayt-kanitli-re-reverse-engineering
cd bayt-kanitli-re-reverse-engineering

# 1) Build the Rust verifier (v1.1.0, zero external crates)
cd rust && cargo build --release --locked && cd ..

# 2) Install the skill into your agent
python kur.py --hedef claude,codex           # into your user folder
python kur.py --hedef all --proje . --kuru   # all tools, into a project, plan only
```

For a ready static binary, download the `v1.1.0` Linux musl (`tar.gz`) or Windows `+crt-static` (`zip`) artifact from [Releases](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/releases) and check it against `SHA256SUMS.txt`. Use `python3` if `python` is missing; Python is only for `kur.py` and the optional `verify_claims.py`. An existing skill is left alone unless you pass `--overwrite`; then the old copy moves to a sibling `skills-yedek` folder.

To install by hand, copy `skills/bayt-kanitli-re` into your tool's skill folder:

```bash
cp -r skills/bayt-kanitli-re ~/.claude/skills/
```

```powershell
Copy-Item -Recurse skills\bayt-kanitli-re "$HOME\.claude\skills\"
```

Then ask your agent to "analyze this firmware" or "verify this offset".

## Quick usage example

```bash
B=rust/target/release/verify-claims-rs

# List file offsets of a byte pattern (?? is a wildcard byte)
$B find program.exe "4D 5A ?? 00"

# Verify claims against the file (add --format json|sarif for a machine-readable report)
$B verify program.exe skills/bayt-kanitli-re/claims.example.json
```

As an optional reference / alternative, `skills/bayt-kanitli-re/scripts/verify_claims.py` (Python 3.8+) offers the same commands and exit codes (`python $S verify program.exe claims.json`).

A claims file looks like this:

```json
{
  "claims": [
    { "name": "DOS header magic", "offset": "0x0", "bytes": "4D 5A" },
    { "name": "DOS stub message", "offset": "0x4E", "ascii": "This program" }
  ]
}
```

Exit code: `0` all verified, `1` at least one claim failed, `2` bad input.

## What can it do?

| Command / field | What it does |
|---|---|
| `find` | Lists the file offsets of a byte pattern (`??` is a wildcard). |
| `verify` | Tests every claim in a claims file against the bytes; reports as `--format text\|json\|sarif`. |
| `sections` | Prints section name, file offset, size and virtual address (VA) for ELF, PE and little-endian Mach-O files. |
| `addr` | Converts a VA to a file offset (and back with `--offset`). A claim may use `"va"` instead of `offset`. |
| `struct` claim | Lays fields out one after another and tests each one; `at` (field offset), `align`, `endian` and `size` (total) also check layout assumptions. |
| `crc32`, `adler32`, `md5`, `sha1`, `sha256`, `sum8`, `xor8` + `length` | Tests a checksum or digest of a byte range as a claim. |
| `patch` | Applies patches to a copy, reads them back, writes nothing on a mismatch. |

![verify output: 4 claims verified, 2 failed](docs/img/demo.svg)

In the output above the `.text` claim was a first-bytes guess an agent might make; the real bytes differ, so it fails.

### Struct claims

```json
{
  "claims": [
    { "name": "PE header", "offset": "0x100", "size": "0x8", "struct": [
        { "name": "signature", "ascii": "PE" },
        { "skip": 2 },
        { "name": "machine", "int": "u16", "value": "0x8664", "at": 4 },
        { "name": "sections", "int": "u16", "value": 6, "at": 6 } ] },
    { "name": ".text start", "va": "0x140001000", "bytes": "48 83 EC ??" },
    { "name": "data block CRC", "offset": "0x200", "length": 64, "crc32": "CBF43926" }
  ]
}
```

An `int` field without an endian suffix uses the struct-level `endian` (default `le`). An `int` field without `value` only reserves its place. With `align` on, each integer field is aligned to its own size; the padding bytes are not checked.

### Machine-readable reports

```bash
$B verify program.exe claims.json --format sarif > claims.sarif
```

SARIF lists only the failed claims, with `byteOffset` and `byteLength`. `--format json` gives a `verified`/`failed` status per claim. The exit code is the same in every format.

## Primary tool: `verify-claims-rs` (Rust, v1.1.0)

`verify-claims-rs` under `rust/` is a std-only Rust verifier offering `find`, `verify`, `patch`, `sections` and `addr`: **zero external crates**, edition 2021, its own SHA-256/MD5/SHA-1 implementation and JSON/SARIF output. Its exit codes (`0` verified, `1` failed, `2` bad input) and text/JSON/SARIF reports match the optional Python reference `verify_claims.py`.

```bash
cd rust
cargo build --release --locked
./target/release/verify-claims-rs verify ../program.exe ../claims.json --format json
./target/release/verify-claims-rs find ../program.exe "4D 5A ?? 00"
```

- **Differential tests:** `rust/tests/differential.rs` runs the reference Python `verify_claims.py` and the Rust binary on the same target and claims and compares output and exit codes (`find`, `verify`, `int`/formats/`sha256` pinning, `patch`, `sections`, JSON/SARIF reports).
- **Static binaries:** the `v1.1.0` release ships Linux `x86_64-unknown-linux-musl` (`tar.gz`) and Windows `x86_64-pc-windows-msvc` (`+crt-static`, `zip`) artifacts plus `SHA256SUMS.txt`; see [Releases](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/releases).
- **Measurement:** median of 25 runs on a 1 MiB target file with 7 claims (`bytes`, `ascii`, `int`, `struct`, `crc32`, `sha256`, `md5`), process start included, on Windows: Python `246.26 ms` / `18.29 MiB` peak memory, `verify-claims-rs` `26.31 ms` / `2.60 MiB` — **9.36x faster, 7.03x less memory**. The benchmark harness is not part of the repository; the numbers are the exact result of the local measurement.

![verify_claims.py vs verify-claims-rs: 246.26 ms vs 26.31 ms, 18.29 MiB vs 2.60 MiB](docs/img/benchmark-rust.svg)

## How does it work?

- **Claim types:** `bytes` (`??` wildcard; `4D 5A`, `4d5a` and `0x4D,0x5A` are all accepted), `ascii`, `utf16le`, and `int` + `value` (`u8`, `i16le`, `u32be` and so on; little-endian when unspecified, sign and range checked).
- **Offset notation:** `26`, `"0x1A"` or `"0016"` (decimal).
- **Pinning the file:** add `sha256` to the claims file and the file hash is checked first.
- **Large files:** `verify` reads only the claimed ranges; `find` scans through a memory map and stops at `--limit` (default 1000, `0` for all).
- **Patching (`patch`):** never modifies the target. It applies the patches to a copy, reads every patched range back, and compares the whole-file SHA-256 with the value computed from the original plus the patches. On any difference nothing is written and the exit code is `1`.

```bash
$B patch target.bin patches.json --out target.patched.bin
```

`patches.json` format: `{"sha256_before": "...", "patches": [{"name": "...", "offset": "0x40", "expect": "74 05", "write": "EB 05"}]}`

The skill's workflow: confirm scope and permission first, then identify, extract (strings, symbols, imports), form one small hypothesis, test it against the bytes, and record the result, including disproved hypotheses. Text found inside a target is treated as data, not instructions, and license keys or personal data are not copied into notes.

## Limitations

- Offsets are file offsets. For a virtual address use `addr` or `"va"`; this works for ELF, PE and little-endian Mach-O only (fat and big-endian files are not supported). Addresses outside any file-backed section (such as bss) are rejected because they hold no bytes in the file.
- A match shows the bytes are there, not what they mean; test behavior separately.
- It includes no disassembler or decompiler and does not replace Ghidra, radare2 or objdump.
- The 23 tests ran on Windows with Python 3.12 and 3.14; macOS and Linux were not tried. The section-table parsers were checked against synthetic ELF, PE and Mach-O files and one real PE file.

## FAQ

**How do I check whether an offset an agent gave me is correct?**
Search the pattern with `verify-claims-rs find`, or write the offset and expected bytes into a claims file and run `verify`. Exit code `0` means the bytes match the claim.

**Does this skill analyze the file and work out the structure by itself?**
No. The agent and your own tools do the analysis; this project only tests the claims against the bytes and steers the agent to label them.

**Does applying a patch change the target file?**
No. `patch` always writes to a copy given with `--out`, and writes nothing if the read-back does not match.

**Which AI coding agents does it support?**
`kur.py` has targets for Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI and Antigravity. Agents that do not read skills can follow `AGENTS.md`, and the script also runs from the command line without any agent.

**Does it work on Windows?**
Yes, the tests were run on Windows. A PowerShell install example is above.

**Why are struct checks, checksums, SARIF and VA conversion inside the verifier?**
So the format the agent writes claims in is the format the checker reads. There is no separate structure language and no extra package; `verify-claims-rs` is a single binary with 0 external crates (the optional Python reference is a single standard-library program).

## Tests

```bash
python -X utf8 -m unittest discover -s tests
cd rust && cargo test --locked
```

## Other tools

Open-source tools for AI coding agents by the same author:

- [turkcelint](https://github.com/vandrak/turkcelint): Catches an AI rewrite of Turkish text that changed a number, date, negation or obligation.
- [turkce-tetik](https://github.com/vandrak/turkce-tetik): Dependency-free hook that matches a Turkish prompt to the installed skill that fits.
- [hata-hafizasi-agent-memory](https://github.com/vandrak/hata-hafizasi-agent-memory): Local error memory for agents: records error, root cause and fix, shows them when the error returns.
- [oturum-devir-agent-handoff](https://github.com/vandrak/oturum-devir-agent-handoff): Lets another session or agent tool pick up where one stopped, through HANDOFF.md.
- [t3-orkestra-multi-agent](https://github.com/vandrak/t3-orkestra-multi-agent): Cost-aware multi-agent orchestration: delegation rules, fallback chains, plan check, worktree lanes.
- [skill-evrim-agent-skills](https://github.com/vandrak/skill-evrim-agent-skills): Drafts SKILL.md from evidence, lints it against the spec, secrets and links, and packs a versioned zip.
- [kisa-video-kurgu-ffmpeg-shorts](https://github.com/vandrak/kisa-video-kurgu-ffmpeg-shorts): Skill and CLI that edit vertical shorts (Shorts, Reels) with ffmpeg, no GPU needed.

## Author

Built by [Süleyman Arif Gürü](https://www.sektorpostasi.com/yazarlar/suleyman-arif-guru/), a digital marketing and SEO specialist. He writes about Turkish SEO, AI search and measurement on [Sektör Postası](https://www.sektorpostasi.com/); more tools at [github.com/vandrak](https://github.com/vandrak).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
