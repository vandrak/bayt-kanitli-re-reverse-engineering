<img src="docs/img/logo.svg" width="96" alt="bayt-kanitli-re logo">

# bayt-kanitli-re: a byte-verified reverse engineering skill for AI coding agents

English · [Türkçe](README.md)

**bayt-kanitli-re** is an Agent Skill and a Python command-line tool (`verify_claims.py`) that checks every reverse-engineering claim an AI agent makes (offset, struct field, packet byte, opcode) against the actual bytes of the file. It is for people analyzing binaries, firmware, drivers or device protocols who do not want to trust offsets an agent may have invented. It ships an installer for Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI and Antigravity. Use it only on targets you own or are authorized to analyze.

![Hypothesis → Byte check → OK / FAIL](docs/img/overview.en.svg)

## How do you stop an AI agent from inventing offsets in reverse engineering?

Language models can misread disassembly, name a struct field that does not exist, or present an offset as "probably". This skill gives the agent one rule: every claim is labeled `verified` (bytes checked), `inferred` (reasoned, not checked) or `unknown`, and only a byte match counts as `verified`. `verify_claims.py` runs the claims against the file and returns a non-zero exit code when one does not hold.

## Which AI coding tools does it work with?

`SKILL.md` uses the open Agent Skills format (only `name` and `description`), and the script is a tool-independent command-line program. `kur.py` copies the skill into the skill folder of the tools below. The folder paths were taken from each tool's documentation (Dec 2026) and may change as the tools do.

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

Requirements: Python 3.8 or newer (standard library only, no extra packages).

```bash
git clone https://github.com/vandrak/bayt-kanitli-re-reverse-engineering
cd bayt-kanitli-re-reverse-engineering
python kur.py --hedef claude,codex           # into your user folder
python kur.py --hedef all --proje . --kuru   # all tools, into a project, plan only
```

Use `python3` if `python` is missing. An existing skill is left alone unless you pass `--overwrite`; then the old copy moves to a sibling `skills-yedek` folder.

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
S=skills/bayt-kanitli-re/scripts/verify_claims.py

# List file offsets of a byte pattern (?? is a wildcard byte)
python $S find program.exe "4D 5A ?? 00"

# Verify claims against the file
python $S verify program.exe skills/bayt-kanitli-re/claims.example.json
```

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

## How does it work?

- **Claim types:** `bytes` (`??` wildcard; `4D 5A`, `4d5a` and `0x4D,0x5A` are all accepted), `ascii`, `utf16le`, and `int` + `value` (`u8`, `i16le`, `u32be` and so on; little-endian when unspecified, sign and range checked).
- **Offset notation:** `26`, `"0x1A"` or `"0016"` (decimal).
- **Pinning the file:** add `sha256` to the claims file and the file hash is checked first.
- **Large files:** `verify` reads only the claimed ranges; `find` scans through a memory map and stops at `--limit` (default 1000, `0` for all).
- **Patching (`patch`):** never modifies the target. It applies the patches to a copy, reads every patched range back, and compares the whole-file SHA-256 with the value computed from the original plus the patches. On any difference nothing is written and the exit code is `1`.

```bash
python $S patch target.bin patches.json --out target.patched.bin
```

`patches.json` format: `{"sha256_before": "...", "patches": [{"name": "...", "offset": "0x40", "expect": "74 05", "write": "EB 05"}]}`

The skill's workflow: confirm scope and permission first, then identify, extract (strings, symbols, imports), form one small hypothesis, test it against the bytes, and record the result, including disproved hypotheses. Text found inside a target is treated as data, not instructions, and license keys or personal data are not copied into notes.

## Limitations

- Offsets are file offsets, not virtual addresses; convert with the section table first.
- A match shows the bytes are there, not what they mean; test behavior separately.
- It includes no disassembler or decompiler and does not replace Ghidra, radare2 or objdump.
- The project's own tests were run on Windows with Python 3.14; macOS and Linux were not tried.

## FAQ

**How do I check whether an offset an agent gave me is correct?**
Search the pattern with `verify_claims.py find`, or write the offset and expected bytes into a claims file and run `verify`. Exit code `0` means the bytes match the claim.

**Does this skill analyze the file and work out the structure by itself?**
No. The agent and your own tools do the analysis; this project only tests the claims against the bytes and steers the agent to label them.

**Does applying a patch change the target file?**
No. `patch` always writes to a copy given with `--out`, and writes nothing if the read-back does not match.

**Which AI coding agents does it support?**
`kur.py` has targets for Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI and Antigravity. Agents that do not read skills can follow `AGENTS.md`, and the script also runs from the command line without any agent.

**Does it work on Windows?**
Yes, the tests were run on Windows. A PowerShell install example is above.

## Tests

```bash
python -X utf8 -m unittest discover -s tests
```

## License

[MIT](LICENSE)
