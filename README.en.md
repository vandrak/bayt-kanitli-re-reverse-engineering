<img src="docs/img/logo.svg" width="96" alt="bayt-kanitli-re logo">

# bayt-kanitli-re

**A skill and Python CLI that make reverse-engineering claims match the bytes of the file.**

[Türkçe](README.md)

Agents can invent offsets and struct fields. This skill makes them label each claim `verified`, `inferred` or `unknown`. `verify_claims.py` runs the claims against the file. Use it only on targets you own or are authorized to analyze.

![Hypothesis → Byte check → OK / FAIL](docs/img/overview.en.svg)

## Install

Copy `skills/bayt-kanitli-re` into your agent's skill folder:

```bash
git clone https://github.com/vandrak/bayt-kanitli-re
mkdir -p ~/.claude/skills ~/.agents/skills
cp -r bayt-kanitli-re/skills/bayt-kanitli-re ~/.claude/skills/    # Claude Code
cp -r bayt-kanitli-re/skills/bayt-kanitli-re ~/.agents/skills/    # agents reading ~/.agents/skills (e.g. Codex)
```

Windows PowerShell:

```powershell
git clone https://github.com/vandrak/bayt-kanitli-re
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse bayt-kanitli-re\skills\bayt-kanitli-re "$HOME\.claude\skills\"
```

Then say "analyze this firmware" or "verify this offset".

Requirements: Python 3.8+ (standard library only).

## Command line

```bash
S=skills/bayt-kanitli-re/scripts/verify_claims.py
python $S find program.exe "4D 5A ?? 00"
python $S verify program.exe skills/bayt-kanitli-re/claims.example.json
```

Claim types: `bytes` (`??` wildcard), `ascii`, `utf16le`. An optional `sha256` pins the file. Exit code: `0` all verified, `1` mismatch, `2` bad input.

`verify` also knows `int` claims (`u16le`, `i32be`...) and a `patch` subcommand: it patches a copy, reads it back and writes nothing on any difference.

## Limits

- Offsets are file offsets, not virtual addresses.
- A match shows the bytes are there, not what they mean.
- No disassembler or decompiler included.
- Reads the whole file into memory.

## Tool compatibility

The scripts are tool-independent command-line programs, and SKILL.md uses the open Agent Skills format (only `name` + `description`). `kur.py` copies the skill into your tool's folder (checked against official docs, Dec 2026):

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

```bash
python kur.py --hedef claude,codex        # into your user folder
python kur.py --hedef all --proje . --kuru  # into a project, plan only
```

An existing skill is left alone unless you pass `--overwrite`; then the old copy moves to a `skills-yedek` folder. `AGENTS.md` carries the same rules for agents that do not read skills.

## Tests

```bash
python -m unittest discover -s tests
```

Run on Windows with Python 3.14. Not tried on macOS or Linux; use `python3` if `python` is missing.

## License

MIT
