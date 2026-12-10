# AGENTS.md

Rules for any coding agent (Codex CLI, Gemini CLI, OpenCode, Cursor, Antigravity, Copilot CLI, Claude Code) working in or with this repo.

## What this is
`skills/bayt-kanitli-re/` is an Agent Skill for byte-verified reverse engineering. The tool is `skills/bayt-kanitli-re/scripts/verify_claims.py` (Python 3.8+, standard library only).

## Use it
- `python verify_claims.py find target.bin "4D 5A ?? 00"`: offsets of a byte pattern.
- `python verify_claims.py verify target.bin claims.json`: exit 0 all verified, 1 a claim failed, 2 bad input.
- `python verify_claims.py patch target.bin patches.json --out copy.bin`: patch a COPY, read it back, exit 1 and write nothing on any difference.
- `python verify_claims.py sections target.exe` / `addr target.exe 0x140001000`: section map and VA to file offset (ELF, PE, Mach-O). Claims may use `va` instead of `offset`, `struct` field lists and `length` + `crc32`/`sha256`/... checks. `verify --format json|sarif` writes a machine-readable report.
- Label every claim `verified`, `inferred` or `unknown`. Only a byte match is `verified`.
- Only analyze files you own or may analyze. Never patch the target in place. Never copy keys or personal data into notes.

## Install the skill
`python kur.py --hedef claude|codex|gemini|opencode|cursor|copilot|antigravity|agents [--proje DIR] [--kuru] [--overwrite]`

## Develop
- Tests: `python -X utf8 -m unittest discover -s tests` (no pytest, no new dependencies).
- Keep scripts standard-library only; keep personal paths, names and credentials out of the repo.
