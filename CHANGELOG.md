# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-10

First public release.

### Added
- Skill `bayt-kanitli-re`: scope check, evidence rule (`verified` / `inferred` / `unknown`), analysis loop, safety rules.
- `verify_claims.py`: `find`, `verify` and `patch` (patched copy, read-back, SHA-256 check).
- Claim types `bytes` (wildcards), `ascii`, `utf16le`, `int` (width, endianness, sign), file pinning with `sha256`.
- `sections` and `addr` commands: section map and virtual address to file offset conversion for ELF, PE and little-endian Mach-O; claims may use `va` instead of `offset`.
- `struct` claims: field-by-field layout with `at`, `align`, `endian`, `size` checks.
- Checksum claims over a byte range: `crc32`, `adler32`, `md5`, `sha1`, `sha256`, `sum8`, `xor8`.
- `verify --format json|sarif` reports; `--version`.
- `kur.py` installer for Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI, Antigravity and the shared `.agents/skills` folder.
- `AGENTS.md`, Turkish and English README, 23 tests, images in `docs/img`.

---

# Değişiklik günlüğü (özet, Türkçe)

## [1.0.0] - 2026-12-10

İlk açık sürüm: bayt doğrulama (`find`, `verify`, `patch`), bölüm tablosu ve VA çevirisi (`sections`, `addr`), `struct` ve sağlama toplamı iddiaları, JSON/SARIF raporu, çok araçlı kurulum betiği (`kur.py`), `AGENTS.md`, TR/EN README ve 23 test.
