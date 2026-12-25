# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-25

### Added
- `verify-claims-rs` under `rust/`: std-only Rust port of `find`, `verify`, `patch`, `sections` and `addr` with zero external crates.
- Own SHA-256/MD5/SHA-1 hashing, JSON and SARIF reports, text output and exit codes `0`/`1`/`2` matching `verify_claims.py`.
- Differential tests (`rust/tests/differential.rs`) comparing Python and Rust output and exit codes on the same target and claims.
- Rust CI (`.github/workflows/rust.yml`) on Ubuntu and Windows, and a release workflow (`.github/workflows/release.yml`) for static Linux musl (`tar.gz`) and Windows `+crt-static` (`zip`) binaries with `SHA256SUMS.txt`.
- Measured Python vs Rust benchmark in `docs/img/benchmark-rust.svg` (median of 25 runs: `246.26 ms` vs `26.31 ms`, `18.29 MiB` vs `2.60 MiB`).
- `license = "MIT"` and `repository` metadata in `rust/Cargo.toml`; Turkish and English README sections for the Rust verifier.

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

## [1.1.0] - 2026-12-25

`rust/` altında saf `std` Rust doğrulayıcı `verify-claims-rs` eklendi: `find`, `verify`, `patch`, `sections`, `addr` komutları; kendi SHA-256/MD5/SHA-1 uygulaması; JSON/SARIF çıktısı; Python sürümüyle diferansiyel testler (`rust/tests/differential.rs`). Ubuntu/Windows Rust CI, Linux musl ve Windows `+crt-static` statik binary'leri + `SHA256SUMS.txt` üreten release workflow'u, ölçülmüş karşılaştırma görseli (`docs/img/benchmark-rust.svg`; 25 koşu medyanı: `246.26 ms` → `26.31 ms`, `18.29 MiB` → `2.60 MiB`) ve iki dilde Rust bölümü eklendi. `rust/Cargo.toml` sürümü `1.1.0`, lisans `MIT`.

## [1.0.0] - 2026-12-10

İlk açık sürüm: bayt doğrulama (`find`, `verify`, `patch`), bölüm tablosu ve VA çevirisi (`sections`, `addr`), `struct` ve sağlama toplamı iddiaları, JSON/SARIF raporu, çok araçlı kurulum betiği (`kur.py`), `AGENTS.md`, TR/EN README ve 23 test.
