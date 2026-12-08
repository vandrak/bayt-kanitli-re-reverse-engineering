<img src="docs/img/logo.svg" width="96" alt="bayt-kanitli-re logo">

# bayt-kanitli-re

**Tersine mühendislik iddialarını dosyanın baytlarıyla doğrulatan skill ve Python CLI.**

[English](README.en.md)

Ajanlar offset ve yapı alanı uydurabilir. Bu skill her iddiayı `verified`, `inferred` veya `unknown` diye etiketletir. `verify_claims.py` iddiaları dosyaya karşı çalıştırır. Yalnız sahibi olduğunuz veya izinli hedeflerde kullanın.

![Hipotez → Bayt kontrolü → OK / FAIL](docs/img/overview.svg)

## Kurulum

`skills/bayt-kanitli-re` klasörünü aracınızın skill klasörüne kopyalayın:

```bash
git clone https://github.com/vandrak/bayt-kanitli-re
mkdir -p ~/.claude/skills ~/.agents/skills
cp -r bayt-kanitli-re/skills/bayt-kanitli-re ~/.claude/skills/    # Claude Code
cp -r bayt-kanitli-re/skills/bayt-kanitli-re ~/.agents/skills/    # ~/.agents/skills okuyan araçlar (ör. Codex)
```

Windows PowerShell:

```powershell
git clone https://github.com/vandrak/bayt-kanitli-re
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse bayt-kanitli-re\skills\bayt-kanitli-re "$HOME\.claude\skills\"
```

Sonra "bu firmware'i incele" veya "bu offset'i doğrula" deyin.

Gereken: Python 3.8+ (yalnız standart kütüphane).

## Komut satırı

```bash
S=skills/bayt-kanitli-re/scripts/verify_claims.py
python $S find program.exe "4D 5A ?? 00"
python $S verify program.exe skills/bayt-kanitli-re/claims.example.json
```

İddia türleri: `bytes` (`??` joker), `ascii`, `utf16le`. İsteğe bağlı `sha256` dosyayı sabitler. Çıkış kodu: `0` hepsi doğru, `1` tutmayan var, `2` hatalı girdi.

## Sınırlar

- Offsetler dosya offsetidir, sanal adres değildir.
- Eşleşme baytın orada olduğunu gösterir, anlamını kanıtlamaz.
- Disassembler veya decompiler içermez.
- Dosyanın tamamını belleğe okur.

## Test

```bash
python -m unittest discover -s tests
```

Windows üzerinde Python 3.14 ile çalıştırıldı. macOS ve Linux'ta denenmedi; `python` yoksa `python3` kullanın.

## Lisans

MIT
