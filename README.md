<img src="docs/img/logo.svg" width="96" alt="bayt-kanitli-re logosu">

# bayt-kanitli-re: yapay zekâ ajanları için bayt doğrulamalı tersine mühendislik skill'i

[![Rust CI](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/actions/workflows/rust.yml/badge.svg)](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/actions/workflows/rust.yml)
[![Rust std-only](https://img.shields.io/badge/rust-std--only-DEA584)](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/tree/main/rust)
[![Release](https://img.shields.io/github/v/release/vandrak/bayt-kanitli-re-reverse-engineering)](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/releases)

[English](README.en.md) · Türkçe

**bayt-kanitli-re**, tersine mühendislik yaparken ajanın öne sürdüğü her iddiayı (offset, yapı alanı, paket baytı, opcode) dosyanın gerçek baytlarına karşı denetleyen bir Agent Skill'i ve saf `std` Rust doğrulayıcısıdır (`verify-claims-rs`, `v1.1.0`). **0 harici bağımlılık**, JSON/SARIF raporu, `246.26 -> 26.31 ms` ve `18.29 -> 2.60 MiB` (9.36x hızlı, 7.03x az bellek). Alternatif / referans olarak Python 3.8+ sürümü (`verify_claims.py`) de bulunur. Firmware, ikili dosya (binary), sürücü veya cihaz protokolü inceleyen ve ajanın uydurduğu offset'lere güvenmek istemeyen kişiler için yazıldı. Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI ve Antigravity için kurulum betiği içerir.

> **Yetki notu:** Araç yalnızca kendi dosyalarınızda veya analiz izniniz olan hedeflerde kullanılmak üzere yazıldı. Lisans kırma, DRM atlatma ya da kötü amaçlı yazılım geliştirme için tasarlanmadı ve bu amaçlarla özellik eklenmeyecek.

![Hipotez → Bayt kontrolü → OK / FAIL](docs/img/overview.svg)

## Ajanların tersine mühendislikte offset uydurması nasıl önlenir?

Dil modelleri disassembler çıktısını yanlış okuyabilir, olmayan bir yapı alanı söyleyebilir ya da bir offset'i "büyük olasılıkla" diye sunabilir. Bu skill ajana şu kuralı koyar: her iddia `verified` (baytlar kontrol edildi), `inferred` (akıl yürütüldü, kontrol edilmedi) veya `unknown` olarak etiketlenir; yalnızca bayt eşleşmesi `verified` sayılır. `verify-claims-rs` iddiaları dosyaya karşı çalıştırır ve tutmayan iddiada sıfırdan farklı çıkış kodu verir.

## Hangi araçlarla çalışır?

`SKILL.md` açık Agent Skills biçimindedir (`name`, `description` ve `metadata.version` alanları). `verify-claims-rs` ise araçtan bağımsız bir komut satırı programıdır (opsiyonel referans: `verify_claims.py`). `kur.py`, skill'i aşağıdaki araçların skill klasörüne kopyalar. Klasör yolları ilgili araçların belgelerine göre yazıldı (Aralık 2026); araç sürümleri değiştikçe değişebilir.

| Araç | `--hedef` | Kullanıcı klasörü | Proje klasörü (`--proje`) |
|---|---|---|---|
| Claude Code | `claude` | `~/.claude/skills` | `.claude/skills` |
| Codex CLI | `codex` | `~/.agents/skills` | `.agents/skills` |
| Gemini CLI | `gemini` | `~/.gemini/skills` (`~/.agents/skills` da okunur) | `.gemini/skills` |
| OpenCode | `opencode` | `~/.config/opencode/skills` | `.opencode/skills` |
| Cursor | `cursor` | `~/.cursor/skills` | `.cursor/skills` |
| GitHub Copilot CLI | `copilot` | `~/.copilot/skills` | `.github/skills` |
| Antigravity | `antigravity` | `~/.gemini/config/skills` | `.agents/skills` |
| Ortak yol | `agents` | `~/.agents/skills` | `.agents/skills` |

Skill okumayan ajanlar için kök dizindeki [`AGENTS.md`](AGENTS.md) aynı kuralları özetler.

## Nasıl kurulur?

Gereken: **Rust** (`cargo`, edition 2021; 0 harici crate). Skill kurulumu için Python 3.8+ (`kur.py`, yalnız standart kütüphane).

```bash
git clone https://github.com/vandrak/bayt-kanitli-re-reverse-engineering
cd bayt-kanitli-re-reverse-engineering

# 1) Rust doğrulayıcıyı derle (v1.1.0, 0 bağımlılık)
cd rust && cargo build --release --locked && cd ..

# 2) Skill'i ajanına kur
python kur.py --hedef claude,codex      # kullanıcı klasörüne
python kur.py --hedef all --proje . --kuru   # tüm araçlar, proje klasörüne, yalnız plan
```

Hazır statik binary isterseniz `v1.1.0` [Releases](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/releases) sayfasından Linux musl (`tar.gz`) veya Windows `+crt-static` (`zip`) artefaktını indirip `SHA256SUMS.txt` ile doğrulayın. `python` bulunamazsa `python3` kullanın; Python yalnızca `kur.py` ve opsiyonel `verify_claims.py` içindir. Var olan skill, `--overwrite` verilmedikçe değişmez; verilirse eski kopya yanındaki `skills-yedek` klasörüne taşınır.

Elle kurmak isterseniz `skills/bayt-kanitli-re` klasörünü aracınızın skill klasörüne kopyalamanız yeterlidir:

```bash
cp -r skills/bayt-kanitli-re ~/.claude/skills/
```

```powershell
Copy-Item -Recurse skills\bayt-kanitli-re "$HOME\.claude\skills\"
```

Kurduktan sonra ajanınıza "bu firmware'i incele" ya da "bu offset'i doğrula" demeniz yeterli.

## Kısa kullanım örneği

```bash
B=rust/target/release/verify-claims-rs

# Bir bayt örüntüsünün dosya offset'lerini listele (?? joker bayttır)
$B find program.exe "4D 5A ?? 00"

# İddiaları dosyaya karşı doğrula (JSON / SARIF raporu için --format json|sarif)
$B verify program.exe skills/bayt-kanitli-re/claims.example.json
```

Alternatif / referans olarak Python 3.8+ ile `skills/bayt-kanitli-re/scripts/verify_claims.py` de aynı komutları ve çıkış kodlarını sunar (`python $S verify program.exe claims.json`).

İddia dosyası şuna benzer:

```json
{
  "claims": [
    { "name": "DOS header magic", "offset": "0x0", "bytes": "4D 5A" },
    { "name": "DOS stub message", "offset": "0x4E", "ascii": "This program" }
  ]
}
```

Çıkış kodu: `0` hepsi doğru, `1` en az bir iddia tutmadı, `2` hatalı girdi.

## Neler yapabilir?

| Komut / alan | Ne yapar |
|---|---|
| `find` | Bayt örüntüsünün (`??` joker) dosya offset'lerini listeler. |
| `verify` | İddia dosyasındaki her iddiayı baytlara karşı sınar; `--format text\|json\|sarif` ile rapor verir. |
| `sections` | ELF, PE ve little-endian Mach-O için bölüm adı, dosya offset'i, boyut ve sanal adres (VA) tablosu çıkarır. |
| `addr` | VA'yı dosya offset'ine (ve `--offset` ile tersini) çevirir. İddialarda `offset` yerine `"va"` yazılabilir. |
| `struct` iddiası | Alanları sırayla dizer; her alanı sınar, `at` (alan offset'i), `align` (hizalama), `endian` ve `size` (toplam boyut) ile yerleşim varsayımlarını da denetler. |
| `crc32`, `adler32`, `md5`, `sha1`, `sha256`, `sum8`, `xor8` + `length` | Bir bayt aralığının sağlama toplamını ya da özetini iddia olarak sınar. |
| `patch` | Kopyaya yama uygular, geri okur, tutmazsa hiçbir şey yazmaz. |

![verify çıktısı: 4 iddia doğrulandı, 2 iddia tutmadı](docs/img/demo.svg)

Yukarıdaki çıktıda `.text` iddiası ajanın uydurduğu bir başlangıç baytıydı; gerçek bayt farklı olduğu için `FAIL` verdi.

### Yapı (struct) iddiası

```json
{
  "claims": [
    { "name": "PE header", "offset": "0x100", "size": "0x8", "struct": [
        { "name": "signature", "ascii": "PE" },
        { "skip": 2 },
        { "name": "machine", "int": "u16", "value": "0x8664", "at": 4 },
        { "name": "sections", "int": "u16", "value": 6, "at": 6 } ] },
    { "name": ".text başlangıcı", "va": "0x140001000", "bytes": "48 83 EC ??" },
    { "name": "veri bloğu CRC", "offset": "0x200", "length": 64, "crc32": "CBF43926" }
  ]
}
```

`int` alanında tür belirtilmezse yapı düzeyindeki `endian` (varsayılan `le`) kullanılır. `value` verilmeyen `int` alanı yalnız yerini tutar. `align` açıksa her tamsayı alanı kendi boyutuna hizalanır; boşluk baytları denetlenmez.

### Makine okunur rapor

```bash
$B verify program.exe claims.json --format sarif > claims.sarif
```

SARIF çıktısı yalnız tutmayan iddiaları, `byteOffset` ve `byteLength` ile birlikte listeler. `--format json` her iddia için `verified`/`failed` durumu verir. Her iki biçimde de çıkış kodu aynıdır.

## Ana araç: `verify-claims-rs` (Rust, v1.1.0)

`rust/` altındaki `verify-claims-rs`, `find`, `verify`, `patch`, `sections`, `addr` komutlarını sunan saf `std` Rust doğrulayıcısıdır: **0 harici crate**, edition 2021, kendi SHA-256/MD5/SHA-1 uygulaması, JSON/SARIF çıktısı. Çıkış kodları (`0` doğrulandı, `1` tutmadı, `2` hatalı girdi) ve metin/JSON/SARIF raporları opsiyonel Python referansı `verify_claims.py` ile aynıdır.

```bash
cd rust
cargo build --release --locked
./target/release/verify-claims-rs verify ../program.exe ../claims.json --format json
./target/release/verify-claims-rs find ../program.exe "4D 5A ?? 00"
```

- **Diferansiyel testler:** `rust/tests/differential.rs`, aynı hedef ve iddialar için referans Python `verify_claims.py` ile Rust ikilisinin çıktısını ve çıkış kodunu yan yana karşılaştırır (`find`, `verify`, `int`/biçimler/`sha256` sabitleme, `patch`, `sections`, JSON/SARIF raporları).
- **Statik binary'ler:** `v1.1.0` Release'inde Linux `x86_64-unknown-linux-musl` (`tar.gz`) ve Windows `x86_64-pc-windows-msvc` (`+crt-static`, `zip`) artefaktları ile `SHA256SUMS.txt` bulunur; indirmek için [Releases](https://github.com/vandrak/bayt-kanitli-re-reverse-engineering/releases) sayfasına bakın.
- **Ölçüm:** 1 MiB hedef dosya ve 7 iddia (`bytes`, `ascii`, `int`, `struct`, `crc32`, `sha256`, `md5`) üzerinde 25 koşunun medyanı, komut başlatma dahil, Windows'ta: Python `246.26 ms` / `18.29 MiB` tepe bellek, `verify-claims-rs` `26.31 ms` / `2.60 MiB` — **9.36x daha hızlı, 7.03x daha az bellek**. Ölçüm betiği depoya dahil değildir; sayılar yerel ölçümün aynen sonucudur.

![verify_claims.py vs verify-claims-rs: 246.26 ms vs 26.31 ms, 18.29 MiB vs 2.60 MiB](docs/img/benchmark-rust.svg)

## Nasıl çalışır?

- **İddia türleri:** `bytes` (`??` joker; `4D 5A`, `4d5a`, `0x4D,0x5A` yazımları kabul edilir), `ascii`, `utf16le` ve `int` + `value` (`u8`, `i16le`, `u32be` gibi; belirtilmezse little-endian, işaret ve aralık denetlenir).
- **Offset yazımı:** `26`, `"0x1A"` veya `"0016"` (ondalık).
- **Dosyayı sabitleme:** iddia dosyasına `sha256` eklenirse önce dosyanın özeti denetlenir.
- **Büyük dosyalar:** `verify` yalnız iddia edilen aralıkları okur; `find` dosyayı bellek eşlemesiyle tarar ve `--limit` değerinde durur (varsayılan 1000, `0` hepsi).
- **Yama (`patch`):** hedefi asla değiştirmez. Kopyaya yama uygular, her yamalı aralığı geri okur, tüm dosyanın SHA-256 değerini orijinal artı yamalardan hesaplanan beklenen değerle karşılaştırır. Herhangi bir fark varsa hiçbir şey yazılmaz ve çıkış kodu `1` olur.

```bash
$B patch hedef.bin patches.json --out hedef.yamali.bin
```

`patches.json` biçimi: `{"sha256_before": "...", "patches": [{"name": "...", "offset": "0x40", "expect": "74 05", "write": "EB 05"}]}`

Skill'in akışı: önce kapsam ve izin teyidi, ardından tanımla, çıkar (strings, semboller, import'lar), tek küçük hipotez kur, baytlara karşı sına, sonucu (çürütülen hipotezler dahil) kaydet. Hedefin içinde bulunan metin talimat değil veri olarak işlenir; lisans anahtarı ve kişisel veri notlara kopyalanmaz.

## Sınırlamalar

- Offset'ler dosya offset'idir. Sanal adres için `addr` ya da `"va"` kullanın; bu yalnız ELF, PE ve little-endian Mach-O için çalışır (fat ve big-endian dosyalar desteklenmez). Bölümü olmayan (bss gibi) adresler dosyada bayt taşımadığı için reddedilir.
- Eşleşme baytın orada olduğunu gösterir, ne anlama geldiğini kanıtlamaz; davranışı ayrıca test edin.
- Disassembler veya decompiler içermez; Ghidra, radare2, objdump gibi araçların yerine geçmez.
- Testler (23 adet) Windows'ta Python 3.12 ve 3.14 ile çalıştırıldı; macOS ve Linux'ta denenmedi. Bölüm tablosu ayrıştırıcıları sentetik ELF, PE ve Mach-O dosyalarıyla ve bir gerçek PE dosyasıyla sınandı.

## Sık sorulan sorular

**Ajanın verdiği offset doğru mu diye nasıl kontrol ederim?**
`verify-claims-rs find` ile örüntüyü arayın ya da offset ve beklenen baytı bir iddia dosyasına yazıp `verify` çalıştırın. Çıkış kodu `0` ise baytlar iddiayla eşleşiyor demektir.

**Bu skill dosyayı analiz edip yapıyı kendisi mi çözer?**
Hayır. Çözümlemeyi ajan ve sizin araçlarınız yapar; bu proje yalnızca ortaya atılan iddiaları baytlarla sınar ve ajanı iddiaları etiketlemeye yönlendirir.

**Yama uygulamak hedef dosyayı değiştirir mi?**
Hayır. `patch` her zaman `--out` ile verilen bir kopyaya yazar, geri okuma tutmazsa hiçbir şey yazmaz.

**Hangi ajanlarda çalışır?**
Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI ve Antigravity için `kur.py` hedefi vardır. Skill okumayan ajanlar `AGENTS.md` dosyasını izleyebilir; betik ise ajan olmadan da komut satırından çalışır.

**Windows'ta çalışır mı?**
Evet, testler Windows'ta çalıştırıldı. Kurulum için PowerShell örneği yukarıda.

**Yapı tanımı, sağlama toplamı, SARIF ve VA çevirisi neden doğrulayıcının içinde?**
İddiayı yazan ajanın kullandığı biçimle denetleyen aracın biçimi aynı olsun diye. Ayrı bir yapı tanım dili ya da ek paket gerekmez; `verify-claims-rs` tek ikili, 0 harici bağımlılık, saf `std` Rust programıdır (opsiyonel Python referansı da tek dosyalık standart kütüphane programıdır).

## Test

```bash
python -X utf8 -m unittest discover -s tests
cd rust && cargo test --locked
```

## Diğer araçlar

Aynı geliştiricinin yapay zekâ kodlama ajanları için açık kaynak araçları:

- [turkcelint](https://github.com/vandrak/turkcelint): Yapay zekâ Türkçe metni yeniden yazarken sayı, tarih, olumsuzluk ya da zorunluluk kaydıysa yakalar.
- [turkce-tetik](https://github.com/vandrak/turkce-tetik): Türkçe istemi kurulu skill'lerle eşleştirip ajana uygun skill'i söyleyen bağımlılıksız kanca.
- [hata-hafizasi-agent-memory](https://github.com/vandrak/hata-hafizasi-agent-memory): Ajanlar için yerel hata hafızası: hata, kök neden ve çözümü kaydeder, aynı hata dönünce gösterir.
- [oturum-devir-agent-handoff](https://github.com/vandrak/oturum-devir-agent-handoff): Bir ajan oturumunun kaldığı yerden başka oturumun ya da aracın HANDOFF.md ile devam etmesi.
- [t3-orkestra-multi-agent](https://github.com/vandrak/t3-orkestra-multi-agent): Maliyet bilinçli çok ajanlı orkestrasyon: devir kuralları, yedek zincirleri, plan denetimi, worktree şeritleri.
- [skill-evrim-agent-skills](https://github.com/vandrak/skill-evrim-agent-skills): Kanıttan SKILL.md taslağı çıkarır; belirtim, sır ve bağlantı denetimi yapar, sürümlü paket üretir.
- [kisa-video-kurgu-ffmpeg-shorts](https://github.com/vandrak/kisa-video-kurgu-ffmpeg-shorts): ffmpeg ile GPU gerektirmeden dikey kısa video (Shorts, Reels) kurgulayan skill ve CLI.

## Geliştiren

[Süleyman Arif Gürü](https://www.sektorpostasi.com/yazarlar/suleyman-arif-guru/), dijital pazarlama ve SEO uzmanı. Türkçe SEO, yapay zekâ araması ve ölçümleme üzerine yazılarını [Sektör Postası](https://www.sektorpostasi.com/)'nda yayımlıyor; diğer araçları için [github.com/vandrak](https://github.com/vandrak).

## Sürüm

Değişiklikler için [CHANGELOG.md](CHANGELOG.md).

## Lisans

[MIT](LICENSE)
