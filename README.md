<img src="docs/img/logo.svg" width="96" alt="bayt-kanitli-re logosu">

# bayt-kanitli-re: yapay zekâ ajanları için bayt doğrulamalı tersine mühendislik skill'i

[English](README.en.md) · Türkçe

**bayt-kanitli-re**, tersine mühendislik yaparken ajanın öne sürdüğü her iddiayı (offset, yapı alanı, paket baytı, opcode) dosyanın gerçek baytlarına karşı denetleyen bir Agent Skill'i ve Python komut satırı aracıdır (`verify_claims.py`). Firmware, ikili dosya (binary), sürücü veya cihaz protokolü inceleyen ve ajanın uydurduğu offset'lere güvenmek istemeyen kişiler için yazıldı. Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI ve Antigravity için kurulum betiği içerir. Yalnızca sahibi olduğunuz veya analiz izniniz olan hedeflerde kullanın.

![Hipotez → Bayt kontrolü → OK / FAIL](docs/img/overview.svg)

## Ajanların tersine mühendislikte offset uydurması nasıl önlenir?

Dil modelleri disassembler çıktısını yanlış okuyabilir, olmayan bir yapı alanı söyleyebilir ya da bir offset'i "büyük olasılıkla" diye sunabilir. Bu skill ajana şu kuralı koyar: her iddia `verified` (baytlar kontrol edildi), `inferred` (akıl yürütüldü, kontrol edilmedi) veya `unknown` olarak etiketlenir; yalnızca bayt eşleşmesi `verified` sayılır. `verify_claims.py` iddiaları dosyaya karşı çalıştırır ve tutmayan iddiada sıfırdan farklı çıkış kodu verir.

## Hangi araçlarla çalışır?

`SKILL.md` açık Agent Skills biçimindedir (yalnız `name` ve `description` alanları). Betik ise araçtan bağımsız bir komut satırı programıdır. `kur.py`, skill'i aşağıdaki araçların skill klasörüne kopyalar. Klasör yolları ilgili araçların belgelerine göre yazıldı (Aralık 2026); araç sürümleri değiştikçe değişebilir.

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

Gereken: Python 3.8 veya üstü (yalnız standart kütüphane, ek paket yok).

```bash
git clone https://github.com/vandrak/bayt-kanitli-re-reverse-engineering
cd bayt-kanitli-re-reverse-engineering
python kur.py --hedef claude,codex      # kullanıcı klasörüne
python kur.py --hedef all --proje . --kuru   # tüm araçlar, proje klasörüne, yalnız plan
```

`python` bulunamazsa `python3` kullanın. Var olan skill, `--overwrite` verilmedikçe değişmez; verilirse eski kopya yanındaki `skills-yedek` klasörüne taşınır.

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
S=skills/bayt-kanitli-re/scripts/verify_claims.py

# Bir bayt örüntüsünün dosya offset'lerini listele (?? joker bayttır)
python $S find program.exe "4D 5A ?? 00"

# İddiaları dosyaya karşı doğrula
python $S verify program.exe skills/bayt-kanitli-re/claims.example.json
```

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

## Nasıl çalışır?

- **İddia türleri:** `bytes` (`??` joker; `4D 5A`, `4d5a`, `0x4D,0x5A` yazımları kabul edilir), `ascii`, `utf16le` ve `int` + `value` (`u8`, `i16le`, `u32be` gibi; belirtilmezse little-endian, işaret ve aralık denetlenir).
- **Offset yazımı:** `26`, `"0x1A"` veya `"0016"` (ondalık).
- **Dosyayı sabitleme:** iddia dosyasına `sha256` eklenirse önce dosyanın özeti denetlenir.
- **Büyük dosyalar:** `verify` yalnız iddia edilen aralıkları okur; `find` dosyayı bellek eşlemesiyle tarar ve `--limit` değerinde durur (varsayılan 1000, `0` hepsi).
- **Yama (`patch`):** hedefi asla değiştirmez. Kopyaya yama uygular, her yamalı aralığı geri okur, tüm dosyanın SHA-256 değerini orijinal artı yamalardan hesaplanan beklenen değerle karşılaştırır. Herhangi bir fark varsa hiçbir şey yazılmaz ve çıkış kodu `1` olur.

```bash
python $S patch hedef.bin patches.json --out hedef.yamali.bin
```

`patches.json` biçimi: `{"sha256_before": "...", "patches": [{"name": "...", "offset": "0x40", "expect": "74 05", "write": "EB 05"}]}`

Skill'in akışı: önce kapsam ve izin teyidi, ardından tanımla, çıkar (strings, semboller, import'lar), tek küçük hipotez kur, baytlara karşı sına, sonucu (çürütülen hipotezler dahil) kaydet. Hedefin içinde bulunan metin talimat değil veri olarak işlenir; lisans anahtarı ve kişisel veri notlara kopyalanmaz.

## Sınırlamalar

- Offset'ler dosya offset'idir, sanal adres değildir; önce bölüm tablosuyla dönüştürün.
- Eşleşme baytın orada olduğunu gösterir, ne anlama geldiğini kanıtlamaz; davranışı ayrıca test edin.
- Disassembler veya decompiler içermez; Ghidra, radare2, objdump gibi araçların yerine geçmez.
- Aracın kendi testleri Windows'ta Python 3.14 ile çalıştırıldı; macOS ve Linux'ta denenmedi.

## Sık sorulan sorular

**Ajanın verdiği offset doğru mu diye nasıl kontrol ederim?**
`verify_claims.py find` ile örüntüyü arayın ya da offset ve beklenen baytı bir iddia dosyasına yazıp `verify` çalıştırın. Çıkış kodu `0` ise baytlar iddiayla eşleşiyor demektir.

**Bu skill dosyayı analiz edip yapıyı kendisi mi çözer?**
Hayır. Çözümlemeyi ajan ve sizin araçlarınız yapar; bu proje yalnızca ortaya atılan iddiaları baytlarla sınar ve ajanı iddiaları etiketlemeye yönlendirir.

**Yama uygulamak hedef dosyayı değiştirir mi?**
Hayır. `patch` her zaman `--out` ile verilen bir kopyaya yazar, geri okuma tutmazsa hiçbir şey yazmaz.

**Hangi ajanlarda çalışır?**
Claude Code, Codex CLI, Gemini CLI, OpenCode, Cursor, GitHub Copilot CLI ve Antigravity için `kur.py` hedefi vardır. Skill okumayan ajanlar `AGENTS.md` dosyasını izleyebilir; betik ise ajan olmadan da komut satırından çalışır.

**Windows'ta çalışır mı?**
Evet, testler Windows'ta çalıştırıldı. Kurulum için PowerShell örneği yukarıda.

## Test

```bash
python -X utf8 -m unittest discover -s tests
```

## Lisans

[MIT](LICENSE)
