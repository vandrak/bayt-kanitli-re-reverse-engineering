---
name: binary-re-zword
description: Byte-kanitli tersine muhendislik akisi (zword + security-audit koprusu): nvdriver, hxsj-t300-manager ve oppo-watch-free-open projelerinde dogrulanmis binary/protokol analizi.
---

# Byte-Kanitli Binary RE (`zword` Disiplini)

1. **Kapsam:** Yalniz kendi cihazin veya acik yetkili hedefler (`nvdriver`, `hxsj`, `oppo-watch`); yetkisiz hedefe uygulama.
2. **Byte Kaniti Zorunlulugu:** Her iddia (fonksiyon adresi, struct offset, HID paket byte'i, IOCTL kodu) ham hex/disassembly veya `zword` cikti kanitiyla eslenmeden dogru sayilmaz.
3. **Sira:** Binary/firmware karmasikligi -> `strings`/`objdump`/decompiler veya `zword` ile sembol+offset cikar -> kucuk hipotez testi -> dogrulanan protokol/offset'i `HANDOFF.md` + Beyin notuna isle.
4. **Guvenlik:** Sir, lisans anahtari veya kimlik bilgisi asla nota/koda yazilmaz (`***REDACTED***`).
