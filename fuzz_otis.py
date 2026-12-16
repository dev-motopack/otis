#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fuzz testi: OTIS'e bozuk ve rastgele girdilerle saldırır.

  python fuzz_otis.py [deneme sayısı] [otis-dogrula yolu (isteğe bağlı)]

Her denemede geçerli bir kutu, kanal mesajı, OTP mesajı ya da anahtar dosyası
rastgele bozulur (bit çevirme, bayt değiştirme, kırpma, ekleme, başka bir
girdiden parça aktarma, başlık alanlarını uç değerlere çekme, tamamen rastgele
bayt). Kabul edilen sonuçlar yalnızca şunlardır:
  - düzgün bir ret (OtisHatasi), ya da
  - bozma bir şey değiştirmediyse, birebir özgün içerik.
Başka her türlü hata ya da yanlış içerik bir bulgudur. Rust yolu verilirse,
bozulmuş girdilerin bir kısmı bağımsız uygulamaya da verilir; o da yalnızca
"açtı" (0) ya da "reddetti" (1) diyebilir, asla çökmemelidir.
"""
import os
import random
import secrets
import subprocess
import sys
import tempfile
import traceback

import otis as sk


def boz(r, b, havuz):
    b = bytearray(b)
    secim = r.randrange(7)
    if secim == 0 and b:
        for _ in range(r.randint(1, 8)):
            i = r.randrange(len(b))
            b[i] ^= 1 << r.randrange(8)
    elif secim == 1 and b:
        for _ in range(r.randint(1, 4)):
            b[r.randrange(len(b))] = r.randrange(256)
    elif secim == 2:
        b = b[:r.randrange(len(b) + 1)]
    elif secim == 3:
        b += secrets.token_bytes(r.randint(1, 200))
    elif secim == 4 and b:
        kaynak = r.choice(havuz)
        i, j = sorted(r.randrange(len(b) + 1) for _ in range(2))
        k = r.randrange(len(kaynak) + 1)
        b[i:j] = kaynak[k:k + (j - i)]
    elif secim == 5 and b:
        i = r.randrange(min(len(b), 320))
        b[i:i + r.randint(1, 32)] = bytes([r.choice((0, 255))]) * r.randint(1, 32)
    else:
        b = bytearray(b[:8] if r.random() < 0.5 else b"") + secrets.token_bytes(r.randint(0, 600))
    return bytes(b)


def calistir(deneme, rs=None):
    tohum = secrets.randbits(32)
    r = random.Random(tohum)
    bulgular, sayac = [], {"ret": 0, "acildi": 0, "rust": 0}

    def bulgu(hedef, girdi, ayrinti):
        bulgular.append(f"[{hedef}] tohum={tohum} girdi={girdi[:80].hex()}… {ayrinti}")

    with tempfile.TemporaryDirectory() as d:
        yol = lambda ad: os.path.join(d, ad)

        # Hedefler ve geçerli örnekleri
        a = sk.Anahtar.yeni()
        a.kaydet(yol("k.key"))
        kutular = {}
        for n in (0, 1, 70, 500):
            v = secrets.token_bytes(n)
            kutular[sk.kilitle(a, v)] = v
        ka, kb = sk.Kanal.cift()
        kb.kaydet(yol("B.kanal"))
        mesajlar = {}
        for n in (0, 3, 100):
            v = secrets.token_bytes(n)
            mesajlar[ka.gonder(v)] = v
        sk.ped_olustur(yol("A.ped"), yol("B.ped"), 8192)
        with open(yol("B.ped"), "rb") as f:
            b_ped = f.read()
        otplar = {}
        for n in (0, 2, 90):
            v = secrets.token_bytes(n)
            otplar[sk.otp_kilitle(yol("A.ped"), v)[0]] = v
        with open(yol("k.key"), "rb") as f:
            anahtar_dosyasi = f.read()
        havuz = list(kutular) + list(mesajlar) + list(otplar) + [anahtar_dosyasi]

        def kutu_hedefi(m):
            return sk.ac(a, m)

        def mesaj_hedefi(m):
            kopya = sk.Kanal(kb._sira, kb.yon, list(kb._gonder), list(kb._al))
            return kopya.al(m)

        def otp_hedefi(m):
            with open(yol("B.ped"), "wb") as f:
                f.write(b_ped)                     # her deneme temiz pedle başlar
            cikti = []
            sk.otp_ac(yol("B.ped"), m, cikti.append)
            return cikti[0]

        def anahtar_hedefi(m):
            with open(yol("bozuk.key"), "wb") as f:
                f.write(m)
            sk.Anahtar.yukle(yol("bozuk.key"))
            return None

        hedefler = [("kutu", kutu_hedefi, kutular, "kutu", "k.key"),
                    ("mesaj", mesaj_hedefi, mesajlar, "mesaj", "B.kanal"),
                    ("otp", otp_hedefi, otplar, "otp", "B.ped"),
                    ("anahtar", anahtar_hedefi, {anahtar_dosyasi: None}, None, None)]

        for i in range(deneme):
            ad, fonksiyon, ornekler, rs_komut, rs_durum = hedefler[i % len(hedefler)]
            ozgun = r.choice(list(ornekler))
            girdi = boz(r, ozgun, havuz)
            beklenen = ornekler.get(girdi)
            try:
                sonuc = fonksiyon(girdi)
                if ad == "anahtar":
                    sayac["acildi"] += 1
                    if girdi != ozgun:
                        try:
                            if sk.Anahtar.yukle(yol("bozuk.key")).kimlik != a.kimlik:
                                bulgu(ad, girdi, "bozuk anahtar dosyası başka bir anahtar olarak yüklendi")
                        except sk.OtisHatasi:
                            pass
                elif girdi not in ornekler:
                    bulgu(ad, girdi, "bozulmuş girdi kabul edildi")
                elif sonuc != beklenen:
                    bulgu(ad, girdi, "yanlış içerik döndü")
                else:
                    sayac["acildi"] += 1
            except sk.OtisHatasi:
                sayac["ret"] += 1
            except Exception:
                bulgu(ad, girdi, "beklenmeyen hata:\n" + traceback.format_exc())

            if rs and rs_komut and i % 25 == 0:
                if rs_komut == "otp":
                    with open(yol("B.ped"), "wb") as f:
                        f.write(b_ped)
                with open(yol("girdi"), "wb") as f:
                    f.write(girdi)
                c = subprocess.run([rs, rs_komut, yol(rs_durum), yol("girdi")], capture_output=True)
                sayac["rust"] += 1
                if c.returncode not in (0, 1):
                    bulgu("rust-" + ad, girdi, f"çıkış kodu {c.returncode}: {c.stderr.decode()[-300:]}")
                elif c.returncode == 0 and (girdi not in ornekler or c.stdout != ornekler[girdi]):
                    bulgu("rust-" + ad, girdi, "bozulmuş girdi kabul edildi ya da içerik yanlış")
    return tohum, sayac, bulgular


if __name__ == "__main__":
    deneme = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    rs = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else None
    tohum, sayac, bulgular = calistir(deneme, rs)
    print(f"tohum {tohum}: {deneme} deneme, {sayac['ret']} düzgün ret, "
          f"{sayac['acildi']} değişmemiş girdi açıldı, {sayac['rust']} girdi Rust'a da verildi.")
    if bulgular:
        print(f"{len(bulgular)} BULGU:")
        for b in bulgular[:20]:
            print("  " + b)
        sys.exit(1)
    print("Bulgu yok.")
