#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Çapraz uyumluluk: Python kilitler, bağımsız Rust uygulaması (otis-dogrula) açar.

  python capraz_test.py <otis-dogrula yolu>
"""
import os
import secrets
import subprocess
import sys
import tempfile

import otis as sk

RS = os.path.abspath(sys.argv[1])
BURASI = os.path.dirname(os.path.abspath(__file__))
GUN = 86400 * sk.HZ
hatalar = []


def rust(*arg, parola=None):
    ortam = dict(os.environ, **({"OTIS_PAROLA": parola} if parola else {}))
    return subprocess.run([RS, *arg], capture_output=True, env=ortam)


def bekle(ad, sonuc, beklenen):
    if sonuc.returncode != 0 or sonuc.stdout != beklenen:
        hatalar.append(f"{ad}: {sonuc.stderr.decode().strip() or 'içerik farklı'}")


def reddetmeli(ad, sonuc):
    if sonuc.returncode != 1:       # 1 = düzgün red; başka kod (ör. 101 = panik) hata sayılır
        hatalar.append(f"{ad}: reddetmedi (çıkış {sonuc.returncode})")


with tempfile.TemporaryDirectory() as d:
    yol = lambda ad: os.path.join(d, ad)

    bekle("test vektörleri", rust("vektor", os.path.join(BURASI, "test_vektorleri.json")), b"vektorler tutuyor\n")

    # Kasa: parolasız ve parolalı; döndürmeden önce ve sonra
    for parola in (None, "çapraz parola"):
        a = sk.Anahtar.yeni()
        a.kaydet(yol("k.key"), parola)
        veriler = {f"{n}.otis": secrets.token_bytes(n) for n in (0, 1, 63, 64, 65, 1000, sk.PARCA + 3)}
        for ad, veri in veriler.items():
            with open(yol(ad), "wb") as f:
                f.write(sk.kilitle(a, veri))
            bekle(f"kutu {ad} (parola={bool(parola)})", rust("kutu", yol("k.key"), yol(ad), parola=parola), veri)
        sk.dondur(a, yol("k.key"), [yol(ad) for ad in veriler], hedef=40 * 365 * GUN, parola=parola)
        for ad, veri in veriler.items():
            bekle(f"döndürülmüş kutu {ad}", rust("kutu", yol("k.key"), yol(ad), parola=parola), veri)
        with open(yol("1000.otis"), "r+b") as f:
            f.seek(400)
            b = f.read(1)
            f.seek(400)
            f.write(bytes([b[0] ^ 1]))
        reddetmeli("kurcalanmış kutu", rust("kutu", yol("k.key"), yol("1000.otis"), parola=parola))
        for ad in veriler:
            os.remove(yol(ad))
        os.remove(yol("k.key"))

    # Mesaj kipi: A gönderir, B'nin dosyasıyla Rust açar (sırasız)
    a, b = sk.Kanal.cift()
    mesajlar = [secrets.token_bytes(n) for n in (0, 5, 64, 300)]
    sifreli = [a.gonder(m) for m in mesajlar]
    b.kaydet(yol("B.kanal"))
    for i in (3, 0, 2, 1):
        with open(yol("m.msj"), "wb") as f:
            f.write(sifreli[i])
        bekle(f"kanal mesajı {i}", rust("mesaj", yol("B.kanal"), yol("m.msj")), mesajlar[i])
    a.kaydet(yol("A.kanal"))
    reddetmeli("kendi mesajını açma", rust("mesaj", yol("A.kanal"), yol("m.msj")))

    # Gerçek OTP kipi
    sk.ped_olustur(yol("A.ped"), yol("B.ped"), 1 << 16)
    for n in (0, 1, 64, 65, 1000):
        veri = secrets.token_bytes(n)
        with open(yol("m.otp"), "wb") as f:
            f.write(sk.otp_kilitle(yol("A.ped"), veri)[0])
        bekle(f"otp {n} bayt", rust("otp", yol("B.ped"), yol("m.otp")), veri)
    reddetmeli("otp: gönderen kendi pediyle", rust("otp", yol("A.ped"), yol("m.otp")))

if hatalar:
    print("ÇAPRAZ TEST BAŞARISIZ:\n  " + "\n  ".join(hatalar))
    sys.exit(1)
print("Çapraz test geçti: Python'un kilitlediği her şeyi bağımsız Rust uygulaması birebir açtı.")
