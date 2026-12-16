#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Çapraz uyumluluk, iki yönde: Python'un yazdığını bağımsız Rust uygulaması (otis-rs)
açar, Rust'ın yazdığını Python açar. Bir cihaz Python'u, diğeri Rust'ı kullanabilmeli.

  python capraz_test.py <otis-rs yolu>
"""
import os
import secrets
import subprocess
import sys
import tempfile

import otis as sk

sys.stdout.reconfigure(encoding="utf-8")      # Windows konsolunda da Türkçe çıktı

RS = os.path.abspath(sys.argv[1])
BURASI = os.path.dirname(os.path.abspath(__file__))
GUN = 86400 * sk.HZ
hatalar = []


def rust(*arg, parola=None, cwd=None):
    ortam = dict(os.environ, OTIS_LANG="en", **({"OTIS_PAROLA": parola} if parola else {}))
    return subprocess.run([RS, *arg], capture_output=True, env=ortam, cwd=cwd)


def dogru(ad, kosul, ayrinti=""):
    if not kosul:
        hatalar.append(f"{ad}{': ' + ayrinti if ayrinti else ''}")


def calisti(ad, sonuc):
    dogru(ad, sonuc.returncode == 0, sonuc.stderr.decode(errors="replace").strip())
    return sonuc.stdout.decode(errors="replace")


def parmak_izi(cikti):
    return [l.split(":", 1)[1].split("(")[0].strip() for l in cikti.splitlines() if "Fingerprint" in l][0]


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

    # ------------------------------------------------------------------
    # Ters yön: Rust yazar, Python açar (tam özellikli komut satırı)
    # ------------------------------------------------------------------
    for parola in (None, "ters yön parolası"):
        ek = ["--password"] if parola else []
        iz = parmak_izi(calisti("rust anahtar", rust("key", yol("r.key"), *ek, parola=parola)))
        a = sk.Anahtar.yukle(yol("r.key"), parola)
        dogru("rust anahtarının parmak izi", iz.replace(" ", "") == a.kimlik.hex())
        veriler = {f"r{n}": secrets.token_bytes(n) for n in (0, 1, 64, 65, 5000, sk.PARCA + 3)}
        for ad, veri in veriler.items():
            with open(yol(ad), "wb") as f:
                f.write(veri)
            calisti(f"rust kilitle {ad}", rust("lock", yol("r.key"), yol(ad), parola=parola))
            with open(yol(ad + ".otis"), "rb") as f:
                dogru(f"python açar: rust kutusu {ad} (parola={bool(parola)})", sk.ac(sk.Anahtar.yukle(yol("r.key"), parola), f.read()) == veri)
        with open(yol("r5000.otis"), "rb") as f:
            eski = f.read()
        calisti("rust döndür", rust("rotate", yol("r.key"), d, parola=parola))
        a = sk.Anahtar.yukle(yol("r.key"), parola)
        for ad, veri in veriler.items():
            with open(yol(ad + ".otis"), "rb") as f:
                dogru(f"python açar: rust'ın döndürdüğü {ad}", sk.ac(a, f.read()) == veri)
        try:
            sk.ac(a, eski)
            hatalar.append("rust döndürmesinden sonra eski kopya hâlâ açılıyor")
        except sk.OtisHatasi:
            pass
        # Python döndürür (40 yıl ileri), Rust açar
        sk.dondur(a, yol("r.key"), [yol(ad + ".otis") for ad in veriler], hedef=a.adim + 40 * 365 * GUN, parola=parola)
        for ad, veri in veriler.items():
            os.remove(yol(ad))
            calisti(f"rust açar: python'un döndürdüğü {ad}", rust("open", yol("r.key"), yol(ad + ".otis"), parola=parola))
            with open(yol(ad), "rb") as f:
                dogru(f"rust açtığı içerik {ad}", f.read() == veri)
            os.remove(yol(ad))
            os.remove(yol(ad + ".otis"))
        os.remove(yol("r.key"))

    # Yarıda kalan döndürme: Python günlüğü bırakır, Rust tamamlar
    a = sk.Anahtar.yeni()
    a.kaydet(yol("g.key"))
    veri = secrets.token_bytes(777)
    with open(yol("g.otis"), "wb") as f:
        f.write(sk.kilitle(a, veri))
    sk.dondur(a, yol("g.key"), [yol("g.otis")], hedef=a.adim + GUN, _kesinti=True)
    cikti = calisti("rust günlüğü tamamlar", rust("open", yol("g.key"), yol("g.otis"), "-o", yol("g.acik")))
    dogru("rust yarıda kalan döndürmeyi bildirir", "interrupted rotation was completed" in cikti, cikti)
    with open(yol("g.acik"), "rb") as f:
        dogru("günlükten sonra içerik", f.read() == veri)
    dogru("günlük silindi", not os.path.exists(yol("g.key") + ".gunluk"))
    dogru("anahtar ilerledi", sk.Anahtar.yukle(yol("g.key")).adim >= a.adim + GUN)

    # Kanal: Rust oluşturur; iki yönde, sırasız; tekrar reddedilir
    iz = parmak_izi(calisti("rust kanal", rust("channel", yol("RA.kanal"), yol("RB.kanal"))))
    dogru("python ve rust aynı kanal parmak izini görür", iz == parmak_izi(calisti("rust durum", rust("status", yol("RB.kanal")))))
    mesajlar = {f"m{i}": secrets.token_bytes(n) for i, n in enumerate((0, 7, 64, 2000))}
    for ad, veri in mesajlar.items():
        with open(yol(ad), "wb") as f:
            f.write(veri)
        calisti(f"rust gönder {ad}", rust("send", yol("RA.kanal"), yol(ad)))
    for ad in ("m3", "m0", "m2", "m1"):
        with open(yol(ad + ".msj"), "rb") as f:
            m = f.read()
        alinan = []
        sk.kanal_al(yol("RB.kanal"), m, alinan.append)
        dogru(f"python alır: rust mesajı {ad}", alinan == [mesajlar[ad]])
    with open(yol("geri"), "wb") as f:
        f.write(b"python'dan rust'a")
    with open(yol("geri.msj"), "wb") as f:
        f.write(sk.kanal_gonder(yol("RB.kanal"), b"python'dan rust'a"))
    calisti("rust alır: python mesajı", rust("receive", yol("RA.kanal"), yol("geri.msj"), "-o", yol("geri.acik")))
    with open(yol("geri.acik"), "rb") as f:
        dogru("rust'ın aldığı içerik", f.read() == b"python'dan rust'a")
    dogru("rust aynı mesajı ikinci kez açmaz", rust("receive", yol("RA.kanal"), yol("geri.msj"), "-o", yol("geri2")).returncode == 1)

    # Aynı kanalı aynı anda kullanan Python ve Rust işlemleri asla aynı yaprağı seçmez
    for i in range(16):
        with open(yol(f"es{i}"), "wb") as f:
            f.write(bytes([i]) * 10)
    surec = [subprocess.Popen([RS, "send", yol("RA.kanal"), yol(f"es{i}")], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                              env=dict(os.environ, OTIS_LANG="en")) for i in range(0, 16, 2)]
    py = subprocess.Popen([sys.executable, "-B", "-c", "import otis,sys\nfor i in range(1,16,2):\n  open(sys.argv[1]+f'/es{i}.msj','xb').write(otis.kanal_gonder(sys.argv[1]+'/RA.kanal', open(sys.argv[1]+f'/es{i}','rb').read()))", d],
                          cwd=BURASI, stderr=subprocess.PIPE)
    for p in surec + [py]:
        dogru("eş zamanlı gönderim", p.wait() == 0, p.stderr.read().decode(errors="replace"))
    konumlar = set()
    for i in range(16):
        with open(yol(f"es{i}.msj"), "rb") as f:
            m = f.read()
        konumlar.add(m[8:40])
        alinan = []
        sk.kanal_al(yol("RB.kanal"), m, alinan.append)
        dogru(f"eş zamanlı mesaj {i}", alinan == [bytes([i]) * 10])
    dogru("eş zamanlı gönderimde her mesaj ayrı yaprak kullandı", len(konumlar) == 16)

    # Gerçek OTP: Rust ped oluşturur; iki yönde; ikinci açma reddedilir
    iz = parmak_izi(calisti("rust ped", rust("pad", yol("RA.ped"), yol("RB.ped"), "--size", "65536")))
    dogru("rust ve python aynı ped parmak izini hesaplar", iz.replace(" ", "") == sk.ped_izi(yol("RB.ped")).hex())
    for n in (0, 1, 64, 1000):
        veri = secrets.token_bytes(n)
        with open(yol("o"), "wb") as f:
            f.write(veri)
        calisti(f"rust otp-kilitle {n}", rust("pad-lock", yol("RA.ped"), yol("o")))
        with open(yol("o.otp"), "rb") as f:
            m = f.read()
        alinan = []
        sk.otp_ac(yol("RB.ped"), m, alinan.append)
        dogru(f"python açar: rust otp {n}", alinan == [veri])
        os.remove(yol("o.otp"))
    with open(yol("p.otp"), "wb") as f:
        f.write(sk.otp_kilitle(yol("RB.ped"), b"python pedinden")[0])
    calisti("rust açar: python otp", rust("pad-open", yol("RA.ped"), yol("p.otp"), "-o", yol("p.acik")))
    with open(yol("p.acik"), "rb") as f:
        dogru("rust'ın açtığı otp", f.read() == b"python pedinden")
    dogru("rust otp'yi ikinci kez açmaz", rust("pad-open", yol("RA.ped"), yol("p.otp"), "-o", yol("p2")).returncode == 1)

    # Eşitlenen klasör uyarısı
    os.makedirs(yol("OneDrive"))
    uyari = rust("key", os.path.join(yol("OneDrive"), "u.key"))
    dogru("rust bulut klasörü uyarısı", b"WARNING" in uyari.stderr, uyari.stderr.decode(errors="replace"))

if hatalar:
    print("ÇAPRAZ TEST BAŞARISIZ:\n  " + "\n  ".join(hatalar))
    sys.exit(1)
print("Çapraz test geçti: Python'un yazdığını Rust, Rust'ın yazdığını Python birebir açtı.")
