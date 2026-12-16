#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OTIS testleri.  Çalıştır:  python test_otis.py"""
import contextlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import threading
import time
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import otis as sk

VEKTORLER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_vektorleri.json")
GUN = 86400 * sk.HZ
YIL = 365 * GUN


class GizliPermutasyon(unittest.TestCase):
    def setUp(self):
        self.a = sk.Anahtar.yeni()

    def test_geri_donusum_ve_tekrar_yok(self):
        konumlar = [self.a.konum(i) for i in range(2 * sk.HZ)]      # 2 saniye
        self.assertEqual(len(set(konumlar)), len(konumlar))
        for i in [0, 1, 12345, YIL * 40, (1 << 128) - 1]:
            self.assertEqual(self.a._perm.adim(self.a.konum(i)), i)

    def test_sirasiz_atlar_ve_sir_olmadan_ongorulemez(self):
        k = [self.a.konum(i) for i in range(1000)]
        geri = sum(k[i] < k[i - 1] for i in range(1, 1000))
        self.assertTrue(400 < geri < 600, geri)                      # ~yarı yarıya
        baska = sk.Anahtar.yeni()
        self.assertNotEqual(k[:10], [baska.konum(i) for i in range(10)])


class IleriGizlilik(unittest.TestCase):
    def test_ilerleyince_gecmis_silinir_gelecek_ayni_kalir(self):
        a = sk.Anahtar.yeni()
        eski = {i: a._yaprak_bul(i) for i in [0, 5, GUN]}
        gelecek = {i: a._yaprak_bul(i) for i in [GUN + 1, YIL * 40, (1 << 128) - 1]}
        a.ilerle(GUN)
        self.assertEqual(a._yaprak_bul(GUN), eski[GUN])
        for i, y in gelecek.items():
            self.assertEqual(a._yaprak_bul(i), y)
        for i in [0, 5, GUN - 1]:
            with self.assertRaises(sk.OtisHatasi):
                a.deger(i)
        # saklanan her düğüm yalnızca GUN'den sonrasını kapsar
        for s, o, _ in a._ortu:
            self.assertGreater(o << (sk.DERINLIK - s), GUN)
        self.assertLessEqual(len(a._ortu), sk.DERINLIK)
        self.assertNotIn(eski[0].hex(), json.dumps(a._gizli()))
        self.assertNotIn(eski[5].hex(), json.dumps(a._gizli()))


class Kasa(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.yol = os.path.join(self.d, "A.key")
        self.a = sk.Anahtar.yeni()
        self.a.kaydet(self.yol, yeni_dosya=True)

    def tearDown(self):
        shutil.rmtree(self.d)

    def _kutu(self, ad, veri, adim=0):
        y = os.path.join(self.d, ad)
        with open(y, "wb") as f:
            f.write(sk.kilitle(self.a, veri, adim))
        return y

    def _oku(self, a, y):
        with open(y, "rb") as f:
            return sk.ac(a, f.read())

    def test_ac_kapa_tum_boylar(self):
        for n in [0, 1, 63, 64, 65, sk.PARCA + 3]:
            v = secrets.token_bytes(n)
            self.assertEqual(sk.ac(self.a, sk.kilitle(self.a, v)), v)

    def test_dondurme_kapagi_tasir_govdeye_dokunmaz_eski_kopya_olur(self):
        y = self._kutu("1.otis", b"gizli" * 1000)
        with open(y, "rb") as f:
            eski = f.read()
        tasinan, atlanan = sk.dondur(self.a, self.yol, [y], hedef=GUN)
        self.assertEqual((tasinan, atlanan), (1, []))
        with open(y, "rb") as f:
            yeni = f.read()
        self.assertEqual(yeni[sk.BASLIK:], eski[sk.BASLIK:])            # gövde aynı
        self.assertNotEqual(yeni[:sk.BASLIK], eski[:sk.BASLIK])         # kapak döndü
        b = sk.Anahtar.yukle(self.yol)                                  # diskten, ilerlemiş
        self.assertEqual(b.adim, GUN)
        self.assertEqual(self._oku(b, y), b"gizli" * 1000)
        with self.assertRaises(sk.OtisHatasi):                         # çalınmış eski kopya
            sk.ac(b, eski)

    def test_iki_cihaz_ortak_kasa_ve_40_yil(self):
        b_yol = os.path.join(self.d, "B.key")
        shutil.copyfile(self.yol, b_yol)
        y = self._kutu("ortak.otis", b"iki cihaz")
        sk.dondur(self.a, self.yol, [y], hedef=GUN)                     # A döndürür
        b = sk.Anahtar.yukle(b_yol)                                     # B geride
        self.assertEqual(self._oku(b, y), b"iki cihaz")
        sk.dondur(b, b_yol, [y], hedef=40 * YIL)                        # B 40 yıl sonra döndürür
        self.assertEqual(self._oku(sk.Anahtar.yukle(self.yol), y), b"iki cihaz")
        self.assertEqual(self._oku(sk.Anahtar.yukle(b_yol), y), b"iki cihaz")

    def test_dondurulmeyen_kutu_kasadan_ayrilmis_sayilir(self):
        disarida = self._kutu("disarida.otis", b"x")
        icerde = self._kutu("icerde.otis", b"y")
        sk.dondur(self.a, self.yol, [icerde], hedef=GUN)
        tasinan, atlanan = sk.dondur(self.a, self.yol, [icerde, disarida], hedef=2 * GUN)
        self.assertEqual(tasinan, 1)
        self.assertEqual(atlanan[0][0], disarida)

    def test_kesinti_sonrasi_hicbir_kutu_kaybolmaz(self):
        kutular = [self._kutu(f"{i}.otis", bytes([i]) * 100) for i in range(3)]
        sk.dondur(self.a, self.yol, kutular, hedef=GUN, _kesinti=True)
        b = sk.Anahtar.yukle(self.yol)                                  # anahtar hâlâ eski durumda
        self.assertEqual(b.adim, 0)
        self.assertTrue(sk.gunlugu_tamamla(b, self.yol))
        self.assertEqual(sk.Anahtar.yukle(self.yol).adim, GUN)
        self.assertFalse(os.path.exists(self.yol + ".gunluk"))
        for i, y in enumerate(kutular):
            self.assertEqual(self._oku(b, y), bytes([i]) * 100)

    def test_yanlis_anahtar_ve_kurcalama_reddedilir(self):
        kutu = sk.kilitle(self.a, b"veri" * 50)
        with self.assertRaises(sk.OtisHatasi):
            sk.ac(sk.Anahtar.yeni(), kutu)
        for konum in [10, 30, 70, 100, 150, 200, 260, sk.BASLIK + 5, len(kutu) - 1]:
            bozuk = bytearray(kutu)
            bozuk[konum] ^= 1
            with self.assertRaises(sk.OtisHatasi, msg=konum):
                sk.ac(self.a, bytes(bozuk))
        with self.assertRaises(sk.OtisHatasi):
            sk.ac(self.a, kutu[:-1])

    def test_parola_ve_anahtarin_uzerine_yazilamamasi(self):
        y = os.path.join(self.d, "P.key")
        self.a.kaydet(y, parola="dogru", yeni_dosya=True)
        with self.assertRaises(sk.OtisHatasi):
            sk.Anahtar.yukle(y, parola="yanlis")
        self.assertEqual(sk.Anahtar.yukle(y, parola="dogru").kimlik, self.a.kimlik)
        with self.assertRaises(sk.OtisHatasi):
            self.a.kaydet(y, yeni_dosya=True)


class GercekOTP(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.a, self.b = os.path.join(self.d, "A.ped"), os.path.join(self.d, "B.ped")
        sk.ped_olustur(self.a, self.b, 4096)

    def tearDown(self):
        shutil.rmtree(self.d)

    def _ac(self, ped, mesaj):
        cikti = []
        sk.otp_ac(ped, mesaj, cikti.append)
        return cikti[0]

    def test_iki_yon_bir_kez_okunur_ve_ped_her_iki_tarafta_silinir(self):
        with open(self.a, "rb") as f:
            ped = f.read()[sk.PED_BASLIK:]
        m, _ = sk.otp_kilitle(self.a, b"parola: 1234")
        c = m[sk.MSJ_BASLIK:-66]
        self.assertEqual(c, sk._xor(b"parola: 1234", ped[sk.MUHUR_ANAHTARI:]))   # birebir OTP
        self.assertEqual(self._ac(self.b, m), b"parola: 1234")
        with self.assertRaises(sk.OtisHatasi):                                   # ikinci okuma
            self._ac(self.b, m)
        for yol in (self.a, self.b):                                             # iki tarafta da sıfır
            with open(yol, "rb") as f:
                self.assertFalse(any(f.read()[sk.PED_BASLIK:][:sk.MUHUR_ANAHTARI + 12]))
        geri, _ = sk.otp_kilitle(self.b, b"tamam")
        self.assertEqual(self._ac(self.a, geri), b"tamam")

    def test_yonler_cakismaz_ve_tukenince_durur(self):
        bolgeler = []
        for ped in (self.a, self.b):
            while True:
                try:
                    m, _ = sk.otp_kilitle(ped, b"x" * 100)
                except sk.OtisHatasi:
                    break
                o = int.from_bytes(m[25:33], "big")
                bolgeler.append(set(range(o, o + sk.MUHUR_ANAHTARI + 100)))
        tum = [b for bolge in bolgeler for b in bolge]
        self.assertEqual(len(tum), len(set(tum)))                                # hiçbir bayt iki kez yok

    def test_kurcalama_yanlis_ped_ve_kendi_mesajini_acma_reddedilir(self):
        m, _ = sk.otp_kilitle(self.a, b"gizli not")
        for konum in [10, 24, 30, 36, sk.MSJ_BASLIK, len(m) - 1]:
            bozuk = bytearray(m)
            bozuk[konum] ^= 1
            with self.assertRaises(sk.OtisHatasi, msg=konum):
                self._ac(self.b, bytes(bozuk))
        with self.assertRaises(sk.OtisHatasi):
            self._ac(self.a, m)
        baska_a, baska_b = os.path.join(self.d, "X.ped"), os.path.join(self.d, "Y.ped")
        sk.ped_olustur(baska_a, baska_b, 4096)
        with self.assertRaises(sk.OtisHatasi):
            self._ac(baska_b, m)
        self.assertEqual(self._ac(self.b, m), b"gizli not")                       # reddedilenler pedi tüketmedi

    def test_ek_entropi(self):
        with self.assertRaises(sk.OtisHatasi):
            sk.ped_olustur(os.path.join(self.d, "1"), os.path.join(self.d, "2"), 4096, b"kisa")
        a, b = os.path.join(self.d, "E.ped"), os.path.join(self.d, "F.ped")
        sk.ped_olustur(a, b, 4096, secrets.token_bytes(4096))
        m, _ = sk.otp_kilitle(a, b"zar ile uretildi")
        self.assertEqual(self._ac(b, m), b"zar ile uretildi")


class MesajKipi(unittest.TestCase):
    def setUp(self):
        self.a, self.b = sk.Kanal.cift()

    def test_iki_yon_sirasiz_teslim_ve_bir_kez_acilma(self):
        m = [self.a.gonder(f"mesaj {i}".encode()) for i in range(3)]
        for i in [2, 0, 1]:                                                    # geç ve sırasız gelir
            self.assertEqual(self.b.al(m[i]), f"mesaj {i}".encode())
        for mesaj in m:
            with self.assertRaises(sk.OtisHatasi):
                self.b.al(mesaj)
        cevap = self.b.gonder(b"alindi")
        self.assertEqual(self.a.al(cevap), b"alindi")
        with self.assertRaises(sk.OtisHatasi):                                 # kendi mesajını açamaz
            self.b.al(cevap)

    def test_kullanilan_yapraklar_iki_tarafta_da_hesaplanamaz(self):
        m0 = self.a.gonder(b"ilk")
        self.assertIsNone(sk._ortu_yaprak(self.a._gonder, 0))                  # gönderende silindi
        self.b.al(m0)
        self.assertIsNone(sk._ortu_yaprak(self.b._al, 0))                      # alanda silindi
        for _ in range(200):
            self.b.al(self.a.gonder(b"x"))
        self.assertLessEqual(len(self.a._gonder), sk.DERINLIK)                 # durum küçük kalır
        self.assertLessEqual(len(self.b._al), sk.DERINLIK)

    def test_delik_yalnizca_tek_yapragi_siler(self):
        ortu = [(0, 0, secrets.token_bytes(64))]
        ornek = [0, 1, 7, 8, 1 << 64, (1 << 128) - 1]
        once = {i: sk._ortu_yaprak(ortu, i) for i in ornek}
        sonra = sk._delik(ortu, 7)
        self.assertIsNone(sk._ortu_yaprak(sonra, 7))
        for i in ornek:
            if i != 7:
                self.assertEqual(sk._ortu_yaprak(sonra, i), once[i])

    def test_kurcalama_baska_kanal_ve_dosyadan_yukleme(self):
        m = self.a.gonder(b"gizli")
        for konum in [10, 30, 60, len(m) - 1]:
            bozuk = bytearray(m)
            bozuk[konum] ^= 1
            with self.assertRaises(sk.OtisHatasi, msg=konum):
                self.b.al(bytes(bozuk))
        _, baska_b = sk.Kanal.cift()
        with self.assertRaises(sk.OtisHatasi):
            baska_b.al(m)
        d = tempfile.mkdtemp()
        try:
            yol = os.path.join(d, "B.kanal")
            self.b.kaydet(yol, parola="p", yeni_dosya=True)
            self.assertEqual(sk.Kanal.yukle(yol, parola="p").al(m), b"gizli")  # reddedilenler tüketmedi
        finally:
            shutil.rmtree(d)


class UygulamaGuvenligi(unittest.TestCase):
    """Denetimde bulunan açıkların kalıcı olarak kapandığını kanıtlar."""

    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def _yol(self, ad):
        return os.path.join(self.d, ad)

    def _yaris(self, gonder, hedef, ad, kilitli):
        """İki iş parçacığı aynı anda gönderir. Durum okunduktan hemen sonra 0,2 sn
        beklenir; böylece yarış penceresi her seferinde açılır (belirlenimci test).
        Döner: iki mesajın kullandığı değerler aynı mı."""
        asil = getattr(hedef, ad)

        def yavas(*a, **k):
            sonuc = asil(*a, **k)
            time.sleep(0.2)
            return sonuc
        yamalar = [mock.patch.object(hedef, ad, yavas)]
        if not kilitli:
            yamalar.append(mock.patch.object(sk, "_kilitli", lambda yol: contextlib.nullcontext()))
        sonuclar, hatalar = [], []

        def is_(i):
            try:
                sonuclar.append(gonder(i))
            except Exception as e:      # iş parçacığındaki hata yutulmasın
                hatalar.append(e)
        with contextlib.ExitStack() as yigin:
            for y in yamalar:
                yigin.enter_context(y)
            isler = [threading.Thread(target=is_, args=(i,)) for i in range(2)]
            for t in isler:
                t.start()
            for t in isler:
                t.join()
        self.assertEqual(hatalar, [])
        return sonuclar[0] == sonuclar[1]

    def test_ayni_anda_gonderilen_mesajlar_ayni_degeri_kullanmaz(self):
        sk.Kanal.cift()[0].kaydet(self._yol("A.kanal"))
        konum = lambda i: sk.kanal_gonder(self._yol("A.kanal"), b"m%d" % i)[8:40]
        self.assertTrue(self._yaris(konum, sk.Kanal, "yukle", kilitli=False))     # kilitsiz: açık var
        self.assertFalse(self._yaris(konum, sk.Kanal, "yukle", kilitli=True))     # kilitli: kapandı

    def test_ayni_anda_gonderilen_otp_mesajlari_ayni_pedi_kullanmaz(self):
        sk.ped_olustur(self._yol("A.ped"), self._yol("B.ped"), 1 << 16)
        ofset = lambda i: sk.otp_kilitle(self._yol("A.ped"), b"m%d" % i)[0][25:33]
        self.assertTrue(self._yaris(ofset, sk, "_ped_baslik", kilitli=False))     # kilitsiz: açık var
        self.assertFalse(self._yaris(ofset, sk, "_ped_baslik", kilitli=True))     # kilitli: kapandı

    @unittest.skipIf(os.name == "nt", "Windows'ta izinler kullanıcı klasöründen gelir")
    def test_gizli_dosyalari_yalnizca_sahibi_okuyabilir(self):
        eski = os.umask(0o022)
        try:
            sk.Anahtar.yeni().kaydet(self._yol("k.key"), parola="p")
            sk.Kanal.cift()[0].kaydet(self._yol("A.kanal"))
            sk.ped_olustur(self._yol("A.ped"), self._yol("B.ped"), 4096)
        finally:
            os.umask(eski)
        for ad in ["k.key", "A.kanal", "A.ped", "B.ped"]:
            self.assertEqual(stat.S_IMODE(os.stat(self._yol(ad)).st_mode), 0o600, ad)
        with open(self._yol("k.key"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["scrypt_n"], 17)                     # OWASP: N = 2^17

    def test_saati_geride_kalan_cihaz_kutulari_geriye_tasiyamaz(self):
        a = sk.Anahtar.yeni()
        a.kaydet(self._yol("A.key"))
        shutil.copyfile(self._yol("A.key"), self._yol("B.key"))
        y = self._yol("kutu.otis")
        with open(y, "wb") as f:
            f.write(sk.kilitle(a, b"saat farki"))
        sk.dondur(a, self._yol("A.key"), [y], hedef=2 * GUN)                    # A'nın saati ileride
        b = sk.Anahtar.yukle(self._yol("B.key"))
        sk.dondur(b, self._yol("B.key"), [y], hedef=GUN)                        # B'nin saati geride
        self.assertEqual(b.adim, 2 * GUN)                                       # kapak geriye inmedi
        with open(y, "rb") as f:
            kutu = f.read()
        self.assertEqual(sk.ac(sk.Anahtar.yukle(self._yol("A.key")), kutu), b"saat farki")

    def test_mesajlar_kanala_ve_birbirine_baglanamaz(self):
        a, _ = sk.Kanal.cift()
        m1, m2 = a.gonder(b"x"), a.gonder(b"y")
        self.assertNotIn(a.kimlik, m1)
        self.assertEqual(m1[:8], m2[:8])                                        # yalnızca biçim etiketi ortak
        self.assertNotEqual(m1[8:40], m2[8:40])


class KomutSatiri(unittest.TestCase):
    """Komut satırı iki dilde de gerçek bir işlem olarak çalışır."""

    def test_turkce_ve_ingilizce(self):
        otis = os.path.join(os.path.dirname(os.path.abspath(__file__)), "otis.py")
        with tempfile.TemporaryDirectory() as d:
            def calistir(dil, *arg):
                c = subprocess.run([sys.executable, "-B", otis, *arg], cwd=d, capture_output=True,
                                   text=True, encoding="utf-8", env=dict(os.environ, OTIS_LANG=dil, PYTHONIOENCODING="utf-8"))
                self.assertEqual(c.returncode, 0, c.stderr)
                return c.stdout
            self.assertIn("Key created", calistir("en", "key", "k.key"))
            self.assertIn("Fingerprint", calistir("en", "status", "k.key"))
            self.assertIn("Parmak izi", calistir("tr", "durum", "k.key"))
            self.assertEqual(calistir("en", "--version").strip(), f"otis {sk.__version__}")

    def test_iki_cihaz_ayni_parmak_izini_gorur_ve_degistirilen_dosya_fark_edilir(self):
        """Yolda değiştirilen bir kanal ya da ped, iki ekrandaki parmak izi farklı çıktığı için fark edilir."""
        otis = os.path.join(os.path.dirname(os.path.abspath(__file__)), "otis.py")
        with tempfile.TemporaryDirectory() as d:
            def iz(*arg):
                c = subprocess.run([sys.executable, "-B", otis, *arg], cwd=d, capture_output=True,
                                   text=True, encoding="utf-8", env=dict(os.environ, OTIS_LANG="en", PYTHONIOENCODING="utf-8"))
                self.assertEqual(c.returncode, 0, c.stderr)
                return [l.split(":", 1)[1].split("(")[0].strip() for l in c.stdout.splitlines() if "Fingerprint" in l][0]
            olusturulan = iz("channel", "A.kanal", "B.kanal")
            self.assertEqual(iz("status", "A.kanal"), olusturulan)
            self.assertEqual(iz("status", "B.kanal"), olusturulan)
            iz("channel", "X.kanal", "Y.kanal")                    # saldırganın kendi kanalı
            os.replace(os.path.join(d, "Y.kanal"), os.path.join(d, "B.kanal"))
            self.assertNotEqual(iz("status", "B.kanal"), olusturulan)

            olusturulan = iz("pad", "A.ped", "B.ped", "--size", "4096")
            self.assertEqual(iz("status", "A.ped"), olusturulan)
            self.assertEqual(iz("status", "B.ped"), olusturulan)
            with open(os.path.join(d, "B.ped"), "r+b") as f:     # yolda tek bir bayt değişir
                f.seek(sk.PED_BASLIK + 3000)
                b = f.read(1)
                f.seek(sk.PED_BASLIK + 3000)
                f.write(bytes([b[0] ^ 1]))
            self.assertNotEqual(iz("status", "B.ped"), olusturulan)

    def test_bulut_klasorundeki_gizli_dosya_icin_uyarir(self):
        """Sürüm geçmişi tutan bir klasördeki anahtar ileri gizliliği bozar; kullanıcı uyarılır."""
        for yol, beklenen in (("/home/u/OneDrive/a.key", "OneDrive"), ("/home/u/OneDrive - Acme/a.key", "OneDrive"),
                              ("/Users/u/Library/CloudStorage/GoogleDrive-x/My Drive/a.key", "Google Drive"),
                              ("/Users/u/Library/Mobile Documents/com~apple~CloudDocs/a.key", "iCloud"),
                              ("/home/u/Dropbox (Personal)/a.key", "Dropbox"), ("/home/u/kasa/a.key", None)):
            self.assertEqual(sk.bulut_klasoru(yol), beklenen, yol)
        otis = os.path.join(os.path.dirname(os.path.abspath(__file__)), "otis.py")
        with tempfile.TemporaryDirectory() as d:
            for klasor, uyari in (("OneDrive", True), ("kasa", False)):
                os.makedirs(os.path.join(d, klasor))
                c = subprocess.run([sys.executable, "-B", otis, "key", os.path.join(klasor, "a.key")], cwd=d,
                                   capture_output=True, text=True, encoding="utf-8",
                                   env=dict(os.environ, OTIS_LANG="en", PYTHONIOENCODING="utf-8"))
                self.assertEqual(c.returncode, 0, c.stderr)
                self.assertEqual("WARNING" in c.stderr, uyari, c.stderr)


class TestVektorleri(unittest.TestCase):
    """Biçim 40 yıl boyunca değişmemeli."""

    def test_vektorler(self):
        kok, sira = bytes(range(64)), bytes(range(64, 128))
        yaprak, _, ortu = sk._in(kok, 0, 0, 0)
        a = sk.Anahtar(sira, 0, 0, yaprak, ortu)
        adim = 40 * YIL
        v = {"kok": kok.hex(), "sira": sira.hex(), "adim": adim,
             "konum": format(a.konum(adim), "064x"), "deger": a.deger(adim).hex(),
             "yaprak_0": yaprak.hex()}
        if not os.path.exists(VEKTORLER):
            with open(VEKTORLER, "w", encoding="utf-8") as f:
                json.dump(v, f, indent=1)
            self.skipTest("Test vektörleri ilk kez yazıldı.")
        with open(VEKTORLER, encoding="utf-8") as f:
            self.assertEqual(json.load(f), v)


if __name__ == "__main__":
    unittest.main(verbosity=2)
