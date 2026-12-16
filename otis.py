#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OTIS — One Secret. Two Devices. Infinite Synchronization.

Yalnızca Python standart kütüphanesi (3.8+).

Üç katman
---------
1. Adım sayacı (i): saniyede 2048 artar, yalnızca ileri gider.
2. Gizli permütasyon (π): i adımını 2^256'lık varyasyon uzayında gizli bir
   konuma atar: p = π(i). Konumlar sırasız atlar (önce, sonra, geçmiş, gelecek),
   ama permütasyon olduğu için hiçbiri tekrar etmez. Anahtarı: sıra sırrı P.
3. İleri giden değer durumu: 2^128 yapraklı tek yönlü bir ağaç. Anahtar yalnızca
   şimdiki yaprağı ve geleceği kapsayan düğümleri tutar; geçmiş silinir ve
   kalan düğümlerden geri hesaplanamaz.
   Değer: V(i) = HMAC-SHA512(yaprak_i, "OTIS|deger|" ‖ π(i))

Kutu
----
Veri, kutuya özel rastgele bir içerik anahtarıyla (CK) bir kez kilitlenir.
CK, 64 baytlık bir kapağın içinde V(i) ile One-Time Pad olarak sarılır.
"dondur" komutu kasadaki her kutunun kapağını şimdiki adıma taşır, sonra
anahtar eski adımları siler. Gövdeye hiç dokunulmaz.
"""

import argparse
import base64
import contextlib
import getpass
import hashlib
import hmac
import io
import json
import os
import secrets
import sys
import time

__version__ = "0.1.0"
HZ = 2048
DERINLIK = 128                      # ağaç: 2^128 adım ≈ 5,3 × 10^27 yıl
UZAY_BIT = 256                      # varyasyon uzayı: 2^256 konum
TUR = 8                             # permütasyon (Feistel) tur sayısı
SIHIR = b"OTIS\x00\x00\x00\x01"
BASLIK = 312                        # 8+16+32+32+32+64+64+64
PARCA = 1 << 20
ANAHTAR_TURU = "otis-anahtar"
SCRYPT_N = 17                       # parola: N = 2^17 (OWASP önerisi)


class OtisHatasi(Exception):
    pass


def _dil():
    """Arayüz dili: OTIS_LANG (tr/en); yoksa sistem dili. Türkçe değilse İngilizce."""
    secim = os.environ.get("OTIS_LANG", "").lower()
    if secim in ("tr", "en"):
        return secim
    if os.name == "nt":
        try:
            import ctypes
            return "tr" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x1F else "en"
        except (AttributeError, OSError):
            return "en"
    for ad in ("LC_ALL", "LC_MESSAGES", "LANG"):
        if os.environ.get(ad):
            return "tr" if os.environ[ad].lower().startswith("tr") else "en"
    return "en"


DIL = _dil()


def _t(tr, en):
    return en if DIL == "en" else tr


def _h(k, v):
    return hmac.digest(k, v, "sha512")


def _xor(a, b):
    return (int.from_bytes(a, "big") ^ int.from_bytes(b[:len(a)], "big")).to_bytes(len(a), "big")


_KIPLER = {"xb": (os.O_WRONLY | os.O_CREAT | os.O_EXCL, "wb"),
           "w": (os.O_WRONLY | os.O_CREAT | os.O_TRUNC, "w")}


def _gizli_ac(yol, kip):
    """Yalnızca sahibinin okuyup yazabileceği (0600) bir dosya açar."""
    bayrak, fkip = _KIPLER[kip]
    fd = os.open(yol, bayrak | getattr(os, "O_BINARY", 0), 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)                       # önceden kalmış bir dosyanın izni de daraltılır
    return os.fdopen(fd, fkip, **({"encoding": "utf-8"} if fkip == "w" else {}))


def _degistir(gecici, yol):
    """Atomik değiştirme; klasör de diske yazılır, ani kapanmada yeni durum kaybolmaz."""
    os.replace(gecici, yol)
    if os.name != "nt":
        fd = os.open(os.path.dirname(os.path.abspath(yol)), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextlib.contextmanager
def _kilitli(yol):
    """Aynı durum dosyasını kullanan işlemleri sıraya sokar; böylece bir değer
    (yaprak ya da ped baytı) iki işlem tarafından asla aynı anda seçilemez."""
    with open(yol + ".kilit", "a+b") as f:
        f.seek(0)
        if os.name == "nt":
            import msvcrt
            while True:
                try:
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
            try:
                yield
            finally:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)


def _b(x, n=32):
    return x.to_bytes(n, "big")


def _akis(k, blok, uzunluk):
    adet = (uzunluk + 63) // 64
    return b"".join(_h(k, b"OTIS|akis|" + _b(blok + i, 8)) for i in range(adet))[:uzunluk]


# ---------------------------------------------------------------------------
# GİZLİ PERMÜTASYON — 2^256 üzerinde 8 turlu Feistel ağı
# ---------------------------------------------------------------------------
class Permutasyon:
    _YARIM = UZAY_BIT // 2
    _MASKE = (1 << _YARIM) - 1

    def __init__(self, sira_sirri):
        self._k = sira_sirri

    def _f(self, tur, x):
        return int.from_bytes(_h(self._k, b"OTIS|perm|" + bytes([tur]) + _b(x, 16)), "big") & self._MASKE

    def konum(self, adim):
        sol, sag = adim >> self._YARIM, adim & self._MASKE
        for t in range(TUR):
            sol, sag = sag, sol ^ self._f(t, sag)
        return (sol << self._YARIM) | sag

    def adim(self, konum):
        sol, sag = konum >> self._YARIM, konum & self._MASKE
        for t in reversed(range(TUR)):
            sol, sag = sag ^ self._f(t, sol), sol
        return (sol << self._YARIM) | sag


# ---------------------------------------------------------------------------
# İLERİ GİDEN DEĞER DURUMU — tek yönlü ağaç (GGM)
# ---------------------------------------------------------------------------
def _dal(k, bit):
    return _h(k, b"OTIS|dal|" + bytes([bit]))


def _in(k, seviye, onek, hedef):
    """Düğümden hedef yaprağa iner. Döner: yaprak, hedeften öncesini ve sonrasını
    kapsayan kardeş düğümler (ikisi de artan sırada)."""
    sol, sag = [], []
    while seviye < DERINLIK:
        bit = (hedef >> (DERINLIK - seviye - 1)) & 1
        (sag if bit == 0 else sol).append((seviye + 1, onek * 2 + 1 - bit, _dal(k, 1 - bit)))
        k, onek, seviye = _dal(k, bit), onek * 2 + bit, seviye + 1
    return k, sol, sag[::-1]


def _kapsar(dugum, adim):
    seviye, onek, _ = dugum
    return adim >> (DERINLIK - seviye) == onek


def _ortu_yaprak(ortu, adim):
    for d in ortu:
        if _kapsar(d, adim):
            return _in(d[2], d[0], d[1], adim)[0]
    return None


def _delik(ortu, adim):
    """Yalnızca adim yaprağını siler; geri kalan her yaprak türetilebilir kalır."""
    for n, d in enumerate(ortu):
        if _kapsar(d, adim):
            _, sol, sag = _in(d[2], d[0], d[1], adim)
            return ortu[:n] + sol + sag + ortu[n + 1:]
    return ortu


def _ortu_kodla(ortu):
    return [[s, format(o, "x"), k.hex()] for s, o, k in ortu]


def _ortu_coz(liste):
    return [(s, int(o, 16), bytes.fromhex(k)) for s, o, k in liste]


def _dosya_yaz(yol, tur, kimlik, gizli, parola=None, yeni_dosya=False):
    """Atomik yazar: eski durum, yenisiyle tek adımda değiştirilir."""
    gizli = json.dumps(gizli).encode()
    kayit = {"tur": tur, "kimlik": kimlik.hex()}
    if parola:
        tuz = secrets.token_bytes(32)
        kk = _parola_anahtari(parola, tuz, SCRYPT_N)
        sifreli = _xor(gizli, _akis(kk[:64], 0, len(gizli)))
        kayit.update(tuz=tuz.hex(), scrypt_n=SCRYPT_N, gizli=base64.b64encode(sifreli).decode(),
                     muhur=_h(kk[64:], sifreli).hex())
    else:
        kayit["gizli"] = base64.b64encode(gizli).decode()
    if yeni_dosya and os.path.exists(yol):
        raise OtisHatasi(_t(f"{yol} zaten var. Bir anahtarın üzerine asla yazılmaz.", f"{yol} already exists. A key is never overwritten."))
    gecici = f"{yol}.{secrets.token_hex(4)}.yaziliyor"     # her yazım kendi geçici dosyasına
    with _gizli_ac(gecici, "w") as f:
        json.dump(kayit, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    _degistir(gecici, yol)


@contextlib.contextmanager
def _bozuksa(yol):
    """Bozuk bir dosyanın her türlü ayrıştırma hatasını düzgün bir OtisHatasi'na çevirir."""
    try:
        yield
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
        raise OtisHatasi(_t(f"{yol} bozuk ya da bir OTIS dosyası değil.", f"{yol} is corrupted or not an OTIS file.")) from e


def _dosya_oku(yol, tur, parola=None):
    """Döner: (gizli içerik, kayıtlı kimlik)."""
    with _bozuksa(yol):
        with open(yol, encoding="utf-8") as f:
            kayit = json.load(f)
        if kayit.get("tur") != tur:
            raise OtisHatasi(_t(f"Bu dosya bir '{tur}' değil.", f"This file is not a '{tur}'."))
        ham = base64.b64decode(kayit["gizli"], validate=True)
        if "tuz" in kayit:
            if parola is None:
                raise OtisHatasi(_t("Bu dosya parola korumalı.", "This file is password-protected."))
            kk = _parola_anahtari(parola, bytes.fromhex(kayit["tuz"]), kayit["scrypt_n"])
            if not hmac.compare_digest(_h(kk[64:], ham), bytes.fromhex(kayit["muhur"])):
                raise OtisHatasi(_t("Parola yanlış ya da dosya bozuk.", "Wrong password or corrupted file."))
            ham = _xor(ham, _akis(kk[:64], 0, len(ham)))
        return json.loads(ham), kayit["kimlik"]


class Anahtar:
    def __init__(self, sira_sirri, dogum_ns, adim, yaprak, ortu):
        self._perm = Permutasyon(sira_sirri)
        self._sira = sira_sirri
        self.kimlik = _h(sira_sirri, b"OTIS|kimlik")[:16]
        self.dogum_ns = dogum_ns
        self.adim = adim            # şimdiki adım; öncesi silinmiş
        self._yaprak = yaprak
        self._ortu = ortu           # (adim, 2^128) aralığını kapsayan düğümler

    @classmethod
    def yeni(cls):
        yaprak, _, ortu = _in(secrets.token_bytes(64), 0, 0, 0)   # kök hemen unutulur
        return cls(secrets.token_bytes(64), time.time_ns(), 0, yaprak, ortu)

    def adim_simdi(self):
        return max(self.adim, (time.time_ns() - self.dogum_ns) * HZ // 1_000_000_000)

    def adim_zamani(self, adim):
        return self.dogum_ns / 1e9 + adim / HZ

    def konum(self, adim):
        return self._perm.konum(adim)

    def _yaprak_bul(self, adim):
        if adim == self.adim:
            return self._yaprak
        if adim < self.adim:
            raise OtisHatasi(_t("Bu adımın değeri silinmiş; geri hesaplanamaz.", "The value of this step has been deleted and cannot be recomputed."))
        yaprak = _ortu_yaprak(self._ortu, adim)
        if yaprak is None:
            raise OtisHatasi(_t("Adım, sayacın sınırının dışında.", "Step is outside the counter's range."))
        return yaprak

    def deger(self, adim):
        """V(i): adım i'nin 512 bitlik değeri. i şimdiki ya da gelecek bir adım olmalı."""
        return _h(self._yaprak_bul(adim), b"OTIS|deger|" + _b(self.konum(adim)))

    def ilerle(self, hedef):
        """Durumu hedef adıma taşır; hedeften önceki her şey silinir."""
        if hedef <= self.adim:
            return
        for i, d in enumerate(self._ortu):
            if _kapsar(d, hedef):
                self._yaprak, _, yeni = _in(d[2], d[0], d[1], hedef)
                self._ortu = yeni + self._ortu[i + 1:]
                self.adim = hedef
                return
        raise OtisHatasi(_t("Adım, sayacın sınırının dışında.", "Step is outside the counter's range."))

    # --- dosya -----------------------------------------------------------
    def _gizli(self):
        return {"sira": self._sira.hex(), "dogum_ns": self.dogum_ns, "adim": self.adim,
                "yaprak": self._yaprak.hex(), "ortu": _ortu_kodla(self._ortu)}

    def kaydet(self, yol, parola=None, yeni_dosya=False):
        _dosya_yaz(yol, ANAHTAR_TURU, self.kimlik, self._gizli(), parola, yeni_dosya)

    @classmethod
    def yukle(cls, yol, parola=None):
        g, kimlik = _dosya_oku(yol, ANAHTAR_TURU, parola)
        with _bozuksa(yol):
            a = cls(bytes.fromhex(g["sira"]), g["dogum_ns"], g["adim"],
                    bytes.fromhex(g["yaprak"]), _ortu_coz(g["ortu"]))
        if a.kimlik.hex() != kimlik:
            raise OtisHatasi(_t("Anahtar dosyası bozuk (kimlik tutmuyor).", "Key file is corrupted (fingerprint mismatch)."))
        return a


def _parola_anahtari(parola, tuz, n_us):
    """scrypt (N = 2^n_us, r = 8, p = 1): her parola denemesi ~128 MiB bellek ister."""
    return hashlib.scrypt(parola.encode(), salt=tuz, n=1 << n_us, r=8, p=1,
                          maxmem=1 << 28, dklen=128)


# ---------------------------------------------------------------------------
# MESAJ KİPİ — iki cihaz arasında, ağsız
#
# Her yönün kendi ağacı var (A→B, B→A); iki cihaz aynı yaprağı asla kullanmaz.
# Gönderen her mesajda sıradaki yaprağı kullanır ve siler. Alan yalnızca açtığı
# mesajın yaprağını siler; geç gelen mesajlar açılabilir, açılan bir daha açılmaz.
# Adım, gizli permütasyonla 2^256'lık uzayda bir konuma gizlenir.
#
# Mesaj:  SİHİR 8 | konum 32 | C | mühür 64
# Kanal kimliği mesajda yer almaz; mesajlar birbirine ya da kanala bağlanamaz.
# ---------------------------------------------------------------------------
KNL_SIHIR = b"OTISKNL\x01"
KANAL_TURU = "otis-kanal"


class Kanal:
    def __init__(self, sira_sirri, yon, gonder, al):
        self._perm = Permutasyon(sira_sirri)
        self._sira = sira_sirri
        self.kimlik = _h(sira_sirri, b"OTIS|kanal-kimlik")[:16]
        self.yon = yon              # 0: A, 1: B
        self._gonder = gonder       # kendi yönünün kalan yaprakları
        self._al = al               # karşı yönün henüz açılmamış yaprakları

    @classmethod
    def cift(cls):
        sira = secrets.token_bytes(64)
        ab, ba = [(0, 0, secrets.token_bytes(64))], [(0, 0, secrets.token_bytes(64))]
        return cls(sira, 0, ab, ba), cls(sira, 1, ba, ab)

    def _anahtarlar(self, yon, adim, yaprak):
        p = _b(self._perm.konum(2 * adim + yon))
        v = _h(yaprak, b"OTIS|mesaj-deger|" + p)
        return p, _h(v, b"OTIS|mesaj-sifre"), _h(v, b"OTIS|mesaj-muhur")

    def gonder(self, veri):
        """Mesajı kilitler ve kullanılan yaprağı siler. Mesaj ancak durum
        kaydedildikten sonra cihazdan çıkmalı."""
        s, o, _ = self._gonder[0]
        adim = o << (DERINLIK - s)                    # sıradaki kullanılmamış adım
        p, ks, km = self._anahtarlar(self.yon, adim, _ortu_yaprak(self._gonder, adim))
        self._gonder = _delik(self._gonder, adim)
        on = KNL_SIHIR + p
        c = _xor(veri, _akis(ks, 0, len(veri)))
        return on + c + _h(km, on + c)

    def al(self, mesaj):
        if len(mesaj) < 104 or not mesaj.startswith(KNL_SIHIR):
            raise OtisHatasi(_t("Bu bir OTIS mesajı değil.", "This is not an OTIS message."))
        j = self._perm.adim(int.from_bytes(mesaj[8:40], "big"))
        yon, adim = j & 1, j >> 1
        if yon == self.yon:
            raise OtisHatasi(_t("Bu mesaj bu cihazdan gönderilmiş ya da bu kanala ait değil.", "This message was sent from this device or does not belong to this channel."))
        yaprak = _ortu_yaprak(self._al, adim)
        if yaprak is None:
            raise OtisHatasi(_t("Bu mesaj zaten açılmış ya da bu kanala ait değil.", "This message has already been opened or does not belong to this channel."))
        _, ks, km = self._anahtarlar(yon, adim, yaprak)
        c = mesaj[40:-64]
        if not hmac.compare_digest(_h(km, mesaj[:40] + c), mesaj[-64:]):
            raise OtisHatasi(_t("Mühür tutmuyor: mesaj kurcalanmış ya da bu kanala ait değil.", "Tag mismatch: the message was tampered with or does not belong to this channel."))
        self._al = _delik(self._al, adim)
        return _xor(c, _akis(ks, 0, len(c)))

    def kaydet(self, yol, parola=None, yeni_dosya=False):
        _dosya_yaz(yol, KANAL_TURU, self.kimlik, {
            "sira": self._sira.hex(), "yon": self.yon,
            "gonder": _ortu_kodla(self._gonder), "al": _ortu_kodla(self._al)}, parola, yeni_dosya)

    @classmethod
    def yukle(cls, yol, parola=None):
        g, kimlik = _dosya_oku(yol, KANAL_TURU, parola)
        with _bozuksa(yol):
            k = cls(bytes.fromhex(g["sira"]), g["yon"], _ortu_coz(g["gonder"]), _ortu_coz(g["al"]))
        if k.kimlik.hex() != kimlik:
            raise OtisHatasi(_t("Kanal dosyası bozuk (kimlik tutmuyor).", "Channel file is corrupted (fingerprint mismatch)."))
        return k


def kanal_gonder(yol, veri, parola=None):
    """Kilit altında yükler, gönderir ve kaydeder. Mesaj, kullanılan yaprak diskten
    silindikten sonra döner; aynı anda çalışan iki işlem aynı yaprağı seçemez."""
    with _kilitli(yol):
        k = Kanal.yukle(yol, parola)
        mesaj = k.gonder(veri)
        k.kaydet(yol, parola)
    return mesaj


def kanal_al(yol, mesaj, teslim, parola=None):
    """Kilit altında açar, teslim(veri) ile verir, sonra yaprağı silip kaydeder."""
    with _kilitli(yol):
        k = Kanal.yukle(yol, parola)
        teslim(k.al(mesaj))
        k.kaydet(yol, parola)


# ---------------------------------------------------------------------------
# KAPAK — 312 baytlık başlık:
#   SİHİR 8 | kimlik 16 | kutu_id 32 | konum p 32 | tuz n 32 |
#   sarılı CK 64 | kapak mührü 64 | gövde mührü 64
# ---------------------------------------------------------------------------
def _kapak_yap(a, adim, kutu_id, ck, govde_muhru):
    n = secrets.token_bytes(32)
    v = a.deger(adim)
    on = (SIHIR + a.kimlik + kutu_id + _b(a.konum(adim)) + n
          + _xor(ck, _h(_h(v, b"OTIS|kapak-sifre|" + n), b"OTIS|kapak-ped")))
    return on + _h(_h(v, b"OTIS|kapak-muhur|" + n), on + govde_muhru) + govde_muhru


def _kapak_ac(a, b):
    """Döner: (CK, kutu_id, gövde mührü, adım)."""
    if len(b) != BASLIK or not b.startswith(SIHIR):
        raise OtisHatasi(_t("Bu bir OTIS kutusu değil.", "This is not an OTIS box."))
    if b[8:24] != a.kimlik:
        raise OtisHatasi(_t("Bu kutu başka bir anahtara ait; başka anahtar onu açamaz.", "This box belongs to another key; no other key can open it."))
    kutu_id, p, n, sarili, muhur, govde_muhru = (
        b[24:56], b[56:88], b[88:120], b[120:184], b[184:248], b[248:312])
    adim = a._perm.adim(int.from_bytes(p, "big"))
    v = a.deger(adim)       # adım silinmişse burada OtisHatasi
    if not hmac.compare_digest(_h(_h(v, b"OTIS|kapak-muhur|" + n), b[:184] + govde_muhru), muhur):
        raise OtisHatasi(_t("Kapak mührü tutmuyor: kutu kurcalanmış ya da anahtar yanlış.", "Lid tag mismatch: the box was tampered with or the key is wrong."))
    return _xor(sarili, _h(_h(v, b"OTIS|kapak-sifre|" + n), b"OTIS|kapak-ped")), kutu_id, govde_muhru, adim


def _govde_anahtarlari(ck, kutu_id):
    return _h(ck, b"OTIS|govde-sifre|" + kutu_id), _h(ck, b"OTIS|govde-muhur|" + kutu_id)


# ---------------------------------------------------------------------------
# KİLİTLE / AÇ / DÖNDÜR
# ---------------------------------------------------------------------------
def kilitle_akis(a, giris, cikis, adim=None):
    adim = a.adim_simdi() if adim is None else adim
    ck, kutu_id = secrets.token_bytes(64), secrets.token_bytes(32)
    ks, km = _govde_anahtarlari(ck, kutu_id)
    muhur = hmac.new(km, SIHIR + kutu_id, hashlib.sha512)
    cikis.write(bytes(BASLIK))
    blok = 0
    while True:
        parca = giris.read(PARCA)
        if not parca:
            break
        c = _xor(parca, _akis(ks, blok, len(parca)))
        blok += (len(parca) + 63) // 64
        muhur.update(c)
        cikis.write(c)
    cikis.seek(0)
    cikis.write(_kapak_yap(a, adim, kutu_id, ck, muhur.digest()))
    return adim


def ac_akis(a, giris, cikis, boy):
    """Önce kapak, sonra gövdenin tamamı doğrulanır; ancak ondan sonra açılır."""
    if boy < BASLIK:
        raise OtisHatasi(_t("Kutu bozuk (çok kısa).", "Box is corrupted (too short)."))
    ck, kutu_id, govde_muhru, adim = _kapak_ac(a, giris.read(BASLIK))
    ks, km = _govde_anahtarlari(ck, kutu_id)
    muhur = hmac.new(km, SIHIR + kutu_id, hashlib.sha512)
    for parca in iter(lambda: giris.read(PARCA), b""):
        muhur.update(parca)
    if not hmac.compare_digest(muhur.digest(), govde_muhru):
        raise OtisHatasi(_t("Gövde mührü tutmuyor: kutu kurcalanmış.", "Body tag mismatch: the box was tampered with."))
    giris.seek(BASLIK)
    blok = 0
    for parca in iter(lambda: giris.read(PARCA), b""):
        cikis.write(_xor(parca, _akis(ks, blok, len(parca))))
        blok += (len(parca) + 63) // 64
    return adim


def kilitle(a, veri, adim=None):
    c = io.BytesIO()
    kilitle_akis(a, io.BytesIO(veri), c, adim)
    return c.getvalue()


def ac(a, kutu):
    c = io.BytesIO()
    ac_akis(a, io.BytesIO(kutu), c, len(kutu))
    return c.getvalue()


def _gunluk_yolu(anahtar_yolu):
    return anahtar_yolu + ".gunluk"


def _baslik_yaz(yol, baslik):
    with open(yol, "r+b") as f:
        f.write(baslik)
        f.flush()
        os.fsync(f.fileno())


def dondur(a, anahtar_yolu, kutular, hedef=None, parola=None, _kesinti=False):
    """Kasadaki kutuların kapaklarını hedef adıma taşır, sonra anahtarı ilerletir.
    Sıra, kesinti olsa bile hiçbir kutunun kaybolmayacağı şekilde seçilmiştir:
      1) yeni kapaklar hesaplanır      2) günlüğe yazılır (atomik)
      3) kutulara yazılır              4) anahtar ilerletilip kaydedilir (atomik)
      5) günlük kaldırılır
    4'ten önce kesilirse eski durum hâlâ yerindedir ve günlük işi tamamlar."""
    acik, erisilemez = {}, []
    for yol in kutular:
        with open(yol, "rb") as f:
            b = f.read(BASLIK)
        try:
            acik[os.path.realpath(yol)] = _kapak_ac(a, b)      # kısayollar tek kutu sayılır
        except OtisHatasi as e:
            erisilemez.append((yol, str(e)))
    # Hedef, kasadaki en ileri kapaktan geride olamaz: saati geride kalan bir cihaz
    # da döndürse, kutular hiçbir zaman diğer cihazın erişemeyeceği bir adıma inmez.
    hedef = max([a.adim_simdi() if hedef is None else hedef] + [k[3] for k in acik.values()])
    yeni = {y: _kapak_yap(a, hedef, kutu_id, ck, govde_muhru)
            for y, (ck, kutu_id, govde_muhru, _) in acik.items()}
    gunluk = _gunluk_yolu(anahtar_yolu)
    with open(gunluk + ".yaziliyor", "w", encoding="utf-8") as f:
        json.dump({"hedef": hedef, "kapaklar": {y: b.hex() for y, b in yeni.items()}}, f)
        f.flush()
        os.fsync(f.fileno())
    _degistir(gunluk + ".yaziliyor", gunluk)
    for y, b in yeni.items():
        _baslik_yaz(y, b)
    if _kesinti:
        return len(yeni), erisilemez
    a.ilerle(hedef)
    a.kaydet(anahtar_yolu, parola)
    os.remove(gunluk)
    return len(yeni), erisilemez


def gunlugu_tamamla(a, anahtar_yolu, parola=None):
    """Yarıda kalmış bir döndürmeyi bitirir. Döner: tamamlandı mı."""
    gunluk = _gunluk_yolu(anahtar_yolu)
    if not os.path.exists(gunluk):
        return False
    with open(gunluk, encoding="utf-8") as f:
        g = json.load(f)
    for y, b in g["kapaklar"].items():
        if os.path.exists(y):
            _baslik_yaz(y, bytes.fromhex(b))
    a.ilerle(g["hedef"])
    a.kaydet(anahtar_yolu, parola)
    os.remove(gunluk)
    return True


# ---------------------------------------------------------------------------
# GERÇEK OTP KİPİ — varsayımsız gizlilik ve bütünlük, küçük sırlar için
#
# Ped dosyası:  SİHİR 8 | ped_id 16 | rol 1 | boyut 8 | gönderim imleci 8 | ped …
# Ped iki yarıdır: A ilk yarıdan, B ikinci yarıdan gönderir; aynı bayt iki kez
# kullanılamaz. Her mesaj kendi bölgesinden 132 bayt mühür anahtarı + mesaj
# kadar ped tüketir; bölge gönderende hemen, alanda okununca sıfırlanır.
#
# Mesaj:  SİHİR 8 | ped_id 16 | yön 1 | ofset 8 | uzunluk 8 | C | mühür 66
# Mühür, 2^521 − 1 asal cisminde tek kullanımlık polinom mühürdür
# (Wegman–Carter): sahte mühür olasılığı ≤ (blok sayısı + 1) / 2^521.
# ---------------------------------------------------------------------------
PED_SIHIR = b"OTISPED\x01"
MSJ_SIHIR = b"OTISMSJ\x01"
PED_BASLIK = 41
MSJ_BASLIK = 41
MUHUR_ANAHTARI = 132
_P = (1 << 521) - 1


def _tek_muhur(anahtar, veri):
    r = int.from_bytes(anahtar[:66], "big") & _P
    s = int.from_bytes(anahtar[66:], "big") & _P
    t = 0
    for i in range(0, len(veri), 64):
        blok = veri[i:i + 64]
        t = (t + int.from_bytes(blok, "little") + (1 << (8 * len(blok)))) * r % _P
    return _b((t + s) % _P, 66)


def ped_olustur(yol_a, yol_b, boyut, ek_entropi=None):
    """A ve B için aynı pedi taşıyan iki dosya yazar. Ek entropi verilirse ped onunla
    XOR'lanır: kaynaklardan biri gerçekten rastgeleyse ped de gerçekten rastgeledir."""
    if boyut < 2 * (MUHUR_ANAHTARI + 1):
        raise OtisHatasi(_t("Ped çok küçük.", "Pad is too small."))
    ped = secrets.token_bytes(boyut)
    if ek_entropi is not None:
        if len(ek_entropi) < boyut:
            raise OtisHatasi(_t(f"Ek entropi en az ped kadar ({boyut} bayt) olmalı.", f"Extra entropy must be at least as long as the pad ({boyut} bytes)."))
        ped = _xor(ped, ek_entropi)
    ped_id = secrets.token_bytes(16)
    for yol, rol in ((yol_a, 0), (yol_b, 1)):
        if os.path.exists(yol):
            raise OtisHatasi(_t(f"{yol} zaten var.", f"{yol} already exists."))
        with _gizli_ac(yol, "xb") as f:
            f.write(PED_SIHIR + ped_id + bytes([rol]) + _b(boyut, 8) + _b(rol * (boyut // 2), 8) + ped)
            f.flush()
            os.fsync(f.fileno())


def _ped_baslik(f):
    f.seek(0)
    b = f.read(PED_BASLIK)
    if len(b) != PED_BASLIK or not b.startswith(PED_SIHIR):
        raise OtisHatasi(_t("Bu bir OTIS ped dosyası değil.", "This is not an OTIS pad file."))
    return b[8:24], b[24], int.from_bytes(b[25:33], "big"), int.from_bytes(b[33:41], "big")


def _bolge(f, ofset, uzunluk, sifirla=False):
    f.seek(PED_BASLIK + ofset)
    if not sifirla:
        return f.read(uzunluk)
    f.write(bytes(uzunluk))
    f.flush()
    os.fsync(f.fileno())


def otp_kilitle(ped_yolu, veri):
    with _kilitli(ped_yolu), open(ped_yolu, "r+b") as f:
        ped_id, rol, boyut, imlec = _ped_baslik(f)
        son = boyut // 2 if rol == 0 else boyut
        gereken = MUHUR_ANAHTARI + len(veri)
        if imlec + gereken > son:
            raise OtisHatasi(_t(f"Pedin bu yönü tükendi (kalan {son - imlec} bayt). Yeni ped gerekir.", f"This direction of the pad is used up ({son - imlec} bytes left). A new pad is needed."))
        bolge = _bolge(f, imlec, gereken)
        f.seek(33)                                    # önce imleç ilerler: bölge bir daha seçilemez
        f.write(_b(imlec + gereken, 8))
        _bolge(f, imlec, gereken, sifirla=True)       # sonra bölge silinir
    baslik = MSJ_SIHIR + ped_id + bytes([rol]) + _b(imlec, 8) + _b(len(veri), 8)
    c = _xor(veri, bolge[MUHUR_ANAHTARI:])
    return baslik + c + _tek_muhur(bolge[:MUHUR_ANAHTARI], baslik + c), son - imlec - gereken


def otp_ac(ped_yolu, mesaj, cikis):
    """Mesajı doğrular, açar, cikis(veri) ile teslim eder, sonra ped bölgesini siler."""
    if len(mesaj) < MSJ_BASLIK + 66 or not mesaj.startswith(MSJ_SIHIR):
        raise OtisHatasi(_t("Bu bir OTIS OTP mesajı değil.", "This is not an OTIS one-time pad message."))
    yon, ofset, uzunluk = mesaj[24], int.from_bytes(mesaj[25:33], "big"), int.from_bytes(mesaj[33:41], "big")
    c, muhur = mesaj[MSJ_BASLIK:-66], mesaj[-66:]
    with _kilitli(ped_yolu), open(ped_yolu, "r+b") as f:
        ped_id, rol, boyut, _ = _ped_baslik(f)
        if mesaj[8:24] != ped_id:
            raise OtisHatasi(_t("Bu mesaj başka bir pede ait.", "This message belongs to another pad."))
        if yon == rol:
            raise OtisHatasi(_t("Bu mesajı bu cihaz göndermiş; yalnızca karşı cihaz açabilir.", "This message was sent by this device; only the other device can open it."))
        alt, ust = (0, boyut // 2) if yon == 0 else (boyut // 2, boyut)
        gereken = MUHUR_ANAHTARI + uzunluk
        if len(c) != uzunluk or not alt <= ofset <= ust - gereken:
            raise OtisHatasi(_t("Mesaj bozuk.", "Message is corrupted."))
        bolge = _bolge(f, ofset, gereken)
        if not any(bolge[:MUHUR_ANAHTARI]):
            raise OtisHatasi(_t("Bu mesaj zaten okunmuş; pedin bu bölgesi silindi.", "This message has already been read; this part of the pad has been erased."))
        if not hmac.compare_digest(_tek_muhur(bolge[:MUHUR_ANAHTARI], mesaj[:MSJ_BASLIK] + c), muhur):
            raise OtisHatasi(_t("Mühür tutmuyor: mesaj kurcalanmış.", "Tag mismatch: the message was tampered with."))
        cikis(_xor(c, bolge[MUHUR_ANAHTARI:]))
        _bolge(f, ofset, gereken, sifirla=True)


def ped_izi(yol):
    """Pedin içeriğinden parmak izi. İki cihazdaki ped, hiçbir mesaj gönderilip
    açılmadan önce karşılaştırılır; kullanılan bölgeler silindikçe iz değişir."""
    with open(yol, "rb") as f:
        ped_id, _, boyut, _ = _ped_baslik(f)
        h = hashlib.sha512(b"OTIS|ped-izi|" + ped_id + _b(boyut, 8))
        for parca in iter(lambda: f.read(1 << 20), b""):
            h.update(parca)
    return h.digest()[:16]


# Sürüm geçmişi tutan eşitleme klasörleri: eski bir kopya silinmiş değerleri geri getirir.
_BULUT_KLASORLERI = (("onedrive", "OneDrive"), ("dropbox", "Dropbox"), ("google drive", "Google Drive"),
                     ("googledrive", "Google Drive"), ("my drive", "Google Drive"),
                     ("mobile documents", "iCloud"), ("icloud drive", "iCloud"), ("icloud", "iCloud"),
                     ("cloudstorage", "Cloud storage"), ("box sync", "Box"), ("nextcloud", "Nextcloud"),
                     ("owncloud", "ownCloud"), ("pcloud drive", "pCloud"), ("yandex.disk", "Yandex Disk"))


def bulut_klasoru(yol):
    """Yol bilinen bir eşitleme klasörünün içindeyse sağlayıcının adını döner."""
    tam = os.path.realpath(os.path.abspath(yol))
    parcalar = [p.lower() for p in tam.replace("\\", "/").split("/")[:-1]]
    for parca in reversed(parcalar):                    # en içteki klasör en belirleyicidir
        for ad, saglayici in _BULUT_KLASORLERI:
            if parca == ad or parca.startswith(ad + " ") or parca.startswith(ad + "-"):
                return saglayici
    return None


# ---------------------------------------------------------------------------
# KOMUT SATIRI
# ---------------------------------------------------------------------------
def _parmak(kimlik):
    """128 bitlik parmak izini iki ekranda göz ile karşılaştırılacak biçimde yazar."""
    h = kimlik.hex()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


def _bulut_uyar(yollar):
    for yol in yollar:
        saglayici = bulut_klasoru(yol)
        if saglayici:
            print(_t(f"UYARI: {yol} bir {saglayici} klasöründe görünüyor. Bu tür klasörler eski kopyaları saklar; "
                     f"eski bir kopya silinmiş değerleri geri getirir ve ileri gizliliği bozar. "
                     f"Dosyayı eşitlenmeyen, yedeklenmeyen bir klasöre taşı.",
                     f"WARNING: {yol} appears to be in a {saglayici} folder. Such folders keep old copies; "
                     f"an old copy brings deleted values back and breaks forward secrecy. "
                     f"Move the file to a folder that is not synced or backed up."), file=sys.stderr)


def _karsilastir_notu(dosya):
    print(_t(f"Diğer cihazda 'otis durum {dosya}' ile aynı parmak izinin göründüğünü göz ile karşılaştır. "
             f"Farklıysa dosya yolda değiştirilmiştir: kullanma.",
             f"On the other device, check with 'otis status {dosya}' that the same fingerprint appears. "
             f"If it differs, the file was changed on the way: do not use it."))


def _zaman(sn):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(sn))


def _parola(yol):
    """Dosya parola korumalıysa parolayı sorar. Kilit alınmadan önce çağrılır:
    kullanıcı yazarken başka işlemler bekletilmez."""
    with open(yol, encoding="utf-8") as f:
        return getpass.getpass(_t("Parola: ", "Password: ")) if "tuz" in json.load(f) else None


def _yeni_parola(istendi):
    if not istendi:
        return None
    parola = getpass.getpass(_t("Parola: ", "Password: "))
    if getpass.getpass(_t("Parola (tekrar): ", "Password (again): ")) != parola:
        sys.exit(_t("Parolalar aynı değil.", "Passwords do not match."))
    return parola


@contextlib.contextmanager
def _anahtar_oturumu(yol):
    """Anahtarı kilit altında yükler; kilit, blok bitene kadar tutulur."""
    parola = _parola(yol)
    with _kilitli(yol):
        a = Anahtar.yukle(yol, parola)
        if gunlugu_tamamla(a, yol, parola):
            print(_t("Yarıda kalmış bir döndürme tamamlandı.", "An interrupted rotation was completed."))
        yield a, parola


def _anahtar_ac(yol):
    """Durumu değiştirmeyen komutlar için: kilit yalnızca yükleme süresince tutulur."""
    with _anahtar_oturumu(yol) as sonuc:
        return sonuc


def _gonder_cli(girdi, kilitle_fn, uzanti):
    """Dosya verilirse <dosya><uzanti> yazar; yoksa metin sorar, mesajı tek satır basar."""
    if girdi:
        cikti = girdi + uzanti
        if os.path.exists(cikti):
            sys.exit(_t(f"{cikti} zaten var.", f"{cikti} already exists."))
        with open(girdi, "rb") as f:
            mesaj = kilitle_fn(f.read())
        with open(cikti, "xb") as f:
            f.write(mesaj)
        print(_t(f"Kilitlendi: {cikti}", f"Locked: {cikti}"))
    else:
        print(base64.b64encode(kilitle_fn(input(_t("Mesaj: ", "Message: ")).encode("utf-8"))).decode())


def _ac_cli(mesaj, cikti, uzanti, ac_fn):
    """ac_fn(mesaj_baytlari, teslim): teslim(veri) ile açılanı verir, sonra durumu siler."""
    if os.path.isfile(mesaj):
        cikti = cikti or (mesaj[:-len(uzanti)] if mesaj.endswith(uzanti) else mesaj + ".acik")
        if os.path.exists(cikti):
            sys.exit(_t(f"{cikti} zaten var; -o ile başka bir ad ver.", f"{cikti} already exists; choose another name with -o."))
        with open(mesaj, "rb") as f:
            m = f.read()

        def teslim(veri):
            with _gizli_ac(cikti, "xb") as f:
                f.write(veri)
                f.flush()
                os.fsync(f.fileno())
        ac_fn(m, teslim)
        print(_t(f"Açıldı: {cikti}. Bu mesaj bir daha açılamaz.", f"Opened: {cikti}. This message cannot be opened again."))
    else:
        try:
            m = base64.b64decode(mesaj, validate=True)
        except ValueError:
            sys.exit(_t("Bu ne bir dosya ne de geçerli bir metin mesajı.", "This is neither a file nor a valid text message."))
        ac_fn(m, lambda v: print(v.decode("utf-8", "replace")))
        print(_t("(Bu mesaj bir daha açılamaz.)", "(This message cannot be opened again.)"))


def _kutular(yollar):
    for y in yollar:
        if os.path.isdir(y):
            for kok, _, dosyalar in os.walk(y):
                yield from (os.path.join(kok, d) for d in sorted(dosyalar) if d.endswith(".otis"))
        else:
            yield y


def komut_anahtar(x):
    a = Anahtar.yeni()
    a.kaydet(x.dosya, _yeni_parola(x.parola), yeni_dosya=True)
    print(_t(f"Anahtar oluşturuldu: {x.dosya}\n  Parmak izi: {_parmak(a.kimlik)}", f"Key created: {x.dosya}\n  Fingerprint: {_parmak(a.kimlik)}"))
    print(_t("İkinci cihaza bu dosyanın kopyasını ŞİMDİ taşı. Kaybedersen hiçbir kutu açılamaz.", "Copy this file to the second device NOW. If you lose it, no box can be opened."))
    _karsilastir_notu(x.dosya)


def komut_kilitle(x):
    a, _ = _anahtar_ac(x.anahtar)
    cikti = x.cikti or x.girdi + ".otis"
    if os.path.exists(cikti):
        sys.exit(_t(f"{cikti} zaten var.", f"{cikti} already exists."))
    with open(x.girdi, "rb") as g, open(cikti, "x+b") as c:
        adim = kilitle_akis(a, g, c)
    print(_t(f"Kilitlendi: {cikti}  (adım {adim}, konum {a.konum(adim):064x})", f"Locked: {cikti}  (step {adim}, position {a.konum(adim):064x})"))


def komut_ac(x):
    a, _ = _anahtar_ac(x.anahtar)
    cikti = x.cikti or (x.kutu[:-5] if x.kutu.endswith(".otis") else x.kutu + ".acik")
    if os.path.exists(cikti):
        sys.exit(_t(f"{cikti} zaten var; -o ile başka bir ad ver.", f"{cikti} already exists; choose another name with -o."))
    gecici = cikti + ".yariyolda"
    try:
        with open(x.kutu, "rb") as g, _gizli_ac(gecici, "xb") as c:
            adim = ac_akis(a, g, c, os.path.getsize(x.kutu))
    except OtisHatasi as e:
        if os.path.exists(gecici):
            os.remove(gecici)
        sys.exit(_t(f"AÇILAMADI: {e}", f"COULD NOT OPEN: {e}"))
    _degistir(gecici, cikti)
    print(_t(f"Açıldı: {cikti}  (kapak en son {_zaman(a.adim_zamani(adim))} adımına dönmüş)", f"Opened: {cikti}  (lid last rotated to {_zaman(a.adim_zamani(adim))})"))


def komut_dondur(x):
    with _anahtar_oturumu(x.anahtar) as (a, parola):
        onceki = a.adim
        tasinan, erisilemez = dondur(a, x.anahtar, list(_kutular(x.kasa)), parola=parola)
    print(_t(f"{tasinan} kutunun kapağı şimdiki adıma ({a.adim}) taşındı; "
             f"{a.adim - onceki} eski değer silindi.",
             f"Moved the lid(s) of {tasinan} box(es) to the current step ({a.adim}); "
             f"deleted {a.adim - onceki} old values."))
    for yol, neden in erisilemez:
        print(_t(f"  ATLANDI {yol}: {neden}", f"  SKIPPED {yol}: {neden}"))


def komut_durum(x):
    with open(x.anahtar, "rb") as f:
        ped_mi = f.read(len(PED_SIHIR)) == PED_SIHIR
    if ped_mi:
        with open(x.anahtar, "rb") as f:
            _, rol, boyut, imlec = _ped_baslik(f)
        kalan = (boyut // 2 if rol == 0 else boyut) - imlec
        print(_t(f"Tür          : ped ({'A' if rol == 0 else 'B'})", f"Type        : pad ({'A' if rol == 0 else 'B'})"))
        print(_t(f"Parmak izi   : {_parmak(ped_izi(x.anahtar))}   (iki cihazda, hiçbir mesajdan önce aynı olmalı)",
                 f"Fingerprint : {_parmak(ped_izi(x.anahtar))}   (must match on both devices, before any message)"))
        print(_t(f"Bu yönde kalan: {max(kalan, 0)} bayt", f"Left in this direction: {max(kalan, 0)} bytes"))
        return
    with _bozuksa(x.anahtar), open(x.anahtar, encoding="utf-8") as f:
        tur = json.load(f).get("tur")
    if tur == KANAL_TURU:
        parola = _parola(x.anahtar)
        with _kilitli(x.anahtar):
            k = Kanal.yukle(x.anahtar, parola)
        print(_t(f"Tür          : kanal ({'A' if k.yon == 0 else 'B'})", f"Type        : channel ({'A' if k.yon == 0 else 'B'})"))
        print(_t(f"Parmak izi   : {_parmak(k.kimlik)}   (iki cihazda aynı olmalı)", f"Fingerprint : {_parmak(k.kimlik)}   (must match on both devices)"))
        return
    a, _ = _anahtar_ac(x.anahtar)
    print(_t(f"Parmak izi   : {_parmak(a.kimlik)}   (iki cihazda aynı olmalı)", f"Fingerprint : {_parmak(a.kimlik)}   (must match on both devices)"))
    print(_t(f"Durum adımı   : {a.adim}  ({_zaman(a.adim_zamani(a.adim))})", f"State step  : {a.adim}  ({_zaman(a.adim_zamani(a.adim))})"))
    print(_t(f"Şimdiki adım  : {a.adim_simdi()}", f"Current step: {a.adim_simdi()}"))
    print(_t(f"Saklanan düğüm: {len(a._ortu) + 1}  (geçmişe ait hiçbiri yok)", f"Stored nodes: {len(a._ortu) + 1}  (none from the past)"))


def komut_bilgi(x):
    a, _ = _anahtar_ac(x.anahtar)
    with open(x.kutu, "rb") as f:
        try:
            *_, adim = _kapak_ac(a, f.read(BASLIK))
            print(_t(f"Açılabilir. Kapak adımı {adim} ({_zaman(a.adim_zamani(adim))}).", f"Can be opened. Lid step {adim} ({_zaman(a.adim_zamani(adim))})."))
        except OtisHatasi as e:
            print(_t(f"Açılamaz: {e}", f"Cannot be opened: {e}"))


def komut_izle(x):
    a, _ = _anahtar_ac(x.anahtar)
    print(_t(f"Saniyede {HZ} adım; her adım 2^256'lık uzayda gizli bir konuma atlar.", f"{HZ} steps per second; each step jumps to a secret position in a space of 2^256."))
    i = a.adim_simdi()
    onceki_konum, geri = a.konum(i), 0
    for _ in range(x.saniye):
        hedef = i + HZ
        while i < hedef:
            simdi = min(a.adim_simdi(), hedef)
            while i < simdi:
                i += 1
                p, v = a.konum(i), a.deger(i)
                geri += p < onceki_konum
                onceki_konum = p
                if x.hepsi:
                    print(_t(f"adım {i}  konum {p:064x}", f"step {i}  position {p:064x}"))
            time.sleep(0.001)
        print(_t(f"adım {i}  konum {onceki_konum:064x}  değer {v.hex()[:32]}…", f"step {i}  position {onceki_konum:064x}  value {v.hex()[:32]}…"))
    print(_t(f"{x.saniye * HZ} adımın {geri} tanesinde konum geriye, kalanında ileriye atladı.", f"Of {x.saniye * HZ} steps, the position jumped backwards {geri} times and forwards the rest."))


def komut_ped(x):
    ek = None
    if x.ek_entropi:
        with open(x.ek_entropi, "rb") as f:
            ek = f.read(x.boyut)
    ped_olustur(x.a, x.b, x.boyut, ek)
    print(_t(f"Ped oluşturuldu: {x.a} (A) ve {x.b} (B), her yön için {x.boyut // 2 - MUHUR_ANAHTARI} bayta kadar.", f"Pad created: {x.a} (A) and {x.b} (B), up to {x.boyut // 2 - MUHUR_ANAHTARI} bytes in each direction."))
    print(_t(f"  Parmak izi: {_parmak(ped_izi(x.a))}", f"  Fingerprint: {_parmak(ped_izi(x.a))}"))
    print(_t(f"{x.b} dosyasını karşı cihaza taşı ve bu cihazdan sil.", f"Carry {x.b} to the other device and delete it from this one."))
    _karsilastir_notu(x.b)
    print(_t("Ped parmak izi yalnızca hiçbir mesaj gönderilip açılmadan önce karşılaştırılabilir.",
             "A pad fingerprint can only be compared before any message is sent or opened."))


def komut_otp_kilitle(x):
    kalan = []

    def kilitle(veri):
        mesaj, k = otp_kilitle(x.ped, veri)
        kalan.append(k)
        return mesaj
    _gonder_cli(x.girdi, kilitle, ".otp")
    print(_t(f"Kullanılan ped silindi. Bu yönde kalan: {kalan[0]} bayt.", f"Used pad erased. Left in this direction: {kalan[0]} bytes."))


def komut_otp_ac(x):
    _ac_cli(x.mesaj, x.cikti, ".otp", lambda m, teslim: otp_ac(x.ped, m, teslim))


def komut_kanal(x):
    a, b = Kanal.cift()
    parola = _yeni_parola(x.parola)
    if os.path.exists(x.b):
        sys.exit(_t(f"{x.b} zaten var.", f"{x.b} already exists."))
    a.kaydet(x.a, parola, yeni_dosya=True)
    b.kaydet(x.b, parola, yeni_dosya=True)
    print(_t(f"Kanal oluşturuldu: {x.a} (A) ve {x.b} (B).\n  Parmak izi: {_parmak(a.kimlik)}", f"Channel created: {x.a} (A) and {x.b} (B).\n  Fingerprint: {_parmak(a.kimlik)}"))
    print(_t(f"{x.b} dosyasını karşı cihaza taşı ve bu cihazdan sil.", f"Carry {x.b} to the other device and delete it from this one."))
    _karsilastir_notu(x.b)


def komut_gonder(x):
    parola = _parola(x.kanal)

    _gonder_cli(x.girdi, lambda veri: kanal_gonder(x.kanal, veri, parola), ".msj")


def komut_al(x):
    parola = _parola(x.kanal)

    _ac_cli(x.mesaj, x.cikti, ".msj", lambda m, teslim: kanal_al(x.kanal, m, teslim, parola))


def ana():
    p = argparse.ArgumentParser(prog="otis", description=_t(
        "OTIS — Tek sır. İki cihaz. Sonsuz senkronizasyon. (Dil: OTIS_LANG=tr|en)",
        "OTIS — One Secret. Two Devices. Infinite Synchronization. (Language: OTIS_LANG=tr|en)"))
    p.add_argument("--version", action="version", version=f"otis {__version__}")
    alt = p.add_subparsers(dest="komut", required=True)

    def komut(tr, en, yardim_tr, yardim_en, f):
        s = alt.add_parser(tr, aliases=[en], help=_t(yardim_tr, yardim_en))
        s.set_defaults(f=f)
        return s

    def konum(s, ad, tr, en, **k):
        s.add_argument(ad, metavar=_t(tr, en), **k)

    def cikti(s):
        s.add_argument("-o", "--cikti", "--output", dest="cikti", metavar=_t("dosya", "file"))

    def parola(s):
        s.add_argument("--parola", "--password", dest="parola", action="store_true",
                       help=_t("dosyayı parolayla da koru", "also protect the file with a password"))

    s = komut("anahtar", "key", "yeni anahtar oluştur", "create a new key", komut_anahtar)
    konum(s, "dosya", "dosya", "file"); parola(s)
    s = komut("kilitle", "lock", "dosya kilitle", "lock a file", komut_kilitle)
    konum(s, "anahtar", "anahtar", "key"); konum(s, "girdi", "girdi", "input"); cikti(s)
    s = komut("ac", "open", "kutu aç", "open a box", komut_ac)
    konum(s, "anahtar", "anahtar", "key"); konum(s, "kutu", "kutu", "box"); cikti(s)
    s = komut("dondur", "rotate", "kasadaki kapakları şimdiki adıma taşı, eski değerleri sil",
              "move every lid in the vault to the current step, delete old values", komut_dondur)
    konum(s, "anahtar", "anahtar", "key")
    konum(s, "kasa", "kasa", "vault", nargs="+",
          help=_t("kutu dosyaları ya da klasörler", "box files or folders"))
    s = komut("durum", "status", "anahtarın, kanalın ya da pedin durumu ve parmak izi",
              "status and fingerprint of a key, channel or pad", komut_durum)
    konum(s, "anahtar", "dosya", "file")
    s = komut("bilgi", "info", "kutu bu anahtarla açılabilir mi", "can this key open the box", komut_bilgi)
    konum(s, "anahtar", "anahtar", "key"); konum(s, "kutu", "kutu", "box")
    s = komut("izle", "watch", "sırasız atlayan konumları canlı izle",
              "watch positions jump in secret order, live", komut_izle)
    konum(s, "anahtar", "anahtar", "key")
    s.add_argument("--saniye", "--seconds", dest="saniye", type=int, default=3)
    s.add_argument("--hepsi", "--all", dest="hepsi", action="store_true")
    s = komut("ped", "pad", "gerçek OTP kipi: iki cihaz için ped oluştur",
              "true one-time pad mode: create a pad for two devices", komut_ped)
    konum(s, "a", "a", "a"); konum(s, "b", "b", "b")
    s.add_argument("--boyut", "--size", dest="boyut", type=int, default=1 << 20)
    s.add_argument("--ek-entropi", "--extra-entropy", dest="ek_entropi", metavar=_t("dosya", "file"),
                   help=_t("pedle XOR'lanacak ek rastgelelik (ör. donanım üreteci, zar)",
                           "extra randomness XORed into the pad (e.g. hardware generator, dice)"))
    s = komut("otp-kilitle", "pad-lock", "gerçek OTP kipi: mesaj ya da dosya kilitle",
              "true one-time pad mode: lock a message or file", komut_otp_kilitle)
    konum(s, "ped", "ped", "pad"); konum(s, "girdi", "girdi", "input", nargs="?")
    s = komut("otp-ac", "pad-open", "gerçek OTP kipi: mesajı aç (bir kez)",
              "true one-time pad mode: open a message (once)", komut_otp_ac)
    konum(s, "ped", "ped", "pad")
    konum(s, "mesaj", "mesaj", "message", help=_t(".otp dosyası ya da metin mesaj", ".otp file or text message"))
    cikti(s)
    s = komut("kanal", "channel", "mesaj kipi: iki cihaz için kanal oluştur",
              "message mode: create a channel for two devices", komut_kanal)
    konum(s, "a", "a", "a"); konum(s, "b", "b", "b"); parola(s)
    s = komut("gonder", "send", "mesaj kipi: mesaj ya da dosya gönder",
              "message mode: send a message or file", komut_gonder)
    konum(s, "kanal", "kanal", "channel"); konum(s, "girdi", "girdi", "input", nargs="?")
    s = komut("al", "receive", "mesaj kipi: mesajı aç (bir kez)",
              "message mode: open a message (once)", komut_al)
    konum(s, "kanal", "kanal", "channel")
    konum(s, "mesaj", "mesaj", "message", help=_t(".msj dosyası ya da metin mesaj", ".msj file or text message"))
    cikti(s)
    x = p.parse_args()
    _bulut_uyar([getattr(x, ad) for ad in ("dosya", "anahtar", "kanal", "ped", "a", "b") if getattr(x, ad, None)])
    try:
        x.f(x)
    except OtisHatasi as e:
        sys.exit(_t(f"HATA: {e}", f"ERROR: {e}"))
    except OSError as e:
        sys.exit(_t(f"HATA: {e.strerror}: {e.filename}", f"ERROR: {e.strerror}: {e.filename}"))

if __name__ == "__main__":
    ana()
