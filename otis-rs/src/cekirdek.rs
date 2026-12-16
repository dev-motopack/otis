//! OTIS'in kriptografik çekirdeği: HMAC-SHA512, gizli permütasyon, ileri giden
//! ağaç, anahtar, kanal, kapak ve tek kullanımlık polinom mühür.
//!
//! Bütün sırlar `Zeroizing` içinde tutulur: kapsam dışına çıktıklarında bellekleri
//! sıfırlanır. Mühür karşılaştırmaları sabit sürelidir.

use hmac::{Hmac, KeyInit, Mac};
use num_bigint::BigUint;
use sha2::Sha512;
use zeroize::Zeroizing;

pub type Sonuc<T> = Result<T, String>;
/// Bellekten silinen bayt dizisi.
pub type Sir = Zeroizing<Vec<u8>>;
/// Bellekten silinen 64 baytlık HMAC çıktısı.
pub type Sir64 = Zeroizing<[u8; 64]>;

pub const HZ: u128 = 2048;
pub const SIHIR: &[u8] = b"OTIS\x00\x00\x00\x01";
pub const BASLIK: usize = 312;
pub const KNL_SIHIR: &[u8] = b"OTISKNL\x01";
pub const PED_SIHIR: &[u8] = b"OTISPED\x01";
pub const MSJ_SIHIR: &[u8] = b"OTISMSJ\x01";
pub const PED_BASLIK: usize = 41;
pub const MUHUR_ANAHTARI: usize = 132;

// ---------------------------------------------------------------------------
// Temel yapı taşları
// ---------------------------------------------------------------------------
pub fn h(anahtar: &[u8], veri: &[&[u8]]) -> Sir64 {
    let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(anahtar).expect("HMAC her uzunlukta anahtar kabul eder");
    for parca in veri {
        m.update(parca);
    }
    Zeroizing::new(m.finalize().into_bytes().into())
}

/// Sabit süreli karşılaştırma: farkın yeri süreyi etkilemez.
pub fn esit(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0u8, |f, (x, y)| f | (x ^ y))) == 0
}

/// HMAC anahtar akışı; `blok`, 64 baytlık blokların başlangıç numarasıdır.
pub fn akis(anahtar: &[u8], blok: u64, uzunluk: usize) -> Sir {
    let mut cikti = Zeroizing::new(Vec::with_capacity(uzunluk + 64));
    let mut i = blok;
    while cikti.len() < uzunluk {
        cikti.extend_from_slice(&*h(anahtar, &[b"OTIS|akis|", &i.to_be_bytes()]));
        i += 1;
    }
    cikti.truncate(uzunluk);
    cikti
}

pub fn xor(a: &[u8], b: &[u8]) -> Sir {
    Zeroizing::new(a.iter().zip(b).map(|(x, y)| x ^ y).collect())
}

pub fn rastgele(n: usize) -> Sonuc<Sir> {
    let mut b = Zeroizing::new(vec![0u8; n]);
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

pub fn hex(b: &[u8]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(b.len() * 2));
    for x in b {
        s.push(char::from_digit((x >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((x & 15) as u32, 16).unwrap());
    }
    s
}

pub fn hex_coz(s: &str) -> Sonuc<Sir> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err("geçersiz onaltılık değer".into());
    }
    let mut b = Zeroizing::new(Vec::with_capacity(s.len() / 2));
    for i in (0..s.len()).step_by(2) {
        b.push(u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())?);
    }
    Ok(b)
}

pub fn b256((ust, alt): (u128, u128)) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&ust.to_be_bytes());
    b[16..].copy_from_slice(&alt.to_be_bytes());
    b
}

pub fn sayi256(b: &[u8]) -> (u128, u128) {
    (u128::from_be_bytes(b[..16].try_into().unwrap()), u128::from_be_bytes(b[16..32].try_into().unwrap()))
}

// ---------------------------------------------------------------------------
// Gizli permütasyon: 2^256 üzerinde 8 turlu Feistel (yarımlar 128 bit)
// ---------------------------------------------------------------------------
pub struct Permutasyon {
    sira: Sir,
}

impl Permutasyon {
    pub fn yeni(sira: &[u8]) -> Self {
        Permutasyon { sira: Zeroizing::new(sira.to_vec()) }
    }

    fn f(&self, tur: u8, x: u128) -> u128 {
        let d = h(&self.sira, &[b"OTIS|perm|", &[tur], &x.to_be_bytes()]);
        u128::from_be_bytes(d[48..64].try_into().unwrap()) // düşük 128 bit
    }

    pub fn konum(&self, (mut sol, mut sag): (u128, u128)) -> (u128, u128) {
        for t in 0..8u8 {
            let yeni = sol ^ self.f(t, sag);
            sol = sag;
            sag = yeni;
        }
        (sol, sag)
    }

    pub fn adim(&self, (mut sol, mut sag): (u128, u128)) -> (u128, u128) {
        for t in (0..8u8).rev() {
            let onceki_sol = sag ^ self.f(t, sol);
            sag = sol;
            sol = onceki_sol;
        }
        (sol, sag)
    }
}

// ---------------------------------------------------------------------------
// Tek yönlü ağaç (GGM), derinlik 128
// ---------------------------------------------------------------------------
pub struct Dugum {
    pub seviye: u32,
    pub onek: u128,
    pub k: Sir,
}

fn dal(k: &[u8], bit: u8) -> Sir {
    Zeroizing::new(h(k, &[b"OTIS|dal|", &[bit]]).to_vec())
}

/// Düğümden hedef yaprağa iner. Döner: yaprak, hedeften öncesini ve sonrasını
/// kapsayan kardeş düğümler (ikisi de artan sırada).
pub fn in_(k: &[u8], seviye: u32, onek: u128, hedef: u128) -> (Sir, Vec<Dugum>, Vec<Dugum>) {
    let (mut sol, mut sag) = (Vec::new(), Vec::new());
    let (mut k, mut onek, mut seviye) = (Zeroizing::new(k.to_vec()), onek, seviye);
    while seviye < 128 {
        let bit = ((hedef >> (127 - seviye)) & 1) as u8;
        let kardes = Dugum { seviye: seviye + 1, onek: onek.wrapping_mul(2).wrapping_add(1 - bit as u128), k: dal(&k, 1 - bit) };
        if bit == 0 { sag.push(kardes) } else { sol.push(kardes) }
        k = dal(&k, bit);
        onek = onek.wrapping_mul(2).wrapping_add(bit as u128);
        seviye += 1;
    }
    sag.reverse();
    (k, sol, sag)
}

pub fn kapsar(d: &Dugum, adim: u128) -> bool {
    d.seviye == 0 || adim >> (128 - d.seviye) == d.onek
}

pub fn ortu_yaprak(ortu: &[Dugum], adim: u128) -> Option<Sir> {
    let d = ortu.iter().find(|d| kapsar(d, adim))?;
    Some(in_(&d.k, d.seviye, d.onek, adim).0)
}

/// Yalnızca `adim` yaprağını siler; geri kalan her yaprak türetilebilir kalır.
pub fn delik(ortu: Vec<Dugum>, adim: u128) -> Vec<Dugum> {
    let Some(n) = ortu.iter().position(|d| kapsar(d, adim)) else { return ortu };
    let mut ortu = ortu;
    let sonrasi = ortu.split_off(n + 1);
    let d = ortu.pop().unwrap();
    let (_, sol, sag) = in_(&d.k, d.seviye, d.onek, adim);
    ortu.extend(sol);
    ortu.extend(sag);
    ortu.extend(sonrasi);
    ortu
}

pub fn sure_ns() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Anahtar (kasa kipi)
// ---------------------------------------------------------------------------
pub struct Anahtar {
    perm: Permutasyon,
    pub sira: Sir,
    pub kimlik: [u8; 16],
    pub dogum_ns: u128,
    pub adim: u128,
    pub yaprak: Sir,
    pub ortu: Vec<Dugum>,
}

pub fn kimlik(sira: &[u8], etiket: &[u8]) -> [u8; 16] {
    h(sira, &[etiket])[..16].try_into().unwrap()
}

impl Anahtar {
    pub fn kur(sira: Sir, dogum_ns: u128, adim: u128, yaprak: Sir, ortu: Vec<Dugum>) -> Self {
        Anahtar { perm: Permutasyon::yeni(&sira), kimlik: kimlik(&sira, b"OTIS|kimlik"), sira, dogum_ns, adim, yaprak, ortu }
    }

    pub fn yeni() -> Sonuc<Self> {
        let kok = rastgele(64)?;
        let (yaprak, _, ortu) = in_(&kok, 0, 0, 0); // kök hemen unutulur
        Ok(Anahtar::kur(rastgele(64)?, sure_ns(), 0, yaprak, ortu))
    }

    pub fn adim_simdi(&self) -> u128 {
        self.adim.max(sure_ns().saturating_sub(self.dogum_ns) * HZ / 1_000_000_000)
    }

    pub fn adim_zamani_sn(&self, adim: u128) -> f64 {
        self.dogum_ns as f64 / 1e9 + adim as f64 / HZ as f64
    }

    pub fn konum(&self, adim: u128) -> [u8; 32] {
        b256(self.perm.konum((0, adim)))
    }

    /// Konumdan adımı bulur; 2^128'in ötesi sayacın sınırı dışındadır.
    pub fn adim_bul(&self, p: &[u8]) -> Sonuc<u128> {
        match self.perm.adim(sayi256(p)) {
            (0, adim) => Ok(adim),
            _ => Err(crate::t("Adım, sayacın sınırının dışında.", "Step is outside the counter's range.")),
        }
    }

    fn yaprak_bul(&self, adim: u128) -> Sonuc<Sir> {
        if adim == self.adim {
            return Ok(self.yaprak.clone());
        }
        if adim < self.adim {
            return Err(crate::t("Bu adımın değeri silinmiş; geri hesaplanamaz.", "The value of this step has been deleted and cannot be recomputed."));
        }
        ortu_yaprak(&self.ortu, adim).ok_or_else(|| crate::t("Adım, sayacın sınırının dışında.", "Step is outside the counter's range."))
    }

    /// V(i): i şimdiki ya da gelecek bir adım olmalı.
    pub fn deger(&self, adim: u128) -> Sonuc<Sir64> {
        Ok(h(&self.yaprak_bul(adim)?, &[b"OTIS|deger|", &self.konum(adim)]))
    }

    /// Durumu hedef adıma taşır; hedeften önceki her şey silinir.
    pub fn ilerle(&mut self, hedef: u128) -> Sonuc<()> {
        if hedef <= self.adim {
            return Ok(());
        }
        let i = self.ortu.iter().position(|d| kapsar(d, hedef))
            .ok_or_else(|| crate::t("Adım, sayacın sınırının dışında.", "Step is outside the counter's range."))?;
        let (yaprak, _, mut yeni) = { let d = &self.ortu[i]; in_(&d.k, d.seviye, d.onek, hedef) };
        yeni.extend(self.ortu.drain(i + 1..));
        self.ortu = yeni; // eski düğümler burada düşer ve sıfırlanır
        self.yaprak = yaprak;
        self.adim = hedef;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Kanal (mesaj kipi)
// ---------------------------------------------------------------------------
pub struct Kanal {
    perm: Permutasyon,
    pub sira: Sir,
    pub kimlik: [u8; 16],
    pub yon: u8,
    pub gonder: Vec<Dugum>,
    pub al: Vec<Dugum>,
}

impl Kanal {
    pub fn kur(sira: Sir, yon: u8, gonder: Vec<Dugum>, al: Vec<Dugum>) -> Self {
        Kanal { perm: Permutasyon::yeni(&sira), kimlik: kimlik(&sira, b"OTIS|kanal-kimlik"), sira, yon, gonder, al }
    }

    pub fn cift() -> Sonuc<(Kanal, Kanal)> {
        let sira = rastgele(64)?;
        let (ab, ba) = (rastgele(64)?, rastgele(64)?);
        let dugum = |k: &Sir| vec![Dugum { seviye: 0, onek: 0, k: k.clone() }];
        Ok((Kanal::kur(sira.clone(), 0, dugum(&ab), dugum(&ba)), Kanal::kur(sira, 1, dugum(&ba), dugum(&ab))))
    }

    fn anahtarlar(&self, yon: u8, adim: u128, yaprak: &[u8]) -> ([u8; 32], Sir64, Sir64) {
        // 2·adım + yön, 129 bitlik bir sayı olabilir: (üst, alt) olarak tutulur
        let p = b256(self.perm.konum((adim >> 127, (adim << 1) | yon as u128)));
        let v = h(yaprak, &[b"OTIS|mesaj-deger|", &p]);
        (p, h(&*v, &[b"OTIS|mesaj-sifre"]), h(&*v, &[b"OTIS|mesaj-muhur"]))
    }

    /// Mesajı kilitler ve kullanılan yaprağı siler; mesaj ancak durum kaydedildikten sonra cihazdan çıkmalı.
    pub fn gonder(&mut self, veri: &[u8]) -> Sonuc<Vec<u8>> {
        let d = self.gonder.first().ok_or_else(|| crate::t("Kanalın bu yönü tükendi.", "This direction of the channel is used up."))?;
        let adim = if d.seviye == 0 { 0 } else { d.onek << (128 - d.seviye) };
        let yaprak = ortu_yaprak(&self.gonder, adim).unwrap();
        let (p, ks, km) = self.anahtarlar(self.yon, adim, &yaprak);
        self.gonder = delik(std::mem::take(&mut self.gonder), adim);
        let mut m = KNL_SIHIR.to_vec();
        m.extend_from_slice(&p);
        m.extend_from_slice(&xor(veri, &akis(&*ks, 0, veri.len())));
        let muhur = h(&*km, &[&m]);
        m.extend_from_slice(&*muhur);
        Ok(m)
    }

    pub fn al(&mut self, m: &[u8]) -> Sonuc<Sir> {
        if m.len() < 104 || &m[..8] != KNL_SIHIR {
            return Err(crate::t("Bu bir OTIS mesajı değil.", "This is not an OTIS message."));
        }
        let (ust, alt) = self.perm.adim(sayi256(&m[8..40]));
        let (yon, adim) = ((alt & 1) as u8, (alt >> 1) | (ust << 127));
        if ust >> 1 != 0 {
            return Err(crate::t("Bu mesaj zaten açılmış ya da bu kanala ait değil.", "This message has already been opened or does not belong to this channel."));
        }
        if yon == self.yon {
            return Err(crate::t("Bu mesaj bu cihazdan gönderilmiş ya da bu kanala ait değil.", "This message was sent from this device or does not belong to this channel."));
        }
        let yaprak = ortu_yaprak(&self.al, adim)
            .ok_or_else(|| crate::t("Bu mesaj zaten açılmış ya da bu kanala ait değil.", "This message has already been opened or does not belong to this channel."))?;
        let (_, ks, km) = self.anahtarlar(yon, adim, &yaprak);
        let c = &m[40..m.len() - 64];
        if !esit(&*h(&*km, &[&m[..40], c]), &m[m.len() - 64..]) {
            return Err(crate::t("Mühür tutmuyor: mesaj kurcalanmış ya da bu kanala ait değil.", "Tag mismatch: the message was tampered with or does not belong to this channel."));
        }
        self.al = delik(std::mem::take(&mut self.al), adim);
        Ok(xor(c, &akis(&*ks, 0, c.len())))
    }
}

// ---------------------------------------------------------------------------
// Kapak: SİHİR 8 | kimlik 16 | kutu_id 32 | konum p 32 | tuz n 32 |
//        sarılı CK 64 | kapak mührü 64 | gövde mührü 64
// ---------------------------------------------------------------------------
pub fn kapak_yap(a: &Anahtar, adim: u128, kutu_id: &[u8], ck: &[u8], govde_muhru: &[u8]) -> Sonuc<Vec<u8>> {
    let n = rastgele(32)?;
    let v = a.deger(adim)?;
    let mut on = SIHIR.to_vec();
    on.extend_from_slice(&a.kimlik);
    on.extend_from_slice(kutu_id);
    on.extend_from_slice(&a.konum(adim));
    on.extend_from_slice(&n);
    on.extend_from_slice(&xor(ck, &*h(&*h(&*v, &[b"OTIS|kapak-sifre|", &n]), &[b"OTIS|kapak-ped"])));
    let muhur = h(&*h(&*v, &[b"OTIS|kapak-muhur|", &n]), &[&on, govde_muhru]);
    on.extend_from_slice(&*muhur);
    on.extend_from_slice(govde_muhru);
    Ok(on)
}

pub struct AcikKapak {
    pub ck: Sir,
    pub kutu_id: Vec<u8>,
    pub govde_muhru: Vec<u8>,
    pub adim: u128,
}

pub fn kapak_ac(a: &Anahtar, b: &[u8]) -> Sonuc<AcikKapak> {
    if b.len() != BASLIK || &b[..8] != SIHIR {
        return Err(crate::t("Bu bir OTIS kutusu değil.", "This is not an OTIS box."));
    }
    if b[8..24] != a.kimlik {
        return Err(crate::t("Bu kutu başka bir anahtara ait; başka anahtar onu açamaz.", "This box belongs to another key; no other key can open it."));
    }
    let (kutu_id, p, n, sarili, muhur, govde_muhru) =
        (&b[24..56], &b[56..88], &b[88..120], &b[120..184], &b[184..248], &b[248..312]);
    let adim = a.adim_bul(p)?;
    let v = a.deger(adim)?; // adım silinmişse burada hata
    if !esit(&*h(&*h(&*v, &[b"OTIS|kapak-muhur|", n]), &[&b[..184], govde_muhru]), muhur) {
        return Err(crate::t("Kapak mührü tutmuyor: kutu kurcalanmış ya da anahtar yanlış.", "Lid tag mismatch: the box was tampered with or the key is wrong."));
    }
    Ok(AcikKapak {
        ck: xor(sarili, &*h(&*h(&*v, &[b"OTIS|kapak-sifre|", n]), &[b"OTIS|kapak-ped"])),
        kutu_id: kutu_id.to_vec(),
        govde_muhru: govde_muhru.to_vec(),
        adim,
    })
}

pub fn govde_anahtarlari(ck: &[u8], kutu_id: &[u8]) -> (Sir64, Sir64) {
    (h(ck, &[b"OTIS|govde-sifre|", kutu_id]), h(ck, &[b"OTIS|govde-muhur|", kutu_id]))
}

pub fn govde_muhurcu(km: &[u8], kutu_id: &[u8]) -> Hmac<Sha512> {
    let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(km).unwrap();
    m.update(SIHIR);
    m.update(kutu_id);
    m
}

// ---------------------------------------------------------------------------
// Gerçek OTP kipi: 2^521 − 1 cisminde tek kullanımlık polinom mühür
// (büyük sayı aritmetiği sabit süreli değildir; anahtar yalnızca bir kez kullanılır)
// ---------------------------------------------------------------------------
pub fn tek_muhur(anahtar: &[u8], veri: &[u8]) -> Vec<u8> {
    let p = (BigUint::from(1u8) << 521u32) - 1u8;
    let r = BigUint::from_bytes_be(&anahtar[..66]) & &p;
    let s = BigUint::from_bytes_be(&anahtar[66..132]) & &p;
    let mut t = BigUint::from(0u8);
    for blok in veri.chunks(64) {
        t = (t + BigUint::from_bytes_le(blok) + (BigUint::from(1u8) << (8 * blok.len()))) * &r % &p;
    }
    let b = ((t + s) % &p).to_bytes_be();
    let mut cikti = vec![0u8; 66 - b.len()];
    cikti.extend_from_slice(&b);
    cikti
}
