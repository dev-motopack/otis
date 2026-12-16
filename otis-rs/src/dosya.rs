//! Dosyalar: anahtar, kanal ve ped dosyaları; kilitler, atomik yazma, kesinti
//! günlüğü ve kasa işlemleri. Biçimler Python uygulamasıyla birebir aynıdır:
//! bir cihaz Python'u, diğeri bu programı kullanabilir.

use crate::cekirdek::*;
use base64::Engine;
use hmac::Mac;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const ANAHTAR_TURU: &str = "otis-anahtar";
pub const KANAL_TURU: &str = "otis-kanal";
const SCRYPT_N: u8 = 17; // N = 2^17 (OWASP önerisi), r = 8, p = 1
const PARCA: usize = 1 << 20;

fn g<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn bozuk(yol: &str) -> String {
    crate::t(&format!("{yol} bozuk ya da bir OTIS dosyası değil."), &format!("{yol} is corrupted or not an OTIS file."))
}

// ---------------------------------------------------------------------------
// Güvenli dosya işlemleri
// ---------------------------------------------------------------------------
/// Yalnızca sahibinin okuyup yazabileceği (0600) yeni bir dosya açar.
pub fn gizli_ac(yol: &str) -> Sonuc<File> {
    let mut o = OpenOptions::new();
    o.write(true).read(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(yol).map_err(|e| format!("{e}: {yol}"))
}

/// Atomik değiştirme; klasör de diske yazılır, ani kapanmada yeni durum kaybolmaz.
pub fn degistir(gecici: &str, yol: &str) -> Sonuc<()> {
    fs::rename(gecici, yol).map_err(g)?;
    #[cfg(unix)]
    {
        let klasor = Path::new(yol).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(klasor).and_then(|f| f.sync_all()).map_err(g)?;
    }
    Ok(())
}

fn atomik_yaz(yol: &str, icerik: &[u8], gizli: bool) -> Sonuc<()> {
    let gecici = format!("{yol}.{}.yaziliyor", hex(&rastgele(4)?).as_str());
    let mut f = if gizli { gizli_ac(&gecici)? } else { File::create_new(&gecici).map_err(g)? };
    f.write_all(icerik).and_then(|_| f.sync_all()).map_err(g)?;
    drop(f);
    degistir(&gecici, yol)
}

/// Aynı durum dosyasını kullanan işlemleri sıraya sokar (Python'la aynı kilit dosyası):
/// bir değer iki işlem tarafından asla aynı anda seçilemez.
pub fn kilitli<T>(yol: &str, is: impl FnOnce() -> Sonuc<T>) -> Sonuc<T> {
    let f = OpenOptions::new().read(true).append(true).create(true).open(format!("{yol}.kilit")).map_err(g)?;
    f.lock().map_err(g)?;
    let sonuc = is();
    let _ = f.unlock();
    sonuc
}

// ---------------------------------------------------------------------------
// Anahtar ve kanal dosyaları (parolalıysa scrypt + HMAC akışı)
// ---------------------------------------------------------------------------
#[derive(Serialize, Deserialize)]
struct Kayit {
    tur: String,
    kimlik: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tuz: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scrypt_n: Option<u8>,
    gizli: Zeroizing<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    muhur: Option<String>,
}

type OrtuKaydi = Vec<(u32, String, Zeroizing<String>)>;

#[derive(Serialize, Deserialize)]
struct AnahtarGizli {
    sira: Zeroizing<String>,
    dogum_ns: u128,
    adim: u128,
    yaprak: Zeroizing<String>,
    ortu: OrtuKaydi,
}

#[derive(Serialize, Deserialize)]
struct KanalGizli {
    sira: Zeroizing<String>,
    yon: u8,
    gonder: OrtuKaydi,
    al: OrtuKaydi,
}

fn ortu_kodla(ortu: &[Dugum]) -> OrtuKaydi {
    ortu.iter().map(|d| (d.seviye, format!("{:x}", d.onek), hex(&d.k))).collect()
}

fn ortu_coz(liste: &OrtuKaydi) -> Sonuc<Vec<Dugum>> {
    liste.iter().map(|(s, o, k)| {
        if *s > 128 {
            return Err("seviye".to_string());
        }
        Ok(Dugum { seviye: *s, onek: u128::from_str_radix(o, 16).map_err(g)?, k: hex_coz(k)? })
    }).collect()
}

fn parola_anahtari(parola: &str, tuz: &[u8], n: u8) -> Sonuc<Sir> {
    let mut kk = Zeroizing::new(vec![0u8; 128]);
    let p = scrypt::Params::new(n, 8, 1).map_err(g)?;
    scrypt::scrypt(parola.as_bytes(), tuz, &p, &mut kk).map_err(g)?;
    Ok(kk)
}

/// Dosya parola korumalı mı (parola sorulması gerekir mi)?
pub fn parolali_mi(yol: &str) -> Sonuc<bool> {
    let ham = Zeroizing::new(fs::read(yol).map_err(|e| format!("{e}: {yol}"))?);
    let k: Kayit = serde_json::from_slice(&ham).map_err(|_| bozuk(yol))?;
    Ok(k.tuz.is_some())
}

pub fn tur_oku(yol: &str) -> Sonuc<String> {
    let ham = Zeroizing::new(fs::read(yol).map_err(|e| format!("{e}: {yol}"))?);
    let k: Kayit = serde_json::from_slice(&ham).map_err(|_| bozuk(yol))?;
    Ok(k.tur)
}

fn dosya_yaz(yol: &str, tur: &str, kimlik: &[u8], gizli: &[u8], parola: Option<&str>, yeni_dosya: bool) -> Sonuc<()> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut k = Kayit { tur: tur.into(), kimlik: hex(kimlik).to_string(), tuz: None, scrypt_n: None, gizli: Zeroizing::new(String::new()), muhur: None };
    if let Some(parola) = parola {
        let tuz = rastgele(32)?;
        let kk = parola_anahtari(parola, &tuz, SCRYPT_N)?;
        let sifreli = xor(gizli, &akis(&kk[..64], 0, gizli.len()));
        k.tuz = Some(hex(&tuz).to_string());
        k.scrypt_n = Some(SCRYPT_N);
        k.muhur = Some(hex(&*h(&kk[64..], &[&sifreli])).to_string());
        k.gizli = Zeroizing::new(b64.encode(&*sifreli));
    } else {
        k.gizli = Zeroizing::new(b64.encode(gizli));
    }
    if yeni_dosya && Path::new(yol).exists() {
        return Err(crate::t(&format!("{yol} zaten var. Bir anahtarın üzerine asla yazılmaz."), &format!("{yol} already exists. A key is never overwritten.")));
    }
    let mut cikti = Zeroizing::new(Vec::with_capacity(gizli.len() * 2 + 4096));
    serde_json::to_writer_pretty(&mut *cikti, &k).map_err(g)?;
    atomik_yaz(yol, &cikti, true)
}

/// Döner: (gizli içerik, kayıtlı kimlik).
fn dosya_oku(yol: &str, tur: &str, parola: Option<&str>) -> Sonuc<(Sir, String)> {
    let ham = Zeroizing::new(fs::read(yol).map_err(|e| format!("{e}: {yol}"))?);
    let k: Kayit = serde_json::from_slice(&ham).map_err(|_| bozuk(yol))?;
    if k.tur != tur {
        return Err(crate::t(&format!("Bu dosya bir '{tur}' değil."), &format!("This file is not a '{tur}'.")));
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut gizli = Zeroizing::new(b64.decode(k.gizli.as_bytes()).map_err(|_| bozuk(yol))?);
    if let Some(tuz) = &k.tuz {
        let parola = parola.ok_or_else(|| crate::t("Bu dosya parola korumalı.", "This file is password-protected."))?;
        let n = k.scrypt_n.filter(|n| (1..=24).contains(n)).ok_or_else(|| bozuk(yol))?;
        let kk = parola_anahtari(parola, &hex_coz(tuz).map_err(|_| bozuk(yol))?, n)?;
        let muhur = hex_coz(k.muhur.as_deref().ok_or_else(|| bozuk(yol))?).map_err(|_| bozuk(yol))?;
        if !esit(&*h(&kk[64..], &[&gizli]), &muhur) {
            return Err(crate::t("Parola yanlış ya da dosya bozuk.", "Wrong password or corrupted file."));
        }
        gizli = xor(&gizli, &akis(&kk[..64], 0, gizli.len()));
    }
    Ok((gizli, k.kimlik))
}

/// Yazılacak düz metin için baştan yeterli yer: büyürken yeniden ayrılan bellek,
/// eski kopyayı silinmeden geride bırakırdı.
fn kapasite(dugum: usize) -> usize {
    (dugum + 2) * 256 + 1024
}

pub fn anahtar_kaydet(a: &Anahtar, yol: &str, parola: Option<&str>, yeni_dosya: bool) -> Sonuc<()> {
    let gz = AnahtarGizli { sira: hex(&a.sira), dogum_ns: a.dogum_ns, adim: a.adim, yaprak: hex(&a.yaprak), ortu: ortu_kodla(&a.ortu) };
    let mut ham = Zeroizing::new(Vec::with_capacity(kapasite(a.ortu.len())));
    serde_json::to_writer(&mut *ham, &gz).map_err(g)?;
    dosya_yaz(yol, ANAHTAR_TURU, &a.kimlik, &ham, parola, yeni_dosya)
}

pub fn anahtar_yukle(yol: &str, parola: Option<&str>) -> Sonuc<Anahtar> {
    let (ham, kimlik) = dosya_oku(yol, ANAHTAR_TURU, parola)?;
    let gz: AnahtarGizli = serde_json::from_slice(&ham).map_err(|_| bozuk(yol))?;
    let (sira, yaprak) = (hex_coz(&gz.sira).map_err(|_| bozuk(yol))?, hex_coz(&gz.yaprak).map_err(|_| bozuk(yol))?);
    if sira.len() != 64 || yaprak.len() != 64 {
        return Err(bozuk(yol));
    }
    let a = Anahtar::kur(sira, gz.dogum_ns, gz.adim, yaprak, ortu_coz(&gz.ortu).map_err(|_| bozuk(yol))?);
    if hex(&a.kimlik).as_str() != kimlik {
        return Err(crate::t("Anahtar dosyası bozuk (kimlik tutmuyor).", "Key file is corrupted (fingerprint mismatch)."));
    }
    Ok(a)
}

pub fn kanal_kaydet(k: &Kanal, yol: &str, parola: Option<&str>, yeni_dosya: bool) -> Sonuc<()> {
    let gz = KanalGizli { sira: hex(&k.sira), yon: k.yon, gonder: ortu_kodla(&k.gonder), al: ortu_kodla(&k.al) };
    let mut ham = Zeroizing::new(Vec::with_capacity(kapasite(k.gonder.len() + k.al.len())));
    serde_json::to_writer(&mut *ham, &gz).map_err(g)?;
    dosya_yaz(yol, KANAL_TURU, &k.kimlik, &ham, parola, yeni_dosya)
}

pub fn kanal_yukle(yol: &str, parola: Option<&str>) -> Sonuc<Kanal> {
    let (ham, kimlik) = dosya_oku(yol, KANAL_TURU, parola)?;
    let gz: KanalGizli = serde_json::from_slice(&ham).map_err(|_| bozuk(yol))?;
    let sira = hex_coz(&gz.sira).map_err(|_| bozuk(yol))?;
    if sira.len() != 64 || gz.yon > 1 {
        return Err(bozuk(yol));
    }
    let k = Kanal::kur(sira, gz.yon, ortu_coz(&gz.gonder).map_err(|_| bozuk(yol))?, ortu_coz(&gz.al).map_err(|_| bozuk(yol))?);
    if hex(&k.kimlik).as_str() != kimlik {
        return Err(crate::t("Kanal dosyası bozuk (kimlik tutmuyor).", "Channel file is corrupted (fingerprint mismatch)."));
    }
    Ok(k)
}

/// Kilit altında yükler, gönderir ve kaydeder; mesaj, kullanılan yaprak diskten silindikten sonra döner.
pub fn kanal_gonder(yol: &str, veri: &[u8], parola: Option<&str>) -> Sonuc<Vec<u8>> {
    kilitli(yol, || {
        let mut k = kanal_yukle(yol, parola)?;
        let m = k.gonder(veri)?;
        kanal_kaydet(&k, yol, parola, false)?;
        Ok(m)
    })
}

/// Kilit altında açar, teslim eder, sonra yaprağı silip kaydeder.
pub fn kanal_al(yol: &str, m: &[u8], teslim: impl FnOnce(&[u8]) -> Sonuc<()>, parola: Option<&str>) -> Sonuc<()> {
    kilitli(yol, || {
        let mut k = kanal_yukle(yol, parola)?;
        teslim(&k.al(m)?)?;
        kanal_kaydet(&k, yol, parola, false)
    })
}

// ---------------------------------------------------------------------------
// Kasa: kilitle, aç, döndür, kesinti günlüğü
// ---------------------------------------------------------------------------
pub fn kilitle_akis(a: &Anahtar, giris: &mut impl Read, cikis: &mut (impl Write + Seek)) -> Sonuc<u128> {
    let adim = a.adim_simdi();
    let (ck, kutu_id) = (rastgele(64)?, rastgele(32)?);
    let (ks, km) = govde_anahtarlari(&ck, &kutu_id);
    let mut muhur = govde_muhurcu(&*km, &kutu_id);
    cikis.write_all(&[0u8; BASLIK]).map_err(g)?;
    let mut parca = Zeroizing::new(vec![0u8; PARCA]);
    let mut blok = 0u64;
    loop {
        let n = tam_oku(giris, &mut parca)?;
        if n == 0 {
            break;
        }
        let c = xor(&parca[..n], &akis(&*ks, blok, n));
        blok += n.div_ceil(64) as u64;
        muhur.update(&c);
        cikis.write_all(&c).map_err(g)?;
    }
    let gm: [u8; 64] = muhur.finalize().into_bytes().into();
    cikis.seek(SeekFrom::Start(0)).map_err(g)?;
    cikis.write_all(&kapak_yap(a, adim, &kutu_id, &ck, &gm)?).map_err(g)?;
    Ok(adim)
}

fn tam_oku(giris: &mut impl Read, buf: &mut [u8]) -> Sonuc<usize> {
    let mut n = 0;
    while n < buf.len() {
        match giris.read(&mut buf[n..]).map_err(g)? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Önce kapak, sonra gövdenin tamamı doğrulanır; ancak ondan sonra açılır.
pub fn ac_akis(a: &Anahtar, giris: &mut (impl Read + Seek), cikis: &mut impl Write, boy: u64) -> Sonuc<u128> {
    if boy < BASLIK as u64 {
        return Err(crate::t("Kutu bozuk (çok kısa).", "Box is corrupted (too short)."));
    }
    let mut b = [0u8; BASLIK];
    giris.read_exact(&mut b).map_err(g)?;
    let k = kapak_ac(a, &b)?;
    let (ks, km) = govde_anahtarlari(&k.ck, &k.kutu_id);
    let mut muhur = govde_muhurcu(&*km, &k.kutu_id);
    let mut parca = Zeroizing::new(vec![0u8; PARCA]);
    loop {
        let n = tam_oku(giris, &mut parca)?;
        if n == 0 {
            break;
        }
        muhur.update(&parca[..n]);
    }
    if !esit(&muhur.finalize().into_bytes(), &k.govde_muhru) {
        return Err(crate::t("Gövde mührü tutmuyor: kutu kurcalanmış.", "Body tag mismatch: the box was tampered with."));
    }
    giris.seek(SeekFrom::Start(BASLIK as u64)).map_err(g)?;
    let mut blok = 0u64;
    loop {
        let n = tam_oku(giris, &mut parca)?;
        if n == 0 {
            break;
        }
        cikis.write_all(&xor(&parca[..n], &akis(&*ks, blok, n))).map_err(g)?;
        blok += n.div_ceil(64) as u64;
    }
    Ok(k.adim)
}

fn baslik_yaz(yol: &str, baslik: &[u8]) -> Sonuc<()> {
    let mut f = OpenOptions::new().write(true).open(yol).map_err(g)?;
    f.write_all(baslik).and_then(|_| f.sync_all()).map_err(g)
}

fn gunluk_yolu(anahtar_yolu: &str) -> String {
    format!("{anahtar_yolu}.gunluk")
}

#[derive(Serialize, Deserialize)]
struct Gunluk {
    hedef: u128,
    kapaklar: std::collections::BTreeMap<String, String>,
}

/// Kasadaki kutuların kapaklarını hedef adıma taşır, sonra anahtarı ilerletir.
/// Sıra: yeni kapaklar → günlük (atomik) → kutular → anahtar (atomik) → günlük silinir.
/// Döner: (taşınan kutu sayısı, açılamayan kutular ve nedenleri).
pub fn dondur(a: &mut Anahtar, anahtar_yolu: &str, kutular: &[String], parola: Option<&str>) -> Sonuc<(usize, Vec<(String, String)>)> {
    let mut acik = std::collections::BTreeMap::new();
    let mut erisilemez = Vec::new();
    for yol in kutular {
        let mut b = vec![0u8; BASLIK];
        let okundu = File::open(yol).and_then(|mut f| f.read_exact(&mut b)).map_err(g);
        match okundu.and_then(|_| kapak_ac(a, &b)) {
            Ok(k) => {
                let gercek = fs::canonicalize(yol).map_err(g)?.to_string_lossy().into_owned();
                acik.insert(gercek, k); // kısayollar tek kutu sayılır
            }
            Err(e) => erisilemez.push((yol.clone(), e)),
        }
    }
    // Hedef, kasadaki en ileri kapaktan geride olamaz (saat farkına karşı).
    let hedef = acik.values().map(|k| k.adim).fold(a.adim_simdi(), u128::max);
    let mut yeni = std::collections::BTreeMap::new();
    for (y, k) in &acik {
        yeni.insert(y.clone(), kapak_yap(a, hedef, &k.kutu_id, &k.ck, &k.govde_muhru)?);
    }
    let gunluk = Gunluk { hedef, kapaklar: yeni.iter().map(|(y, b)| (y.clone(), hex(b).to_string())).collect() };
    atomik_yaz(&gunluk_yolu(anahtar_yolu), &serde_json::to_vec(&gunluk).map_err(g)?, false)?;
    for (y, b) in &yeni {
        baslik_yaz(y, b)?;
    }
    a.ilerle(hedef)?;
    anahtar_kaydet(a, anahtar_yolu, parola, false)?;
    fs::remove_file(gunluk_yolu(anahtar_yolu)).map_err(g)?;
    Ok((yeni.len(), erisilemez))
}

/// Yarıda kalmış bir döndürmeyi (Python ya da bu program bırakmış olabilir) bitirir.
pub fn gunlugu_tamamla(a: &mut Anahtar, anahtar_yolu: &str, parola: Option<&str>) -> Sonuc<bool> {
    let yol = gunluk_yolu(anahtar_yolu);
    if !Path::new(&yol).exists() {
        return Ok(false);
    }
    let gn: Gunluk = serde_json::from_slice(&fs::read(&yol).map_err(g)?).map_err(|_| bozuk(&yol))?;
    for (y, b) in &gn.kapaklar {
        if Path::new(y).exists() {
            baslik_yaz(y, &hex_coz(b).map_err(|_| bozuk(&yol))?)?;
        }
    }
    a.ilerle(gn.hedef)?;
    anahtar_kaydet(a, anahtar_yolu, parola, false)?;
    fs::remove_file(&yol).map_err(g)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Gerçek OTP kipi
// Ped:    SİHİR 8 | ped_id 16 | rol 1 | boyut 8 | gönderim imleci 8 | ped …
// Mesaj:  SİHİR 8 | ped_id 16 | yön 1 | ofset 8 | uzunluk 8 | C | mühür 66
// ---------------------------------------------------------------------------
pub struct PedBaslik {
    pub ped_id: [u8; 16],
    pub rol: u8,
    pub boyut: u64,
    pub imlec: u64,
}

pub fn ped_baslik(f: &mut File) -> Sonuc<PedBaslik> {
    let mut b = [0u8; PED_BASLIK];
    f.seek(SeekFrom::Start(0)).map_err(g)?;
    if f.read_exact(&mut b).is_err() || &b[..8] != PED_SIHIR || b[24] > 1 {
        return Err(crate::t("Bu bir OTIS ped dosyası değil.", "This is not an OTIS pad file."));
    }
    Ok(PedBaslik {
        ped_id: b[8..24].try_into().unwrap(),
        rol: b[24],
        boyut: u64::from_be_bytes(b[25..33].try_into().unwrap()),
        imlec: u64::from_be_bytes(b[33..41].try_into().unwrap()),
    })
}

fn bolge_oku(f: &mut File, ofset: u64, uzunluk: usize) -> Sonuc<Sir> {
    let mut b = Zeroizing::new(vec![0u8; uzunluk]);
    f.seek(SeekFrom::Start(PED_BASLIK as u64 + ofset)).map_err(g)?;
    f.read_exact(&mut b).map_err(|_| crate::t("Ped bozuk (kısa).", "Pad is corrupted (too short)."))?;
    Ok(b)
}

fn bolge_sil(f: &mut File, ofset: u64, uzunluk: usize) -> Sonuc<()> {
    f.seek(SeekFrom::Start(PED_BASLIK as u64 + ofset)).map_err(g)?;
    f.write_all(&vec![0u8; uzunluk]).and_then(|_| f.sync_all()).map_err(g)
}

pub fn ped_olustur(yol_a: &str, yol_b: &str, boyut: u64, ek_entropi: Option<&[u8]>) -> Sonuc<()> {
    if boyut < 2 * (MUHUR_ANAHTARI as u64 + 1) {
        return Err(crate::t("Ped çok küçük.", "Pad is too small."));
    }
    for yol in [yol_a, yol_b] {
        if Path::new(yol).exists() {
            return Err(crate::t(&format!("{yol} zaten var."), &format!("{yol} already exists.")));
        }
    }
    let mut ped = rastgele(boyut as usize)?;
    if let Some(ek) = ek_entropi {
        if (ek.len() as u64) < boyut {
            return Err(crate::t(&format!("Ek entropi en az ped kadar ({boyut} bayt) olmalı."), &format!("Extra entropy must be at least as long as the pad ({boyut} bytes).")));
        }
        ped = xor(&ped, ek);
    }
    let ped_id = rastgele(16)?;
    for (yol, rol) in [(yol_a, 0u8), (yol_b, 1u8)] {
        let mut f = gizli_ac(yol)?;
        let mut b = PED_SIHIR.to_vec();
        b.extend_from_slice(&ped_id);
        b.push(rol);
        b.extend_from_slice(&boyut.to_be_bytes());
        b.extend_from_slice(&(rol as u64 * (boyut / 2)).to_be_bytes());
        f.write_all(&b).and_then(|_| f.write_all(&ped)).and_then(|_| f.sync_all()).map_err(g)?;
    }
    Ok(())
}

/// Döner: (mesaj, bu yönde kalan bayt).
pub fn otp_kilitle(ped_yolu: &str, veri: &[u8]) -> Sonuc<(Vec<u8>, u64)> {
    kilitli(ped_yolu, || {
        let mut f = OpenOptions::new().read(true).write(true).open(ped_yolu).map_err(g)?;
        let b = ped_baslik(&mut f)?;
        let son = if b.rol == 0 { b.boyut / 2 } else { b.boyut };
        let gereken = MUHUR_ANAHTARI as u64 + veri.len() as u64;
        if b.imlec + gereken > son {
            let kalan = son.saturating_sub(b.imlec);
            return Err(crate::t(&format!("Pedin bu yönü tükendi (kalan {kalan} bayt). Yeni ped gerekir."), &format!("This direction of the pad is used up ({kalan} bytes left). A new pad is needed.")));
        }
        let bolge = bolge_oku(&mut f, b.imlec, gereken as usize)?;
        f.seek(SeekFrom::Start(33)).map_err(g)?; // önce imleç ilerler: bölge bir daha seçilemez
        f.write_all(&(b.imlec + gereken).to_be_bytes()).map_err(g)?;
        bolge_sil(&mut f, b.imlec, gereken as usize)?; // sonra bölge silinir
        let mut m = MSJ_SIHIR.to_vec();
        m.extend_from_slice(&b.ped_id);
        m.push(b.rol);
        m.extend_from_slice(&b.imlec.to_be_bytes());
        m.extend_from_slice(&(veri.len() as u64).to_be_bytes());
        m.extend_from_slice(&xor(veri, &bolge[MUHUR_ANAHTARI..]));
        let muhur = tek_muhur(&bolge[..MUHUR_ANAHTARI], &m);
        m.extend_from_slice(&muhur);
        Ok((m, son - b.imlec - gereken))
    })
}

/// Mesajı doğrular, açar, teslim eder, sonra ped bölgesini siler.
pub fn otp_ac(ped_yolu: &str, m: &[u8], teslim: impl FnOnce(&[u8]) -> Sonuc<()>) -> Sonuc<()> {
    if m.len() < PED_BASLIK + 66 || &m[..8] != MSJ_SIHIR {
        return Err(crate::t("Bu bir OTIS OTP mesajı değil.", "This is not an OTIS one-time pad message."));
    }
    let (yon, ofset, uzunluk) = (m[24], u64::from_be_bytes(m[25..33].try_into().unwrap()), u64::from_be_bytes(m[33..41].try_into().unwrap()));
    let (c, muhur) = (&m[PED_BASLIK..m.len() - 66], &m[m.len() - 66..]);
    kilitli(ped_yolu, || {
        let mut f = OpenOptions::new().read(true).write(true).open(ped_yolu).map_err(g)?;
        let b = ped_baslik(&mut f)?;
        if m[8..24] != b.ped_id {
            return Err(crate::t("Bu mesaj başka bir pede ait.", "This message belongs to another pad."));
        }
        if yon == b.rol {
            return Err(crate::t("Bu mesajı bu cihaz göndermiş; yalnızca karşı cihaz açabilir.", "This message was sent by this device; only the other device can open it."));
        }
        let (alt, ust) = if yon == 0 { (0, b.boyut / 2) } else { (b.boyut / 2, b.boyut) };
        let gereken = (MUHUR_ANAHTARI as u64).checked_add(uzunluk);
        let gecerli = gereken.is_some_and(|gr| c.len() as u64 == uzunluk && alt <= ofset && gr <= ust && ofset <= ust - gr);
        if !gecerli {
            return Err(crate::t("Mesaj bozuk.", "Message is corrupted."));
        }
        let gereken = gereken.unwrap() as usize;
        let bolge = bolge_oku(&mut f, ofset, gereken)?;
        if bolge[..MUHUR_ANAHTARI].iter().all(|&x| x == 0) {
            return Err(crate::t("Bu mesaj zaten okunmuş; pedin bu bölgesi silindi.", "This message has already been read; this part of the pad has been erased."));
        }
        if !esit(&tek_muhur(&bolge[..MUHUR_ANAHTARI], &m[..m.len() - 66]), muhur) {
            return Err(crate::t("Mühür tutmuyor: mesaj kurcalanmış.", "Tag mismatch: the message was tampered with."));
        }
        teslim(&xor(c, &bolge[MUHUR_ANAHTARI..]))?;
        bolge_sil(&mut f, ofset, gereken)
    })
}

/// Pedin içeriğinden parmak izi (Python'daki ped_izi ile aynı).
pub fn ped_izi(yol: &str) -> Sonuc<[u8; 16]> {
    use sha2::Digest;
    let mut f = File::open(yol).map_err(g)?;
    let b = ped_baslik(&mut f)?;
    let mut hs = sha2::Sha512::new();
    hs.update(b"OTIS|ped-izi|");
    hs.update(b.ped_id);
    hs.update(b.boyut.to_be_bytes());
    let mut parca = Zeroizing::new(vec![0u8; PARCA]);
    loop {
        let n = tam_oku(&mut f, &mut parca)?;
        if n == 0 {
            break;
        }
        hs.update(&parca[..n]);
    }
    Ok(hs.finalize()[..16].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Sürüm geçmişi tutan eşitleme klasörleri (Python'la aynı liste)
// ---------------------------------------------------------------------------
const BULUT: &[(&str, &str)] = &[
    ("onedrive", "OneDrive"), ("dropbox", "Dropbox"), ("google drive", "Google Drive"),
    ("googledrive", "Google Drive"), ("my drive", "Google Drive"), ("mobile documents", "iCloud"),
    ("icloud drive", "iCloud"), ("icloud", "iCloud"), ("cloudstorage", "Cloud storage"),
    ("box sync", "Box"), ("nextcloud", "Nextcloud"), ("owncloud", "ownCloud"),
    ("pcloud drive", "pCloud"), ("yandex.disk", "Yandex Disk"),
];

pub fn bulut_klasoru(yol: &str) -> Option<&'static str> {
    let p = Path::new(yol);
    let tam: PathBuf = fs::canonicalize(p).ok()
        .or_else(|| p.parent().and_then(|k| fs::canonicalize(if k.as_os_str().is_empty() { Path::new(".") } else { k }).ok()).map(|k| k.join(p.file_name().unwrap_or_default())))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default().join(p));
    let parcalar: Vec<String> = tam.parent()?.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    for parca in parcalar.iter().rev() {
        for (ad, saglayici) in BULUT {
            if parca == ad || parca.starts_with(&format!("{ad} ")) || parca.starts_with(&format!("{ad}-")) {
                return Some(saglayici);
            }
        }
    }
    None
}
