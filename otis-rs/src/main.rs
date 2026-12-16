//! otis-dogrula — OTIS'in ikinci, bağımsız uygulaması (açma tarafı).
//!
//! Python uygulamasının kodu kullanılmadan, yalnızca DESIGN.md'deki tanımdan
//! yazılmıştır. Görevi: Python'un ürettiği kutuları, kanal mesajlarını ve OTP
//! mesajlarını açmak ve test vektörlerini yeniden üretmek. İki uygulama aynı
//! sonucu veriyorsa, tanımdaki ya da koddaki bir yanlışlık yakalanmış olur.
//!
//! Bu araç hiçbir dosyayı değiştirmez; yalnızca okur ve açılan içeriği
//! standart çıktıya yazar. Parola gerekiyorsa OTIS_PAROLA ortam değişkeninden okunur.
//!
//!   otis-dogrula vektor <test_vektorleri.json>
//!   otis-dogrula kutu   <anahtar>  <kutu.otis>
//!   otis-dogrula mesaj  <kanal>    <mesaj.msj>
//!   otis-dogrula otp    <ped>      <mesaj.otp>

use base64::Engine;
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use serde_json::Value;
use sha2::Sha512;
use std::io::Write;
use std::process::ExitCode;

type Sonuc<T> = Result<T, String>;

// ---------------------------------------------------------------------------
// Temel yapı taşları
// ---------------------------------------------------------------------------
fn h(anahtar: &[u8], veri: &[&[u8]]) -> [u8; 64] {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(anahtar).expect("HMAC her uzunlukta anahtar kabul eder");
    for parca in veri {
        m.update(parca);
    }
    m.finalize().into_bytes().into()
}

fn esit(a: &[u8], b: &[u8]) -> bool {
    // sabit zamanlı karşılaştırma
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |f, (x, y)| f | (x ^ y)) == 0
}

fn akis(anahtar: &[u8], uzunluk: usize) -> Vec<u8> {
    let mut cikti = Vec::with_capacity(uzunluk + 64);
    let mut blok: u64 = 0;
    while cikti.len() < uzunluk {
        cikti.extend_from_slice(&h(anahtar, &[b"OTIS|akis|", &blok.to_be_bytes()]));
        blok += 1;
    }
    cikti.truncate(uzunluk);
    cikti
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

fn hex(s: &str) -> Sonuc<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err("tek uzunlukta onaltılık değer".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn u128_hex(s: &str) -> Sonuc<u128> {
    u128::from_str_radix(s, 16).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Gizli permütasyon: 2^256 üzerinde 8 turlu Feistel (yarımlar 128 bit)
// ---------------------------------------------------------------------------
struct Permutasyon {
    sira: Vec<u8>,
}

impl Permutasyon {
    fn f(&self, tur: u8, x: u128) -> u128 {
        let d = h(&self.sira, &[b"OTIS|perm|", &[tur], &x.to_be_bytes()]);
        u128::from_be_bytes(d[48..64].try_into().unwrap()) // düşük 128 bit
    }

    /// konum = π(adım); 256 bitlik sayılar (üst, alt) olarak tutulur.
    fn konum(&self, (mut sol, mut sag): (u128, u128)) -> (u128, u128) {
        for t in 0..8u8 {
            let yeni = sol ^ self.f(t, sag);
            sol = sag;
            sag = yeni;
        }
        (sol, sag)
    }

    fn adim(&self, (mut sol, mut sag): (u128, u128)) -> (u128, u128) {
        for t in (0..8u8).rev() {
            let onceki_sol = sag ^ self.f(t, sol);
            sag = sol;
            sol = onceki_sol;
        }
        (sol, sag)
    }
}

fn b256((ust, alt): (u128, u128)) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&ust.to_be_bytes());
    b[16..].copy_from_slice(&alt.to_be_bytes());
    b
}

fn sayi256(b: &[u8]) -> (u128, u128) {
    (u128::from_be_bytes(b[..16].try_into().unwrap()), u128::from_be_bytes(b[16..32].try_into().unwrap()))
}

// ---------------------------------------------------------------------------
// Tek yönlü ağaç (GGM), derinlik 128
// ---------------------------------------------------------------------------
struct Dugum {
    seviye: u32,
    onek: u128,
    anahtar: Vec<u8>,
}

fn kapsar(d: &Dugum, adim: u128) -> bool {
    d.seviye == 0 || adim >> (128 - d.seviye) == d.onek
}

fn yaprak(ortu: &[Dugum], adim: u128) -> Option<Vec<u8>> {
    let d = ortu.iter().find(|d| kapsar(d, adim))?;
    let mut k = d.anahtar.clone();
    for s in d.seviye..128 {
        let bit = ((adim >> (127 - s)) & 1) as u8;
        k = h(&k, &[b"OTIS|dal|", &[bit]]).to_vec();
    }
    Some(k)
}

fn ortu_oku(v: &Value) -> Sonuc<Vec<Dugum>> {
    v.as_array()
        .ok_or("örtü bir liste değil")?
        .iter()
        .map(|d| {
            Ok(Dugum {
                seviye: d[0].as_u64().ok_or("seviye")? as u32,
                onek: u128_hex(d[1].as_str().ok_or("önek")?)?,
                anahtar: hex(d[2].as_str().ok_or("anahtar")?)?,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Anahtar / kanal dosyası (parolalıysa scrypt N=2^n, r=8, p=1)
// ---------------------------------------------------------------------------
fn dosya_oku(yol: &str, tur: &str) -> Sonuc<Value> {
    let kayit: Value = serde_json::from_slice(&std::fs::read(yol).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if kayit["tur"] != tur {
        return Err(format!("bu dosya bir '{tur}' değil"));
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut ham = b64.decode(kayit["gizli"].as_str().ok_or("gizli alan yok")?).map_err(|e| e.to_string())?;
    if let Some(tuz) = kayit["tuz"].as_str() {
        let parola = std::env::var("OTIS_PAROLA").map_err(|_| "dosya parolalı; OTIS_PAROLA gerekli")?;
        let n = kayit["scrypt_n"].as_u64().ok_or("scrypt_n yok")? as u8;
        let mut kk = [0u8; 128]; // çıktı uzunluğu bu arabellekten gelir; Params'taki 64 yalnızca PHC biçimi içindir
        scrypt::scrypt(parola.as_bytes(), &hex(tuz)?, &scrypt::Params::new(n, 8, 1, 64).map_err(|e| e.to_string())?, &mut kk)
            .map_err(|e| e.to_string())?;
        if !esit(&h(&kk[64..], &[&ham]), &hex(kayit["muhur"].as_str().ok_or("mühür yok")?)?) {
            return Err("parola yanlış ya da dosya bozuk".into());
        }
        ham = xor(&ham, &akis(&kk[..64], ham.len()));
    }
    serde_json::from_slice(&ham).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Kasa kipi: kutu aç
// ---------------------------------------------------------------------------
const SIHIR: &[u8] = b"OTIS\x00\x00\x00\x01";

fn kutu_ac(anahtar_yolu: &str, kutu: &[u8]) -> Sonuc<Vec<u8>> {
    let g = dosya_oku(anahtar_yolu, "otis-anahtar")?;
    let sira = hex(g["sira"].as_str().ok_or("sira")?)?;
    let perm = Permutasyon { sira: sira.clone() };
    if kutu.len() < 312 || &kutu[..8] != SIHIR {
        return Err("bu bir OTIS kutusu değil".into());
    }
    if !esit(&kutu[8..24], &h(&sira, &[b"OTIS|kimlik"])[..16]) {
        return Err("kutu başka bir anahtara ait".into());
    }
    let (kutu_id, p, n, sarili, muhur, govde_muhru) =
        (&kutu[24..56], &kutu[56..88], &kutu[88..120], &kutu[120..184], &kutu[184..248], &kutu[248..312]);
    let (ust, adim) = perm.adim(sayi256(p));
    let durum = g["adim"].as_u64().ok_or("adım")? as u128;
    if ust != 0 || adim < durum {
        return Err("bu adımın değeri silinmiş ya da sınır dışında".into());
    }
    let yaprak = if adim == durum {
        hex(g["yaprak"].as_str().ok_or("yaprak")?)?
    } else {
        yaprak(&ortu_oku(&g["ortu"])?, adim).ok_or("adım örtünün dışında")?.to_vec()
    };
    let v = h(&yaprak, &[b"OTIS|deger|", p]);
    if !esit(&h(&h(&v, &[b"OTIS|kapak-muhur|", n]), &[&kutu[..184], govde_muhru]), muhur) {
        return Err("kapak mührü tutmuyor".into());
    }
    let ck = xor(sarili, &h(&h(&v, &[b"OTIS|kapak-sifre|", n]), &[b"OTIS|kapak-ped"]));
    let govde = &kutu[312..];
    let km = h(&ck, &[b"OTIS|govde-muhur|", kutu_id]);
    if !esit(&h(&km, &[SIHIR, kutu_id, govde]), govde_muhru) {
        return Err("gövde mührü tutmuyor".into());
    }
    Ok(xor(govde, &akis(&h(&ck, &[b"OTIS|govde-sifre|", kutu_id]), govde.len())))
}

// ---------------------------------------------------------------------------
// Mesaj kipi: mesaj aç (durumu değiştirmeden)
// ---------------------------------------------------------------------------
fn mesaj_ac(kanal_yolu: &str, m: &[u8]) -> Sonuc<Vec<u8>> {
    let g = dosya_oku(kanal_yolu, "otis-kanal")?;
    let perm = Permutasyon { sira: hex(g["sira"].as_str().ok_or("sira")?)? };
    if m.len() < 104 || &m[..8] != b"OTISKNL\x01" {
        return Err("bu bir OTIS mesajı değil".into());
    }
    let (ust, alt) = perm.adim(sayi256(&m[8..40]));
    let (yon, adim) = (alt & 1, (alt >> 1) | (ust << 127));
    if ust >> 1 != 0 || yon == g["yon"].as_u64().ok_or("yön")? as u128 {
        return Err("mesaj bu kanala ait değil".into());
    }
    let yaprak = yaprak(&ortu_oku(&g["al"])?, adim).ok_or("mesaj zaten açılmış ya da bu kanala ait değil")?;
    let v = h(&yaprak, &[b"OTIS|mesaj-deger|", &m[8..40]]);
    let c = &m[40..m.len() - 64];
    if !esit(&h(&h(&v, &[b"OTIS|mesaj-muhur"]), &[&m[..40], c]), &m[m.len() - 64..]) {
        return Err("mühür tutmuyor".into());
    }
    Ok(xor(c, &akis(&h(&v, &[b"OTIS|mesaj-sifre"]), c.len())))
}

// ---------------------------------------------------------------------------
// Gerçek OTP kipi: mesaj aç (pedi değiştirmeden)
// ---------------------------------------------------------------------------
fn tek_muhur(anahtar: &[u8], veri: &[u8]) -> Vec<u8> {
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

fn otp_ac(ped_yolu: &str, m: &[u8]) -> Sonuc<Vec<u8>> {
    let ped = std::fs::read(ped_yolu).map_err(|e| e.to_string())?;
    if ped.len() < 41 || &ped[..8] != b"OTISPED\x01" || m.len() < 107 || &m[..8] != b"OTISMSJ\x01" {
        return Err("geçersiz ped ya da mesaj".into());
    }
    if !esit(&m[8..24], &ped[8..24]) || m[24] == ped[24] {
        return Err("mesaj bu pede ait değil ya da bu cihazdan gönderilmiş".into());
    }
    let ofset = u64::from_be_bytes(m[25..33].try_into().unwrap()) as usize;
    let uzunluk = u64::from_be_bytes(m[33..41].try_into().unwrap()) as usize;
    let c = &m[41..m.len() - 66];
    let bolge = ped.get(41 + ofset..41 + ofset + 132 + uzunluk).ok_or("mesaj bozuk")?;
    if c.len() != uzunluk || bolge[..132].iter().all(|&b| b == 0) {
        return Err("mesaj bozuk ya da zaten okunmuş".into());
    }
    if !esit(&tek_muhur(&bolge[..132], &m[..m.len() - 66]), &m[m.len() - 66..]) {
        return Err("mühür tutmuyor".into());
    }
    Ok(xor(c, &bolge[132..]))
}

// ---------------------------------------------------------------------------
// Test vektörleri
// ---------------------------------------------------------------------------
fn vektor(yol: &str) -> Sonuc<Vec<u8>> {
    let v: Value = serde_json::from_slice(&std::fs::read(yol).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let perm = Permutasyon { sira: hex(v["sira"].as_str().ok_or("sira")?)? };
    let adim = v["adim"].as_u64().ok_or("adım")? as u128;
    let kok = [Dugum { seviye: 0, onek: 0, anahtar: hex(v["kok"].as_str().ok_or("kök")?)? }];
    let konum = b256(perm.konum((0, adim)));
    let deger = h(&yaprak(&kok, adim).unwrap(), &[b"OTIS|deger|", &konum]);
    let beklenen = [
        ("konum", hex(v["konum"].as_str().ok_or("konum")?)?, konum.to_vec()),
        ("deger", hex(v["deger"].as_str().ok_or("değer")?)?, deger.to_vec()),
        ("yaprak_0", hex(v["yaprak_0"].as_str().ok_or("yaprak_0")?)?, yaprak(&kok, 0).unwrap()),
    ];
    for (ad, b, hesap) in &beklenen {
        if b != hesap {
            return Err(format!("{ad} tutmuyor"));
        }
    }
    Ok(b"vektorler tutuyor\n".to_vec())
}

fn ana() -> Sonuc<Vec<u8>> {
    let a: Vec<String> = std::env::args().collect();
    let oku = |i: usize| std::fs::read(&a[i]).map_err(|e| e.to_string());
    match (a.get(1).map(String::as_str), a.len()) {
        (Some("vektor"), 3) => vektor(&a[2]),
        (Some("kutu"), 4) => kutu_ac(&a[2], &oku(3)?),
        (Some("mesaj"), 4) => mesaj_ac(&a[2], &oku(3)?),
        (Some("otp"), 4) => otp_ac(&a[2], &oku(3)?),
        _ => Err("kullanım: otis-dogrula vektor <json> | kutu <anahtar> <kutu> | mesaj <kanal> <msj> | otp <ped> <otp>".into()),
    }
}

fn main() -> ExitCode {
    match ana() {
        Ok(cikti) => {
            std::io::stdout().write_all(&cikti).unwrap();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("HATA: {e}");
            ExitCode::FAILURE
        }
    }
}
