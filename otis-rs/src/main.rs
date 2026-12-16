//! otis-rs — OTIS'in ikinci, bağımsız ve tam özellikli uygulaması.
//!
//! Python uygulamasının kodu kullanılmadan, DESIGN.md'deki tanımdan yazılmıştır.
//! Dosya biçimleri Python'la birebir aynıdır: bir cihaz Python'u, diğeri bu programı
//! kullanabilir. Python'dan farkı: sırlar kullanıldıktan sonra bellekten silinir
//! (zeroize) ve mühür karşılaştırmaları sabit sürelidir.
//!
//! Komutlar Python sürümüyle aynıdır (Türkçe ve İngilizce adlarıyla). Ayrıca
//! çapraz test için, hiçbir dosyayı değiştirmeyen dört doğrulama komutu vardır:
//!   otis-rs vektor <test_vektorleri.json>
//!   otis-rs kutu   <anahtar> <kutu.otis>      (parola: OTIS_PAROLA)
//!   otis-rs mesaj  <kanal>   <mesaj.msj>
//!   otis-rs otp    <ped>     <mesaj.otp>

mod cekirdek;
mod dosya;

use base64::Engine;
use cekirdek::*;
use dosya::*;
use std::fs::{self, File};
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::OnceLock;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Dil: OTIS_LANG (tr/en); yoksa sistem dili. Türkçe değilse İngilizce.
// ---------------------------------------------------------------------------
fn turkce_mi() -> bool {
    static DIL: OnceLock<bool> = OnceLock::new();
    *DIL.get_or_init(|| {
        match std::env::var("OTIS_LANG").map(|s| s.to_lowercase()).as_deref() {
            Ok("tr") => return true,
            Ok("en") => return false,
            _ => {}
        }
        #[cfg(windows)]
        {
            // SAFETY: parametresiz bir Windows API çağrısı
            return unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() } & 0x3FF == 0x1F;
        }
        #[allow(unreachable_code)]
        ["LC_ALL", "LC_MESSAGES", "LANG"].iter()
            .find_map(|ad| std::env::var(ad).ok().filter(|v| !v.is_empty()))
            .is_some_and(|v| v.to_lowercase().starts_with("tr"))
    })
}

pub fn t(tr: &str, en: &str) -> String {
    if turkce_mi() { tr.to_string() } else { en.to_string() }
}

macro_rules! yaz {
    ($tr:expr, $en:expr) => { println!("{}", t(&$tr, &$en)) };
}

// ---------------------------------------------------------------------------
// Komut satırı yardımcıları
// ---------------------------------------------------------------------------
struct Girdi {
    konumlar: Vec<String>,
    parola: bool,
    cikti: Option<String>,
    boyut: Option<u64>,
    ek_entropi: Option<String>,
}

fn ayristir(arg: &[String]) -> Sonuc<Girdi> {
    let mut g = Girdi { konumlar: vec![], parola: false, cikti: None, boyut: None, ek_entropi: None };
    let mut i = 0;
    while i < arg.len() {
        let deger = |i: usize| arg.get(i + 1).cloned().ok_or_else(|| t(&format!("{} bir değer bekliyor.", arg[i]), &format!("{} expects a value.", arg[i])));
        match arg[i].as_str() {
            "--parola" | "--password" => g.parola = true,
            "-o" | "--cikti" | "--output" => { g.cikti = Some(deger(i)?); i += 1; }
            "--boyut" | "--size" => {
                g.boyut = Some(deger(i)?.parse().map_err(|_| t("Boyut bir sayı olmalı.", "Size must be a number."))?);
                i += 1;
            }
            "--ek-entropi" | "--extra-entropy" => { g.ek_entropi = Some(deger(i)?); i += 1; }
            s if s.starts_with('-') && s.len() > 1 => return Err(t(&format!("Bilinmeyen seçenek: {s}"), &format!("Unknown option: {s}"))),
            _ => g.konumlar.push(arg[i].clone()),
        }
        i += 1;
    }
    Ok(g)
}

fn parola_sor(yol: &str) -> Sonuc<Option<Zeroizing<String>>> {
    if !parolali_mi(yol)? {
        return Ok(None);
    }
    if let Ok(p) = std::env::var("OTIS_PAROLA") {
        return Ok(Some(Zeroizing::new(p)));
    }
    Ok(Some(Zeroizing::new(rpassword::prompt_password(t("Parola: ", "Password: ")).map_err(|e| e.to_string())?)))
}

fn yeni_parola(istendi: bool) -> Sonuc<Option<Zeroizing<String>>> {
    if !istendi {
        return Ok(None);
    }
    if let Ok(p) = std::env::var("OTIS_PAROLA") {
        return Ok(Some(Zeroizing::new(p)));
    }
    let p = Zeroizing::new(rpassword::prompt_password(t("Parola: ", "Password: ")).map_err(|e| e.to_string())?);
    let tekrar = Zeroizing::new(rpassword::prompt_password(t("Parola (tekrar): ", "Password (again): ")).map_err(|e| e.to_string())?);
    if *p != *tekrar {
        return Err(t("Parolalar aynı değil.", "Passwords do not match."));
    }
    Ok(Some(p))
}

/// Anahtarı kilit altında yükler; yarıda kalmış bir döndürmeyi önce tamamlar.
fn anahtar_oturumu<T>(yol: &str, is: impl FnOnce(&mut Anahtar, Option<&str>) -> Sonuc<T>) -> Sonuc<T> {
    let parola = parola_sor(yol)?;
    let parola = parola.as_ref().map(|p| p.as_str());
    kilitli(yol, || {
        let mut a = anahtar_yukle(yol, parola)?;
        if gunlugu_tamamla(&mut a, yol, parola)? {
            yaz!("Yarıda kalmış bir döndürme tamamlandı.", "An interrupted rotation was completed.");
        }
        is(&mut a, parola)
    })
}

fn zaman(sn: f64) -> String {
    // UTC, saniye çözünürlüğünde; harici bir zaman kütüphanesi gerektirmez
    let s = sn as i64;
    let (gun, kalan) = (s.div_euclid(86400), s.rem_euclid(86400));
    let (y, a, g) = tarih(gun);
    format!("{y:04}-{a:02}-{g:02} {:02}:{:02}:{:02} UTC", kalan / 3600, kalan % 3600 / 60, kalan % 60)
}

fn tarih(gun: i64) -> (i64, i64, i64) {
    // Howard Hinnant'ın sivil takvim algoritması
    let z = gun + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let g = doy - (153 * mp + 2) / 5 + 1;
    let a = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + (a <= 2) as i64, a, g)
}

fn parmak(kimlik: &[u8]) -> String {
    let h = hex(kimlik);
    h.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
}

fn karsilastir_notu(dosya: &str) {
    yaz!(format!("Diğer cihazda 'otis durum {dosya}' ile aynı parmak izinin göründüğünü göz ile karşılaştır. Farklıysa dosya yolda değiştirilmiştir: kullanma."),
         format!("On the other device, check with 'otis status {dosya}' that the same fingerprint appears. If it differs, the file was changed on the way: do not use it."));
}

fn bulut_uyar(yollar: &[String]) {
    for yol in yollar {
        if let Some(s) = bulut_klasoru(yol) {
            eprintln!("{}", t(
                &format!("UYARI: {yol} bir {s} klasöründe görünüyor. Bu tür klasörler eski kopyaları saklar; eski bir kopya silinmiş değerleri geri getirir ve ileri gizliliği bozar. Dosyayı eşitlenmeyen, yedeklenmeyen bir klasöre taşı."),
                &format!("WARNING: {yol} appears to be in a {s} folder. Such folders keep old copies; an old copy brings deleted values back and breaks forward secrecy. Move the file to a folder that is not synced or backed up.")));
        }
    }
}

fn var_mi(yol: &str) -> Sonuc<()> {
    if Path::new(yol).exists() {
        return Err(t(&format!("{yol} zaten var."), &format!("{yol} already exists.")));
    }
    Ok(())
}

/// Dosya verilirse <dosya><uzanti> yazar; yoksa metin sorar, mesajı tek satır basar.
fn gonder_cli(girdi: Option<&String>, uzanti: &str, kilitle: impl FnOnce(&[u8]) -> Sonuc<Vec<u8>>) -> Sonuc<()> {
    match girdi {
        Some(g) => {
            let cikti = format!("{g}{uzanti}");
            var_mi(&cikti)?;
            let veri = Zeroizing::new(fs::read(g).map_err(|e| format!("{e}: {g}"))?);
            let m = kilitle(&veri)?;
            File::create_new(&cikti).and_then(|mut f| f.write_all(&m)).map_err(|e| e.to_string())?;
            yaz!(format!("Kilitlendi: {cikti}"), format!("Locked: {cikti}"));
        }
        None => {
            print!("{}", t("Mesaj: ", "Message: "));
            std::io::stdout().flush().ok();
            let mut satir = Zeroizing::new(String::new());
            std::io::stdin().lock().read_line(&mut satir).map_err(|e| e.to_string())?;
            let metin = satir.trim_end_matches(['\r', '\n']);
            println!("{}", base64::engine::general_purpose::STANDARD.encode(kilitle(metin.as_bytes())?));
        }
    }
    Ok(())
}

fn gizli_yaz(yol: &str, veri: &[u8]) -> Sonuc<()> {
    let mut f = gizli_ac(yol)?;
    f.write_all(veri).and_then(|_| f.sync_all()).map_err(|e| e.to_string())
}

fn ac_cli(mesaj: &str, cikti: Option<&String>, uzanti: &str, ac: impl FnOnce(&[u8], &mut dyn FnMut(&[u8]) -> Sonuc<()>) -> Sonuc<()>) -> Sonuc<()> {
    if Path::new(mesaj).is_file() {
        let hedef = cikti.cloned().unwrap_or_else(|| mesaj.strip_suffix(uzanti).map(String::from).unwrap_or(format!("{mesaj}.acik")));
        if Path::new(&hedef).exists() {
            return Err(t(&format!("{hedef} zaten var; -o ile başka bir ad ver."), &format!("{hedef} already exists; choose another name with -o.")));
        }
        let m = fs::read(mesaj).map_err(|e| e.to_string())?;
        ac(&m, &mut |veri| gizli_yaz(&hedef, veri))?;
        yaz!(format!("Açıldı: {hedef}. Bu mesaj bir daha açılamaz."), format!("Opened: {hedef}. This message cannot be opened again."));
    } else {
        let m = base64::engine::general_purpose::STANDARD.decode(mesaj)
            .map_err(|_| t("Bu ne bir dosya ne de geçerli bir metin mesajı.", "This is neither a file nor a valid text message."))?;
        ac(&m, &mut |veri| { println!("{}", String::from_utf8_lossy(veri)); Ok(()) })?;
        yaz!("(Bu mesaj bir daha açılamaz.)", "(This message cannot be opened again.)");
    }
    Ok(())
}

fn kutular(yollar: &[String]) -> Vec<String> {
    let mut sonuc = vec![];
    for y in yollar {
        let p = Path::new(y);
        if p.is_dir() {
            let mut yigin = vec![p.to_path_buf()];
            while let Some(k) = yigin.pop() {
                let mut girdiler: Vec<_> = fs::read_dir(&k).into_iter().flatten().flatten().map(|e| e.path()).collect();
                girdiler.sort();
                for e in girdiler {
                    if e.is_dir() {
                        yigin.push(e);
                    } else if e.extension().is_some_and(|x| x == "otis") {
                        sonuc.push(e.to_string_lossy().into_owned());
                    }
                }
            }
        } else {
            sonuc.push(y.clone());
        }
    }
    sonuc
}

// ---------------------------------------------------------------------------
// Komutlar
// ---------------------------------------------------------------------------
fn komut_anahtar(g: &Girdi) -> Sonuc<()> {
    let dosya = &g.konumlar[0];
    let a = Anahtar::yeni()?;
    let parola = yeni_parola(g.parola)?;
    anahtar_kaydet(&a, dosya, parola.as_ref().map(|p| p.as_str()), true)?;
    yaz!(format!("Anahtar oluşturuldu: {dosya}\n  Parmak izi: {}", parmak(&a.kimlik)), format!("Key created: {dosya}\n  Fingerprint: {}", parmak(&a.kimlik)));
    yaz!("İkinci cihaza bu dosyanın kopyasını ŞİMDİ taşı. Kaybedersen hiçbir kutu açılamaz.", "Copy this file to the second device NOW. If you lose it, no box can be opened.");
    karsilastir_notu(dosya);
    Ok(())
}

fn komut_kilitle(g: &Girdi) -> Sonuc<()> {
    let (anahtar, girdi) = (&g.konumlar[0], &g.konumlar[1]);
    let cikti = g.cikti.clone().unwrap_or(format!("{girdi}.otis"));
    var_mi(&cikti)?;
    anahtar_oturumu(anahtar, |a, _| {
        let mut giris = File::open(girdi).map_err(|e| format!("{e}: {girdi}"))?;
        let mut cikis = fs::OpenOptions::new().read(true).write(true).create_new(true).open(&cikti).map_err(|e| e.to_string())?;
        let adim = kilitle_akis(a, &mut giris, &mut cikis)?;
        cikis.sync_all().map_err(|e| e.to_string())?;
        let p = hex(&a.konum(adim));
        yaz!(format!("Kilitlendi: {cikti}  (adım {adim}, konum {})", p.as_str()), format!("Locked: {cikti}  (step {adim}, position {})", p.as_str()));
        Ok(())
    })
}

fn komut_ac(g: &Girdi) -> Sonuc<()> {
    let (anahtar, kutu) = (&g.konumlar[0], &g.konumlar[1]);
    let cikti = g.cikti.clone().unwrap_or_else(|| kutu.strip_suffix(".otis").map(String::from).unwrap_or(format!("{kutu}.acik")));
    if Path::new(&cikti).exists() {
        return Err(t(&format!("{cikti} zaten var; -o ile başka bir ad ver."), &format!("{cikti} already exists; choose another name with -o.")));
    }
    let gecici = format!("{cikti}.yariyolda");
    anahtar_oturumu(anahtar, |a, _| {
        let mut giris = File::open(kutu).map_err(|e| format!("{e}: {kutu}"))?;
        let boy = giris.metadata().map_err(|e| e.to_string())?.len();
        let mut cikis = gizli_ac(&gecici)?;
        let sonuc = ac_akis(a, &mut giris, &mut cikis, boy).and_then(|adim| cikis.sync_all().map(|_| adim).map_err(|e| e.to_string()));
        drop(cikis);
        match sonuc {
            Ok(adim) => {
                degistir(&gecici, &cikti)?;
                let z = zaman(a.adim_zamani_sn(adim));
                yaz!(format!("Açıldı: {cikti}  (kapak en son {z} adımına dönmüş)"), format!("Opened: {cikti}  (lid last rotated to {z})"));
                Ok(())
            }
            Err(e) => {
                let _ = fs::remove_file(&gecici);
                Err(t(&format!("AÇILAMADI: {e}"), &format!("COULD NOT OPEN: {e}")))
            }
        }
    })
}

fn komut_dondur(g: &Girdi) -> Sonuc<()> {
    let anahtar = &g.konumlar[0];
    let liste = kutular(&g.konumlar[1..]);
    anahtar_oturumu(anahtar, |a, parola| {
        let onceki = a.adim;
        let (tasinan, erisilemez) = dondur(a, anahtar, &liste, parola)?;
        let silinen = a.adim - onceki;
        yaz!(format!("{tasinan} kutunun kapağı şimdiki adıma ({}) taşındı; {silinen} eski değer silindi.", a.adim),
             format!("Moved the lid(s) of {tasinan} box(es) to the current step ({}); deleted {silinen} old values.", a.adim));
        for (yol, neden) in erisilemez {
            yaz!(format!("  ATLANDI {yol}: {neden}"), format!("  SKIPPED {yol}: {neden}"));
        }
        Ok(())
    })
}

fn komut_durum(g: &Girdi) -> Sonuc<()> {
    let yol = &g.konumlar[0];
    let mut f = File::open(yol).map_err(|e| format!("{e}: {yol}"))?;
    let mut bas = [0u8; 8];
    if std::io::Read::read_exact(&mut f, &mut bas).is_ok() && bas == PED_SIHIR {
        let b = ped_baslik(&mut f)?;
        let son = if b.rol == 0 { b.boyut / 2 } else { b.boyut };
        let rol = if b.rol == 0 { "A" } else { "B" };
        let iz = parmak(&ped_izi(yol)?);
        yaz!(format!("Tür          : ped ({rol})"), format!("Type        : pad ({rol})"));
        yaz!(format!("Parmak izi   : {iz}   (iki cihazda, hiçbir mesajdan önce aynı olmalı)"), format!("Fingerprint : {iz}   (must match on both devices, before any message)"));
        let kalan = son.saturating_sub(b.imlec);
        yaz!(format!("Bu yönde kalan: {kalan} bayt"), format!("Left in this direction: {kalan} bytes"));
        return Ok(());
    }
    if tur_oku(yol)? == KANAL_TURU {
        let parola = parola_sor(yol)?;
        let k = kilitli(yol, || kanal_yukle(yol, parola.as_ref().map(|p| p.as_str())))?;
        let rol = if k.yon == 0 { "A" } else { "B" };
        yaz!(format!("Tür          : kanal ({rol})"), format!("Type        : channel ({rol})"));
        yaz!(format!("Parmak izi   : {}   (iki cihazda aynı olmalı)", parmak(&k.kimlik)), format!("Fingerprint : {}   (must match on both devices)", parmak(&k.kimlik)));
        return Ok(());
    }
    anahtar_oturumu(yol, |a, _| {
        yaz!(format!("Parmak izi   : {}   (iki cihazda aynı olmalı)", parmak(&a.kimlik)), format!("Fingerprint : {}   (must match on both devices)", parmak(&a.kimlik)));
        let z = zaman(a.adim_zamani_sn(a.adim));
        yaz!(format!("Durum adımı   : {}  ({z})", a.adim), format!("State step  : {}  ({z})", a.adim));
        yaz!(format!("Şimdiki adım  : {}", a.adim_simdi()), format!("Current step: {}", a.adim_simdi()));
        yaz!(format!("Saklanan düğüm: {}  (geçmişe ait hiçbiri yok)", a.ortu.len() + 1), format!("Stored nodes: {}  (none from the past)", a.ortu.len() + 1));
        Ok(())
    })
}

fn komut_bilgi(g: &Girdi) -> Sonuc<()> {
    let (anahtar, kutu) = (&g.konumlar[0], &g.konumlar[1]);
    anahtar_oturumu(anahtar, |a, _| {
        let mut b = vec![0u8; BASLIK];
        let okundu = File::open(kutu).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b)).map_err(|e| e.to_string());
        match okundu.and_then(|_| kapak_ac(a, &b)) {
            Ok(k) => {
                let z = zaman(a.adim_zamani_sn(k.adim));
                yaz!(format!("Açılabilir. Kapak adımı {} ({z}).", k.adim), format!("Can be opened. Lid step {} ({z}).", k.adim));
            }
            Err(e) => yaz!(format!("Açılamaz: {e}"), format!("Cannot be opened: {e}")),
        }
        Ok(())
    })
}

fn komut_ped(g: &Girdi) -> Sonuc<()> {
    let (a, b) = (&g.konumlar[0], &g.konumlar[1]);
    let boyut = g.boyut.unwrap_or(1 << 20);
    let ek = match &g.ek_entropi {
        Some(y) => {
            let mut f = File::open(y).map_err(|e| format!("{e}: {y}"))?;
            let mut v = Zeroizing::new(Vec::new());
            std::io::Read::read_to_end(&mut std::io::Read::take(&mut f, boyut), &mut v).map_err(|e| e.to_string())?;
            Some(v)
        }
        None => None,
    };
    ped_olustur(a, b, boyut, ek.as_deref().map(|v| v.as_slice()))?;
    let azami = boyut / 2 - MUHUR_ANAHTARI as u64;
    yaz!(format!("Ped oluşturuldu: {a} (A) ve {b} (B), her yön için {azami} bayta kadar."), format!("Pad created: {a} (A) and {b} (B), up to {azami} bytes in each direction."));
    let iz = parmak(&ped_izi(a)?);
    yaz!(format!("  Parmak izi: {iz}"), format!("  Fingerprint: {iz}"));
    yaz!(format!("{b} dosyasını karşı cihaza taşı ve bu cihazdan sil."), format!("Carry {b} to the other device and delete it from this one."));
    karsilastir_notu(b);
    yaz!("Ped parmak izi yalnızca hiçbir mesaj gönderilip açılmadan önce karşılaştırılabilir.", "A pad fingerprint can only be compared before any message is sent or opened.");
    Ok(())
}

fn komut_otp_kilitle(g: &Girdi) -> Sonuc<()> {
    let ped = g.konumlar[0].clone();
    let mut kalan = 0;
    gonder_cli(g.konumlar.get(1), ".otp", |veri| {
        let (m, k) = otp_kilitle(&ped, veri)?;
        kalan = k;
        Ok(m)
    })?;
    yaz!(format!("Kullanılan ped silindi. Bu yönde kalan: {kalan} bayt."), format!("Used pad erased. Left in this direction: {kalan} bytes."));
    Ok(())
}

fn komut_otp_ac(g: &Girdi) -> Sonuc<()> {
    let ped = &g.konumlar[0];
    ac_cli(&g.konumlar[1], g.cikti.as_ref(), ".otp", |m, teslim| otp_ac(ped, m, |v| teslim(v)))
}

fn komut_kanal(g: &Girdi) -> Sonuc<()> {
    let (a_yol, b_yol) = (&g.konumlar[0], &g.konumlar[1]);
    let (a, b) = Kanal::cift()?;
    let parola = yeni_parola(g.parola)?;
    var_mi(b_yol)?;
    let p = parola.as_ref().map(|p| p.as_str());
    kanal_kaydet(&a, a_yol, p, true)?;
    kanal_kaydet(&b, b_yol, p, true)?;
    yaz!(format!("Kanal oluşturuldu: {a_yol} (A) ve {b_yol} (B).\n  Parmak izi: {}", parmak(&a.kimlik)), format!("Channel created: {a_yol} (A) and {b_yol} (B).\n  Fingerprint: {}", parmak(&a.kimlik)));
    yaz!(format!("{b_yol} dosyasını karşı cihaza taşı ve bu cihazdan sil."), format!("Carry {b_yol} to the other device and delete it from this one."));
    karsilastir_notu(b_yol);
    Ok(())
}

fn komut_gonder(g: &Girdi) -> Sonuc<()> {
    let kanal = g.konumlar[0].clone();
    let parola = parola_sor(&kanal)?;
    gonder_cli(g.konumlar.get(1), ".msj", |veri| kanal_gonder(&kanal, veri, parola.as_ref().map(|p| p.as_str())))
}

fn komut_al(g: &Girdi) -> Sonuc<()> {
    let kanal = &g.konumlar[0];
    let parola = parola_sor(kanal)?;
    ac_cli(&g.konumlar[1], g.cikti.as_ref(), ".msj", |m, teslim| kanal_al(kanal, m, |v| teslim(v), parola.as_ref().map(|p| p.as_str())))
}

// ---------------------------------------------------------------------------
// Doğrulama komutları: hiçbir dosyayı değiştirmez, açılanı standart çıktıya yazar
// ---------------------------------------------------------------------------
fn dogrula_kutu(anahtar: &str, kutu: &str) -> Sonuc<Vec<u8>> {
    let parola = std::env::var("OTIS_PAROLA").ok().map(Zeroizing::new);
    let a = anahtar_yukle(anahtar, parola.as_ref().map(|p| p.as_str()))?;
    let mut giris = File::open(kutu).map_err(|e| e.to_string())?;
    let boy = giris.metadata().map_err(|e| e.to_string())?.len();
    let mut cikti = Vec::new();
    ac_akis(&a, &mut giris, &mut cikti, boy)?;
    Ok(cikti)
}

fn dogrula_mesaj(kanal: &str, mesaj: &str) -> Sonuc<Vec<u8>> {
    let parola = std::env::var("OTIS_PAROLA").ok().map(Zeroizing::new);
    let mut k = kanal_yukle(kanal, parola.as_ref().map(|p| p.as_str()))?;
    Ok(k.al(&fs::read(mesaj).map_err(|e| e.to_string())?)?.to_vec())
}

fn dogrula_otp(ped: &str, mesaj: &str) -> Sonuc<Vec<u8>> {
    // Ped değişmesin diye geçici bir kopyası üzerinde açılır
    let kopya = std::env::temp_dir().join(format!("otis-dogrula-{}.ped", hex(&rastgele(8)?).as_str()));
    let kopya = kopya.to_string_lossy().into_owned();
    {
        let mut c = gizli_ac(&kopya)?;
        std::io::copy(&mut File::open(ped).map_err(|e| e.to_string())?, &mut c).map_err(|e| e.to_string())?;
    }
    let mut cikti = Vec::new();
    let sonuc = otp_ac(&kopya, &fs::read(mesaj).map_err(|e| e.to_string())?, |v| { cikti = v.to_vec(); Ok(()) });
    let _ = fs::remove_file(&kopya);
    let _ = fs::remove_file(format!("{kopya}.kilit"));
    sonuc.map(|_| cikti)
}

fn dogrula_vektor(yol: &str) -> Sonuc<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_slice(&fs::read(yol).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let s = |ad: &str| v[ad].as_str().map(String::from).ok_or_else(|| ad.to_string());
    let adim = v["adim"].as_u64().ok_or("adım")? as u128;
    let kok = hex_coz(&s("kok")?)?;
    let (yaprak, _, ortu) = in_(&kok, 0, 0, 0);
    let a = Anahtar::kur(hex_coz(&s("sira")?)?, 0, 0, yaprak.clone(), ortu);
    let beklenen = [
        ("konum", a.konum(adim).to_vec()),
        ("deger", a.deger(adim)?.to_vec()),
        ("yaprak_0", yaprak.to_vec()),
    ];
    for (ad, hesap) in &beklenen {
        if *hex_coz(&s(ad)?)? != *hesap {
            return Err(format!("{ad} tutmuyor"));
        }
    }
    Ok(b"vektorler tutuyor\n".to_vec())
}

// ---------------------------------------------------------------------------
type Komut = fn(&Girdi) -> Sonuc<()>;

const KOMUTLAR: &[(&str, &str, usize, usize, Komut, &str, &str)] = &[
    ("anahtar", "key", 1, 1, komut_anahtar, "yeni anahtar oluştur", "create a new key"),
    ("kilitle", "lock", 2, 2, komut_kilitle, "dosya kilitle", "lock a file"),
    ("ac", "open", 2, 2, komut_ac, "kutu aç", "open a box"),
    ("dondur", "rotate", 2, usize::MAX, komut_dondur, "kasadaki kapakları şimdiki adıma taşı, eski değerleri sil", "move every lid in the vault to the current step, delete old values"),
    ("durum", "status", 1, 1, komut_durum, "anahtarın, kanalın ya da pedin durumu ve parmak izi", "status and fingerprint of a key, channel or pad"),
    ("bilgi", "info", 2, 2, komut_bilgi, "kutu bu anahtarla açılabilir mi", "can this key open the box"),
    ("ped", "pad", 2, 2, komut_ped, "gerçek OTP kipi: iki cihaz için ped oluştur", "true one-time pad mode: create a pad for two devices"),
    ("otp-kilitle", "pad-lock", 1, 2, komut_otp_kilitle, "gerçek OTP kipi: mesaj ya da dosya kilitle", "true one-time pad mode: lock a message or file"),
    ("otp-ac", "pad-open", 2, 2, komut_otp_ac, "gerçek OTP kipi: mesajı aç (bir kez)", "true one-time pad mode: open a message (once)"),
    ("kanal", "channel", 2, 2, komut_kanal, "mesaj kipi: iki cihaz için kanal oluştur", "message mode: create a channel for two devices"),
    ("gonder", "send", 1, 2, komut_gonder, "mesaj kipi: mesaj ya da dosya gönder", "message mode: send a message or file"),
    ("al", "receive", 2, 2, komut_al, "mesaj kipi: mesajı aç (bir kez)", "message mode: open a message (once)"),
];

fn yardim() -> String {
    let mut s = t("otis-rs — Tek sır. İki cihaz. Sonsuz senkronizasyon. (Dil: OTIS_LANG=tr|en)\n\nKomutlar:\n",
                  "otis-rs — One Secret. Two Devices. Infinite Synchronization. (Language: OTIS_LANG=tr|en)\n\nCommands:\n");
    for (tr, en, _, _, _, ytr, yen) in KOMUTLAR {
        s += &format!("  {:<22} {}\n", if turkce_mi() { format!("{tr} ({en})") } else { format!("{en} ({tr})") }, t(ytr, yen));
    }
    s
}

enum Cikti {
    Bitti,
    Ham(Vec<u8>),
}

fn ana() -> Sonuc<Cikti> {
    let arg: Vec<String> = std::env::args().skip(1).collect();
    let Some(ad) = arg.first() else { return Err(yardim()) };
    match (ad.as_str(), arg.len()) {
        ("--version" | "-V", _) => { println!("otis-rs {}", env!("CARGO_PKG_VERSION")); return Ok(Cikti::Bitti); }
        ("--help" | "-h", _) => { print!("{}", yardim()); return Ok(Cikti::Bitti); }
        ("vektor", 2) => return dogrula_vektor(&arg[1]).map(Cikti::Ham),
        ("kutu", 3) => return dogrula_kutu(&arg[1], &arg[2]).map(Cikti::Ham),
        ("mesaj", 3) => return dogrula_mesaj(&arg[1], &arg[2]).map(Cikti::Ham),
        ("otp", 3) => return dogrula_otp(&arg[1], &arg[2]).map(Cikti::Ham),
        _ => {}
    }
    let (tr, en, enaz, encok, f, _, _) = KOMUTLAR.iter().find(|k| k.0 == ad || k.1 == ad)
        .ok_or_else(|| format!("{}\n\n{}", t(&format!("Bilinmeyen komut: {ad}"), &format!("Unknown command: {ad}")), yardim()))?;
    let g = ayristir(&arg[1..])?;
    if g.konumlar.len() < *enaz || g.konumlar.len() > *encok {
        return Err(t(&format!("'{tr}' komutu için eksik ya da fazla girdi."), &format!("Missing or extra arguments for '{en}'.")));
    }
    // Gizli dosyaların (anahtar, kanal, ped) eşitlenen bir klasörde olup olmadığı
    let gizliler: Vec<String> = match *tr {
        "anahtar" | "durum" | "gonder" => g.konumlar[..1].to_vec(),
        "kilitle" | "ac" | "dondur" | "bilgi" | "otp-kilitle" | "otp-ac" | "al" => g.konumlar[..1].to_vec(),
        "ped" | "kanal" => g.konumlar[..2].to_vec(),
        _ => vec![],
    };
    bulut_uyar(&gizliler);
    f(&g).map(|_| Cikti::Bitti)
}

fn main() -> ExitCode {
    match ana() {
        Ok(Cikti::Bitti) => ExitCode::SUCCESS,
        Ok(Cikti::Ham(b)) => {
            let _ = std::io::stdout().write_all(&b);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", t(&format!("HATA: {e}"), &format!("ERROR: {e}")));
            ExitCode::FAILURE
        }
    }
}
