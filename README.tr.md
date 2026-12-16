# OTIS

**One Secret. Two Devices. Infinite Synchronization.**
Tek sır. İki cihaz. Sonsuz senkronizasyon.

<a href="https://dev-motopack.github.io/otis/"><img src="docs/kafes.svg" width="100%" alt="Bir OTIS anahtarının gizli konumları, adım adım gizli bir düzende atlıyor"></a>

Her nokta bir OTIS anahtarının bir adımı: 2<sup>256</sup> büyüklüğündeki uzayda gizli bir düzenle ileri ve geri atlayan, hiç tekrar etmeyen konumu. Gördüğün bir kayıt: herkese açık bir tanıtım anahtarının OTIS ile hesaplanmış ilk 128 adımı, 128 kat yavaşlatılıp 8 saniyelik bir döngü olarak oynatılıyor. Döngü tekrar eder; gerçek anahtar etmez ve saniyede 2048 adım atar. **[Tarayıcında canlı çalıştır](https://dev-motopack.github.io/otis/)**: orada anahtar senin cihazında yeni oluşur ve oradan hiç çıkmaz; bir kutu kilitleyip kapağının dönüşünü izleyebilirsin.

[English](README.md) · [Tasarım ve güvenlik gerekçesi](TASARIM.md) · [Güvenlik politikası](SECURITY.md) · Lisans: Apache-2.0

OTIS, tek bir sırrı paylaşan iki cihaz için ücretsiz ve açık kaynak bir şifreleme aracıdır. Ticari bir amaç gütmeden, herkes için yapıldı. Böylece herkes kendisi için değerli olanı koruyabilir ve bu korumanın tam olarak nasıl işlediğini kendi gözüyle kontrol edebilir.

> **⚠ Durum: araştırma prototipi, henüz bağımsız olarak denetlenmedi.**
> Tasarım ve güvenlik gerekçeleri [TASARIM.md](TASARIM.md) dosyasında herkese açık, her iddia testlerle doğrulanıyor. Ancak OTIS'i henüz bağımsız bir kriptograf incelemedi. Bu inceleme yapılana kadar, hayati sırların için OTIS'i tek korumanın olarak kullanma. Tek istisna gerçek OTP kipi; onun güvenliği hiçbir hesaplama varsayımına dayanmıyor. Lütfen [SECURITY.md](SECURITY.md) dosyasını oku ve sorunları bulmamıza yardım et.

## Üç kip

| Kip | Ne için | Güvenliğin dayanağı |
|---|---|---|
| **Kasa** | Her boyutta dosya, onlarca yıl saklamak için | HMAC-SHA512'nin sözde rastgele bir fonksiyon olması |
| **Gerçek OTP** | Küçük sırlar: parola, kurtarma kelimeleri, kodlar | Hiçbir hesaplama varsayımı yok; Shannon'ın mükemmel gizliliği |
| **Mesaj** | İki cihaz arasında herhangi bir taşıyıcıyla (e-posta, sohbet, USB) iletişim; ağ kodu yok | HMAC-SHA512'nin sözde rastgele bir fonksiyon olması |

**Tek paragrafta nasıl çalışır.** Bir adım sayacı saniyede 2048 kez ileri gider ve asla geri dönmez. Gizli bir permütasyon her adımı 2²⁵⁶ konumluk bir uzayda tahmin edilemeyen bir konuma atar; böylece konumlar gizli bir düzende atlar ve hiçbiri tekrar etmez. Her adımın 512 bitlik değeri tek yönlü bir ağaçtan gelir: anahtar ilerlediğinde geçmiş değerler silinir ve bir daha hesaplanamaz. Kasada her kutunun kapağı anahtarla birlikte döner, bu yüzden anahtar ile kilit her an eşleşir ("Anahtar = Kilit"). Bir kutu kasadan çıkarılıp kasa döndürüldüğünde, o kutunun her yerde kalmış eski kopyaları (bir yedekte, çalınmış bir diskte) kalıcı olarak okunamaz hâle gelir; anahtar sonradan çalınsa bile. Hâlâ kasada duran bir kutu ise elbette güncel anahtarla açılır.

## Kurulum

Python 3.8 ya da üstü. Başka hiçbir paket gerekmez: OTIS yalnızca Python'un standart kütüphanesini kullanır, böylece aynı kod onlarca yıl sonra da çalıştırılabilir.

```sh
pip install otis-crypto
```

Bu, `otis` komutunu kurar. OTIS tek bir dosya olduğu için kurmadan da çalıştırabilirsin: `otis.py` dosyasını indirip `otis` yerine `python otis.py` yaz. Aşağıdaki örnekler `python otis.py` kullanır. Windows'ta `python` yerine `py` yazabilirsin. Komut satırı Türkçe ve İngilizce konuşur: dil, sistem dilini izler ya da `OTIS_LANG=tr` / `OTIS_LANG=en` ile seçilir. Her komutun Türkçe ve İngilizce adı vardır (`kilitle` = `lock`, `dondur` = `rotate`, …). Sürümü `otis --version` gösterir.

## Kasa kipi

```sh
python otis.py anahtar benim.key --parola          # anahtar oluştur (kopyasını hemen ikinci cihaza taşı)
python otis.py kilitle benim.key kasa/gizli.pdf    # kilitle -> kasa/gizli.pdf.otis
python otis.py dondur benim.key kasa               # tüm kapakları şimdiye taşı, eski değerleri sil
python otis.py ac benim.key kasa/gizli.pdf.otis -o gizli.pdf
python otis.py durum benim.key                     # durum ve parmak izi (kanal ve ped dosyaları için de)
python otis.py izle benim.key --saniye 5           # sayacın gizli düzende atlamasını izle
```

- Anahtarı kopyaladıktan sonra iki cihazda da `durum` komutunu çalıştır ve parmak izlerini göz ile karşılaştır. Farklıysa dosya yolda değiştirilmiştir: kullanma. Aynısı kanal ve ped dosyaları için de geçerli (pedde, hiçbir mesajdan önce).
- Anahtarı kaybedersen kutular açılamaz. Kurtarma, ana anahtar ya da sıfırlama yok.
- Döndürürken bir kutunun bütün kopyaları kasanın içinde olsun. Dışarıda kalan kopya eski adımda kalır ve açılamaz hâle gelir.
- İki cihaz aynı kasayı döndürdüğünde ikisi de her kutuyu her zaman açabilir.
- Anahtar, kanal ve ped dosyalarını sürüm geçmişi tutan klasörlerde (OneDrive, Google Drive, Dropbox) ya da yedeklerde saklama: eski bir kopya, silinmiş değerleri geri getirir. Yedek, iki cihazın kendisidir. Anahtar, kanal ya da ped dosyası bilinen bir eşitleme klasöründeyse OTIS uyarı verir.

## Gerçek OTP kipi

```sh
python otis.py ped A.ped B.ped --boyut 1048576   # B.ped'i karşı cihaza elden taşı, buradan sil
python otis.py otp-kilitle A.ped                 # mesajı yaz, göndereceğin tek satırlık metni al
python otis.py otp-ac B.ped "<mesaj>"            # yalnızca bir kez açılır
```

Her mesaj yalnızca bir kez açılabilir; kullandığı ped baytları iki cihazda da silinir. Hiçbir varsayıma dayanmadan rastgele bir ped için `--ek-entropi <dosya>` ile bir donanım rastgele sayı üretecinin ya da zar atışlarının çıktısını ver.

## Mesaj kipi

```sh
python otis.py kanal A.kanal B.kanal --parola    # B.kanal'ı karşı cihaza taşı
python otis.py gonder A.kanal                    # mesajı yaz, göndereceğin tek satırlık metni al
python otis.py al B.kanal "<mesaj>"              # yalnızca bir kez açılır, mesajlar karışık sırayla gelse de
```

## Rust programı

`otis-rs/` klasöründe OTIS'in Rust ile yazılmış, tam özellikli ikinci bir uygulaması var. Komutları ve dosya biçimleri aynıdır: bir cihaz Python sürümünü, diğeri Rust sürümünü kullanabilir. Python'dan farklı olarak sırları işi biter bitmez bellekten siler ve her mühür karşılaştırmasını sabit sürede yapar. Rust kuruluysa:

```sh
cargo build --release --manifest-path otis-rs/Cargo.toml    # -> otis-rs/target/release/otis-rs
otis-rs/target/release/otis-rs anahtar benim.key --parola
```

Python sürümünden farkları: `izle` komutu yoktur ve zamanlar UTC olarak gösterilir. Otomatik testler için parola `OTIS_PAROLA` ortam değişkeniyle de verilebilir; aynı kullanıcının diğer programları onu okuyabilir, bu yüzden gerçek sırlar için kullanma. Bellekten silme elden gelenin en iyisidir: işletim sistemi bir sırrı önceden takas dosyasına kopyalamış olabilir.

## Kendin doğrula

```sh
python test_otis.py                                    # 27 test
cargo build --release --manifest-path otis-rs/Cargo.toml
python capraz_test.py otis-rs/target/release/otis-rs          # çapraz uygulama testi, iki yönde
python fuzz_otis.py 20000 otis-rs/target/release/otis-rs      # bozuk girdilerle fuzz testi
```

- **İkinci uygulama.** `otis-rs/`, Python kodu kullanılmadan yalnızca [TASARIM.md](TASARIM.md) dosyasındaki tanımdan yazıldı. Çapraz test Windows, macOS ve Linux'ta iki yönde çalışır: Rust, Python'un oluşturduğu her kutuyu, kanal mesajını ve OTP mesajını açar (parolalı dosyalar ve 40 yıl ileriye döndürülmüş kutular dahil); Python da Rust'ın oluşturduğu her şeyi açar; iki taraf da diğerinin yarıda bıraktığı döndürmeyi tamamlar; aynı kanaldan aynı anda gönderen Python ve Rust işlemleri asla aynı değeri kullanmaz. İki uygulama da aynı projeden çıktığı için bağımsızlıkları sınırlıdır; başkalarının yazacağı uygulamalar memnuniyetle karşılanır.
- **Fuzz testi.** `fuzz_otis.py`, OTIS'e bozulmuş kutular, mesajlar ve anahtar dosyaları verir: bit çevirme, kırpma, parça aktarma, başlık alanlarında uç değerler, rastgele baytlar. Kabul edilen tek sonuçlar düzgün bir ret ya da, girdi değişmediyse, birebir özgün içeriktir. 200.000 denemede, bunların 6.000'i Rust uygulamasına da verilerek, hiç bulgu çıkmadı.
- **Protokolün otomatik doğrulanması.** Mesaj ve kasa protokolleri ProVerif ile modellendi (`proverif/`). İleri gizlilik, bütünlük ve tekrar korumalı kimlik doğrulama kanıtlanıyor; araç, belgelerde bilinen sınır olarak listelenen saldırıları da birebir buluyor. Bkz. [TASARIM.md](TASARIM.md), 8. bölüm.
- Bunların hepsi her değişiklikte Windows, macOS ve Linux'ta otomatik olarak çalışır (Actions sekmesine bak). `test_vektorleri.json` dosyasındaki sabit test vektörleri yalnızca `hmac` ve `hashlib` ile yeniden hesaplanabilir.

## OTIS nasıl yapıldı

OTIS'in fikri ve gereksinimleri, kod yazmayan Batuhan'a aittir. Tasarım; Python, Rust ve JavaScript uygulamaları; testler, fuzz test düzeneği, ProVerif modelleri ve belgeler, onunla konuşarak ve onun yönlendirmesiyle Anthropic'in geliştirdiği bir yapay zekâ modeli olan Claude tarafından üretildi. Kapsam, adlandırma, lisans ve yayın kararlarını o verdi. Çalışmanın büyük kısmı makine tarafından üretildiği için bağımsız inceleme her zamankinden daha önemli: buradaki her iddia, kod ve testlerle karşılaştırılarak denetlenebilsin diye yazıldı.

## Katkı

OTIS ancak çok sayıda insan onu kırmaya çalışıp başaramadığında güvenilir hâle gelir. İnceleme, saldırı denemesi, ikinci uygulama ve çeviri; hepsi memnuniyetle karşılanır. Güvenlik açıklarını [SECURITY.md](SECURITY.md) dosyasında anlatıldığı gibi gizli olarak bildir; diğer her şey için bir "issue" aç.

## Lisans

Apache License 2.0. Herkes OTIS'i ticari kullanım dahil her amaçla kullanabilir, değiştirebilir ve paylaşabilir. Lisans ayrıca bir patent güvencesi içerir; hiçbir katkıcı ileride bir patenti kullanıcılara karşı kullanamaz.
