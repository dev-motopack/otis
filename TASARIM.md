# OTIS — Tasarım ve Güvenlik Gerekçesi

> **One Secret. Two Devices. Infinite Synchronization.**
> Tek sır. İki cihaz. Sonsuz senkronizasyon.

[English](DESIGN.md) · Biçim etiketi `OTIS\0\0\0\1` · Referans uygulama: `otis.py` · Testler: `test_otis.py`

OTIS'in üç kipi var:
- **Kasa kipi** (bölüm 1–4): Her boyutta veri, 40 yıl ve ileri gizlilik. Güvenlik tek bir varsayıma, A1'e dayanır.
- **Gerçek OTP kipi** (bölüm 5): Parola, kod ya da kısa not gibi küçük sırlar için. Gizlilik ve bütünlük hiçbir hesaplama varsayımına dayanmaz.
- **Mesaj kipi** (bölüm 6): İki cihaz arasında ağsız mesajlaşma; sınırsız mesaj, ileri gizlilik. Güvenlik A1'e dayanır.

OTIS'in neye karşı koruduğu ve neye karşı korumadığı 9. bölümde (tehdit modeli) özetlenir.

## 1. Üç katman

| Katman | Ne yapar | Özellik |
|---|---|---|
| Adım sayacı `i` | Saniyede 2048 artar | Yalnızca ileri gider |
| Gizli permütasyon `p = π(i)` | Adımı 2²⁵⁶'lık varyasyon uzayında gizli bir konuma atar | Sırasız atlar, asla tekrar etmez |
| İleri giden değer durumu | 2¹²⁸ yapraklı tek yönlü ağaç; yalnızca şimdiki yaprak ve gelecek saklanır | Geçmiş silinir, geri hesaplanamaz |

Adımın değeri: `V(i) = HMAC-SHA512(yaprak_i, "OTIS|deger|" ‖ π(i))`, 512 bit.

**Gizli permütasyon.** `π`, sıra sırrı `P` (512 bit) ile anahtarlanmış 8 turlu bir Feistel ağıdır. Tur fonksiyonu HMAC-SHA512, yarım genişlik 128 bit. Her adım uzayda tek bir konuma düşer. Konumlar bir önceki adıma göre yaklaşık yarı yarıya "geriye", yarı yarıya "ileriye" atlar. Sırrı bilen `π⁻¹` ile konumdan adıma döner.

**İleri giden durum.** Anahtar dosyasında ağacın kökü yoktur. Yalnızca şimdiki yaprak ve ondan sonraki tüm adımları kapsayan en fazla 128 düğüm bulunur. Bir düğümden yalnızca kendi altındaki yapraklar türetilebilir. Bu yüzden anahtar `ilerle(j)` ile `j` adımına geçtiğinde, `j`'den önceki hiçbir yaprak bir daha hesaplanamaz. Herhangi bir adıma atlamak en fazla 128 HMAC sürer.

## 2. Kutu ve dönen kapak

```
SİHİR 8 | kimlik 16 | kutu_id 32 | konum p 32 | tuz n 32 | sarılı CK 64 | kapak mührü 64 | gövde mührü 64 | gövde …
└──────────────────────────────── 312 baytlık kapak ─────────────────────────────────────────┘
```

- **Gövde:** Veri, kutuya özel rastgele bir içerik anahtarıyla (CK, 512 bit) bir kez kilitlenir. Pedi `HMAC(Ks, blok no)`, mührü `HMAC(Km, SİHİR ‖ kutu_id ‖ C)` ile oluşur. Gövdeye bir daha dokunulmaz.
- **Kapak:** CK, `V(i)`'den türetilen 64 baytlık bir pedle XOR'lanır. Bu, CK için birebir One-Time Pad'dir. Kapak mührü, kapağın tüm alanlarını ve gövde mührünü kapsar.
- **Döndürme (`dondur`):** Kasadaki her kutunun kapağı eski adımda açılır, şimdiki adımda yeni bir tuzla yeniden sarılır, sonra anahtar ilerleyip eski adımları siler. 10 GB'lık bir kutu için de yalnızca 312 bayt yazılır.
- **Kesintiye dayanıklılık:** Sıra şöyledir: yeni kapaklar hesaplanır, günlüğe yazılır, kutulara yazılır, anahtar kaydedilir, günlük silinir. Anahtar kaydedilmeden önce kesinti olursa eski durum yerinde kalır. Bir sonraki çalıştırmada günlük işi tamamlar. Bu sayede hiçbir kutu kaybolmaz (`test_kesinti_sonrasi…`).
- **Konum açıkta, adım gizli:** Kutu, adım yerine konumu `p` taşır. Dışarıdan bakan biri kutunun ne zaman kilitlendiğini, kutular arasındaki zaman farkını ya da sırayı göremez.

## 3. Güvenlik gerekçesi

**Tek varsayım (A1):** HMAC-SHA512, rastgele bir anahtarla kullanıldığında sözde rastgele bir fonksiyondur (PRF).

1. **Permütasyon (PRP).** PRF turlu Feistel ağı, Luby–Rackoff (1988) teoremine göre 4 turdan itibaren güçlü bir sözde rastgele permütasyondur. Bu tasarımda 8 tur kullanılıyor. 40 yılda kullanılan yaklaşık 2⁴² adım için ayırt etme sınırı ihmal edilebilir: `q²/2¹²⁸ ≈ 2⁻⁴⁴`.
2. **İleri gizlilik.** Ağaç bir GGM yapısıdır (Goldreich–Goldwasser–Micali, 1986). A1 altında, saklanan düğümleri bilen biri için silinmiş yapraklar rastgeleden ayırt edilemez. Bu, ileri güvenli üreteçlerin standart gerekçesidir (Bellare–Yee, 2003). Sonuç: anahtarın bugünkü durumunu ele geçiren, bir kutunun döndürmeden önceki eski kopyasını açamaz (`test_dondurme…`). Kesin ifadeyle: bu, eski kopyaları ve artık kasada olmayan kutuları korur. Hâlâ kasada duran bir kutunun güncel kopyası ise, içeriği aynı olduğu için, güncel anahtarla açılır; böyle olması da gerekir.
3. **Gizlilik.** Hibrit oyunlarda önce `V(i)`, sonra kapak pedi, sonra gövde pedi gerçek rastgele değerlerle değiştirilir. Bu noktada hem kapak hem gövde tam bir One-Time Pad olur. Toplam fark, PRF avantajlarının toplamı ile tuz çakışması olasılığıyla sınırlıdır: `q²/2²⁵⁷`.
4. **Bütünlük.** 512 bitlik iki mühür (kapak ve gövde) var. Tek bir bit değişikliği bile yakalanır; sahte mühür tutturma olasılığı deneme başına 2⁻⁵¹². Kapak mührü gövde mührünü kapsadığı için kapak başka bir kutunun gövdesine taşınamaz.
5. **Kaba kuvvet.** Sırları klasik yolla bulmak 2⁵¹² deneme gerektirir. Kuantum (Grover) ile yaklaşık 2²⁵⁶ ardışık adım gerekir; saniyede 10⁹ adımla bu ≈ 3,7 × 10⁶⁰ yıl eder.

## 4. Dürüst sınırlar

1. **Varsayıma dayalı.** Shannon sınırı gereği güvenlik koşulsuz değildir; A1'e dayanır.
2. **Kutu kasada olmalı.** Döndürme sırasında kasada olmayan kopyalar eski adımda kalır ve anahtar ilerledikten sonra açılamaz. İleri gizlilik tam olarak budur. Yedekler kasanın içinde tutulmalı ya da döndürmeden önce kasaya eklenmeli.
3. **İki cihaz için ortak kasa.** Bir cihaz kutunun adımından ilerideyse o kutuyu açamaz. Geride olan cihaz her zaman açar. İki cihaz aynı kasayı döndürdüğünde kutular hep en ileri adımda durur ve ikisi de açar (`test_iki_cihaz…`).
4. **Diskte iz kalabilir.** Eski anahtar durumu atomik olarak üzerine yazılır. Ancak SSD'ler eski bloğu fiziksel olarak hemen silmeyebilir. Bu yüzden tam disk şifrelemesi (BitLocker) önerilir.
5. **Bir değer, bir döndürme.** Her adımın değeri, o döndürmede kasadaki kapakları bir kez sarar (her kapak kendi tuzuyla). Ardından silinir.
6. **Prototip.** Python, mühür karşılaştırması dışında yan kanal saldırılarına karşı sertleştirilmemiştir. Bağımsız kriptografik inceleme yapılmamıştır.

## 5. Gerçek OTP kipi

**Ped.** Gerçek rastgele bir bayt dizisidir; iki cihaza bir kez yüklenir (A dosyası ve B dosyası, içerik aynı). A yalnızca ilk yarıdan, B yalnızca ikinci yarıdan gönderir. Bu sayede iki cihaz, hiç haberleşmeden bile aynı baytı asla kullanamaz (`test_yonler_cakismaz…`).

**Mesaj.** Her mesaj kendi ped bölgesini tüketir: 132 bayt mühür anahtarı ve mesaj kadar ped. Şifreli metin `C = mesaj ⊕ ped`'dir, yani birebir Vernam şifresi. Mühür, 2⁵²¹ − 1 asal cisminde tek kullanımlık bir polinom mühürdür (Wegman–Carter, 1981).

**Kullanılan değer silinir.** Gönderen, ped bölgesini mesaj cihazdan çıkmadan önce kendi kopyasında sıfırlar. İmleç bölgeden önce ilerler; bu yüzden kesinti olsa bile bölge bir daha seçilemez. Alan taraf, mesajı açıp teslim ettikten sonra kendi kopyasındaki bölgeyi siler. Sonuç olarak her mesaj **yalnızca bir kez** okunabilir; ped iki cihazdan da ele geçse bile okunmuş mesajlar açılamaz.

**Güvenlik (varsayımsız).**
1. *Gizlilik:* Ped bölgesi düzgün rastgele ve tek kullanımlık olduğu için Shannon (1949) teoremine göre şifreli metin mesaj hakkında hiçbir bilgi taşımaz. Bu sonuç sınırsız hesap gücüne, kuantum bilgisayar da dahil, karşı geçerlidir.
2. *Bütünlük:* Mühür anahtarı `(r, s)` rastgele ve tek kullanımlıktır. L bloklu bir mesajda sahte mühür tutturma olasılığı en fazla `(L + 1) / (2⁵²¹ − 1)` olur. Bu da sınırsız hesap gücüne karşı geçerlidir.

**Dürüst sınırlar.**
1. *Rastgelelik kaynağı:* Ped, işletim sisteminin kriptografik üretecinden gelir (Windows'ta BCryptGenRandom). Bu üreteç donanım gürültüsüyle beslenir, ama teknik olarak kendisi de bir hesaplamadır. Tam varsayımsızlık için `--ek-entropi` ile bir donanım rastgele sayı üretecinin ya da zar atışlarının çıktısı verilmelidir. Ped bu kaynakla XOR'lanır; kaynaklardan biri gerçekten rastgeleyse ped de gerçekten rastgeledir.
2. *Ped tükenir:* Varsayıma dayanmamanın bedeli budur (Shannon sınırı). 1 MiB'lik bir ped, her yönde yaklaşık 524 KB mesaj taşır. Bittiğinde iki cihaz yeni bir pedi elden taşımalıdır.
3. *Pedin taşınması:* Ped iki cihaz arasında yalnızca fiziksel olarak (USB bellek, elden) taşınmalıdır. Ağ üzerinden gönderilen bir ped, varsayımsızlığını kaybeder.
4. *Diskte iz:* Kasa kipindeki gibi, SSD'ler sıfırlanan bayt bloğunu hemen silmeyebilir. Tam disk şifrelemesi önerilir.

## 6. Mesaj kipi

**Kanal.** `kanal` komutu iki dosya üretir: A ve B. İçlerinde ortak sıra sırrı `P` ve her yön için ayrı bir tek yönlü ağaç bulunur (A→B ve B→A). Her cihaz, kendi yönünün kalan yapraklarını ve karşı yönün henüz açılmamış yapraklarını tutar. Yönler ayrı olduğu için iki cihaz aynı yaprağı asla kullanamaz.

**Gönderme.** Gönderen, kendi yönündeki sıradaki kullanılmamış adımı `i` seçer. Yaprağı türetir ve hemen siler. Durum diske kaydedilmeden mesaj cihazdan çıkmaz; kesinti olursa en kötü ihtimalle bir adım boşa gider, ama hiçbir adım iki kez kullanılmaz. Adım, gizli permütasyonla gizlenir (`p = π(2i + yön)`), bu yüzden mesajlardan ne sıraları ne de sayıları okunabilir.

```
SİHİR 8 | konum p 32 | C | mühür 64
V = HMAC(yaprak_i, "OTIS|mesaj-deger|" ‖ p)     C = mesaj ⊕ HMAC(Ks, blok no)     mühür = HMAC(Km, başlık ‖ C)
```

Kanal kimliği mesajda yer almaz. Bu yüzden dışarıdan bakan biri, iki mesajın aynı kanala ait olduğunu anlayamaz.

**Alma.** Alan, `π⁻¹(p)` ile adımı ve yönü bulur, yaprağı türetir, mührü doğrular ve mesajı açar. Ardından ağaçtan **yalnızca o yaprağı** siler (delme). Geç ya da sırasız gelen mesajlar bu sayede açılabilir. Açılmış bir mesaj ise bir daha açılamaz; çünkü yaprağı silinmiştir ve kalan düğümlerden geri hesaplanamaz.

**Güvenlik.**
1. *Gizlilik ve bütünlük:* Kasa kipindeki gerekçenin aynısıdır. A1 altında her yaprak rastgeleden ayırt edilemez; ped ve mühür anahtarı rastgele olduğunda şifreleme bir One-Time Pad'e dönüşür.
2. *İleri gizlilik:* Gönderilmiş ve açılmış her mesajın yaprağı her iki cihazda da silinir. Cihazlardan biri bugün ele geçse bile, o güne kadar açılmış mesajlar açılamaz (GGM ağacında delme; Bellare–Yee 2003, Green–Miers 2015).
3. *Tekrar saldırısı:* Aynı mesaj ikinci kez gönderilirse reddedilir.

**Dürüst sınırlar.**
1. *Henüz ulaşmamış mesajlar:* Yolda kalmış ya da kaybolmuş mesajların yaprakları, geç gelme ihtimaline karşı alan tarafta saklanır. Alıcı cihaz ele geçerse bu mesajlar açılabilir. Bu, sırasız teslimi mümkün kılmanın bedelidir.
2. *Taşıyıcı:* Mesajı WhatsApp, e-posta ya da USB gibi bir taşıyıcı götürür. Taşıyıcı içeriği okuyamaz ve değiştiremez, ama mesajı geciktirebilir ya da hiç iletmeyebilir. Mesajın kime gittiği de taşıyıcıya görünür.
3. *Durum büyüklüğü:* Sıralı teslimde her iki taraf da en fazla 128 düğüm tutar. Her kayıp mesaj alan tarafa en fazla 128 düğüm daha ekler.

## 7. Uygulama güvenliği

Matematik doğru olsa bile uygulama hataları bir sistemi kırabilir. Aşağıdaki önlemler, bir iç denetimde bulunan açıkları kapatır. Her biri bir testle korunur.

1. **Eşzamanlı kullanım.** Aynı kanal ya da ped dosyası iki işlemde aynı anda açıldığında, iki işlemin aynı değeri seçip iki mesajda kullanması mümkündü ve bu, iki mesajın XOR'unu sızdırırdı (denetimde kanıtlandı). Artık her durum dosyası işletim sistemi düzeyinde bir kilitle korunuyor (`fcntl.flock`, Windows'ta `msvcrt.locking`). Kilit yalnızca "oku, değeri seç, kaydet" anını kapsar; parola ve mesaj kilit alınmadan önce sorulur. Test belirlenimcidir: yarış penceresini yapay olarak açar ve önce kilitsiz hâlde açığın gerçekten oluştuğunu, sonra kilitle kapandığını kanıtlar.
2. **Dosya izinleri.** Anahtar, kanal ve ped dosyaları ile açılan içerikler, yalnızca sahibinin okuyabileceği şekilde (`0600`) oluşturulur. Önceden Linux ve macOS'ta herkes okuyabiliyordu.
3. **Atomik ve dayanıklı yazım.** Durum dosyaları her yazımda benzersiz bir geçici dosyaya yazılır, diske işlenir, tek adımda yerine konur; ardından klasör de diske işlenir. Ani güç kesintisinde ya eski durum ya da yeni durum kalır, ikisinin karışımı asla.
4. **Parola.** scrypt, OWASP'ın önerdiği değerlerle çalışır: N = 2¹⁷, r = 8, p = 1. Her parola denemesi yaklaşık 128 MiB bellek ister. Parametre dosyada saklanır.
5. **Saat farkı.** Döndürme hedefi, kasadaki en ileri kapaktan geride olamaz. Saati geride kalan bir cihaz da döndürse, kutular diğer cihazın erişemeyeceği bir adıma inmez.
6. **Karşılaştırmalar.** Tüm mühür karşılaştırmaları sabit zamanlıdır (`hmac.compare_digest`).

**Tüm kipler için dürüst sınırlar.**
1. *Üst veri:* Şifreli içerik okunamaz, ama boyutu görünür. OTP mesajları kendi ped konumunu açıkta taşır; bu, bir yöndeki mesajların sırasını ele verir. Kasa kutuları hangi anahtara ait olduklarını gösterir.
2. *Yedekler ve bulut geçmişi:* Anahtar, kanal ya da ped dosyasının eski bir kopyası, silinmiş değerleri geri getirir; ileri gizlilik o kopya için ortadan kalkar. Bu dosyaları OneDrive, Google Drive ya da Dropbox gibi sürüm geçmişi tutan klasörlerde ve yedeklerde saklama. Yedek, iki cihazın kendisidir.
3. *Ele geçirilmeden sonra iyileşme yok:* Bir anahtar dosyası çalınırsa, yeni bir anahtar oluşturulana kadar sonraki kutular ve mesajlar da açılabilir. Şüphe varsa yeni bir anahtar, kanal ya da ped oluştur.
4. *Bellek:* Python, sırları bellekten güvenilir biçimde silemez; takas dosyası ya da hazırda bekletme dosyası onları diske yazabilir. Rust programı sırları işi biter bitmez siler, ama işletim sistemi onları önceden kopyalamış olabilir. Tam disk şifrelemesi bu riski azaltır.

## 8. Doğrulama

`python test_otis.py` komutu 27 testi çalıştırır.
- *Kasa kipi:* permütasyonun tersinirliği ve tekrarsızlığı, sırasız atlama, ileri gizlilik, döndürme, iki cihaz ve 40 yıl, kasadan ayrılan kutu, kesinti kurtarma, yanlış anahtar ve kurcalama, parola, sabit test vektörleri.
- *OTP kipi:* şifreli metnin birebir `mesaj ⊕ ped` olması, tek okuma ve iki tarafta silme, yönlerin hiç çakışmaması ve ped tükenince durma, kurcalama ve yanlış ped, ek entropi.
- *Mesaj kipi:* iki yön, sırasız teslim ve tek açılma; kullanılan yaprakların iki tarafta da hesaplanamaması ve durumun küçük kalması; delmenin yalnızca tek yaprağı silmesi; kurcalama, başka kanal ve parolalı dosyadan yükleme.
- *Uygulama güvenliği:* eşzamanlı gönderimde aynı değerin ve aynı ped baytının iki kez kullanılamaması (kilitsizken açığın oluştuğu da kanıtlanır), dosya izinleri ve scrypt parametresi, saat farkı, mesajların kanala bağlanamaması.
- *Komut satırı:* Türkçe ve İngilizce olarak gerçek bir işlem şeklinde çalışır; iki cihaz bir anahtar, kanal ya da ped için aynı parmak izini görür, yolda değiştirilen bir kanal ya da ped farklı bir parmak izi gösterir; eşitlenen bir klasördeki (OneDrive, Dropbox, Google Drive, iCloud ve diğerleri) gizli dosya için uyarı verilir.

`test_vektorleri.json` dosyasındaki konum ve değer, uygulama kodu kullanılmadan yalnızca `hmac` ile yeniden hesaplanarak doğrulandı.

**İkinci uygulama (`otis-rs/`).** Aynı komutlara ve dosya biçimlerine sahip, Rust ile yazılmış tam bir uygulama; Python kodu kullanılmadan bu belgeden yazıldı. Her sırrı, kapsam dışına çıkınca silinen bellekte tutar (`zeroize`) ve mühürleri sabit sürede karşılaştırır. `capraz_test.py` Windows, macOS ve Linux'ta iki yönde çalışır: Python 7 farklı boyutta kutu (parolalı ve parolasız, 40 yıllık döndürmeden önce ve sonra), sırasız gelen kanal mesajları ve OTP mesajları kilitler; Rust her birini birebir açmak ve kurcalanmış olanları reddetmek zorundadır. Rust anahtar, kutu, döndürme, kanal ve ped oluşturur; Python hepsini açmak zorundadır. Python'un yarıda bıraktığı döndürmeyi Rust tamamlar; aynı kanaldan aynı anda gönderen Python ve Rust işlemleri asla aynı yaprağı kullanmamalıdır; iki taraf da aynı parmak izlerini hesaplar. İlk, yalnızca açan sürümün yazılması, Rust tarafının scrypt kütüphanesine parametre geçirme biçiminde bir hata buldu; protokolde değil.

**Üçüncü uygulama (`docs/otis-cekirdek.js`).** Kasa kipinin bağımlılıksız, düz JavaScript ile yazılmış hali; kendi SHA-512'si de dahil. Canlı tanıtım sayfası bunu kullanır. `docs/test-cekirdek.js`, SHA-512 ve HMAC sonuçlarını Node'un kendi uygulamasıyla karşılaştırır, test vektörlerini birebir üretir ve iki yönü de dener: Python'un kilitlediği kutuyu JavaScript açar, JavaScript'in kilitlediğini Python açar. Tanıtım sayfası anahtarı ziyaretçinin tarayıcısında yeni oluşturur, ağa hiçbir şey göndermez; OTIS'in nasıl çalıştığını göstermek içindir, gerçek sırları korumak için değil.

**Fuzz testi (`fuzz_otis.py`).** Geçerli kutular, mesajlar, OTP mesajları ve anahtar dosyaları rastgele bozulur. Kabul edilen tek sonuçlar düzgün bir ret ya da, girdi değişmediyse, birebir özgün içeriktir. İlk tur, bozuk bir anahtar ya da kanal dosyasının düzgün bir hata yerine Python hata dökümüyle çöktüğünü buldu; bu düzeltildi. Ardından 200.000 deneme (6.000'i Rust uygulamasına da verildi) hiç bulgu çıkarmadı. 20.000 denemelik bir tur otomatik denetimlerin parçasıdır.

**Protokolün otomatik doğrulanması (`proverif/`).** Mesaj ve kasa protokolleri, ağın tamamını kontrol eden bir saldırgana karşı saldırı arayan standart bir araç olan ProVerif ile modellendi (Dolev–Yao modeli; HMAC tek yönlü fonksiyon). `kontrol.py` her değişiklikte bütün modelleri çalıştırır ve sonuçları modelin içine yazılmış beklenen sonuçlarla karşılaştırır; beklenen saldırılar dahil. Her şeyi "kanıtlayan" bir model boş olabilir; bu yüzden her modelde, saldırı bulunması *gereken* bir senaryo da vardır.

| Model | Özellik | Sonuç |
|---|---|---|
| `kasa.pv` | Kasadan çıkarılmış bir kutunun eski kopyası, güncel anahtar durumu sonradan ele geçse bile gizli kalır (ileri gizlilik) | kanıtlandı |
| `kasa.pv` | Hâlâ kasada duran bir kutunun güncel kopyası, güncel anahtarla açılır | saldırı bulundu, beklendiği gibi |
| `kasa.pv` | Açılan her içerik gerçekten kilitlenmiştir (bütünlük) | kanıtlandı |
| `mesaj.pv` | Açılmış mesajlar, iki cihazın durumu sonradan ele geçse bile gizli kalır (ileri gizlilik) | kanıtlandı |
| `mesaj.pv` | Yolda olan bir mesaj, alıcı ele geçerse açığa çıkar (6. bölümdeki sınır) | saldırı bulundu, beklendiği gibi |
| `mesaj.pv` | Kabul edilen her mesaj karşı cihaz tarafından gönderilmiştir ve yalnızca bir kez kabul edilir (kimlik doğrulama, tekrar yok) | kanıtlandı |

Gerçek OTP kipi sembolik olarak modellenmedi: güvenliği bilgi kuramsaldır ve Shannon'ın kanıtına dayanır; bu, sembolik bir modelden daha güçlü bir güvencedir.

## 9. Tehdit modeli

Bu bölüm, her saldırgan türü için OTIS'in neyi koruduğunu ve neyi korumadığını söyler. "Cihaz durumu" anahtar, kanal ya da ped dosyası demektir.

**Dünya hakkındaki varsayımlar.**
- Paylaşılan sır, ikinci cihaza başka kimse görmeden ulaşır (elden, USB bellekle; asla ağ üzerinden). Yolda onu kopyalayan, o sırrın koruduğu her şeyi okuyabilir. OTIS bunu fark edemez.
- Bir şeyi kilitlerken ya da açarken cihazın kendisi saldırganın denetiminde değildir.
- İşletim sisteminin rastgele sayı üreteci çalışır (gerçek OTP için 5. bölümdeki `--ek-entropi` seçeneğine bak).

| Saldırgan | Korunan | Korunmayan | Bölüm |
|---|---|---|---|
| İki cihaz arasındaki her şeyi görür, saklar, değiştirir, geciktirir ya da siler (ağ, taşıyıcı, bulut) | İçerik okunamaz; her değişiklik fark edilir; bir mesaj tekrar oynatılamaz; kasa ve mesaj kipinde mesajların sırası ve sayısı ile bir kutunun ne zaman kilitlendiği gizli kalır | İçeriğin boyutu, bir şey gönderildiği, kime ve ne zaman gönderildiği; bir yöndeki OTP mesajlarının sırası; bir mesajı silmek ya da geciktirmek | 2, 6, 7, 8 |
| Elinde bir kutu ya da mesaj var, cihaz durumu yok | A1 geçerli olduğu sürece içerik (gerçek OTP'de koşulsuz) | – | 3, 5 |
| Cihaz durumunu bugün ele geçirir | Döndürmeden önce alınmış eski kutu kopyaları; açılmış mesajlar; okunmuş OTP mesajları | Şu anki durumun açabildiği her şey: kasadaki kutular, yolda olan mesajlar ve yeni bir anahtar oluşturulana kadar gelen her yeni şey | 3, 4, 6, 7 |
| Parolalı bir cihaz durumunu ele geçirir | Parola tahminlere dayandığı sürece içerik (scrypt, her tahmin için yaklaşık 128 MiB bellek) | Zayıf bir parola | 7 |
| Cihaz durumunun eski bir kopyasını bulur (yedek, bulut sürüm geçmişi) | – | O eski kopyanın açabildiği her şey: ileri gizlilik o kopya için ortadan kalkar | 7 |
| Cihaz kullanılırken üzerinde zararlı yazılım çalıştırır | – | Cihazdan geçen her şey: hiçbir şifreleme aracı buna karşı koruyamaz | – |
| Daha sonra diske fiziksel olarak erişir | Tam disk şifrelemesi kullanılıyorsa silinmiş değerler | Kullanılmıyorsa SSD'de kalmış eski bloklar, takas ya da hazırda bekletme dosyası | 4, 5, 7 |
| Zamanlama, güç ya da önbellek davranışını ölçer | Etiket karşılaştırmaları (sabit süreli) | Python kodunun diğer bölümleri buna karşı sağlamlaştırılmadı | 4, 7 |
| Anahtarı vermen için seni zorlar | – | OTIS inkâr edilebilirlik sunmaz: açılan bir kutu gerçek içeriğini gösterir | – |

**Kuantum bilgisayarlar.** OTIS açık anahtarlı kriptografi (RSA, eliptik eğriler) kullanmaz. Bu yüzden onları kıran Shor algoritmasının saldıracağı bir şey yoktur. Paylaşılan sır ağ üzerinden kararlaştırılmaz, elden taşınır. Simetrik parçalara karşı Grover algoritması en iyi durumda güvenlik düzeyini bit cinsinden yarıya indirir: 512 bitlik bir sırrı bulmak 2⁵¹² adımdan yaklaşık 2²⁵⁶ adıma düşer (3. bölüm). NIST'in 2026 geçiş planı, kuantum sonrası göçün parçası olarak simetrik standartlarından vazgeçmeyi beklemediğini söyler ve SHA-512'yi en yüksek güvenlik kategorisine (5. kategori) koyar (NIST IR 8547, bölüm 2.1.3 ve 4.1.3). Gerçek OTP kipi hiçbir hesaplamaya dayanmadığı için her bilgisayara karşı geçerlidir. Kuantum bilgisayara karşı en zayıf nokta, klasik bilgisayara karşı olanla aynıdır: cihaz durumundaki zayıf bir parola. Kuramsal olarak Grover parola tahminini karesel hızlandırabilir; bu da güçlü bir parolayı daha da önemli kılar.

**Yapay zekâ.** Yapay zekâyla ya da onsuz, gizli anahtarlı HMAC-SHA512'yi rastgele bir fonksiyondan ayırt edebilen herkesçe bilinen bir yöntem yok. Böyle bir yöntem matematiksel bir çığır olurdu ve yalnızca OTIS'i değil, bugünkü internet güvenliğinin büyük kısmını yıkardı. Yapay zekânın şimdiden etkili olduğu yer koddaki hataları bulmaktır: 2024'te Google'ın Big Sleep ajanı, yıllarca süren fuzz testlerinin kaçırdığı, istismar edilebilir bir hatayı SQLite'ta buldu. OTIS için gerçekçi risk bu yüzden matematik değil, bir uygulama hatasıdır. OTIS buna tamamen açık olarak ve kendini birbirinden bağımsız birkaç yoldan denetleyerek karşılık verir: her riski kanıtlayan testler (8. bölüm), fuzz testi, baytı baytına uyuşmak zorunda olan üç uygulama ve protokolün otomatik doğrulanması. 7. bölümdeki iç denetim gerçek bir açığı tam da böyle buldu. Yapay zekâ dahil her araçla yapılan incelemeler memnuniyetle karşılanır; bkz. [SECURITY.md](SECURITY.md).

## Kaynaklar

- Shannon, C. E. (1949). Communication Theory of Secrecy Systems. *Bell System Technical Journal*, 28(4).
- Wegman, M. N., Carter, J. L. (1981). New hash functions and their use in authentication and set equality. *JCSS*, 22(3).
- Goldreich, O., Goldwasser, S., Micali, S. (1986). How to construct random functions. *Journal of the ACM*, 33(4).
- Luby, M., Rackoff, C. (1988). How to construct pseudorandom permutations from pseudorandom functions. *SIAM Journal on Computing*, 17(2).
- Bellare, M., Canetti, R., Krawczyk, H. (1996). Keying hash functions for message authentication. *CRYPTO '96*.
- Blanchet, B. (2001). An efficient cryptographic protocol verifier based on Prolog rules. *CSFW 2001*.
- Bellare, M., Yee, B. (2003). Forward-security in private-key cryptography. *CT-RSA 2003*.
- Big Sleep team, Google Project Zero and Google DeepMind (2024). From Naptime to Big Sleep: Using Large Language Models To Catch Vulnerabilities In Real-World Code. Project Zero blog.
- Green, M. D., Miers, I. (2015). Forward secure asynchronous messaging from puncturable encryption. *IEEE S&P 2015*.
- Moody, D., Perlner, R., Regenscheid, A., Robinson, A., Cooper, D. (2026). Transition to Post-Quantum Cryptography Standards. NIST IR 8547.
