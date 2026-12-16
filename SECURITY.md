# Security Policy · Güvenlik Politikası

[English](#english) · [Türkçe](#türkçe)

## English

### Status

OTIS is a research prototype and has **not yet been independently audited**. Its security arguments are public in [DESIGN.md](DESIGN.md), and every claimed property is covered by tests. Until an independent review takes place, do not use OTIS as your only protection for life-critical secrets. The true one-time pad mode is the exception: its secrecy and integrity do not rest on any computational assumption.

### Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting instead: open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainers will see your report.

Please include:
- which mode is affected (vault, one-time pad, messages) and the OTIS version or commit,
- a description of the attack and what it achieves,
- steps or code to reproduce it, if you have them.

We will acknowledge your report, keep you informed, fix the problem in the open once it is safe to do so, and credit you unless you prefer to stay anonymous.

### Scope

All design-level and implementation-level weaknesses are in scope. That includes the cryptographic constructions, key and state files, deletion of used values, crash recovery, the command-line tool, and the documentation's security claims. Known limitations listed in DESIGN.md (section 4, the limits under sections 5, 6 and 7, and the "not protected" column of the threat model in section 9) are not vulnerabilities in themselves, but better solutions to them are very welcome.

### Supported versions

Only the latest commit on the `main` branch is supported.

### Verifying a release

Every release after 0.1.0 can be checked in three independent ways, so that nobody can pass off a modified package as OTIS:

1. **PyPI attestation.** The package is uploaded by this repository's own workflow through Trusted Publishing, with no stored password or token. On [pypi.org/project/otis-crypto](https://pypi.org/project/otis-crypto/) the files show that they were published from `dev-motopack/otis`.
2. **GitHub attestation.** Every file attached to a GitHub release, including the ready-built Rust programs for Linux, Windows and macOS, carries a signed build provenance attestation. Check a downloaded file with the GitHub CLI:

   ```sh
   gh attestation verify otis_crypto-<version>-py3-none-any.whl --repo dev-motopack/otis
   ```
3. **Rebuild it yourself.** The wheel is reproducible: built from the release commit with the commit's time as timestamp, it is the same file bit for bit, which the automatic checks confirm on every change. Compare your SHA-256 with the one on PyPI:

   ```sh
   git clone https://github.com/dev-motopack/otis && cd otis && git checkout v<version>
   SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" python -m build --wheel
   sha256sum dist/*.whl
   ```

Version 0.1.0 was published before this process and has only the PyPI attestation.

## Türkçe

### Durum

OTIS bir araştırma prototipidir ve **henüz bağımsız olarak denetlenmedi**. Güvenlik gerekçeleri [TASARIM.md](TASARIM.md) dosyasında herkese açıktır ve iddia edilen her özellik testlerle doğrulanır. Bağımsız bir inceleme yapılana kadar, hayati sırların için OTIS'i tek korumanın olarak kullanma. Gerçek OTP kipi bunun istisnasıdır: gizliliği ve bütünlüğü hiçbir hesaplama varsayımına dayanmaz.

### Güvenlik açığı bildirmek

Bir güvenlik sorunu için lütfen **herkese açık bir "issue" açma**. Bunun yerine GitHub'ın gizli bildirim özelliğini kullan: bu reponun **Security** sekmesini aç ve **Report a vulnerability** seçeneğine tıkla. Bildirimini yalnızca proje sorumluları görür.

Lütfen şunları ekle:
- hangi kipin etkilendiği (kasa, OTP, mesaj) ve OTIS sürümü ya da commit'i,
- saldırının tarifi ve neyi başardığı,
- elinde varsa saldırıyı yeniden üretmeye yarayan adımlar ya da kod.

Bildirimini aldığımızı sana bildiririz, seni süreç boyunca bilgilendiririz, güvenli olduğu anda sorunu açıkça düzeltiriz. Anonim kalmak istemediğin sürece adını da teşekkür olarak anarız.

### Kapsam

Tasarım ve uygulama düzeyindeki tüm zayıflıklar kapsamdadır: kriptografik yapılar, anahtar ve durum dosyaları, kullanılan değerlerin silinmesi, kesinti kurtarma, komut satırı aracı ve belgelerdeki güvenlik iddiaları. TASARIM.md'de listelenen bilinen sınırlar (4. bölüm, 5., 6. ve 7. bölümlerin altındaki sınırlar ve 9. bölümdeki tehdit modelinin "korunmayan" sütunu) tek başına açık sayılmaz; ama bunlara daha iyi çözümler her zaman memnuniyetle karşılanır.

### Desteklenen sürümler

Yalnızca `main` dalındaki en son commit desteklenir.

### Bir sürümü doğrulamak

0.1.0'dan sonraki her sürüm birbirinden bağımsız üç yoldan denetlenebilir; böylece kimse değiştirilmiş bir paketi OTIS diye dağıtamaz:

1. **PyPI kanıtı.** Paket, hiçbir parola ya da anahtar saklanmadan, Trusted Publishing ile bu reponun kendi iş akışı tarafından yüklenir. [pypi.org/project/otis-crypto](https://pypi.org/project/otis-crypto/) sayfasında dosyaların `dev-motopack/otis` reposundan yayımlandığı görünür.
2. **GitHub kanıtı.** Bir GitHub sürümüne eklenen her dosya, Linux, Windows ve macOS için hazır derlenmiş Rust programları da dahil, imzalı bir derleme kökeni kanıtı taşır. İndirdiğin dosyayı GitHub komut satırı aracıyla denetle:

   ```sh
   gh attestation verify otis_crypto-<sürüm>-py3-none-any.whl --repo dev-motopack/otis
   ```
3. **Kendin derle.** Paket (wheel) tekrar üretilebilir: sürüm commit'inden, commit'in zamanı zaman damgası olarak kullanılarak derlendiğinde baytı baytına aynı dosya çıkar; otomatik denetimler bunu her değişiklikte doğrular. Kendi SHA-256 değerini PyPI'dekiyle karşılaştır:

   ```sh
   git clone https://github.com/dev-motopack/otis && cd otis && git checkout v<sürüm>
   SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" python -m build --wheel
   sha256sum dist/*.whl
   ```

0.1.0 sürümü bu süreçten önce yayımlandı ve yalnızca PyPI kanıtına sahiptir.
