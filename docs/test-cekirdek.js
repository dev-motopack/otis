#!/usr/bin/env node
/*
 * Tarayıcı çekirdeğinin (otis-cekirdek.js) doğrulaması:
 *   1. SHA-512 ve HMAC-SHA512, Node'un bağımsız uygulamasıyla birebir aynı mı
 *   2. test_vektorleri.json (Python ve Rust ile aynı vektörler) tutuyor mu
 *   3. kilitle / döndür / aç; eski kopya ve kurcalanmış kutu reddediliyor mu
 *   4. İki yönlü uyumluluk: JS'in kilitlediğini Python açıyor, Python'un kilitlediğini JS açıyor
 *   node docs/test-cekirdek.js
 */
"use strict";
const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");
const O = require("./otis-cekirdek.js");

const KOK = path.join(__dirname, "..");
let sayac = 0;
const dene = (ad, f) => { f(); sayac++; console.log("ok  " + ad); };

dene("SHA-512 = Node (0..400 bayt)", () => {
  for (let n = 0; n <= 400; n++) {
    const v = crypto.randomBytes(n);
    assert.strictEqual(O.hex(O.sha512(v)), crypto.createHash("sha512").update(v).digest("hex"), "n=" + n);
  }
});

dene("HMAC-SHA512 = Node (anahtar 0, 64, 128, 200 bayt)", () => {
  for (const k of [0, 64, 128, 200]) {
    const a = crypto.randomBytes(k), v = crypto.randomBytes(77);
    assert.strictEqual(O.hex(O.hmac(a, v)), crypto.createHmac("sha512", a).update(v).digest("hex"));
  }
});

dene("test_vektorleri.json (Python ve Rust ile aynı)", () => {
  const v = JSON.parse(fs.readFileSync(path.join(KOK, "test_vektorleri.json"), "utf8"));
  const kok = Buffer.from(v.kok, "hex"), adim = BigInt(v.adim);
  const perm = new O.Permutasyon(Buffer.from(v.sira, "hex"));
  const konum = perm.konum(adim);
  assert.strictEqual(konum.toString(16).padStart(64, "0"), v.konum);
  assert.strictEqual(perm.adim(konum), adim);
  const yaprak = O.in_(kok, 0n, 0n, adim).yaprak;
  assert.strictEqual(O.hex(O.hmac(yaprak, Buffer.from("OTIS|deger|"), O.bayt(konum, 32))), v.deger);
  assert.strictEqual(O.hex(O.in_(kok, 0n, 0n, 0n).yaprak), v.yaprak_0);
});

dene("kilitle, döndür, aç; eski kopya ve kurcalama reddedilir", () => {
  const a = O.Anahtar.yeni(), veri = Buffer.from("Tek sır. İki cihaz. Sonsuz senkronizasyon.");
  const eski = O.kilitle(a, veri, 5n);
  assert.deepStrictEqual(Buffer.from(O.ac(a, eski)), veri);
  const { kutu, silinen } = O.dondur(a, eski, 2048n * 3600n);
  assert.strictEqual(silinen, 2048n * 3600n);
  assert.deepStrictEqual(Buffer.from(O.ac(a, kutu)), veri);
  assert.throws(() => O.ac(a, eski), O.OtisHatasi);                     // ileri gizlilik
  for (const i of [10, 60, 100, 150, 200, 300, kutu.length - 1]) {
    const bozuk = Uint8Array.from(kutu);
    bozuk[i] ^= 1;
    assert.throws(() => O.ac(a, bozuk), O.OtisHatasi, "konum " + i);
  }
  const konumlar = new Set();
  for (let i = 0n; i < 2048n; i++) konumlar.add(a.perm.konum(a.adim + i));
  assert.strictEqual(konumlar.size, 2048);                               // 1 saniye, tekrar yok
});

dene("iki yönlü uyumluluk: JS ⇄ Python", () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "otis-"));
  const py = (kod) => execFileSync("python3", ["-B", "-c", `import sys; sys.path.insert(0, ${JSON.stringify(KOK)}); import otis\n${kod}`],
                                   { cwd: d, encoding: "utf8" });
  // JS kilitler, Python açar
  const a = O.Anahtar.yeni(), veri = crypto.randomBytes(1000);
  const { kutu } = O.dondur(a, O.kilitle(a, veri, 7n), 2048n * 60n);
  const gizli = { sira: O.hex(a.perm.sira), dogum_ns: a.dogumMs * 1e6, adim: Number(a.adim), yaprak: O.hex(a.yaprak),
                  ortu: a.ortu.map((x) => [Number(x.s), x.o.toString(16), O.hex(x.k)]) };
  fs.writeFileSync(path.join(d, "js.key"), JSON.stringify({ tur: "otis-anahtar", kimlik: O.hex(a.kimlik),
                   gizli: Buffer.from(JSON.stringify(gizli)).toString("base64") }));
  fs.writeFileSync(path.join(d, "js.otis"), kutu);
  assert.strictEqual(py("print(otis.ac(otis.Anahtar.yukle('js.key'), open('js.otis','rb').read()).hex())").trim(),
                     veri.toString("hex"));
  // Python kilitler, JS açar
  py("a = otis.Anahtar.yeni(); a.kaydet('py.key'); open('py.otis','wb').write(otis.kilitle(a, b'Python kilitledi', 99))");
  const g = JSON.parse(Buffer.from(JSON.parse(fs.readFileSync(path.join(d, "py.key"), "utf8")).gizli, "base64").toString());
  const b = new O.Anahtar(Buffer.from(g.sira, "hex"), g.dogum_ns / 1e6, BigInt(g.adim), Buffer.from(g.yaprak, "hex"),
                          g.ortu.map(([s, o, k]) => ({ s: BigInt(s), o: BigInt("0x" + o), k: Buffer.from(k, "hex") })));
  assert.strictEqual(Buffer.from(O.ac(b, fs.readFileSync(path.join(d, "py.otis")))).toString(), "Python kilitledi");
  fs.rmSync(d, { recursive: true });
});

dene("hız: saniyede 2048 değer", () => {
  const a = O.Anahtar.yeni(), bas = Date.now();
  for (let i = 0n; i < 2048n; i++) a.deger(a.adim + 1n + i);           // konum + yaprak + değer
  const ms = Date.now() - bas;
  console.log(`    2048 değer ${ms} ms`);
  assert.ok(ms < 1000, "2048 değer bir saniyeden kısa sürmeli");
});

console.log(`${sayac} test geçti.`);
