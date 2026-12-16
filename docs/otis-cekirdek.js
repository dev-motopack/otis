/*
 * OTIS — tarayıcı çekirdeği (üçüncü uygulama).
 * DESIGN.md'deki tanımın JavaScript ile yazılmış hâli: SHA-512, HMAC-SHA512,
 * gizli permütasyon, ileri giden ağaç ve dönen kapaklı kutu. Python sürümüyle
 * aynı biçimi kullanır; test_vektorleri.json ve docs/test-cekirdek.js ile doğrulanır.
 * Dış bağımlılık yoktur; hiçbir veri hiçbir yere gönderilmez.
 */
(function (kok) {
  "use strict";

  // ---------------------------------------------------------------- SHA-512
  // Sabitler tanımlarından hesaplanır (FIPS 180-4): ilk 80 asalın küp kökünün ve
  // ilk 8 asalın karekökünün kesirli kısmının ilk 64 biti. Elle yazım hatası olamaz.
  function tamKok(n, us) {
    let x = 1n << BigInt(Math.ceil(n.toString(2).length / us) + 1);
    for (;;) {
      const y = ((BigInt(us) - 1n) * x + n / x ** BigInt(us - 1)) / BigInt(us);
      if (y >= x) return x;
      x = y;
    }
  }
  const asallar = [];
  for (let n = 2; asallar.length < 80; n++) if (asallar.every((p) => n % p)) asallar.push(n);
  const M64 = (1n << 64n) - 1n;
  const ikiye = (v) => [Number(v >> 32n), Number(v & 0xffffffffn)];
  const K = new Int32Array(asallar.flatMap((p) => ikiye(tamKok(BigInt(p) << 192n, 3) & M64)));
  const H0 = new Int32Array(asallar.slice(0, 8).flatMap((p) => ikiye(tamKok(BigInt(p) << 128n, 2) & M64)));

  const W = new Int32Array(160);
  function sikistir(H, blok, o) {
    const g = new DataView(blok.buffer, blok.byteOffset);
    for (let t = 0; t < 32; t++) W[t] = g.getInt32(o + 4 * t);
    for (let t = 16; t < 80; t++) {
      const xh = W[2 * t - 30], xl = W[2 * t - 29], yh = W[2 * t - 4], yl = W[2 * t - 3];
      // σ0 = rotr1 ^ rotr8 ^ shr7 ; σ1 = rotr19 ^ rotr61 ^ shr6
      const s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
      const s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));
      const s1h = ((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6);
      const s1l = ((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26));
      const lo = (s0l >>> 0) + (s1l >>> 0) + (W[2 * t - 13] >>> 0) + (W[2 * t - 31] >>> 0);
      W[2 * t + 1] = lo;
      W[2 * t] = s0h + s1h + W[2 * t - 14] + W[2 * t - 32] + Math.floor(lo / 4294967296);
    }
    let ah = H[0], al = H[1], bh = H[2], bl = H[3], ch = H[4], cl = H[5], dh = H[6], dl = H[7];
    let eh = H[8], el = H[9], fh = H[10], fl = H[11], gh = H[12], gl = H[13], hh = H[14], hl = H[15];
    for (let t = 0; t < 80; t++) {
      // Σ1(e) = rotr14 ^ rotr18 ^ rotr41 ; Σ0(a) = rotr28 ^ rotr34 ^ rotr39
      const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
      const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
      const chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
      const t1l = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K[2 * t + 1] >>> 0) + (W[2 * t + 1] >>> 0);
      const t1h = hh + S1h + chh + K[2 * t] + W[2 * t] + Math.floor(t1l / 4294967296);
      const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
      const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
      const mjh = (ah & bh) ^ (ah & ch) ^ (bh & ch), mjl = (al & bl) ^ (al & cl) ^ (bl & cl);
      const t2l = (S0l >>> 0) + (mjl >>> 0);
      const t2h = S0h + mjh + Math.floor(t2l / 4294967296);
      hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
      const el2 = (dl >>> 0) + (t1l >>> 0);
      eh = (dh + t1h + Math.floor(el2 / 4294967296)) | 0; el = el2 | 0;
      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
      const al2 = (t1l >>> 0) + (t2l >>> 0);
      ah = (t1h + t2h + Math.floor(al2 / 4294967296)) | 0; al = al2 | 0;
    }
    const s = [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl];
    for (let i = 0; i < 16; i += 2) {
      const lo = (H[i + 1] >>> 0) + (s[i + 1] >>> 0);
      H[i] = (H[i] + s[i] + Math.floor(lo / 4294967296)) | 0;
      H[i + 1] = lo | 0;
    }
  }

  /** baslangic: önceden işlenmiş blokların durumu; onceki: o blokların bayt sayısı. */
  function sha512(veri, baslangic = H0, onceki = 0) {
    const n = veri.length, blok = Math.ceil((n + 17) / 128), toplam = n + onceki;
    const b = new Uint8Array(blok * 128);
    b.set(veri);
    b[n] = 0x80;
    const g = new DataView(b.buffer);
    g.setUint32(b.length - 8, Math.floor(toplam / 0x20000000));
    g.setUint32(b.length - 4, (toplam << 3) >>> 0);
    const H = Int32Array.from(baslangic);
    for (let o = 0; o < b.length; o += 128) sikistir(H, b, o);
    const c = new Uint8Array(64), cg = new DataView(c.buffer);
    for (let i = 0; i < 16; i++) cg.setInt32(4 * i, H[i]);
    return c;
  }

  // ---------------------------------------------------------------- yardımcılar
  const yazi = (s) => new TextEncoder().encode(s);
  function birlestir(...p) {
    const c = new Uint8Array(p.reduce((t, x) => t + x.length, 0));
    let i = 0;
    for (const x of p) { c.set(x, i); i += x.length; }
    return c;
  }
  function hmac(anahtar, ...parcalar) {
    if (anahtar.length > 128) anahtar = sha512(anahtar);
    const ic = new Uint8Array(128).fill(0x36), dis = new Uint8Array(128).fill(0x5c);
    for (let i = 0; i < anahtar.length; i++) { ic[i] ^= anahtar[i]; dis[i] ^= anahtar[i]; }
    return sha512(birlestir(dis, sha512(birlestir(ic, ...parcalar))));
  }

  /** Aynı anahtarla çok sayıda HMAC için: iç ve dış ped blokları bir kez işlenir. */
  function hmacHazirla(anahtar) {
    const ic = new Uint8Array(128).fill(0x36), dis = new Uint8Array(128).fill(0x5c);
    for (let i = 0; i < anahtar.length; i++) { ic[i] ^= anahtar[i]; dis[i] ^= anahtar[i]; }
    const icH = Int32Array.from(H0), disH = Int32Array.from(H0);
    sikistir(icH, ic, 0);
    sikistir(disH, dis, 0);
    return (...parcalar) => sha512(sha512(birlestir(...parcalar), icH, 128), disH, 128);
  }
  function bayt(x, n) {
    const c = new Uint8Array(n);
    for (let i = n - 1; i >= 0; i--) { c[i] = Number(x & 0xffn); x >>= 8n; }
    return c;
  }
  function sayi(b) {
    let x = 0n;
    for (const v of b) x = (x << 8n) | BigInt(v);
    return x;
  }
  const hex = (b) => Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("");
  const xor = (a, b) => a.map((v, i) => v ^ b[i]);
  function esit(a, b) {
    if (a.length !== b.length) return false;
    let f = 0;
    for (let i = 0; i < a.length; i++) f |= a[i] ^ b[i];
    return f === 0;
  }
  const rastgele = (n) => kok.crypto.getRandomValues(new Uint8Array(n));
  function akis(k, uzunluk) {
    const c = new Uint8Array(Math.ceil(uzunluk / 64) * 64);
    for (let i = 0; i * 64 < uzunluk; i++) c.set(hmac(k, ETIKET.akis, bayt(BigInt(i), 8)), i * 64);
    return c.subarray(0, uzunluk);
  }

  class OtisHatasi extends Error {}

  const ETIKET = {};
  for (const ad of ["akis|", "perm|", "dal|", "deger|", "kimlik", "kapak-sifre|", "kapak-ped",
                    "kapak-muhur|", "govde-sifre|", "govde-muhur|"])
    ETIKET[ad.replace("|", "").replace("-", "_")] = yazi("OTIS|" + ad);

  // ---------------------------------------------------------------- permütasyon
  const MASKE = (1n << 128n) - 1n;
  class Permutasyon {
    constructor(sira) { this.sira = sira; this.h = hmacHazirla(sira); }
    f(t, x) { return sayi(this.h(ETIKET.perm, new Uint8Array([t]), bayt(x, 16)).subarray(48)); }
    konum(adim) {
      let sol = adim >> 128n, sag = adim & MASKE;
      for (let t = 0; t < 8; t++) [sol, sag] = [sag, sol ^ this.f(t, sag)];
      return (sol << 128n) | sag;
    }
    adim(konum) {
      let sol = konum >> 128n, sag = konum & MASKE;
      for (let t = 7; t >= 0; t--) [sol, sag] = [sag ^ this.f(t, sol), sol];
      return (sol << 128n) | sag;
    }
  }

  // ---------------------------------------------------------------- ileri giden ağaç
  const DERINLIK = 128n;
  const dal = (k, bit) => hmac(k, ETIKET.dal, new Uint8Array([bit]));
  const kapsar = (d, adim) => adim >> (DERINLIK - d.s) === d.o;
  function in_(k, s, o, hedef) {
    const sol = [], sag = [];
    for (; s < DERINLIK; s++) {
      const bit = Number((hedef >> (DERINLIK - s - 1n)) & 1n);
      (bit === 0 ? sag : sol).push({ s: s + 1n, o: o * 2n + 1n - BigInt(bit), k: dal(k, 1 - bit) });
      k = dal(k, bit);
      o = o * 2n + BigInt(bit);
    }
    return { yaprak: k, sol, sag: sag.reverse() };
  }

  // Ardışık adımların yaprakları ortak yolu paylaşır; yol önbelleği her adımı
  // ortalama birkaç HMAC ile türetir (saniyede 2048 değer için gerekli).
  class Turetici {
    constructor() { this.dugum = null; }
    yaprak(d, adim) {
      if (this.dugum !== d) { this.dugum = d; this.yol = [d.k]; this.son = d.o << (DERINLIK - d.s); }
      const fark = adim ^ this.son;
      let ortak = Number(DERINLIK - d.s) - (fark === 0n ? 0 : fark.toString(2).length);
      this.yol.length = Math.min(this.yol.length, ortak + 1);
      for (let i = this.yol.length - 1; i < Number(DERINLIK - d.s); i++) {
        const bit = Number((adim >> (DERINLIK - d.s - BigInt(i) - 1n)) & 1n);
        this.yol.push(dal(this.yol[i], bit));
      }
      this.son = adim;
      return this.yol[this.yol.length - 1];
    }
  }

  class Anahtar {
    constructor(sira, dogumMs, adim, yaprak, ortu) {
      this.perm = new Permutasyon(sira);
      this.kimlik = hmac(sira, ETIKET.kimlik).subarray(0, 16);
      Object.assign(this, { dogumMs, adim, yaprak, ortu, turetici: new Turetici() });
    }
    static yeni() {
      const { yaprak, sag } = in_(rastgele(64), 0n, 0n, 0n);   // kök hemen unutulur
      return new Anahtar(rastgele(64), Date.now(), 0n, yaprak, sag);
    }
    adimSimdi() {
      const t = BigInt(Math.floor((Date.now() - this.dogumMs) * 2048 / 1000));
      return t > this.adim ? t : this.adim;
    }
    yaprakBul(adim) {
      if (adim === this.adim) return this.yaprak;
      if (adim < this.adim) throw new OtisHatasi("silindi");
      const d = this.ortu.find((d) => kapsar(d, adim));
      if (!d) throw new OtisHatasi("sinir");
      return this.turetici.yaprak(d, adim);
    }
    deger(adim, konum = this.perm.konum(adim)) {
      return hmac(this.yaprakBul(adim), ETIKET.deger, bayt(konum, 32));
    }
    ilerle(hedef) {
      if (hedef <= this.adim) return 0n;
      const i = this.ortu.findIndex((d) => kapsar(d, hedef));
      const r = in_(this.ortu[i].k, this.ortu[i].s, this.ortu[i].o, hedef);
      const silinen = hedef - this.adim;
      Object.assign(this, { yaprak: r.yaprak, ortu: r.sag.concat(this.ortu.slice(i + 1)), adim: hedef,
                            turetici: new Turetici() });
      return silinen;
    }
  }

  // ---------------------------------------------------------------- kutu ve dönen kapak
  const SIHIR = new Uint8Array([79, 84, 73, 83, 0, 0, 0, 1]);   // "OTIS\0\0\0\1"
  function kapakYap(a, adim, kutuId, ck, govdeMuhru) {
    const n = rastgele(32), v = a.deger(adim);
    const on = birlestir(SIHIR, a.kimlik, kutuId, bayt(a.perm.konum(adim), 32), n,
                         xor(ck, hmac(hmac(v, ETIKET.kapak_sifre, n), ETIKET.kapak_ped)));
    return birlestir(on, hmac(hmac(v, ETIKET.kapak_muhur, n), on, govdeMuhru), govdeMuhru);
  }
  function kapakAc(a, b) {
    if (b.length < 312 || !esit(b.subarray(0, 8), SIHIR)) throw new OtisHatasi("bicim");
    if (!esit(b.subarray(8, 24), a.kimlik)) throw new OtisHatasi("baska");
    const adim = a.perm.adim(sayi(b.subarray(56, 88))), n = b.subarray(88, 120);
    const v = a.deger(adim);                                    // silinmişse OtisHatasi
    const gm = b.subarray(248, 312);
    if (!esit(hmac(hmac(v, ETIKET.kapak_muhur, n), b.subarray(0, 184), gm), b.subarray(184, 248)))
      throw new OtisHatasi("muhur");
    return { ck: xor(b.subarray(120, 184), hmac(hmac(v, ETIKET.kapak_sifre, n), ETIKET.kapak_ped)),
             kutuId: b.subarray(24, 56), gm, adim };
  }
  function kilitle(a, veri, adim = a.adimSimdi()) {
    const ck = rastgele(64), kutuId = rastgele(32);
    const c = xor(veri, akis(hmac(ck, ETIKET.govde_sifre, kutuId), veri.length));
    const gm = hmac(hmac(ck, ETIKET.govde_muhur, kutuId), SIHIR, kutuId, c);
    return birlestir(kapakYap(a, adim, kutuId, ck, gm), c);
  }
  function ac(a, kutu) {
    const k = kapakAc(a, kutu), c = kutu.subarray(312);
    if (!esit(hmac(hmac(k.ck, ETIKET.govde_muhur, k.kutuId), SIHIR, k.kutuId, c), k.gm))
      throw new OtisHatasi("govde");
    return xor(c, akis(hmac(k.ck, ETIKET.govde_sifre, k.kutuId), c.length));
  }
  /** Kapağı hedef adıma taşır ve anahtarı ilerletir; gövde aynen kalır. */
  function dondur(a, kutu, hedef = a.adimSimdi()) {
    const k = kapakAc(a, kutu);
    if (k.adim > hedef) hedef = k.adim;
    const yeni = birlestir(kapakYap(a, hedef, k.kutuId, k.ck, k.gm), kutu.subarray(312));
    return { kutu: yeni, silinen: a.ilerle(hedef) };
  }

  const OTIS = { sha512, hmac, hex, bayt, sayi, Permutasyon, Anahtar, OtisHatasi, in_,
                 kilitle, ac, dondur, kapakAc, HZ: 2048 };
  if (typeof module !== "undefined" && module.exports) module.exports = OTIS;
  else kok.OTIS = OTIS;
})(typeof globalThis !== "undefined" ? globalThis : this);
