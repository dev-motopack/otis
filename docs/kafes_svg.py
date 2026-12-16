"""README'deki hareketli kafes görselini (docs/kafes.svg) OTIS'in gerçek çıktısından üretir.

Herkese açık bir tanıtım anahtarının ilk L adımındaki gizli konumlar hesaplanır ve
HZ/HIZ kat yavaşlatılmış, sonsuz bir döngü olarak çizilir. Anahtar herkese açık olduğu
için hiçbir sır korumaz; yalnızca gösterim içindir.

    python docs/kafes_svg.py
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import otis  # noqa: E402

TANITIM_SIRRI = hashlib.sha512(b"OTIS public demo key - never use it for real secrets").digest()
L = 128            # döngüdeki adım sayısı
HIZ = 16           # saniyede gösterilen adım (gerçekte 2048)
GORUNEN = 64       # ekranda aynı anda görünen adım
G, Y = 880, 220    # görsel boyutu
DX = (G - 40) / GORUNEN
X0 = G - 20        # en yeni adımın durduğu çizgi
UST, ALT = 14, Y - 14


def main():
    perm = otis.Permutasyon(TANITIM_SIRRI)
    yk = [UST + (perm.konum(i) >> (otis.UZAY_BIT - 64)) / 2 ** 64 * (ALT - UST) for i in range(L)]
    sure = L / HIZ
    # Döngünün başında ekranın solu da dolu olsun diye noktalar -GORUNEN'den başlar (indeks L'ye göre sarılır).
    noktalar = [(X0 + j * DX, yk[j % L]) for j in range(-GORUNEN - 1, L + 1)]
    yol = " ".join(f"{x:.1f},{y:.1f}" for x, y in noktalar)
    daireler = "".join(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.3"/>' for x, y in noktalar)
    cy = ";".join(f"{y:.1f}" for y in yk)
    # Görüntü adım adım kayar: her an en yeni adım tam X0 çizgisinde durur.
    kaydir = ";".join(f"{-j * DX:.2f} 0" for j in range(L))
    kafes = "".join(f'<path d="M{G * k / 16:.1f} 0V{Y}"/>' for k in range(1, 16))
    kafes += "".join(f'<path d="M0 {Y * k / 8:.1f}H{G}"/>' for k in range(1, 8))
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {G} {Y}" width="{G}" height="{Y}" role="img">
<title>OTIS: a key's secret positions jumping in a hidden order, step after step (recording, slowed down {otis.HZ // HIZ}x)</title>
<defs><clipPath id="c"><rect x="0" y="0" width="{X0}" height="{Y}"/></clipPath></defs>
<rect width="{G}" height="{Y}" rx="8" fill="#13202E"/>
<g stroke="#C5CCD3" stroke-opacity="0.10" stroke-width="1">{kafes}</g>
<path d="M{X0} 6V{Y - 6}" stroke="#F3E3BE" stroke-opacity="0.18" stroke-width="1"/>
<g clip-path="url(#c)">
<g>
<animateTransform attributeName="transform" type="translate" values="{kaydir}" dur="{sure}s" calcMode="discrete" repeatCount="indefinite"/>
<polyline points="{yol}" fill="none" stroke="#C9A15A" stroke-opacity="0.35" stroke-width="1"/>
<g fill="#C9A15A">{daireler}</g>
</g>
</g>
<circle cx="{X0}" cy="{yk[0]:.1f}" r="4.5" fill="#F3E3BE"><animate attributeName="cy" values="{cy}" dur="{sure}s" calcMode="discrete" repeatCount="indefinite"/></circle>
</svg>
"""
    hedef = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kafes.svg")
    with open(hedef, "w", encoding="utf-8", newline="\n") as f:
        f.write(svg)
    print(hedef, len(svg.encode()), "bayt")


if __name__ == "__main__":
    main()
