"""Generate the README pictures (dark and light banner, layer diagram) with RznSans text as outlines.

GitHub serves README images through <img>, which cannot load web fonts, so text becomes paths.
The style follows the lune-rs organisation profile (lune-rs/.github, scripts/gen-assets.py).

    RZNSANS_FONTS=<dir with RznSans-*.ttf> python3 scripts/readme-assets.py docs/images/readme

Needs fontTools. Not part of the gate: rerun it only when a picture changes.
"""
import os
import random
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

FONTS = os.environ.get("RZNSANS_FONTS") or sys.exit("set RZNSANS_FONTS to the RznSans desktop fonts directory")
OUT = sys.argv[1] if len(sys.argv) > 1 else sys.exit("usage: readme-assets.py <output dir>")
_cache = {}


def font(weight):
    if weight not in _cache:
        _cache[weight] = TTFont(f"{FONTS}/RznSans-{weight}.ttf")
    return _cache[weight]


def text(s, x, y, size, weight="Regular", fill="#fff", tracking=0.0, anchor="start", opacity=1):
    f = font(weight)
    upm = f["head"].unitsPerEm
    cmap, gs, hmtx = f.getBestCmap(), f.getGlyphSet(), f["hmtx"]
    sc = size / upm
    names = [cmap.get(ord(c), ".notdef") for c in s]
    adv = [hmtx[n][0] + tracking * upm for n in names]
    width = sum(adv) * sc
    if anchor == "middle":
        x -= width / 2
    elif anchor == "end":
        x -= width
    d, cx = [], 0
    for n, a in zip(names, adv):
        pen = SVGPathPen(gs)
        gs[n].draw(TransformPen(pen, (sc, 0, 0, -sc, x + cx * sc, y)))
        d.append(pen.getCommands())
        cx += a
    return f'<path fill="{fill}" fill-opacity="{opacity}" d="{" ".join(d)}"/>', width


THEMES = {
    "dark": dict(bg0="#0d0f14", bg1="#1b1e27", ink="#f3f4f7", sub="#a9afbd", dim="#6b7285",
                 moon0="#f4f1e8", moon1="#c9cdd8", glow="#9fb4ff", star="#ffffff", rust="#f0743e",
                 accent="#7c9cff", green="#5cc98a", ring="#ffffff", chip="#ffffff", chipo=0.06, chipb=0.14),
    "light": dict(bg0="#f7f8fb", bg1="#e6e9f1", ink="#14161c", sub="#4a5162", dim="#7a8194",
                  moon0="#2a2f3d", moon1="#4b5470", glow="#6d82d6", star="#3b4256", rust="#d4561f",
                  accent="#4762d1", green="#2f9a5e", ring="#1b1f2a", chip="#14161c", chipo=0.04, chipb=0.12),
}


def moon(cx, cy, r, t, idp):
    """The lune-rs crescent with a soft halo, and a small padlock inside the hollow."""
    lock_x, lock_y = cx + r * 0.36, cy - r * 0.18
    lock = (
        f'<path d="M{lock_x-15:.1f} {lock_y:.1f} v-12 a15 15 0 0 1 30 0 v12" fill="none" '
        f'stroke="{t["rust"]}" stroke-width="6" stroke-linecap="round"/>'
        f'<rect x="{lock_x-24:.1f}" y="{lock_y-2:.1f}" width="48" height="38" rx="8" fill="{t["rust"]}"/>'
        f'<circle cx="{lock_x:.1f}" cy="{lock_y+14:.1f}" r="5" fill="{t["bg0"]}"/>'
        f'<rect x="{lock_x-2.5:.1f}" y="{lock_y+15:.1f}" width="5" height="11" rx="2" fill="{t["bg0"]}"/>'
    )
    return f'''
  <defs>
    <radialGradient id="{idp}halo" cx="{cx}" cy="{cy}" r="{r*2.6}" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="{t['glow']}" stop-opacity="0.32"/>
      <stop offset="0.45" stop-color="{t['glow']}" stop-opacity="0.08"/>
      <stop offset="1" stop-color="{t['glow']}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="{idp}moon" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{t['moon0']}"/><stop offset="1" stop-color="{t['moon1']}"/>
    </linearGradient>
    <mask id="{idp}cut"><rect x="{cx-r*2}" y="{cy-r*2}" width="{r*4}" height="{r*4}" fill="#fff"/>
      <circle cx="{cx+r*0.46}" cy="{cy-r*0.30}" r="{r*0.86}" fill="#000"/></mask>
  </defs>
  <circle cx="{cx}" cy="{cy}" r="{r*2.6}" fill="url(#{idp}halo)"/>
  <circle cx="{cx}" cy="{cy}" r="{r}" fill="url(#{idp}moon)" mask="url(#{idp}cut)"/>
  {lock}'''


def banner(theme):
    t = THEMES[theme]
    W, H = 1280, 420
    p = f"b{theme[0]}"
    rnd = random.Random(11)
    stars = []
    for _ in range(70):
        x, y = rnd.uniform(0, W), rnd.uniform(0, H)
        if 80 < x < 800 and 100 < y < 360:  # keep the text area clean
            continue
        stars.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{rnd.uniform(0.6, 1.7):.2f}" '
                     f'fill="{t["star"]}" opacity="{rnd.uniform(0.12, 0.55):.2f}"/>')
    title, tw = text("lunecrypto", 96, 222, 104, "Bold", t["ink"], tracking=-0.02)
    tag, _ = text("Post-quantum cryptography that is hard to misuse,", 100, 274, 28, "Regular", t["sub"])
    tag2, _ = text("for Rust, C, Go and JavaScript", 100, 310, 28, "Regular", t["sub"])
    chips, cx = [], 100
    for label in ["100% Rust", "Post-quantum by default", "No homemade primitives"]:
        lp, lw = text(label, cx + 18, 364, 19, "Medium", t["ink"], opacity=0.85)
        chips.append(f'<rect x="{cx}" y="337" width="{lw+36:.1f}" height="38" rx="19" fill="{t["chip"]}" '
                     f'fill-opacity="{t["chipo"]}" stroke="{t["chip"]}" stroke-opacity="{t["chipb"]}"/>{lp}')
        cx += lw + 36 + 12
    dot = f'<circle cx="{96+tw+14:.1f}" cy="214" r="9" fill="{t["rust"]}"/>'
    rings = "".join(
        f'<ellipse cx="1030" cy="210" rx="{rx}" ry="{rx*0.30:.1f}" fill="none" stroke="{t["ring"]}" '
        f'stroke-opacity="{o}" transform="rotate(-14 1030 210)"/>'
        for rx, o in [(230, 0.07), (180, 0.10)])
    sat = f'<circle cx="{1030-230*0.97:.1f}" cy="{210+56:.1f}" r="5" fill="{t["rust"]}" transform="rotate(-14 1030 210)"/>'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="lunecrypto: post-quantum cryptography that is hard to misuse, for Rust, C, Go and JavaScript">
  <defs><linearGradient id="{p}bg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="{t['bg0']}"/><stop offset="1" stop-color="{t['bg1']}"/></linearGradient>
    <clipPath id="{p}clip"><rect width="{W}" height="{H}" rx="24"/></clipPath></defs>
  <g clip-path="url(#{p}clip)">
  <rect width="{W}" height="{H}" fill="url(#{p}bg)"/>
  {''.join(stars)}
  {rings}
  {moon(1030, 210, 100, t, p)}
  {sat}
  {title}{dot}{tag}{tag2}{''.join(chips)}
  </g>
</svg>'''


def layers(theme):
    """Your app -> binding -> facade -> core traits -> backend over audited crates."""
    t = THEMES[theme]
    W, H = 1280, 496
    out = []

    def band(y, h, label, sub, color, boxes=None):
        out.append(f'<rect x="40" y="{y}" width="{W-80}" height="{h}" rx="16" fill="{t["chip"]}" '
                   f'fill-opacity="{t["chipo"]}" stroke="{t["chip"]}" stroke-opacity="{t["chipb"]}"/>')
        out.append(f'<rect x="40" y="{y+18}" width="4" height="{h-36}" rx="2" fill="{color}"/>')
        out.append(text(label, 68, y + 36, 14, "Medium", color, tracking=0.12)[0])
        out.append(text(sub, 68, y + 62, 18, "Regular", t["sub"])[0])
        if boxes:
            bx = 470
            bw = (W - 80 - 470 + 40 - 24 - 12 * (len(boxes) - 1)) / len(boxes)
            for b in boxes:
                out.append(f'<rect x="{bx:.1f}" y="{y+16}" width="{bw:.1f}" height="{h-32}" rx="10" '
                           f'fill="{t["bg0"]}" stroke="{t["chip"]}" stroke-opacity="{t["chipb"]+0.06}"/>')
                out.append(text(b, bx + bw / 2, y + h / 2 + 7, 18, "Medium", t["ink"], anchor="middle")[0])
                bx += bw + 12

    def arrow(y):
        out.append(f'<path d="M640 {y} v14 m-6 -6 l6 6 l6 -6" fill="none" stroke="{t["dim"]}" '
                   f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>')

    band(20, 72, "YOUR APP", "imports one API, never a crypto crate", t["accent"],
         ["Rust", "C / C++", "Go", "JS / TS (WASM)"])
    arrow(96)
    band(116, 72, "BINDINGS", "marshal bytes, decide nothing", t["accent"],
         ["lunecrypto-ffi (C ABI)", "lunecrypto/go", "lunecrypto (npm)"])
    arrow(192)
    band(212, 72, "FACADE", "the only crate that picks a backend", t["rust"],
         ["aead · hash · mac · kdf", "sign · kem · sealed · kex", "session · mls"])
    arrow(288)
    band(308, 72, "CORE AND PROTOCOLS", "traits, typed keys, formats, one Error", t["rust"],
         ["lunecrypto-core", "session · vodozemac", "mls · openmls"])
    arrow(384)
    band(404, 72, "BACKEND", "adapters over RustCrypto, dalek, hpke", t["green"],
         ["lunecrypto-backend-rustcrypto"])
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="lunecrypto layers: your app in Rust, C, Go or JavaScript calls a binding, which calls the facade; the facade composes the core traits, the session and MLS crates (which own vodozemac and openmls) and one backend of adapters over RustCrypto, dalek, hpke and the other crates on the security page">
  {''.join(out)}
</svg>'''


os.makedirs(OUT, exist_ok=True)
for th in THEMES:
    with open(f"{OUT}/banner-{th}.svg", "w") as fh:
        fh.write(banner(th))
    with open(f"{OUT}/layers-{th}.svg", "w") as fh:
        fh.write(layers(th))
print("ok")
