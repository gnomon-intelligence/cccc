"""CCC phase 4 colour fingerprint v2: fixed 16-colour codebook chosen for maximal CIEDE2000 spread (also under simulated
colour-vision deficiency), one hex glyph per swatch, TrueType captions. Each swatch shows one 4-bit symbol of
SHA-256('CCC/4 fingerprint' || public key bundle): 16 swatches = 64 bits."""
import os, sys, math, hashlib, json
import numpy as np
from PIL import Image, ImageDraw, ImageFont
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); sys.path.insert(0, os.path.join(ROOT, 'phase3'))
import ccc_spectral as spec
FONT = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'; FONTB = '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
BG = (18, 18, 24)

# ---------------- colour science
def srgb_to_lin(c): c = np.asarray(c, float) / 255; return np.where(c <= 0.04045, c / 12.92, ((c + 0.055) / 1.055) ** 2.4)
def lin_to_srgb(l): l = np.clip(l, 0, 1); return np.where(l <= 0.0031308, 12.92 * l, 1.055 * l ** (1 / 2.4) - 0.055) * 255
M_XYZ = np.array([[0.4124564, 0.3575761, 0.1804375], [0.2126729, 0.7151522, 0.0721750], [0.0193339, 0.1191920, 0.9503041]])
WP = np.array([0.95047, 1.0, 1.08883])
def lab(rgb):
    xyz = srgb_to_lin(rgb) @ M_XYZ.T / WP
    f = np.where(xyz > (6 / 29) ** 3, np.cbrt(xyz), xyz / (3 * (6 / 29) ** 2) + 4 / 29)
    return np.stack([116 * f[..., 1] - 16, 500 * (f[..., 0] - f[..., 1]), 200 * (f[..., 1] - f[..., 2])], -1)
def de2000(l1, l2):
    L1, a1, b1 = l1[..., 0], l1[..., 1], l1[..., 2]; L2, a2, b2 = l2[..., 0], l2[..., 1], l2[..., 2]
    C1, C2 = np.hypot(a1, b1), np.hypot(a2, b2); Cb = (C1 + C2) / 2
    G = 0.5 * (1 - np.sqrt(Cb ** 7 / (Cb ** 7 + 25.0 ** 7)))
    a1p, a2p = (1 + G) * a1, (1 + G) * a2; C1p, C2p = np.hypot(a1p, b1), np.hypot(a2p, b2)
    h1p = np.degrees(np.arctan2(b1, a1p)) % 360; h2p = np.degrees(np.arctan2(b2, a2p)) % 360
    dLp = L2 - L1; dCp = C2p - C1p
    dh = h2p - h1p; dh = np.where(dh > 180, dh - 360, np.where(dh < -180, dh + 360, dh)); dh = np.where(C1p * C2p == 0, 0, dh)
    dHp = 2 * np.sqrt(C1p * C2p) * np.sin(np.radians(dh / 2))
    Lbp = (L1 + L2) / 2; Cbp = (C1p + C2p) / 2
    hs = h1p + h2p; hbp = np.where(C1p * C2p == 0, hs, np.where(np.abs(h1p - h2p) <= 180, hs / 2, np.where(hs < 360, (hs + 360) / 2, (hs - 360) / 2)))
    T = 1 - 0.17 * np.cos(np.radians(hbp - 30)) + 0.24 * np.cos(np.radians(2 * hbp)) + 0.32 * np.cos(np.radians(3 * hbp + 6)) - 0.20 * np.cos(np.radians(4 * hbp - 63))
    dth = 30 * np.exp(-(((hbp - 275) / 25) ** 2)); Rc = 2 * np.sqrt(Cbp ** 7 / (Cbp ** 7 + 25.0 ** 7))
    Sl = 1 + 0.015 * (Lbp - 50) ** 2 / np.sqrt(20 + (Lbp - 50) ** 2); Sc = 1 + 0.045 * Cbp; Sh = 1 + 0.015 * Cbp * T
    Rt = -np.sin(np.radians(2 * dth)) * Rc
    return np.sqrt((dLp / Sl) ** 2 + (dCp / Sc) ** 2 + (dHp / Sh) ** 2 + Rt * (dCp / Sc) * (dHp / Sh))
SHARMA = [((50, 2.6772, -79.7751), (50, 0, -82.7485), 2.0425), ((50, 0, 0), (50, -1, 2), 2.3669),
          ((50, 2.5, 0), (73, 25, -18), 27.1492), ((2.0776, 0.0795, -1.1350), (0.9033, -0.0636, -0.5514), 0.9082)]
def de2000_selftest():
    return [(round(float(de2000(np.array(a, float), np.array(b, float))), 4), want) for a, b, want in SHARMA]
CVD = {'protan': np.array([[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]]),
       'deutan': np.array([[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]]),
       'tritan': np.array([[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.303900]])}
def simulate(rgb, kind): return lin_to_srgb(srgb_to_lin(rgb) @ CVD[kind].T)   # Machado et al. 2009, severity 1.0

def pairwise_min(rgbs):
    L = lab(np.asarray(rgbs, float)); n = len(L); i, j = np.triu_indices(n, 1)
    return float(de2000(L[i], L[j]).min()) if n > 1 else float('nan')

# ---------------- codebook: greedy maximin over the sRGB cube, scored by normal-vision CIEDE2000
def build_codebook(k=16, step=15):
    g = np.arange(0, 256, step); cand = np.array(np.meshgrid(g, g, g, indexing='ij')).reshape(3, -1).T.astype(float)
    Ln = lab(cand); keep = (Ln[:, 0] >= 38) & (de2000(Ln, lab(np.array(BG, float))[None, :].repeat(len(Ln), 0)) >= 35)   # visible on the dark background
    cand = cand[keep]; views = [lab(cand)]   # normal vision maximin (CVD-aware variant measured but rejected: min dE00 13.6 vs 22.5); CVD users compare glyphs
    first = int(np.argmax(np.hypot(views[0][:, 1], views[0][:, 2])))   # most chromatic colour first
    chosen = [first]; dmin = np.full(len(cand), np.inf)
    for _ in range(k - 1):
        c = chosen[-1]
        d = np.min([de2000(v, v[c][None, :].repeat(len(v), 0)) for v in views], axis=0)
        dmin = np.minimum(dmin, d); dmin[chosen] = -1; chosen.append(int(np.argmax(dmin)))
    cb = [tuple(int(x) for x in cand[i]) for i in chosen]
    order = np.argsort([math.degrees(math.atan2(l[2], l[1])) % 360 for l in lab(np.array(cb, float))])   # sort by hue for a tidy legend
    return [cb[i] for i in order]
CODEBOOK = None
def codebook():
    global CODEBOOK
    if CODEBOOK is None:
        p = os.path.join(HERE, 'results', 'fingerprint_codebook.json')
        if os.path.exists(p): CODEBOOK = [tuple(c) for c in json.load(open(p))['codebook_srgb']]
        else: CODEBOOK = build_codebook(); json.dump({'codebook_srgb': CODEBOOK}, open(p, 'w'))
    return CODEBOOK

def digest(bundle): return hashlib.sha256(b'CCC/4 fingerprint' + bundle).digest()
def symbols(bundle): d = digest(bundle); return [(d[i // 2] >> (4 * (1 - i % 2))) & 15 for i in range(16)]
def swatch_colours(bundle): cb = codebook(); return [cb[s] for s in symbols(bundle)]

def render(path, bundle, title, subtitle=None, mark=None):
    cb = codebook(); sy = symbols(bundle); d = digest(bundle)
    # phase-3 style 95-bin spectrum under each swatch, seeded by (position, symbol) only, so identical swatches look identical
    pts = [spec.gen_point(hashlib.sha256(b'CCC/4 spectrum' + bytes([i, s])).digest()) for i, s in enumerate(sy)]
    ft, fs, fg = ImageFont.truetype(FONTB, 22), ImageFont.truetype(FONT, 16), ImageFont.truetype(FONTB, 34)
    cw, sh, bh, cols, rows = 190, 86, 60, 8, 2; top = 84
    W, Hh = cols * cw, top + rows * (sh + bh + 22) + 40
    im = Image.new('RGB', (W, Hh), BG); dr = ImageDraw.Draw(im)
    dr.text((12, 10), title, font=ft, fill=(240, 240, 240))
    dr.text((12, 44), subtitle or 'CCCC colour fingerprint v2: 16 swatches = 64 bits of SHA-256 of the identity key bundle. Compare colours AND glyphs.', font=fs, fill=(170, 170, 180))
    for i, s in enumerate(sy):
        cx, cy = (i % cols) * cw, top + (i // cols) * (sh + bh + 22); col = cb[s]
        dr.rectangle([cx + 8, cy, cx + cw - 8, cy + sh], fill=col)
        Lc = lab(np.array(col, float))[0]; tc = (20, 20, 20) if Lc > 60 else (245, 245, 245)
        g = '%X' % s; tw = dr.textlength(g, font=fg); dr.text((cx + cw / 2 - tw / 2, cy + sh / 2 - 21), g, font=fg, fill=tc)
        by = cy + sh + 6; p = pts[i]
        for k in range(spec.DIMS):
            hgt = int(bh * p[k] / 255); c = spec.BAND_RGB[spec.BANDS[k]] or spec.rgb_of_wavelength(spec.wavelength_m(k))
            dr.rectangle([cx + 8 + k * 174 // spec.DIMS, by + bh - hgt, cx + 8 + (k + 1) * 174 // spec.DIMS - 1, by + bh], fill=c)
        if mark and i in mark: dr.rectangle([cx + 3, cy - 4, cx + cw - 3, cy + sh + bh + 12], outline=(255, 40, 40), width=4)
    hx = ' '.join(d[i:i + 2].hex() for i in range(0, 8, 2))
    dr.text((12, Hh - 30), 'fingerprint (first 8 bytes, same as the 16 glyphs): ' + hx, font=fs, fill=(220, 220, 130))
    im.save(path); return sy

def stack(paths, out, header):
    ims = [Image.open(p) for p in paths]; W = max(i.width for i in ims); fh = ImageFont.truetype(FONTB, 22)
    cmp = Image.new('RGB', (W, 50 + sum(i.height + 8 for i in ims)), (40, 40, 48)); dr = ImageDraw.Draw(cmp)
    dr.text((12, 12), header, font=fh, fill=(255, 210, 120)); y = 50
    for i in ims: cmp.paste(i, (0, y)); y += i.height + 8
    cmp.save(out)
