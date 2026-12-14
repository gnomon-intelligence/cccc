"""CCCC phase 5: 128-bit colour + hex fingerprint. Reuses the phase-4 16-colour CIEDE2000 codebook (read-only import).
Digest label is new: SHA-256('CCC/5 fingerprint128' || identity key bundle); 32 swatches x 4 bits = first 16 bytes = 128 bits."""
import os, sys, hashlib
import numpy as np
from PIL import Image, ImageDraw, ImageFont
HERE = os.path.dirname(os.path.abspath(__file__)); P4 = os.path.join(os.path.dirname(HERE), 'phase4'); sys.path.insert(0, P4)
import ccc_fp as F4
spec = F4.spec; N_SW = 32
def digest(bundle): return hashlib.sha256(b'CCC/5 fingerprint128' + bundle).digest()
def symbols(bundle, n=N_SW): d = digest(bundle); return [(d[i // 2] >> (4 * (1 - i % 2))) & 15 for i in range(n)]
def colours(bundle): cb = F4.codebook(); return [cb[s] for s in symbols(bundle)]
def render(path, bundle, title, subtitle, mark=None):
    cb = F4.codebook(); sy = symbols(bundle); d = digest(bundle)
    pts = [spec.gen_point(hashlib.sha256(b'CCC/5 spectrum' + bytes([i, s])).digest()) for i, s in enumerate(sy)]
    ft, fs, fg, fm = (ImageFont.truetype(F4.FONTB, 22), ImageFont.truetype(F4.FONT, 16), ImageFont.truetype(F4.FONTB, 28),
                      ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf', 18))
    cw, sh, bh, cols, rows, top = 150, 62, 30, 8, 4, 80
    W, Hh = cols * cw + 70, top + rows * (sh + bh + 18) + 44
    im = Image.new('RGB', (W, Hh), F4.BG); dr = ImageDraw.Draw(im)
    dr.text((12, 10), title, font=ft, fill=(240, 240, 240)); dr.text((12, 44), subtitle, font=fs, fill=(170, 170, 180))
    for i, s in enumerate(sy):
        r_, c_ = divmod(i, cols); cx, cy = 60 + c_ * cw, top + r_ * (sh + bh + 18)
        if c_ == 0: dr.text((12, cy + sh / 2 - 10), 'R%d' % (r_ + 1), font=fs, fill=(150, 150, 160))
        col = cb[s]; dr.rectangle([cx + 6, cy, cx + cw - 6, cy + sh], fill=col)
        tc = (20, 20, 20) if F4.lab(np.array(col, float))[0] > 60 else (245, 245, 245)
        g = '%X' % s; tw = dr.textlength(g, font=fg); dr.text((cx + cw / 2 - tw / 2, cy + sh / 2 - 17), g, font=fg, fill=tc)
        by = cy + sh + 4; p = pts[i]
        for k in range(spec.DIMS):
            hgt = int(bh * p[k] / 255); c = spec.BAND_RGB[spec.BANDS[k]] or spec.rgb_of_wavelength(spec.wavelength_m(k))
            dr.rectangle([cx + 6 + k * 138 // spec.DIMS, by + bh - hgt, cx + 6 + (k + 1) * 138 // spec.DIMS - 1, by + bh], fill=c)
        if mark and i in mark: dr.rectangle([cx + 2, cy - 4, cx + cw - 2, cy + sh + bh + 9], outline=(255, 40, 40), width=3)
    hx = ' '.join(d[i:i + 2].hex().upper() for i in range(0, 16, 2))
    dr.text((12, Hh - 32), '128-bit fingerprint: ' + hx, font=fm, fill=(220, 220, 130))
    im.save(path); return sy
