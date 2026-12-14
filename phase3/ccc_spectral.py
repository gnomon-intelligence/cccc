"""CCC phase 3, spectral colour-distance layer. EVERYTHING HERE IS A MATHEMATICAL CONSTRUCTION, NOT PHYSICS.

An "extended colour" is an integer vector of 95 samples of a notional spectral power distribution across the electromagnetic spectrum:
    [0:32]   32 log-spaced wavelength bins from 1 km (radio) down to 750 nm (end of infrared)
    [32:63]  31 linear samples of the visible band, 700 nm .. 400 nm in 10 nm steps (the usual colorimetry sampling)
    [63:95]  32 log-spaced bins from 400 nm (UV) down to 1 pm (X-ray / gamma)
RGB is a 3-number *perceptual* summary of the visible band only (human cone responses). Nothing perceptual exists outside 400-700 nm,
so the extension to radio and gamma is a choice of coordinates, not a measurement of anything the eye sees. We therefore define
rgb_of() as a projection of the 31 visible samples (triangular responses, NOT CIE curves), and treat the 64 other dimensions as extra axes.
All arithmetic is integer, so every party computes bit-identical results."""
import hashlib, hmac, math, struct, colorsys

N_LO, N_VIS, N_HI = 32, 31, 32
DIMS = N_LO + N_VIS + N_HI   # 95

def wavelength_m(k):
    """Centre wavelength (metres) of dimension k. Used for labelling and plots only (float; never fed to the key derivation)."""
    if k < N_LO:  return 10 ** (3 + (math.log10(750e-9) - 3) * (k + 0.5) / N_LO)
    if k < N_LO + N_VIS: return (700 - 10 * (k - N_LO)) * 1e-9
    j = k - N_LO - N_VIS;  return 10 ** (math.log10(400e-9) + (-12 - math.log10(400e-9)) * (j + 0.5) / N_HI)

def band_name(lam):
    for edge, nm in [(1.0, 'radio'), (1e-3, 'microwave'), (750e-9, 'infrared'), (400e-9, 'visible'), (10e-9, 'ultraviolet'), (10e-12, 'x-ray')]:
        if lam > edge: return nm
    return 'gamma'
BANDS = [band_name(wavelength_m(k)) for k in range(DIMS)]
BAND_RGB = {'radio': (120, 70, 30), 'microwave': (170, 60, 40), 'infrared': (200, 30, 30), 'visible': None, 'ultraviolet': (130, 60, 220),
            'x-ray': (60, 120, 230), 'gamma': (230, 230, 245)}   # false colours for plots only

def _stream(seed, label, n):
    return hashlib.shake_256(label + seed).digest(n)

def gen_point(seed32):
    """Deterministic integer spectral point from a 32-byte seed: five triangular peaks (centre, width, height) over the 95 dimensions."""
    b = _stream(seed32, b'CCC/1 spectral point', 15); v = [0] * DIMS
    for j in range(5):
        c, w, h = b[3 * j] % DIMS, 2 + b[3 * j + 1] % 9, 64 + b[3 * j + 2] % 192
        if j == 0: c = N_LO + b[0] % N_VIS      # peak 0 always lies in the visible band, so every point has a classic RGB colour
        for k in range(max(0, c - w + 1), min(DIMS, c + w)):
            v[k] += h * (w - abs(k - c)) // w
    return [min(255, x) for x in v]

_RESP = {'R': (610, 90), 'G': (550, 80), 'B': (460, 70)}
def rgb_of(p):
    """Perceptual-style projection of the 31 visible samples onto three triangular responses (an illustration, not CIE colorimetry)."""
    out = []
    for ch in 'RGB':
        c, hw = _RESP[ch]; num = den = 0
        for j in range(N_VIS):
            lam = 700 - 10 * j; wt = max(0, hw - abs(lam - c)); num += wt * p[N_LO + j]; den += wt
        out.append(min(255, num // den))
    return tuple(out)

def false_color(p):
    """Swatch colour for a whole 95-dim point (fingerprint images only): R = energy in radio..infrared, G = visible, B = UV..gamma, scaled so the
    largest channel is 255. A false-colour view of all 95 dimensions, not a perceptual colour. Returns (rgb, hue_degrees)."""
    lo, vi, hi = sum(p[:N_LO]), sum(p[N_LO:N_LO + N_VIS]), sum(p[N_LO + N_VIS:]); m = max(lo, vi, hi) or 1
    rgb = (int(255 * lo / m), int(255 * vi / m), int(255 * hi / m)); h = colorsys.rgb_to_hsv(*(c / 255 for c in rgb))[0] * 360
    return rgb, h

def dist2(p, q): return sum((a - b) * (a - b) for a, b in zip(p, q))
def dist_fp(p, q): return math.isqrt(dist2(p, q) * 256)   # Euclidean distance in 1/16 units, exact integer

def keyed_perm(state, n):
    """Uniform keyed Fisher-Yates permutation of range(n) driven by SHAKE-256(state) with rejection sampling (no modulo bias)."""
    stream = hashlib.shake_256(b'CCC/1 perm' + state).digest(4 * n + 64); pos = 0; perm = list(range(n))
    for i in range(n - 1, 0, -1):
        lim = (65536 // (i + 1)) * (i + 1)
        while True:
            if pos + 2 > len(stream): stream = hashlib.shake_256(b'CCC/1 perm2' + state + stream[-8:]).digest(4 * n + 64); pos = 0
            x = int.from_bytes(stream[pos:pos + 2], 'big'); pos += 2
            if x < lim: break
        j = x % (i + 1); perm[i], perm[j] = perm[j], perm[i]
    return perm

def hm(key, *parts): return hmac.new(key, b'|'.join(parts), hashlib.sha256).digest()

def spectral_chain(S, ids):
    """Each concept ID -> spectral point (palette keyed by S). At chain step i a keyed permutation pi_i (state advanced every step) shuffles which
    bins of the previous point are compared with which bins of the current one; the shuffled per-bin differences give the step's colour-distance.
    Returns (digest, per-step distances in 1/16 units, points)."""
    ids_b = [bytes.fromhex(i) for i in ids]
    pal = hm(S, b'CCC/1 spectral palette'); state = hm(S, b'CCC/1 spectral seed')
    pts = [gen_point(hm(pal, b)) for b in ids_b]; dists = []
    for i in range(1, len(ids_b)):
        perm = keyed_perm(state, DIMS)
        u = bytes(abs(pts[i][k] - pts[i - 1][perm[k]]) for k in range(DIMS))
        d = math.isqrt(sum(x * x for x in u) * 256); dists.append(d)
        state = hm(state, struct.pack('>HI', i, d), u, ids_b[i])
    return state, dists, pts

# ---------- fingerprint image ----------
def fingerprint_points(bundle, n=16):
    d = hashlib.sha256(b'CCC/1 fingerprint' + bundle).digest(); seeds = hashlib.shake_256(b'CCC/1 fp seeds' + d).digest(32 * n)
    return d, [gen_point(seeds[32 * i:32 * i + 32]) for i in range(n)]

def render_fingerprint(path, bundle, title, mark=None, other_hues=None):
    """PNG: 16 swatches (false colour + the full 95-bin spectrum under each). mark = indices to outline in red (swatches that differ)."""
    from PIL import Image, ImageDraw
    d, pts = fingerprint_points(bundle); cw, sh, bh = 190, 80, 80; cols, rows = 8, 2
    W, H = cols * cw, 56 + rows * (sh + bh + 16) + 34
    im = Image.new('RGB', (W, H), (18, 18, 24)); dr = ImageDraw.Draw(im)
    dr.text((10, 8), title, fill=(240, 240, 240)); dr.text((10, 26), 'CCC colour fingerprint (SHA-256 of the public key bundle) - compare the swatches AND the spectrum bars', fill=(160, 160, 170))
    hues = []
    for i, p in enumerate(pts):
        cx, cy = (i % cols) * cw, 56 + (i // cols) * (sh + bh + 16)
        col, hue = false_color(p); hues.append(hue)
        dr.rectangle([cx + 6, cy, cx + cw - 6, cy + sh], fill=col)
        by = cy + sh + 4
        for k in range(DIMS):
            hgt = int(bh * p[k] / 255); b = BANDS[k]
            c = BAND_RGB[b] or rgb_of_wavelength(wavelength_m(k))
            dr.rectangle([cx + 6 + k * 2, by + bh - hgt, cx + 6 + k * 2 + 1, by + bh], fill=c)
        if mark and i in mark: dr.rectangle([cx + 2, cy - 3, cx + cw - 2, cy + sh + bh + 8], outline=(255, 40, 40), width=3)
    hx = ' '.join(d[i:i + 2].hex() for i in range(0, 16, 2))
    dr.text((10, H - 24), 'first 16 bytes of the digest: ' + hx, fill=(210, 210, 120))
    im.save(path); return d, hues

def rgb_of_wavelength(lam):
    """Rough visible-wavelength -> RGB for plot colouring only (classic piecewise approximation)."""
    w = lam * 1e9
    if w < 440: r, g, b = (440 - w) / 60, 0, 1
    elif w < 490: r, g, b = 0, (w - 440) / 50, 1
    elif w < 510: r, g, b = 0, 1, (510 - w) / 20
    elif w < 580: r, g, b = (w - 510) / 70, 1, 0
    elif w < 645: r, g, b = 1, (645 - w) / 65, 0
    else: r, g, b = 1, 0, 0
    return (int(255 * min(1, r)), int(255 * min(1, g)), int(255 * min(1, b)))
