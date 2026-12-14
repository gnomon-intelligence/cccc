"""Measure 128-bit fingerprint options and render PNGs. Local only."""
import os, sys, json, secrets, math, statistics, colorsys
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ccc_fp5 as F, ccc_ake5 as A
F4 = F.F4; OUT = os.path.join(HERE, 'results'); R = {}
def cvd(cb): a = np.array(cb, float); return {k: round(F4.pairwise_min(F4.simulate(a, k)), 2) for k in F4.CVD}
opts = {}
for K in (16, 32, 64):
    cb = F4.codebook() if K == 16 else F4.build_codebook(k=K)
    bits_per = math.log2(K); n = math.ceil(128 / bits_per)
    opts['K=%d' % K] = {'swatches_for_128_bits': n, 'bits': round(n * bits_per, 1), 'min_ciede2000_normal': round(F4.pairwise_min(cb), 2), 'min_ciede2000_cvd': cvd(cb),
                        'glyph': 'hex 0-F' if K == 16 else 'would need %d distinct glyphs (not hex)' % K}
R['options'] = opts
def green(rgb): h, s, v = colorsys.rgb_to_hsv(*(np.asarray(rgb) / 255)); return s > 0.15 and 75 <= h * 360 <= 165
T = 2000; g = 0; diff = []; same_row = [0] * 4
for _ in range(T):
    b1, b2 = secrets.token_bytes(64), secrets.token_bytes(64); s1, s2 = F.symbols(b1), F.symbols(b2)
    g += sum(map(green, F.colours(b1))); diff.append(sum(x != y for x, y in zip(s1, s2)))
    for r in range(4): same_row[r] += s1[8 * r:8 * r + 8] == s2[8 * r:8 * r + 8]
cb = F4.codebook()
R['chosen'] = {'design': '32 swatches x 16-colour phase-4 codebook + hex glyph (4 rows of 8; glyph rows = 32 hex chars)', 'bits': 128,
               'min_ciede2000_between_codebook_colours': round(F4.pairwise_min(cb), 2), 'min_ciede2000_cvd': cvd(cb),
               'green_share_hsv_75_165': round(g / (32 * T), 3), 'mitm_pairs': T, 'mitm_swatches_changed_mean': round(statistics.mean(diff), 2),
               'mitm_swatches_changed_min': min(diff), 'expected_mean': 30.0, 'P_fingerprint_collision_random': '2^-128',
               'random_pairs_with_an_identical_row': same_row,
               'second_preimage_work_if_human_checks_only_first_k_rows': {'%d row(s)' % k: '2^%d' % (32 * k) for k in (1, 2, 3, 4)}}
bob, mal = A.Identity('bob'), A.Identity('mallory'); real, fake = bob.pub(), mal.pub()
dif = [i for i, (x, y) in enumerate(zip(F.symbols(real), F.symbols(fake))) if x != y]
P = lambda n: os.path.join(OUT, n)
F.render(P('fingerprint128_bob_honest.png'), real, 'Bob identity key: 128-bit CCCC fingerprint', 'Compare all 4 rows: colour AND glyph. 32 swatches x 4 bits = 128 bits of SHA-256 of the identity key bundle.')
F.render(P('fingerprint128_MITM_real_bob.png'), real, 'Real Bob identity key (what Bob shows)', 'Red outlines mark the swatches that differ from the key Alice received (shown below).', mark=dif)
F.render(P('fingerprint128_MITM_what_alice_received.png'), fake, 'Relay MITM: the "Bob" key Alice received (Mallory\'s key)', 'Red outlines mark the swatches that differ from the real Bob key (shown above).', mark=dif)
F4.stack([P('fingerprint128_MITM_real_bob.png'), P('fingerprint128_MITM_what_alice_received.png')], P('fingerprint128_MITM_comparison.png'),
         'CCCC 128-bit fingerprint check: %d of 32 swatches differ (red outlines).' % len(dif))
R['rendered_example_swatches_differing'] = len(dif)
json.dump(R, open(P('fingerprint128_results.json'), 'w'), indent=1)
print(json.dumps(R, indent=1))
