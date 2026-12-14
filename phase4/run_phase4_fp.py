"""CCC phase 4 item 6: fingerprint v2 (palette spread, CIEDE2000 checks, fixed caption) and comparison with the phase-3 palette."""
import os, sys, json, secrets, colorsys, statistics, math
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ccc_fp as F, ccc_ake as A
spec = F.spec; OUT = os.path.join(HERE, 'results'); R = {'ciede2000_selftest_sharma2005': F.de2000_selftest()}
cb = F.codebook(); cba = np.array(cb, float)
R['codebook'] = {'srgb': cb, 'min_ciede2000_normal_vision': round(F.pairwise_min(cb), 2),
                 'min_ciede2000_simulated_cvd': {k: round(F.pairwise_min(F.simulate(cba, k)), 2) for k in F.CVD},
                 'note': 'colour-vision-deficient viewers should compare the hex glyphs; colours alone are not CVD-safe'}
def green(rgb): h, s, v = colorsys.rgb_to_hsv(*(np.asarray(rgb) / 255)); return s > 0.15 and 75 <= h * 360 <= 165
def hue_bins(cols):
    b = [0] * 6
    for c in cols:
        h, s, v = colorsys.rgb_to_hsv(*(np.asarray(c) / 255))
        if s > 0.15: b[int(h * 6) % 6] += 1
    return b
T = 2000; old_g = new_g = 0; old_min, new_min, old_diff20, old_diff90, new_diff, old_bins, new_bins = [], [], [], [], [], [0] * 6, [0] * 6
for _ in range(T):
    b1, b2 = secrets.token_bytes(64), secrets.token_bytes(64)
    o1 = [spec.false_color(p)[0] for p in spec.fingerprint_points(b1)[1]]; o2 = [spec.false_color(p)[0] for p in spec.fingerprint_points(b2)[1]]
    n1, n2 = F.swatch_colours(b1), F.swatch_colours(b2)
    old_g += sum(map(green, o1)); new_g += sum(map(green, n1))
    old_bins = [x + y for x, y in zip(old_bins, hue_bins(o1))]; new_bins = [x + y for x, y in zip(new_bins, hue_bins(n1))]
    old_min.append(F.pairwise_min(o1)); u = sorted(set(n1)); new_min.append(F.pairwise_min(u) if len(u) > 1 else float('nan'))
    d_old = F.de2000(F.lab(np.array(o1, float)), F.lab(np.array(o2, float)))
    old_diff20.append(int((d_old >= 20).sum())); old_diff90.append(sum(math.dist(x, y) >= 90 for x, y in zip(o1, o2)))
    new_diff.append(sum(x != y for x, y in zip(F.symbols(b1), F.symbols(b2))))
R['palette_comparison_2000_random_fingerprints'] = {
 'phase3_false_colour': {'share_of_swatches_green_hue_75_165deg': round(old_g / (16 * T), 3), 'hue_sextants_R_Y_G_C_B_M': old_bins,
                         'median_within_image_min_ciede2000': round(statistics.median(old_min), 2),
                         'mitm_pairs_mean_swatches_differing_ciede2000_ge_20': round(statistics.mean(old_diff20), 2),
                         'mitm_pairs_mean_swatches_differing_rgb_ge_90 (phase-3 metric)': round(statistics.mean(old_diff90), 2), 'mitm_pairs_min_rgb_ge_90': min(old_diff90)},
 'phase4_codebook': {'share_of_swatches_green_hue_75_165deg': round(new_g / (16 * T), 3), 'hue_sextants_R_Y_G_C_B_M': new_bins,
                     'within_image_min_ciede2000_between_distinct_swatches (guaranteed >= codebook min)': round(min(x for x in new_min if x == x), 2),
                     'mitm_pairs_mean_swatches_differing': round(statistics.mean(new_diff), 2), 'mitm_pairs_min_swatches_differing': min(new_diff),
                     'expected_differing': 15.0, 'P_all_16_identical': '2^-64'}}
# images: identity-key fingerprints (what two people compare to pin each other's keys)
bob, mal = A.Identity('bob'), A.Identity('mallory')
real, fake = bob.pub(), mal.pub()
dif = [i for i, (x, y) in enumerate(zip(F.symbols(real), F.symbols(fake))) if x != y]
P = lambda n: os.path.join(OUT, n)
F.render(P('fingerprint_v2_bob_honest.png'), real, 'Bob identity key (ML-DSA-65 + Ed25519), as Bob displays it')
F.render(P('fingerprint_v2_MITM_real_bob.png'), real, 'Real Bob identity key (what Bob shows)',
         'Red outlines mark the swatches that differ from the key Alice received (shown below).', mark=dif)
F.render(P('fingerprint_v2_MITM_what_alice_received.png'), fake, 'Relay MITM: the "Bob" key Alice actually received (Mallory\'s key)',
         'Red outlines mark the swatches that differ from the real Bob key (shown above).', mark=dif)
F.stack([P('fingerprint_v2_MITM_real_bob.png'), P('fingerprint_v2_MITM_what_alice_received.png')], P('fingerprint_v2_MITM_comparison.png'),
        'CCCC relay MITM check: %d of 16 swatches differ (red outlines); pinned keys reject it automatically.' % len(dif))
R['images'] = {'mitm_swatches_differing_in_rendered_example': len(dif),
               'files': ['phase4/results/' + n for n in ('fingerprint_v2_bob_honest.png', 'fingerprint_v2_MITM_real_bob.png', 'fingerprint_v2_MITM_what_alice_received.png', 'fingerprint_v2_MITM_comparison.png')]}
json.dump(R, open(P('fingerprint_v2_results.json'), 'w'), indent=1)
print(json.dumps(R, indent=1)[:5000])
