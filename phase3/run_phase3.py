"""CCC phase 3 end-to-end run + tests. Usage: python phase3/run_phase3.py [--walk NAME] [--render]
--render makes ONE xAI call (the layer-B cover dialogue for the walk); everything else is local and free."""
import os, sys, json, time, statistics, hashlib, importlib.metadata as md, ssl, itertools, math, struct, secrets
HERE3 = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE3)
sys.path.insert(0, HERE3); sys.path.insert(0, ROOT)
import ccc_protocol as P, ccc_spectral as spec
from grlib import cid, RES
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import mlkem
OUT = os.path.join(HERE3, 'results'); os.makedirs(OUT, exist_ok=True)
a = sys.argv; WALK = a[a.index('--walk') + 1] if '--walk' in a else 'P3W44'; RENDER = '--render' in a
if not os.path.exists(os.path.join(RES, f'walk_{WALK}.json')): WALK = 'W44A'
W = json.load(open(os.path.join(RES, f'walk_{WALK}.json'))); IDS, PATH, STEPS = W['ids'], W['path'], W['steps']
POOL = json.load(open(os.path.join(ROOT, 'phase2', 'cuepool.json')))
R = {'walk': WALK, 'walk_turns': W['turns'], 'walk_fresh_this_phase': WALK == 'P3W44', 'walk_entropy_bits': W['entropy_bits_actual']}
def tm(f, n=15):
    ts = []
    for _ in range(n): t = time.perf_counter(); f(); ts.append((time.perf_counter() - t) * 1000)
    return round(statistics.median(ts), 3)
def ok(f):
    try: f(); return 'DECRYPTED'
    except InvalidTag: return 'AUTH FAIL (InvalidTag)'

# ---- libraries
import cryptography, argon2, PIL, kyber_py
R['libraries'] = {'cryptography': cryptography.__version__, 'openssl': ssl.OPENSSL_VERSION, 'ML-KEM-768 (primary, FIPS 203)': 'cryptography.hazmat.primitives.asymmetric.mlkem -> OpenSSL 3.5',
                  'ML-KEM-768 (independent cross-check)': 'kyber-py ' + md.version('kyber-py') + ' (pure Python)', 'argon2-cffi': md.version('argon2-cffi'), 'pillow': PIL.__version__}

# ---- ML-KEM interop between two independent implementations
from kyber_py.ml_kem import ML_KEM_768
sk = mlkem.MLKEM768PrivateKey.generate(); ek = sk.public_key().public_bytes_raw()
k1, ct1 = ML_KEM_768.encaps(ek); i1 = sk.decapsulate(ct1) == k1                         # kyber-py encapsulates to an OpenSSL key
ek2, dk2 = ML_KEM_768.keygen(); s2, ct2 = mlkem.MLKEM768PublicKey.from_public_bytes(ek2).encapsulate(); i2 = ML_KEM_768.decaps(dk2, ct2) == s2   # OpenSSL encapsulates to a kyber-py key
R['mlkem_interop'] = {'kyberpy_encaps_to_openssl_key_ok': i1, 'openssl_encaps_to_kyberpy_key_ok': i2, 'ek_bytes': len(ek), 'ct_bytes': len(ct1), 'ss_bytes': len(k1)}

# ---- full round trip between two simulated parties
payload = open(os.path.join(ROOT, 'test_plaintext.txt'), 'rb').read()
t_all = time.perf_counter(); T = {}
def clk(name, f):
    t = time.perf_counter(); v = f(); T[name] = round((time.perf_counter() - t) * 1000, 2); return v
bob = clk('bob_keygen (ML-KEM-768 + X25519)', P.Responder); alice = P.Initiator()
m1 = bob.msg1(); m2 = clk('alice_encaps+X25519+HKDF', lambda: alice.msg2(m1)); sB = clk('bob_decaps+X25519+HKDF', lambda: bob.finish(m1, m2)); sA = alice.sec
R['handshake'] = {'S_equal': sA['S'] == sB['S'], 'transcript_equal': sA['transcript'] == sB['transcript'], 'msg1_bytes': len(m1['ek']) + len(m1['x']), 'msg2_bytes': len(m2['ct']) + len(m2['x']),
                  'key_confirmation_ok': P.conf_tag(sA, b'B') == P.conf_tag(sB, b'B')}
# cover dialogue keyed from S
cues = P.cue_codebook(sA, IDS, POOL); cues_bob = P.cue_codebook(sB, IDS, POOL); R['cover'] = {'cue_lists_equal_both_sides': cues == cues_bob, 'n_turns': len(cues), 'codebook_keyed_from': 'S via HKDF(k_cue), no pre-shared file'}
dpath = os.path.join(HERE3, 'cover_dialogue.txt')
if RENDER and not os.path.exists(dpath):
    d = P.render_cover(cues); open(dpath, 'w').write(d)
dialogue = open(dpath, 'rb').read() if os.path.exists(dpath) else b''
R['cover']['dialogue_present'] = bool(dialogue); R['cover']['dialogue_turns_found'] = dialogue.count(b'[Turn '); R['cover']['dialogue_sha256'] = hashlib.sha256(dialogue).hexdigest()[:16]
aad = hashlib.sha256(dialogue).digest()
blob_path = clk('alice_send_path (AES-GCM under k_path)', lambda: P.send_path(sA, IDS)); ids_bob = clk('bob_recv_path', lambda: P.recv_path(sB, blob_path))
ct_file = clk('alice_seal (spectral chain + Argon2id + AES-256-GCM, 100 KB)', lambda: P.seal(sA, IDS, payload, aad))
pt = clk('bob_open (spectral chain + Argon2id + AES-256-GCM, 100 KB)', lambda: P.open_(sB, ids_bob, ct_file, aad))
R['roundtrip'] = {'path_transported_equal': ids_bob == IDS, 'file_roundtrip_ok': pt == payload, 'ciphertext_bytes': len(ct_file), 'payload_bytes': len(payload)}
T['total_protocol_wall_ms (one pass, both parties, incl. path+file)'] = round((time.perf_counter() - t_all) * 1000, 1); R['timings_ms_single_run'] = T

# ---- tests: wrong path, wrong S, each component
k = len(IDS) // 2; alt = next(c for c in STEPS[k - 1]['natural'] if cid(c) != IDS[k])
variants = {'correct path + correct S': (IDS, None), f'one step changed (turn {k})': (IDS[:k] + [cid(alt)] + IDS[k + 1:], None), 'one turn dropped': (IDS[:k] + IDS[k + 1:], None),
            'two adjacent steps swapped': (IDS[:k] + [IDS[k + 1], IDS[k]] + IDS[k + 2:], None), 'path reversed': (IDS[::-1], None),
            'correct path, WRONG S (random)': (IDS, secrets.token_bytes(32))}
tests = {}
for nm, (ids, S2) in variants.items():
    def f(ids=ids, S2=S2):
        if S2 is None: return P.open_(sB, ids, ct_file, aad)
        K, _, _ = P.derive_key(sB, ids, S_override=S2); from cryptography.hazmat.primitives.ciphers.aead import AESGCM; return AESGCM(K).decrypt(ct_file[:12], ct_file[12:], sB['transcript'] + aad)
    tests[nm] = ok(f)
tests['correct path + S, spectral layer removed'] = ok(lambda: P.open_(sB, IDS, ct_file, aad, use_spectral=False))
tests['correct path + S, cover dialogue altered (AAD)'] = ok(lambda: P.open_(sB, IDS, ct_file, hashlib.sha256(dialogue + b' ').digest()))
tests['ciphertext bit flipped'] = ok(lambda: P.open_(sB, IDS, ct_file[:100] + bytes([ct_file[100] ^ 1]) + ct_file[101:], aad))
tests['path transport blob: wrong session (other S)'] = ok(lambda: P.recv_path(sA | {'k_path': secrets.token_bytes(32)}, blob_path))
R['tests_wrong_inputs'] = tests

# ---- MITM
def fp(bundle): return spec.fingerprint_points(bundle)
def bundle1(m): return m['ek'] + m['x']
def bundle2(m): return m['ct'] + m['x']
mal_resp = P.Responder(); mal_init = P.Initiator()
# (a) passive swap: Mallory replaces Bob's msg1 with her own, forwards Alice's msg2 to Bob untouched
fake1 = mal_resp.msg1(); alice2 = P.Initiator(); m2a = alice2.msg2(fake1); sB_after = bob.finish(m1, m2a)
c_dummy = P.send_path(alice2.sec, IDS); a_fail = ok(lambda: P.recv_path(sB_after, c_dummy))
mitm = {'passive_swap': {'S_alice_equals_S_bob': alice2.sec['S'] == sB_after['S'], 'bob_decrypts_alice_path': a_fail,
        'key_confirmation_matches': P.conf_tag(alice2.sec, b'B') == P.conf_tag(sB_after, b'B')}}
# (b) full relay: Mallory runs two handshakes and re-encrypts: both legs verify, Mallory reads everything
b_leg = P.Responder(); m1_b = b_leg.msg1()       # real Bob again (leg 2 target)
m1_fake = mal_resp.msg1(); alice3 = P.Initiator(); m2_leg1 = alice3.msg2(m1_fake); s_mal_leg1 = mal_resp.finish(m1_fake, m2_leg1)
mal_i = P.Initiator(); m2_leg2 = mal_i.msg2(m1_b); s_bob_leg2 = b_leg.finish(m1_b, m2_leg2)
blobA = P.send_path(alice3.sec, IDS); ids_mal = P.recv_path(s_mal_leg1, blobA); blobB = P.send_path(mal_i.sec, ids_mal); ids_bob2 = P.recv_path(s_bob_leg2, blobB)
mitm['full_relay'] = {'mallory_recovered_path': ids_mal == IDS, 'bob_got_valid_path': ids_bob2 == IDS, 'both_legs_authenticate_in_protocol': True,
                      'conclusion': 'cryptography alone does not detect a relaying MITM: only comparing public-key fingerprints does'}
fpA_view_of_bob = fp(bundle1(m1_fake))[0]; fpBob_real = fp(bundle1(m1_b))[0]; fpBob_view_of_alice = fp(bundle2(m2_leg2))[0]; fpAlice_real = fp(bundle2(m2_leg1))[0]
mitm['fingerprints_differ'] = {'bob_key_as_seen_by_alice_vs_real': fpA_view_of_bob != fpBob_real, 'alice_bundle_as_seen_by_bob_vs_real': fpBob_view_of_alice != fpAlice_real}
def diff_swatches(b1, b2):
    d1, p1 = spec.fingerprint_points(b1); d2, p2 = spec.fingerprint_points(b2); idx = []
    for i, (x, y) in enumerate(zip(p1, p2)):
        c1, c2 = spec.false_color(x)[0], spec.false_color(y)[0]
        if math.dist(c1, c2) >= 90: idx.append(i)      # RGB distance >= 90 of a possible 441: clearly different to the eye
    return idx
dsw = diff_swatches(bundle1(m1_fake), bundle1(m1_b)); mitm['swatches_clearly_different_colour_of_16'] = len(dsw)
# images
img = {}
img['honest_bob'] = os.path.join(OUT, 'fingerprint_bob_honest.png'); spec.render_fingerprint(img['honest_bob'], bundle1(m1), 'Bob public key bundle (ML-KEM-768 ek + X25519), as Bob displays it')
img['honest_alice'] = os.path.join(OUT, 'fingerprint_alice_honest.png'); spec.render_fingerprint(img['honest_alice'], bundle2(m2), 'Alice public bundle (ML-KEM ciphertext + X25519), as Alice displays it')
img['mitm_alice_sees'] = os.path.join(OUT, 'fingerprint_MITM_what_alice_received.png'); spec.render_fingerprint(img['mitm_alice_sees'], bundle1(m1_fake), 'MITM: the "Bob" key Alice actually received (Mallory substituted it)', mark=dsw)
img['mitm_real_bob'] = os.path.join(OUT, 'fingerprint_MITM_real_bob.png'); spec.render_fingerprint(img['mitm_real_bob'], bundle1(m1_b), 'Real Bob key (what Bob shows). Red outlines on the other image = swatches that differ', mark=dsw)
R['mitm'] = mitm; R['fingerprint_images'] = img
from PIL import Image
ims = [Image.open(img['mitm_real_bob']), Image.open(img['mitm_alice_sees'])]; W2 = max(i.width for i in ims); H2 = sum(i.height for i in ims)
cmp = Image.new('RGB', (W2, H2)); y = 0
for i in ims: cmp.paste(i, (0, y)); y += i.height
img['mitm_comparison'] = os.path.join(OUT, 'fingerprint_MITM_comparison.png'); cmp.save(img['mitm_comparison'])
# fingerprint rendering time and image-size
R['fingerprint_render_ms'] = tm(lambda: spec.render_fingerprint(os.path.join(OUT, '_t.png'), bundle1(m1), 't'), 5); os.remove(os.path.join(OUT, '_t.png'))

# ---- derive mode (no path transport): frozen graph = concept relationship edges (private files, not included)
adj, labels = P.frozen_graph(); turns = 9
pA, tryA = P.derive_path(sA, adj, turns); pB, tryB = P.derive_path(sB, adj, turns); pX, _ = P.derive_path(P.combine(b'x' * 32, b'y' * 32, m1, m2), adj, turns)
R['derive_mode'] = {'graph_nodes_with_edges': len(adj), 'graph_edges': sum(len(v) for v in adj.values()) // 2, 'turns': turns, 'both_parties_same_path': pA == pB, 'restarts_needed': tryA,
                    'different_S_gives_different_path': pA != pX, 'example_path_labels': [labels[x] for x in pA],
                    'walk_entropy_bits_if_chosen_at_random': round(math.log2(len(adj)) + sum(math.log2(max(1, len([n for n in adj[c] if n not in pA[:i + 1]]))) for i, c in enumerate(pA[:-1])), 1),
                    'derive_ms': tm(lambda: P.derive_path(sA, adj, turns), 5)}
K_der = P.derive_key(sA, pA)[0]; R['derive_mode']['both_derive_same_key'] = K_der == P.derive_key(sB, pB)[0]

# ---- spectral layer: properties and the leak experiment (public mapping, no shuffle) on the stored W44A candidate sets
Wa = json.load(open(os.path.join(RES, 'walk_W44A.json')))
def pub_pt(i): return spec.gen_point(hashlib.sha256(b'public' + bytes.fromhex(i)).digest())
leak = {}
for q in [1, 16, 160, 800]:                      # bucket width in 1/16-distance units (1 = exact integer distance)
    bits = []; surv = []
    for j, s in enumerate(Wa['steps']):
        prev = pub_pt(Wa['ids'][j]); td = spec.dist_fp(prev, pub_pt(Wa['ids'][j + 1])) // q
        n = sum(1 for c in s['candidates'] if spec.dist_fp(prev, pub_pt(cid(c))) // q == td); surv.append(n); bits.append(math.log2(len(s['candidates']) / max(1, n)))
    leak[f'bucket_{q}'] = {'mean_candidates_surviving_of_60': round(statistics.mean(surv), 2), 'mean_bits_revealed_per_distance': round(statistics.mean(bits), 2),
                           'steps_uniquely_identified': sum(1 for n in surv if n == 1)}
# keyed shuffle: how much does the distance of one fixed pair vary across permutations (this is what an attacker without S cannot predict)
p, qv = pub_pt(Wa['ids'][3]), pub_pt(Wa['ids'][4]); ds = []
for i in range(300):
    perm = spec.keyed_perm(i.to_bytes(4, 'big'), spec.DIMS); ds.append(math.isqrt(sum((p[k] - qv[perm[k]]) ** 2 for k in range(spec.DIMS)) * 256))
sp = {'unshuffled_distance': spec.dist_fp(p, qv), 'shuffled_mean': round(statistics.mean(ds)), 'shuffled_stdev': round(statistics.pstdev(ds)), 'shuffled_min': min(ds), 'shuffled_max': max(ds)}
digest, dists, pts = spec.spectral_chain(sA['S'], IDS)
# metric properties and "find a match" between two points on the extended set
import random; rng = random.Random(1); P1000 = [spec.gen_point(rng.randbytes(32)) for _ in range(1000)]
tri = all(spec.dist2(P1000[i], P1000[j]) ** .5 <= spec.dist2(P1000[i], P1000[m]) ** .5 + spec.dist2(P1000[m], P1000[j]) ** .5 + 1e-9 for i, j, m in [(rng.randrange(1000), rng.randrange(1000), rng.randrange(1000)) for _ in range(2000)])
tgt = spec.dist_fp(P1000[0], P1000[1]); t0 = time.perf_counter(); matches = [(i, j) for i in range(0, 1000, 10) for j in range(1000) if i != j and abs(spec.dist_fp(P1000[i], P1000[j]) - tgt) <= 8]; tmatch = (time.perf_counter() - t0) * 1000
R['spectral'] = {'dimensions': spec.DIMS, 'band_counts': {b: spec.BANDS.count(b) for b in dict.fromkeys(spec.BANDS)}, 'rgb_of_first_chain_point': spec.rgb_of(pts[0]), 'chain_steps': len(dists),
                 'chain_distance_range_1_16_units': [min(dists), max(dists)], 'digest_equal_both_parties': spec.spectral_chain(sB['S'], ids_bob)[0] == digest, 'digest_differs_with_other_S': spec.spectral_chain(secrets.token_bytes(32), IDS)[0] != digest,
                 'triangle_inequality_holds_on_2000_random_triples': tri, 'match_search_example': {'target_distance_1_16_units': tgt, 'pairs_found_within_0.5_unit': len(matches), 'ms': round(tmatch, 1)},
                 'public_mapping_distance_leak_W44A': leak, 'keyed_shuffle_effect_on_one_pair': sp,
                 'chain_ms_44_steps': tm(lambda: spec.spectral_chain(sA['S'], IDS), 10)}

# ---- timings (medians)
big = P.Responder().msg1(); tm_ = {}
tm_['ML-KEM-768 keygen, OpenSSL'] = tm(lambda: mlkem.MLKEM768PrivateKey.generate()); pkk = mlkem.MLKEM768PrivateKey.generate(); pk_ = pkk.public_key()
tm_['ML-KEM-768 encaps, OpenSSL'] = tm(lambda: pk_.encapsulate()); ss_, ct_ = pk_.encapsulate(); tm_['ML-KEM-768 decaps, OpenSSL'] = tm(lambda: pkk.decapsulate(ct_))
tm_['ML-KEM-768 keygen, kyber-py'] = tm(lambda: ML_KEM_768.keygen(), 5); e_, d_ = ML_KEM_768.keygen(); tm_['ML-KEM-768 encaps, kyber-py'] = tm(lambda: ML_KEM_768.encaps(e_), 5)
kk, cc = ML_KEM_768.encaps(e_); tm_['ML-KEM-768 decaps, kyber-py'] = tm(lambda: ML_KEM_768.decaps(d_, cc), 5)
def _hs():
    b_, al_ = P.Responder(), P.Initiator(); mm1 = b_.msg1(); mm2 = al_.msg2(mm1); b_.finish(mm1, mm2)
tm_['full hybrid handshake (both sides)'] = tm(_hs)
tm_['Argon2id (64 MiB, t=3, p=4)'] = tm(lambda: P.derive_key(sA, IDS, use_spectral=False), 5); tm_['derive_key = spectral chain + Argon2id + HKDF'] = tm(lambda: P.derive_key(sA, IDS), 5)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
g = AESGCM(secrets.token_bytes(32)); n_ = secrets.token_bytes(12); tm_['AES-256-GCM encrypt 100 KB'] = tm(lambda: g.encrypt(n_, payload, None))
R['timings_ms_median'] = tm_
json.dump(R, open(os.path.join(OUT, 'phase3_results.json'), 'w'), indent=1, default=str)
print(json.dumps({k: R[k] for k in ['walk', 'mlkem_interop', 'handshake', 'roundtrip', 'tests_wrong_inputs', 'mitm', 'cover']}, indent=1, default=str)[:6000])
