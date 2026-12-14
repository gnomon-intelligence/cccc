"""CCC phase 4 tests for items 1-3 (AKE + relay MITM, SAS, private enrolled graph). Local only, no API calls."""
import os, sys, json, time, statistics, secrets, hashlib, math, random, collections, copy
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ccc_ake as A
OUT = os.path.join(HERE, 'results'); os.makedirs(OUT, exist_ok=True)
R = {}
H = bytes.fromhex

# ---- X-Wing known-answer tests (draft-connolly-cfrg-xwing-kem spec/test-vectors.json)
xv = json.load(open(os.path.join(HERE, 'vectors', 'xwing-test-vectors.json'))); res = []
for t in xv:
    res.append({'keygen_pk': A.xw_pub(H(t['seed'])) == H(t['pk']), 'decaps_ss': A.xw_decaps(H(t['ct']), H(t['sk'])) == H(t['ss']),
                'encaps_derand_ss_ct': A.xw_encaps(H(t['pk']), H(t['eseed'])) == (H(t['ss']), H(t['ct']))})
R['xwing_kat'] = {'vectors': len(xv), 'all_pass': all(all(r.values()) for r in res), 'detail': res}

alice, bob, mallory = A.Identity('alice'), A.Identity('bob'), A.Identity('mallory')
# ---- honest run, sizes, timing
sa, sb, msgs = A.handshake(A.Initiator(alice, bob.pub()), A.Responder(bob, alice.pub()))
R['honest'] = {'S_equal': sa['S'] == sb['S'], 'SAS_equal': sa['sas'] == sb['sas'], 'SAS_words_per_session': len(sa['sas']),
               'message_bytes': {'M1': sum(map(len, msgs[0].values())), 'M2': sum(map(len, msgs[1].values())), 'M3': sum(map(len, msgs[2].values()))},
               'identity_public_key_bytes': len(alice.pub()), 'hybrid_signature_bytes': len(msgs[2]['sigA'])}
def tm(f, n=30):
    ts = []
    for _ in range(n): t = time.perf_counter(); f(); ts.append((time.perf_counter() - t) * 1000)
    return round(statistics.median(ts), 2)
R['honest']['handshake_ms_median_30'] = tm(lambda: A.handshake(A.Initiator(alice, bob.pub()), A.Responder(bob, alice.pub())))

# ---- relay MITM, pinned identities: Mallory sits between Alice and Bob and runs a handshake with each
def relay(leg1_id, leg2_id, pinned=True):
    """leg1: Mallory plays 'Bob' to Alice using leg1_id; leg2: Mallory plays 'Alice' to Bob using leg2_id."""
    a = A.Initiator(alice, bob.pub() if pinned else None); b = A.Responder(bob, alice.pub() if pinned else None)
    out = {'alice': 'pending', 'bob': 'pending'}
    M1 = a.m1(); mi = A.Initiator(leg2_id); M1b = mi.m1()
    try: M2b = b.on_m1(M1b)
    except A.Reject as e: out['bob'] = 'REJECTED at M1: ' + str(e); M2b = None
    mr = A.Responder(leg1_id); M2a = mr.on_m1(M1)
    try: M3a = a.on_m2(M2a); out['alice'] = 'accepted'; mr.on_m3(M3a)
    except A.Reject as e: out['alice'] = 'REJECTED at M2: ' + str(e)
    if M2b is not None:
        M3b = mi.on_m2(M2b)
        try: b.on_m3(M3b); out['bob'] = 'accepted'
        except A.Reject as e: out['bob'] = 'REJECTED at M3: ' + str(e)
    out['mitm_succeeds'] = out['alice'] == 'accepted' and out['bob'] == 'accepted'
    if out['mitm_succeeds']:
        out['alice_and_bob_share_S'] = a.sess['S'] == b.sess['S']; out['mallory_has_alice_S'] = mr.sess['S'] == a.sess['S']
        out['mallory_has_bob_S'] = mi.sess['S'] == b.sess['S']; out['SAS_match'] = a.sess['sas'] == b.sess['sas']
        out['SAS_alice'] = a.sess['sas']; out['SAS_bob'] = b.sess['sas']
    return out
F = A.Forged
scen = {
 'A. unauthenticated (no pinned keys, SAS not compared) - phase-3-like': relay(mallory, mallory, pinned=False),
 'B. pinned keys; Mallory uses her own identity': relay(mallory, mallory),
 'C. pinned keys; Mallory claims Bob/Alice public keys but signs with her own keys': relay(F(bob.pub(), mallory.m, mallory.e), F(alice.pub(), mallory.m, mallory.e)),
 'D. pinned keys; Mallory STOLE both Ed25519 keys (classical break), own ML-DSA': relay(F(bob.pub(), mallory.m, bob.e), F(alice.pub(), mallory.m, alice.e)),
 'E. pinned keys; Mallory STOLE both ML-DSA-65 keys, own Ed25519': relay(F(bob.pub(), bob.m, mallory.e), F(alice.pub(), alice.m, mallory.e)),
 'F. pinned keys; Mallory STOLE Bob\'s full identity only': relay(F(bob.pub(), bob.m, bob.e), F(alice.pub(), mallory.m, mallory.e)),
 'G. pinned keys; Mallory STOLE BOTH parties\' full identities (out of scope: total compromise)': relay(F(bob.pub(), bob.m, bob.e), F(alice.pub(), alice.m, alice.e)),
}
R['relay_mitm'] = scen
p3 = json.load(open(os.path.join(os.path.dirname(HERE), 'phase3', 'results', 'phase3_results.json'))).get('mitm', {})
R['relay_mitm_phase3_reference'] = p3.get('full_relay')

# ---- replay
a1 = A.Initiator(alice, bob.pub()); b1 = A.Responder(bob, alice.pub()); M1o = a1.m1(); M2o = b1.on_m1(M1o); M3o = a1.on_m2(M2o); b1.on_m3(M3o)
rep = {}
a2 = A.Initiator(alice, bob.pub()); a2.m1()
try: a2.on_m2(M2o); rep['old M2 to a new Alice session'] = 'ACCEPTED'
except A.Reject as e: rep['old M2 to a new Alice session'] = 'rejected: ' + str(e)
b2 = A.Responder(bob, alice.pub()); b2.on_m1(M1o)
try: b2.on_m3(M3o); rep['old M1+M3 to a new Bob session'] = 'ACCEPTED'
except A.Reject as e: rep['old M1+M3 to a new Bob session'] = 'rejected: ' + str(e)
R['replay'] = rep

# ---- bit-flip tampering on every field of every message
def flip(b):
    i = secrets.randbelow(len(b) * 8); x = bytearray(b); x[i // 8] ^= 1 << (i % 8); return bytes(x)
TRIALS = 40; fz = {}
for mi_, fields in ((0, ['idA', 'nA', 'cA', 'xpk']), (1, ['idB', 'nB', 'ct', 'rB', 'sigB', 'macB']), (2, ['rA', 'sigA', 'macA'])):
    for f in fields:
        c = collections.Counter()
        for _ in range(TRIALS):
            a = A.Initiator(alice, bob.pub()); b = A.Responder(bob, alice.pub())
            try:
                M1 = a.m1()
                if mi_ == 0: M1[f] = flip(M1[f])
                M2 = b.on_m1(M1)
                if mi_ == 1: M2[f] = flip(M2[f])
                M3 = a.on_m2(M2)
                if mi_ == 2: M3[f] = flip(M3[f])
                b.on_m3(M3)
                c['COMPLETED, same S' if a.sess['S'] == b.sess['S'] else 'COMPLETED, different S'] += 1
            except A.Reject as e: c['rejected: ' + str(e).split(' (')[0]] += 1
            except Exception as e: c['rejected (exception %s)' % type(e).__name__] += 1
        fz['M%d.%s' % (mi_ + 1, f)] = dict(c)
R['tamper'] = {'trials_per_field': TRIALS, 'fields': fz,
               'total_trials': TRIALS * 13, 'total_completed': sum(v for d in fz.values() for k, v in d.items() if k.startswith('COMPLETED'))}

# ---- SAS
N = len(A.SAS_WORDS)
sas = {'wordlist': os.path.basename(os.environ.get('CCCC_SAS_WORDLIST', 'cccc_concepts_1024.txt')), 'N_words': N,
       'bits_per_word': round(math.log2(N), 3), 'words_per_SAS': 5, 'bits_5': round(A.sas_bits(5), 2), 'bits_4': round(A.sas_bits(4), 2), 'bits_6': round(A.sas_bits(6), 2),
       'mitm_success_per_attempt_5_words': 2 ** -A.sas_bits(5), 'detection_probability_5_words': 1 - 2 ** -A.sas_bits(5)}
# full-protocol relay MITM in SAS mode (no pinned keys): how often do the two SAS chains match?
RUNS = 300; m = 0; done = 0
for _ in range(RUNS):
    o = relay(mallory, mallory, pinned=False); done += o['mitm_succeeds']; m += o.get('SAS_match', False)
sas['full_protocol_relay_runs'] = RUNS; sas['relay_handshakes_completed_without_SAS_check'] = done; sas['relay_runs_where_SAS_matched'] = m
# hash-level Monte Carlo of the per-attempt match probability for short SAS (commitment-respecting MITM: values fixed before rA is known)
def sas_of(d, n): return tuple(A.sas_chain(d, n))
mc = {}
for n, T in ((1, 400000), (2, 1500000)):
    hits = sum(sas_of(secrets.token_bytes(32), n) == sas_of(secrets.token_bytes(32), n) for _ in range(T))
    mc['%d word' % n] = {'trials': T, 'matches': hits, 'observed_rate': hits / T, 'theory': N ** -n}
sas['monte_carlo_short_SAS'] = mc
# grinding WITHOUT the commitment (Mallory sees rA before choosing her nonce): tries needed until the SAS matches
gr = {}
for n, K in ((1, 300), (2, 3)):
    tries = []
    for _ in range(K):
        target = sas_of(secrets.token_bytes(32), n); t = 0
        while True:
            t += 1
            if sas_of(secrets.token_bytes(32), n) == target: break
        tries.append(t)
    gr['%d word' % n] = {'experiments': K, 'mean_tries': round(statistics.mean(tries), 1), 'expected': N ** n}
t0 = time.perf_counter(); [sas_of(secrets.token_bytes(32), 5) for _ in range(20000)]; per = (time.perf_counter() - t0) / 20000
gr['5 words, extrapolated'] = {'expected_tries': N ** 5, 'log2': round(A.sas_bits(5), 2), 'python_single_core_seconds_per_try': per,
                               'single_core_years': round(N ** 5 * per / 3.15e7, 1)}
sas['grinding_without_commitment'] = gr
sas['example_SAS_honest_session'] = sa['sas']
R['sas'] = sas

# ---- private enrolled per-pair graph
SEC = os.path.join(HERE, 'secrets'); os.makedirs(SEC, mode=0o700, exist_ok=True)
GK = os.path.join(SEC, 'pair_alice_bob.graphkey')
if not os.path.exists(GK): A.enroll_graph_key(GK)
gk = A.load_graph_key(GK)
ga, gb, _ = A.handshake(A.Initiator(alice, bob.pub(), gk), A.Responder(bob, alice.pub(), gk))
NN = len(A.NODES); D = A.GRAPH_DEG; L = A.GRAPH_STEPS
g = {'secret_file': os.path.relpath(GK, os.path.dirname(HERE)), 'secret_file_mode': oct(os.stat(GK).st_mode & 0o777), 'secret_bits': 256,
     'nodes': NN, 'out_degree': D, 'path_steps': L, 'S2_equal_both_sides': ga['S2'] == gb['S2'], 'path_nodes_equal': ga['graph_path'] == gb['graph_path'],
     'analytic_path_bits_attacker_knows_S_not_graph': round(L * math.log2(NN - 1), 2), 'analytic_bits_attacker_knows_neither': 'min(KEM security, 256-bit graph secret)',
     'phase3_public_graph_derive_mode_bits': 10.6}
# empirical: fix one session (k_walk), vary the graph secret; how spread out is the path?
kw = ga['k_walk']; SAMP = 20000; paths = []; cols = [collections.Counter() for _ in range(L + 1)]
for _ in range(SAMP):
    p = A.graph_path(kw, secrets.token_bytes(32)); paths.append(tuple(p))
    for j, v in enumerate(p): cols[j][v] += 1
def mm_entropy(c, n):
    return -sum(v / n * math.log2(v / n) for v in c.values()) + (len(c) - 1) / (2 * n * math.log(2))   # Miller-Madow corrected plug-in
g['empirical'] = {'random_graphs': SAMP, 'distinct_paths': len(set(paths)), 'true_path_hits_by_random_graph_guess': sum(p == tuple(ga['graph_path']) for p in paths),
                  'per_step_entropy_bits': [round(mm_entropy(c, SAMP), 2) for c in cols], 'max_per_step_bits': round(math.log2(NN - 1), 2)}
# leakage: if session paths leak (e.g. a cover dialogue is decoded), how much of the graph does an attacker learn?
leak = {}
for known in (10, 100, 1000, 10000):
    learned = set()
    for _ in range(known):
        p = A.graph_path(secrets.token_bytes(32), gk)
        for a_, b_ in zip(p, p[1:]): learned.add((a_, b_))
    full = 0; TT = 2000
    for _ in range(TT):
        p = A.graph_path(secrets.token_bytes(32), gk)
        full += all((a_, b_) in learned for a_, b_ in zip(p, p[1:]))
    leak[str(known)] = {'edges_learned': len(learned), 'of_edges': NN * D, 'new_sessions_fully_predictable_given_S': full / TT}
g['leakage_if_paths_are_revealed'] = leak
R['private_graph'] = g
R['private_graph_ms'] = tm(lambda: A.handshake(A.Initiator(alice, bob.pub(), gk), A.Responder(bob, alice.pub(), gk)))
json.dump(R, open(os.path.join(OUT, 'phase4_ake_results.json'), 'w'), indent=1, default=str)
print(json.dumps(R, indent=1, default=str)[:12000])
