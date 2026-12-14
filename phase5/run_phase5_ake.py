"""CCCC phase 5 handshake tests with the graph secret mixed directly into the KDF (CCC/5) and, from CCC/5.1, into the
key-confirmation MACs when G is enrolled. Local only, zero API calls."""
import os, sys, json, time, statistics, secrets, hashlib, math, collections, hmac
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ccc_ake5 as A
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
OUT = os.path.join(HERE, 'results'); R = {}; Hx = bytes.fromhex
xv = json.load(open(os.path.join(os.path.dirname(HERE), 'phase4', 'vectors', 'xwing-test-vectors.json')))
R['xwing_kat_all_pass'] = all(A.xw_pub(Hx(t['seed'])) == Hx(t['pk']) and A.xw_decaps(Hx(t['ct']), Hx(t['sk'])) == Hx(t['ss'])
                              and A.xw_encaps(Hx(t['pk']), Hx(t['eseed'])) == (Hx(t['ss']), Hx(t['ct'])) for t in xv)
SEC = os.path.join(HERE, 'secrets'); os.makedirs(SEC, mode=0o700, exist_ok=True)
GK = os.path.join(SEC, 'pair_alice_bob.graphkey')
if not os.path.exists(GK): A.enroll_graph_key(GK)
G = A.load_graph_key(GK)
alice, bob, mallory = A.Identity('alice'), A.Identity('bob'), A.Identity('mallory')
def tm(f, n=30):
    ts = []
    for _ in range(n): t = time.perf_counter(); f(); ts.append((time.perf_counter() - t) * 1000)
    return round(statistics.median(ts), 2)
def seal(sess, m): n = secrets.token_bytes(12); return n + AESGCM(sess['k_path']).encrypt(n, m, sess['transcript'])
def opens(sess, blob):
    try: AESGCM(sess['k_path']).decrypt(blob[:12], blob[12:], sess['transcript']); return True
    except InvalidTag: return False

# ---- honest runs
hon = {}
for mode, g in (('no_graph', None), ('graph', G)):
    ok = 0
    for _ in range(50):
        sa, sb, msgs = A.handshake(A.Initiator(alice, bob.pub(), g), A.Responder(bob, alice.pub(), g))
        ok += sa['S'] == sb['S'] and sa['sas'] == sb['sas'] and opens(sb, seal(sa, b'hello')) and (g is None or sa['graph_path'] == sb['graph_path'])
    hon[mode] = {'runs': 50, 'all_checks_pass': ok, 'handshake_ms_median_30': tm(lambda: A.handshake(A.Initiator(alice, bob.pub(), g), A.Responder(bob, alice.pub(), g)))}
sa, sb, msgs = A.handshake(A.Initiator(alice, bob.pub(), G), A.Responder(bob, alice.pub(), G))
hon['graph']['S_differs_from_S0'] = sa['S'] != sa['S0']
hon['message_bytes'] = [sum(map(len, m.values())) for m in msgs]
# one-sided / wrong graph secret: CCC/5.1 rejects inside the handshake (graph-keyed key confirmation)
try:
    A.handshake(A.Initiator(alice, bob.pub(), G), A.Responder(bob, alice.pub(), secrets.token_bytes(32)))
    hon['mismatched_graph_secret'] = 'COMPLETED'
except A.Reject as e: hon['mismatched_graph_secret'] = 'rejected: ' + str(e)
R['honest'] = hon

# ---- relay MITM scenarios A-G (Mallory never has G), each without and with the graph secret
class MalloryInitiator(A.Initiator):
    """Attacker's initiator leg towards Bob: builds message 3 without checking Bob's key-confirmation MAC (an attacker would not
    stop because its own check failed). It uses its guessed graph secret for macA."""
    def on_m2(self, M2):
        th2 = A._th2(A._th1(self.M1, M2), M2['rB']); ss = A.xw_decaps(M2['ct'], self.seed); kB, kA = A._conf_keys(ss, th2, self.gk)
        th3 = A._th3(th2, M2['sigB'], M2['macB'])
        M3 = {'rA': self.rA, 'sigA': self.me.sign(b'A' + th3), 'macA': A.mac(kA, b'A' + th3)}
        self.sess = A._finish(ss, th3, self.rA, M3, self.gk); self.peer = M2['idB']; return dict(M3)
def relay(leg1_id, leg2_id, pinned=True, g=None):
    a = A.Initiator(alice, bob.pub() if pinned else None, g); b = A.Responder(bob, alice.pub() if pinned else None, g)
    out = {'alice': 'pending', 'bob': 'pending'}
    M1 = a.m1(); mi = MalloryInitiator(leg2_id, None, secrets.token_bytes(32) if g else None); M1b = mi.m1()   # Mallory guesses a graph secret
    try: M2b = b.on_m1(M1b)
    except A.Reject as e: out['bob'] = 'REJECTED at M1: ' + str(e); M2b = None
    mr = A.Responder(leg1_id, None, secrets.token_bytes(32) if g else None); M2a = mr.on_m1(M1)
    try: M3a = a.on_m2(M2a); out['alice'] = 'accepted'; mr.on_m3(M3a)
    except A.Reject as e: out['alice'] = 'REJECTED at M2: ' + str(e)
    if M2b is not None:
        M3b = mi.on_m2(M2b)
        try: b.on_m3(M3b); out['bob'] = 'accepted'
        except A.Reject as e: out['bob'] = 'REJECTED at M3: ' + str(e)
    out['handshakes_complete'] = out['alice'] == 'accepted' and out['bob'] == 'accepted'
    if out['alice'] == 'accepted':
        out['mallory_has_alice_S'] = mr.sess['S'] == a.sess['S']; out['mallory_reads_alice_first_msg'] = opens(mr.sess, seal(a.sess, b'secret'))
    if out['bob'] == 'accepted':
        out['mallory_has_bob_S'] = mi.sess['S'] == b.sess['S']
    if out['handshakes_complete']: out['SAS_match'] = a.sess['sas'] == b.sess['sas']
    out['mitm_reads_traffic'] = bool(out.get('mallory_has_alice_S')) or bool(out.get('mallory_has_bob_S'))
    return out
F = A.Forged
SC = {
 'A. unpinned, SAS not compared': lambda g: relay(mallory, mallory, False, g),
 'B. pinned; Mallory own identity': lambda g: relay(mallory, mallory, True, g),
 'C. pinned; claims real keys, signs with own': lambda g: relay(F(bob.pub(), mallory.m, mallory.e), F(alice.pub(), mallory.m, mallory.e), True, g),
 'D. pinned; stole both Ed25519 keys': lambda g: relay(F(bob.pub(), mallory.m, bob.e), F(alice.pub(), mallory.m, alice.e), True, g),
 'E. pinned; stole both ML-DSA-65 keys': lambda g: relay(F(bob.pub(), bob.m, mallory.e), F(alice.pub(), alice.m, mallory.e), True, g),
 'F. pinned; stole Bob full identity only': lambda g: relay(F(bob.pub(), bob.m, bob.e), F(alice.pub(), mallory.m, mallory.e), True, g),
 'G. pinned; stole both full identities': lambda g: relay(F(bob.pub(), bob.m, bob.e), F(alice.pub(), alice.m, alice.e), True, g),
}
R['relay'] = {k: {'no_graph': f(None), 'graph_G_unknown_to_Mallory': f(G)} for k, f in SC.items()}

# ---- replay
rep = {}
for mode, g in (('no_graph', None), ('graph', G)):
    a1 = A.Initiator(alice, bob.pub(), g); b1 = A.Responder(bob, alice.pub(), g); M1o = a1.m1(); M2o = b1.on_m1(M1o); M3o = a1.on_m2(M2o); b1.on_m3(M3o)
    a2 = A.Initiator(alice, bob.pub(), g); a2.m1(); b2 = A.Responder(bob, alice.pub(), g); b2.on_m1(M1o); d = {}
    try: a2.on_m2(M2o); d['old M2 -> new Alice'] = 'ACCEPTED'
    except A.Reject as e: d['old M2 -> new Alice'] = 'rejected: ' + str(e)
    try: b2.on_m3(M3o); d['old M1+M3 -> new Bob'] = 'ACCEPTED'
    except A.Reject as e: d['old M1+M3 -> new Bob'] = 'rejected: ' + str(e)
    rep[mode] = d
R['replay'] = rep

# ---- bit-flip tampering (graph mode)
def flip(b):
    i = secrets.randbelow(len(b) * 8); x = bytearray(b); x[i // 8] ^= 1 << (i % 8); return bytes(x)
T = 40; fz = {}
for mi_, fields in ((0, ['idA', 'nA', 'cA', 'xpk']), (1, ['idB', 'nB', 'ct', 'rB', 'sigB', 'macB']), (2, ['rA', 'sigA', 'macA'])):
    for f in fields:
        c = collections.Counter()
        for _ in range(T):
            a = A.Initiator(alice, bob.pub(), G); b = A.Responder(bob, alice.pub(), G)
            try:
                M1 = a.m1()
                if mi_ == 0: M1[f] = flip(M1[f])
                M2 = b.on_m1(M1)
                if mi_ == 1: M2[f] = flip(M2[f])
                M3 = a.on_m2(M2)
                if mi_ == 2: M3[f] = flip(M3[f])
                b.on_m3(M3); c['COMPLETED same S' if a.sess['S'] == b.sess['S'] else 'COMPLETED different S'] += 1
            except A.Reject as e: c['rejected: ' + str(e).split(' (')[0]] += 1
            except Exception as e: c['rejected (exception %s)' % type(e).__name__] += 1
        fz['M%d.%s' % (mi_ + 1, f)] = dict(c)
R['tamper'] = {'trials': T * 13, 'completed': sum(v for d in fz.values() for k, v in d.items() if k.startswith('COMPLETED')), 'fields': fz}

# ---- leakage re-quantified: attacker holds S0 (X-Wing broken) AND many leaked paths, but not G
NN, D = len(A.NODES), A.GRAPH_DEG; g_mix, g_edges = A.graph_subkeys(G)
leak = {}
for known in (10, 100, 1000, 10000):
    learned = {}
    for _ in range(known):
        p = A.graph_path(secrets.token_bytes(32), g_edges)
        for x, y in zip(p, p[1:]): learned[(x, y)] = 1
    # new sessions: can the attacker compute S? Its best strategy without g_mix: derive from S0 alone or guess g_mix.
    hits_S = 0; pred_path = 0; TT = 500
    for _ in range(TT):
        sa_, sb_, _ = A.handshake(A.Initiator(alice, bob.pub(), G), A.Responder(bob, alice.pub(), G))
        guess = A.hkdf(A.lp(sa_['S0'], secrets.token_bytes(32)), sa_['transcript'], b'CCC/5 session secret (graph-secret mixed)')
        hits_S += guess == sa_['S'] or sa_['S0'] == sa_['S']
        pp = sa_['graph_path']; pred_path += all((x, y) in learned for x, y in zip(pp, pp[1:]))
    leak[str(known)] = {'edges_learned': len(learned), 'of_edges': NN * D, 'new_paths_predictable_if_k_walk_known (upper bound)': pred_path / TT,
                        'attacker_computes_S_with_S0_plus_leaked_paths': '%d/%d' % (hits_S, TT)}
R['leakage'] = {'note': 'paths are built from g_edges = HKDF(G, "CCC/5 graph edges"); S uses g_mix = HKDF(G, "CCC/5 graph key-mix"). In CCC/5, k_walk derives from the G-mixed S, so the path prediction rate is an upper bound for an attacker who somehow knows k_walk.',
                'table': leak}
# toy offline-guessing demo: a leaked path is a CHECK VALUE for guesses of G (shows G must be high-entropy)
toy_bits = 16; true_toy = secrets.randbelow(2 ** toy_bits)
def toyG(i): return hashlib.sha256(b'toy' + i.to_bytes(4, 'big')).digest()
kw = secrets.token_bytes(32); leaked = A.graph_path(kw, A.graph_subkeys(toyG(true_toy))[1]); t0 = time.time()
cands = [i for i in range(2 ** toy_bits) if A.graph_path(kw, A.graph_subkeys(toyG(i))[1], steps=2)[:3] == leaked[:3]]
cands = [i for i in cands if A.graph_path(kw, A.graph_subkeys(toyG(i))[1]) == leaked]
R['offline_guess_demo'] = {'toy_secret_bits': toy_bits, 'candidates_consistent_with_one_leaked_path': len(cands), 'true_secret_found': cands == [true_toy],
                           'seconds': round(time.time() - t0, 1), 'per_guess_us': round((time.time() - t0) / 2 ** toy_bits * 1e6, 1),
                           'real_secret_bits': 256, 'conclusion': 'one leaked path identifies a low-entropy G by brute force; with uniform 256-bit G this costs 2^256 guesses'}
json.dump(R, open(os.path.join(OUT, 'phase5_ake_results.json'), 'w'), indent=1, default=str)
print(json.dumps({k: R[k] for k in ('xwing_kat_all_pass', 'honest', 'replay', 'leakage', 'offline_guess_demo')}, indent=0, default=str)[:6000])
print('tamper', R['tamper']['trials'], R['tamper']['completed'])
for k, v in R['relay'].items():
    for m, o in v.items(): print(k, '|', m, '|', o['alice'][:60], '|', o['bob'][:50], '| complete', o['handshakes_complete'], '| reads', o['mitm_reads_traffic'], '| SAS', o.get('SAS_match'))
