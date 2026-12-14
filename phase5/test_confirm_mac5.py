"""CCCC phase 5.1 tests for the graph-keyed key confirmation (CCC/5.1). Exits non-zero on any failure. Local only.

Checks:
  1. honest runs pass, with and without the graph secret G;
  2. without G, every derivation is the CCC/5 one (key-confirmation MACs use the CCC/4 labels; S == S0);
  3. with G, a relay / man-in-the-middle who lacks G is rejected inside the handshake (scenarios A, F and G of the paper,
     where the CCC/5 handshake completed), and a one-sided or wrong G is rejected;
  4. a tampered macB or macA aborts the handshake, with and without G;
  5. without G, an unpinned relay still completes (behaviour unchanged; the spoken check is what exposes it);
  6. the fixed-work graph_neighbors returns exactly what the earlier early-exit loop returned."""
import os, sys, secrets, hmac, hashlib, struct
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ccc_ake5 as A
FAIL = []; N_OK = 0
def check(name, cond):
    global N_OK
    if cond: N_OK += 1
    else: FAIL.append(name)
    print(('PASS ' if cond else 'FAIL ') + name)
def rejected(f):
    try: f(); return None
    except A.Reject as e: return str(e)

alice, bob, mallory = A.Identity('alice'), A.Identity('bob'), A.Identity('mallory')
G = secrets.token_bytes(32)

# 1. honest runs
for mode, g in (('without G', None), ('with G', G)):
    ok = 0
    for _ in range(20):
        sa, sb, _ = A.handshake(A.Initiator(alice, bob.pub(), g), A.Responder(bob, alice.pub(), g))
        ok += sa['S'] == sb['S'] and sa['sas'] == sb['sas'] and (g is None or sa['graph_path'] == sb['graph_path'])
    check('honest runs %s: 20/20 agree' % mode, ok == 20)

# 2. without G nothing changed: the CCC/4 key-confirmation derivation and S == S0
a = A.Initiator(alice, bob.pub()); b = A.Responder(bob, alice.pub())
M1 = a.m1(); M2 = b.on_m1(M1)
kB_old = A.hkdf(b.ss, b.th2, b'CCC/4 confirm B'); kA_old = A.hkdf(b.ss, b.th2, b'CCC/4 confirm A')
check('without G: macB uses the CCC/4 confirmation key', hmac.compare_digest(M2['macB'], A.mac(kB_old, b'B' + b.th2)))
M3 = a.on_m2(M2); b.on_m3(M3)
check('without G: macA uses the CCC/4 confirmation key', hmac.compare_digest(M3['macA'], A.mac(kA_old, b'A' + b.th3)))
check('without G: S == S0 (CCC/5 derivation unchanged)', a.sess['S'] == a.sess['S0'] == b.sess['S'])
# with G the confirmation keys are different (new CCC/5.1 labels and G mixed in)
check('with G: confirmation keys differ from the no-G keys', A._conf_keys(b.ss, b.th2, G) != A._conf_keys(b.ss, b.th2))
check('with G: confirmation keys depend on G', A._conf_keys(b.ss, b.th2, G) != A._conf_keys(b.ss, b.th2, secrets.token_bytes(32)))

# 3. relays with G: Mallory never has G (she uses a random guess) and builds her messages without checking Bob's MAC
class MalloryInitiator(A.Initiator):
    def on_m2(self, M2):
        th2 = A._th2(A._th1(self.M1, M2), M2['rB']); ss = A.xw_decaps(M2['ct'], self.seed); kB, kA = A._conf_keys(ss, th2, self.gk)
        th3 = A._th3(th2, M2['sigB'], M2['macB'])
        M3 = {'rA': self.rA, 'sigA': self.me.sign(b'A' + th3), 'macA': A.mac(kA, b'A' + th3)}
        self.sess = A._finish(ss, th3, self.rA, M3, self.gk); return dict(M3)
def relay(leg1_id, leg2_id, pinned, g):
    a = A.Initiator(alice, bob.pub() if pinned else None, g); b = A.Responder(bob, alice.pub() if pinned else None, g)
    gm = secrets.token_bytes(32) if g is not None else None
    M1 = a.m1(); mr = A.Responder(leg1_id, None, gm); M2a = mr.on_m1(M1)
    ra = rejected(lambda: a.on_m2(M2a))
    mi = MalloryInitiator(leg2_id, None, gm); M1b = mi.m1()
    try: M2b = b.on_m1(M1b); rb = None
    except A.Reject as e: return ra, str(e)
    M3b = mi.on_m2(M2b)
    return ra, rejected(lambda: b.on_m3(M3b))
F = A.Forged
for label, ids, pinned in (
        ('A. unpinned relay', (mallory, mallory), False),
        ('F. pinned; Bob full identity stolen', (F(bob.pub(), bob.m, bob.e), F(alice.pub(), mallory.m, mallory.e)), True),
        ('G. pinned; both full identities stolen', (F(bob.pub(), bob.m, bob.e), F(alice.pub(), alice.m, alice.e)), True)):
    # Alice's leg must fail on the graph-keyed MAC. Bob's leg must be rejected; in F it already fails on Mallory's own
    # signature (checked before the MAC), in A and G on the graph-keyed MAC.
    ok = 0
    for _ in range(10):
        ra, rb = relay(ids[0], ids[1], pinned, G)
        ok += bool(ra and 'key confirmation' in ra and rb)
    check('with G, %s: Alice rejects at M2 on the graph-keyed MAC and Bob rejects (10/10); Bob: %s' % (label, rb.split(' (')[0] if rb else rb), ok == 10)
r = rejected(lambda: A.handshake(A.Initiator(alice, bob.pub(), G), A.Responder(bob, alice.pub(), secrets.token_bytes(32))))
check('wrong G on one side: rejected at M2', bool(r and 'key confirmation' in r))
r = rejected(lambda: A.handshake(A.Initiator(alice, bob.pub(), G), A.Responder(bob, alice.pub(), None)))
check('G on one side only: rejected at M2', bool(r and 'key confirmation' in r))

# 4. tampered tags abort
def flip(x): y = bytearray(x); y[secrets.randbelow(len(y))] ^= 1 << secrets.randbelow(8); return bytes(y)
for mode, g in (('without G', None), ('with G', G)):
    nB = nA = 0
    for _ in range(20):
        a = A.Initiator(alice, bob.pub(), g); b = A.Responder(bob, alice.pub(), g); M2 = b.on_m1(a.m1()); M2['macB'] = flip(M2['macB'])
        nB += 'key confirmation' in (rejected(lambda: a.on_m2(M2)) or '')
        a = A.Initiator(alice, bob.pub(), g); b = A.Responder(bob, alice.pub(), g); M3 = a.on_m2(b.on_m1(a.m1())); M3['macA'] = flip(M3['macA'])
        nA += 'key confirmation' in (rejected(lambda: b.on_m3(M3)) or '')
    check('%s: 20/20 tampered macB rejected by Alice' % mode, nB == 20)
    check('%s: 20/20 tampered macA rejected by Bob' % mode, nA == 20)

# 5. without G, an unpinned relay still completes (unchanged); the spoken check differs
a = A.Initiator(alice); b = A.Responder(bob); M1 = a.m1()
mr = A.Responder(mallory); mi = A.Initiator(mallory); M1b = mi.m1()
M3a = a.on_m2(mr.on_m1(M1)); mr.on_m3(M3a); M3b = mi.on_m2(b.on_m1(M1b)); b.on_m3(M3b)
check('without G, unpinned relay: both legs complete (unchanged CCC/5 behaviour)', True)
check('without G, unpinned relay: spoken checks differ', a.sess['sas'] != b.sess['sas'])

# 6. fixed-work graph_neighbors == earlier early-exit loop
def old_neighbors(gk, node_idx, deg=A.GRAPH_DEG):
    out, j = [], 0
    while len(out) < deg:
        v = A._u(gk, b'edge', struct.pack('>IH', node_idx, j), mod=len(A.NODES)); j += 1
        if v != node_idx and v not in out: out.append(v)
    return out
same = all(A.graph_neighbors(k, n) == old_neighbors(k, n) for k in (secrets.token_bytes(32) for _ in range(20)) for n in range(0, len(A.NODES), 7))
check('graph_neighbors output identical to the earlier loop (20 keys x 134 nodes)', same)

print('%d passed, %d failed' % (N_OK, len(FAIL)))
sys.exit(1 if FAIL else 0)
