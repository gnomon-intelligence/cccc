"""Check the deterministic CCCC handshake vectors in phase5/vectors/cccc-handshake-vectors.json.
Exits non-zero on any failure. Local only. Needs dilithium-py (deterministic ML-DSA-65 signing).

For each vector the test:
  1. regenerates the vector with vectors/gen_handshake_vectors.py and requires byte-identical JSON;
  2. recomputes every transcript hash, confirmation key, session key, derived key, spoken check, graph path
     and fingerprint from the recorded fields with the reference functions;
  3. checks the recorded wire encodings: serialize_m1/2/3 give the recorded bytes, deserialize_m1/2/3 recover
     the recorded fields, and the lengths are 3,264, 6,573 and 3,437 octets;
  4. replays the recorded messages through the handshake (Initiator/Responder) with the recorded inputs and
     requires the recorded outputs."""
import os, sys, json, hashlib, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ccc_ake5 as A
import ccc_fp5 as F
from dilithium_py.ml_dsa import ML_DSA_65
from cryptography.hazmat.primitives.asymmetric import mldsa, ed25519
VDIR = os.path.join(HERE, 'vectors'); VFILE = os.path.join(VDIR, 'cccc-handshake-vectors.json')
FAIL = []; N_OK = 0
def check(name, cond):
    global N_OK
    if cond: N_OK += 1
    else: FAIL.append(name)
    print(('PASS ' if cond else 'FAIL ') + name)
hx = bytes.fromhex

# 1. regeneration is byte-identical
import tempfile, shutil
tmp = tempfile.mkdtemp(prefix='cccc-vectors-')
scratch = os.path.join(tmp, 'vectors'); shutil.copytree(VDIR, scratch)
before = open(VFILE, 'rb').read()
regen = subprocess.run([sys.executable, os.path.join(scratch, 'gen_handshake_vectors.py'), os.path.dirname(HERE)], capture_output=True, text=True)
check('generator runs', regen.returncode == 0)
check('regenerated vectors are byte-identical to the shipped file',
      os.path.exists(os.path.join(scratch, 'cccc-handshake-vectors.json'))
      and open(os.path.join(scratch, 'cccc-handshake-vectors.json'), 'rb').read() == before)
check('generator left the shipped file unchanged', open(VFILE, 'rb').read() == before)
shutil.rmtree(tmp, ignore_errors=True)

V = json.load(open(VFILE))
check('spoken-check list is the shipped 1,024-concept public list',
      V['sas_list']['sha256'] == hashlib.sha256(open(os.path.join(os.path.dirname(HERE), 'data', 'cccc_concepts_1024.txt'), 'rb').read()).hexdigest())

class RecordedIdentity:
    def __init__(s, mseed, eseed):
        s.m = mldsa.MLDSA65PrivateKey.from_seed_bytes(hx(mseed)); s.e = ed25519.Ed25519PrivateKey.from_private_bytes(hx(eseed))
        s.msk = ML_DSA_65.key_derive(hx(mseed))[1]
    def pub(s): return s.m.public_key().public_bytes_raw() + A.raw(s.e.public_key())
    def sign(s, msg): return ML_DSA_65.sign(s.msk, msg, ctx=A.SIG_CTX, deterministic=True) + s.e.sign(A.SIG_CTX + msg)

for name in ('vector1_no_graph_pinned', 'vector2_graph_pinned'):
    x = V[name]; I = x['inputs']
    G = None if I['G'] is None else hx(I['G'])
    alice = RecordedIdentity(I['alice_mldsa65_seed'], I['alice_ed25519_seed'])
    bob = RecordedIdentity(I['bob_mldsa65_seed'], I['bob_ed25519_seed'])
    M = {m: {k: hx(v) for k, v in x[m].items()} for m in ('M1', 'M2', 'M3')}
    M1, M2, M3 = M['M1'], M['M2'], M['M3']
    check('%s: identity bundles match the seeds' % name, M1['idA'] == alice.pub() and M2['idB'] == bob.pub())
    check('%s: X-Wing public key matches the seed' % name, M1['xpk'] == A.xw_pub(hx(I['alice_xwing_seed'])))
    th1 = A._th1(M1, M2); th2 = A._th2(th1, M2['rB']); th3 = A._th3(th2, M2['sigB'], M2['macB'])
    fin = A.H(b'CCC/4 final', th3, M3['rA'], M3['sigA'], M3['macA'])
    ss = A.xw_decaps(M2['ct'], hx(I['alice_xwing_seed']))
    im = x['intermediate']
    check('%s: th1, th2, th3, fin' % name, [hx(im[k]) for k in ('th1', 'th2', 'th3', 'fin')] == [th1, th2, th3, fin])
    check('%s: X-Wing shared secret' % name, hx(im['ss_xwing']) == ss)
    check('%s: commitment opens' % name, M1['cA'] == A.H(b'CCC/4 commit', M3['rA']))
    check('%s: hybrid signatures verify' % name, A.hverify(M2['idB'], b'B' + th2, M2['sigB']) == (True, True)
          and A.hverify(M1['idA'], b'A' + th3, M3['sigA']) == (True, True))
    kB, kA = A._conf_keys(ss, th2, G)
    check('%s: confirmation keys and tags' % name, hx(im['kB']) == kB and hx(im['kA']) == kA
          and M2['macB'] == A.mac(kB, b'B' + th2) and M3['macA'] == A.mac(kA, b'A' + th3))
    S0 = A.hkdf(ss, fin, b'CCC/4 session secret')
    if G is None: S = S0
    else:
        g_mix, g_edges = A.graph_subkeys(G)
        S = A.hkdf(A.lp(S0, g_mix), fin, b'CCC/5 session secret (graph-secret mixed)')
        check('%s: g_conf, g_mix, g_edges' % name, hx(im['g_conf']) == A.graph_confirm_subkey(G)
              and hx(im['g_mix']) == g_mix and hx(im['g_edges']) == g_edges)
    o = x['outputs']
    check('%s: S0 and S' % name, hx(o['S0']) == S0 and hx(o['S']) == S)
    check('%s: k_path and k_walk' % name, hx(o['k_path']) == A.hkdf(S, fin, b'CCC/4 path') and hx(o['k_walk']) == A.hkdf(S, fin, b'CCC/4 walk'))
    check('%s: no k_conf or k_cue in the outputs' % name, 'k_conf' not in o and 'k_cue' not in o)
    sd = A.H(b'CCC/4 SAS', th3, M3['rA'])
    check('%s: spoken check' % name, hx(o['sas_digest']) == sd and o['sas'] == A.sas_chain(sd))
    if G is not None:
        check('%s: graph path' % name, o['graph_path'] == A.graph_path(A.hkdf(S, fin, b'CCC/4 walk'), g_edges))
    for who, bundle in (('alice', M1['idA']), ('bob', M2['idB'])):
        f = x['fingerprint128'][who]
        check('%s: %s 128-bit fingerprint' % (name, who), hx(f['digest']) == F.digest(bundle)
              and f['symbols'] == ''.join('%X' % s for s in F.symbols(bundle)))
    # 3. wire encodings
    for m, ser, de, n in (('M1', A.serialize_m1, A.deserialize_m1, 3264), ('M2', A.serialize_m2, A.deserialize_m2, 6573),
                          ('M3', A.serialize_m3, A.deserialize_m3, 3437)):
        w = hx(x['wire'][m])
        check('%s: wire %s is %d octets and equals serialize(%s)' % (name, m, n, m), len(w) == n and w == ser(M[m]))
        check('%s: wire %s decodes to the recorded fields' % (name, m), de(w) == M[m])
    check('%s: message sizes' % name, x['message_bytes'] == [3264, 6573, 3437])
    # 4. replay through the handshake: Alice rebuilds M1 from the recorded draws and processes the recorded M2;
    # Bob processes the recorded M1 and M3.
    saved = A.secrets.token_bytes
    draws = iter([hx(I['alice_xwing_seed']), M3['rA'], M1['nA']])
    A.secrets.token_bytes = lambda n: next(draws)
    try:
        a = A.Initiator(alice, bob.pub(), G); m1 = a.m1()
    finally:
        A.secrets.token_bytes = saved
    check('%s: replay M1' % name, m1 == M1)
    M3r = a.on_m2(A.deserialize_m2(hx(x['wire']['M2'])))
    check('%s: replay M3 from the recorded M2' % name, M3r == M3)
    check('%s: replay outputs (Alice)' % name, a.sess['S'].hex() == o['S'] and a.sess['sas'] == o['sas'])
    # Bob encapsulates with fresh randomness, so replay his encapsulation with the recorded ciphertext and secret
    bb = A.Responder(bob, alice.pub(), G)
    enc_saved = A.xw_encaps
    A.xw_encaps = lambda pk, eseed=None: (ss, M2['ct'])
    draws = iter([M2['nB'], M2['rB']]); A.secrets.token_bytes = lambda n: next(draws)
    try: M2b = bb.on_m1(A.deserialize_m1(hx(x['wire']['M1'])))
    finally: A.xw_encaps = enc_saved; A.secrets.token_bytes = saved
    check('%s: replay M2 (Bob)' % name, M2b == M2)
    okb = bb.on_m3(A.deserialize_m3(hx(x['wire']['M3'])))
    check('%s: Bob accepts the recorded M1 and M3, outputs match (Bob)' % name,
          okb is True and bb.sess['S'].hex() == o['S'] and bb.sess['sas'] == o['sas'])

print('%d/%d checks passed' % (N_OK, N_OK + len(FAIL)))
sys.exit(1 if FAIL else 0)
