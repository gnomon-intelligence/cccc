#!/usr/bin/env python3
"""Generate the deterministic CCCC (CCC/5.1) handshake example vectors in cccc-handshake-vectors.json
by running phase5/ccc_ake5.py with fixed inputs. Development tool; the test phase5/test_vectors5.py checks the vectors.

Only the randomness sources are replaced: secrets.token_bytes draws from a fixed SHA-256 counter stream,
identity keys come from fixed seeds, and ML-DSA-65 signing uses dilithium-py's deterministic mode (the
cryptography library signs in hedged mode). Encapsulation uses the library's own randomness, so the recorded
ciphertext is an input to the vector, not a derived value. Every derived value is recomputed by the reference
functions and cross-checked before it is written. Usage: python phase5/vectors/gen_handshake_vectors.py
"""
import sys, os, json, hashlib
HERE = os.path.dirname(os.path.abspath(__file__)); P5 = os.path.dirname(HERE); REPO = os.path.dirname(P5)
if len(sys.argv) > 1: REPO = os.path.abspath(sys.argv[1])   # repository root, when this script is run from a copy elsewhere
P5 = os.path.join(REPO, 'phase5')
sys.path.insert(0, P5)
import ccc_ake5 as A
import ccc_fp5 as F
from dilithium_py.ml_dsa import ML_DSA_65
from cryptography.hazmat.primitives.asymmetric import mldsa, ed25519

ctr = [0]
def drbg(n):
    out = b''
    while len(out) < n:
        out += hashlib.sha256(b'CCCC test DRBG' + ctr[0].to_bytes(4, 'big')).digest(); ctr[0] += 1
    return out[:n]
A.secrets.token_bytes = drbg
_encaps = A.xw_encaps
# fixed encapsulation randomness so the vectors can be reproduced byte for byte
A.xw_encaps = lambda pk, eseed=None: _encaps(pk, hashlib.shake_256(b'CCCC test X-Wing eseed').digest(64))

class DetIdentity:
    def __init__(s, name):
        s.name = name
        s.mseed = hashlib.sha256(b'CCCC test ML-DSA seed ' + name.encode()).digest()
        s.eseed = hashlib.sha256(b'CCCC test Ed25519 seed ' + name.encode()).digest()
        s.m = mldsa.MLDSA65PrivateKey.from_seed_bytes(s.mseed)
        s.e = ed25519.Ed25519PrivateKey.from_private_bytes(s.eseed)
        s.msk = ML_DSA_65.key_derive(s.mseed)[1]
    def pub(s): return s.m.public_key().public_bytes_raw() + A.raw(s.e.public_key())
    def sign(s, msg): return ML_DSA_65.sign(s.msk, msg, ctx=A.SIG_CTX, deterministic=True) + s.e.sign(A.SIG_CTX + msg)

def hx(b): return b.hex()
def fp(bundle): return {'digest': hx(F.digest(bundle)), 'symbols': ''.join('%X' % s for s in F.symbols(bundle))}

def run(alice, bob, G):
    a = A.Initiator(alice, bob.pub(), G); b = A.Responder(bob, alice.pub(), G)
    M1 = a.m1(); seed = a.seed
    M2 = b.on_m1(M1); M3 = a.on_m2(M2); assert b.on_m3(M3) is True
    sa, sb = a.sess, b.sess
    assert sa['S'] == sb['S'] and sa['sas'] == sb['sas']
    th1 = A._th1(M1, M2); th2 = A._th2(th1, M2['rB']); th3 = A._th3(th2, M2['sigB'], M2['macB'])
    fin = A.H(b'CCC/4 final', th3, M3['rA'], M3['sigA'], M3['macA'])
    ss = A.xw_decaps(M2['ct'], seed)
    assert ss == b.ss
    kB, kA = A._conf_keys(ss, th2, G)
    assert M2['macB'] == A.mac(kB, b'B' + th2) and M3['macA'] == A.mac(kA, b'A' + th3)
    assert M1['cA'] == A.H(b'CCC/4 commit', M3['rA'])
    assert A.hverify(M2['idB'], b'B' + th2, M2['sigB']) == (True, True)
    assert A.hverify(M1['idA'], b'A' + th3, M3['sigA']) == (True, True)
    S0 = A.hkdf(ss, fin, b'CCC/4 session secret')
    assert S0 == sa['S0'] and fin == sa['transcript']
    out = {
      'inputs': {
        'alice_mldsa65_seed': hx(alice.mseed), 'alice_ed25519_seed': hx(alice.eseed),
        'bob_mldsa65_seed': hx(bob.mseed), 'bob_ed25519_seed': hx(bob.eseed),
        'alice_xwing_seed': hx(seed), 'G': None if G is None else hx(G)},
      'M1': {k: hx(v) for k, v in M1.items()},
      'M2': {k: hx(v) for k, v in M2.items()},
      'M3': {k: hx(v) for k, v in M3.items()},
      'wire': {'M1': hx(A.serialize_m1(M1)), 'M2': hx(A.serialize_m2(M2)), 'M3': hx(A.serialize_m3(M3))},
      'message_bytes': [sum(map(len, m.values())) for m in (M1, M2, M3)],
      'intermediate': {'th1': hx(th1), 'th2': hx(th2), 'th3': hx(th3), 'fin': hx(fin),
                       'ss_xwing': hx(ss), 'kB': hx(kB), 'kA': hx(kA)},
      'outputs': {'S0': hx(S0), 'S': hx(sa['S']),
                  'sas_digest': hx(A.H(b'CCC/4 SAS', th3, M3['rA'])), 'sas': sa['sas']},
      'fingerprint128': {'alice': fp(alice.pub()), 'bob': fp(bob.pub())},
    }
    for k in ('path', 'walk'):
        out['outputs']['k_' + k] = hx(sa['k_' + k])
    if G is not None:
        gm, ge = A.graph_subkeys(G)
        out['intermediate'].update({'g_conf': hx(A.graph_confirm_subkey(G)), 'g_mix': hx(gm), 'g_edges': hx(ge)})
        assert sa['graph_path'] == sb['graph_path']
        out['outputs']['graph_path'] = sa['graph_path']
    return out

if __name__ == '__main__':
    alice, bob = DetIdentity('alice'), DetIdentity('bob')
    G = hashlib.sha256(b'CCCC test graph secret').digest()
    V = {
     'about': 'Deterministic example handshakes produced by gen_handshake_vectors.py from phase5/ccc_ake5.py. Test keys only.',
     'wire_encoding': 'wire.M1, wire.M2 and wire.M3 are the messages encoded by serialize_m1/2/3: fields concatenated in canonical order.',
     'sas_list': {'file': 'data/cccc_concepts_1024.txt', 'entries': len(A.SAS_WORDS),
                  'sha256': hashlib.sha256(open(os.path.join(REPO, 'data', 'cccc_concepts_1024.txt'), 'rb').read()).hexdigest()},
     'vector1_no_graph_pinned': run(alice, bob, None),
    }
    ctr[0] = 0
    V['vector2_graph_pinned'] = run(alice, bob, G)
    json.dump(V, open(os.path.join(HERE, 'cccc-handshake-vectors.json'), 'w'), indent=1)
    print('written', os.path.join(HERE, 'cccc-handshake-vectors.json'))
