#!/usr/bin/env python3
"""CCCC phase 5.1: differential known-answer cross-checks that tie the primary library's ML-KEM-768 encapsulation and
ML-DSA-65 signing to independent implementations that pass the official NIST ACVP vectors (see validate5.py).

Why: the primary library (Python cryptography on OpenSSL) cannot inject ML-KEM encapsulation randomness or ML-DSA signing
randomness and cannot import expanded keys, so the ACVP encapsulation and sigGen vectors cannot be replayed on it directly.
These checks are therefore NOT official known-answer tests of the primary library; they show bit-exact agreement with
reference implementations that do pass those vectors (kyber-py 1.2.0, dilithium-py 1.5.1), on the official ACVP keys.

Keys and encapsulation seeds: NIST ACVP-Server tag v1.1.0.44 (commit c719d09ba78c58c8a2083f0967c23fafb2e088bc): the ML-KEM
key-generation and encapsulation vector files for FIPS 203 and the ML-DSA key-generation file for FIPS 204 (phase4/vectors/).
Exits with status 1 if any check fails."""
import json, os, sys, secrets, platform
from collections import Counter
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
from kyber_py.ml_kem import ML_KEM_768 as KP
from dilithium_py.ml_dsa import ML_DSA_65 as DP
H = bytes.fromhex
HERE = os.path.dirname(os.path.abspath(__file__)); V = os.path.join(os.path.dirname(HERE), 'phase4', 'vectors')
def J(n): return json.load(open(os.path.join(V, n)))
R = Counter(); FAIL = []
def rec(suite, ok, why=None):
    R[(suite, 'pass' if ok else 'fail')] += 1
    if not ok and len(FAIL) < 20: FAIL.append((suite, why))
kem_keys = [t for g in J('ML-KEM-keyGen-FIPS203.json')['testGroups'] if g['parameterSet'] == 'ML-KEM-768' for t in g['tests']]
kem_m = [t['m'] for g in J('ML-KEM-encapDecap-FIPS203.json')['testGroups'] if g['parameterSet'] == 'ML-KEM-768' and g['function'] == 'encapsulation' for t in g['tests']]
dsa_keys = [t for g in J('ML-DSA-keyGen-FIPS204.json')['testGroups'] if g['parameterSet'] == 'ML-DSA-65' for t in g['tests']]

# ---- ML-KEM-768 ----
for i, t in enumerate(kem_keys):
    sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(H(t['d']) + H(t['z'])); ek, dk = H(t['ek']), H(t['dk'])
    # kyber-py deterministic encapsulation with an ACVP m -> primary library decapsulates to the same key
    K, c = KP._encaps_internal(ek, H(kem_m[i % len(kem_m)]))
    rec('ML-KEM-768: reference encapsulation (ACVP key, ACVP m) -> primary decapsulation agrees', sk.decapsulate(c) == K, t['tcId'])
    # implicit rejection: a modified ciphertext gives the same rejection key in both implementations
    c2 = bytearray(c); c2[secrets.randbelow(len(c2))] ^= 1 << secrets.randbelow(8); c2 = bytes(c2)
    rec('ML-KEM-768: modified ciphertext -> identical implicit-rejection key (primary vs reference)', sk.decapsulate(c2) == KP.decaps(dk, c2), t['tcId'])
    # primary (randomized) encapsulation to the ACVP key -> reference decapsulation with the ACVP dk agrees
    for _ in range(4):
        Kp, cp = mlkem.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
        rec('ML-KEM-768: primary encapsulation -> reference decapsulation (ACVP dk) agrees', KP.decaps(dk, cp) == Kp, t['tcId'])

# ---- ML-DSA-65 ----
SIG_CTX = b'CCC/4 hybrid-sig'   # the context string CCCC uses (phase5/ccc_ake5.py)
for t in dsa_keys:
    sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(H(t['seed'])); pk = H(t['pk'])
    for j in range(4):
        msg = secrets.token_bytes(secrets.randbelow(200) + 1); ctx = SIG_CTX if j == 0 else secrets.token_bytes(secrets.randbelow(256))
        sig = sk.sign(msg, ctx)
        rec('ML-DSA-65: primary signature (ACVP key, hedged) verifies in the reference', DP.verify(pk, msg, sig, ctx), t['tcId'])
        bad = bytearray(sig); bad[secrets.randbelow(len(bad))] ^= 1 << secrets.randbelow(8)
        rec('ML-DSA-65: primary signature with one bit flipped is rejected by the reference', not DP.verify(pk, msg, bytes(bad), ctx), t['tcId'])
    # and the reverse: reference deterministic signature verifies in the primary library
    msg = secrets.token_bytes(64); _, dsk = DP._keygen_internal(H(t['seed']))
    s2 = DP.sign(dsk, msg, SIG_CTX, deterministic=True)
    try: mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(s2, msg, SIG_CTX); ok = True
    except Exception: ok = False
    rec('ML-DSA-65: reference signature verifies in the primary library', ok, t['tcId'])

suites = {}
for (s, k), n in R.items(): suites.setdefault(s, {'pass': 0, 'fail': 0})[k] += n
import cryptography
try: from cryptography.hazmat.backends.openssl import backend as _b; ossl = _b.openssl_version_text()
except Exception: ossl = 'unknown'
from importlib.metadata import version
out = {'environment': {'python': platform.python_version(), 'cryptography': cryptography.__version__, 'openssl': ossl,
                       'kyber_py': version('kyber-py'), 'dilithium_py': version('dilithium-py')},
       'note': 'differential cross-checks, not official known-answer tests of the primary library', 'suites': suites, 'failures': FAIL}
json.dump(out, open(os.path.join(HERE, 'results', 'kat_crosscheck5.json'), 'w'), indent=1, default=str)
for s, c in suites.items(): print('%-95s pass=%-4d fail=%d' % (s, c['pass'], c['fail']))
tp = sum(c['pass'] for c in suites.values()); tf = sum(c['fail'] for c in suites.values())
print('TOTAL pass=%d fail=%d' % (tp, tf))
sys.exit(1 if tf else 0)
