#!/usr/bin/env python3
"""Phase 4 validation of the primitives used by Conceptual Chain Cryptography (CCC) against official/known-answer vectors.
Sources: NIST ACVP-Server gen-val JSON (FIPS 203/204), C2SP Wycheproof testvectors_v1, RFC 7748 / 8032 / 5869 hard-coded KATs.

Phase 5.1 additions (the phase-4 suites are unchanged):
- ACVP vector files: usnistgov/ACVP-Server, tag v1.1.0.44 (commit c719d09ba78c58c8a2083f0967c23fafb2e088bc),
  gen-val/json-files/<name>/internalProjection.json, byte-identical to phase4/vectors/ (SHA-256 listed in VECTOR_SHA256 below).
- ML-DSA-65 HashML-DSA (preHash) vectors are now checked through verify_mu with mu computed per FIPS 204 Algorithm 5
  (M' = 1 || |ctx| || ctx || OID(PH) || PH(M)); the library does not expose HashML-DSA directly. CCCC itself signs with pure ML-DSA.
- The expected signatures of every ACVP ML-DSA-65 sigGen test are verified by the primary library.
- ML-DSA-65 keyGen and sigGen known-answer tests (deterministic and hedged, rnd taken from the vectors) are run on
  dilithium-py 1.5.1, an independent pure-Python FIPS 204 implementation, because the primary library cannot inject signing
  randomness or import expanded secret keys. See phase5/kat_crosscheck5.py for the differential tests that tie the primary
  library's signing and ML-KEM encapsulation to these validated reference implementations.
- The script exits with status 1 if any check fails."""
import json, os, hashlib, sys
from collections import Counter, defaultdict
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, x25519, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature, InvalidTag
H = bytes.fromhex
V = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'phase4', 'vectors')   # phase 5: reuse phase-4 vectors read-only
R = defaultdict(Counter)   # suite -> pass/fail/skip
notes = defaultdict(list)
def rec(suite, ok, why=None):
    R[suite]['pass' if ok is True else 'fail' if ok is False else 'skip'] += 1
    if ok is False and len(notes[suite]) < 5: notes[suite].append(why)
    if ok is None and why and why not in notes[suite+' (skips)']: notes[suite+' (skips)'].append(why)
def J(n): return json.load(open(os.path.join(V, n)))

# ---- minimal DER to import an *expanded* ML-KEM-768 decapsulation key (RFC 9935 / draft-ietf-lamps-kyber-certificates CHOICE expandedKey) ----
def der_len(n): return bytes([n]) if n < 128 else (b'\x81'+bytes([n]) if n < 256 else b'\x82'+n.to_bytes(2,'big'))
def tlv(t, v): return bytes([t]) + der_len(len(v)) + v
def oid(s):
    p=[int(x) for x in s.split('.')]; b=bytes([40*p[0]+p[1]])
    for x in p[2:]:
        e=[x & 0x7f]; x >>= 7
        while x: e.append(0x80 | (x & 0x7f)); x >>= 7
        b += bytes(reversed(e))
    return tlv(0x06, b)
def pkcs8_expanded(oid_s, expanded):
    return tlv(0x30, tlv(0x02, b'\x00') + tlv(0x30, oid(oid_s)) + tlv(0x04, tlv(0x04, expanded)))
def load_mlkem768_dk(dk):
    return serialization.load_der_private_key(pkcs8_expanded('2.16.840.1.101.3.4.4.2', dk), None)

# ---- ACVP ML-KEM ----
for g in J('ML-KEM-keyGen-FIPS203.json')['testGroups']:
    if g['parameterSet'] != 'ML-KEM-768': continue
    for t in g['tests']:
        k = mlkem.MLKEM768PrivateKey.from_seed_bytes(H(t['d'])+H(t['z']))
        rec('ACVP ML-KEM-768 keyGen (ek from seed d||z)', k.public_key().public_bytes_raw() == H(t['ek']), t['tcId'])
expanded_ok = None
for g in J('ML-KEM-encapDecap-FIPS203.json')['testGroups']:
    if g['parameterSet'] != 'ML-KEM-768': continue
    f = g['function']
    for t in g['tests']:
        if f == 'encapsulation':
            rec('ACVP ML-KEM-768 encapsulation', None, 'cryptography API cannot inject encapsulation randomness m (deterministic encaps not exposed)')
            # still check decapsulation of the vector ciphertext with expanded dk
            try:
                dk = load_mlkem768_dk(H(t['dk'])); expanded_ok = True
                rec('ACVP ML-KEM-768 decaps of encapsulation-AFT ciphertexts (expanded dk import)', dk.decapsulate(H(t['c'])) == H(t['k']), t['tcId'])
            except Exception as e:
                expanded_ok = False; rec('ACVP ML-KEM-768 decaps of encapsulation-AFT ciphertexts (expanded dk import)', None, 'expanded dk import failed: %s' % type(e).__name__)
        elif f == 'decapsulation':
            try:
                dk = load_mlkem768_dk(H(t['dk'])); got = dk.decapsulate(H(t['c']))
                rec('ACVP ML-KEM-768 decapsulation VAL', got == H(t['k']), t['tcId'])
            except Exception as e:
                rec('ACVP ML-KEM-768 decapsulation VAL', None, 'expanded dk import failed: %s' % type(e).__name__)
        elif f == 'encapsulationKeyCheck':
            try: mlkem.MLKEM768PublicKey.from_public_bytes(H(t['ek'])); ok = True
            except Exception: ok = False
            rec('ACVP ML-KEM-768 encapsulationKeyCheck (modulus check on import)', ok == t['testPassed'], (t['tcId'], t.get('reason')))
        elif f == 'decapsulationKeyCheck':
            if not expanded_ok:
                rec('ACVP ML-KEM-768 decapsulationKeyCheck', None, 'cryptography imports ML-KEM private keys only in 64-byte seed form; expanded dk import unsupported'); continue
            try: load_mlkem768_dk(H(t['dk'])); ok = True
            except Exception: ok = False
            rec('ACVP ML-KEM-768 decapsulationKeyCheck', ok == t['testPassed'], (t['tcId'], t.get('reason')))

# ---- kyber-py (interop cross-check implementation used in phase 3) on the same ACVP vectors ----
try:
    from kyber_py.ml_kem import ML_KEM_768 as KP
    for g in J('ML-KEM-keyGen-FIPS203.json')['testGroups']:
        if g['parameterSet'] != 'ML-KEM-768': continue
        for t in g['tests']:
            ek, dk = KP._keygen_internal(H(t['d']), H(t['z']))
            rec('ACVP ML-KEM-768 keyGen [kyber-py]', ek == H(t['ek']) and dk == H(t['dk']), t['tcId'])
    for g in J('ML-KEM-encapDecap-FIPS203.json')['testGroups']:
        if g['parameterSet'] != 'ML-KEM-768': continue
        for t in g['tests']:
            if g['function'] == 'encapsulation':
                K, c = KP._encaps_internal(H(t['ek']), H(t['m']))
                rec('ACVP ML-KEM-768 encapsulation [kyber-py]', K == H(t['k']) and c == H(t['c']), t['tcId'])
            elif g['function'] == 'decapsulation':
                # ACVP VAL k is the expected output, incl. the implicit-rejection key for modified ciphertexts (testPassed=False only flags the modification)
                rec('ACVP ML-KEM-768 decapsulation incl. implicit rejection [kyber-py]', KP.decaps(H(t['dk']), H(t['c'])) == H(t['k']), (t['tcId'], t['reason']))
except Exception as e:
    notes['kyber-py'].append('error %r' % e)

# ---- ACVP ML-DSA-65 ----
for g in J('ML-DSA-keyGen-FIPS204.json')['testGroups']:
    if g['parameterSet'] != 'ML-DSA-65': continue
    for t in g['tests']:
        k = mldsa.MLDSA65PrivateKey.from_seed_bytes(H(t['seed']))
        rec('ACVP ML-DSA-65 keyGen (pk from seed)', k.public_key().public_bytes_raw() == H(t['pk']), t['tcId'])
def shake(b, n): return hashlib.shake_256(b).digest(n)
# FIPS 204 Algorithm 4/5: HashML-DSA pre-hash OIDs (2.16.840.1.101.3.4.2.x) and digest functions
PH = {'SHA2-224': (4, lambda m: hashlib.sha224(m).digest()), 'SHA2-256': (1, lambda m: hashlib.sha256(m).digest()),
      'SHA2-384': (2, lambda m: hashlib.sha384(m).digest()), 'SHA2-512': (3, lambda m: hashlib.sha512(m).digest()),
      'SHA2-512/224': (5, lambda m: hashlib.new('sha512_224', m).digest()), 'SHA2-512/256': (6, lambda m: hashlib.new('sha512_256', m).digest()),
      'SHA3-224': (7, lambda m: hashlib.sha3_224(m).digest()), 'SHA3-256': (8, lambda m: hashlib.sha3_256(m).digest()),
      'SHA3-384': (9, lambda m: hashlib.sha3_384(m).digest()), 'SHA3-512': (10, lambda m: hashlib.sha3_512(m).digest()),
      'SHAKE-128': (11, lambda m: hashlib.shake_128(m).digest(32)), 'SHAKE-256': (12, lambda m: hashlib.shake_256(m).digest(64))}
def m_prime(t, ph):
    """FIPS 204 message representative M' for the external interface (pure: Algorithm 2; preHash: Algorithm 4)."""
    ctx = H(t.get('context') or '')
    if ph == 'pure': return b'\x00' + bytes([len(ctx)]) + ctx + H(t['message'])
    n, f = PH[t['hashAlg']]
    return b'\x01' + bytes([len(ctx)]) + ctx + bytes.fromhex('06096086480165030402') + bytes([n]) + f(H(t['message']))
def mu_of(pk, t, iface, ph, xmu):
    if xmu: return H(t['mu'])
    return shake(shake(pk, 64) + (H(t['message']) if iface == 'internal' else m_prime(t, ph)), 64)
for g in J('ML-DSA-sigVer-FIPS204.json')['testGroups']:
    if g['parameterSet'] != 'ML-DSA-65': continue
    iface, ph, xmu = g['signatureInterface'], g['preHash'], g.get('externalMu')
    for t in g['tests']:
        pk = mldsa.MLDSA65PublicKey.from_public_bytes(H(t['pk'])); sig = H(t['signature'])
        if iface == 'external' and ph == 'pure':
            suite = 'ACVP ML-DSA-65 sigVer external/pure (with context)'
            try: pk.verify(sig, H(t['message']), H(t['context']) if t.get('context') else None); ok = True
            except (InvalidSignature, ValueError): ok = False
        elif iface == 'external' and ph == 'preHash':
            suite = 'ACVP ML-DSA-65 sigVer external/preHash (HashML-DSA) via verify_mu'
            try: pk.verify_mu(sig, mu_of(H(t['pk']), t, iface, ph, xmu)); ok = True
            except (InvalidSignature, ValueError): ok = False
        else:
            suite = 'ACVP ML-DSA-65 sigVer internal (externalMu=%s) via verify_mu' % xmu
            mu = H(t['mu']) if xmu else shake(shake(H(t['pk']), 64) + H(t['message']), 64)
            try: pk.verify_mu(sig, mu); ok = True
            except (InvalidSignature, ValueError): ok = False
        rec(suite, ok == t['testPassed'], (t['tcId'], t.get('reason')))
for g in J('ML-DSA-sigGen-FIPS204.json')['testGroups']:
    if g['parameterSet'] != 'ML-DSA-65': continue
    iface, ph, xmu = g['signatureInterface'], g['preHash'], g.get('externalMu')
    for t in g['tests']:
        rec('ACVP ML-DSA-65 sigGen', None, 'signing randomness rnd cannot be injected and expanded sk import not used; sigGen KATs not checkable via this API')
        # the expected signature must verify under the vector's public key (primary library)
        pk = mldsa.MLDSA65PublicKey.from_public_bytes(H(t['pk'])); sig = H(t['signature'])
        try:
            if iface == 'external' and ph == 'pure': pk.verify(sig, H(t['message']), H(t['context']) if t.get('context') else None)
            else: pk.verify_mu(sig, mu_of(H(t['pk']), t, iface, ph, xmu))
            ok = True
        except (InvalidSignature, ValueError): ok = False
        rec('ACVP ML-DSA-65 sigGen expected signatures verify (primary)', ok, t['tcId'])

# ---- dilithium-py 1.5.1 (independent FIPS 204 implementation): ML-DSA-65 keyGen and sigGen known-answer tests ----
try:
    from dilithium_py.ml_dsa import ML_DSA_65 as DP
    for g in J('ML-DSA-keyGen-FIPS204.json')['testGroups']:
        if g['parameterSet'] != 'ML-DSA-65': continue
        for t in g['tests']:
            pk_, sk_ = DP._keygen_internal(H(t['seed']))
            rec('ACVP ML-DSA-65 keyGen pk and sk [dilithium-py]', pk_ == H(t['pk']) and sk_ == H(t['sk']), t['tcId'])
    for g in J('ML-DSA-sigGen-FIPS204.json')['testGroups']:
        if g['parameterSet'] != 'ML-DSA-65': continue
        iface, ph, xmu = g['signatureInterface'], g['preHash'], g.get('externalMu')
        for t in g['tests']:
            rnd = bytes(32) if g['deterministic'] else H(t['rnd'])
            if xmu: sig = DP._sign_internal(H(t['sk']), H(t['mu']), rnd, external_mu=True)
            elif iface == 'internal': sig = DP._sign_internal(H(t['sk']), H(t['message']), rnd)
            else: sig = DP._sign_internal(H(t['sk']), m_prime(t, ph), rnd)
            rec('ACVP ML-DSA-65 sigGen %s, %s [dilithium-py]' % ('deterministic' if g['deterministic'] else 'hedged', ph if iface == 'external' else 'internal' + (' externalMu' if xmu else '')),
                sig == H(t['signature']), t['tcId'])
except ImportError as e:
    notes['dilithium-py'].append('not installed: %r' % e)

# ---- Wycheproof ----
def wp_ok(res, ok):
    if res == 'acceptable': return True   # either outcome allowed
    return ok == (res == 'valid')
for g in J('wp_mlkem_768_test.json')['testGroups']:
    for t in g['tests']:
        suite = 'Wycheproof ML-KEM-768 [%s]' % g['type']
        try:
            if 'seed' in t:
                k = mlkem.MLKEM768PrivateKey.from_seed_bytes(H(t['seed']))
                okp = k.public_key().public_bytes_raw() == H(t['ek']) if 'ek' in t else True
                K = k.decapsulate(H(t['c'])) if 'c' in t else None
                ok = okp and (K == H(t['K']) if 'K' in t else True)
            elif 'dk' in t:
                ok = load_mlkem768_dk(H(t['dk'])).decapsulate(H(t['c'])) == H(t['K'])
            elif 'ek' in t:
                pk = mlkem.MLKEM768PublicKey.from_public_bytes(H(t['ek'])); ok = True
                if 'c' in t: rec(suite, None, 'encaps KAT needs injected randomness'); continue
            else:
                rec(suite, None, 'unhandled fields %s' % sorted(t)); continue
        except Exception as e:
            ok = False
        rec(suite, wp_ok(t['result'], ok), (t['tcId'], t.get('comment'), t['result']))
for g in J('wp_mldsa_65_verify_test.json')['testGroups']:
    try: pk = mldsa.MLDSA65PublicKey.from_public_bytes(H(g['publicKey']))
    except Exception:
        for t in g['tests']: rec('Wycheproof ML-DSA-65 verify', wp_ok(t['result'], False), (t['tcId'], 'bad pk'))
        continue
    for t in g['tests']:
        try: pk.verify(H(t['sig']), H(t['msg']), H(t['ctx']) if t.get('ctx') else None); ok = True
        except (InvalidSignature, ValueError): ok = False
        rec('Wycheproof ML-DSA-65 verify', wp_ok(t['result'], ok), (t['tcId'], t.get('comment'), t['result']))
for g in J('wp_x25519_test.json')['testGroups']:
    for t in g['tests']:
        try:
            s = x25519.X25519PrivateKey.from_private_bytes(H(t['private'])).exchange(x25519.X25519PublicKey.from_public_bytes(H(t['public'])))
            ok = s == H(t['shared'])
        except Exception: ok = False
        rec('Wycheproof X25519', wp_ok(t['result'], ok), (t['tcId'], t.get('comment'), t['result']))
for g in J('wp_ed25519_test.json')['testGroups']:
    pk = ed25519.Ed25519PublicKey.from_public_bytes(H(g['publicKey']['pk'] if isinstance(g['publicKey'], dict) else g['publicKey']))
    for t in g['tests']:
        try: pk.verify(H(t['sig']), H(t['msg'])); ok = True
        except (InvalidSignature, ValueError): ok = False
        rec('Wycheproof Ed25519 verify', wp_ok(t['result'], ok), (t['tcId'], t.get('comment'), t['result']))
for g in J('wp_aes_gcm_test.json')['testGroups']:
    if g['keySize'] != 256: continue   # CCC uses AES-256-GCM
    for t in g['tests']:
        if g['tagSize'] != 128 or not (8 <= len(H(t['iv'])) <= 128):
            rec('Wycheproof AES-256-GCM', None, 'tag<128 bits, or IV outside 8..128 bytes (e.g. tcId 276, 257-byte IV): rejected by the AESGCM API by design; CCC uses 12-byte IVs'); continue
        try:
            pt = AESGCM(H(t['key'])).decrypt(H(t['iv']), H(t['ct'])+H(t['tag']), H(t['aad']))
            ok = pt == H(t['msg'])
            if ok:
                ok = AESGCM(H(t['key'])).encrypt(H(t['iv']), H(t['msg']), H(t['aad'])) == H(t['ct'])+H(t['tag'])
        except (InvalidTag, ValueError): ok = False
        rec('Wycheproof AES-256-GCM', wp_ok(t['result'], ok), (t['tcId'], t.get('comment'), t['result']))
for g in J('wp_hkdf_sha256_test.json')['testGroups']:
    for t in g['tests']:
        try:
            okm = HKDF(hashes.SHA256(), t['size'], H(t['salt']) or None, H(t['info'])).derive(H(t['ikm'])); ok = okm == H(t['okm'])
        except Exception: ok = False
        rec('Wycheproof HKDF-SHA256', wp_ok(t['result'], ok), (t['tcId'], t.get('comment'), t['result']))

# ---- RFC KATs (hard-coded) ----
a = x25519.X25519PrivateKey.from_private_bytes(H('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'))
b = x25519.X25519PrivateKey.from_private_bytes(H('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'))
rec('RFC 7748 s6.1 X25519', a.public_key().public_bytes_raw() == H('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
    and b.public_key().public_bytes_raw() == H('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
    and a.exchange(b.public_key()) == H('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'), 'rfc7748')
e = ed25519.Ed25519PrivateKey.from_private_bytes(H('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'))
rec('RFC 8032 s7.1 Ed25519 TEST 1', e.public_key().public_bytes_raw() == H('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    and e.sign(b'') == H('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'), 'rfc8032')
rec('RFC 5869 A.1 HKDF-SHA256', HKDF(hashes.SHA256(), 42, H('000102030405060708090a0b0c'), H('f0f1f2f3f4f5f6f7f8f9')).derive(b'\x0b'*22)
    == H('3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'), 'rfc5869')

out = {s: dict(c) for s, c in R.items()}
import cryptography, platform
try: from cryptography.hazmat.backends.openssl import backend as _b; _ossl = _b.openssl_version_text()
except Exception: _ossl = 'unknown'
VECTOR_SHA256 = {n: hashlib.sha256(open(os.path.join(V, n), 'rb').read()).hexdigest() for n in sorted(os.listdir(V)) if n.endswith('.json')}
env = {'python': platform.python_version(), 'cryptography': cryptography.__version__, 'openssl': _ossl,
       'acvp_source': 'usnistgov/ACVP-Server tag v1.1.0.44 (c719d09ba78c58c8a2083f0967c23fafb2e088bc), gen-val/json-files/*/internalProjection.json',
       'vector_sha256': VECTOR_SHA256}
for mod in ('kyber_py', 'dilithium_py'):
    try:
        from importlib.metadata import version; env[mod] = version(mod.replace('_', '-'))
    except Exception: env[mod] = 'not installed'
json.dump({'environment': env, 'results': out, 'notes': notes}, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'results', 'validation5.json'), 'w'), indent=1, default=str)
tp = sum(c['pass'] for c in R.values()); tf = sum(c['fail'] for c in R.values()); ts = sum(c['skip'] for c in R.values())
for s, c in R.items(): print('%-75s pass=%-4d fail=%-3d skip=%d' % (s, c['pass'], c['fail'], c['skip']))
print('TOTAL pass=%d fail=%d skip=%d' % (tp, tf, ts))
for k, v in notes.items(): print('NOTE', k, v[:3])
sys.exit(1 if tf or notes.get('dilithium-py') or notes.get('kyber-py') else 0)
