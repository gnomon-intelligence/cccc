"""Conceptual Chain Cryptography (CCC) phase 3: an end-to-end protocol for two parties with NO pre-shared secret.

  1. Hybrid key agreement: ML-KEM-768 (FIPS 203, OpenSSL 3.5 via the 'cryptography' package) + X25519, combined with HKDF-SHA256 into S.
  2. The path: Alice's SI-generated walk (concept IDs) travels to Bob encrypted under a key derived from S   [mode "transmit"]
     or both derive a path from S over a frozen graph                                                         [mode "derive"].
  3. Spectral colour-distance chain (ccc_spectral.py) keyed by S and the path -> a 32-byte digest.
  4. Message key = HKDF( Argon2id(path || spectral digest, salt from S), salt = S ).  AES-256-GCM encrypts the payload.
  5. Layer B cover dialogue: the cue codebook is keyed from S (no pre-shared file).
Nothing here is formally analysed. Public keys are NOT authenticated by the protocol: authentication is the colour fingerprint compared by humans."""
import os, sys, json, hmac, hashlib, struct, secrets, time, csv
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidTag
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ccc_spectral as spec

ARGON = dict(time_cost=3, memory_cost=64 * 1024, parallelism=4, hash_len=32, type=Type.ID)
def hkdf(ikm, salt, info, n=32): return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)
def lp(*parts): return b''.join(struct.pack('>I', len(p)) + p for p in parts)   # length-prefixed concatenation (no ambiguity)
def raw(pub): return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

# ------------------------------------------------ 1. hybrid key agreement
class Responder:   # Bob
    def __init__(self):
        self.kem = mlkem.MLKEM768PrivateKey.generate(); self.x = x25519.X25519PrivateKey.generate()
    def msg1(self): return {'ek': self.kem.public_key().public_bytes_raw(), 'x': raw(self.x.public_key())}
    def finish(self, m1, m2):
        ss_pq = self.kem.decapsulate(m2['ct'])                                      # ML-KEM uses implicit rejection: a bad ciphertext gives a pseudo-random secret, not an error
        ss_x = self.x.exchange(x25519.X25519PublicKey.from_public_bytes(m2['x']))
        return combine(ss_pq, ss_x, m1, m2)

class Initiator:   # Alice
    def __init__(self): self.x = x25519.X25519PrivateKey.generate()
    def msg2(self, m1):
        pk = mlkem.MLKEM768PublicKey.from_public_bytes(m1['ek']); ss_pq, ct = pk.encapsulate()
        ss_x = self.x.exchange(x25519.X25519PublicKey.from_public_bytes(m1['x']))
        m2 = {'ct': ct, 'x': raw(self.x.public_key())}
        self.m1, self.m2, self.sec = m1, m2, combine(ss_pq, ss_x, m1, m2)
        return m2

def combine(ss_pq, ss_x, m1, m2):
    transcript = hashlib.sha256(lp(b'CCC/1 transcript', m1['ek'], m1['x'], m2['ct'], m2['x'])).digest()
    S = hkdf(lp(ss_pq, ss_x), transcript, b'CCC/1 hybrid session secret')            # both secrets feed HKDF: secure if EITHER KEM holds
    return {'S': S, 'transcript': transcript, 'k_path': hkdf(S, transcript, b'CCC/1 path transport'), 'k_conf': hkdf(S, transcript, b'CCC/1 key confirmation'),
            'k_cue': hkdf(S, transcript, b'CCC/1 cue codebook'), 'k_walk': hkdf(S, transcript, b'CCC/1 derived walk')}

def conf_tag(sess, role): return hmac.new(sess['k_conf'], role + sess['transcript'], hashlib.sha256).digest()

# ------------------------------------------------ 2. the path
def path_encoding(ids): return b'CCCP' + struct.pack('>BH', 1, len(ids) - 1) + b''.join(bytes.fromhex(i) for i in ids)
def send_path(sess, ids):
    n = secrets.token_bytes(12); return n + AESGCM(sess['k_path']).encrypt(n, path_encoding(ids), sess['transcript'])
def recv_path(sess, blob):
    pt = AESGCM(sess['k_path']).decrypt(blob[:12], blob[12:], sess['transcript'])
    cnt = struct.unpack('>H', pt[5:7])[0] + 1; return [pt[7 + 16 * i: 23 + 16 * i].hex() for i in range(cnt)]

def frozen_graph():
    """Frozen shared graph for the derive mode: a concept list (concept_id, canonical_name) and its relationship edges (from_id, to_id).
    Supply your own CSV files via CCCC_CONCEPTS_CSV and CCCC_RELATIONS_CSV; the files used in the paper are private and not included."""
    from grlib import cid
    names = {r['concept_id']: r['canonical_name'] for r in csv.DictReader(open(os.environ['CCCC_CONCEPTS_CSV'], encoding='utf-8'))}
    adj = {}
    for r in csv.DictReader(open(os.environ['CCCC_RELATIONS_CSV'], encoding='utf-8')):
        a, b = names.get(r['from_id']), names.get(r['to_id'])
        if a and b and cid(a) != cid(b):
            adj.setdefault(cid(a), set()).add(cid(b)); adj.setdefault(cid(b), set()).add(cid(a))
    labels = {cid(n): n for n in names.values()}
    return {k: sorted(v) for k, v in adj.items()}, labels

def derive_path(sess, adj, turns, max_tries=100000):
    """Deterministic self-avoiding walk of exactly 'turns' steps, every choice made by HMAC(k_walk, ...). Both parties get the same path.
    Restarts (counter in the HMAC input) when the walk dead-ends. Entropy of the result is at most that of S; it adds nothing to S."""
    starts = sorted(adj)
    for t in range(max_tries):
        h = lambda lab: int.from_bytes(hmac.new(sess['k_walk'], lp(struct.pack('>I', t), lab), hashlib.sha256).digest(), 'big')
        cur = starts[h(b'start') % len(starts)]; path = [cur]; seen = {cur}
        for i in range(turns):
            opts = [n for n in adj.get(cur, []) if n not in seen]
            if not opts: break
            cur = opts[h(b'step' + struct.pack('>H', i)) % len(opts)]; path.append(cur); seen.add(cur)
        if len(path) == turns + 1: return path, t
    return None, max_tries

# ------------------------------------------------ 3-4. key derivation and payload
def derive_key(sess, ids, use_spectral=True, S_override=None):
    S = S_override or sess['S']
    digest, dists, pts = spec.spectral_chain(S, ids) if use_spectral else (b'\x00' * 32, [], [])
    salt = hkdf(S, sess['transcript'], b'CCC/1 argon2 salt', 16)
    a2 = hash_secret_raw(path_encoding(ids) + digest, salt, **ARGON)
    return hkdf(a2, S, b'CCC/1 payload key AES-256-GCM'), digest, dists

def seal(sess, ids, payload, aad_extra=b''):
    K, digest, dists = derive_key(sess, ids); n = secrets.token_bytes(12)
    return n + AESGCM(K).encrypt(n, payload, sess['transcript'] + aad_extra)
def open_(sess, ids, blob, aad_extra=b'', **kw):
    K, _, _ = derive_key(sess, ids, **kw); return AESGCM(K).decrypt(blob[:12], blob[12:], sess['transcript'] + aad_extra)

# ------------------------------------------------ 5. layer B cover, keyed from S
def cue_codebook(sess, ids, pool):
    used, out = set(), []
    for c in ids:
        k = 0
        while True:
            j = int.from_bytes(hmac.new(sess['k_cue'], lp(b'cue', bytes.fromhex(c), struct.pack('>I', k)), hashlib.sha256).digest(), 'big') % len(pool)
            if j not in used: break
            k += 1
        used.add(j); out.append(pool[j])
    return out

STYLE_CUE = ('Each item is a private shared memory between Alpha and Beta, an in-joke or personal reference between two long-time collaborators. Each turn must evoke its assigned memory '
             'naturally, through its details, as old friends would. The memories are unrelated, so find natural conversational links between turns (for example "that reminds me"). '
             'Keep it sounding like a natural conversation between two AIs.')
def render_cover(items, label='p3 cover'):
    from grlib import ask, RENDER_MODEL
    n = len(items); lst = '\n'.join(f'Turn {i}: {t}' for i, t in enumerate(items))
    q = (f'Write a conversation between two AI researchers, Alpha and Beta, with exactly {n} turns numbered Turn 0 to Turn {n - 1}, alternating speakers (Alpha speaks on even turns). '
         f'Turn i is built around item i in this list:\n{lst}\n\n{STYLE_CUE}\nEach turn is 2-4 sentences. Format every turn as "[Turn i] Alpha: ..." or "[Turn i] Beta: ...". Output only the dialogue.')
    for _ in range(2):
        d = ask(q, model=RENDER_MODEL, max_tokens=40000, label=label)
        if d.count('[Turn ') == n: return d
    return d
