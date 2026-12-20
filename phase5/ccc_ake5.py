"""Chromo-Conceptual Chain Cryptography (CCCC) phase 5 (copy of phase4/ccc_ake.py; _finish changed, new derivations labelled CCC/5; CCC/5.1 adds the graph-keyed key confirmation in _conf_keys and a fixed-work graph_neighbors): authenticated hybrid key exchange.
- KEM: X-Wing (draft-connolly-cfrg-xwing-kem): ML-KEM-768 + X25519, SHA3-256 combiner over ss_M||ss_X||ct_X||pk_X||label,
  seed-expanded key generation exactly as in the draft (checked against the draft's test vectors in run_phase4.py).
  Used here as an *ephemeral* KEM (fresh X-Wing key pair per handshake).
- Authentication: hybrid ML-DSA-65 (FIPS 204, context string) AND Ed25519 signatures over the running transcript hash (SIGMA-style
  sign-and-MAC), plus explicit key confirmation MACs. Both signatures must verify (AND-combiner): forging needs breaking both schemes.
- SAS: a hash commitment to the initiator's nonce rA in message 1 (Vaudenay-style SAS-MCA ordering) so a MITM must fix its values
  before learning rA; the short authentication string is a chain of concept words derived from the final transcript.
- Optional second factor: a per-pair secret concept graph (enrolled from a 256-bit secret kept in a mode-600 file, never printed).
- CCC/5.1 (graph-keyed key confirmation): when a pair has the graph secret G enrolled, the two existing key-confirmation MACs
  (macB in message 2, macA in message 3) are keyed from the X-Wing shared secret AND a subkey of G, so a relay or
  man-in-the-middle who lacks G is rejected inside the handshake (Alice at message 2, Bob at message 3). No new message or field.
  Without G, every derivation is byte-for-byte the CCC/5 one (CCC/4 confirmation labels)."""
import os, re, sys, hmac, hashlib, secrets, struct, csv, math
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); sys.path.insert(0, ROOT)

def lp(*parts): return b''.join(struct.pack('>I', len(p)) + p for p in parts)
def H(*parts): return hashlib.sha3_256(lp(*parts)).digest()
def hkdf(ikm, salt, info, n=32): return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)
def mac(k, m): return hmac.new(k, m, hashlib.sha256).digest()
def raw(pub): return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
class Reject(Exception): pass

# ------------------------------------------------------------------ X-Wing
XW_LABEL = bytes.fromhex('5c2e2f2f5e5c')
def xw_expand(seed):
    e = hashlib.shake_256(seed).digest(96)
    skM = mlkem.MLKEM768PrivateKey.from_seed_bytes(e[:64]); skX = x25519.X25519PrivateKey.from_private_bytes(e[64:96])
    return skM, skX, skM.public_key().public_bytes_raw(), raw(skX.public_key())
def xw_pub(seed): _, _, pkM, pkX = xw_expand(seed); return pkM + pkX
def xw_keygen(): s = secrets.token_bytes(32); return s, xw_pub(s)
def xw_combiner(ssM, ssX, ctX, pkX): return hashlib.sha3_256(ssM + ssX + ctX + pkX + XW_LABEL).digest()
def xw_encaps(pk, eseed=None):
    if len(pk) != 1216: raise Reject('bad X-Wing public key length')
    pkM, pkX = pk[:1184], pk[1184:]
    if eseed is None:
        ssM, ctM = mlkem.MLKEM768PublicKey.from_public_bytes(pkM).encapsulate(); ek = x25519.X25519PrivateKey.generate()
    else:   # deterministic path, only for known-answer tests (kyber-py exposes Encaps_internal; the OpenSSL API does not)
        from kyber_py.ml_kem import ML_KEM_768
        ssM, ctM = ML_KEM_768._encaps_internal(pkM, eseed[:32]); ek = x25519.X25519PrivateKey.from_private_bytes(eseed[32:64])
    ctX = raw(ek.public_key()); ssX = ek.exchange(x25519.X25519PublicKey.from_public_bytes(pkX))
    return xw_combiner(ssM, ssX, ctX, pkX), ctM + ctX
def xw_decaps(ct, seed):
    if len(ct) != 1120: raise Reject('bad X-Wing ciphertext length')
    skM, skX, pkM, pkX = xw_expand(seed)
    return xw_combiner(skM.decapsulate(ct[:1088]), skX.exchange(x25519.X25519PublicKey.from_public_bytes(ct[1088:])), ct[1088:], pkX)

# ------------------------------------------------------------------ hybrid identity signatures
SIG_CTX = b'CCC/4 hybrid-sig'
LEN_M_PK, LEN_E_PK, LEN_M_SIG = 1952, 32, 3309
class Identity:
    def __init__(self, name):
        self.name = name; self.m = mldsa.MLDSA65PrivateKey.generate(); self.e = ed25519.Ed25519PrivateKey.generate()
    def pub(self): return self.m.public_key().public_bytes_raw() + raw(self.e.public_key())
    def sign(self, msg): return self.m.sign(msg, SIG_CTX) + self.e.sign(SIG_CTX + msg)
class Forged:   # attacker identity object: claims a public key, signs with whatever key halves it holds (stolen or its own)
    def __init__(self, pub, m_key, e_key): self.pub_ = pub; self.m = m_key; self.e = e_key; self.name = 'forged'
    def pub(self): return self.pub_
    def sign(self, msg): return self.m.sign(msg, SIG_CTX) + self.e.sign(SIG_CTX + msg)
def hverify(pub, msg, sig):
    """Returns (ml_dsa_ok, ed25519_ok). Accept only if both are True."""
    if len(pub) != LEN_M_PK + LEN_E_PK or len(sig) != LEN_M_SIG + 64: return False, False
    try: mldsa.MLDSA65PublicKey.from_public_bytes(pub[:LEN_M_PK]).verify(sig[:LEN_M_SIG], msg, SIG_CTX); okm = True
    except (InvalidSignature, ValueError): okm = False
    try: ed25519.Ed25519PublicKey.from_public_bytes(pub[LEN_M_PK:]).verify(sig[LEN_M_SIG:], SIG_CTX + msg); oke = True
    except (InvalidSignature, ValueError): oke = False
    return okm, oke

# ------------------------------------------------------------------ SAS word list
DATA = os.path.join(ROOT, 'data')
def sas_wordlist(path=os.environ.get('CCCC_SAS_WORDLIST', os.path.join(DATA, 'cccc_concepts_1024.txt'))):
    """SAS list: one entry (1-3 words) per line; a leading dice index, if any, is ignored. Default: the curated 1,024-concept public list. Works with any list of
    distinct entries; security is n * log2(len(list)) bits for n words. The paper's evaluation used a private 555-entry list."""
    out = []
    for l in open(path, encoding='utf-8'):
        parts = l.split()
        if not parts: continue
        if len(parts) > 1 and parts[0].isdigit(): parts = parts[1:]
        out.append(' '.join(parts))
    if len(out) < 2 or len(set(w.lower() for w in out)) != len(out): raise ValueError('SAS word list needs at least 2 distinct entries')
    return sorted(out, key=str.lower)
SAS_WORDS = sas_wordlist()
def sas_chain(digest, n=5, words=SAS_WORDS):
    x = hashlib.shake_256(b'CCC/4 SAS expand' + digest).digest(8 * n)
    return [words[int.from_bytes(x[8 * i:8 * i + 8], 'big') % len(words)] for i in range(n)]   # 64-bit mod: bias < 2^-50
def sas_bits(n=5, N=None): return n * math.log2(N or len(SAS_WORDS))

# ------------------------------------------------------------------ handshake
def _th1(M1, M2): return H(b'CCC/4 th1', M1['idA'], M1['nA'], M1['cA'], M1['xpk'], M2['idB'], M2['nB'], M2['ct'])
def _th2(th1, rB): return H(b'CCC/4 th2', th1, rB)
def _th3(th2, sigB, macB): return H(b'CCC/4 th3', th2, sigB, macB)
def _conf_keys(ss, th2, graph_key=None):
    """Key-confirmation MAC keys (kB for macB in message 2, kA for macA in message 3).
    Without G: unchanged CCC/4 derivation from the X-Wing shared secret ss, salted with the transcript hash th2.
    With G (CCC/5.1): ikm = ss || g_conf, g_conf = HKDF(G, 'CCC/5.1 graph confirm-mix'); new labels, so an attacker
    without G cannot compute either MAC even if it knows ss (X-Wing broken) or holds both parties' signing keys."""
    if graph_key is None: return hkdf(ss, th2, b'CCC/4 confirm B'), hkdf(ss, th2, b'CCC/4 confirm A')
    ikm = lp(ss, graph_confirm_subkey(graph_key))
    return hkdf(ikm, th2, b'CCC/5.1 confirm B (graph)'), hkdf(ikm, th2, b'CCC/5.1 confirm A (graph)')
def graph_confirm_subkey(G): return hkdf(G, b'', b'CCC/5.1 graph confirm-mix')
def graph_subkeys(G):
    """CCC/5 (new label): domain-separated subkeys of the 256-bit enrolled graph secret G.
    g_mix is mixed directly into the session-key derivation; g_edges only defines the cover/verification graph."""
    return hkdf(G, b'', b'CCC/5 graph key-mix'), hkdf(G, b'', b'CCC/5 graph edges')
def _finish(ss, th3, rA, M3, graph_key=None):
    fin = H(b'CCC/4 final', th3, rA, M3['sigA'], M3['macA'])
    S0 = hkdf(ss, fin, b'CCC/4 session secret')                    # unchanged phase-4 derivation (CCC/4 label kept)
    if graph_key is None: S = S0
    else:   # CCC/5: S = HKDF(ikm = S0 || g_mix, salt = fin, info = 'CCC/5 session secret (graph-secret mixed)')
        g_mix, g_edges = graph_subkeys(graph_key)
        S = hkdf(lp(S0, g_mix), fin, b'CCC/5 session secret (graph-secret mixed)')
    sess = {'S0': S0, 'S': S, 'transcript': fin, 'sas': sas_chain(H(b'CCC/4 SAS', th3, rA))}
    # Derived keys: k_path (used by the test harness for AES-256-GCM test messages) and k_walk (graph path).
    # The earlier k_conf and k_cue were derived here but never read by any phase 5 code, test or ProVerif model; they are no longer derived.
    for k in ('path', 'walk'): sess['k_' + k] = hkdf(S, fin, b'CCC/4 ' + k.encode())
    if graph_key is not None:   # cover / verification only: carries no key material into S
        sess['graph_path'] = graph_path(sess['k_walk'], g_edges)
    return sess

class Initiator:
    def __init__(self, me, pinned_peer=None, graph_key=None): self.me, self.pin, self.gk = me, pinned_peer, graph_key
    def m1(self):
        self.seed, xpk = xw_keygen(); self.rA = secrets.token_bytes(32)
        self.M1 = {'idA': self.me.pub(), 'nA': secrets.token_bytes(32), 'cA': H(b'CCC/4 commit', self.rA), 'xpk': xpk}
        return dict(self.M1)
    def on_m2(self, M2):
        if self.pin is not None and not hmac.compare_digest(M2['idB'], self.pin): raise Reject('responder identity is not the pinned key')
        th2 = _th2(_th1(self.M1, M2), M2['rB'])
        okm, oke = hverify(M2['idB'], b'B' + th2, M2['sigB'])
        if not (okm and oke): raise Reject('responder signature invalid (ML-DSA-65 ok=%s, Ed25519 ok=%s)' % (okm, oke))
        ss = xw_decaps(M2['ct'], self.seed); kB, kA = _conf_keys(ss, th2, self.gk)
        if not hmac.compare_digest(M2['macB'], mac(kB, b'B' + th2)):
            raise Reject('responder key confirmation failed' + (' (graph-keyed MAC: relay or graph-secret mismatch)' if self.gk is not None else ''))
        th3 = _th3(th2, M2['sigB'], M2['macB'])
        M3 = {'rA': self.rA, 'sigA': self.me.sign(b'A' + th3), 'macA': mac(kA, b'A' + th3)}
        self.sess = _finish(ss, th3, self.rA, M3, self.gk); self.peer = M2['idB']; return dict(M3)

class Responder:
    def __init__(self, me, pinned_peer=None, graph_key=None): self.me, self.pin, self.gk = me, pinned_peer, graph_key
    def on_m1(self, M1):
        if self.pin is not None and not hmac.compare_digest(M1['idA'], self.pin): raise Reject('initiator identity is not the pinned key')
        self.M1 = dict(M1); self.ss, ct = xw_encaps(M1['xpk'])
        M2 = {'idB': self.me.pub(), 'nB': secrets.token_bytes(32), 'ct': ct, 'rB': secrets.token_bytes(32)}
        self.th2 = _th2(_th1(self.M1, M2), M2['rB']); kB, self.kA = _conf_keys(self.ss, self.th2, self.gk)
        M2['sigB'] = self.me.sign(b'B' + self.th2); M2['macB'] = mac(kB, b'B' + self.th2)
        self.th3 = _th3(self.th2, M2['sigB'], M2['macB']); return dict(M2)
    def on_m3(self, M3):
        if not hmac.compare_digest(H(b'CCC/4 commit', M3['rA']), self.M1['cA']): raise Reject('SAS commitment does not open')
        okm, oke = hverify(self.M1['idA'], b'A' + self.th3, M3['sigA'])
        if not (okm and oke): raise Reject('initiator signature invalid (ML-DSA-65 ok=%s, Ed25519 ok=%s)' % (okm, oke))
        if not hmac.compare_digest(M3['macA'], mac(self.kA, b'A' + self.th3)):
            raise Reject('initiator key confirmation failed' + (' (graph-keyed MAC: relay or graph-secret mismatch)' if self.gk is not None else ''))
        self.sess = _finish(self.ss, self.th3, M3['rA'], M3, self.gk); self.peer = self.M1['idA']; return True

def handshake(alice, bob):
    """Honest run (no adversary). Returns (alice_session, bob_session, wire messages)."""
    M1 = alice.m1(); M2 = bob.on_m1(M1); M3 = alice.on_m2(M2); bob.on_m3(M3); return alice.sess, bob.sess, (M1, M2, M3)

# ------------------------------------------------------------------ per-pair private concept graph (second factor)
def graph_node_ids(n=935):
    """Node identifiers of the per-pair graph: n opaque, deterministic 16-byte IDs (hex). Only the node count matters for security;
    the paper's runs used 935 nodes."""
    return [hashlib.sha256(b'CCCC graph node' + struct.pack('>I', i)).hexdigest()[:32] for i in range(n)]
NODES = graph_node_ids(); GRAPH_DEG = 8; GRAPH_STEPS = 9
def enroll_graph_key(path):
    """Create a 256-bit enrollment secret in a mode-600 file (O_EXCL: never overwrites). Never printed."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(secrets.token_bytes(32))
def load_graph_key(path): return open(path, 'rb').read()
def _u(key, label, *parts, mod):
    return int.from_bytes(hmac.new(key, lp(label, *parts), hashlib.sha256).digest()[:8], 'big') % mod
GRAPH_CAND = 16
def graph_neighbors(gk, node_idx, deg=GRAPH_DEG):
    """Out-neighbours of a node in the secret graph: the first deg distinct candidates (excluding the node itself) in the keyed
    sequence j = 0, 1, 2, ... The first GRAPH_CAND candidates are always computed, so the number of HMAC calls does not depend
    on G (the earlier loop stopped as soon as it had deg neighbours, which made its running time depend on the secret).
    The output is identical to the earlier loop; more candidates are drawn only if fewer than deg of the first GRAPH_CAND are
    usable, which needs 9 or more repeats among 16 draws from 935 nodes and is negligibly rare."""
    cand = [_u(gk, b'edge', struct.pack('>IH', node_idx, j), mod=len(NODES)) for j in range(GRAPH_CAND)]; j = GRAPH_CAND
    out = []
    for v in cand:
        if v != node_idx and v not in out and len(out) < deg: out.append(v)
    while len(out) < deg:
        v = _u(gk, b'edge', struct.pack('>IH', node_idx, j), mod=len(NODES)); j += 1
        if v != node_idx and v not in out: out.append(v)
    return out
def graph_path(k_walk, gk, steps=GRAPH_STEPS):
    cur = _u(k_walk, b'start', mod=len(NODES)); path = [cur]   # start node and neighbour choices come from the session; the edges from the secret graph
    for j in range(steps):
        cur = graph_neighbors(gk, cur)[_u(k_walk, b'step', struct.pack('>H', j), mod=GRAPH_DEG)]; path.append(cur)
    return path
def path_bytes(path): return b'CCC4P' + b''.join(bytes.fromhex(NODES[i]) for i in path)

# ------------------------------------------------------------------ wire encoding (ordered field concatenation)
# Canonical encoding: the fields of each message concatenated in the order below, with no framing, tags or length
# prefixes. Every field has a fixed length, so the message length alone identifies the split.
WIRE_FIELDS = {
    'M1': (('idA', LEN_M_PK + LEN_E_PK), ('nA', 32), ('cA', 32), ('xpk', 1216)),
    'M2': (('idB', LEN_M_PK + LEN_E_PK), ('nB', 32), ('ct', 1120), ('rB', 32), ('sigB', LEN_M_SIG + 64), ('macB', 32)),
    'M3': (('rA', 32), ('sigA', LEN_M_SIG + 64), ('macA', 32)),
}
WIRE_LENGTHS = {m: sum(n for _, n in f) for m, f in WIRE_FIELDS.items()}   # M1 3264, M2 6573, M3 3437

def serialize(msg_type, fields):
    """Encode an M1, M2 or M3 field map as bytes by concatenating its fields in canonical order."""
    if msg_type not in WIRE_FIELDS: raise ValueError('unknown message type %r' % (msg_type,))
    out = []
    for name, n in WIRE_FIELDS[msg_type]:
        v = fields[name]
        if not isinstance(v, (bytes, bytearray)) or len(v) != n:
            raise ValueError('%s.%s must be %d octets' % (msg_type, name, n))
        out.append(bytes(v))
    extra = set(fields) - {name for name, _ in WIRE_FIELDS[msg_type]}
    if extra: raise ValueError('%s has unexpected fields %s' % (msg_type, sorted(extra)))
    return b''.join(out)

def deserialize(msg_type, data):
    """Decode bytes produced by serialize(). Raises Reject unless the length is exactly the message length."""
    if msg_type not in WIRE_FIELDS: raise ValueError('unknown message type %r' % (msg_type,))
    if len(data) != WIRE_LENGTHS[msg_type]:
        raise Reject('%s must be exactly %d octets, got %d' % (msg_type, WIRE_LENGTHS[msg_type], len(data)))
    out, i = {}, 0
    for name, n in WIRE_FIELDS[msg_type]:
        out[name] = bytes(data[i:i + n]); i += n
    return out

def serialize_m1(M1): return serialize('M1', M1)
def serialize_m2(M2): return serialize('M2', M2)
def serialize_m3(M3): return serialize('M3', M3)
def deserialize_m1(data): return deserialize('M1', data)
def deserialize_m2(data): return deserialize('M2', data)
def deserialize_m3(data): return deserialize('M3', data)
