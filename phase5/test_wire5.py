"""CCCC phase 5 wire-encoding tests: ordered field concatenation for M1, M2 and M3. Exits non-zero on any failure.
Local only.

Checks:
  1. encoded lengths are exactly 3,264 (M1), 6,573 (M2) and 3,437 (M3) octets;
  2. the encoding is the fields concatenated in canonical order;
  3. decode(encode(m)) == m for honest handshakes, with and without the graph secret G;
  4. a handshake run entirely through the wire encoding (encode on send, decode on receipt) completes with equal session keys;
  5. decoding rejects truncated, extended and empty inputs, and inputs of another message's length;
  6. encoding rejects a field of the wrong length and unexpected fields."""
import os, sys, secrets
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ccc_ake5 as A
FAIL = []; N_OK = 0
def check(name, cond):
    global N_OK
    if cond: N_OK += 1
    else: FAIL.append(name)
    print(('PASS ' if cond else 'FAIL ') + name)
def raises(exc, f):
    try: f(); return False
    except exc: return True

check('wire lengths M1/M2/M3 = 3264/6573/3437', (A.WIRE_LENGTHS['M1'], A.WIRE_LENGTHS['M2'], A.WIRE_LENGTHS['M3']) == (3264, 6573, 3437))
alice, bob = A.Identity('alice'), A.Identity('bob')
G = secrets.token_bytes(32)
SER = {'M1': A.serialize_m1, 'M2': A.serialize_m2, 'M3': A.serialize_m3}
DE = {'M1': A.deserialize_m1, 'M2': A.deserialize_m2, 'M3': A.deserialize_m3}
ORDER = {'M1': ('idA', 'nA', 'cA', 'xpk'), 'M2': ('idB', 'nB', 'ct', 'rB', 'sigB', 'macB'), 'M3': ('rA', 'sigA', 'macA')}

for mode, g in (('without G', None), ('with G', G)):
    a = A.Initiator(alice, bob.pub(), g); b = A.Responder(bob, alice.pub(), g)
    M1 = a.m1(); M2 = b.on_m1(M1); M3 = a.on_m2(M2); b.on_m3(M3)
    msgs = {'M1': M1, 'M2': M2, 'M3': M3}
    for m, M in msgs.items():
        enc = SER[m](M)
        check('%s %s: encoded length %d' % (mode, m, A.WIRE_LENGTHS[m]), len(enc) == A.WIRE_LENGTHS[m])
        check('%s %s: encoding is the ordered concatenation' % (mode, m), enc == b''.join(M[f] for f in ORDER[m]))
        check('%s %s: decode(encode(m)) == m' % (mode, m), DE[m](enc) == dict(M))
    # handshake through the wire encoding
    a = A.Initiator(alice, bob.pub(), g); b = A.Responder(bob, alice.pub(), g)
    w1 = A.serialize_m1(a.m1())
    w2 = A.serialize_m2(b.on_m1(A.deserialize_m1(w1)))
    w3 = A.serialize_m3(a.on_m2(A.deserialize_m2(w2)))
    ok = b.on_m3(A.deserialize_m3(w3))
    check('%s: handshake through wire encoding completes, session keys and spoken checks equal' % mode,
          ok is True and a.sess['S'] == b.sess['S'] and a.sess['sas'] == b.sess['sas'])
    check('%s: derived keys are k_path and k_walk only' % mode,
          sorted(k for k in a.sess if k.startswith('k_')) == ['k_path', 'k_walk'])
    for m, M in msgs.items():
        enc = SER[m](M)
        bad = {'truncated by one': enc[:-1], 'extended by one': enc + b'\x00', 'empty': b''}
        for label, d in bad.items():
            check('%s %s: decoding rejects %s input' % (mode, m, label), raises(A.Reject, lambda: DE[m](d)))
        for other in msgs:
            if A.WIRE_LENGTHS[other] != A.WIRE_LENGTHS[m]:
                d = SER[other](msgs[other])
                check('%s %s: decoding rejects a %s-length input' % (mode, m, other), raises(A.Reject, lambda: DE[m](d)))
        f0 = ORDER[m][0]
        short = dict(M); short[f0] = short[f0][:-1]
        check('%s %s: encoding rejects a short %s field' % (mode, m, f0), raises(ValueError, lambda: SER[m](short)))
        extra = dict(M); extra['extra'] = b''
        check('%s %s: encoding rejects an unexpected field' % (mode, m), raises(ValueError, lambda: SER[m](extra)))

print('%d/%d checks passed' % (N_OK, N_OK + len(FAIL)))
sys.exit(1 if FAIL else 0)
