#!/usr/bin/env python3
"""CCCC phase 5.1: dudect-style timing-leakage measurement of the secret-dependent code paths CCCC itself controls.

Method (after Reparaz, Balasch and Verbauwhede, "Dude, is my code constant time?", DATE 2017):
  - two input classes per target: FIXED (one fixed secret value) and RANDOM (random secret values), each drawn from a
    pre-generated list of the same length so that memory behaviour is the same for both classes;
  - the class of each measurement is chosen at random and measurements are interleaved, so drift affects both classes alike;
  - each sample is the perf_counter_ns time of a batch of calls on one input, with the garbage collector off; the input is a
    fresh copy made outside the timed region by the same code for both classes;
  - Welch's t-statistic between the two classes is computed on all samples and after cropping at the 50th, 75th, 90th and
    99th percentiles (dudect's cropping, to cut scheduler noise); the largest |t| is reported;
  - |t| > 4.5 is taken as evidence of a timing difference (dudect's threshold). A target that exceeds it is measured a
    second time with fresh samples and is reported as LEAK only if both runs exceed it.
  - controls: a positive control (Python's bytes ==, which stops at the first differing byte) must be flagged, and a negative
    control (both classes the same input) must not be.
Limits: CPython gives no constant-time guarantee; a pass means no difference was detected at this sample size on this
machine, not that none exists. The ML-KEM, X25519, ML-DSA, Ed25519, HKDF and HMAC primitives run inside OpenSSL and CPython's
hashlib/hmac; this script times CCCC's use of them, not their internals, which need a separate side-channel review.
Exits with status 1 if a gating target is flagged on both runs or if the controls misbehave. Informational targets (public\ninputs, and the graph walk with every input fixed) are reported but do not gate."""
import os, sys, gc, json, time, secrets, statistics, platform, hmac, struct, math
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ccc_ake5 as A
import ccc_fp5 as FP
T_THRESH = 4.5
try: os.sched_setaffinity(0, {sorted(os.sched_getaffinity(0))[0]})
except Exception: pass

def welch(a, b):
    ma, mb = statistics.fmean(a), statistics.fmean(b); va, vb = statistics.variance(a), statistics.variance(b)
    return (ma - mb) / math.sqrt(va / len(a) + vb / len(b)) if va + vb > 0 else 0.0
def tstats(xa, xb):
    out = {'all': welch(xa, xb)}; both = sorted(xa + xb)
    for p in (50, 75, 90, 99):
        cut = both[min(len(both) - 1, int(len(both) * p / 100))]
        a = [x for x in xa if x <= cut]; b = [x for x in xb if x <= cut]
        if len(a) > 10 and len(b) > 10: out['p%d' % p] = welch(a, b)
    return out
def measure(fn, pool0, pool1, n, batch):
    # Both classes run exactly the same interpreter code outside the timed region: each class draws from a pre-generated list of
    # the same length (for fixed-vs-random targets, class 0 holds distinct objects that all carry the fixed value), and the timed
    # input is a fresh copy (bytes(bytearray(...))), so neither class reuses one hot object and memory behaviour is the same.
    # Without this, the negative control and the hmac.compare_digest targets were flagged (memory-locality artefacts).
    src = (pool0, pool1); out = ([], []); cls = [secrets.randbits(1) for _ in range(n)]; pc = time.perf_counter_ns
    gc.disable()
    try:
        for i in range(n):
            c = cls[i]; s_ = src[c]; x = bytes(bytearray(s_[i % len(s_)]))   # a real copy (bytes(b) would return b itself)
            t0 = pc()
            for _ in range(batch): fn(x)
            dt = pc() - t0
            out[c].append(dt)
    finally: gc.enable()
    xa, xb = out
    ts = tstats(xa, xb)
    return {'samples_fixed': len(xa), 'samples_random': len(xb), 'batch': batch, 'median_ns_per_call_fixed': statistics.median(xa) / batch,
            'median_ns_per_call_random': statistics.median(xb) / batch, 't': {k: round(v, 2) for k, v in ts.items()},
            'max_abs_t': round(max(abs(v) for v in ts.values()), 2)}

# ---------------- targets ----------------
alice, bob = A.Identity('alice'), A.Identity('bob'); G = secrets.token_bytes(32)
mk_pool = lambda f, k=2000: [f() for _ in range(k)]
expected_tag = secrets.token_bytes(32); pin = bob.pub(); rA = secrets.token_bytes(32)
cA_other = A.H(b'CCC/4 commit', secrets.token_bytes(32))   # a commitment that neither class opens
ss = secrets.token_bytes(32); th2 = secrets.token_bytes(32); fin = secrets.token_bytes(32); S0 = secrets.token_bytes(32); kw = secrets.token_bytes(32)
def old_neighbors(gk, node_idx, deg=A.GRAPH_DEG):   # the earlier early-exit loop, measured for comparison only
    out, j = [], 0
    while len(out) < deg:
        v = A._u(gk, b'edge', struct.pack('>IH', node_idx, j), mod=len(A.NODES)); j += 1
        if v != node_idx and v not in out: out.append(v)
    return out
def old_path(k_walk, gk, steps=A.GRAPH_STEPS):
    cur = A._u(k_walk, b'start', mod=len(A.NODES))
    for j in range(steps): cur = old_neighbors(gk, cur)[A._u(k_walk, b'step', struct.pack('>H', j), mod=A.GRAPH_DEG)]
    return cur
def session_mix(g):
    g_mix, g_edges = A.graph_subkeys(g); return A.hkdf(A.lp(S0, g_mix), fin, b'CCC/5 session secret (graph-secret mixed)')
big = secrets.token_bytes(4096)
def copies(v, k=2000): return [bytes(bytearray(v)) for _ in range(k)]
def rand(n, k=2000): return [secrets.token_bytes(n) for _ in range(k)]
def diff_at(v, pos, k=2000):   # k copies of v with the byte at pos changed (prefix-leak classes)
    out = []
    for _ in range(k):
        b = bytearray(v); b[pos] ^= 1 + secrets.randbelow(255); out.append(bytes(b))
    return out
GK_ = A.graph_subkeys(G)[1]
# name, function, class-0 inputs, class-1 inputs, samples, batch, what differs, gate (counts towards the exit status)
TARGETS = [
 ('key-confirmation MAC check: hmac.compare_digest, received tag wrong in its first vs its last byte', lambda x: hmac.compare_digest(x, expected_tag),
  diff_at(expected_tag, 0), diff_at(expected_tag, 31), 200000, 20, 'position of the first mismatch with the secret expected tag (prefix leak)', True),
 ('commitment opening: hmac.compare_digest(H(commit, rA), cA), fixed vs random rA, both rejected', lambda x: hmac.compare_digest(A.H(b'CCC/4 commit', x), cA_other),
  copies(rA), rand(32), 100000, 5, 'opening value rA; both classes are rejected, because accept versus reject is a public outcome (a version that compared an accepted with a rejected opening was flagged)', True),
 ('graph-keyed confirmation keys _conf_keys(ss, th2, G), fixed vs random G', lambda x: A._conf_keys(ss, th2, x),
  copies(G), rand(32), 40000, 2, 'graph secret G', True),
 ('graph-secret mixing into the session key HKDF(S0 || g_mix), fixed vs random G', session_mix,
  copies(G), rand(32), 40000, 2, 'graph secret G', True),
 ('graph walk, fixed vs random edge key, fresh per-session walk key in both classes', lambda x: A.graph_path(x[32:], x[:32]),
  [GK_ + secrets.token_bytes(32) for _ in range(500)], rand(64, 500), 8000, 1, 'long-term graph edge key (per-session walk key random in both classes)', True),
 ('graph walk with the earlier early-exit loop, fixed vs random edge key, fresh walk key (informational; not shipped)', lambda x: old_path(x[32:], x[:32]),
  [GK_ + secrets.token_bytes(32) for _ in range(500)], rand(64, 500), 8000, 1, 'long-term graph edge key (per-session walk key random in both classes)', False),
 ('graph walk, fixed vs random edge key AND walk key (informational)', lambda x: A.graph_path(x[32:], x[:32]),
  copies(GK_ + kw, 500), rand(64, 500), 6000, 1, 'edge key and per-session walk key both fixed vs both random', False),
 ('graph walk with the earlier early-exit loop, as the line above (informational; not shipped)', lambda x: old_path(x[32:], x[:32]),
  copies(GK_ + kw, 500), rand(64, 500), 6000, 1, 'edge key and per-session walk key both fixed vs both random', False),
 ('pinned-identity check: hmac.compare_digest, 1,984-byte key wrong in its first vs last byte (public value; informational)', lambda x: hmac.compare_digest(x, pin),
  diff_at(pin, 0), diff_at(pin, len(pin) - 1), 100000, 20, 'position of the first mismatch with the pinned public key', False),
 ('fingerprint symbols from the identity key bundle, fixed vs random (public value; informational)', lambda x: FP.symbols(x),
  copies(pin), rand(len(pin)), 100000, 5, 'identity key bundle (public)', False),
]
CONTROLS = [
 ('positive control: bytes == on 4,096-byte buffers, wrong in the first vs last byte', lambda x: x == big,
  diff_at(big, 0, 200), diff_at(big, 4095, 200), 100000, 20, 'must be flagged', None),
 ('negative control: hmac.compare_digest with the same input in both classes', lambda x: hmac.compare_digest(x, expected_tag),
  copies(expected_tag), copies(expected_tag), 100000, 20, 'must not be flagged', None),
]
res = {'method': 'dudect-style two-class Welch t-test (fixed vs random secret, or first- vs last-byte mismatch for comparisons), percentile cropping (none, p50, p75, p90, p99), threshold |t| > 4.5, flagged targets re-measured',
       'environment': {'python': platform.python_version(), 'machine': platform.machine(), 'cpu_count': os.cpu_count(),
                       'note': 'single shared cloud VM; timings are noisy and machine-specific'},
       'targets': [], 'controls': []}
bad = []
for kind, lst in (('controls', CONTROLS), ('targets', TARGETS)):
    for name, fn, p0, p1, n, batch, what, gate in lst:
        r1 = measure(fn, p0, p1, n, batch); runs = [r1]
        if r1['max_abs_t'] > T_THRESH and kind == 'targets': runs.append(measure(fn, p0, p1, n, batch))
        flagged = all(r['max_abs_t'] > T_THRESH for r in runs)
        verdict = ('timing difference detected (|t| > 4.5 on both runs)' if flagged else 'no difference detected') if kind == 'targets' else ('flagged' if flagged else 'not flagged')
        res[kind].append({'name': name, 'what_differs': what, 'gate': gate, 'runs': runs, 'verdict': verdict})
        print('%-100s max|t| %s -> %s' % (name, ' / '.join(str(r['max_abs_t']) for r in runs), verdict), flush=True)
        if kind == 'targets' and flagged and gate: bad.append(name)
        if kind == 'controls' and (('positive' in name) != flagged): bad.append(name)
json.dump(res, open(os.path.join(HERE, 'results', 'constant_time5.json'), 'w'), indent=1)
print('gating targets with a detected difference, or failed controls:', bad)
sys.exit(1 if bad else 0)
