"""Demo: colour distances are invertible linear math. Given exact distances from a hidden spectral point to 96 known anchor points,
the 95-dimensional point is recovered by solving a linear system (trilateration). Also with distances rounded to integers (noise < 0.5).
Contrast: this is Gaussian elimination, not a hard problem. ML-KEM's LWE problem is hard because the observations are b = A s + e (mod q) with a
secret SHORT s and secret random noise e: with e = 0 even LWE falls to the same elimination."""
import os, sys, json, math, time, random, hashlib
from fractions import Fraction
HERE3 = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE3)
import ccc_spectral as spec
rng = random.Random(7); D = spec.DIMS
x = spec.gen_point(hashlib.sha256(b'hidden concept').digest())
anchors = [spec.gen_point(rng.randbytes(32)) for _ in range(D + 1)]
def solve(dists_sq):
    # |x-a_i|^2 - |x-a_0|^2 = |a_i|^2 - |a_0|^2 - 2 x.(a_i-a_0)  ->  2 (a_i-a_0).x = |a_i|^2-|a_0|^2 - (d_i^2-d_0^2)
    A = [[Fraction(2 * (anchors[i][k] - anchors[0][k])) for k in range(D)] + [Fraction(sum(v * v for v in anchors[i]) - sum(v * v for v in anchors[0]) - (dists_sq[i] - dists_sq[0]))] for i in range(1, D + 1)]
    for c in range(D):
        p = next(r for r in range(c, D) if A[r][c] != 0); A[c], A[p] = A[p], A[c]; pv = A[c][c]; A[c] = [v / pv for v in A[c]]
        for r in range(D):
            if r != c and A[r][c] != 0: f = A[r][c]; A[r] = [a - f * b for a, b in zip(A[r], A[c])]
    return [A[i][D] for i in range(D)]
t = time.perf_counter(); exact = solve([spec.dist2(x, a) for a in anchors]); te = time.perf_counter() - t
err_exact = max(abs(float(e) - xv) for e, xv in zip(exact, x))
rd = [round(math.sqrt(spec.dist2(x, a))) for a in anchors]; noisy = solve([d * d for d in rd]); err_round = max(abs(float(e) - xv) for e, xv in zip(noisy, x))
out = {'dimensions': D, 'anchors': D + 1, 'exact_distances_max_abs_error': err_exact, 'exact_solve_seconds': round(te, 2), 'integer_rounded_distances_max_abs_error': round(err_round, 2),
       'integer_rounded_error_in_units_of_0_255_scale': 'values are 0..255 integers, so error below 0.5 rounds to the exact point' if err_round < 0.5 else 'recovers the point to within the stated error',
       'recovered_exactly_after_rounding_to_integers': [round(float(e)) for e in noisy] == x}
json.dump(out, open(os.path.join(HERE3, 'results', 'trilateration_demo.json'), 'w'), indent=1); print(json.dumps(out, indent=1))

# ---- noise-tolerant version: many anchors + least squares (numpy). Rounded-integer distances are already noisy (+-0.5), which wrecks the 96-anchor exact solve above
import numpy as np
res = {}
for m in (200, 1000, 5000):
    A_ = np.array([spec.gen_point(rng.randbytes(32)) for _ in range(m)], dtype=float); xv = np.array(x, dtype=float)
    d = np.round(np.sqrt(((A_ - xv) ** 2).sum(1)))              # integer-rounded distances (noise <= 0.5)
    # |a_i|^2 - d_i^2 = 2 a_i.x - |x|^2  -> linear in (x, |x|^2)
    M = np.hstack([2 * A_, -np.ones((m, 1))]); b = (A_ ** 2).sum(1) - d ** 2
    sol = np.linalg.lstsq(M, b, rcond=None)[0][:D]
    res[f'anchors_{m}'] = {'max_abs_error': round(float(np.abs(sol - xv).max()), 2), 'point_recovered_after_rounding': bool((np.round(sol) == xv).all())}
out['noise_tolerant_least_squares_integer_rounded_distances'] = res
json.dump(out, open(os.path.join(HERE3, 'results', 'trilateration_demo.json'), 'w'), indent=1); print(json.dumps(res, indent=1))
