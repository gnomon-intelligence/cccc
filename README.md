# Chromo-Conceptual Chain Cryptography (CCCC): research prototype

> **WARNING: research prototype. This is not production cryptography and it has not been audited.**
> Do not use this code to protect real data. It is published only so that readers can reproduce and check the results in the paper.

Chromo-Conceptual Chain Cryptography (CCCC) lets two people confirm a post-quantum connection by reading five concept phrases aloud and comparing a 128-bit fingerprint made of colored, hex-labeled swatches. Underneath, it uses standard cryptography: an X-Wing hybrid key exchange (ML-KEM-768 + X25519), hybrid ML-DSA-65 + Ed25519 signatures, and a three-message handshake with a commitment. An optional random 256-bit per-pair graph secret is mixed into the session key and, from CCC/5.1, into the handshake's key-confirmation MACs, so a relay or man-in-the-middle who lacks it is rejected inside the handshake. The concept phrases and colors add no strength to the key exchange itself; they are how people verify it, and the colors carry no key material. The security they add is that people can authenticate identity keys with no infrastructure (the 128-bit fingerprint) and, when the graph secret is enrolled, that the handshake rejects a relay without it (ProVerif: attack without the graph-keyed MAC, proof with it; see the paper, Section 1.3, for the conditions).

Phases 1–3 of this work used the earlier name "Conceptual Chain Cryptography (CCC)". The code keeps its `CCC/4` and `CCC/5` domain-separation labels, because renaming them would change every derived key.

**Paper:** [link to the IACR ePrint paper, to be added]

## Layout

| Path | Contents |
|---|---|
| `phase5/` | Current design (CCC/5, with the CCC/5.1 graph-keyed key confirmation): handshake (`ccc_ake5.py`), 128-bit fingerprint (`ccc_fp5.py`), test runners, confirmation-MAC tests (`test_confirm_mac5.py`), ProVerif model generator, ProVerif models and logs, test-vector validation (`validate5.py`), differential cross-checks (`kat_crosscheck5.py`), timing-leakage measurement (`constant_time5.py`) |
| `phase4/` | Phase 4 design (CCC/4), its ProVerif models and logs, and the test-vector harness and vectors (`phase4/vectors/`) that phase 5 reuses |
| `phase3/` | Phase 3 protocol, spectral color layer and trilateration demo |
| `grlib.py` | Shared helpers for phase 3 (concept IDs; optional xAI call for the cover-dialogue render) |
| `data/` | Curated 1,024-concept public list for the spoken check, its build script and filters (see `data/README.md`) |
| `phase*/results/` | Result summaries that back the paper's figures (see `RESULTS.md`) |

This release covers phases 3–5. The phase 1–2 prototype code is not included.

## Running the tests

Requires Python 3.13 and the packages in `requirements.txt`. The `cryptography` package must be built against OpenSSL 3.5 or later, for ML-KEM and ML-DSA. `kyber-py` and `dilithium-py` are independent pure-Python ML-KEM and ML-DSA implementations, used only as validated references in the tests.

```
python -m venv venv && . venv/bin/activate
pip install -r requirements.txt
PROVERIF=/path/to/proverif python run_tests.py   # runs every script below and the phase 3-4 runners in a scratch copy; prints N/N passed
```

Individual scripts (each overwrites its own result files):

```
python phase5/validate5.py        # NIST ACVP, Wycheproof and RFC test vectors -> phase5/results/validation5.json
python phase5/kat_crosscheck5.py  # ML-KEM / ML-DSA differential checks against the validated references -> phase5/results/kat_crosscheck5.json
python phase5/test_confirm_mac5.py   # CCC/5.1 graph-keyed key confirmation: honest, relay, tampered-tag and no-G regression tests
python phase5/test_wire5.py       # wire encoding (ordered field concatenation): lengths 3,264 / 6,573 / 3,437, round trips, malformed lengths
python phase5/test_vectors5.py    # deterministic handshake vectors in phase5/vectors/cccc-handshake-vectors.json, reproduced byte for byte
python phase5/run_phase5_ake.py   # handshake, relay, tampering, replay and leakage tests -> phase5/results/phase5_ake_results.json
python phase5/run_phase5_fp.py    # 128-bit fingerprint statistics and images -> phase5/results/fingerprint128_*
python phase5/constant_time5.py   # dudect-style timing-leakage measurement -> phase5/results/constant_time5.json
PROVERIF=/path/to/proverif python phase5/proverif_models5.py   # 21 ProVerif variants -> phase5/proverif/, phase5/results/proverif5_results.json
```

`constant_time5.py` measures CCCC's own secret-dependent code paths on the machine it runs on. CPython gives no constant-time guarantee, so a pass means no timing difference was detected at that sample size, not that none exists. The primitives inside OpenSSL and CPython's `hashlib` and `hmac` need their own side-channel review.

The runners overwrite the result files in place, so run them in a scratch copy (as `run_tests.py` does) to compare against the shipped results. `run_phase5_ake.py` creates a fresh random graph secret in `phase5/secrets/` (mode 600). That folder is git-ignored and must never be committed.

ProVerif 2.05 is not bundled. Install it separately (https://bblanche.gitlabpages.inria.fr/proverif/) and point `PROVERIF` at the binary.

The spoken check uses the curated 1,024-concept public list in `data/`: one- to four-word concepts (5 concepts = 50 bits; a five-concept check averages about 11 words and 20 syllables). The paper's evaluation used a private 555-entry concept list (45.58 bits), so spoken-check strings and bit counts from a rerun differ from the paper (see `data/README.md`). Security does not depend on keeping any list secret. `phase3/run_phase3.py` also needs a concept walk and concept files that are not published; `phase3/trilateration_demo.py` runs on its own.

## Export control

This repository contains publicly available encryption source code (ECCN 5D002). Under 15 C.F.R. 742.15(b), publicly available encryption source code is not subject to the EAR; the notice to BIS and NSA (crypt@bis.doc.gov, enc@nsa.gov) is to be sent on the date the repository is made public.

## License

Code: Apache License 2.0 (see `LICENSE` and `NOTICE`). Copyright 2026 Gnomon Intelligence LLC.
The curated concept list in `data/` is also Apache-2.0. Third-party test vectors and reference files in `phase4/vectors/` keep their own licenses. See `NOTICE`.

## AI-use statement

This prototype was predominantly AI-generated. See the AI-use statement in the paper.
