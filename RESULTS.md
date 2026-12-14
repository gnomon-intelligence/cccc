# Where the paper's figures come from

| Paper item | File |
|---|---|
| Appendix A, Tables A1–A2 (test vectors, X-Wing vectors) | `phase5/results/validation5.json` (phase 4: `phase4/results/validation.json`), `phase5/results/phase5_ake_results.json` (`xwing_kat_all_pass`) |
| Appendix A, differential cross-checks (Table A3) | `phase5/results/kat_crosscheck5.json` |
| Appendix A, timing-leakage measurement (Table A4) | `phase5/results/constant_time5.json` |
| Graph-keyed key confirmation tests (§3, §4) | `phase5/test_confirm_mac5.py` (pass/fail output; no result file) |
| Honest runs, message sizes, handshake times, relay, tampering, replay (§1, §4, Table C1–C2) | `phase5/results/phase5_ake_results.json` |
| ProVerif, 21 variants (§4, Table C3) | `phase5/results/proverif5_results.json`, `phase5/proverif/*.pv`, `phase5/proverif/*.log` |
| Leakage and toy graph-secret demo (Table C4) | `phase5/results/phase5_ake_results.json` (`leakage`, `offline_guess_demo`) |
| 128-bit fingerprint, Figure 1, Table C6 | `phase5/results/fingerprint128_results.json`, `phase5/results/fingerprint128_*.png` |
| Phase 4 spoken-check statistics, cover re-attack, 64-bit fingerprint (Appendix C, D) | `phase4/results/phase4_ake_results.json`, `phase4/results/fingerprint_v2_results.json`, `phase4/results/proverif_results.json`, `phase4/proverif/` |
| Phase 3 (Appendix B, Figure B1) | `phase3/results/phase3_results.json`, `phase3/results/trilateration_demo.json`, `phase3/results/fingerprint_*.png` |

The shipped result files come from the paper's runs with the private 555-entry concept list. Concept labels and spoken-check example phrases are replaced with "[concept label redacted]", file paths are relative, and spend fields are removed. Every number is otherwise unchanged. The phase 1–2 results are reported in the paper only.
The phase 5 handshake, ProVerif, validation, cross-check and timing results (`phase5_ake_results.json`, `proverif5_results.json`, `phase5/proverif/`, `validation5.json`, `kat_crosscheck5.json`, `constant_time5.json`) were regenerated for the CCC/5.1 graph-keyed key confirmation with the public concept list; none of them depends on the concept list.
Reruns produce identical pass/fail counts and ProVerif verdicts. Sampled statistics, such as timings, leakage rates and fingerprint swatch counts, vary slightly from run to run, and spoken-check strings and bits follow the curated 1,024-concept public list (50 bits for five concepts).
