#!/usr/bin/env python3
"""Run every CCCC test and measurement script in a scratch copy of this repository and report how many exit with status 0.

The runners overwrite result files in place, so they are run in a temporary copy; the shipped results are not touched.
ProVerif 2.05 must be installed separately; point PROVERIF at the binary (see README). Usage: python run_tests.py"""
import os, sys, shutil, subprocess, tempfile, time
ROOT = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = ['phase5/validate5.py', 'phase5/kat_crosscheck5.py', 'phase5/test_confirm_mac5.py', 'phase5/test_wire5.py', 'phase5/test_vectors5.py', 'phase5/run_phase5_ake.py',
           'phase5/run_phase5_fp.py', 'phase5/proverif_models5.py', 'phase5/constant_time5.py',
           'phase4/validate.py', 'phase4/run_phase4_ake.py', 'phase4/run_phase4_fp.py', 'phase4/proverif_models.py',
           'phase3/trilateration_demo.py']
tmp = tempfile.mkdtemp(prefix='cccc-tests-'); work = os.path.join(tmp, 'cccc')
shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns('.git', 'secrets', '__pycache__', 'venv', '.venv'))
ok = 0
for s in SCRIPTS:
    t = time.time(); log = os.path.join(tmp, os.path.basename(s) + '.log')
    with open(log, 'w') as f: rc = subprocess.run([sys.executable, s], cwd=work, stdout=f, stderr=subprocess.STDOUT).returncode
    ok += rc == 0
    print('%-32s exit %d  (%.0f s)  log: %s' % (s, rc, time.time() - t, log), flush=True)
print('%d/%d scripts passed' % (ok, len(SCRIPTS)))
sys.exit(0 if ok == len(SCRIPTS) else 1)
