"""Write tests/fixtures/parallel-manifest.json: the manifest a serial qsd writes with the fakes
in tests/test_parallel.py. Run it against the qsd that is the reference, not the code under test:

    git archive v0.6.0 src | tar -x -C /tmp/qsd-0.6.0
    python3 -I tests/fixtures/make_parallel_manifest.py /tmp/qsd-0.6.0/src > tests/fixtures/parallel-manifest.json
"""

import inspect
import os
import sys

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.abspath(sys.argv[1]))      # the reference qsd, first
sys.path.insert(1, os.path.abspath(REPO))              # only for tests.test_parallel

import qsd.runner as runner  # noqa: E402
import tests.test_parallel as tp  # noqa: E402

tp.runner = runner
if "jobs" not in inspect.signature(runner.scan).parameters:     # before 0.7.0
    serial = runner.scan
    runner.scan = lambda *a, jobs=1, **k: serial(*a, **k)
print(tp.scan(tp.FakeTools(), 1)[0])
