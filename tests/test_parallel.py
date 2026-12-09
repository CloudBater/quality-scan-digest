"""`qsd scan --jobs N`: tools run side by side, never two runs of one tool, same manifest."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from qsd import runner  # noqa: E402

TOOLS = ("sonarqube", "snyk", "trivy", "semgrep", "dependabot")
STEP = 0.05


class FakeTools:
    """Stands in for every scanner; records when each one ran."""

    def __init__(self, fail_tool=None):
        self.spans, self.lock, self.fail_tool = [], threading.Lock(), fail_tool
        self.down_calls = 0

    def span(self, tool, seconds=STEP):
        start = time.monotonic()
        time.sleep(seconds)
        with self.lock:
            self.spans.append((tool, start, time.monotonic()))
        if tool == self.fail_tool:
            raise RuntimeError(f"{tool} blew up")

    def run(self, cmd, logfile, cwd=None, env=None):
        tool = os.path.basename(cmd[0])
        with open(logfile, "w") as fh:
            fh.write(f"{tool} ran\n")
        self.span(tool)
        for i, a in enumerate(cmd):
            target = (a.split("=", 1)[1] if a.startswith(("--json-file-output=", "--json-output="))
                      else cmd[i + 1] if a == "--output" else None)
            if target:
                with open(target, "w") as fh:
                    fh.write("{}")
        return 0

    def subprocess_run(self, real):
        def fake(cmd, *a, **kw):
            if cmd[0] != "gh":
                return real(cmd, *a, **kw)
            self.span("gh")
            kw["stdout"].write("[]")
            return subprocess.CompletedProcess(cmd, 0)
        return fake

    def sonar_class(self):
        tools = self

        class FakeSonar:
            def __init__(self, logs):
                self.logs = logs

            def up(self):
                tools.span("sonar-up", 4 * STEP)

            def scan(self, path, key, logfile, extra=()):
                tools.span("sonar-scan")

            def wait(self, key):
                tools.span("sonar-wait")

            def export(self, key, raw):
                return {"issues": os.path.join(raw, f"sonar-{key}-issues.json")}

            def down(self):
                tools.down_calls += 1
        return FakeSonar


def scan(fake, jobs):
    saved = (runner.run, runner.have, runner.Sonar, subprocess.run)
    runner.run, runner.have, runner.Sonar = fake.run, (lambda t: True), fake.sonar_class()
    subprocess.run = fake.subprocess_run(saved[3])
    token = os.environ.pop("SEMGREP_APP_TOKEN", None)   # the fixture was written without one
    try:
        with tempfile.TemporaryDirectory() as d:
            cfg = {"projects": [{"name": "be", "path": ".", "repo": "o/be"},
                                {"name": "fe", "path": ".", "repo": "o/fe"}]}
            t0 = time.monotonic()
            manifest, run_dir = runner.scan(cfg, d, os.path.join(d, "o"), tools=TOOLS, jobs=jobs)
            elapsed = time.monotonic() - t0
            # Paths carry the run directory, which differs per run.
            # A string, so key order counts too: it becomes the order of `sources` in a report.
            return json.dumps(manifest).replace(run_dir, "RUN"), elapsed
    finally:
        runner.run, runner.have, runner.Sonar, subprocess.run = saved
        if token is not None:
            os.environ["SEMGREP_APP_TOKEN"] = token


def overlaps(spans):
    """Pairs of spans that ran at the same time."""
    return [(a, b) for i, a in enumerate(spans) for b in spans[i + 1:]
            if a[1] < b[2] and b[1] < a[2]]


def family(tool):
    return "sonarqube" if tool.startswith("sonar") else tool


GOLDEN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures",
                      "parallel-manifest.json")


class Parallel(unittest.TestCase):
    def test_the_manifest_is_what_the_serial_runner_wrote_for_any_jobs(self):
        # The fixture was written by qsd 0.6.0 (the serial runner) with these fake tools.
        with open(GOLDEN, encoding="utf-8") as fh:
            golden = fh.read().strip()
        for jobs in (1, 2, 4, 8):
            with self.subTest(jobs=jobs):
                self.assertEqual(scan(FakeTools(), jobs)[0], golden)

    def test_jobs_1_runs_nothing_at_the_same_time(self):
        fake = FakeTools()
        scan(fake, 1)
        self.assertEqual(overlaps(fake.spans), [])

    def test_different_tools_overlap_but_one_tool_never_runs_twice_at_once(self):
        fake = FakeTools()
        scan(fake, 4)
        pairs = overlaps(fake.spans)
        self.assertTrue(any(family(a[0]) != family(b[0]) for a, b in pairs))
        same = [(a[0], b[0]) for a, b in pairs if family(a[0]) == family(b[0])]
        self.assertEqual(same, [])
        # Every tool ran for both projects (SonarQube: one start, two scans, two waits).
        ran = [t for t, *_ in fake.spans]
        for tool in ("snyk", "trivy", "semgrep", "gh"):
            self.assertGreaterEqual(ran.count(tool), 2, tool)

    def test_parallel_is_faster(self):
        _, serial = scan(FakeTools(), 1)
        _, parallel = scan(FakeTools(), 4)
        self.assertLess(parallel, serial * 0.7)

    def test_a_failing_job_fails_the_scan_and_sonarqube_is_still_torn_down(self):
        for jobs in (1, 4):
            with self.subTest(jobs=jobs):
                fake = FakeTools(fail_tool="trivy")
                with self.assertRaisesRegex(RuntimeError, "trivy blew up"):
                    scan(fake, jobs)
                self.assertEqual(fake.down_calls, 1)

    def test_jobs_must_be_a_positive_integer(self):
        for bad in (0, -1, "4", 1.5):
            with self.subTest(jobs=bad), self.assertRaises(runner.ConfigError):
                runner.scan({"projects": [{"name": "a", "path": "."}]}, ".", "unused",
                            tools=("trivy",), jobs=bad)


if __name__ == "__main__":
    unittest.main()
