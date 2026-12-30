"""`qsd scan --jobs N`: tools run side by side, never two runs of one tool, same manifest."""

import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from importlib import resources

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from qsd import runner  # noqa: E402

TOOLS = runner.TOOLS          # all of them, so every tool that writes settings["runners"] runs
STEP = 0.05
# Missing natively, so those tools fall back to their container: `runners` mixes both values.
ABSENT = {"clamscan", "zizmor"}
EXTERNAL = {"gh", "osv-scanner", "zizmor", "clamscan", "gitleaks", "guarddog", "docker"}


class FakeTools:
    """Stands in for every scanner; records when each one ran."""

    def __init__(self, fail_tool=None, seed=0, up_error=None, sonar_steps=STEP):
        self.spans, self.lock, self.fail_tool = [], threading.Lock(), fail_tool
        self.down_calls, self.down_at, self.up_error = 0, None, up_error
        self.sonar_steps = sonar_steps
        self.rand = random.Random(seed)      # varied durations shuffle the completion order

    def span(self, tool, seconds=None):
        # Where the real run() checks whether the scan is stopping (absent before 0.7.0).
        getattr(runner, "_checkpoint", lambda: None)()
        with self.lock:
            seconds = seconds if seconds is not None else STEP * self.rand.uniform(0.2, 1.8)
        start = time.monotonic()
        time.sleep(seconds)
        with self.lock:
            self.spans.append((tool, start, time.monotonic()))
        if tool == self.fail_tool:
            raise RuntimeError(f"{tool} blew up")

    def have(self, tool):
        """`have` takes a varied moment too, so tools reach their writes in a shuffled order."""
        with self.lock:
            pause = STEP * self.rand.uniform(0, 0.6)
        time.sleep(pause)
        return tool not in ABSENT

    @staticmethod
    def label(cmd):
        """The tool a command runs; a container fallback (`docker run <image>`) by its image."""
        tool = os.path.basename(cmd[0])
        if tool == "docker":
            return next((t for t in ("clamav", "zizmor", "osv", "gitleaks")
                         if any(t in str(a) for a in cmd)), "docker")
        return tool

    def run(self, cmd, logfile, cwd=None, env=None):
        tool = self.label(cmd)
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
            tool = os.path.basename(cmd[0])
            if tool not in EXTERNAL:
                return real(cmd, *a, **kw)
            if kw.get("capture_output"):                  # clamscan --version
                return subprocess.CompletedProcess(cmd, 0, stdout="ClamAV 1.4.1/27000/Tue\n")
            self.span(self.label(cmd))
            if kw.get("stdout") is not None and hasattr(kw["stdout"], "write"):
                kw["stdout"].write("[]" if tool == "gh" else "{}")
            return subprocess.CompletedProcess(cmd, 0)
        return fake

    def sonar_class(self):
        tools = self

        class FakeSonar:
            def __init__(self, logs):
                self.logs = logs

            def up(self):
                tools.span("sonar-up", 4 * STEP)
                if tools.up_error:
                    raise tools.up_error

            def scan(self, path, key, logfile, extra=()):
                tools.span("sonar-scan", tools.sonar_steps)

            def wait(self, key):
                tools.span("sonar-wait", tools.sonar_steps)

            def export(self, key, raw):
                return {"issues": os.path.join(raw, f"sonar-{key}-issues.json")}

            def down(self):
                tools.down_calls += 1
                tools.down_at = time.monotonic()
        return FakeSonar


def scan(fake, jobs):
    saved = (runner.run, runner.have, runner.Sonar, subprocess.run)
    runner.run, runner.have = fake.run, fake.have
    runner.Sonar = fake.sonar_class()
    subprocess.run = fake.subprocess_run(saved[3])
    token = os.environ.pop("SEMGREP_APP_TOKEN", None)   # the fixture was written without one
    try:
        with tempfile.TemporaryDirectory() as d:
            cfg = {"projects": [{"name": n, "path": ".", "repo": f"o/{n}"}
                                for n in ("be", "fe", "api", "web")]}
            t0 = time.monotonic()
            manifest, run_dir = runner.scan(cfg, d, os.path.join(d, "o"), tools=TOOLS, jobs=jobs)
            elapsed = time.monotonic() - t0
            # A string, so key order counts too: it becomes the order of `sources` in a report.
            # Paths carry the run and temp directories, which differ per run.
            text = json.dumps(manifest).replace(run_dir, "RUN")
            return text.replace(os.path.realpath(d), "BASE").replace(d, "BASE"), elapsed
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
        # Written by qsd 0.6.0, the serial runner, with these fakes: see make_parallel_manifest.py.
        with open(GOLDEN, encoding="utf-8") as fh:
            golden = fh.read().strip()
        self.assertIn('"runners": {"osv": "native", "zizmor": "container"', golden)  # precondition
        for jobs in (1, 2, 4, 8):
            for seed in range(3):
                with self.subTest(jobs=jobs, seed=seed):
                    self.assertEqual(scan(FakeTools(seed=seed), jobs)[0], golden)

    def test_a_busy_tool_never_holds_a_worker_another_tool_could_use(self):
        started = []

        def job(name, seconds):
            def fn():
                started.append((name, time.monotonic()))
                time.sleep(seconds)
            return fn
        items = ([("sonarqube", job("sonar", 10 * STEP))]
                 + [("snyk", job("snyk", STEP)) for _ in range(5)]
                 + [("trivy", job("trivy", STEP)) for _ in range(2)])
        # Three workers: SonarQube holds one, Snyk one; the third must go to Trivy rather than
        # wait for Snyk to be free.
        runner._run_jobs(items, 3)
        first_trivy = min(t for n, t in started if n == "trivy")
        second_snyk = sorted(t for n, t in started if n == "snyk")[1]
        self.assertLess(first_trivy, second_snyk)     # trivy started beside the first snyk run

    def test_after_an_error_nothing_new_starts(self):
        started = []

        def job(name, fail=False):
            def fn():
                started.append(name)
                time.sleep(STEP)
                if fail:
                    raise RuntimeError(name)
            return fn
        items = [("a", job("a1", fail=True)), ("a", job("a2")), ("b", job("b1"))]
        with self.assertRaisesRegex(RuntimeError, "a1"):
            runner._run_jobs(items, 2)
        self.assertNotIn("a2", started)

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
        for tool in ("snyk", "trivy", "semgrep", "gh", "osv-scanner", "gitleaks", "clamav", "zizmor"):
            self.assertGreaterEqual(ran.count(tool), 4, tool)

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

    def test_sonarqube_is_torn_down_when_it_fails_to_start(self):
        for error in (runner.SonarError("never reached UP"), RuntimeError("compose crashed")):
            for jobs in (1, 4):
                with self.subTest(error=type(error).__name__, jobs=jobs):
                    fake = FakeTools(up_error=error)
                    if isinstance(error, runner.SonarError):
                        scan(fake, jobs)                    # a gap, not a crash
                    else:
                        with self.assertRaisesRegex(RuntimeError, "compose crashed"):
                            scan(fake, jobs)
                    self.assertEqual(fake.down_calls, 1)

    def test_ctrl_c_stops_running_jobs_before_teardown(self):
        # A long SonarQube lane: without the stop it would run ~40 steps after Ctrl-C.
        fake = FakeTools(sonar_steps=10 * STEP)
        timer = threading.Timer(6 * STEP, os.kill, (os.getpid(), signal.SIGINT))
        start = time.monotonic()
        timer.start()
        try:
            with self.assertRaises(KeyboardInterrupt):
                scan(fake, 4)
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - start, 30 * STEP)
        self.assertEqual(fake.down_calls, 1)
        last_end = max(end for _, _, end in fake.spans)
        self.assertLessEqual(last_end, fake.down_at)  # no job still running at teardown

    def test_an_error_stops_the_sonarqube_lane_early(self):
        fake = FakeTools(fail_tool="trivy", sonar_steps=10 * STEP)
        start = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "trivy blew up"):
            scan(fake, 4)
        self.assertLess(time.monotonic() - start, 30 * STEP)
        self.assertLessEqual(max(end for _, _, end in fake.spans), fake.down_at)

    def test_jobs_must_be_a_positive_integer(self):
        for bad in (0, -1, "4", 1.5):
            with self.subTest(jobs=bad), self.assertRaises(runner.ConfigError):
                runner.scan({"projects": [{"name": "a", "path": "."}]}, ".", "unused",
                            tools=("trivy",), jobs=bad)


class SonarMemoryTest(unittest.TestCase):
    def test_server_heap_limits_stay_within_4_gb(self):
        text = (resources.files("qsd") / "data" / "sonarqube-compose.yml").read_text("utf-8")
        heaps = {name: (top, low) for name, top, low in
                 re.findall(r"SONAR_(\w+)_JAVAOPTS: '-Xmx(\d+)g -Xms(\d+[gm])'", text)}
        self.assertEqual(set(heaps), {"WEB", "CE", "SEARCH"})
        self.assertLessEqual(sum(int(top) for top, _ in heaps.values()), 4)
        # Elasticsearch wants a fixed heap: equal minimum and maximum.
        self.assertEqual(heaps["SEARCH"][1], heaps["SEARCH"][0] + "g")


if __name__ == "__main__":
    unittest.main()
