"""Run the scanners against local checkouts and write a digest manifest.

Every tool is optional. One that is missing, unauthenticated or fails is
recorded as not collected, with the reason, and the run continues: a release
scan should say what it could not see rather than abort or report it as clean.

Each run writes into a fresh, private directory, so a file left by an earlier
run can never stand in for a scan that did not happen this time.
"""

import base64
import datetime as _dt
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from importlib import resources

from .model import safe_name
from .parsers import semgrep as p_semgrep
from .waivers import load as waiver_load
from .parsers.sonarqube import MEASURE_KEYS, Forbidden, SonarError, api, fetch_all, waived_count

TOOLS = ("sonarqube", "snyk", "trivy", "semgrep", "dependabot", "osv", "zizmor", "clamav",
         "guarddog", "gitleaks")

# Pinned by digest: a moving tag changes the code that runs with your token.
SCANNER_IMAGE = os.environ.get(
    "QSD_SCANNER_IMAGE",
    "sonarsource/sonar-scanner-cli@sha256:a3f4215076706c95a17a68c19322ee916e40a3acd081a8c1a1e839e0194afa57")
CLAMAV_IMAGE = os.environ.get(
    "QSD_CLAMAV_IMAGE",
    "clamav/clamav@sha256:bda39705e291105049c3936e2803ac90b955172af8030f94f05dce1252df6c6d")

GUARDDOG_ECOSYSTEMS = ("pypi", "npm", "go", "github_action")

GITLEAKS_IMAGE = os.environ.get(
    "QSD_GITLEAKS_IMAGE",  # v8.24.3
    "zricethezav/gitleaks@sha256:e1b35e12a8c6fa8901f060459cfb6b2fc4c484d3afbe3b029733a3bbfab07055")

OSV_IMAGE = os.environ.get(
    "QSD_OSV_IMAGE",  # v2.7.1
    "ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde")
ZIZMOR_IMAGE = os.environ.get(
    "QSD_ZIZMOR_IMAGE",  # 1.32.0
    "ghcr.io/zizmorcore/zizmor@sha256:3014cc8f68f663935f69b3c3e0e41f5ce102b268d97db13db0f62208747f860d")

# A `semgrep ci` inside a pull_request job would otherwise scan only the diff.
_DIFF_AWARE_ENV = ("GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_BASE_REF",
                   "GITHUB_HEAD_REF", "SEMGREP_BASELINE_REF", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME")


class ConfigError(ValueError):
    pass


# Exact allowlist only — language wildcards (javascript.*, python.*) accepted
# executable-shaped and scope-hiding keys (node, pylint, file.suffixes).
_SONAR_ARG = re.compile(r"^-Dsonar\.[A-Za-z0-9_.]+=.+$")
_SONAR_ALLOWED = frozenset({
    "sonar.sources", "sonar.tests", "sonar.exclusions", "sonar.inclusions",
    "sonar.sourceEncoding", "sonar.projectName",
    "sonar.test.exclusions", "sonar.test.inclusions",
    "sonar.coverage.exclusions", "sonar.cpd.exclusions", "sonar.scm.exclusions",
    "sonar.java.binaries", "sonar.java.libraries", "sonar.java.test.binaries",
    # Coverage / test report imports — paths to reports, not executables.
    "sonar.javascript.lcov.reportPaths", "sonar.typescript.lcov.reportPaths",
    "sonar.python.coverage.reportPaths", "sonar.python.xunit.reportPath",
    "sonar.coverage.jacoco.xmlReportPaths", "sonar.junit.reportPaths",
    "sonar.python.version",
})
# What a checkout's own sonar-project.properties may NOT set. The scanner container
# receives SONAR_TOKEN, so anything that makes it run a checkout-supplied binary or
# send the token elsewhere is a token-theft path.
#
# Only keys the command line does NOT already pin are listed. The scanner command
# overrides the file for sonar.projectKey, sonar.host.url, sonar.working.directory,
# sonar.scm.disabled and sonar.nodejs.executable (command-line -D beats the properties
# file), so forbidding those would add nothing and would reject ordinary files: a
# SonarCloud-style `sonar.projectKey=myapp` line is common in real repositories.
_SONAR_PROPS_FORBIDDEN_PREFIXES = ("sonar.scanner.", "sonar.login", "sonar.password",
                                   "sonar.token")
_SONAR_PROPS_FORBIDDEN = frozenset({"sonar.nodejs.forceExecutable", "sonar.userHome"})
SEMGREP_MODES = ("auto", "ci", "public")


def log(msg):
    sys.stderr.write(f"==> {msg}\n")       # one write per line: jobs log from several threads


def warn(msg):
    sys.stderr.write(f"WARNING: {msg}\n")


# Set on Ctrl-C or a job's error: running jobs stop at their next subprocess or poll.
_STOP = threading.Event()


class Stopped(BaseException):
    """A job stopped because the scan is stopping. BaseException: no tool handler swallows it."""


def _checkpoint():
    if _STOP.is_set():
        raise Stopped()


def _pause(seconds):
    if _STOP.wait(seconds):
        raise Stopped()


def _subprocess_run(*args, **kwargs):
    _checkpoint()
    return subprocess.run(*args, **kwargs)


def run(cmd, logfile, cwd=None, env=None):
    with open(logfile, "w", encoding="utf-8") as fh:
        return _subprocess_run(cmd, cwd=cwd, env=env, stdout=fh,
                               stderr=subprocess.STDOUT).returncode


def have(tool):
    return shutil.which(tool) is not None


def git_sha(path):
    """Return (sha, dirty). dirty is True/False, or None when git status is unknown."""
    try:
        sha = subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"],
                                      text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return "", None
    try:
        porcelain = subprocess.check_output(
            ["git", "-C", path, "status", "--porcelain"],
            text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        return sha, None
    return sha, bool(porcelain.strip())


def _nonempty(path):
    return os.path.isfile(path) and os.path.getsize(path) > 0


def _rm(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _inside(base, *parts):
    """Join and refuse anything that resolves outside `base`."""
    root = os.path.realpath(base)
    p = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([p, root]) != root:
        raise ConfigError(f"{os.path.join(*parts)!r} resolves outside {base}")
    return p


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f"}


def _key_of(logical):
    """The key of one logical properties line (see _properties_keys)."""
    key, i = [], 0
    while i < len(logical):
        ch = logical[i]
        if ch == "\\" and i + 1 < len(logical):
            nxt = logical[i + 1]
            if nxt == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", logical[i + 2:i + 6] or ""):
                key.append(chr(int(logical[i + 2:i + 6], 16)))
                i += 6
                continue
            key.append(_ESCAPES.get(nxt, nxt))
            i += 2
            continue
        if ch in "=: \t\f":
            break
        key.append(ch)
        i += 1
    return "".join(key)


def _properties_keys(text):
    """Keys of a Java .properties file, parsed by Java's rules.

    A key ends at the first unescaped `=`, `:` or whitespace (so `a.b:c` and `a.b c` set
    key `a.b` just like `a.b=c`); a line starting with `#` or `!` is a comment (`#`
    later in a line is not); a trailing backslash continues the line, **including at the
    end of the file**, where Java still keeps the pending line; keys may contain
    backslash escapes and \\uXXXX. A parser that only split on `=`, or that dropped a
    pending line at EOF, could be bypassed.
    """
    keys, logical, carry = [], "", False
    # NOT str.splitlines(): it also breaks at \f, \v, \x1c-\x1e, \x85, U+2028 and U+2029, which
    # Java does not. "# comment<FF>x \" then a forbidden key would be one continued comment to
    # Java but two lines to Python, and the forbidden key would be swallowed.
    for raw in re.split(r"\r\n|\r|\n", text):
        line = raw if carry else raw.lstrip(" \t\f")
        if not carry and (not line or line[0] in "#!"):
            continue
        if carry:
            line = line.lstrip(" \t\f")
        slashes = len(line) - len(line.rstrip("\\"))
        if slashes % 2:  # odd number of trailing backslashes: the line continues
            logical, carry = logical + line[:-1], True
            continue
        logical, carry = logical + line, False
        key = _key_of(logical)
        if key:
            keys.append(key)
        logical = ""
    if carry and logical:  # the file ends in the middle of a continued line
        key = _key_of(logical)
        if key:
            keys.append(key)
    return keys


def _reject_dangerous_sonar_properties(path):
    """Refuse a checkout sonar-project.properties that could redirect the scanner or token."""
    props = os.path.join(path, "sonar-project.properties")
    # lstat, not isfile: a symlink (even a dangling one on the host, such as one pointing at
    # /usr/src/payload.properties) would resolve to checkout-controlled bytes INSIDE the
    # scanner container, and this host-side check would never have read them.
    if os.path.islink(props):
        raise SonarError("sonar-project.properties is a symlink; it is read inside the "
                         "scanner container, so it cannot be validated here")
    if not os.path.isfile(props):
        return
    try:
        with open(props, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        raise SonarError(f"cannot read sonar-project.properties ({exc.__class__.__name__})") from exc
    for key in _properties_keys(text):
        if key in _SONAR_PROPS_FORBIDDEN or key.startswith(_SONAR_PROPS_FORBIDDEN_PREFIXES):
            raise SonarError(f"sonar-project.properties sets {key}, which could run a "
                             f"checkout-supplied program or send the token elsewhere")


def _is_inside(path, root):
    """Whether `path` is `root` or below it, compared by file identity so that letter case on a
    case-insensitive file system, symlinks and `..` cannot give a different answer."""
    here = os.path.realpath(path)
    while True:
        try:
            if os.path.samefile(here, root):
                return True
        except OSError:
            pass
        parent = os.path.dirname(here)
        if parent == here:
            return False
        here = parent


def _roots(path):
    """The project directory, and the top of the git checkout it sits in (a project can be a
    subdirectory of a repository whose other files a pull request can change too)."""
    out = [path]
    try:
        top = subprocess.run(["git", "-C", path, "rev-parse", "--show-toplevel"], capture_output=True,
                             text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        top = ""
    if top:
        out.append(top)
    return out


def semgrep_excludes(project):
    """The project's `semgrep_exclude` entries, validated (see parsers.semgrep.check_excludes)."""
    try:
        return p_semgrep.check_excludes(project.get("semgrep_exclude"))
    except ValueError as exc:
        raise ConfigError(f"{project.get('name', '')}: {exc}") from None


def validate(config, base):
    projects = config.get("projects")
    if not isinstance(projects, list) or not projects:
        raise ConfigError("config needs a non-empty `projects` list")
    names, labels = set(), set()
    for p in projects:
        name = str(p.get("name", ""))
        if not safe_name(name):
            raise ConfigError(f"project name {name!r} must match [A-Za-z0-9][A-Za-z0-9._-]*")
        label = str(p.get("label") or name)
        if name in names or label in labels:
            raise ConfigError(f"duplicate project name or label: {name!r} / {label!r}")
        names.add(name)
        labels.add(label)
        if not p.get("path") or not os.path.isdir(os.path.join(base, p["path"])):
            raise ConfigError(f"{name}: `path` is not a directory")
        for arg in p.get("sonar_args") or []:
            if not _SONAR_ARG.match(str(arg)):
                raise ConfigError(f"{name}: sonar_args entry {arg!r} must be -Dsonar.<key>=<value>")
            key = str(arg).split("=", 1)[0][2:]
            if key not in _SONAR_ALLOWED:
                raise ConfigError(f"{name}: sonar_args entry {arg!r} is not an allowed analysis "
                                  f"property (exact allowlist only; no wildcards or executables)")
        semgrep_excludes(p)
        _check_helm(p)
    ignore = config.get("ignore_file")
    if ignore is not None:
        if not isinstance(ignore, str) or not ignore:
            raise ConfigError("ignore_file must be a path")
        where = os.path.realpath(os.path.join(base, ignore))
        if not os.path.isfile(where):
            raise ConfigError(f"ignore_file {ignore!r} is not a file")
        # Parsed now, so a bad file fails before any scanner runs.
        waiver_load(where, _dt.datetime.now(_dt.timezone.utc).date())
        for p in projects:
            if any(_is_inside(where, root) for root in _roots(os.path.join(base, p["path"]))):
                raise ConfigError(f"ignore_file is inside the scanned checkout of {p['name']!r}; "
                                  f"a change to that code could then waive its own findings. "
                                  f"Keep it in the repository that owns the scan configuration.")
    partial = config.get("semgrep_partial_is_gap", False)
    if not isinstance(partial, bool):
        raise ConfigError("semgrep_partial_is_gap must be true or false")
    mode = config.get("semgrep_mode", "auto")
    if mode not in SEMGREP_MODES:
        raise ConfigError(f"semgrep_mode must be one of {', '.join(SEMGREP_MODES)}")


# --------------------------------------------------------------------------
# SonarQube: a throwaway container, started, scanned against, read, destroyed.
# --------------------------------------------------------------------------

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Sonar:
    def __init__(self, logs):
        self.project = f"qsd-sonar-{secrets.token_hex(4)}"  # one deployment per run
        self.port = os.environ.get("QSD_SONAR_PORT") or str(_free_port())
        self.host = f"http://127.0.0.1:{self.port}"
        self.token = ""
        self.secret_dir = tempfile.mkdtemp(prefix="qsd-sonar-")  # 0700
        self.envfile = os.path.join(self.secret_dir, "env")
        self.compose = str(resources.files("qsd") / "data" / "sonarqube-compose.yml")
        self.logs = logs

    def _compose(self, *args):
        return ["docker", "compose", "--env-file", self.envfile, "-p", self.project,
                "-f", self.compose, *args]

    def _post(self, path, data, user, password):
        req = urllib.request.Request(f"{self.host}{path}",
                                     data=urllib.parse.urlencode(data).encode(), method="POST")
        cred = base64.b64encode(f"{user}:{password}".encode()).decode()
        req.add_header("Authorization", f"Basic {cred}")
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
            return json.loads(body) if body else {}

    def up(self):
        fd = os.open(self.envfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(f"SONAR_DB_PASSWORD={secrets.token_hex(16)}\nQSD_SONAR_PORT={self.port}\n")
        log(f"starting SonarQube as {self.project} on {self.host} (a cold start is ~2 minutes)")
        if run(self._compose("up", "-d"), os.path.join(self.logs, "sonar-up.log")) != 0:
            raise SonarError("docker compose up failed, see logs/sonar-up.log")
        for _ in range(72):
            try:
                with urllib.request.urlopen(f"{self.host}/api/system/status", timeout=5) as r:
                    if json.load(r).get("status") == "UP":
                        break
            except (OSError, ValueError):
                pass
            _pause(5)
        else:
            raise SonarError("SonarQube never reached UP")
        # The image's documented first-boot login mints a user token (an analysis
        # token is refused on hotspots); then the password is rotated so no other
        # local user can log in with the default while source is loaded.
        self.token = self._post("/api/user_tokens/generate",
                                {"name": f"qsd-{os.getpid()}", "type": "USER_TOKEN"},
                                "admin", "admin")["token"]
        self._post("/api/users/change_password",
                   {"login": "admin", "previousPassword": "admin",
                    "password": secrets.token_urlsafe(24) + "aA1!"}, self.token, "")

    def scan(self, path, key, logfile, extra=()):
        log(f"SonarQube: {key}")
        _reject_dangerous_sonar_properties(path)
        # Joins the compose network (no host networking), mounts the source
        # read-only, and takes the token from the environment, not argv.
        cmd = ["docker", "run", "--rm", "--network", f"{self.project}_default",
               "-v", f"{path}:/usr/src:ro", "-e", "SONAR_HOST_URL=http://sonarqube:9000",
               "-e", "SONAR_TOKEN", SCANNER_IMAGE,
               f"-Dsonar.projectKey={key}", "-Dsonar.scm.disabled=true",
               # A sonar-project.properties in the checkout could otherwise set the host
               # or an executable that runs with SONAR_TOKEN; pin/clear those here.
               "-Dsonar.host.url=http://sonarqube:9000",
               "-Dsonar.working.directory=/tmp/.scannerwork",
               # The scanner reuses a cached engine/plugin jar from its user home, so a
               # checkout that moved it to /usr/src could make the JVM (which holds
               # SONAR_TOKEN) run checkout-supplied code. Pinned here: the command line wins.
               "-Dsonar.userHome=/tmp/.sonar",
               # The image's own node, never a checkout-supplied binary. This property takes a
               # PATH: the bare command name `node` is read as a file name and the JavaScript /
               # TypeScript analysis fails with "Node.js executable file does not exist".
               "-Dsonar.nodejs.executable=/usr/bin/node"]
        cmd.extend(extra)
        if not os.path.exists(os.path.join(path, "sonar-project.properties")) \
                and not any(str(a).startswith("-Dsonar.sources=") for a in extra):
            cmd.append("-Dsonar.sources=.")
        rc = run(cmd, logfile, env={**os.environ, "SONAR_TOKEN": self.token})
        with open(logfile, encoding="utf-8", errors="replace") as fh:
            ok = "ANALYSIS SUCCESSFUL" in fh.read()
        if rc != 0 or not ok:
            raise SonarError(f"analysis failed, see logs/{os.path.basename(logfile)}")

    def wait(self, key, timeout=900):
        """The compute engine processes asynchronously; the API is empty until it has."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            ce = api(self.host, self.token, "/api/ce/component", {"component": key})
            current = (ce.get("current") or {}).get("status")
            if not ce.get("queue") and current in ("SUCCESS", "FAILED", "CANCELED"):
                if current != "SUCCESS":
                    raise SonarError(f"compute engine finished {current}")
                return
            _pause(5)
        raise SonarError("compute engine did not finish in time")

    def export(self, key, raw):
        """Write issues/hotspots/measures, with totals, so the digest can run offline."""
        issues, total = fetch_all(self.host, self.token, "/api/issues/search",
                                  {"components": key, "resolved": "false"}, "issues")
        try:
            hs, htotal = fetch_all(self.host, self.token, "/api/hotspots/search",
                                   {"project": key, "status": "TO_REVIEW"}, "hotspots")
            hotspots = {"hotspots": hs, "total": htotal}
        except Forbidden:
            hotspots = {"hotspots": [], "error": "forbidden: token is not a user token"}
        measures = api(self.host, self.token, "/api/measures/component",
                       {"component": key, "metricKeys": MEASURE_KEYS})
        issues_doc = {"issues": issues, "total": total}
        waived, err = waived_count(self.host, self.token, key)
        issues_doc["suppressed"] = waived or 0
        if waived is None:
            issues_doc["suppressed_error"] = err
        out = {}
        for name, doc in (("issues", issues_doc),
                          ("hotspots", hotspots), ("measures", measures)):
            path = os.path.join(raw, f"sonar-{key}-{name}.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            out[name] = path
        return out

    def down(self):
        log(f"tearing down {self.project}")
        rc = run(self._compose("down", "-v"), os.path.join(self.logs, "sonar-down.log"))
        shutil.rmtree(self.secret_dir, ignore_errors=True)
        if rc != 0:
            warn(f"teardown failed; remove it by hand: docker compose -p {self.project} down -v")


# --------------------------------------------------------------------------
# Snyk. Exit codes carry meaning: 0 clean, 1 found, 3 nothing to scan, else failed.
# --------------------------------------------------------------------------

def snyk(args, cwd, out, logfile, severity):
    """Returns "" on success, else the reason the product was not scanned."""
    rc = run(["snyk", *args, f"--severity-threshold={severity}", f"--json-file-output={out}"],
             logfile, cwd=cwd)
    if rc == 0 and not _nonempty(out) and args[:2] == ["code", "test"]:
        # A clean `snyk code test` writes no file. Record it as an empty SARIF
        # run, which the parser recognises, rather than an arbitrary `{}`.
        with open(out, "w") as fh:
            json.dump({"runs": []}, fh)
        return ""
    if rc in (0, 1) and _nonempty(out):
        return ""
    _rm(out)  # never leave a truncated file that would read as a short result
    return {3: "nothing to scan"}.get(rc, f"snyk exited {rc}, see logs")


def helm_charts(project):
    """The project's charts as a list: `helm` is one {chart, values, extra_manifests} or a list."""
    helm = project.get("helm")
    if not helm:
        return []
    return list(helm) if isinstance(helm, list) else [helm]


def _chart_slug(chart):
    return re.sub(r"[^A-Za-z0-9]+", "-", chart).strip("-") or "chart"


def _check_helm(project):
    name, helm = project.get("name", ""), project.get("helm")
    if helm is None or helm == {}:
        return
    if isinstance(helm, list) and not helm:
        raise ConfigError(f"{name}: helm list is empty")
    seen = set()
    for h in helm if isinstance(helm, list) else [helm]:
        if not isinstance(h, dict) or not isinstance(h.get("chart"), str) or not h["chart"]:
            raise ConfigError(f"{name}: each helm entry needs a `chart` path")
        if set(h) - {"chart", "values", "extra_manifests"}:
            raise ConfigError(f"{name}: helm entry {h['chart']!r} has unknown keys "
                              f"{sorted(set(h) - {'chart', 'values', 'extra_manifests'})}")
        values = h.get("values") or []
        if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
            raise ConfigError(f"{name}: helm entry {h['chart']!r}: `values` must be a list of paths")
        if h.get("extra_manifests") is not None and not isinstance(h["extra_manifests"], str):
            raise ConfigError(f"{name}: helm entry {h['chart']!r}: `extra_manifests` must be a path")
        if _chart_slug(h["chart"]) in seen:
            raise ConfigError(f"{name}: helm chart {h['chart']!r} is listed twice")
        seen.add(_chart_slug(h["chart"]))


def render_helm(proj, root, logfile):
    """Return (state, dir_or_reason): nochart | rendered | failed.

    `snyk iac test` cannot parse Go templates: a raw chart tree either fails
    loudly or, worse, exits 0 having scanned the one plain manifest beside it.
    The render goes to a private temp dir that the caller removes, because a
    chart rendered with real values can contain Secret manifests.

    Several charts render side by side. The first keeps the names a single chart always had
    (`chart.yaml`, extra manifests as-is) so its findings keep their locations; each further
    chart is prefixed with its slug. A name written twice fails the render rather than
    silently dropping a manifest from the scan.
    """
    charts = helm_charts(proj)
    if not charts:
        return "nochart", root
    if not have("helm"):
        return "failed", "helm not on PATH"
    dest = tempfile.mkdtemp(prefix="qsd-render-")
    with open(logfile, "w") as err:
        for i, helm in enumerate(charts):
            prefix = "" if i == 0 else _chart_slug(helm["chart"]) + "-"
            cmd = ["helm", "template", "release", _inside(root, helm["chart"])]
            for v in helm.get("values") or []:
                cmd += ["-f", _inside(root, v)]
            target = os.path.join(dest, "chart.yaml" if i == 0 else f"chart-{prefix[:-1]}.yaml")
            if os.path.exists(target):
                shutil.rmtree(dest, ignore_errors=True)
                return "failed", f"render name collision: {os.path.basename(target)} already written"
            with open(target, "w") as out:
                if _subprocess_run(cmd, stdout=out, stderr=err).returncode != 0:
                    shutil.rmtree(dest, ignore_errors=True)
                    return "failed", f"helm template failed for {helm['chart']}, see logs"
            extra = helm.get("extra_manifests")
            if extra:
                src = _inside(root, extra)
                for f in os.listdir(src) if os.path.isdir(src) else []:
                    if f.endswith((".yaml", ".yml")):
                        to = os.path.join(dest, prefix + f)
                        if os.path.exists(to):
                            shutil.rmtree(dest, ignore_errors=True)
                            return "failed", f"render name collision: {prefix + f} already written"
                        shutil.copy(os.path.join(src, f), to)
    return "rendered", dest


# --------------------------------------------------------------------------

def _python_shim():
    """Snyk shells out to `python` for Poetry projects; some systems ship only python3."""
    if have("python") or not have("python3"):
        return None
    shim = tempfile.mkdtemp(prefix="qsd-py-")
    os.symlink(shutil.which("python3"), os.path.join(shim, "python"))
    os.environ["PATH"] = f"{shim}{os.pathsep}{os.environ.get('PATH', '')}"
    return shim


def scan(config, base, out_dir, version="", tools=TOOLS, jobs=1):
    """Run every enabled tool for every project. Returns (manifest, run_dir).

    `jobs` > 1 runs different tools at the same time (SonarQube, Snyk, Trivy, ...), but never
    two runs of one tool, so a scanner's API and local cache see the same load as a serial run.
    Each job writes into its own dicts, merged afterwards in the serial order, so the manifest
    does not depend on `jobs`.
    """
    if not isinstance(jobs, int) or jobs < 1:
        raise ConfigError("jobs must be a positive integer")
    validate(config, base)
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    run_dir = os.path.join(out_dir, f"run-{stamp}-{secrets.token_hex(3)}")
    os.mkdir(run_dir, 0o700)  # fresh: fails rather than reuse an old run
    raw, logs = os.path.join(run_dir, "raw"), os.path.join(run_dir, "logs")
    os.mkdir(raw, 0o700)
    os.mkdir(logs, 0o700)
    old_umask = os.umask(0o077)  # raw outputs and logs can hold code and secrets

    settings = {"snyk_severity": config.get("snyk_severity", "high"),
                "trivy_severity": config.get("trivy_severity", "CRITICAL,HIGH"),
                "semgrep": _semgrep_label(config.get("semgrep_mode", "auto")),
                "semgrep_mode": config.get("semgrep_mode", "auto"),
                "semgrep_partial_is_gap": bool(config.get("semgrep_partial_is_gap", False)),
                "tools": ",".join(tools),
                # Digests actually referenced this run — pin ≠ what ran if PATH wins.
                "images": {
                    "sonar_scanner": SCANNER_IMAGE,
                    "clamav": CLAMAV_IMAGE,
                    "gitleaks": GITLEAKS_IMAGE,
                    "osv": OSV_IMAGE,
                    "zizmor": ZIZMOR_IMAGE,
                },
                "runners": {}}
    projects = []
    for p in config["projects"]:
        path = os.path.realpath(os.path.join(base, p["path"]))
        sha, dirty = git_sha(path)
        projects.append({"cfg": p, "path": path, "name": p["name"], "out": {
            "name": p["name"], "label": p.get("label") or p["name"],
            "repo": p.get("repo", ""), "commit": sha, "commit_dirty": dirty, "notes": {},
            "semgrep_partial_is_gap": bool(config.get("semgrep_partial_is_gap", False))}})
        # Only when set, so a config without it writes the same manifest as before.
        if semgrep_excludes(p):
            projects[-1]["out"]["semgrep_exclude"] = semgrep_excludes(p)

    shim = _python_shim() if "snyk" in tools else None
    sonar_box = []
    _STOP.clear()
    try:
        # Per project, in the order the serial run wrote them: SonarQube, the stubs for
        # skipped tools, then each tool.
        parts = {pr["name"]: [] for pr in projects}
        items = []
        if "sonarqube" in tools:
            sonar_parts = {pr["name"]: ({}, {}) for pr in projects}
            for pr in projects:
                parts[pr["name"]].append(sonar_parts[pr["name"]])
            items.append(("sonarqube", lambda: _sonar_lane(projects, raw, logs, sonar_parts,
                                                           sonar_box)))
        for pr in projects:
            skipped = ({}, {})
            _register_skipped(*skipped, tools, pr["cfg"], os.path.join(raw, pr["name"]))
            parts[pr["name"]].append(skipped)
        by_tool, job_settings = {}, []
        for pr in projects:
            for tool, job in _project_jobs(pr, raw, logs, tools, settings):
                part = ({}, {})
                parts[pr["name"]].append(part)
                # Tools record which runner they used in settings["runners"]: a private copy
                # per job, folded back below in the serial order.
                mine = {**settings, "runners": {}}
                job_settings.append(mine)
                by_tool.setdefault(tool, []).append(
                    (tool, lambda job=job, part=part, mine=mine: job(*part, mine)))
        # Tool-major order, so the first free workers go to different tools.
        for tool in TOOLS:
            items += by_tool.get(tool, [])
        _run_jobs(items, jobs)
        for mine in job_settings:
            settings["runners"].update(mine["runners"])
        for pr in projects:
            out = pr["out"]
            for part_out, part_notes in parts[pr["name"]]:
                _merge(out, out["notes"], part_out, part_notes)
            _set_coverage(pr)
    finally:
        _STOP.clear()                       # every job has ended: teardown must run
        sonar = sonar_box[0] if sonar_box else None
        if sonar:
            sonar.down()
        if shim:
            shutil.rmtree(shim, ignore_errors=True)
        os.umask(old_umask)

    manifest = {"title": config.get("title", ""), "version": version, "settings": settings,
                "projects": [pr["out"] for pr in projects]}
    if config.get("ignore_file"):
        manifest["ignore_file"] = os.path.realpath(os.path.join(base, config["ignore_file"]))
    return manifest, run_dir


def _run_jobs(items, jobs):
    """Run (tool, fn) items, at most `jobs` at once and one per tool; re-raise the first error.

    A job is started only when its tool is free, so no worker sits blocked waiting for one.
    On an error or Ctrl-C nothing new starts and running jobs stop at their next subprocess
    or poll; this returns only once every job has ended, so teardown never races a job.
    """
    if jobs <= 1:
        for _, fn in items:
            fn()
        return
    queues = {}
    for tool, fn in items:
        queues.setdefault(tool, deque()).append(fn)
    running, error = {}, None
    pool = ThreadPoolExecutor(max_workers=jobs)
    try:
        while True:
            try:
                if error is None:
                    busy = set(running.values())
                    for tool, queue in queues.items():
                        if len(running) >= jobs:
                            break
                        if queue and tool not in busy:
                            running[pool.submit(queue.popleft())] = tool
                            busy.add(tool)
                if not running:
                    break
                done, _ = wait(running, return_when=FIRST_COMPLETED)
                for f in done:
                    del running[f]
                    if error is None and f.exception() is not None:
                        error = f.exception()
                        _STOP.set()
            except BaseException as exc:    # Ctrl-C lands in this (the main) thread
                if error is None:
                    error = exc
                _STOP.set()
    finally:
        pool.shutdown(wait=True)
    if error is not None:
        raise error


def _sonar_lane(projects, raw, logs, parts, box):
    """Start SonarQube, scan, wait and export every project. Writes only into `parts`."""
    if not have("docker"):
        for pr in projects:
            out, notes = parts[pr["name"]]
            out["sonarqube"] = {}
            notes["SonarQube"] = "docker not on PATH"
        return
    sonar = Sonar(logs)
    box.append(sonar)                       # torn down by scan(), whatever happens here
    errors = (SonarError, OSError, ValueError, KeyError)

    def fail(pr, exc):
        warn(f"SonarQube {pr['name']}: {exc}")
        out, notes = parts[pr["name"]]
        out["sonarqube"] = {}
        notes["SonarQube"] = str(exc)
    try:
        sonar.up()
    except errors as exc:  # the server itself is down: every project is affected
        for pr in projects:
            fail(pr, exc)
        return
    # One project's problem (say, a refused sonar-project.properties) is
    # that project's gap, not everyone's.
    scanned = []
    for pr in projects:
        key = pr["cfg"].get("sonar_project_key") or pr["name"]
        try:
            sonar.scan(pr["path"], key, os.path.join(logs, f"{pr['name']}.sonar.log"),
                       pr["cfg"].get("sonar_args") or ())
            scanned.append(pr)
        except errors as exc:
            fail(pr, exc)
    for pr in scanned:
        key = pr["cfg"].get("sonar_project_key") or pr["name"]
        try:
            sonar.wait(key)
            parts[pr["name"]][0]["sonarqube"] = sonar.export(key, raw)
        except errors as exc:
            fail(pr, exc)


def _project_jobs(pr, raw, logs, tools, settings):
    """One (tool, job) per enabled tool. A job writes only into the `out`, `notes` and `settings`
    it is given, never into shared state."""
    cfg, path, name = pr["cfg"], pr["path"], pr["name"]
    stem = os.path.join(raw, name)

    def lg(tool):
        return os.path.join(logs, f"{name}.{tool}.log")

    jobs = []

    if "snyk" in tools:
        def job_snyk(out, notes, settings):
            products = {"Open Source": f"{stem}-snyk-oss.json", "Code": f"{stem}-snyk-code.json",
                        "IaC": f"{stem}-snyk-iac.json"}
            if cfg.get("image"):
                products["Container"] = f"{stem}-snyk-container.json"
            out["snyk"] = dict(products)
            if not have("snyk"):
                for p in products:
                    notes[f"Snyk {p}"] = "snyk not on PATH"
            else:
                log(f"Snyk: {name}")
                sev = settings["snyk_severity"]
                # --fail-fast turns a partially scanned --all-projects run into a
                # failure instead of a complete-looking partial result.
                oss = cfg.get("snyk_open_source_args") or ["--all-projects", "--fail-fast"]
                for prod, args in (("Open Source", ["test", *oss]), ("Code", ["code", "test"])):
                    why = snyk(args, path, products[prod], lg(f"snyk-{prod.split()[0].lower()}"), sev)
                    if why:
                        notes[f"Snyk {prod}"] = why
                state, where = render_helm(cfg, path, lg("helm"))
                if state == "failed":
                    notes["Snyk IaC"] = where
                    _rm(products["IaC"])
                else:
                    try:
                        # snyk iac refuses a target outside cwd, so run inside the render.
                        why = snyk(["iac", "test", "."], where, products["IaC"], lg("snyk-iac"), sev)
                        if why:
                            notes["Snyk IaC"] = why
                    finally:
                        if state == "rendered":
                            shutil.rmtree(where, ignore_errors=True)
                if cfg.get("image"):
                    why = snyk(["container", "test", cfg["image"]], path, products["Container"],
                               lg("snyk-container"), sev)
                    if why:
                        notes["Snyk Container"] = why
        jobs.append(("snyk", job_snyk))

    if "trivy" in tools:
        def job_trivy(out, notes, settings):
            out["trivy"] = {"Config": f"{stem}-trivy-config.json"}
            charts = helm_charts(cfg)
            if charts:
                out["trivy"]["Chart"] = f"{stem}-trivy-chart.json"
            if not have("trivy"):
                for t in out["trivy"]:
                    notes[f"Trivy {t}"] = "trivy not on PATH"
            else:
                log(f"Trivy: {name}")
                base = ["config", "--quiet", "--severity", settings["trivy_severity"],
                        "--format", "json", "--output"]
                _trivy(base + [out["trivy"]["Config"], path], out["trivy"]["Config"],
                       lg("trivy-config"), notes, "Trivy Config")
                if len(charts) == 1:
                    helm = charts[0]
                    cmd = base + [out["trivy"]["Chart"]]
                    for v in helm.get("values") or []:
                        cmd += ["--helm-values", _inside(path, v)]
                    _trivy(cmd + [_inside(path, helm["chart"])], out["trivy"]["Chart"],
                           lg("trivy-chart"), notes, "Trivy Chart")
                elif charts:
                    _trivy_charts(base, path, charts, out["trivy"]["Chart"], lg, notes)
        jobs.append(("trivy", job_trivy))

    if "semgrep" in tools:
        def job_semgrep(out, notes, settings):
            out["semgrep"] = f"{stem}-semgrep.json"
            if not have("semgrep"):
                notes["Semgrep"] = "semgrep not on PATH"
            else:
                _semgrep(cfg, path, out["semgrep"], lg("semgrep"), notes, settings["semgrep_mode"])
        jobs.append(("semgrep", job_semgrep))

    if "dependabot" in tools:
        def job_dependabot(out, notes, settings):
            out["dependabot"] = f"{stem}-dependabot.json"
            if not cfg.get("repo"):
                notes["Dependabot"] = "no `repo` (owner/name) in config"
            elif not have("gh"):
                notes["Dependabot"] = "gh not on PATH"
            else:
                log(f"Dependabot: {cfg['repo']}")
                # Open findings plus waived ones (dismissed, auto-dismissed). `fixed` alerts are
                # left out on purpose: they are the whole history and are not waivers.
                with open(out["dependabot"], "w") as fh, open(lg("dependabot"), "w") as err:
                    rc = _subprocess_run(_dependabot_cmd(cfg["repo"]), stdout=fh, stderr=err).returncode
                if rc != 0:
                    notes["Dependabot"] = f"gh api exited {rc}, see logs"
                    _rm(out["dependabot"])
        jobs.append(("dependabot", job_dependabot))

    if "osv" in tools:
        def job_osv(out, notes, settings):
            out["osv"] = {"path": f"{stem}-osv.json"}
            _osv(cfg, path, out["osv"], lg("osv"), notes, settings)
        jobs.append(("osv", job_osv))

    if "zizmor" in tools:
        def job_zizmor(out, notes, settings):
            out["zizmor"] = {"path": f"{stem}-zizmor.json"}
            _zizmor(path, out["zizmor"], lg("zizmor"), notes, settings)
        jobs.append(("zizmor", job_zizmor))

    if "clamav" in tools:
        def job_clamav(out, notes, settings):
            out["clamav"] = f"{stem}-clamav.txt"
            _clamav(path, out["clamav"], lg("clamav"), notes, settings)
        jobs.append(("clamav", job_clamav))

    if "gitleaks" in tools:
        def job_gitleaks(out, notes, settings):
            out["gitleaks"] = f"{stem}-gitleaks.json"
            _gitleaks(cfg, path, out["gitleaks"], lg("gitleaks"), notes, settings)
        jobs.append(("gitleaks", job_gitleaks))

    if "guarddog" in tools:
        def job_guarddog(out, notes, settings):
            if cfg.get("guarddog"):
                out["guarddog"] = {}
                for i, g in enumerate(cfg["guarddog"]):
                    label = g["manifest"]
                    dest = f"{stem}-guarddog-{i}.json"
                    out["guarddog"][label] = {"path": dest, "ecosystem": g["ecosystem"],
                                              "manifest": g["manifest"]}
                    _guarddog(g, path, dest, lg(f"guarddog-{i}"), notes, f"GuardDog {label}")
            else:
                # Still list the source so a missing GuardDog config is not invisible.
                out["guarddog"] = {"(not configured)": {
                    "path": f"{stem}-guarddog.json", "ecosystem": "", "manifest": "(not configured)"}}
                notes["GuardDog (not configured)"] = "not configured: no `guarddog` list in this project"
                out.setdefault("skipped", []).append("GuardDog (not configured)")
        jobs.append(("guarddog", job_guarddog))
    return jobs


def _merge(out, notes, part_out, part_notes):
    """Fold one job's output into the project's, as the serial run wrote it."""
    for k, v in part_out.items():
        if k == "skipped":
            have_ = out.setdefault("skipped", [])
            have_.extend(x for x in v if x not in have_)
        else:
            out[k] = v
    notes.update(part_notes)


def _set_coverage(pr):
    cfg, path, out = pr["cfg"], pr["path"], pr["out"]
    if cfg.get("coverage"):
        # Relative: a file inside the checkout. Absolute: a file produced elsewhere
        # (a CI artifact, a summary rebuilt from a PR comment); it is only parsed.
        out["coverage"] = (cfg["coverage"] if os.path.isabs(cfg["coverage"])
                           else _inside(path, cfg["coverage"]))


def _trivy(args, out, logfile, notes, source):
    # `trivy config` exits 0 even with findings, so any nonzero is a real failure.
    rc = run(["trivy", *args], logfile)
    if rc != 0 or not _nonempty(out):
        notes[source] = f"trivy exited {rc}, see logs"
        _rm(out)


def _trivy_charts(base, path, charts, out, lg, notes):
    """Scan each chart on its own and merge them into the one `Trivy Chart` output.

    Trivy reports chart-relative targets (`templates/x.yaml`), so two charts can name the same
    file. The first chart keeps its targets, as a single chart always had them; each further
    chart's targets are prefixed with its chart path. Any chart failing is a gap for the whole
    source: a merged output missing one chart must not read as complete.
    """
    results = []
    for i, helm in enumerate(charts):
        part = f"{out[:-len('.json')]}-{i}.json"
        cmd = base + [part]
        for v in helm.get("values") or []:
            cmd += ["--helm-values", _inside(path, v)]
        tag = "trivy-chart" if i == 0 else f"trivy-chart-{i}"
        _trivy(cmd + [_inside(path, helm["chart"])], part, lg(tag), notes, "Trivy Chart")
        if "Trivy Chart" in notes:
            notes["Trivy Chart"] += f" ({helm['chart']})"
            _rm(out)
            return
        with open(part) as fh:
            doc = json.load(fh)
        for r in doc.get("Results") or []:
            if i and r.get("Target"):
                r["Target"] = f"{helm['chart'].rstrip('/')}/{r['Target']}"
            results.append(r)
    with open(out, "w") as fh:
        json.dump({"SchemaVersion": 2, "Results": results}, fh)


def _semgrep_label(mode):
    has_token = bool(os.environ.get("SEMGREP_APP_TOKEN"))
    if mode == "public" or (mode == "auto" and not has_token):
        return "public ruleset"
    return "org policy (semgrep ci)" if has_token else "not scanned: SEMGREP_APP_TOKEN not set"


def _semgrep(cfg, path, out, logfile, notes, mode="auto"):
    env = {k: v for k, v in os.environ.items() if k not in _DIFF_AWARE_ENV}
    if mode == "public":
        env.pop("SEMGREP_APP_TOKEN", None)
    if mode == "ci" and not env.get("SEMGREP_APP_TOKEN"):
        # A trend must not silently switch rulesets under one "Semgrep" label.
        notes["Semgrep"] = "SEMGREP_APP_TOKEN not set (semgrep_mode is ci)"
        return
    if env.get("SEMGREP_APP_TOKEN"):
        # `semgrep ci` applies your organisation's policy (Code + Supply Chain).
        if cfg.get("repo"):
            sha, _ = git_sha(path)
            env.update(SEMGREP_REPO_NAME=cfg["repo"],
                       SEMGREP_REPO_URL=f"https://github.com/{cfg['repo']}",
                       SEMGREP_COMMIT=sha)
        if cfg.get("semgrep_branch"):
            env["SEMGREP_BRANCH"] = str(cfg["semgrep_branch"])
        cmd = ["semgrep", "ci", "--code", "--supply-chain", "--json",
               f"--json-output={out}", "--metrics=off"]
    else:
        cmd = ["semgrep", "scan", "--config", cfg.get("semgrep_config", "p/default"), "--json",
               f"--json-output={out}", "--metrics=off"]
    # One argument each (`--exclude=PATTERN`), so a pattern can never become another flag.
    cmd += [f"--exclude={e['pattern']}" for e in semgrep_excludes(cfg)]
    log(f"Semgrep: {cfg['name']}")
    rc = run(cmd, logfile, cwd=path, env=env)
    if rc not in (0, 1) or not _nonempty(out):
        notes["Semgrep"] = f"semgrep exited {rc}, see logs"
        _rm(out)


DEPENDABOT_STATES = "open,dismissed,auto_dismissed"


def _dependabot_cmd(repo):
    # GitHub silently ignores an unknown `state` and returns no alerts (not an error), so
    # the exact string is pinned by a test.
    return ["gh", "api", f"/repos/{repo}/dependabot/alerts?state={DEPENDABOT_STATES}&per_page=100",
            "--paginate"]


def _register_skipped(out, notes, tools, cfg, stem):
    """Stub every disabled tool so digest still lists it (optional, not collected)."""
    skip = "skipped: not in --tools"
    out.setdefault("skipped", [])

    def mark(source, note=skip):
        """Optional is recorded structurally: a note's wording never makes a gap optional."""
        notes.setdefault(source, note)
        if source not in out["skipped"]:
            out["skipped"].append(source)
    if "sonarqube" not in tools:
        out.setdefault("sonarqube", {})
        mark("SonarQube")
    if "snyk" not in tools:
        products = {"Open Source": f"{stem}-snyk-oss.json", "Code": f"{stem}-snyk-code.json",
                    "IaC": f"{stem}-snyk-iac.json"}
        if cfg.get("image"):
            products["Container"] = f"{stem}-snyk-container.json"
        out["snyk"] = products
        for p in products:
            mark(f"Snyk {p}")
    if "trivy" not in tools:
        out["trivy"] = {"Config": f"{stem}-trivy-config.json"}
        if helm_charts(cfg):
            out["trivy"]["Chart"] = f"{stem}-trivy-chart.json"
        for t in out["trivy"]:
            mark(f"Trivy {t}")
    if "semgrep" not in tools:
        out["semgrep"] = f"{stem}-semgrep.json"
        mark("Semgrep")
    if "dependabot" not in tools:
        out["dependabot"] = f"{stem}-dependabot.json"
        mark("Dependabot")
    if "osv" not in tools:
        out["osv"] = {"path": f"{stem}-osv.json"}
        mark("OSV-Scanner")
    if "zizmor" not in tools:
        out["zizmor"] = {"path": f"{stem}-zizmor.json"}
        mark("zizmor")
    if "clamav" not in tools:
        out["clamav"] = f"{stem}-clamav.txt"
        mark("ClamAV")
    if "gitleaks" not in tools:
        out["gitleaks"] = f"{stem}-gitleaks.json"
        mark("Gitleaks")
    if "guarddog" not in tools:
        if cfg.get("guarddog"):
            out["guarddog"] = {}
            for i, g in enumerate(cfg["guarddog"]):
                label = g["manifest"]
                out["guarddog"][label] = {"path": f"{stem}-guarddog-{i}.json",
                                          "ecosystem": g["ecosystem"], "manifest": label}
                mark(f"GuardDog {label}")
        else:
            out["guarddog"] = {"(not configured)": {
                "path": f"{stem}-guarddog.json", "ecosystem": "", "manifest": "(not configured)"}}
            mark("GuardDog (not configured)")


def _clamav(path, out, logfile, notes, settings=None):
    """Native clamscan when it has a database; otherwise the official image,
    which refreshes its signatures in the same container before scanning."""
    native = have("clamscan") and _clamav_db_ready()
    if native:
        cmd, cwd = ["clamscan", "-r", "--infected", "--stdout", "."], path
        runner = "native"
    elif have("docker"):
        # freshclam failure must not silently look like a clean scan: the marker
        # line is what the parser turns into an incomplete source.
        cmd = ["docker", "run", "--rm", "--platform", "linux/amd64", "--entrypoint", "sh",
               "-v", f"{path}:/scan:ro", CLAMAV_IMAGE, "-c",
               "if ! freshclam --quiet >/dev/null 2>&1; then "
               "echo '# qsd: freshclam failed'; fi; "
               "cd /scan && clamscan -r --infected --stdout ."]
        cwd = None
        runner = "container"
    else:
        notes["ClamAV"] = "neither clamscan (with a database) nor docker available"
        return
    if settings is not None:
        settings.setdefault("runners", {})["clamav"] = runner
    log("ClamAV: " + ("clamscan" if native else "clamav/clamav container"))
    with open(out, "w", encoding="utf-8") as fh, open(logfile, "w") as err:
        fh.write(f"# qsd clamav {'native' if native else CLAMAV_IMAGE}\n")
        fh.flush()
        rc = _subprocess_run(cmd, cwd=cwd, stdout=fh, stderr=err).returncode
    # 0 clean, 1 found; 2 is an error and its partial output would read as clean.
    if rc not in (0, 1):
        notes["ClamAV"] = f"clamscan exited {rc}, see logs"
        _rm(out)


def _clamav_db_ready():
    try:
        r = subprocess.run(["clamscan", "--version"], capture_output=True, text=True, timeout=30)
        # "ClamAV 1.x/<db version>/<date>" carries a database version only when one is loaded.
        return r.returncode == 0 and r.stdout.count("/") >= 2
    except (OSError, subprocess.SubprocessError):
        return False


def _guarddog(g, path, out, logfile, notes, source):
    if g.get("ecosystem") not in GUARDDOG_ECOSYSTEMS:
        notes[source] = f"unsupported ecosystem {g.get('ecosystem')!r}"
        return
    if not have("guarddog"):
        notes[source] = "guarddog not on PATH"
        return
    manifest = _inside(path, g["manifest"])
    log(f"GuardDog: {g['ecosystem']} {g['manifest']}")
    with open(out, "w") as fh, open(logfile, "w") as err:
        rc = _subprocess_run(["guarddog", g["ecosystem"], "verify", manifest,
                             "--output-format", "json"], stdout=fh, stderr=err).returncode
    if rc != 0 or not _nonempty(out):
        notes[source] = f"guarddog exited {rc}, see logs"
        _rm(out)


def _git_mounts(path):
    """`-v` arguments that make git work in a container for a worktree or a submodule.

    In those checkouts `.git` is a FILE (`gitdir: <path>`) pointing outside the folder:
    an absolute path for a worktree, a relative one for a submodule. Mounting only the
    checkout leaves git inside the container with "not a git repository". The git
    directory (and the common one a worktree shares) is mounted read-only at the path
    the `.git` file expects. A plain repository (`.git` is a directory) needs nothing.
    """
    dotgit = os.path.join(path, ".git")
    if not os.path.isfile(dotgit):
        return []
    with open(dotgit, encoding="utf-8", errors="replace") as fh:
        m = re.search(r"^gitdir:\s*(.+?)\s*$", fh.read(), re.MULTILINE)
    if not m:
        return []
    raw = m.group(1)
    host = raw if os.path.isabs(raw) else os.path.normpath(os.path.join(path, raw))
    inside = raw if os.path.isabs(raw) else os.path.normpath(os.path.join("/repo", raw))
    mounts = [(host, inside)]
    try:
        with open(os.path.join(host, "commondir"), encoding="utf-8") as fh:
            common = fh.read().strip()
        mounts.append((common if os.path.isabs(common) else os.path.normpath(os.path.join(host, common)),
                       common if os.path.isabs(common) else os.path.normpath(os.path.join(inside, common))))
    except OSError:
        pass
    args = []
    for h, c in mounts:
        # A git directory nested in another mounted one (a worktree inside its common dir)
        # is already visible there.
        if os.path.isdir(h) and not any(h != o and h.startswith(o + os.sep) and c.startswith(oc + os.sep)
                                        for o, oc in mounts):
            args += ["-v", f"{h}:{c}:ro"]
    return args


def _gitleaks(cfg, path, out, logfile, notes, settings=None):
    """Full git history when the checkout is a repository, the files otherwise.

    The free MIT CLI needs no licence key (only gitleaks-action does, for
    organisation repos). --redact keeps secrets out of the report, and
    --exit-code 0 makes any nonzero exit a real failure rather than "found".
    The repo's own .gitleaks.toml / .gitleaksignore apply as usual.
    """
    git = os.path.isdir(os.path.join(path, ".git")) or os.path.isfile(os.path.join(path, ".git"))
    mode = cfg.get("gitleaks_mode") or ("git" if git else "dir")
    if mode not in ("git", "dir"):
        notes["Gitleaks"] = f"unsupported gitleaks_mode {mode!r}"
        return
    args = ["--redact", "--exit-code", "0", "--report-format", "json",
            "--no-banner", "--log-level", "error"]
    if mode == "git" and cfg.get("gitleaks_log_opts"):
        args.append(f"--log-opts={cfg['gitleaks_log_opts']}")
    if have("gitleaks"):
        cmd, target, runner = ["gitleaks", mode, path, "--report-path", out, *args], None, "native"
        log(f"Gitleaks: {mode} (native)")
    elif have("docker"):
        # The report goes to stdout so the container never writes to the host.
        cmd = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
               "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory",
               "-e", "GIT_CONFIG_VALUE_0=*", "-v", f"{path}:/repo:ro", *_git_mounts(path),
               GITLEAKS_IMAGE, mode, "/repo", "--report-path", "/dev/stdout", *args]
        target, runner = out, "container"
        log(f"Gitleaks: {mode} (container)")
    else:
        notes["Gitleaks"] = "neither gitleaks nor docker available"
        return
    if settings is not None:
        settings.setdefault("runners", {})["gitleaks"] = runner
    if target:
        with open(target, "w") as fh, open(logfile, "w") as err:
            rc = _subprocess_run(cmd, stdout=fh, stderr=err).returncode
    else:
        rc = run(cmd, logfile)
    if rc != 0 or not _nonempty(out):
        notes["Gitleaks"] = f"gitleaks exited {rc}, see logs"
        _rm(out)


def _native_or_container(tool, image, path, args, target_args):
    """(cmd, root, runner): the native CLI on `path`, else the pinned image with the
    checkout mounted read-only. Output always goes to stdout."""
    if have(tool):
        return [tool, *args, *target_args(path)], path, "native"
    if have("docker"):
        return (["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                 "-v", f"{path}:/src:ro", image, *args, *target_args("/src")], "/src",
                "container")
    return None, None, None


def _capture(cmd, out, logfile):
    with open(out, "w") as fh, open(logfile, "w") as err:
        return _subprocess_run(cmd, stdout=fh, stderr=err).returncode


def _log_has(logfile, text):
    try:
        with open(logfile, encoding="utf-8", errors="replace") as fh:
            return text in fh.read()
    except OSError:
        return False


def _osv(cfg, path, spec, logfile, notes, settings=None):
    """Queries osv.dev with package names and versions (not code). Set
    `osv_offline` to use downloaded databases instead (native CLI only)."""
    args = ["scan", "source", "-r", "--format", "json"]
    if cfg.get("osv_offline"):
        if not have("osv-scanner"):
            notes["OSV-Scanner"] = "osv_offline needs the native osv-scanner"
            return
        args += ["--offline-vulnerabilities", "--download-offline-databases"]
    cmd, root, runner = _native_or_container("osv-scanner", OSV_IMAGE, path, args, lambda t: [t])
    if not cmd:
        notes["OSV-Scanner"] = "neither osv-scanner nor docker available"
        return
    if settings is not None:
        settings.setdefault("runners", {})["osv"] = runner
    log(f"OSV-Scanner: {cfg['name']}")
    spec["root"] = root
    rc = _capture(cmd, spec["path"], logfile)
    # 0 clean, 1 vulnerabilities found, 128 no package manifests; anything else failed.
    if rc in (0, 1) and _nonempty(spec["path"]):
        return
    notes["OSV-Scanner"] = ("no package manifests found" if rc == 128
                            else f"osv-scanner exited {rc}, see logs")
    _rm(spec["path"])


def _zizmor(path, spec, logfile, notes, settings=None):
    """Offline audits only: no GitHub token, nothing leaves the machine. With
    --no-exit-codes a run that finds problems exits 0, so nonzero is a failure."""
    args = ["--offline", "--no-exit-codes", "--format", "json"]
    cmd, root, runner = _native_or_container("zizmor", ZIZMOR_IMAGE, path, args, lambda t: [t])
    if not cmd:
        notes["zizmor"] = "neither zizmor nor docker available"
        return
    if settings is not None:
        settings.setdefault("runners", {})["zizmor"] = runner
    log("zizmor: GitHub Actions workflows")
    spec["root"] = root
    rc = _capture(cmd, spec["path"], logfile)
    if rc == 0 and _nonempty(spec["path"]):
        return
    notes["zizmor"] = ("no GitHub Actions workflows found" if _log_has(logfile, "no inputs collected")
                       else f"zizmor exited {rc}, see logs")
    _rm(spec["path"])
