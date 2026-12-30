# quality-scan-digest

English | [繁體中文](README.zh-TW.md)

Merge overlapping scanner output into **one deduplicated JSON report** (plus optional HTML)
with an honest coverage contract: every source is *collected*, *incomplete*, or *not collected*.

This is **not** a DefectDojo / full AppSec platform substitute. It runs a fixed set of
parsers against tools you already have (or pin by digest), collapses duplicate advisories,
and refuses to look "clean" when a scan was partial. Trivy here is **`trivy config` only**
(Dockerfile / Helm); image CVE scanning is **Snyk Container** when you set `image`.

| What it covers | What it does **not** run |
|---|---|
| SonarQube quality + hotspots, Snyk OSS/Code/IaC/(optional) Container, Trivy config, Semgrep, Dependabot open alerts, OSV lockfiles (+ `MAL-`), zizmor workflows, Gitleaks history, ClamAV signatures, GuardDog manifests | Trivy `image`/`fs` CVE mode by default, SCA beyond the listed tools, runtime/DAST, ticket workflow |

| | Tool | What it reads | Official repository | Licence |
|---|---|---|---|---|
| <img src="https://github.com/SonarSource.png?size=144" width="72" height="72" alt="SonarQube"> | **SonarQube** | Source: bugs, vulnerabilities, code smells, security hotspots, size | [SonarSource/sonarqube](https://github.com/SonarSource/sonarqube) | LGPL-3.0 |
| <img src="https://github.com/snyk.png?size=144" width="72" height="72" alt="Snyk"> | **Snyk** | Open Source dependencies, Code (SAST), IaC and Container images | [snyk/cli](https://github.com/snyk/cli) | Apache-2.0 (CLI) |
| <img src="https://github.com/aquasecurity.png?size=144" width="72" height="72" alt="Trivy"> | **Trivy** | Dockerfile instructions and Helm charts (`trivy config`) | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 |
| <img src="https://github.com/semgrep.png?size=144" width="72" height="72" alt="Semgrep"> | **Semgrep** | Code (SAST) and, with a Semgrep token, Supply Chain advisories | [semgrep/semgrep](https://github.com/semgrep/semgrep) | LGPL-2.1 |
| <img src="https://github.com/dependabot.png?size=144" width="72" height="72" alt="Dependabot"> | **Dependabot** | Open dependency alerts, fetched from GitHub | [dependabot/dependabot-core](https://github.com/dependabot/dependabot-core) | MIT (core) |
| <img src="https://github.com/google.png?size=144" width="72" height="72" alt="OSV-Scanner"> | **OSV-Scanner** | Lockfiles across ecosystems against the OSV database, including OpenSSF malicious-package (`MAL-`) advisories | [google/osv-scanner](https://github.com/google/osv-scanner) | Apache-2.0 |
| <img src="https://github.com/zizmorcore.png?size=144" width="72" height="72" alt="zizmor"> | **zizmor** | GitHub Actions workflow security: template injection, excessive permissions, unpinned actions, credentials left by checkout | [zizmorcore/zizmor](https://github.com/zizmorcore/zizmor) | MIT |
| <img src="https://github.com/gitleaks.png?size=144" width="72" height="72" alt="Gitleaks"> | **Gitleaks** | Secrets committed anywhere in git history (or in the files, outside a repo) | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | MIT |
| <img src="https://github.com/Cisco-Talos.png?size=144" width="72" height="72" alt="ClamAV"> | **ClamAV** | Known malware in the checkout (signature scan) | [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav) | GPL-2.0 |
| <img src="https://github.com/DataDog.png?size=144" width="72" height="72" alt="GuardDog"> | **GuardDog** | Malicious or risky PyPI / npm / Go packages in your dependency manifests | [DataDog/guarddog](https://github.com/DataDog/guarddog) | Apache-2.0 |

Logos are each maintainer's GitHub avatar; trademarks belong to their owners. Snyk and Dependabot ship open-source clients, but results need a Snyk account or a GitHub repository.

Test coverage (Cobertura XML or an Istanbul `coverage-summary.json`) can ride along.

Python 3.10+, standard library only. No server: SonarQube runs as a throwaway container
that is started, scanned against, exported and destroyed in one run.

## Why

**The tools overlap.** Snyk, Semgrep Supply Chain, OSV-Scanner, Trivy and Dependabot read the same
advisory databases, so one vulnerable package can show up four or five times and
every headline number is inflated. `qsd` lists each problem once, records every scanner
that saw it, and keeps the other sightings in full.

**A partial scan must look partial.** Every source is reported as *collected*,
*incomplete* (with what is missing), or *not collected* (with why). A tool that is
missing, unauthenticated, fails, or writes an error instead of results is never read
as an empty, clean result. **`--strict` is the default** (exit `2` on any required gap);
use `--lenient` only for local exploration. Tools left out of `--tools` still appear in
`sources` as `optional` skips so a screenshot cannot hide the rest of the contract.

## Install

```bash
pip install git+https://github.com/CloudBater/quality-scan-digest@v0.4.1
qsd --version
```

Install whichever scanners you want; each is optional and a missing one is reported:
`docker` (SonarQube, and ClamAV if `clamscan` is not installed),
[`snyk`](https://docs.snyk.io/snyk-cli), [`trivy`](https://trivy.dev),
[`semgrep`](https://semgrep.dev/docs/getting-started/), [`gh`](https://cli.github.com)
(Dependabot), [`gitleaks`](https://github.com/gitleaks/gitleaks), [`osv-scanner`](https://github.com/google/osv-scanner) and [`zizmor`](https://github.com/zizmorcore/zizmor) (or `docker` for these three), [`clamscan`](https://docs.clamav.net) with a current database
(`freshclam`), [`guarddog`](https://github.com/DataDog/guarddog), and `helm` if you scan charts.

## Usage

### 1. Scan and digest in one step

```bash
qsd scan examples/qsd.example.json --release v1.4.0 --out-dir qsd-out
```

Each run writes a fresh, private (`0700`) directory `qsd-out/run-<timestamp>-<id>/` with
`report.json`, `report.html`, `manifest.json`, the raw tool outputs under `raw/` and
per-tool logs under `logs/`. **Treat that directory as sensitive**: raw outputs and
logs contain code snippets and findings about your systems.

**Tools run side by side**: `--jobs 4` (the default) runs up to four tools at once, SonarQube
included, but never two runs of the same tool, so each scanner's API and local cache see the same
load as before. The report does not depend on `--jobs`; `--jobs 1` runs them one after another.
SonarQube, Semgrep and Snyk then run at the same time: on a laptop, give Docker at least
8 GB. SonarQube takes about 3 GB and its scanner container about as much again on a 70k-line
TypeScript repository; larger ones need more. A tool killed for memory shows up as a gap, not an
error: if it is SonarQube, stop other containers or give Docker more; if the machine itself runs
short, use `--jobs 1` or `2`. Progress lines from different tools interleave; each tool's own log is under
`logs/`. Ctrl-C stops every tool at its next step and still tears SonarQube down.

Limit the tools with `--tools snyk,trivy,clamav`. Paths in the config resolve against
the config file and may not point outside the project. See
[`examples/qsd.example.json`](examples/qsd.example.json):

| Key | Meaning |
|---|---|
| `name` | Project id: letters, digits, `.`, `_`, `-`; unique |
| `label` | Display name; unique |
| `path` | Local checkout to scan. Scan the release ref, not a working copy |
| `repo` | `owner/name` on GitHub, for Dependabot |
| `sonar_project_key` | Defaults to `name` |
| `snyk_open_source_args` | Defaults to `--all-projects --fail-fast` |
| `image` | Image for Snyk Container. Pin a **digest** of what you shipped, not a moving tag |
| `helm.chart`, `helm.values`, `helm.extra_manifests` | Rendered into a temp dir (removed afterwards) before IaC scanning; Snyk cannot parse raw templates. `helm` may also be a **list** of such entries for a repository with several charts: each is rendered and scanned, and they merge into the one `Snyk IaC` and `Trivy Chart` sources (any chart failing makes the source a gap). The first chart keeps the locations a single chart has; each further chart's Trivy targets are prefixed with its chart path, so two charts' `templates/…` never share a location |
| `semgrep_config` | Ruleset used when `SEMGREP_APP_TOKEN` is not set (default `p/default`) |
| `osv_offline` | `true`: OSV-Scanner downloads offline databases instead of querying osv.dev (native CLI only) |
| `gitleaks_mode` | `git` (full history; default inside a repository) or `dir` (files only) |
| `gitleaks_log_opts` | Limit the history, e.g. `origin/main..HEAD` |
| `guarddog` | List of `{"ecosystem": "pypi" \| "npm" \| "go" \| "github_action", "manifest": "requirements.txt"}` |
| `coverage` | Coverage file: relative path inside the checkout, or an absolute path to a CI artifact (parsed only) |
| `sonar_args` | Extra `-Dsonar.<key>=…` analysis properties from an **exact allowlist**: `sources`, `tests`, the `*.exclusions`/`inclusions` keys, `sourceEncoding`, `projectName`, report paths such as `sonar.python.coverage.reportPaths`, `sonar.python.version`, and a few Java paths. Other language settings (for example `sonar.typescript.tsconfigPaths`) and anything that sets the scanner, host, token or an executable are rejected |
| `semgrep_mode` | `auto` (default), `ci` (require token, never fall back to public rules), or `public` |
| `semgrep_partial_is_gap` | default `false`: files Semgrep could only partly parse are a loudly marked **PARTIAL SCAN** (source stays complete, `sources.*.partial` counts the files, terminal + HTML say so). `true` makes them a gap (`incomplete`, strict exits 2). A hard Semgrep error is always incomplete |
| `semgrep_branch` | Per project: the branch name `semgrep ci` files the run under (`SEMGREP_BRANCH`) |
| `semgrep_exclude` | Per project: `[{"pattern": "deploy/chart/templates", "reason": "Helm templates, scanned by Trivy Chart"}]`. Each pattern goes to Semgrep as `--exclude=` (gitignore syntax, added to Semgrep's own defaults), in `ci` and `scan` mode alike. A reason is required. A pattern must contain a `/` (so it is anchored to the checkout root, not matched at any depth), must name something literal, and cannot be a `!` negation; a Semgrep run that scans no files at all is reported as incomplete. The report lists every one under `sources.*.excluded` and in the source note, so an excluded path never reads as a scanned one. For files Semgrep cannot parse (templated YAML, syntax its parser lacks) that another tool covers |

Top level: `snyk_severity` (default `high`) and `trivy_severity` (default
`CRITICAL,HIGH`). These floors are recorded in the report's `settings`, because zero
findings above a floor is not the same claim as zero findings.

Environment: `SEMGREP_APP_TOKEN` switches Semgrep to `semgrep ci` with your
organisation's policy (always a full scan, never diff-aware). `QSD_SONAR_PORT`,
`QSD_SCANNER_IMAGE`, `QSD_CLAMAV_IMAGE`, `QSD_GITLEAKS_IMAGE`, `QSD_OSV_IMAGE` and `QSD_ZIZMOR_IMAGE` override
the defaults. Snyk and `gh` use
their own login.

### 2. Digest outputs you already have (CI)

If your pipeline already runs the tools, point a manifest at their outputs:

```bash
qsd digest manifest.json --json-out report.json --html-out report.html
# partial local digests only:
qsd digest manifest.json --json-out report.json --lenient
```

See [`examples/manifest.example.json`](examples/manifest.example.json). Trivy
vulnerability output (`trivy fs|image --format json`) is also accepted here when you
already produced it; `qsd scan` itself still runs **config** only.

SonarQube is read from exported API responses (`issues`, `hotspots`, `measures`) or
live from `{"host": "...", "project_key": "..."}` with `SONAR_TOKEN` set. The token is
only sent to `https://` hosts or plain HTTP on loopback, redirects are never followed,
and a token is never read from the manifest itself. Use a user token: an analysis
token cannot read hotspots, which is reported as incomplete. So is reading fewer issues than
SonarQube's own `bugs`, `vulnerabilities` and `code_smells` measures count, which means its search
index lost some.

Exit codes: `1` when **no** source was collected or the input is invalid; **`2` by
default** when any required source is incomplete (`--lenient` / `--no-strict` to allow;
`--strict --lenient` together is an error).

**Partial is not the same as incomplete.** Some tools can only partly scan some files. Semgrep,
for example, reports dozens of "file only partly parsed" warnings on an ordinary Django or
Next.js repository on every run. That does not make the source *incomplete* (a gap that fails
strict): if it did, every run would fail. It also is not a full scan, so the source carries
`partial` (the number of files) and every output says **PARTIAL SCAN**: a `!!` block on the
terminal, a banner and an amber chip in the HTML report, and a "Security crit + high" tile that
is never painted green. A low or zero count for those files is weaker evidence than elsewhere.
Set `semgrep_partial_is_gap: true` to make it fail strict.

A source is **optional** only if the project's `skipped` list names it (`qsd scan` writes
that list for tools left out of `--tools` and for GuardDog with no `guarddog` list). The
wording of a note never makes a source optional. For a hand-written manifest, list what
you deliberately did not run under `"skipped": ["Semgrep", ...]`; anything else that is
missing fails the strict gate.

Dependabot is fetched as `open,dismissed,auto_dismissed`: dismissed alerts count as
`suppressed`. `fixed` alerts are not fetched, so `dependabot.fixed` is 0 from `qsd scan`.

## Deduplication

Each pass is conservative on purpose: a wrong merge hides a finding, a missed merge only
over-counts.

| Pass | Default | Merges rows that share |
|---|---|---|
| `exact` | on | project, source, kind, rule, location, line, **column** and message |
| `advisory` | on | project, package (ecosystem-aware name rules), and a CVE/GHSA id, from **different** scanners. A row with no package joins only when every id it carries points to one package group. A malware or malicious-package report never merges with an ordinary advisory |
| `sast` | **off** | project, file, line and CWE, reported by **different** scanners; each row joins at most one group, so nothing chains |

**Known limitation of `advisory`:** it matches on package and advisory, not on the installed
version or the manifest. If two manifests install different versions of one package that one
advisory affects, and two scanners each report one of them, they merge into one row; the other
occurrence is kept in full under `also` (with its location), and the count shows one finding.
Use `--dedup exact` if you need one row per occurrence.

The surviving row comes from the richest source, takes the **most severe** severity
of the group, and keeps every other sighting (message, severity, rule, location, fix)
under `also`. `by` lists every scanner that saw it. Nothing merges across projects;
Snyk IaC and Trivy use unrelated rule catalogues, so misconfigurations are not merged.
Choose passes with `--dedup exact,advisory,sast` or turn it off with `--dedup none`.
Parsers themselves keep every affected version and manifest.

## Waivers (`.qsdignore`)

Most findings in a large scan are not actionable: a rule that matches an audit-log sentence as
SQL, a hardening note, a vulnerability that already has a ticket. A waiver file sets them aside
without hiding them. Pass it explicitly (`--ignore-file path`, or `"ignore_file"` in the
config); see [`examples/qsdignore.example`](examples/qsdignore.example).

```
ignore src=Semgrep ref="python.django.security.injection.tainted-sql-string.*" loc="app/audit/**" expect=16 until=2027-05-01 reason="audit-log text, not SQL"
track  ref=GHSA-xxxx-xxxx-xxxx loc="*: example-package@1.2.3" ticket=PROJ-123 until=2027-02-01 reason="upgrade scheduled"
```

| Verb | Meaning | In the headline counts |
|---|---|---|
| `ignore` | A false positive or an accepted risk | No; listed under "Waived" |
| `track` | A real finding that already has a ticket | Yes, labelled with the ticket |

The report adds one number that answers the question that matters: `untracked_crit_high`,
security findings of CRITICAL or HIGH with neither a waiver nor a ticket.

- **A waived finding never disappears.** It stays in `findings` with a `waiver`
  (`status`, `reason`, `ticket`, `until`, `line`).
- **Every line has a `reason` and an `until` date**, at most 12 months ahead. After it the finding
  counts again, and a strict run exits 2.
- **HIGH and above need a `ticket`**, and so does every `track`. A line that breaks this or the
  secrets rule below is an error on that line: it waives nothing and a strict run exits 2, but the
  report is still written (new code in the scanned repository cannot stop the report).
- **A line that matches everything** (`ref` or `loc` made only of `*` or `?`, with no `src` or
  `track`) must carry `expect=N`.
- **`expect=N`**: if the line ever matches more than N findings it waives none of them and a strict
  run exits 2, so "ignore this rule" cannot quietly cover new, real findings.
- **Secrets and malware** can only be waived one by one, with `track=<the finding's track key>`,
  never by a pattern. That includes a row where another scanner's sighting was merged in, and a
  finding whose rule or message looks like a secret (secret, password, token, API key, credential,
  private key, hard-coded), whatever kind its scanner gave it. `src=` waives a row only if no other
  scanner also saw it.
- **Stale lines** (matching nothing) are listed in `waivers.stale`. The file's SHA-256 is recorded.
- Matchers: `src`, `ref` (rule or advisory id), `loc` (path or `package@version`), `project` (the
  project `name`, not its label), and the exact `track` key. In `ref` and `loc`, `*` and `?` stay inside one path
  segment, `**` crosses `/`, and every other character, `[` included, is literal. No line numbers:
  they drift. Locations are compared as the scanner reported them (Semgrep reports `./app/x.py`, so
  write `loc="**/x.py"` or `loc="./app/**"`). `until` is a UTC date and is still valid on that day.
  A `#` starts a comment only at the start of a word, so `ticket=org/repo#12` is safe.
- **The file is never read from a scanned checkout**, and for `qsd scan` an `ignore_file` (config
  key or `--ignore-file`) inside the project directory or the git repository it sits in is refused;
  otherwise a pull request could waive its own finding. `qsd digest` has no checkout path to compare
  against, so the file you pass there is trusted. A bad file fails `scan` before any scanner runs. Keep it in the repository that owns the
  scan configuration, reviewed by whoever owns security.

It does not replace the tools' own suppressions (counted under `sources.*.suppressed`).

### Changing waivers without rescanning

Because a waived finding stays in `findings`, a report already holds everything a waiver line
matches on. Re-apply an edited file to a saved report instead of rescanning:

```bash
qsd rewaive report.json --ignore-file .qsdignore --json-out report.json --html-out report.html
```

The result is the same as a digest of the original outputs with the new file: every finding's
`waiver`, the per-project counts and the `waivers` block are recomputed, and an `ignore` you
remove brings its finding back into the counts. Findings, sources, dedup stats, `generated_at` and
`generator` stay the scan's; `waivers.reapplied_at` and `waivers.reapplied_by` record the rerun.
It needs a schema 1.2 report (qsd 0.5 or later), exits like `digest` (`2` by default on an
incomplete required source or a waiver error, `--lenient` to allow) and writes nothing when the
report or the waiver file is invalid. Keep the JSON report of every scan you may want to re-waive:
it holds no code snippets, unlike the raw tool outputs.

## Output

[`schema/report.schema.json`](schema/report.schema.json) describes the payload:

```jsonc
{
  "schema_version": "1.2",
  "generator": { "name": "quality-scan-digest", "version": "0.5.0" },
  "title": "…", "version": "v1.4.0", "generated_at": "…",
  "settings": { "snyk_severity": "high", "trivy_severity": "CRITICAL,HIGH", "dedup": "exact,advisory",
                "tools": "…", "images": {…}, "runners": { "clamav": "container" } },
  "generated_from": [ { "project_id": "api", "project": "API", "repo": "…", "commit": "…",
                        "commit_dirty": false, "sonar": {…}, "coverage": {…}, "dependabot": {…},
                        "findings": 120, "security": 40, "sec_crit_high": 3, "sec_unrated": 1,
                        "malware": 2, "waived": 5, "tracked": 1, "untracked_crit_high": 2,
                        "by_source": {…} } ],
  "sources": { "API: Semgrep": { "collected": true, "complete": true,
                                 "note": "PARTIAL SCAN: 88 file(s) only partly parsed, so Semgrep did not fully scan them (the rest of the repository was scanned)", "suppressed": 0, "partial": 88, "optional": false } },
  "waivers": { "file": ".qsdignore", "sha256": "…", "lines": […], "stale": [], "expired": [], "errors": [] },
  "dedup":   { "input": 180, "passes": ["exact", "advisory"], "exact": 4, "advisory": 56, "output": 120 },
  "findings": [ { "id": "…", "track": "…", "project_id": "api", "proj": "API", "src": "Snyk",
                  "by": ["Snyk", "Dependabot"], "kind": "Dependency", "security": true,
                  "sev": "HIGH", "rank": 1, "msg": "…", "loc": "poetry.lock: django@4.2.0",
                  "line": "", "col": "", "ref": "SNYK-…", "ids": ["CVE-…"], "cwe": ["CWE-89"],
                  "fix": "upgrade to …", "also": [ { "src": "Dependabot", "sev": "MEDIUM", "msg": "…" } ],
                  "waiver": null } ]
}
```

Severities are normalised onto one scale (`rank` 0 = CRITICAL/BLOCKER … 4 = INFO, 5 = unrated `—`).
`security` is decided by what a finding is (dependency, container, IaC,
misconfiguration, vulnerability, hotspot, secret, workflow, malware, package risk), not by which scanner
reported it. Use **`track`** for trend identity: it is unique within a report
and does not include the message, so a scanner rewording a title does not change it. Rows
whose location and rule collide (two secrets on one line) are told apart by a hash of the
message, so for those rows `track` is best effort: it can change if a sibling disappears
or a message is reworded. **`id`** is the display hash (it includes the message, and the
column when the tool reports one). Waived findings are counted under
`sources.*.suppressed` where the tool exposes them: Snyk Code SARIF suppressions,
zizmor `ignored`, Dependabot dismissed/auto_dismissed, and SonarQube issues that are accepted
or false positive (not fixed ones).
Snyk Open Source / IaC / Container JSON does not include waivers, so those stay uncounted
rather than silently zero. If a SonarQube waived-issue count cannot be read, the source says
"waived-issue count unavailable" instead of reporting 0. `qsd scan` exports the SonarQube
count, so a digest of its raw outputs carries it too. The count needs SonarQube 10.4 or newer:
an older server may ignore the `issueStatuses` filter and over-count.

## Security notes

- Raw outputs, logs and the rendered report can contain code and secrets from the
  scanned repositories. Do not publish them as public CI artifacts.
- The throwaway SonarQube binds to `127.0.0.1` on a random port, uses its documented
  first-boot `admin` login only to mint a token, then rotates that password. Each run
  uses its own compose project and removes it, with its volumes, at the end.
- The scanner, ClamAV, Gitleaks, OSV-Scanner and zizmor images are pinned by digest; Actions are pinned by commit SHA.
- Gitleaks uses the free MIT CLI, which needs no licence key (only `gitleaks-action` asks
  for one, for organisation repos). It always runs with `--redact`, and `qsd` keeps only
  the rule, file, line and commit: never the secret, the commit author, email or message.
  Your repo's `.gitleaks.toml` and `.gitleaksignore` apply. A secret found in history must
  be revoked; deleting it from the code does not undo the leak.
- OSV-Scanner sends package names and versions (never code) to osv.dev by default; set
  `osv_offline` to use downloaded databases instead. zizmor always runs `--offline`: no
  GitHub token, nothing leaves the machine.
- On Linux, SonarQube needs `vm.max_map_count >= 524288` on the host.
- GuardDog downloads each listed dependency from its registry to analyse it (it does
  not install or execute it). Capability rules (`capability-*`) only say what a package
  *can* do and are reported as LOW; `threat-*` rules are HIGH.
- Report vulnerabilities in this tool privately: see [SECURITY.md](SECURITY.md).

## Development

```bash
python3 -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## License

[MIT](LICENSE)
