# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.8.1] - 2026-12-30

### Fixed
- **SonarQube's search heap is 1 GiB instead of 2 GiB** (SonarSource's default is 512 MiB), so
  SonarQube and its scanner container fit an 8 GB Docker VM. Scanning two repositories of about 70k
  lines each (Python, TypeScript), the kernel killed SonarQube in two runs in a row, once in each
  repository's scan. The source was correctly reported as not collected, so the strict runs failed.
  The rules, and what is scanned, do not change.
- **A SonarQube search index that lost issues is a gap, not a smaller clean result.** The issue list
  and its total both come from that index, so they agree even when documents are missing. The source
  is now `incomplete` when fewer issues were read than SonarQube's own `bugs`, `vulnerabilities` and
  `code_smells` measures count. Exports without those measures are read as before.

## [0.8.0] - 2026-12-17

### Added
- **`semgrep_exclude`: keep paths Semgrep cannot read out of its scan, on the record.** Per
  project, a list of `{"pattern", "reason"}`; each pattern is passed as `--exclude=PATTERN` to
  `semgrep ci` and `semgrep scan`. Meant for files Semgrep can only partly parse and another tool
  covers, such as Helm templates (Trivy Chart renders them). A reason is required; a pattern must
  contain a `/` (anchored at the checkout root), name something literal, and not be a `!` negation.
  Hand-written manifests are held to the same rules. The report states the scope every time:
  `sources.*.excluded` (optional, schema 1.2) lists the entries and the source note names the
  patterns, on the HTML chip too.
- A Semgrep run whose output says it scanned no files is a gap (`incomplete`), whatever cut them.
  When exclusions are set and the output has no scanned-file list, the note says the count could
  not be checked, so a scan the exclusions emptied cannot pass as a clean one unremarked.
- **`helm` takes a list of charts** for a repository that ships several. Each is rendered for Snyk
  IaC and scanned by Trivy; they merge into the existing `Snyk IaC` and `Trivy Chart` sources, so
  the source list does not change, and any chart failing makes the source a gap. The first chart
  keeps the file names and Trivy targets a single chart has (findings and waivers keep matching);
  each further chart is prefixed with its slug (render) or chart path (Trivy targets). `helm`
  entries are now validated (`chart` required, known keys only, no chart listed twice), and a
  rendered file name written twice fails the render instead of silently replacing a manifest.

A config without `semgrep_exclude` writes the same manifest and report as before.

## [0.7.0] - 2026-12-09

### Changed
- **`qsd scan` runs tools side by side** (`--jobs N`, default 4; `--jobs 1` runs one tool at a
  time, tool by tool across projects, with the same manifest as before). SonarQube (start, scans, compute engine) is one lane and every
  other tool for every project is a job. Two runs of the same tool never overlap, so a scanner's
  API and local cache see the same load as before. Each job writes into its own result, merged
  afterwards in the serial order: the manifest and report are identical for any `--jobs`
  (checked against a manifest written by 0.6.0, regenerable with
  `tests/fixtures/make_parallel_manifest.py`). A job starts only when its tool is free, so a
  tool with many projects never holds every worker. A tool that crashes, or Ctrl-C, stops the
  scan: nothing new starts, running jobs stop at their next subprocess or SonarQube poll, and
  SonarQube is torn down only once every job has ended.

## [0.6.0] - 2026-12-09

### Added
- **`qsd rewaive`: change waivers without rescanning.** `qsd rewaive report.json --ignore-file F
  --json-out out.json` re-applies a waiver file to a saved schema 1.2 report and gives the same
  result as a digest of the original outputs with that file: every finding's `waiver`, the
  per-project counts and the `waivers` block are recomputed, so a removed `ignore` counts its
  finding again and stale or over-broad lines are reported as usual. Findings, sources, dedup
  stats, `generated_at` and `generator` keep the scan's values. Exit codes match `digest`.
- `waivers.reapplied_at` and `waivers.reapplied_by` (optional, schema 1.2): when and by which qsd
  version a report was re-waived.

## [0.5.1] - 2026-11-18

### Fixed
- **A malicious-package report could be merged into an ordinary vulnerability row and lose its
  malware count.** OSV-Scanner files a malicious package under `MAL-…` and copies CVE/GHSA aliases
  into `ids`; the `advisory` pass then merged it under a Snyk or Semgrep dependency row of the same
  package, because those scanners rank higher. The merged row had kind `Dependency`, so `malware`
  and the malware tile did not count it, and the malicious sighting was only visible under `also`.
  Malware and malicious-package rows now never merge with a non-malware row (two scanners that both
  say malicious still merge). Reports with such a package now show one more row, counted as malware.
  Found by an independent review of 0.5.0; present since 0.3.0.

## [0.5.0] - 2026-11-18

### Added
- **Waiver file (`.qsdignore`).** Mark findings as `ignore` (a false positive or an accepted
  risk: listed under "Waived", left out of the headline counts) or `track` (a real finding that
  already has a ticket: still counted, labelled with the ticket). A waived finding is never
  removed from `findings`; it carries a `waiver` with the reason, expiry and ticket. Pass the file
  with `--ignore-file` or `ignore_file` in the config. See `examples/qsdignore.example`.
- New per-project counts `waived`, `tracked` and `untracked_crit_high` (security CRITICAL or HIGH
  with neither a waiver nor a ticket), a top-level `waivers` block (per-line match counts, `stale`,
  `expired`, `errors`, and the file's SHA-256), and a matching HTML section and tiles.
- Guardrails: every line needs a `reason` and an `until` date at most 12 months ahead; HIGH and
  above need a `ticket`; `track` needs one; `expect=N` stops a rule from silently covering new
  findings; a secret or malware finding (including a merged row with one, and a rule or message
  that looks like a secret under any kind) can only be waived by its exact `track` key; `src` does
  not waive a row another scanner also saw. A line that breaks one of these rules is an error on
  that line (it waives nothing and a strict run exits 2); the report is still written. A line that
  matches everything needs `expect=N`. In `ref` and `loc`, `*` and `?` stay inside one path
  segment, `**` crosses `/`, and `[` is literal. An expired line, or one over its `expect`, waives
  nothing and fails a strict run (exit 2). A line that matches nothing is listed as stale.
- For `qsd scan`, `ignore_file` (config key or `--ignore-file`) is refused when it lies inside a
  scanned project directory or the git repository it sits in, and the file is parsed before any
  scanner runs. It is never read from a checkout, so a pull request cannot waive its own finding.
  `qsd digest` has no checkout path and trusts the file it is given.

### Changed
- Report schema 1.2: every finding has `waiver` (null when none), each project has `waived`,
  `tracked` and `untracked_crit_high`, and the report has `waivers` (null without a file).
  Consumers pinned to 1.1 should drop `ignore` rows themselves and keep `track` rows.
- The HTML tile "Suppressed (waived)" is now "Suppressed in the tools", so it is not confused with
  the waiver file.

## [0.4.1] - 2026-11-18

### Fixed
- **SonarQube failed on any repository with JavaScript or TypeScript** (the backend has
  some too) with "Node.js executable file does not exist". 0.4.0 passed
  `-Dsonar.nodejs.executable=node`, but that property takes a path: the bare command name is
  read as a file name. It is now `/usr/bin/node`, where the pinned scanner image keeps Node.
  A pure-Python test project had hidden this; the test that asserted the broken value is
  corrected.
- **Gitleaks failed on a git worktree or a submodule** ("not a git repository"). In those
  checkouts `.git` is a file pointing outside the folder, and only the folder was mounted into
  the container. The git directory (and the common one a worktree shares) is now mounted
  read-only where the `.git` file expects it. A plain repository needs nothing extra.

## [0.4.0] - 2026-11-17

### Fixed
- Exact dedup now keys on column as well as line: two Sonar smells of one rule on
  the same line stay two findings. `col` is on the finding, the sighting, and the schema.
  Gitleaks now keeps `StartColumn` so same-line secrets stay distinct too.
- HTML "Security crit + high" turns green only when every *required* source is complete;
  a zero under a gap is no longer painted as clean. Incomplete runs get a banner.
- **Semgrep files it could only partly parse (`warn`) are a PARTIAL SCAN, not a gap.** On
  real repositories this is the normal state (88 files, from 91 warnings, on a Django backend; 19 on a Next.js
  frontend, every run), so treating it as an incomplete source made every strict run exit 2,
  and the published history counted these runs as complete. The source stays *complete*
  (strict passes) but is never silent: `sources.*.partial` carries the file count, the note
  begins "PARTIAL SCAN: ... Semgrep did not fully scan them", the terminal prints a
  `!! PARTIAL SCAN` block, the HTML report gets a banner and an amber chip, and the
  "Security crit + high" tile is never painted green. `semgrep_partial_is_gap: true` makes it
  a gap instead. A hard Semgrep error is always incomplete.
- `sonar_args` is an **exact** allowlist (no `javascript.*` / `python.*` wildcards):
  `sonar.scanner.javaExePath`, `sonar.python.pylint`, `sonar.javascript.node`,
  `file.suffixes`, host and token overrides are rejected, and so are the language-specific
  settings that are not listed (for example `sonar.typescript.tsconfigPaths`).
- A checkout's own `sonar-project.properties` is parsed by Java's `.properties` rules
  (separators `=`, `:` and whitespace, `#`/`!` comments only at the start of a line, line
  continuations, `\uXXXX` escapes) and refused if it sets a key that could run a
  checkout-supplied program or send the token elsewhere: `sonar.scanner.*`, `sonar.login`,
  `sonar.password`, `sonar.token`, `sonar.nodejs.forceExecutable`. Keys the scanner command
  line already pins (`sonar.projectKey`, `sonar.host.url`, `sonar.working.directory`,
  `sonar.scm.disabled`, `sonar.nodejs.executable`) are not refused: the command line wins, and
  a `sonar.projectKey=myapp` line is ordinary. A refusal is that project's gap; the other
  projects are still analysed.
- SonarQube `sources.*.suppressed` counts issues that are `ACCEPTED` or `FALSE_POSITIVE`
  (checked against SonarQube 26.8; older servers fall back to the `resolutions` filter),
  not `resolved=true`, which also includes fixed issues. `qsd scan` exports it too (it used
  to report none). If the count cannot be read the source says "waived-issue count
  unavailable" instead of reporting 0.
- A manifest project that lists no source, a source declared but empty (`"snyk": {}`,
  `"sonarqube": null`), or a misspelled Snyk product is an error instead of contributing zero
  findings. `skipped` only excuses a source that was never attempted: a parse failure, an
  error file or a failed fetch stays required even if it is listed there. Two sources with
  the same key (project label + scan name) are an error instead of silently overwriting each
  other.
- `sonar-project.properties`: a continued line at the end of the file is no longer dropped
  (the guard could be bypassed with a final trailing backslash), and a symlinked file is
  refused because it would resolve inside the scanner container.
- `sources.*.partial` counts distinct files, not warnings (88 files from 91 warnings on a
  real backend). The waived-issue count survives the export-to-digest round trip.
- `sonar-project.properties` is split into lines the way Java does (only at `\n`, `\r`,
  `\r\n`), not with Python's `splitlines()`, which also breaks at form feed, NEL and U+2028:
  a comment ending in one of those plus a trailing backslash could hide a forbidden key. The
  scanner's `sonar.userHome` is pinned on the command line and refused in the file, so a
  checkout cannot move the scanner's engine/plugin cache to code it supplied.
- ClamAV is complete only when its scan summary (`Scanned files: N`, N > 0) is present: an
  empty file, `{}` or any text used to read as a finished, clean scan on the digest path.
  The scan no longer passes `--no-summary` to `clamscan`.
- In a hand-written manifest, `settings.semgrep_partial_is_gap` is the default for projects
  that do not set it, so the HTML subtitle and the scan cannot disagree.
- `track` is unique within a report. It is location and identity without the message, so it
  survives a scanner rewording a title; rows whose key collides (same rule, file and line,
  different message) are told apart by a hash of the message, and identical rows with dedup
  off get an ordinal suffix. Stability is therefore best effort for colliding rows. Gitleaks'
  commit feeds `_track` so same-line secrets in different commits stay distinct.
- Dependabot scan fetches `open,dismissed,auto_dismissed` in one call (GitHub silently
  ignores an unknown `state`, so the exact string is pinned by a test); stderr goes to
  the log and paginated output is read by the parser. `dismissed` and `auto_dismissed`
  count as `suppressed`. `fixed` alerts are **not** fetched (they are the whole history),
  so `dependabot.fixed` is 0 from `qsd scan`.
- **A source is optional only when the project's `skipped` list says so.** The runner
  writes that list for tools left out of `--tools` and for GuardDog with no `guarddog`
  list; a manifest note that merely starts with `skipped:` no longer makes a failed
  source optional (it let a hand-written digest manifest exit 0 with a green tile).
- A project with no `guarddog` list lists "GuardDog (not configured)" as optional, so a
  default `qsd scan` no longer exits 2 over a tool that was never configured.
- `id` appends the column only when the tool reported one: rows without a column keep
  the `id` they had in 0.3.0. Rows that gained a column (Sonar, Semgrep, Snyk Code,
  zizmor, Gitleaks) change **once** at this upgrade.
- SonarQube: the scanner is pinned to the local server on the command line (a checkout's
  own `sonar-project.properties` cannot set the host), `sonar.scm.disabled` and
  `sonar.scm.provider` are no longer accepted in `sonar_args`, and an analysis of zero
  lines of code (a bogus `sonar.sources`, an exclusion like `**`) is *incomplete*, not clean.
- `--strict` together with `--lenient` is an error instead of silently lenient.
- `sonar_args` also accepts `sonar.sourceEncoding` and `sonar.projectName` (harmless metadata a real project needs).
- `commit_dirty` is `null` when git status is unknown, and when a manifest omits it
  (it used to default to `false`, "clean"). HTML shows "unknown dirty state"; the string
  `"false"` is not coerced to true.
- GuardDog always appears in `sources` (skipped / not configured), even with no manifests;
  an unconfigured GuardDog is optional (see above).
- Malware tile counts ClamAV `Malware` **and** OSV/GuardDog `Malicious Package`.
- ClamAV container runs mark the source incomplete when `freshclam` fails, instead of
  looking clean on a stale or missing signature DB.

### Added
- `track`: stable finding key (no message) for trend diffs; `id` still
  includes the message and remains the display hash.
- `sources.*.suppressed`: Snyk Code SARIF suppressions, zizmor `ignored`, Dependabot
  dismissed/auto_dismissed, and SonarQube accepted / false-positive issues are counted;
  not every scanner exposes waivers (Snyk Open Source JSON does not).
- `sources.*.optional`: tools left out of `--tools` still appear in `sources` so a
  screenshot cannot hide the rest of the coverage contract; they do not fail `--strict`.
- Project `sec_unrated`, `malware`, `commit_dirty`; settings `tools`, `images`, `runners`.
- Schema `1.1`, shipped inside the wheel (`qsd/data/report.schema.json`).

### Known limitations
- `advisory` dedup matches on package and advisory, not on installed version or manifest, so one
  advisory reported by two scanners for two different versions in two manifests becomes one row
  (the other occurrence stays under `also`). Unchanged since 0.3.0; `--dedup exact` avoids it.

### Changed
- **`--strict` is the default.** Use `--lenient` / `--no-strict` for partial local runs.
  Exit `2` when any required source is incomplete.
- Advisory dedup never merges two rows reported by the same scanner (a tool's own separate
  findings, such as Snyk filing one CVE under several ids, stay separate). This changes
  counts against 0.3.0: the test fixture goes from 20 to 21 rows. Which same-scanner row
  joins a cross-scanner group follows input order.
- `coverage` may be an absolute path (parsed only); a relative one stays confined to the
  checkout. New config keys `semgrep_mode` (`auto`, `ci`, `public`) and `semgrep_branch`;
  new settings `images` and `runners`.
- Package version `0.4.0`. Install pin: `@v0.4.0`.

## [0.3.0] - 2026-11-17

### Added
- OSV-Scanner: lockfiles against the OSV database, one row per advisory group;
  OpenSSF `MAL-` advisories reported as CRITICAL malicious packages. Joins the
  advisory dedup with Snyk, Semgrep, Trivy and Dependabot. `osv_offline` option.
- zizmor: offline security audit of GitHub Actions workflows and Dependabot config;
  findings marked `ignored` are skipped.
- Both run natively or from a container pinned by digest (osv-scanner v2.7.1,
  zizmor 1.32.0). Absolute paths in their output are made relative to the project.

## [0.2.0] - 2026-11-17

### Added
- Gitleaks as the eighth source: full git history (or files outside a repository),
  native CLI or a pinned v8.24.3 container, always `--redact`. Reports keep only rule,
  file, line and commit; never the secret or commit author, email and message.
- Traditional Chinese README (`README.zh-TW.md`).

## [0.1.0] - 2026-11-17

First release.

- `qsd scan` runs SonarQube (throwaway container), Snyk (Open Source, Code, IaC,
  Container), Trivy (`config`), Semgrep, Dependabot, ClamAV and GuardDog.
- `qsd digest` merges existing scanner outputs listed in a manifest.
- Deduplication: `exact` and `advisory` passes by default; `sast` is opt-in.
- JSON payload with a published schema (`schema/report.schema.json`) and a
  self-contained HTML report.
- Every source is reported as collected, incomplete, or not collected with the
  reason; `--strict` fails the run unless every source is complete.
