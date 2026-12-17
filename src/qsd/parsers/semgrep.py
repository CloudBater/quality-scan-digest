"""Semgrep: Code (SAST) and Supply Chain results from `semgrep ... --json`."""

import re

from ..model import finding
from . import failed, read_json, status, unreadable

# Semgrep severity is rule-level, not risk-level: a low-confidence audit rule
# can carry impact HIGH. Rank by `severity` so crit+high counts what Semgrep
# itself would block on.
SEV = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW",
       "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}


_LITERAL = re.compile(r"[^*?/.\[\]]")


def check_excludes(entries):
    """`semgrep_exclude` as [{pattern, reason}]; raises ValueError naming what is wrong.

    Each entry narrows what Semgrep scans, so each needs a reason, and the pattern must name a
    path: it contains a `/` (gitignore then anchors it to the checkout root instead of matching
    at any depth), it names something literal, and it is not a `!` negation. A pattern can still
    cut far, so a run that scans no files at all is a gap (see `load`).
    """
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise ValueError("semgrep_exclude must be a list of {pattern, reason}")
    out = []
    for e in entries:
        if not isinstance(e, dict) or set(e) - {"pattern", "reason"}:
            raise ValueError(f"semgrep_exclude entry {e!r} must be "
                             f"{{\"pattern\": ..., \"reason\": ...}}")
        pattern, reason = e.get("pattern"), e.get("reason")
        if not isinstance(pattern, str) or not pattern.strip() or "\n" in pattern:
            raise ValueError(f"semgrep_exclude pattern {pattern!r} must be a non-empty "
                             f"single-line path")
        pattern = pattern.strip()
        if pattern.startswith("!"):
            raise ValueError(f"semgrep_exclude pattern {pattern!r}: negations are not allowed")
        if "/" not in pattern:
            raise ValueError(f"semgrep_exclude pattern {pattern!r} must contain a `/`; a bare "
                             f"name matches at any depth (write `./{pattern}` for the root one)")
        if not _LITERAL.search(pattern):
            raise ValueError(f"semgrep_exclude pattern {pattern!r} names no path; drop Semgrep "
                             f"with --tools instead")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"semgrep_exclude pattern {pattern!r} needs a reason")
        out.append({"pattern": pattern, "reason": reason.strip()})
    return out


def load(path, label, project_id=None, partial_is_gap=False, excluded=None):
    try:
        doc = read_json(path)
    except (OSError, ValueError) as exc:
        return unreadable(path, exc)
    if not isinstance(doc, dict) or "results" not in doc:
        return failed("not recognisable Semgrep JSON output")

    rows = []
    for r in doc.get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        sca = extra.get("sca_info") or {}
        dep = (sca.get("dependency_match") or {}).get("found_dependency") or {}
        supply_chain = bool(sca) or str(r.get("check_id", "")).startswith("ssc-")
        security = supply_chain or meta.get("category") == "security"
        rows.append(finding(
            project_id=project_id, proj=label, src="Semgrep",
            kind=("Dependency" if supply_chain
                  else "Vulnerability" if security else "Code Smell"),
            sev=SEV.get(str(extra.get("severity", "")).upper(), "—"),
            msg=(extra.get("message") or "").strip(),
            loc=r.get("path", ""),
            line=(r.get("start") or {}).get("line"), col=(r.get("start") or {}).get("col"),
            ref=r.get("check_id", ""),
            fix=meta.get("shortlink") or "",
            ids=_as_list(meta.get("cve")) + _as_list(meta.get("ghsa")),
            cwe=meta.get("cwe"),
            package=dep.get("package", ""), ecosystem=dep.get("ecosystem", ""),
        ))

    # Errors and results are independent: findings from some files do not make
    # up for files that failed to scan. Partly parsed files are handled below.
    errs = doc.get("errors") or []
    hard = [e for e in errs if str(e.get("level", "error")).lower() != "warn"]
    soft = [e for e in errs if e not in hard]
    # Several warnings can name one file (a syntax error and a partial parse), so count the
    # distinct files; a warning that names no file counts as one of its own.
    warns = len({e.get("path") for e in soft if e.get("path")}) + \
        sum(1 for e in soft if not e.get("path"))

    # PARTIAL SCAN vs INCOMPLETE SOURCE -- why these are two different things.
    #
    # `warn`-level errors mean Semgrep could only partly parse some files (language
    # features its parser lacks, e.g. newer Python syntax). On real repositories this is
    # the NORMAL state: 88 files (91 warnings) on a Django backend and 19 on a Next.js
    # frontend, on every single run. If that counted as an incomplete source, every strict run would
    # exit 2 and the only way to publish would be to switch strict off, which would then
    # hide real gaps as well. The published history also counted these runs as complete.
    #
    # But it is NOT a full scan either, and nobody reading a report may mistake it for
    # one: those files were scanned only in part, so "no finding there" means less than it
    # does elsewhere. So by default the source stays *complete* (strict passes) and
    # carries `partial` = number of partly parsed files, which every output shows loudly
    # (terminal, HTML banner and chip, `sources.*.partial` in the JSON).
    #
    # A project that wants it to block can set `semgrep_partial_is_gap: true`.
    # A hard Semgrep error (`level` other than `warn`) is a gap either way.
    notes = []
    if hard:
        notes.append(f"incomplete: {len(hard)} scan error(s)")
    # A run that scanned nothing found nothing because it looked at nothing: an exclusion
    # that cut everything, or a wrong path. Older outputs without `paths` are not judged.
    scanned = (doc.get("paths") or {}).get("scanned") if isinstance(doc.get("paths"), dict) else None
    nothing = isinstance(scanned, list) and not scanned
    if nothing:
        notes.append("incomplete: Semgrep scanned 0 files")
    if warns:
        if partial_is_gap:
            notes.append(f"incomplete: {warns} file(s) only partly parsed")
        else:
            notes.append(f"PARTIAL SCAN: {warns} file(s) only partly parsed, so Semgrep did "
                         f"not fully scan them (the rest of the repository was scanned)")
    # Paths the config kept out of the scan are scope, stated on every run: a source that
    # skipped them is complete for what it was asked to scan, and says what that was.
    excluded = list(excluded or [])
    if excluded:
        notes.append(f"scope: {len(excluded)} path pattern(s) excluded by config ("
                     + ", ".join(e["pattern"] for e in excluded) + ")")
        if not isinstance(scanned, list):
            # Without the scanned list an exclusion that cut everything cannot be told apart
            # from a clean scan, so say so instead of letting zero findings read as clean.
            notes.append("scanned-file count unavailable, so a scan the exclusions emptied "
                         "would look clean")
    extra = {"excluded": excluded} if excluded else {}
    return rows, status(note="; ".join(notes),
                        complete=not hard and not nothing and not (warns and partial_is_gap),
                        partial=warns, **extra)


def _as_list(v):
    if not v:
        return []
    return [v] if isinstance(v, str) else list(v)
