"""Turn a manifest of raw scanner outputs into one deduplicated JSON payload.

The payload is the contract; the HTML report is one renderer of it. See
schema/report.schema.json for the shape.
"""

import datetime as _dt
import hashlib
import os

from . import __version__
from . import waivers as _waivers
from .dedup import DEFAULT_PASSES, dedup
from .model import fingerprint, is_malware, is_security, rank, safe_name, track_key
from .parsers import clamav as p_clamav
from .parsers import coverage as p_coverage
from .parsers import dependabot as p_dependabot
from .parsers import gitleaks as p_gitleaks
from .parsers import guarddog as p_guarddog
from .parsers import osv as p_osv
from .parsers import semgrep as p_semgrep
from .parsers import snyk as p_snyk
from .parsers import sonarqube as p_sonar
from .parsers import trivy as p_trivy
from .parsers import zizmor as p_zizmor

# Bump when the payload shape or enum set changes. Consumers pin on this, not the
# package version: v0.3.0 already grew under schema 1.0 without a signal.
SCHEMA_VERSION = "1.2"


# Keys of a project in a manifest that name a source. A project with none, or a misspelled
# product under `snyk`, used to contribute nothing and read as clean.
SOURCE_KEYS = ("sonarqube", "snyk", "trivy", "semgrep", "dependabot", "osv", "zizmor",
               "gitleaks", "clamav", "guarddog", "coverage")


class ManifestError(ValueError):
    pass


def _s(v):
    return "" if v is None else str(v)


def validate(manifest):
    """Normalise a manifest in place and return its project list."""
    if isinstance(manifest, list):
        manifest = {"projects": manifest}
    projects = manifest.get("projects")
    if not isinstance(projects, list) or not projects:
        raise ManifestError("manifest needs a non-empty `projects` list")
    names, labels = set(), set()
    for p in projects:
        if not isinstance(p, dict):
            raise ManifestError("each project must be an object")
        name = _s(p.get("name") or p.get("project"))
        if not safe_name(name):
            raise ManifestError(f"project name {name!r} must match [A-Za-z0-9][A-Za-z0-9._-]*")
        label = _s(p.get("label")) or name
        if name in names or label in labels:
            raise ManifestError(f"duplicate project name or label: {name!r} / {label!r}")
        names.add(name)
        labels.add(label)
        p["name"], p["label"] = name, label
        for k in SOURCE_KEYS:
            if k in p and not p[k]:
                # The runner writes `sonarqube: {}` for a SonarQube it could not run, and
                # always with a note; nothing else may be declared empty.
                if k == "sonarqube" and "SonarQube" in (p.get("notes") or {}):
                    continue
                raise ManifestError(f"project {name!r}: `{k}` is declared but empty; an empty "
                                    f"source would report zero findings as if it were clean")
        if not any(p.get(k) for k in SOURCE_KEYS):
            raise ManifestError(f"project {name!r} lists no sources ({', '.join(SOURCE_KEYS)}); "
                                f"it would report zero findings as if it were clean")
        unknown = sorted(set(p.get("snyk") or {}) - set(p_snyk.PRODUCTS))
        if unknown:
            raise ManifestError(f"project {name!r}: unknown snyk product(s) {unknown}; "
                                f"expected {list(p_snyk.PRODUCTS)}")
        # Sources deliberately not run (--tools, or a tool with nothing configured).
        # Only this list makes a source optional; a note's wording never does.
        skipped = p.get("skipped")
        p["skipped"] = [str(x) for x in skipped] if isinstance(skipped, list) else []
        for k in ("repo", "commit"):
            p[k] = _s(p.get(k))
        # None = unknown (git status failed); do not coerce that into "clean".
        # Only real booleans (or 0/1 ints) count — the string "false" must not become True.
        dirty = p.get("commit_dirty")
        if dirty is None or isinstance(dirty, bool):
            p["commit_dirty"] = dirty
        elif dirty in (0, 1):
            p["commit_dirty"] = bool(dirty)
        elif isinstance(dirty, str) and dirty.strip().lower() in ("true", "false"):
            p["commit_dirty"] = dirty.strip().lower() == "true"
        else:
            p["commit_dirty"] = None
    # `semgrep_partial_is_gap` is per project; settings (which the HTML subtitle prints)
    # supplies the default, so the page can never say `true` while the scan treats it as false.
    top = (manifest.get("settings") or {}).get("semgrep_partial_is_gap")
    if isinstance(top, bool):
        for p in projects:
            p.setdefault("semgrep_partial_is_gap", top)
    manifest["title"] = _s(manifest.get("title"))
    manifest["version"] = _s(manifest.get("version"))
    return manifest


def _excludes(entries):
    """A manifest's `semgrep_exclude`, kept to well-formed entries (manifests can be hand-written)."""
    if not isinstance(entries, list):
        return []
    return [{"pattern": e["pattern"], "reason": _s(e.get("reason"))}
            for e in entries
            if isinstance(e, dict) and isinstance(e.get("pattern"), str) and e["pattern"]]


def _exists(path):
    return bool(path) and os.path.isfile(path)


def collect_project(cfg, sonar_token=""):
    """Gather one project's sources. Returns (rows, summary, sources).

    A source listed in the manifest is always reported: collected, collected but
    incomplete, or not collected with the reason. Its absence is never a clean result.
    """
    pid, label = cfg["name"], cfg["label"]
    run_notes = cfg.get("notes") or {}
    skipped = set(cfg.get("skipped") or [])
    rows, sources, measures, deps, dbot = [], {}, {}, None, None

    def record(source, st, optional=False):
        note = st["note"]
        # `optional` is decided by the caller and only for a source that was never
        # attempted (see `missing`): a parse failure, an error file or a failed fetch is
        # never optional, even if a hand-written manifest lists the source under `skipped`.
        opt = optional or bool(st.get("optional"))
        # Sources of one project carry distinct prefixes (Trivy ..., Snyk ..., GuardDog ...),
        # so they cannot collide; sources of different projects can, and build_payload
        # refuses that.
        sources[f"{label}: {source}"] = {
            "collected": bool(st["ok"]),
            "complete": bool(st["ok"]) and st.get("complete", not st["note"]),
            "note": note,
            "suppressed": int(st.get("suppressed") or 0),
            # Files/items the tool could only partly scan. The source can still be
            # `complete`; this is what makes a partial scan visible as one.
            "partial": int(st.get("partial") or 0),
            "optional": opt,
        }
        # Paths the config kept out of this source's scan; present only when there are some.
        if st.get("excluded"):
            sources[f"{label}: {source}"]["excluded"] = st["excluded"]

    def missing(source, default="not scanned"):
        # Nothing was supplied for this source: either it was deliberately not run
        # (listed in `skipped`, optional) or it is simply missing (a gap).
        record(source, {"ok": False, "note": run_notes.get(source, default)},
               optional=source in skipped)

    def file_source(source, path, parse):
        nonlocal rows
        if not _exists(path):
            missing(source)
            return None
        r, st = parse(path)
        rows += r
        record(source, st)
        return st

    sq = cfg.get("sonarqube")
    if sq is not None and not (sq.get("host") or sq.get("issues")):
        missing("SonarQube")  # nothing supplied: skipped on purpose, or a gap with its note
    elif sq is not None:
        try:
            if sq.get("host"):
                if not sonar_token:
                    raise p_sonar.SonarError("no token (set SONAR_TOKEN)")
                doc = p_sonar.fetch(sq["host"], sonar_token, sq.get("project_key") or pid)
            else:
                doc = p_sonar.load_files(sq)
            r, st, measures = p_sonar.to_rows(doc, label, pid)
            rows += r
            record("SonarQube", st)
        except (p_sonar.SonarError, OSError, ValueError) as exc:
            record("SonarQube", {"ok": False, "note": str(exc) or exc.__class__.__name__})

    snyk = cfg.get("snyk")
    if snyk is not None:
        for product in p_snyk.PRODUCTS:
            if product in snyk:
                st = file_source(f"Snyk {product}", snyk[product],
                                 lambda p, pr=product: p_snyk.load(p, pr, label, pid))
                if st and st.get("deps") is not None:
                    deps = (deps or 0) + st["deps"]

    # Named scans: a repo has both a Dockerfile and a chart, and a chart that
    # fails to render must not hide a Dockerfile that scanned fine.
    for scan, path in (cfg.get("trivy") or {}).items():
        file_source(f"Trivy {scan}", path, lambda p: p_trivy.load(p, label, pid))

    if "semgrep" in cfg:
        # Default False: partly parsed files are a loudly marked PARTIAL SCAN, not a gap
        # (see parsers/semgrep.py for why). A project can opt in to treating them as one.
        file_source("Semgrep", cfg["semgrep"],
                    lambda p, g=bool(cfg.get("semgrep_partial_is_gap")): p_semgrep.load(
                        p, label, pid, g, excluded=_excludes(cfg.get("semgrep_exclude"))))

    if "dependabot" in cfg:
        st = file_source("Dependabot", cfg["dependabot"],
                         lambda p: p_dependabot.load(p, label, pid))
        dbot = st.get("counts") if st else None

    if "clamav" in cfg:
        file_source("ClamAV", cfg["clamav"], lambda p: p_clamav.load(p, label, pid))

    if "gitleaks" in cfg:
        file_source("Gitleaks", cfg["gitleaks"], lambda p: p_gitleaks.load(p, label, pid))

    # Both may name a scan root so absolute paths in their output become relative.
    for key, name, parser in (("osv", "OSV-Scanner", p_osv), ("zizmor", "zizmor", p_zizmor)):
        if key in cfg:
            spec = cfg[key] if isinstance(cfg[key], dict) else {"path": cfg[key]}
            file_source(name, spec.get("path"), lambda p, s=spec, m=parser: m.load(
                p, label, pid, root=s.get("root", "")))

    for scan, g in (cfg.get("guarddog") or {}).items():
        g = g if isinstance(g, dict) else {"path": g}
        file_source(f"GuardDog {scan}", g.get("path"), lambda p, g=g: p_guarddog.load(
            p, label, pid, g.get("ecosystem", ""), g.get("manifest", scan)))

    cov = None
    if "coverage" in cfg:
        if not _exists(cfg["coverage"]):
            missing("Coverage", "not supplied")
        else:
            cov, note = p_coverage.load(cfg["coverage"])
            record("Coverage", {"ok": cov is not None, "note": note})

    summary = {"project_id": pid, "project": label, "repo": cfg["repo"], "commit": cfg["commit"],
               "commit_dirty": cfg.get("commit_dirty"),
               "sonar": measures, "coverage": cov, "dependabot": dbot, "deps": deps}
    return rows, summary, sources


def _assign_tracks(rows):
    """Give every row a `track` that is unique within the report.

    Two distinct findings must never share a key, because a consumer that keys on it
    would merge them. The key is location and identity without the free-text message,
    so it survives a scanner rewording its title; only rows whose key collides (same
    rule, file and line, different message, e.g. two Trivy secrets on one line) are
    told apart by a hash of the message. Rows still identical after that can only
    exist with dedup off, and get an ordinal suffix. Stability is therefore best
    effort for colliding rows: if a sibling drops out, the survivor's track reverts.
    """
    groups = {}
    for r in rows:
        r["track"] = track_key(r)
        groups.setdefault(r["track"], []).append(r)
    for group in groups.values():
        if len(group) == 1:
            continue
        for r in group:
            r["track"] = hashlib.sha256(
                f"{r['track']}\x1f{r.get('msg', '')}".encode("utf-8")).hexdigest()[:16]
    seen = {}
    for r in rows:
        n = seen.get(r["track"], 0)
        seen[r["track"]] = n + 1
        if n:
            r["track"] = f"{r['track']}-{n + 1}"
    for r in rows:
        r.pop("_track", None)


def _summarize(summaries, rows):
    """(Re)compute each project's counts from `rows`, which already carry their `waiver`."""
    for s in summaries:
        everything = [r for r in rows if r["project_id"] == s["project_id"]]
        # An `ignore` row stays in `findings` but is not counted; a `track` row is counted.
        mine = [r for r in everything if not (r["waiver"] and r["waiver"]["status"] == "ignore")]
        sec = [r for r in mine if is_security(r)]
        by_source = {}
        for r in mine:
            for src in r["by"]:
                by_source[src] = by_source.get(src, 0) + 1
        s.update({
            "findings": len(mine),
            "security": len(sec),
            "sec_crit_high": sum(1 for r in sec if r["rank"] <= 1),
            # Unrated security (sev "—", rank 5) is invisible from the crit/high gate.
            "sec_unrated": sum(1 for r in sec if r["rank"] >= 5),
            "malware": sum(1 for r in mine if is_malware(r)),
            "waived": len(everything) - len(mine),
            "tracked": sum(1 for r in mine if r["waiver"]),
            # Security HIGH or above that has neither a waiver nor a ticket.
            "untracked_crit_high": sum(1 for r in sec if r["rank"] <= 1 and not r["waiver"]),
            # Sightings per scanner: a merged row counts under each, so these do not sum.
            "by_source": by_source,
            # Kept for consumers of the original payload shape.
            "snyk": by_source.get("Snyk", 0),
            "semgrep": by_source.get("Semgrep", 0),
            "trivy": by_source.get("Trivy", 0),
        })


def build_payload(manifest, sonar_token="", passes=DEFAULT_PASSES, today=None):
    """Manifest dict -> payload dict. `today` is for tests; it decides waiver expiry."""
    manifest = validate(manifest)
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    waiver_list, waiver_sha = [], None
    ignore_file = manifest.get("ignore_file")
    if ignore_file is not None and (not isinstance(ignore_file, str) or not ignore_file):
        raise ManifestError("ignore_file must be a path (a non-empty string)")
    if ignore_file:
        # Parsed before any scanner output is read, so a bad file fails fast.
        waiver_list, waiver_sha = _waivers.load(ignore_file, today)
    raw, summaries, sources = [], [], {}
    for cfg in manifest["projects"]:
        r, s, src = collect_project(cfg, sonar_token)
        raw += r
        summaries.append(s)
        for key in src:
            if key in sources:
                raise ManifestError(f"two sources are both called {key!r}; rename a project "
                                    f"label or a scan name so one cannot overwrite the other")
        sources.update(src)

    rows, stats = dedup(raw, passes or ())
    _assign_tracks(rows)
    seen_id = {}
    for r in rows:
        r.pop("_package", None)
        r.pop("_eco", None)
        r.pop("_track", None)
        r["rank"] = rank(r["sev"])

        fid = fingerprint(r)
        n = seen_id.get(fid, 0)
        seen_id[fid] = n + 1
        # Identical content twice (exact pass off) still gets two distinct ids.
        r["id"] = fid if n == 0 else f"{fid}-{n + 1}"
    rows.sort(key=lambda r: (r["rank"], r["proj"], r["src"], r["loc"], str(r["line"]),
                             str(r.get("col", ""))))

    waiver_block = None
    if ignore_file:
        errors, waiver_block = _waivers.apply(rows, waiver_list, today)
        waiver_block.update({"file": os.path.basename(ignore_file), "sha256": waiver_sha})
    else:
        for r in rows:
            r["waiver"] = None

    _summarize(summaries, rows)

    title = manifest["title"] or (f"{summaries[0]['project']} — Quality & Security"
                                  if len(summaries) == 1 else "Quality & Security")
    return {
        "schema_version": SCHEMA_VERSION,
        "generator": {"name": "quality-scan-digest", "version": __version__},
        "generated_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
        "title": title,
        "version": manifest["version"],
        # Severity floors and rulesets the scanners ran with: zero findings under
        # a `high` floor is not the same claim as zero findings.
        "settings": manifest.get("settings") or {},
        "generated_from": summaries,
        "sources": sources,
        "dedup": stats,
        "waivers": waiver_block,
        "findings": rows,
    }


def rewaive(payload, ignore_file, today=None):
    """Re-apply a waiver file to an existing report, without the scanner outputs.

    Every finding stays in a report (an `ignore` row is only left out of the counts), so the
    rows hold all that a waiver line matches on. The rows, sources and dedup stats are kept
    as they are; each row's `waiver`, the per-project counts and the `waivers` block are
    recomputed exactly as `build_payload` would have with this file. `generated_at` and
    `generator` stay the scan's; `waivers.reapplied_at` and `reapplied_by` record this run.
    """
    if not isinstance(payload, dict) or payload.get("schema_version") != SCHEMA_VERSION:
        got = payload.get("schema_version") if isinstance(payload, dict) else None
        raise ManifestError(f"rewaive needs a schema {SCHEMA_VERSION} report (qsd 0.5 or later), "
                            f"not schema {got!r}: older reports dropped no rows but carry no "
                            f"waiver fields, so digest or rescan them instead")
    rows, summaries = payload.get("findings"), payload.get("generated_from")
    if not isinstance(rows, list) or not isinstance(summaries, list):
        raise ManifestError("not a qsd report: findings and generated_from must be lists")
    for n, r in enumerate(rows):
        if not isinstance(r, dict) or any(k not in r for k in ("project_id", "src", "by", "sev", "rank")):
            raise ManifestError(f"not a qsd report: finding {n} lacks project_id, src, by, sev "
                                f"or rank")
    if not isinstance(ignore_file, str) or not ignore_file:
        raise ManifestError("rewaive needs a waiver file")
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    waiver_list, waiver_sha = _waivers.load(ignore_file, today)
    _, block = _waivers.apply(rows, waiver_list, today)
    block.update({"file": os.path.basename(ignore_file), "sha256": waiver_sha,
                  # `generator` stays the qsd that scanned and merged the rows.
                  "reapplied_by": __version__,
                  "reapplied_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
                  .isoformat()})
    _summarize(summaries, rows)
    payload["waivers"] = block
    return payload
