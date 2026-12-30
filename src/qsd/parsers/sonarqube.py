"""SonarQube: issues, security hotspots and project measures, live or from files."""

import base64
import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request

from ..model import finding
from . import failed, read_json, status

PAGE_SIZE = 500
MAX_ISSUES = 10_000
MEASURE_KEYS = ("ncloc,coverage,duplicated_lines_density,bugs,vulnerabilities,"
                "code_smells,security_hotspots,sqale_index")
ISSUE_MEASURES = ("bugs", "vulnerabilities", "code_smells")  # together, every open issue


class Forbidden(Exception):
    """The token lacks the privilege for this endpoint."""


class SonarError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib keeps the Authorization header across a cross-host redirect; never follow one.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SonarError(f"refusing to follow a redirect to {newurl}")


_OPENER = urllib.request.build_opener(_NoRedirect)


def check_host(host):
    """A token may only go to HTTPS, or to plain HTTP on this machine."""
    u = urllib.parse.urlsplit(host)
    if u.scheme == "https" and u.hostname:
        return
    if u.scheme == "http" and u.hostname:
        try:
            if u.hostname == "localhost" or ipaddress.ip_address(u.hostname).is_loopback:
                return
        except ValueError:
            pass
    raise SonarError(f"refusing to send a token to {host}: use https, or http on loopback")


def api(host, token, path, params):
    check_host(host)
    url = f"{host.rstrip('/')}{path}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url)
    # SonarQube takes the token as the basic-auth username with no password.
    req.add_header("Authorization",
                   "Basic " + base64.b64encode(f"{token}:".encode()).decode())
    try:
        with _OPENER.open(req, timeout=60) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            raise Forbidden(path) from None
        raise SonarError(f"{path} returned HTTP {exc.code}") from None
    except urllib.error.URLError as exc:
        raise SonarError(f"cannot reach {host} ({exc.reason})") from None


def fetch_all(host, token, path, params, key):
    """Returns (items, total). total > len(items) means the result was truncated."""
    out, page = [], 1
    while True:
        data = api(host, token, path, {**params, "p": page, "ps": PAGE_SIZE})
        batch = data.get(key, [])
        out.extend(batch)
        total = data.get("paging", {}).get("total", data.get("total", len(out)))
        if len(batch) < PAGE_SIZE or len(out) >= min(total, MAX_ISSUES):
            return out, total
        page += 1


def waived_count(host, token, project_key):
    """(count, error): issues someone ACCEPTED or marked FALSE_POSITIVE.

    `resolved=true` is the wrong question: it also covers FIXED and REMOVED, which are
    closed fixes, not waivers (SonarQube lists FALSE-POSITIVE, WONTFIX, FIXED, REMOVED as
    resolutions). Servers older than 10.4 do not know `issueStatuses`, so they get the
    older `resolutions` filter. On failure the count is None with the reason, never 0:
    an unknown count must not read as "nothing waived".
    """
    last = ""
    for params in ({"issueStatuses": "ACCEPTED,FALSE_POSITIVE"},
                   {"resolutions": "FALSE-POSITIVE,WONTFIX"}):
        try:
            data = api(host, token, "/api/issues/search",
                       {"components": project_key, "ps": 1, **params})
            return int((data.get("paging") or {}).get("total") or 0), ""
        except (SonarError, Forbidden, TypeError, ValueError) as exc:
            last = str(exc) or exc.__class__.__name__
    return None, last


def fetch(host, token, project_key):
    """Read one project from a server into the same shape `export` writes."""
    issues, total = fetch_all(host, token, "/api/issues/search",
                              {"components": project_key, "resolved": "false"}, "issues")
    doc = {"issues": {"issues": issues, "total": total}}
    # Accepted / false-positive issues are waived, not open findings: counted only.
    count, err = waived_count(host, token, project_key)
    doc["suppressed"] = count or 0
    if count is None:
        doc["suppressed_error"] = err
    try:
        hs, htotal = fetch_all(host, token, "/api/hotspots/search",
                               {"project": project_key, "status": "TO_REVIEW"}, "hotspots")
        doc["hotspots"] = {"hotspots": hs, "total": htotal}
    except Forbidden:
        doc["hotspots"] = {"hotspots": [], "error": "forbidden: token is not a user token"}
    doc["measures"] = api(host, token, "/api/measures/component",
                          {"component": project_key, "metricKeys": MEASURE_KEYS})
    return doc


def load_files(cfg):
    """Read an exported issues/hotspots/measures set. Issues are required."""
    if not cfg.get("issues"):
        raise SonarError("no issues export")
    issues = read_json(cfg["issues"])
    doc = {"issues": issues}
    # `qsd scan` exports the waived count inside the issues document.
    if isinstance(issues, dict):
        for key in ("suppressed", "suppressed_error"):
            if key in issues:
                doc[key] = issues[key]
    if cfg.get("hotspots"):
        doc["hotspots"] = read_json(cfg["hotspots"])
    if cfg.get("measures"):
        doc["measures"] = read_json(cfg["measures"])
    return doc


def _shortfall(measures, read):
    """A gap note when SonarQube's own measures count more open issues than were read.

    The issue list and its total both come from the search index, so an index that lost
    documents agrees with itself. Measures are kept in the database. Only "fewer read than
    counted" is a gap: a server that counts less than it lists has hidden nothing.
    """
    counted = 0
    for key in ISSUE_MEASURES:
        try:
            counted += int(float(measures.get(key) or 0))
        except (TypeError, ValueError, OverflowError):
            return f"incomplete: SonarQube's {key} measure is not a number"
    if counted > read:
        return f"incomplete: {read} issues read, but SonarQube's measures count {counted}"
    return ""


def to_rows(doc, label, project_id=None):
    issues_doc = doc.get("issues") or {}
    if not isinstance(issues_doc, dict) or "issues" not in issues_doc:
        return failed("issues export is not recognisable") + ({},)
    notes = []
    issues = issues_doc.get("issues") or []
    total = issues_doc.get("total", issues_doc.get("paging", {}).get("total", len(issues)))
    truncated = total > len(issues)
    if truncated:
        notes.append(f"incomplete: {len(issues)} of {total} issues read")

    hs_doc = doc.get("hotspots")
    hotspots = []
    if hs_doc is None:
        notes.append("incomplete: no hotspots export")
    elif hs_doc.get("error"):
        notes.append(f"incomplete: hotspots {hs_doc['error']}")
    else:
        hotspots = hs_doc.get("hotspots") or []
        htotal = hs_doc.get("total", hs_doc.get("paging", {}).get("total", len(hotspots)))
        if htotal > len(hotspots):
            notes.append(f"incomplete: {len(hotspots)} of {htotal} hotspots read")

    measures = {m["metric"]: m.get("value") for m in
                (doc.get("measures") or {}).get("component", {}).get("measures", [])}
    if not measures:
        notes.append("incomplete: no measures")
    else:
        try:
            analysed = float(measures.get("ncloc") or 0)
        except (TypeError, ValueError):
            analysed = 0
        # A bogus `sonar.sources` or an exclusion like `**` analyses nothing and would
        # otherwise read as a clean project.
        if analysed <= 0:
            notes.append("incomplete: no lines of code analysed (check sonar.sources and exclusions)")
        # A list already known to be short has its own note.
        gap = "" if truncated else _shortfall(measures, len(issues))
        if gap:
            notes.append(gap)

    rows = []
    for i in issues:
        kind = (i.get("type") or "ISSUE").replace("_", " ").title()
        rows.append(finding(
            project_id=project_id, proj=label, src="SonarQube", kind=kind,
            sev=i.get("severity"), msg=i.get("message", ""),
            loc=(i.get("component") or "").split(":", 1)[-1],
            line=i.get("line"), ref=i.get("rule", ""),
            col=(i.get("textRange") or {}).get("startOffset"),
        ))
    for h in hotspots:
        rows.append(finding(
            project_id=project_id, proj=label, src="SonarQube", kind="Security Hotspot",
            sev=h.get("vulnerabilityProbability"), msg=h.get("message", ""),
            loc=(h.get("component") or "").split(":", 1)[-1],
            line=h.get("line"), ref=h.get("ruleKey", ""),
            col=(h.get("textRange") or {}).get("startOffset"),
        ))
    # Not a gap in the findings, but it must not pass silently as "0 waived".
    info = []
    if doc.get("suppressed_error"):
        info.append(f"waived-issue count unavailable ({str(doc['suppressed_error'])[:80]})")
    return rows, status(note="; ".join(notes + info), complete=not notes,
                        suppressed=int(doc.get("suppressed") or 0)), measures
