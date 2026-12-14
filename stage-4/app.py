"""Exposure stage-4 HTTP API: deployments, advisories, scans, exposures, plans."""
from __future__ import annotations

import json
import os
import re
import threading
from copy import deepcopy
from functools import cmp_to_key
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
ECOSYSTEMS = frozenset({"plain", "wren", "heron", "crane"})
DASHBOARD_HTML = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Exposure dashboard</title>\n<style>\n  body { font-family: system-ui, sans-serif; margin: 1.5rem; max-width: 52rem; }\n  #fleet[hidden], #dashboard-error[hidden] { display: none !important; }\n  .row { display: grid; grid-template-columns: 1fr 1fr 1fr 1fr; gap: 0.5rem; padding: 0.4rem 0; border-bottom: 1px solid #ddd; }\n  .controls { display: flex; gap: 0.5rem; flex-wrap: wrap; align-items: center; margin-bottom: 1rem; }\n  input[type=text] { min-width: 16rem; }\n</style>\n</head>\n<body>\n  <h1>Operations dashboard</h1>\n  <div class=\"controls\">\n    <input data-testid=\"dashboard-token\" id=\"dashboard-token\" type=\"text\" placeholder=\"ops token\" autocomplete=\"off\">\n    <button data-testid=\"dashboard-open\" id=\"dashboard-open\" type=\"button\">Open</button>\n    <button data-testid=\"dashboard-refresh\" id=\"dashboard-refresh\" type=\"button\">Refresh</button>\n    <select data-testid=\"exposures-ecosystem\" id=\"exposures-ecosystem\">\n      <option value=\"\">all</option>\n      <option value=\"plain\">plain</option>\n      <option value=\"wren\">wren</option>\n      <option value=\"heron\">heron</option>\n      <option value=\"crane\">crane</option>\n    </select>\n  </div>\n  <div data-testid=\"dashboard-error\" id=\"dashboard-error\" hidden></div>\n  <div id=\"fleet\" hidden>\n    <div>\n      <span data-testid=\"summary-day\" id=\"summary-day\"></span>\n      <span data-testid=\"summary-open-exposures\" id=\"summary-open-exposures\"></span>\n      <span data-testid=\"summary-overdue\" id=\"summary-overdue\"></span>\n      <span data-testid=\"summary-exploited-open\" id=\"summary-exploited-open\"></span>\n      <span data-testid=\"summary-risk\" id=\"summary-risk\"></span>\n    </div>\n    <div data-testid=\"exposures\" id=\"exposures\"></div>\n  </div>\n<script>\n(function () {\n  const tokenEl = document.getElementById(\"dashboard-token\");\n  const errorEl = document.getElementById(\"dashboard-error\");\n  const fleetEl = document.getElementById(\"fleet\");\n  const ecoEl = document.getElementById(\"exposures-ecosystem\");\n  const exposuresEl = document.getElementById(\"exposures\");\n  let opened = false;\n\n  function hideFleet() {\n    fleetEl.hidden = true;\n    exposuresEl.innerHTML = \"\";\n  }\n\n  function showError(msg) {\n    errorEl.hidden = false;\n    errorEl.textContent = msg;\n    hideFleet();\n    opened = false;\n  }\n\n  function clearError() {\n    errorEl.hidden = true;\n    errorEl.textContent = \"\";\n  }\n\n  async function loadFleet() {\n    const token = tokenEl.value;\n    const eco = ecoEl.value;\n    let expUrl = \"/exposures?limit=50\";\n    if (eco) expUrl += \"&ecosystem=\" + encodeURIComponent(eco);\n    const headers = { \"Authorization\": \"Bearer \" + token };\n    let summaryRes, expRes;\n    try {\n      summaryRes = await fetch(\"/summary\", { headers });\n      expRes = await fetch(expUrl, { headers });\n    } catch (e) {\n      showError(\"request failed\");\n      return;\n    }\n    if (!summaryRes.ok || !expRes.ok) {\n      showError(\"token is not the ops token\");\n      return;\n    }\n    const summary = await summaryRes.json();\n    const expBody = await expRes.json();\n    clearError();\n    document.getElementById(\"summary-day\").textContent = String(summary.day);\n    document.getElementById(\"summary-open-exposures\").textContent = String(summary.open_exposures);\n    document.getElementById(\"summary-overdue\").textContent = String(summary.overdue);\n    document.getElementById(\"summary-exploited-open\").textContent = String(summary.exploited_open);\n    document.getElementById(\"summary-risk\").textContent = String(summary.risk);\n    exposuresEl.innerHTML = \"\";\n    const rows = (expBody.exposures || []).slice(0, 50);\n    for (const e of rows) {\n      const id = e.deployment_id + \"/\" + e.advisory_id;\n      const state = e.exploited ? \"exploited\" : (e.overdue ? \"overdue\" : \"open\");\n      const row = document.createElement(\"div\");\n      row.setAttribute(\"data-testid\", \"exposure-\" + id);\n      row.className = \"row\";\n      const pkg = document.createElement(\"div\");\n      pkg.setAttribute(\"data-testid\", \"exposure-\" + id + \"-package\");\n      pkg.textContent = e.ecosystem + \" \" + e.package;\n      const ver = document.createElement(\"div\");\n      ver.setAttribute(\"data-testid\", \"exposure-\" + id + \"-version\");\n      ver.textContent = e.version;\n      const due = document.createElement(\"div\");\n      due.setAttribute(\"data-testid\", \"exposure-\" + id + \"-due\");\n      due.textContent = String(e.fix_by);\n      const st = document.createElement(\"div\");\n      st.setAttribute(\"data-testid\", \"exposure-\" + id + \"-state\");\n      st.textContent = state;\n      row.appendChild(pkg); row.appendChild(ver); row.appendChild(due); row.appendChild(st);\n      exposuresEl.appendChild(row);\n    }\n    fleetEl.hidden = false;\n    opened = true;\n  }\n\n  document.getElementById(\"dashboard-open\").addEventListener(\"click\", function () {\n    loadFleet();\n  });\n  document.getElementById(\"dashboard-refresh\").addEventListener(\"click\", function () {\n    if (!opened && !tokenEl.value) return;\n    loadFleet();\n  });\n  ecoEl.addEventListener(\"change\", function () {\n    if (opened || fleetEl.hidden === false) loadFleet();\n  });\n})();\n</script>\n</body>\n</html>\n"
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

def _default_data_dir() -> Path:
    env = os.environ.get("DATA_DIR")
    if env:
        return Path(env)
    docker = Path("/data")
    if docker.exists() and os.access(docker, os.W_OK):
        return docker
    return Path(__file__).resolve().parent / "data"


DATA_DIR = _default_data_dir()
STATE_PATH = DATA_DIR / "state.json"
_LOCK = threading.RLock()


def empty_state() -> dict:
    return {
        "highest_day": 0,
        "teams": {},  # team_id -> {team_id, token}
        "deployments": {},  # id -> record + history
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "token_index": {},  # token -> caller descriptor
        "retired_tokens": [],  # every token ever issued (for token_taken)
        "releases": {},  # eco/pkg -> list of versions (as released)
        "release_set": {},  # eco/pkg -> list of versions
        "release_info": {},  # eco/pkg -> {ver: {requires: [...]}}
        "advisories": {},  # id -> advisory
        "by_package": {},  # package -> [advisory_ids]
        "scans": {},  # deployment_id -> {packages: {pkg: ver}, last_scan_day}
        "scan_history": {},  # deployment_id -> [{day, packages}, ...] in order received
        "exposures": {},  # "dep/adv" -> exposure record (open only)
        "plans": {},  # day(str) -> plan
        "yanks": {},  # eco/pkg -> list of yanked version spellings (as released)
        "freezes": {},  # deployment_id -> [{from, until, day}, ...]
        "acceptances": [],  # [{deployment_id, advisory_id, from, until, seq}, ...]
        "idempotency": {},  # "caller|key" -> {status, body, path, req_body}
        "as_of_floor": 0,  # after stage-2/3 import: as_of/known must be >= this
        "accept_seq": 0,  # monotonic accept order for day-bearing successes
        "day_log": [],  # day of each successful day-bearing request, accept order
    }


STATE = empty_state()


def ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_state() -> None:
    global STATE
    ensure_data_dir()
    if STATE_PATH.exists():
        with STATE_PATH.open("r", encoding="utf-8") as fh:
            STATE = json.load(fh)
    else:
        STATE = empty_state()
        persist()


def persist() -> None:
    ensure_data_dir()
    tmp = STATE_PATH.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(STATE, fh, separators=(",", ":"), sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, STATE_PATH)


NUMBER_RE = re.compile(r"^(0|[1-9][0-9]{0,8})$")
PLAIN_RE = re.compile(
    r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$"
)
WREN_RE = re.compile(
    r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
HERON_RE = re.compile(
    r"^(?:(0|[1-9][0-9]{0,8})!)?"
    r"((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,4})"
    r"(?:(a|b|rc)(0|[1-9][0-9]{0,8})|(\.post|\.dev)(0|[1-9][0-9]{0,8}))?$"
)
CRANE_PART_RE = re.compile(r"^[0-9A-Za-z.+\~]+$")
CRANE_DIGIT_RUN = re.compile(r"\d+")


def _check_len(text: str) -> None:
    if not isinstance(text, str) or not text or len(text) > 64:
        raise ValueError("bad version")


def parse_plain(text: str) -> tuple:
    _check_len(text)
    m = PLAIN_RE.fullmatch(text)
    if not m:
        raise ValueError("bad version")
    return tuple(int(p) for p in m.groups())


def _wren_pre_ids(pre: str | None) -> list | None:
    if pre is None:
        return None
    ids = []
    for part in pre.split("."):
        if part.isdigit():
            if not NUMBER_RE.fullmatch(part):
                raise ValueError("bad version")
            ids.append((1, int(part)))
        else:
            ids.append((0, part))
    return ids


def parse_wren(text: str) -> tuple:
    _check_len(text)
    m = WREN_RE.fullmatch(text)
    if not m:
        raise ValueError("bad version")
    maj, minor, pat, pre, _build = m.groups()
    pre_ids = _wren_pre_ids(pre)
    # sort key: core, then 0 if has pre else 1 (no-pre newer), then ids
    has_pre = 0 if pre_ids is not None else 1
    return (int(maj), int(minor), int(pat), has_pre, pre_ids or [])


def parse_heron(text: str) -> tuple:
    _check_len(text)
    m = HERON_RE.fullmatch(text)
    if not m:
        raise ValueError("bad version")
    epoch_s, release_s, ab_kind, ab_n, dot_kind, dot_n = m.groups()
    epoch = int(epoch_s) if epoch_s is not None else 0
    release = tuple(int(x) for x in release_s.split("."))
    release = release + (0,) * (5 - len(release))
    if ab_kind is not None:
        kind, num = ab_kind, int(ab_n)
    elif dot_kind is not None:
        kind, num = dot_kind[1:], int(dot_n)  # post / dev
    else:
        kind, num = None, 0
    rank = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}[kind]
    return (epoch, release, rank, num)


def _crane_split_runs(part: str) -> list:
    """Alternating non-digit, digit runs starting with non-digit (maybe empty)."""
    runs = []
    i = 0
    n = len(part)
    while i < n:
        # non-digit run
        j = i
        while j < n and not part[j].isdigit():
            j += 1
        runs.append(("s", part[i:j]))
        i = j
        # digit run
        j = i
        while j < n and part[j].isdigit():
            j += 1
        dig = part[i:j]
        if dig and len(dig) > 9:
            raise ValueError("bad version")
        runs.append(("d", dig))
        i = j
    return runs


def _crane_char_key(c: str):
    if c == "~":
        return (0, "")
    if c.isalpha():
        return (2, c)
    if c == ".":
        return (3, "")
    if c == "+":
        return (4, "")
    # should not appear in non-digit runs
    return (2, c)


def _crane_non_digit_cmp(a: str, b: str) -> int:
    """Return -1 if a older than b, 0 equal, 1 newer. End-of-run rank is 1."""
    la, lb = len(a), len(b)
    n = max(la, lb)
    for i in range(n):
        if i >= la:
            # a ended; end vs b[i]
            bk = _crane_char_key(b[i])
            # end rank = (1, "")
            ak = (1, "")
            if ak < bk:
                return -1
            if ak > bk:
                return 1
            continue
        if i >= lb:
            ak = _crane_char_key(a[i])
            bk = (1, "")
            if ak < bk:
                return -1
            if ak > bk:
                return 1
            continue
        ak = _crane_char_key(a[i])
        bk = _crane_char_key(b[i])
        if ak < bk:
            return -1
        if ak > bk:
            return 1
    return 0


def _crane_part_cmp(a: str, b: str) -> int:
    ra, rb = _crane_split_runs(a), _crane_split_runs(b)
    n = max(len(ra), len(rb))
    for i in range(n):
        ta = ra[i] if i < len(ra) else None
        tb = rb[i] if i < len(rb) else None
        if ta is None:
            ta = ("s", "") if (tb and tb[0] == "s") else ("d", "")
        if tb is None:
            tb = ("s", "") if ta[0] == "s" else ("d", "")
        if ta[0] != tb[0]:
            # should stay aligned if both start with non-digit; pad missing
            pass
        if ta[0] == "d" and tb[0] == "d":
            va = int(ta[1]) if ta[1] else 0
            vb = int(tb[1]) if tb[1] else 0
            if va < vb:
                return -1
            if va > vb:
                return 1
        else:
            # treat as non-digit
            sa = ta[1] if ta[0] == "s" else ""
            sb = tb[1] if tb[0] == "s" else ""
            if ta[0] != "s" or tb[0] != "s":
                # mismatched types — compare digit vs empty non-digit carefully
                if ta[0] == "d":
                    sa, sb = "", tb[1] if tb[0] == "s" else ""
                    # Actually keep alignment: pad with empty of expected type
                c = _crane_non_digit_cmp(
                    ta[1] if ta[0] == "s" else "",
                    tb[1] if tb[0] == "s" else "",
                )
                if c:
                    return c
                if ta[0] == "d" or tb[0] == "d":
                    va = int(ta[1]) if ta[0] == "d" and ta[1] else 0
                    vb = int(tb[1]) if tb[0] == "d" and tb[1] else 0
                    if va < vb:
                        return -1
                    if va > vb:
                        return 1
                continue
            c = _crane_non_digit_cmp(sa, sb)
            if c:
                return c
    return 0


def parse_crane(text: str) -> tuple:
    _check_len(text)
    if not isinstance(text, str):
        raise ValueError("bad version")
    rest = text
    epoch = 0
    if ":" in rest:
        ep, rest = rest.split(":", 1)
        if not NUMBER_RE.fullmatch(ep):
            raise ValueError("bad version")
        epoch = int(ep)
    # split revision on first '-'
    if "-" in rest:
        upstream, revision = rest.split("-", 1)
    else:
        upstream, revision = rest, "0"
    if not upstream or not upstream[0].isdigit():
        raise ValueError("bad version")
    if not CRANE_PART_RE.fullmatch(upstream):
        raise ValueError("bad version")
    if not CRANE_PART_RE.fullmatch(revision):
        raise ValueError("bad version")
    # validate digit runs length
    for part in (upstream, revision):
        for m in CRANE_DIGIT_RUN.finditer(part):
            if len(m.group(0)) > 9:
                raise ValueError("bad version")
    # return comparable via custom cmp stored as opaque — use wrapper
    return (epoch, upstream, revision)


def parse_version(eco: str, text: str):
    if eco == "plain":
        return ("plain", parse_plain(text))
    if eco == "wren":
        return ("wren", parse_wren(text))
    if eco == "heron":
        return ("heron", parse_heron(text))
    if eco == "crane":
        return ("crane", parse_crane(text))
    raise ValueError("bad ecosystem")


def version_cmp(eco: str, a: str, b: str) -> int:
    """-1 if a older than b, 0 same, 1 if a newer."""
    if eco == "crane":
        ka = parse_crane(a)
        kb = parse_crane(b)
        if ka[0] < kb[0]:
            return -1
        if ka[0] > kb[0]:
            return 1
        c = _crane_part_cmp(ka[1], kb[1])
        if c:
            return c
        return _crane_part_cmp(ka[2], kb[2])
    ka = parse_version(eco, a)[1]
    kb = parse_version(eco, b)[1]
    if ka < kb:
        return -1
    if ka > kb:
        return 1
    return 0


def version_lt(eco: str, a: str, b: str) -> bool:
    return version_cmp(eco, a, b) < 0


def version_same(eco: str, a: str, b: str) -> bool:
    return version_cmp(eco, a, b) == 0


def version_le(eco: str, a: str, b: str) -> bool:
    return version_cmp(eco, a, b) <= 0


def inside_range(eco: str, v: str, ranges: list) -> bool:
    for r in ranges:
        intro, fixed = r.get("introduced"), r.get("fixed")
        ok_i = intro is None or version_cmp(eco, v, intro) >= 0
        ok_f = fixed is None or version_cmp(eco, v, fixed) < 0
        if ok_i and ok_f:
            return True
    return False


def version_sort_key(eco: str, text: str):
    if eco == "crane":
        # decorate with cmp-friendly index via parse only — use tuple of cmp against sentinel
        # Store parse and use functools — for sorting list, use cmp_to_key
        return parse_crane(text)
    return parse_version(eco, text)[1]


def released_match(release_list: list, eco: str, ver: str) -> str | None:
    """Return stored released spelling that is the same version, or None."""
    for r in release_list:
        if version_same(eco, ver, r):
            return r
    return None


def is_yanked(key_pkg: str, eco: str, ver: str) -> bool:
    for y in STATE["yanks"].get(key_pkg, []):
        if version_same(eco, ver, y):
            return True
    return False


def yanked_match(key_pkg: str, eco: str, ver: str) -> str | None:
    for y in STATE["yanks"].get(key_pkg, []):
        if version_same(eco, ver, y):
            return y
    return None


def is_frozen(dep_id: str, day: int) -> bool:
    for fr in STATE["freezes"].get(dep_id, []):
        if fr["from"] <= day <= fr["until"]:
            return True
    return False


def accepted_until_for(
    dep_id: str, adv_id: str, day: int, known_max_seq: int | None = None,
) -> int | None:
    """Highest until among acceptances covering day for dep+adv, else None."""
    best = None
    for row in STATE.get("acceptances", []):
        if row["deployment_id"] != dep_id or row["advisory_id"] != adv_id:
            continue
        if not seq_ok(row.get("seq"), known_max_seq):
            continue
        if row["from"] <= day <= row["until"]:
            if best is None or row["until"] > best:
                best = row["until"]
    return best


def is_accepted_on(
    dep_id: str, adv_id: str, day: int, known_max_seq: int | None = None,
) -> bool:
    return accepted_until_for(dep_id, adv_id, day, known_max_seq) is not None


def fix_by_day(opened: int, severity: int) -> int:
    for floor, days in BANDS:
        if severity >= floor:
            return opened + days
    return opened + 180


def weight(crit: int, severity: int, exploited_day, day: int, due: int) -> int:
    exp = 10 if exploited_day is not None and exploited_day <= day else 1
    late = 5 if day > due else 1
    return crit * severity * exp * late


def exact_keys(obj: dict, allowed: set) -> bool:
    return set(obj.keys()) <= allowed and isinstance(obj, dict)


def is_id(value) -> bool:
    return isinstance(value, str) and bool(ID_RE.fullmatch(value))


def is_package(value) -> bool:
    return isinstance(value, str) and bool(PACKAGE_RE.fullmatch(value))


def parse_ecosystem(obj: dict) -> str:
    if "ecosystem" not in obj:
        return "plain"
    eco = obj["ecosystem"]
    if not isinstance(eco, str) or eco not in ECOSYSTEMS:
        raise ValueError("bad ecosystem")
    return eco


def pkg_key(eco: str, name: str) -> str:
    return f"{eco}/{name}"


def split_pkg_key(key: str) -> tuple[str, str]:
    eco, name = key.split("/", 1)
    return eco, name


def caller_of(token: str | None):
    if not token:
        return None
    return STATE["token_index"].get(token)


def register_token(token: str, caller: dict) -> None:
    STATE["token_index"][token] = caller
    if token not in STATE["retired_tokens"]:
        STATE["retired_tokens"].append(token)


def revoke_token(old: str) -> None:
    STATE["token_index"].pop(old, None)


def scan_entry_as_of(dep_id: str, day: int) -> dict | None:
    """Scan in effect at end of day: highest scan day <= day; ties → last accepted."""
    best = None
    for entry in STATE.get("scan_history", {}).get(dep_id, []):
        if entry["day"] > day:
            continue
        if best is None or entry["day"] > best["day"]:
            best = entry
        elif entry["day"] == best["day"]:
            # same scan day: later accept order wins
            best = entry
    if best is not None:
        return best
    # Fallback for state without history: current scan if its day fits.
    scan = STATE["scans"].get(dep_id)
    if scan and scan.get("last_scan_day") is not None and scan["last_scan_day"] <= day:
        return {"day": scan["last_scan_day"], "packages": scan["packages"]}
    return None


def running_as_of(dep_id: str, day: int) -> dict:
    entry = scan_entry_as_of(dep_id, day)
    return dict(entry["packages"]) if entry else {}


def deployment_as_of(dep_id: str, day: int) -> dict:
    dep = STATE["deployments"][dep_id]
    hist = [h for h in dep["history"] if h["day"] <= day]
    row = hist[-1]
    entry = scan_entry_as_of(dep_id, day)
    packages = []
    last_scan = None
    if entry:
        rows = []
        for key, ver in entry["packages"].items():
            eco, name = split_pkg_key(key)
            rows.append((eco, name, ver))
        rows.sort(key=lambda t: (t[0], t[1]))
        packages = [
            {"ecosystem": eco, "package": name, "version": ver}
            for eco, name, ver in rows
        ]
        last_scan = entry["day"]
    return {
        "deployment_id": dep_id,
        "team_id": dep["team_id"],
        "criticality": row["criticality"],
        "windows": list(row["windows"]),
        "packages": packages,
        "last_scan_day": last_scan,
    }


def criticality_on(dep_id: str, day: int) -> int:
    hist = [h for h in STATE["deployments"][dep_id]["history"] if h["day"] <= day]
    return hist[-1]["criticality"]


def windows_on(dep_id: str, day: int) -> list:
    hist = [h for h in STATE["deployments"][dep_id]["history"] if h["day"] <= day]
    return hist[-1]["windows"]


def advisory_public(adv: dict) -> dict:
    return {
        "advisory_id": adv["advisory_id"],
        "ecosystem": adv.get("ecosystem", "plain"),
        "package": adv["package"],
        "ranges": deepcopy(adv["ranges"]),
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
        "amended_day": adv.get("amended_day"),
        "withdrawn_day": adv.get("withdrawn_day"),
    }


def advisory_withdrawn(adv: dict) -> bool:
    return adv.get("withdrawn_day") is not None


def max_seq_for_known(known: int) -> int:
    """Highest accept seq visible at end of day `known` (0 = none)."""
    for i, d in enumerate(STATE.get("day_log", [])):
        if d > known:
            return i
    return len(STATE.get("day_log", []))


def seq_ok(seq, max_seq: int | None) -> bool:
    if max_seq is None:
        return True
    return seq is not None and seq <= max_seq


def advisory_state_as_of(
    adv: dict, day: int, max_seq: int | None = None,
) -> dict | None:
    """Ranges/severity as of end of day, or None if not covering then."""
    pub_seq = adv.get("publish_seq")
    if adv["published_day"] > day or not seq_ok(pub_seq, max_seq):
        return None
    wd = adv.get("withdrawn_day")
    wseq = adv.get("withdraw_seq")
    if wd is not None and wd <= day and seq_ok(wseq, max_seq):
        return None
    ranges = None
    severity = None
    for row in adv.get("revision_history", []):
        if row["day"] > day:
            break
        if not seq_ok(row.get("seq"), max_seq):
            continue
        if "ranges" in row:
            ranges = row["ranges"]
        if "severity" in row:
            severity = row["severity"]
    if ranges is None:
        return None
    return {"ranges": ranges, "severity": severity if severity is not None else adv["severity"]}


def running_map(dep_id: str) -> dict:
    scan = STATE["scans"].get(dep_id)
    return dict(scan["packages"]) if scan else {}


def release_requires(eco: str, pkg: str, ver: str) -> list:
    info = STATE.get("release_info", {}).get(pkg_key(eco, pkg), {}).get(ver)
    if not info:
        return []
    return list(info.get("requires", []))


def compute_via_for_running(running: dict, eco: str, package: str) -> list:
    target = pkg_key(eco, package)
    if target not in running:
        return []
    requires_map = {k: set() for k in running}
    required_by = {k: set() for k in running}
    for key, ver in running.items():
        e, name = split_pkg_key(key)
        for req in release_requires(e, name, ver):
            rk = pkg_key(e, req["package"])
            if rk in running:
                requires_map[key].add(rk)
                required_by[rk].add(key)
    top_level = [k for k in running if not required_by[k]]
    via = []
    for tl in top_level:
        seen = set()
        stack = [tl]
        reached = False
        while stack:
            cur = stack.pop()
            if cur == target:
                reached = True
                break
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(requires_map.get(cur, ()))
        if reached:
            via.append(split_pkg_key(tl)[1])
    return sorted(set(via))


def compute_via(dep_id: str, eco: str, package: str) -> list:
    return compute_via_for_running(running_map(dep_id), eco, package)


def requirement_holds(running: dict, eco: str, req_pkg: str, rng: dict) -> bool:
    key = pkg_key(eco, req_pkg)
    if key not in running:
        return False
    return inside_range(eco, running[key], [rng])


def apply_dep_upgrades(running: dict, ups: list) -> dict:
    out = dict(running)
    for eco, pkg, ver in ups:
        out[pkg_key(eco, pkg)] = ver
    return out


def requirements_ok(running_after: dict, upgraded_keys: set) -> bool:
    for key in upgraded_keys:
        eco, pkg = split_pkg_key(key)
        ver = running_after[key]
        for req in release_requires(eco, pkg, ver):
            if not requirement_holds(running_after, eco, req["package"], req["range"]):
                return False
    for key, ver in running_after.items():
        eco, pkg = split_pkg_key(key)
        for req in release_requires(eco, pkg, ver):
            rk = pkg_key(eco, req["package"])
            if rk in upgraded_keys:
                if not requirement_holds(running_after, eco, req["package"], req["range"]):
                    return False
    return True


def exposure_closes(running_after: dict, eco: str, package: str, ranges: list) -> bool:
    key = pkg_key(eco, package)
    if key not in running_after:
        return True
    return not inside_range(eco, running_after[key], ranges)


def newer_versions(eco: str, pkg: str, current: str) -> list:
    key = pkg_key(eco, pkg)
    out = []
    for ver in STATE["release_set"].get(key, []):
        try:
            if is_yanked(key, eco, ver):
                continue
            if version_lt(eco, current, ver):
                out.append(ver)
        except ValueError:
            continue
    out.sort(key=cmp_to_key(lambda a, b: version_cmp(eco, a, b)))
    return out


def exposure_public(
    exp: dict,
    as_of: int | None = None,
    running: dict | None = None,
    known_max_seq: int | None = None,
) -> dict:
    adv = STATE["advisories"][exp["advisory_id"]]
    day = STATE["highest_day"] if as_of is None else as_of
    eco = exp.get("ecosystem", "plain")
    if running is None:
        via = compute_via(exp["deployment_id"], eco, exp["package"])
    else:
        via = compute_via_for_running(running, eco, exp["package"])
    exploited_day = adv["exploited_day"]
    if not seq_ok(adv.get("exploited_seq"), known_max_seq):
        exploited_day = None
    if as_of is None:
        exploited = exploited_day is not None
    else:
        exploited = exploited_day is not None and exploited_day <= as_of
    # fix_by from severity on the day read (highest or as_of)
    state = advisory_state_as_of(adv, day, known_max_seq)
    sev = state["severity"] if state else adv["severity"]
    due = fix_by_day(exp["opened_day"], sev)
    acc_until = accepted_until_for(
        exp["deployment_id"], exp["advisory_id"], day, known_max_seq,
    )
    accepted = acc_until is not None
    return {
        "deployment_id": exp["deployment_id"],
        "advisory_id": exp["advisory_id"],
        "ecosystem": eco,
        "package": exp["package"],
        "version": exp["version"],
        "via": via,
        "opened_day": exp["opened_day"],
        "fix_by": due,
        "exploited": exploited,
        "overdue": (day > due) and not accepted,
        "accepted_until": acc_until,
    }


def refresh_scan_current(dep_id: str) -> None:
    """Current run = last scan among those with the max scan day; last_scan_day = that max."""
    hist = STATE.get("scan_history", {}).get(dep_id, [])
    if not hist:
        STATE["scans"].pop(dep_id, None)
        return
    max_day = max(e["day"] for e in hist)
    last = None
    for entry in hist:
        if entry["day"] == max_day:
            last = entry
    STATE["scans"][dep_id] = {
        "packages": dict(last["packages"]),
        "last_scan_day": max_day,
    }


def rebuild_dep_exposures(dep_id: str) -> None:
    """Rebuild open exposures for one deployment from history through highest_day."""
    as_of = STATE["highest_day"]
    for key in list(STATE["exposures"]):
        if STATE["exposures"][key]["deployment_id"] == dep_id:
            del STATE["exposures"][key]
    for row in exposures_as_of(as_of):
        if row["deployment_id"] != dep_id:
            continue
        STATE["exposures"][open_key(dep_id, row["advisory_id"])] = {
            "deployment_id": dep_id,
            "advisory_id": row["advisory_id"],
            "ecosystem": row["ecosystem"],
            "package": row["package"],
            "version": row["version"],
            "opened_day": row["opened_day"],
            "fix_by": row["fix_by"],
        }



def open_key(dep_id: str, adv_id: str) -> str:
    return f"{dep_id}/{adv_id}"


def recompute_exposures_for(dep_id: str, day: int) -> None:
    """Open/close exposures for one deployment based on what it currently runs."""
    scan = STATE["scans"].get(dep_id)
    running = scan["packages"] if scan else {}
    holding = {}
    for key, ver in running.items():
        eco, package = split_pkg_key(key)
        for adv_id in STATE["by_package"].get(key, []):
            adv = STATE["advisories"][adv_id]
            if advisory_withdrawn(adv):
                continue
            if inside_range(eco, ver, adv["ranges"]):
                holding[adv_id] = (eco, package, ver)

    # close
    for key in list(STATE["exposures"]):
        exp = STATE["exposures"][key]
        if exp["deployment_id"] != dep_id:
            continue
        if exp["advisory_id"] not in holding:
            del STATE["exposures"][key]

    # open or update version
    for adv_id, (eco, package, ver) in holding.items():
        key = open_key(dep_id, adv_id)
        if key in STATE["exposures"]:
            STATE["exposures"][key]["version"] = ver
            STATE["exposures"][key]["package"] = package
            STATE["exposures"][key]["ecosystem"] = eco
        else:
            adv = STATE["advisories"][adv_id]
            STATE["exposures"][key] = {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "ecosystem": eco,
                "package": package,
                "version": ver,
                "opened_day": day,
                "fix_by": fix_by_day(day, adv["severity"]),
            }


def close_exposures_for_advisory(adv_id: str) -> None:
    for key in list(STATE["exposures"]):
        if STATE["exposures"][key]["advisory_id"] == adv_id:
            del STATE["exposures"][key]


def recompute_all_for_advisory(key: str, day: int) -> None:
    for dep_id, scan in STATE["scans"].items():
        if key in scan.get("packages", {}):
            rebuild_dep_exposures(dep_id)


def recompute_all_deployments(day: int) -> None:
    for dep_id in list(STATE["scans"].keys()):
        rebuild_dep_exposures(dep_id)


def list_open_exposures() -> list:
    rows = [exposure_public(e) for e in STATE["exposures"].values()]
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    return rows


def exposures_as_of(as_of: int, known: int | None = None) -> list:
    """Rebuild open exposures as of as_of; with known, only pre-cutoff knowledge."""
    max_seq = max_seq_for_known(known) if known is not None else None
    events: list[tuple] = []
    for adv_id, adv in STATE["advisories"].items():
        pub = adv["published_day"]
        pseq = adv.get("publish_seq")
        if pub <= as_of and seq_ok(pseq, max_seq):
            events.append((pub, pseq or 0, 0, "adv", adv_id))
        for row in adv.get("revision_history", [])[1:]:
            if row["day"] <= as_of and seq_ok(row.get("seq"), max_seq):
                events.append((row["day"], row.get("seq") or 0, 0, "amend", adv_id))
        wd = adv.get("withdrawn_day")
        wseq = adv.get("withdraw_seq")
        if wd is not None and wd <= as_of and seq_ok(wseq, max_seq):
            events.append((wd, wseq or 0, 0, "withdraw", adv_id))
    for dep_id, hist in STATE.get("scan_history", {}).items():
        for entry in hist:
            if entry["day"] <= as_of and seq_ok(entry.get("seq"), max_seq):
                events.append((entry["day"], entry.get("seq") or 0, 1, "scan", dep_id, entry))
    if not STATE.get("scan_history"):
        for dep_id, scan in STATE["scans"].items():
            d = scan.get("last_scan_day")
            if d is not None and d <= as_of:
                events.append((d, 0, 1, "scan", dep_id, {
                    "day": d, "packages": scan["packages"], "seq": None,
                }))
    # day, seq, kind-order, ...
    events.sort(key=lambda t: (t[0], t[1], t[2], t[3]))

    running: dict[str, dict] = {}
    open_exps: dict[str, dict] = {}
    live: set[str] = set()

    def recompute_dep(dep_id: str, day: int) -> None:
        pkgs = running.get(dep_id, {})
        holding = {}
        for key, ver in pkgs.items():
            eco, package = split_pkg_key(key)
            for adv_id in STATE["by_package"].get(key, []):
                if adv_id not in live:
                    continue
                adv = STATE["advisories"][adv_id]
                state = advisory_state_as_of(adv, day, max_seq)
                if state is None:
                    continue
                if inside_range(eco, ver, state["ranges"]):
                    holding[adv_id] = (eco, package, ver, state["severity"])
        for key in list(open_exps):
            exp = open_exps[key]
            if exp["deployment_id"] != dep_id:
                continue
            if exp["advisory_id"] not in holding:
                del open_exps[key]
        for adv_id, (eco, package, ver, sev) in holding.items():
            key = open_key(dep_id, adv_id)
            if key in open_exps:
                open_exps[key]["version"] = ver
                open_exps[key]["package"] = package
                open_exps[key]["ecosystem"] = eco
            else:
                open_exps[key] = {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "ecosystem": eco,
                    "package": package,
                    "version": ver,
                    "opened_day": day,
                    "fix_by": fix_by_day(day, sev),
                }

    for ev in events:
        kind = ev[3]
        day = ev[0]
        if kind == "adv":
            adv_id = ev[4]
            live.add(adv_id)
            adv = STATE["advisories"][adv_id]
            key = pkg_key(adv.get("ecosystem", "plain"), adv["package"])
            for dep_id, pkgs in list(running.items()):
                if key in pkgs:
                    recompute_dep(dep_id, day)
        elif kind == "amend":
            for dep_id in list(running.keys()):
                recompute_dep(dep_id, day)
        elif kind == "withdraw":
            adv_id = ev[4]
            live.discard(adv_id)
            for key in list(open_exps):
                if open_exps[key]["advisory_id"] == adv_id:
                    del open_exps[key]
        else:
            dep_id, entry = ev[4], ev[5]
            running[dep_id] = dict(entry["packages"])
            recompute_dep(dep_id, day)

    rows = []
    for exp in open_exps.values():
        # exploited as known: only if flag accept seq is visible
        adv = STATE["advisories"][exp["advisory_id"]]
        exp_view = dict(exp)
        rows.append(exposure_public(
            exp_view, as_of=as_of, running=running.get(exp["deployment_id"], {}),
            known_max_seq=max_seq,
        ))
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    return rows


def parse_as_of_value(raw: str) -> int | None:
    """Parse as_of query value; None means invalid."""
    if not isinstance(raw, str) or not raw:
        return None
    if raw[0] == "-":
        return None
    if not raw.isdigit():
        return None
    # reject leading zeros except "0"
    if len(raw) > 1 and raw[0] == "0":
        return None
    return int(raw)


def make_plan(day: int, slots: int) -> list:
    """Stage-3 starting policy: rule-3-safe singles, then minimal closing sets."""
    from itertools import combinations, product

    ranked = []
    for exp in STATE["exposures"].values():
        dep_id = exp["deployment_id"]
        if is_frozen(dep_id, day):
            continue
        if is_accepted_on(dep_id, exp["advisory_id"], day):
            continue
        if day % 7 not in windows_on(dep_id, day):
            continue
        adv = STATE["advisories"][exp["advisory_id"]]
        eco = exp.get("ecosystem", "plain")
        w = weight(
            criticality_on(dep_id, day),
            adv["severity"],
            adv["exploited_day"],
            day,
            exp["fix_by"],
        )
        ranked.append((-w, dep_id, exp["advisory_id"], eco, exp["package"], exp["version"], adv))
    ranked.sort()

    upgrades: list[dict] = []
    taken: set = set()
    used_slots = 0
    shared_groups: list = []

    def shares_slot(eco: str, package: str, target: str) -> bool:
        for e, p, v in shared_groups:
            if e == eco and p == package and version_same(eco, target, v):
                return True
        return False

    def slot_cost(eco: str, package: str, target: str) -> int:
        if eco == "plain":
            return 1
        return 0 if shares_slot(eco, package, target) else 1

    def commit_slots(eco: str, package: str, target: str, cost: int) -> None:
        nonlocal used_slots
        used_slots += cost
        if eco != "plain" and cost == 1:
            shared_groups.append((eco, package, target))

    def planned_for_dep(dep_id: str) -> list:
        return [
            (u["ecosystem"], u["package"], u["version"])
            for u in upgrades
            if u["deployment_id"] == dep_id
        ]

    def base_running(dep_id: str) -> dict:
        return apply_dep_upgrades(running_map(dep_id), planned_for_dep(dep_id))

    def try_add_set(dep_id: str, ups: list) -> bool:
        nonlocal used_slots
        filtered = []
        for eco, pkg, ver in ups:
            pair = (dep_id, eco, pkg)
            if pair in taken:
                existing = [
                    u for u in upgrades
                    if u["deployment_id"] == dep_id
                    and u["ecosystem"] == eco
                    and u["package"] == pkg
                ]
                if existing and not version_same(eco, existing[0]["version"], ver):
                    return False
                continue
            filtered.append((eco, pkg, ver))
        if not filtered:
            return True
        costs = [slot_cost(eco, pkg, ver) for eco, pkg, ver in filtered]
        cost = sum(costs)
        if used_slots + cost > slots:
            return False
        running = apply_dep_upgrades(base_running(dep_id), filtered)
        upgraded = {pkg_key(e, p) for e, p, _v in planned_for_dep(dep_id)}
        upgraded |= {pkg_key(e, p) for e, p, _v in filtered}
        if not requirements_ok(running, upgraded):
            return False
        for (eco, pkg, ver), c in zip(filtered, costs):
            upgrades.append({
                "deployment_id": dep_id,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
            })
            taken.add((dep_id, eco, pkg))
            commit_slots(eco, pkg, ver, c)
        return True

    def single_closers(dep_id, eco, package, adv):
        base = base_running(dep_id)
        key = pkg_key(eco, package)
        if key not in base:
            return []
        out = []
        for ver in newer_versions(eco, package, base[key]):
            trial = [(eco, package, ver)]
            running = apply_dep_upgrades(base, trial)
            upgraded = {pkg_key(e, p) for e, p, _v in planned_for_dep(dep_id)}
            upgraded.add(key)
            if not requirements_ok(running, upgraded):
                continue
            if not exposure_closes(running, eco, package, adv["ranges"]):
                continue
            out.append(ver)
        return out

    def minimal_closing_set(dep_id, eco, package, adv):
        base = base_running(dep_id)
        vuln = pkg_key(eco, package)
        if vuln not in base:
            return None
        keys = sorted(base.keys())
        options = []
        for key in keys:
            e, p = split_pkg_key(key)
            vers = newer_versions(e, p, base[key])
            options.append((key, e, p, vers))
        n = len(options)
        for size in range(1, n + 1):
            for idxs in combinations(range(n), size):
                lists = []
                ok = True
                for i in idxs:
                    key, e, p, vers = options[i]
                    if not vers:
                        ok = False
                        break
                    lists.append([(e, p, v) for v in vers])
                if not ok:
                    continue
                for combo in product(*lists):
                    ups = list(combo)
                    running = apply_dep_upgrades(base, ups)
                    upgraded = {pkg_key(e, p) for e, p, _v in planned_for_dep(dep_id)}
                    upgraded |= {pkg_key(e, p) for e, p, _v in ups}
                    if not exposure_closes(running, eco, package, adv["ranges"]):
                        continue
                    if not requirements_ok(running, upgraded):
                        continue
                    return ups
        return None

    while True:
        added = False
        for _neg_w, dep_id, _adv_id, eco, package, _cur, adv in ranked:
            if (dep_id, eco, package) in taken:
                continue
            closers = single_closers(dep_id, eco, package, adv)
            if not closers:
                continue
            if try_add_set(dep_id, [(eco, package, closers[0])]):
                added = True
                break
        if not added:
            break

    while True:
        added = False
        for _neg_w, dep_id, _adv_id, eco, package, _cur, adv in ranked:
            if exposure_closes(base_running(dep_id), eco, package, adv["ranges"]):
                continue
            s = minimal_closing_set(dep_id, eco, package, adv)
            if not s:
                continue
            if try_add_set(dep_id, s):
                added = True
                break
        if not added:
            break

    return upgrades



def upgrade_stage1_state(state: dict) -> dict:
    """Rewrite a stage-1 export so every package is in plain for stage-2."""
    out = deepcopy(state)

    def remap_pkg_map(m: dict) -> dict:
        new = {}
        for k, v in m.items():
            if "/" in k:
                new[k] = v
            else:
                new[pkg_key("plain", k)] = v
        return new

    out["releases"] = remap_pkg_map(out.get("releases", {}))
    out["release_set"] = remap_pkg_map(out.get("release_set", {}))
    out["by_package"] = remap_pkg_map(out.get("by_package", {}))

    scans = {}
    for dep_id, scan in out.get("scans", {}).items():
        pkgs = {}
        for k, ver in scan.get("packages", {}).items():
            key = k if "/" in k else pkg_key("plain", k)
            pkgs[key] = ver
        scans[dep_id] = {"packages": pkgs, "last_scan_day": scan.get("last_scan_day")}
    out["scans"] = scans

    for adv in out.get("advisories", {}).values():
        adv.setdefault("ecosystem", "plain")

    for exp in out.get("exposures", {}).values():
        exp.setdefault("ecosystem", "plain")

    for plan in out.get("plans", {}).values():
        for up in plan.get("upgrades", []):
            up.setdefault("ecosystem", "plain")

    out.setdefault("yanks", {})
    out.setdefault("freezes", {})
    out.setdefault("release_info", {})
    return out


def prepare_imported_state(state: dict, fmt: str) -> dict:
    """Normalize an imported document (scan history, requires, as_of/scan floor)."""
    state = deepcopy(state)
    state.setdefault("yanks", {})
    state.setdefault("freezes", {})
    state.setdefault("release_info", {})
    state.setdefault("scan_history", {})
    state.setdefault("acceptances", [])
    state.setdefault("day_log", [])
    state.setdefault("accept_seq", int(state.get("accept_seq", 0) or 0))
    if not state["scan_history"]:
        hist = {}
        for dep_id, scan in state.get("scans", {}).items():
            day = scan.get("last_scan_day")
            if day is not None:
                hist[dep_id] = [{
                    "day": day,
                    "packages": dict(scan.get("packages", {})),
                }]
        state["scan_history"] = hist
    if fmt in ("exposure-stage1-v1", "exposure-stage2-v1", "exposure-stage3-v1"):
        # Prior-stage exports: no acceptances; stage-1/2 releases require nothing.
        if fmt in ("exposure-stage1-v1", "exposure-stage2-v1"):
            for vers in state.get("release_info", {}).values():
                if not isinstance(vers, dict):
                    continue
                for info in vers.values():
                    if isinstance(info, dict):
                        info["requires"] = []
        state["acceptances"] = []
        # Floor: as_of/known and scans may not go below the document's highest day.
        state["as_of_floor"] = int(state["highest_day"])
    else:
        state.setdefault("as_of_floor", 0)
    return state


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, status: int, payload, persist_after: bool = False) -> None:
        body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)
        if persist_after:
            persist()

    def fail(self, status: int, code: str, message: str | None = None,
             persist_after: bool = False) -> None:
        self.send_json(
            status,
            {"error": {"code": code, "message": message or code}},
            persist_after=persist_after,
        )

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(parsed, dict):
            return None
        return parsed

    def bearer(self) -> str | None:
        auth = self.headers.get("Authorization")
        if not auth or not auth.startswith("Bearer "):
            return None
        return auth[7:]

    def do_GET(self):
        with _LOCK:
            self.dispatch("GET")

    def do_POST(self):
        with _LOCK:
            self.dispatch("POST")

    def dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        if method == "GET" and path == "/health":
            return self.send_json(200, {"status": "ok"})
        if method == "GET" and path == "/dashboard":
            return self.handle_dashboard()

        if method == "POST" and path == "/_test/reset":
            return self.handle_reset()
        if method == "GET" and path == "/_test/export":
            return self.handle_export()
        if method == "POST" and path == "/_test/import":
            return self.handle_import()

        token = self.bearer()
        caller = caller_of(token)
        if caller is None:
            return self.fail(401, "unauthenticated")

        # route table
        if method == "POST" and path == "/tokens":
            return self.gated(caller, {"ops"}, path, self.handle_tokens)
        if method == "POST" and path == "/releases":
            return self.gated(caller, {"feed"}, path, self.handle_releases)
        if method == "POST" and path == "/yanks":
            return self.gated(caller, {"feed"}, path, self.handle_yanks)
        if method == "POST" and path == "/freezes":
            return self.gated(caller, {"ops", "team"}, path, self.handle_freezes)
        if method == "POST" and path == "/advisories":
            return self.gated(caller, {"feed"}, path, self.handle_advisories)
        if method == "POST" and path == "/plans":
            return self.gated(caller, {"ops"}, path, self.handle_plans)
        if method == "POST" and path == "/acceptances":
            return self.gated(caller, {"ops", "team"}, path, self.handle_acceptances)
        if method == "GET" and path == "/exposures":
            return self.handle_list_exposures(caller, query)
        if method == "GET" and path == "/summary":
            if caller["kind"] != "ops":
                return self.fail(403, "forbidden")
            return self.handle_summary(query)

        m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if method == "POST" and m:
            return self.gated(caller, {"feed"}, path,
                              lambda c, b, k: self.handle_exploited(c, b, k, m.group(1)))

        m = re.fullmatch(r"/advisories/([^/]+)/amendments", path)
        if method == "POST" and m:
            return self.gated(caller, {"feed"}, path,
                              lambda c, b, k: self.handle_amendment(c, b, k, m.group(1)))

        m = re.fullmatch(r"/advisories/([^/]+)/withdrawal", path)
        if method == "POST" and m:
            return self.gated(caller, {"feed"}, path,
                              lambda c, b, k: self.handle_withdrawal(c, b, k, m.group(1)))

        m = re.fullmatch(r"/advisories/([^/]+)", path)
        if method == "GET" and m:
            if caller["kind"] != "ops":
                return self.fail(403, "forbidden")
            return self.handle_get_advisory(m.group(1))

        m = re.fullmatch(r"/deployments/([^/]+)/scans", path)
        if method == "POST" and m:
            return self.gated(caller, {"scanner"}, path,
                              lambda c, b, k: self.handle_scan(c, b, k, m.group(1)))

        m = re.fullmatch(r"/deployments/([^/]+)/changes", path)
        if method == "POST" and m:
            return self.gated(caller, {"ops"}, path,
                              lambda c, b, k: self.handle_change(c, b, k, m.group(1)))

        m = re.fullmatch(r"/deployments/([^/]+)", path)
        if method == "GET" and m:
            return self.handle_get_deployment(caller, m.group(1), query)

        return self.fail(404, "not_found")

    def gated(self, caller, roles, path, handler):
        if caller["kind"] not in roles:
            return self.fail(403, "forbidden")
        body = self.read_json()
        if body is None:
            return self.fail(422, "validation_failed")
        key = self.headers.get("Idempotency-Key")
        if not isinstance(key, str) or not (1 <= len(key) <= 200):
            return self.fail(422, "validation_failed")
        return handler(caller, body, key)

    def idempotency_lookup(self, caller, key, path, body):
        ik = f"{caller['id']}|{key}"
        prior = STATE["idempotency"].get(ik)
        if prior is None:
            return None
        if prior["path"] != path or prior["req_body"] != body:
            return ("conflict",)
        return ("replay", prior["status"], prior["body"])

    def idempotency_store(self, caller, key, path, body, status, resp_body):
        ik = f"{caller['id']}|{key}"
        STATE["idempotency"][ik] = {
            "path": path,
            "req_body": deepcopy(body),
            "status": status,
            "body": deepcopy(resp_body),
        }

    def accept_day(self, day, body_has_day=True) -> str | None:
        """Return error code or None. Does not bump yet."""
        if not isinstance(day, int) or isinstance(day, bool) or day < 0:
            return "validation_failed"
        if day < STATE["highest_day"]:
            return "stale_time"
        return None

    def accept_scan_day(self, day) -> str | None:
        """Scans may be up to 14 below highest; never below import as_of_floor."""
        if not isinstance(day, int) or isinstance(day, bool) or day < 0:
            return "validation_failed"
        floor = int(STATE.get("as_of_floor", 0))
        if day < floor:
            return "stale_time"
        if day < STATE["highest_day"] - 14:
            return "stale_time"
        return None

    def note_accept(self, day: int) -> int:
        """Record a successful day-bearing accept; return its accept seq."""
        STATE["accept_seq"] = int(STATE.get("accept_seq", 0)) + 1
        STATE.setdefault("day_log", []).append(day)
        return STATE["accept_seq"]

    def bump_day(self, day: int) -> None:
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day

    def complete(self, caller, key, path, req_body, status, resp_body, day=None,
                 noted: bool = False):
        self.idempotency_store(caller, key, path, req_body, status, resp_body)
        if status in (200, 201) and day is not None:
            if not noted:
                self.note_accept(day)
            self.bump_day(day)
        self.send_json(status, resp_body, persist_after=True)

    def complete_err(self, caller, key, path, req_body, status, code, day=None):
        payload = {"error": {"code": code, "message": code}}
        self.idempotency_store(caller, key, path, req_body, status, payload)
        # refusals with 409 etc. that are "first response" — stale_time refusals still
        # stored; highest day only rises on 200/201
        self.send_json(status, payload, persist_after=True)

    def handle_reset(self) -> None:
        global STATE
        body = self.read_json()
        if body is None:
            return self.fail(422, "validation_failed")
        err = self.validate_reset(body)
        if err:
            return self.fail(422, "validation_failed")
        new = empty_state()
        tokens_seen = []
        for t in body["teams"]:
            new["teams"][t["team_id"]] = {"team_id": t["team_id"], "token": t["token"]}
            tokens_seen.append(t["token"])
        for d in body["deployments"]:
            new["deployments"][d["deployment_id"]] = {
                "deployment_id": d["deployment_id"],
                "team_id": d["team_id"],
                "history": [{
                    "day": 0,
                    "criticality": d["criticality"],
                    "windows": list(d["windows"]),
                }],
            }
        new["feed_token"] = body["feed_token"]
        new["scanner_token"] = body["scanner_token"]
        new["ops_token"] = body["ops_token"]
        tokens_seen.extend([body["feed_token"], body["scanner_token"], body["ops_token"]])
        for tok in tokens_seen:
            if tokens_seen.count(tok) > 1:
                return self.fail(422, "validation_failed")
        for t in body["teams"]:
            register_into(new, t["token"], {"kind": "team", "id": f"team:{t['team_id']}",
                                            "team_id": t["team_id"]})
        register_into(new, body["feed_token"], {"kind": "feed", "id": "feed"})
        register_into(new, body["scanner_token"], {"kind": "scanner", "id": "scanner"})
        register_into(new, body["ops_token"], {"kind": "ops", "id": "ops"})
        new["highest_day"] = 0
        STATE = new
        self.send_json(204, None, persist_after=True)

    def validate_reset(self, body: dict) -> str | None:
        allowed = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
        if set(body.keys()) != allowed:
            return "bad"
        if not isinstance(body["teams"], list) or not body["teams"]:
            return "bad"
        if not isinstance(body["deployments"], list):
            return "bad"
        for name in ("feed_token", "scanner_token", "ops_token"):
            if not isinstance(body[name], str) or not body[name]:
                return "bad"
        team_ids = set()
        tokens = []
        for t in body["teams"]:
            if not isinstance(t, dict) or set(t.keys()) != {"team_id", "token"}:
                return "bad"
            if not is_id(t["team_id"]) or not isinstance(t["token"], str) or not t["token"]:
                return "bad"
            if t["team_id"] in team_ids:
                return "bad"
            team_ids.add(t["team_id"])
            tokens.append(t["token"])
        dep_ids = set()
        for d in body["deployments"]:
            if not isinstance(d, dict) or set(d.keys()) != {
                "deployment_id", "team_id", "criticality", "windows"
            }:
                return "bad"
            if not is_id(d["deployment_id"]) or d["deployment_id"] in dep_ids:
                return "bad"
            dep_ids.add(d["deployment_id"])
            if d["team_id"] not in team_ids:
                return "bad"
            if not isinstance(d["criticality"], int) or isinstance(d["criticality"], bool):
                return "bad"
            if not 1 <= d["criticality"] <= 5:
                return "bad"
            w = d["windows"]
            if not isinstance(w, list) or not w:
                return "bad"
            if len(set(w)) != len(w):
                return "bad"
            for x in w:
                if not isinstance(x, int) or isinstance(x, bool) or not 0 <= x <= 6:
                    return "bad"
        tokens.extend([body["feed_token"], body["scanner_token"], body["ops_token"]])
        if len(set(tokens)) != len(tokens):
            return "bad"
        return None


    def handle_dashboard(self) -> None:
        data = DASHBOARD_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def handle_export(self) -> None:
        self.send_json(200, {"format": "exposure-stage4-v1", "state": deepcopy(STATE)})

    def handle_import(self) -> None:
        global STATE
        body = self.read_json()
        if body is None or not isinstance(body, dict):
            return self.fail(422, "validation_failed")
        fmt = body.get("format")
        if fmt not in (
            "exposure-stage1-v1",
            "exposure-stage2-v1",
            "exposure-stage3-v1",
            "exposure-stage4-v1",
        ) or "state" not in body:
            return self.fail(422, "validation_failed")
        state = body["state"]
        if not isinstance(state, dict) or "highest_day" not in state:
            return self.fail(422, "validation_failed")
        if fmt == "exposure-stage1-v1":
            try:
                state = upgrade_stage1_state(state)
            except Exception:
                return self.fail(422, "validation_failed")
        try:
            state = prepare_imported_state(state, fmt)
        except Exception:
            return self.fail(422, "validation_failed")
        STATE = state
        self.send_json(204, None, persist_after=True)

    def handle_tokens(self, caller, body, key):
        path = "/tokens"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        # validate shape before stale_time
        if not isinstance(body, dict):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        keys = set(body.keys())
        if "token" not in body or "day" not in body:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        token = body["token"]
        day = body["day"]
        if not isinstance(token, str) or not token:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")

        has_role = "role" in body
        has_team = "team_id" in body
        if has_role == has_team:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if has_role:
            if keys != {"role", "token", "day"}:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            if body["role"] not in ("feed", "scanner"):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
        else:
            if keys != {"team_id", "token", "day"}:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            if not is_id(body["team_id"]):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")

        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")

        # path/state checks after body
        if has_team and body["team_id"] not in STATE["teams"]:
            # after body validation; check order says path ids before body — team_id is body
            # unknown team is 404
            if err == "stale_time":
                # check order: body, repeated key, stale_time, then state
                return self.complete_err(caller, key, path, body, 409, "stale_time")
            return self.complete_err(caller, key, path, body, 404, "not_found")

        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")

        if token in STATE["retired_tokens"] or token in STATE["token_index"]:
            return self.complete_err(caller, key, path, body, 409, "token_taken")

        if has_role:
            role = body["role"]
            old = STATE[f"{role}_token"]
            revoke_token(old)
            STATE[f"{role}_token"] = token
            register_token(token, {"kind": role, "id": role})
            resp = {"token": {"role": role, "day": day}}
        else:
            team_id = body["team_id"]
            old = STATE["teams"][team_id]["token"]
            revoke_token(old)
            STATE["teams"][team_id]["token"] = token
            register_token(token, {"kind": "team", "id": f"team:{team_id}", "team_id": team_id})
            resp = {"token": {"team_id": team_id, "day": day}}

        return self.complete(caller, key, path, body, 200, resp, day)

    def handle_releases(self, caller, body, key):
        path = "/releases"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        keys = frozenset(body.keys())
        base = frozenset({"package", "version", "day"})
        allowed = {
            base,
            base | frozenset({"ecosystem"}),
            base | frozenset({"requires"}),
            base | frozenset({"ecosystem", "requires"}),
        }
        if keys not in allowed:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        try:
            eco = parse_ecosystem(body)
        except ValueError:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        pkg, ver, day = body["package"], body["version"], body["day"]
        if not is_package(pkg):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        try:
            parse_version(eco, ver)
        except ValueError:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")

        requires_in = body.get("requires", [])
        if not isinstance(requires_in, list) or len(requires_in) > 10:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        cleaned_req = []
        seen_pkgs = set()
        for row in requires_in:
            if not isinstance(row, dict) or set(row.keys()) != {"package", "range"}:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            req_pkg = row["package"]
            if not is_package(req_pkg) or req_pkg == pkg:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            if req_pkg in seen_pkgs:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            seen_pkgs.add(req_pkg)
            rng = row["range"]
            if not isinstance(rng, dict) or set(rng.keys()) != {"introduced", "fixed"}:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            intro, fixed = rng["introduced"], rng["fixed"]
            for edge in (intro, fixed):
                if edge is not None:
                    try:
                        parse_version(eco, edge)
                    except ValueError:
                        return self.complete_err(caller, key, path, body, 422, "validation_failed")
            if intro is not None and fixed is not None and not version_lt(eco, intro, fixed):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            cleaned_req.append({
                "package": req_pkg,
                "range": {"introduced": intro, "fixed": fixed},
            })

        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        key_pkg = pkg_key(eco, pkg)
        released = STATE["release_set"].setdefault(key_pkg, [])
        if released_match(released, eco, ver) is not None:
            return self.complete_err(caller, key, path, body, 409, "already_released")
        released.append(ver)
        STATE["releases"].setdefault(key_pkg, []).append(ver)
        STATE.setdefault("release_info", {}).setdefault(key_pkg, {})[ver] = {
            "requires": cleaned_req,
        }
        resp = {
            "release": {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": day,
                "requires": cleaned_req,
            }
        }
        return self.complete(caller, key, path, body, 201, resp, day)

    def handle_yanks(self, caller, body, key):
        path = "/yanks"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        keys = set(body.keys())
        if keys not in ({"package", "version", "day"}, {"ecosystem", "package", "version", "day"}):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        try:
            eco = parse_ecosystem(body)
        except ValueError:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        pkg, ver, day = body["package"], body["version"], body["day"]
        if not is_package(pkg):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        try:
            parse_version(eco, ver)
        except ValueError:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        key_pkg = pkg_key(eco, pkg)
        released_spelling = released_match(STATE["release_set"].get(key_pkg, []), eco, ver)
        if released_spelling is None:
            return self.complete_err(caller, key, path, body, 409, "unknown_release")
        if yanked_match(key_pkg, eco, ver) is not None:
            return self.complete_err(caller, key, path, body, 409, "already_yanked")
        STATE["yanks"].setdefault(key_pkg, []).append(released_spelling)
        resp = {"yank": {"ecosystem": eco, "package": pkg, "version": released_spelling, "day": day}}
        return self.complete(caller, key, path, body, 200, resp, day)

    def handle_freezes(self, caller, body, key):
        path = "/freezes"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if set(body.keys()) != {"deployment_id", "from", "until", "day"}:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        dep_id, fr_from, fr_until, day = (
            body["deployment_id"], body["from"], body["until"], body["day"],
        )
        if not is_id(dep_id):
            return self.complete_err(caller, key, path, body, 404, "not_found")
        if dep_id not in STATE["deployments"]:
            return self.complete_err(caller, key, path, body, 404, "not_found")
        if caller["kind"] == "team":
            if STATE["deployments"][dep_id]["team_id"] != caller.get("team_id"):
                return self.complete_err(caller, key, path, body, 404, "not_found")
        for name, val in (("from", fr_from), ("until", fr_until), ("day", day)):
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if fr_from < day or fr_until < fr_from:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        STATE["freezes"].setdefault(dep_id, []).append({
            "from": fr_from, "until": fr_until, "day": day,
        })
        resp = {"freeze": {
            "deployment_id": dep_id, "from": fr_from, "until": fr_until, "day": day,
        }}
        return self.complete(caller, key, path, body, 201, resp, day)

    def handle_acceptances(self, caller, body, key):
        path = "/acceptances"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if set(body.keys()) != {"deployment_id", "advisory_id", "until", "day"}:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        dep_id = body["deployment_id"]
        adv_id = body["advisory_id"]
        until = body["until"]
        day = body["day"]
        if not is_id(dep_id):
            return self.complete_err(caller, key, path, body, 404, "not_found")
        if dep_id not in STATE["deployments"]:
            return self.complete_err(caller, key, path, body, 404, "not_found")
        if caller["kind"] == "team":
            if STATE["deployments"][dep_id]["team_id"] != caller.get("team_id"):
                return self.complete_err(caller, key, path, body, 404, "not_found")
        if not is_id(adv_id):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if not isinstance(until, int) or isinstance(until, bool) or until < 0:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if not isinstance(day, int) or isinstance(day, bool) or day < 0:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if until < day:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        # open exposure on acceptance day (unknown advisory → not_exposed)
        open_rows = exposures_as_of(day)
        if not any(
            r["deployment_id"] == dep_id and r["advisory_id"] == adv_id
            for r in open_rows
        ):
            return self.complete_err(caller, key, path, body, 409, "not_exposed")
        seq = self.note_accept(day)
        STATE.setdefault("acceptances", []).append({
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "from": day,
            "until": until,
            "seq": seq,
        })
        resp = {"acceptance": {
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "from": day,
            "until": until,
        }}
        return self.complete(caller, key, path, body, 201, resp, day, noted=True)

    def handle_advisories(self, caller, body, key):
        path = "/advisories"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        allowed = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
        allowed_eco = allowed | {"ecosystem"}
        keys = set(body.keys())
        if keys not in (allowed, allowed_eco):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        try:
            eco = parse_ecosystem(body)
        except ValueError:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        adv_id = body["advisory_id"]
        if not is_id(adv_id) or not is_package(body["package"]):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        ranges = body["ranges"]
        if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        cleaned = []
        for r in ranges:
            if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            intro, fixed = r["introduced"], r["fixed"]
            for edge in (intro, fixed):
                if edge is not None:
                    try:
                        parse_version(eco, edge)
                    except ValueError:
                        return self.complete_err(caller, key, path, body, 422, "validation_failed")
            if intro is not None and fixed is not None and not version_lt(eco, intro, fixed):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            cleaned.append({"introduced": intro, "fixed": fixed})
        sev, like, day = body["severity"], body["likelihood"], body["day"]
        if not isinstance(sev, int) or isinstance(sev, bool) or not 0 <= sev <= 100:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if not isinstance(like, int) or isinstance(like, bool) or not 0 <= like <= 1000:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        if adv_id in STATE["advisories"]:
            return self.complete_err(caller, key, path, body, 409, "already_exists")
        key_pkg = pkg_key(eco, body["package"])
        seq = self.note_accept(day)
        adv = {
            "advisory_id": adv_id,
            "ecosystem": eco,
            "package": body["package"],
            "ranges": cleaned,
            "severity": sev,
            "likelihood": like,
            "published_day": day,
            "publish_seq": seq,
            "exploited_day": None,
            "exploited_seq": None,
            "amended_day": None,
            "withdrawn_day": None,
            "withdraw_seq": None,
            "revision_history": [{
                "day": day,
                "seq": seq,
                "ranges": deepcopy(cleaned),
                "severity": sev,
            }],
        }
        STATE["advisories"][adv_id] = adv
        STATE["by_package"].setdefault(key_pkg, []).append(adv_id)
        recompute_all_for_advisory(key_pkg, day)
        resp = {"advisory": advisory_public(adv)}
        return self.complete(caller, key, path, body, 201, resp, day, noted=True)

    def handle_amendment(self, caller, body, key, adv_id):
        path = f"/advisories/{adv_id}/amendments"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if not is_id(adv_id):
            return self.fail(404, "not_found")
        if not isinstance(body, dict) or "day" not in body:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        has_ranges = "ranges" in body
        has_sev = "severity" in body
        if not has_ranges and not has_sev:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        allowed = {"day"}
        if has_ranges:
            allowed.add("ranges")
        if has_sev:
            allowed.add("severity")
        if set(body.keys()) != allowed:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")

        day = body["day"]
        if adv_id not in STATE["advisories"]:
            err = self.accept_day(day)
            if err == "validation_failed":
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            return self.complete_err(caller, key, path, body, 404, "not_found")

        adv = STATE["advisories"][adv_id]
        eco = adv.get("ecosystem", "plain")
        cleaned = None
        if has_ranges:
            ranges = body["ranges"]
            if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            cleaned = []
            for r in ranges:
                if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
                    return self.complete_err(caller, key, path, body, 422, "validation_failed")
                intro, fixed = r["introduced"], r["fixed"]
                for edge in (intro, fixed):
                    if edge is not None:
                        try:
                            parse_version(eco, edge)
                        except ValueError:
                            return self.complete_err(
                                caller, key, path, body, 422, "validation_failed")
                if intro is not None and fixed is not None and not version_lt(eco, intro, fixed):
                    return self.complete_err(caller, key, path, body, 422, "validation_failed")
                cleaned.append({"introduced": intro, "fixed": fixed})
        sev = None
        if has_sev:
            sev = body["severity"]
            if not isinstance(sev, int) or isinstance(sev, bool) or not 0 <= sev <= 100:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")

        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if advisory_withdrawn(adv):
            return self.complete_err(caller, key, path, body, 409, "withdrawn")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")

        seq = self.note_accept(day)
        rev = {"day": day, "seq": seq}
        if cleaned is not None:
            adv["ranges"] = cleaned
            rev["ranges"] = deepcopy(cleaned)
        if sev is not None:
            adv["severity"] = sev
            rev["severity"] = sev
        adv["amended_day"] = day
        adv.setdefault("revision_history", []).append(rev)
        key_pkg = pkg_key(eco, adv["package"])
        recompute_all_for_advisory(key_pkg, day)
        recompute_all_deployments(day)
        resp = {"advisory": advisory_public(adv)}
        return self.complete(caller, key, path, body, 200, resp, day, noted=True)

    def handle_withdrawal(self, caller, body, key, adv_id):
        path = f"/advisories/{adv_id}/withdrawal"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if not is_id(adv_id):
            return self.fail(404, "not_found")
        if not isinstance(body, dict) or set(body.keys()) != {"day"}:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        day = body["day"]
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if adv_id not in STATE["advisories"]:
            return self.complete_err(caller, key, path, body, 404, "not_found")
        adv = STATE["advisories"][adv_id]
        if advisory_withdrawn(adv):
            return self.complete_err(caller, key, path, body, 409, "withdrawn")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        seq = self.note_accept(day)
        adv["withdrawn_day"] = day
        adv["withdraw_seq"] = seq
        close_exposures_for_advisory(adv_id)
        resp = {"advisory": advisory_public(adv)}
        return self.complete(caller, key, path, body, 200, resp, day, noted=True)

    def handle_exploited(self, caller, body, key, adv_id):
        path = f"/advisories/{adv_id}/exploited"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if not is_id(adv_id):
            return self.fail(404, "not_found")
        if not isinstance(body, dict) or "day" not in body:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        keys = set(body.keys())
        if keys not in ({"day"}, {"day", "since"}):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        day = body["day"]
        since = body.get("since")
        if "since" in body:
            if not isinstance(since, int) or isinstance(since, bool) or since < 0:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if adv_id not in STATE["advisories"]:
            # path id unknown — check order says path ids before body/stale
            # but we already validated body; for missing id after body still 404
            return self.complete_err(caller, key, path, body, 404, "not_found")
        adv = STATE["advisories"][adv_id]
        if advisory_withdrawn(adv):
            return self.complete_err(caller, key, path, body, 409, "withdrawn")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        if adv["exploited_day"] is not None:
            return self.complete_err(caller, key, path, body, 409, "already_exploited")
        if since is not None:
            # since must be 0..flag day (inclusive)
            if since > day:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            if since < adv["published_day"]:
                return self.complete_err(caller, key, path, body, 409, "before_publication")
            exploited = since
        else:
            exploited = day
        seq = self.note_accept(day)
        adv["exploited_day"] = exploited
        adv["exploited_seq"] = seq
        resp = {"advisory": advisory_public(adv)}
        return self.complete(caller, key, path, body, 200, resp, day, noted=True)

    def handle_get_advisory(self, adv_id):
        if not is_id(adv_id) or adv_id not in STATE["advisories"]:
            return self.fail(404, "not_found")
        return self.send_json(200, {"advisory": advisory_public(STATE["advisories"][adv_id])})

    def handle_scan(self, caller, body, key, dep_id):
        path = f"/deployments/{dep_id}/scans"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if not is_id(dep_id):
            return self.fail(404, "not_found")
        if dep_id not in STATE["deployments"]:
            return self.fail(404, "not_found")
        if set(body.keys()) != {"day", "packages"}:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        day = body["day"]
        packages = body["packages"]
        if not isinstance(packages, list):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        seen = set()
        cleaned = {}
        for row in packages:
            if not isinstance(row, dict):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            row_keys = set(row.keys())
            if row_keys not in ({"package", "version"}, {"ecosystem", "package", "version"}):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            try:
                eco = parse_ecosystem(row)
            except ValueError:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            pkg, ver = row["package"], row["version"]
            if not is_package(pkg):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            try:
                parse_version(eco, ver)
            except ValueError:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            key_pkg = pkg_key(eco, pkg)
            if key_pkg in seen:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            seen.add(key_pkg)
            cleaned[key_pkg] = (eco, ver)
        err = self.accept_scan_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        stored = {}
        for key_pkg, (eco, ver) in cleaned.items():
            if released_match(STATE["release_set"].get(key_pkg, []), eco, ver) is None:
                return self.complete_err(caller, key, path, body, 409, "unknown_release")
            stored[key_pkg] = ver
        cleaned = stored
        seq = self.note_accept(day)
        STATE.setdefault("scan_history", {}).setdefault(dep_id, []).append({
            "day": day,
            "seq": seq,
            "packages": dict(cleaned),
        })
        # Bump highest before rebuild so moment exposures see the new quarter day.
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day
        refresh_scan_current(dep_id)
        rebuild_dep_exposures(dep_id)
        resp = {"deployment": deployment_as_of(dep_id, day)}
        return self.complete(caller, key, path, body, 200, resp, day, noted=True)

    def handle_change(self, caller, body, key, dep_id):
        path = f"/deployments/{dep_id}/changes"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if not is_id(dep_id) or dep_id not in STATE["deployments"]:
            return self.fail(404, "not_found")
        if "day" not in body:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        allowed = {"day", "criticality", "windows"}
        if not set(body.keys()) <= allowed or set(body.keys()) == {"day"}:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if not set(body.keys()) <= allowed:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        day = body["day"]
        crit = body.get("criticality")
        windows = body.get("windows")
        if "criticality" in body:
            if not isinstance(crit, int) or isinstance(crit, bool) or not 1 <= crit <= 5:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if "windows" in body:
            if not isinstance(windows, list) or not windows or len(set(windows)) != len(windows):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            for x in windows:
                if not isinstance(x, int) or isinstance(x, bool) or not 0 <= x <= 6:
                    return self.complete_err(caller, key, path, body, 422, "validation_failed")
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        cur = windows_on(dep_id, day)
        cur_c = criticality_on(dep_id, day)
        new_c = crit if crit is not None else cur_c
        new_w = list(windows) if windows is not None else list(cur)
        STATE["deployments"][dep_id]["history"].append({
            "day": day, "criticality": new_c, "windows": new_w,
        })
        resp = {"deployment": deployment_as_of(dep_id, day)}
        return self.complete(caller, key, path, body, 200, resp, day)

    def resolve_as_of(self, query) -> tuple:
        """Return (ok, day_or_none). day_or_none None means 'current' (no as_of)."""
        if "as_of" not in query:
            return True, None
        day = parse_as_of_value(query["as_of"][0])
        if day is None:
            return False, None
        floor = int(STATE.get("as_of_floor", 0))
        highest = int(STATE["highest_day"])
        if not floor <= day <= highest:
            return False, None
        return True, day

    def resolve_known(self, query, as_of) -> tuple:
        """Return (ok, known_or_none). Checked after as_of."""
        if "known" not in query:
            return True, None
        if as_of is None:
            return False, None
        known = parse_as_of_value(query["known"][0])
        if known is None:
            return False, None
        floor = int(STATE.get("as_of_floor", 0))
        highest = int(STATE["highest_day"])
        if not (as_of <= known <= highest and known >= floor):
            return False, None
        return True, known

    def handle_get_deployment(self, caller, dep_id, query):
        if not is_id(dep_id) or dep_id not in STATE["deployments"]:
            return self.fail(404, "not_found")
        dep = STATE["deployments"][dep_id]
        if caller["kind"] == "team":
            if dep["team_id"] != caller.get("team_id"):
                return self.fail(404, "not_found")
        elif caller["kind"] != "ops":
            return self.fail(403, "forbidden")
        ok, as_of = self.resolve_as_of(query)
        if not ok:
            return self.fail(422, "validation_failed")
        day = STATE["highest_day"] if as_of is None else as_of
        return self.send_json(200, {
            "deployment": deployment_as_of(dep_id, day)
        })

    def handle_list_exposures(self, caller, query):
        if caller["kind"] not in ("ops", "team"):
            return self.fail(403, "forbidden")
        dep_filter = None
        if "deployment_id" in query:
            dep_filter = query["deployment_id"][0]
            if not is_id(dep_filter):
                return self.fail(422, "validation_failed")
            if dep_filter not in STATE["deployments"]:
                return self.fail(404, "not_found")
            if caller["kind"] == "team":
                if STATE["deployments"][dep_filter]["team_id"] != caller.get("team_id"):
                    return self.fail(404, "not_found")
        limit = 100
        if "limit" in query:
            try:
                limit = int(query["limit"][0])
            except ValueError:
                return self.fail(422, "validation_failed")
            if not 1 <= limit <= 500:
                return self.fail(422, "validation_failed")
        after = None
        if "after" in query:
            after = query["after"][0]
            parts = after.split("/")
            if len(parts) != 2 or not all(is_id(p) for p in parts):
                return self.fail(422, "validation_failed")
        # as_of checked after limit and after; known after as_of
        ok, as_of = self.resolve_as_of(query)
        if not ok:
            return self.fail(422, "validation_failed")
        ok, known = self.resolve_known(query, as_of)
        if not ok:
            return self.fail(422, "validation_failed")

        if as_of is None:
            rows = list_open_exposures()
        else:
            rows = exposures_as_of(as_of, known=known)
        if caller["kind"] == "team":
            tid = caller["team_id"]
            rows = [r for r in rows
                    if STATE["deployments"][r["deployment_id"]]["team_id"] == tid]
        eco_filter = None
        if "ecosystem" in query:
            eco_filter = query["ecosystem"][0]
            if eco_filter not in ECOSYSTEMS:
                return self.fail(422, "validation_failed")
        if dep_filter:
            rows = [r for r in rows if r["deployment_id"] == dep_filter]
        if eco_filter is not None:
            rows = [r for r in rows if r.get("ecosystem", "plain") == eco_filter]
        if after:
            a_dep, a_adv = after.split("/")
            rows = [r for r in rows
                    if (r["deployment_id"], r["advisory_id"]) > (a_dep, a_adv)]
        page = rows[:limit]
        has_more = len(rows) > limit
        return self.send_json(200, {"exposures": page, "has_more": has_more})

    def handle_plans(self, caller, body, key):
        path = "/plans"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if set(body.keys()) != {"day", "slots"}:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        day, slots = body["day"], body["slots"]
        if not isinstance(slots, int) or isinstance(slots, bool) or not 0 <= slots <= 1000:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        if str(day) in STATE["plans"]:
            return self.complete_err(caller, key, path, body, 409, "already_planned")
        upgrades = make_plan(day, slots)
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        STATE["plans"][str(day)] = plan
        resp = {"plan": plan}
        return self.complete(caller, key, path, body, 201, resp, day)

    def handle_summary(self, query):
        ok, as_of = self.resolve_as_of(query)
        if not ok:
            return self.fail(422, "validation_failed")
        ok, known = self.resolve_known(query, as_of)
        if not ok:
            return self.fail(422, "validation_failed")
        day = STATE["highest_day"] if as_of is None else as_of
        if as_of is None:
            rows = list_open_exposures()
        else:
            rows = exposures_as_of(as_of, known=known)
        risk = 0
        overdue = 0
        exploited_open = 0
        max_seq = max_seq_for_known(known) if known is not None else None
        for r in rows:
            if r["overdue"]:
                overdue += 1
            if r["exploited"]:
                exploited_open += 1
            if r.get("accepted_until") is not None:
                continue  # accepted on day read → weight 0
            adv = STATE["advisories"][r["advisory_id"]]
            exploited_day = adv["exploited_day"]
            if not seq_ok(adv.get("exploited_seq"), max_seq):
                exploited_day = None
            if as_of is not None and (
                exploited_day is None or exploited_day > as_of
            ):
                exploited_day = None
            state = advisory_state_as_of(adv, day, max_seq)
            sev = state["severity"] if state else adv["severity"]
            risk += weight(
                criticality_on(r["deployment_id"], day),
                sev,
                exploited_day,
                day,
                r["fix_by"],
            )
        return self.send_json(200, {
            "day": day,
            "open_exposures": len(rows),
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        })


def register_into(state: dict, token: str, caller: dict) -> None:
    state["token_index"][token] = caller
    if token not in state["retired_tokens"]:
        state["retired_tokens"].append(token)


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main() -> None:
    load_state()
    port = int(os.environ.get("PORT", "8080"))
    print(f"exposure stage-4 listening on 0.0.0.0:{port}", flush=True)
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
