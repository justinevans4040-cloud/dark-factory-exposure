"""Exposure stage-1 HTTP API: deployments, advisories, scans, exposures, plans."""
from __future__ import annotations

import json
import os
import re
import threading
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$"
)
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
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
        "releases": {},  # package -> sorted list of versions (as released order)
        "release_set": {},  # package -> set-as-list of versions
        "advisories": {},  # id -> advisory
        "by_package": {},  # package -> [advisory_ids]
        "scans": {},  # deployment_id -> {packages: {pkg: ver}, last_scan_day}
        "exposures": {},  # "dep/adv" -> exposure record (open only)
        "plans": {},  # day(str) -> plan
        "idempotency": {},  # "caller|key" -> {status, body, path, req_body}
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


def parse_version(text: str) -> tuple[int, int, int]:
    m = VERSION_RE.fullmatch(text) if isinstance(text, str) else None
    if not m:
        raise ValueError("bad version")
    return tuple(int(p) for p in m.groups())


def version_lt(a: str, b: str) -> bool:
    return parse_version(a) < parse_version(b)


def version_le(a: str, b: str) -> bool:
    return parse_version(a) <= parse_version(b)


def inside_range(v: str, ranges: list) -> bool:
    at = parse_version(v)
    for r in ranges:
        intro, fixed = r.get("introduced"), r.get("fixed")
        ok_i = intro is None or at >= parse_version(intro)
        ok_f = fixed is None or at < parse_version(fixed)
        if ok_i and ok_f:
            return True
    return False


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


def deployment_as_of(dep_id: str, day: int) -> dict:
    dep = STATE["deployments"][dep_id]
    hist = [h for h in dep["history"] if h["day"] <= day]
    row = hist[-1]
    scan = STATE["scans"].get(dep_id)
    packages = []
    last_scan = None
    if scan:
        packages = [{"package": p, "version": v} for p, v in sorted(scan["packages"].items())]
        last_scan = scan["last_scan_day"]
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
        "package": adv["package"],
        "ranges": deepcopy(adv["ranges"]),
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }


def exposure_public(exp: dict) -> dict:
    adv = STATE["advisories"][exp["advisory_id"]]
    day = STATE["highest_day"]
    return {
        "deployment_id": exp["deployment_id"],
        "advisory_id": exp["advisory_id"],
        "package": exp["package"],
        "version": exp["version"],
        "opened_day": exp["opened_day"],
        "fix_by": exp["fix_by"],
        "exploited": adv["exploited_day"] is not None,
        "overdue": day > exp["fix_by"],
    }


def open_key(dep_id: str, adv_id: str) -> str:
    return f"{dep_id}/{adv_id}"


def recompute_exposures_for(dep_id: str, day: int) -> None:
    """Open/close exposures for one deployment based on what it currently runs."""
    scan = STATE["scans"].get(dep_id)
    running = scan["packages"] if scan else {}
    holding = {}
    for package, ver in running.items():
        for adv_id in STATE["by_package"].get(package, []):
            adv = STATE["advisories"][adv_id]
            if inside_range(ver, adv["ranges"]):
                holding[adv_id] = (package, ver)

    # close
    for key in list(STATE["exposures"]):
        exp = STATE["exposures"][key]
        if exp["deployment_id"] != dep_id:
            continue
        if exp["advisory_id"] not in holding:
            del STATE["exposures"][key]

    # open or update version
    for adv_id, (package, ver) in holding.items():
        key = open_key(dep_id, adv_id)
        if key in STATE["exposures"]:
            STATE["exposures"][key]["version"] = ver
            STATE["exposures"][key]["package"] = package
        else:
            adv = STATE["advisories"][adv_id]
            STATE["exposures"][key] = {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "package": package,
                "version": ver,
                "opened_day": day,
                "fix_by": fix_by_day(day, adv["severity"]),
            }


def recompute_all_for_advisory(package: str, day: int) -> None:
    for dep_id, scan in STATE["scans"].items():
        if package in scan.get("packages", {}):
            recompute_exposures_for(dep_id, day)


def list_open_exposures() -> list:
    rows = [exposure_public(e) for e in STATE["exposures"].values()]
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    return rows


def make_plan(day: int, slots: int) -> list:
    """Starting policy §14."""
    candidates = []
    for exp in STATE["exposures"].values():
        dep_id = exp["deployment_id"]
        if day % 7 not in windows_on(dep_id, day):
            continue
        adv = STATE["advisories"][exp["advisory_id"]]
        closers = []
        for ver in STATE["release_set"].get(exp["package"], []):
            try:
                if version_lt(exp["version"], ver) and not inside_range(ver, adv["ranges"]):
                    closers.append(ver)
            except ValueError:
                continue
        if not closers:
            continue
        closers.sort(key=parse_version)
        due = exp["fix_by"]
        w = weight(
            criticality_on(dep_id, day),
            adv["severity"],
            adv["exploited_day"],
            day,
            due,
        )
        candidates.append((
            -w,
            dep_id,
            exp["advisory_id"],
            exp["package"],
            closers[0],
        ))
    candidates.sort()
    upgrades = []
    taken = set()
    for _neg_w, dep_id, _adv_id, package, target in candidates:
        pair = (dep_id, package)
        if pair in taken:
            continue
        upgrades.append({
            "deployment_id": dep_id,
            "package": package,
            "version": target,
        })
        taken.add(pair)
        if len(upgrades) >= slots:
            break
    return upgrades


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
        if method == "POST" and path == "/advisories":
            return self.gated(caller, {"feed"}, path, self.handle_advisories)
        if method == "POST" and path == "/plans":
            return self.gated(caller, {"ops"}, path, self.handle_plans)
        if method == "GET" and path == "/exposures":
            return self.handle_list_exposures(caller, query)
        if method == "GET" and path == "/summary":
            if caller["kind"] != "ops":
                return self.fail(403, "forbidden")
            return self.handle_summary()

        m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if method == "POST" and m:
            return self.gated(caller, {"feed"}, path,
                              lambda c, b, k: self.handle_exploited(c, b, k, m.group(1)))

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
            return self.handle_get_deployment(caller, m.group(1))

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

    def bump_day(self, day: int) -> None:
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day

    def complete(self, caller, key, path, req_body, status, resp_body, day=None):
        self.idempotency_store(caller, key, path, req_body, status, resp_body)
        if status in (200, 201) and day is not None:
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

    def handle_export(self) -> None:
        self.send_json(200, {"format": "exposure-stage1-v1", "state": deepcopy(STATE)})

    def handle_import(self) -> None:
        global STATE
        body = self.read_json()
        if body is None or not isinstance(body, dict):
            return self.fail(422, "validation_failed")
        if body.get("format") != "exposure-stage1-v1" or "state" not in body:
            return self.fail(422, "validation_failed")
        state = body["state"]
        if not isinstance(state, dict) or "highest_day" not in state:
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

        if set(body.keys()) != {"package", "version", "day"}:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        pkg, ver, day = body["package"], body["version"], body["day"]
        if not is_package(pkg):
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        try:
            parse_version(ver)
        except ValueError:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        released = STATE["release_set"].setdefault(pkg, [])
        if ver in released:
            return self.complete_err(caller, key, path, body, 409, "already_released")
        released.append(ver)
        STATE["releases"].setdefault(pkg, []).append(ver)
        resp = {"release": {"package": pkg, "version": ver, "day": day}}
        return self.complete(caller, key, path, body, 201, resp, day)

    def handle_advisories(self, caller, body, key):
        path = "/advisories"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        allowed = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
        if set(body.keys()) != allowed:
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
                        parse_version(edge)
                    except ValueError:
                        return self.complete_err(caller, key, path, body, 422, "validation_failed")
            if intro is not None and fixed is not None and not version_lt(intro, fixed):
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
        adv = {
            "advisory_id": adv_id,
            "package": body["package"],
            "ranges": cleaned,
            "severity": sev,
            "likelihood": like,
            "published_day": day,
            "exploited_day": None,
        }
        STATE["advisories"][adv_id] = adv
        STATE["by_package"].setdefault(body["package"], []).append(adv_id)
        recompute_all_for_advisory(body["package"], day)
        resp = {"advisory": advisory_public(adv)}
        return self.complete(caller, key, path, body, 201, resp, day)

    def handle_exploited(self, caller, body, key, adv_id):
        path = f"/advisories/{adv_id}/exploited"
        hit = self.idempotency_lookup(caller, key, path, body)
        if hit and hit[0] == "conflict":
            return self.fail(409, "idempotency_key_reuse")
        if hit and hit[0] == "replay":
            return self.send_json(hit[1], hit[2])

        if not is_id(adv_id):
            return self.fail(404, "not_found")
        if set(body.keys()) != {"day"}:
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        day = body["day"]
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if adv_id not in STATE["advisories"]:
            # path id unknown — check order says path ids before body/stale
            # but we already validated body; for missing id after body still 404
            return self.complete_err(caller, key, path, body, 404, "not_found")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        adv = STATE["advisories"][adv_id]
        if adv["exploited_day"] is not None:
            return self.complete_err(caller, key, path, body, 409, "already_exploited")
        adv["exploited_day"] = day
        resp = {"advisory": advisory_public(adv)}
        return self.complete(caller, key, path, body, 200, resp, day)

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
            if not isinstance(row, dict) or set(row.keys()) != {"package", "version"}:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            pkg, ver = row["package"], row["version"]
            if not is_package(pkg):
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            try:
                parse_version(ver)
            except ValueError:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            if pkg in seen:
                return self.complete_err(caller, key, path, body, 422, "validation_failed")
            seen.add(pkg)
            cleaned[pkg] = ver
        err = self.accept_day(day)
        if err == "validation_failed":
            return self.complete_err(caller, key, path, body, 422, "validation_failed")
        if err == "stale_time":
            return self.complete_err(caller, key, path, body, 409, "stale_time")
        for pkg, ver in cleaned.items():
            if ver not in STATE["release_set"].get(pkg, []):
                return self.complete_err(caller, key, path, body, 409, "unknown_release")
        STATE["scans"][dep_id] = {"packages": cleaned, "last_scan_day": day}
        recompute_exposures_for(dep_id, day)
        resp = {"deployment": deployment_as_of(dep_id, day)}
        return self.complete(caller, key, path, body, 200, resp, day)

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

    def handle_get_deployment(self, caller, dep_id):
        if not is_id(dep_id) or dep_id not in STATE["deployments"]:
            return self.fail(404, "not_found")
        dep = STATE["deployments"][dep_id]
        if caller["kind"] == "team":
            if dep["team_id"] != caller.get("team_id"):
                return self.fail(404, "not_found")
        elif caller["kind"] != "ops":
            return self.fail(403, "forbidden")
        return self.send_json(200, {
            "deployment": deployment_as_of(dep_id, STATE["highest_day"])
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

        rows = list_open_exposures()
        if caller["kind"] == "team":
            tid = caller["team_id"]
            rows = [r for r in rows
                    if STATE["deployments"][r["deployment_id"]]["team_id"] == tid]
        if dep_filter:
            rows = [r for r in rows if r["deployment_id"] == dep_filter]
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

    def handle_summary(self):
        day = STATE["highest_day"]
        rows = list_open_exposures()
        risk = 0
        overdue = 0
        exploited_open = 0
        for r in rows:
            if r["overdue"]:
                overdue += 1
            if r["exploited"]:
                exploited_open += 1
            adv = STATE["advisories"][r["advisory_id"]]
            risk += weight(
                criticality_on(r["deployment_id"], day),
                adv["severity"],
                adv["exploited_day"],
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
    print(f"exposure stage-1 listening on 0.0.0.0:{port}", flush=True)
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
