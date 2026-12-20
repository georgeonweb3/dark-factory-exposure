import os
import json
import sqlite3
import re
from typing import Optional, List, Dict, Any, Union
from fastapi import FastAPI, Request, Response, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

app = FastAPI()

DB_PATH = "/tmp/exposure.db"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS teams (
        team_id TEXT PRIMARY KEY
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS tokens (
        token TEXT PRIMARY KEY,
        caller_type TEXT NOT NULL,
        team_id TEXT
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS deployments (
        deployment_id TEXT PRIMARY KEY,
        team_id TEXT NOT NULL,
        criticality INTEGER NOT NULL,
        windows TEXT NOT NULL
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS releases (
        package TEXT,
        version TEXT,
        day INTEGER,
        PRIMARY KEY (package, version)
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS advisories (
        advisory_id TEXT PRIMARY KEY,
        package TEXT,
        ranges TEXT,
        severity INTEGER,
        likelihood INTEGER,
        published_day INTEGER,
        exploited_day INTEGER
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        deployment_id TEXT,
        day INTEGER,
        packages TEXT,
        PRIMARY KEY (deployment_id, day)
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS changes (
        deployment_id TEXT,
        day INTEGER,
        criticality INTEGER,
        windows TEXT,
        PRIMARY KEY (deployment_id, day)
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS plans (
        day INTEGER PRIMARY KEY,
        slots INTEGER,
        upgrades TEXT
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS idempotency (
        token TEXT,
        key TEXT,
        path TEXT,
        body_hash TEXT,
        response_status INTEGER,
        response_body TEXT,
        PRIMARY KEY (token, key)
    )
    """)
    conn.commit()
    
    # Check if max_day exists
    cursor.execute("SELECT value FROM meta WHERE key = 'max_day'")
    if not cursor.fetchone():
        cursor.execute("INSERT INTO meta (key, value) VALUES ('max_day', '0')")
        conn.commit()
    conn.close()

init_db()

# Validators and Regex
VERSION_REGEX = re.compile(r'^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$')
PACKAGE_REGEX = re.compile(r'^[a-z0-9][a-z0-9-]{0,63}$')
ID_REGEX = re.compile(r'^[A-Za-z0-9_.:-]{1,64}$')

def validate_version(v: str) -> str:
    if not isinstance(v, str) or not VERSION_REGEX.match(v):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid version format"}})
    return v

def validate_package(p: str) -> str:
    if not isinstance(p, str) or not PACKAGE_REGEX.match(p):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid package format"}})
    return p

def validate_id(i: str) -> str:
    if not isinstance(i, str) or not ID_REGEX.match(i):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid ID format"}})
    return i

def compare_versions(v1: str, v2: str) -> int:
    parts1 = list(map(int, v1.split('.')))
    parts2 = list(map(int, v2.split('.')))
    if parts1 < parts2:
        return -1
    elif parts1 > parts2:
        return 1
    return 0

def version_in_range(v: str, introduced: Optional[str], fixed: Optional[str]) -> bool:
    if introduced is not None:
        if compare_versions(v, introduced) < 0:
            return False
    if fixed is not None:
        if compare_versions(v, fixed) >= 0:
            return False
    return True

def get_max_day() -> int:
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT value FROM meta WHERE key = 'max_day'")
    row = cur.fetchone()
    conn.close()
    return int(row["value"]) if row else 0

def set_max_day(d: int):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE meta SET value = ? WHERE key = 'max_day'", (str(d),))
    conn.commit()
    conn.close()

def get_caller(request: Request) -> Dict[str, Any]:
    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail={"error": {"code": "unauthenticated", "message": "Missing or invalid authorization header"}})
    token = auth.split(" ")[1]
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM tokens WHERE token = ?", (token,))
    row = cur.fetchone()
    conn.close()
    
    if not row:
        raise HTTPException(status_code=401, detail={"error": {"code": "unauthenticated", "message": "Unknown token"}})
    
    return {"token": row["token"], "caller_type": row["caller_type"], "team_id": row["team_id"]}

def check_permission(caller: Dict[str, Any], allowed_types: List[str], target_team_id: Optional[str] = None):
    if caller["caller_type"] == "ops":
        return
    if caller["caller_type"] not in allowed_types:
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden caller type"}})
    if target_team_id and caller["team_id"] != target_team_id:
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden team"}})

def check_idempotency(request: Request, caller_token: str) -> Optional[Response]:
    key = request.headers.get("Idempotency-Key")
    if not key:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing Idempotency-Key header"}})
    if len(key) > 200:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Idempotency-Key too long"}})
    
    path = request.url.path
    
    # We need body hash to check if body matches
    # Since we can't easily read stream twice without middleware, we'll store body in request state in a middleware or dependency
    return None

# Middleware or dependency to check idempotency and body
@app.middleware("http")
async def idempotency_middleware(request: Request, call_next):
    # Only check for POST requests to specified endpoints
    path = request.url.path
    idempotent_paths = [
        "/releases", "/advisories", "/tokens", "/plans"
    ]
    is_idempotent_endpoint = path in idempotent_paths or "/exploited" in path or "/scans" in path or "/changes" in path
    
    if request.method == "POST" and is_idempotent_endpoint:
        auth = request.headers.get("Authorization")
        token = None
        if auth and auth.startswith("Bearer "):
            token = auth.split(" ")[1]
        
        # If token is missing, let endpoint handle 401
        key = request.headers.get("Idempotency-Key")
        if not key or len(key) > 200:
            return JSONResponse(status_code=422, content={"error": {"code": "validation_failed", "message": "Missing or invalid Idempotency-Key"}})
            
        body_bytes = await request.body()
        
        if token:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT * FROM idempotency WHERE token = ? AND key = ?", (token, key))
            row = cur.fetchone()
            if row:
                conn.close()
                if row["path"] != path or row["body_hash"] != body_bytes.decode('utf-8', errors='ignore'):
                    return JSONResponse(status_code=409, content={"error": {"code": "idempotency_key_reuse", "message": "Idempotency key reused with different request"}})
                return Response(content=row["response_body"], status_code=row["response_status"], media_type="application/json")
            conn.close()
            
        # Attach body bytes to request state so endpoint can use it
        request.state.body_bytes = body_bytes
        
    response = await call_next(request)
    
    if request.method == "POST" and is_idempotent_endpoint and response.status_code < 500:
        auth = request.headers.get("Authorization")
        if auth and auth.startswith("Bearer "):
            token = auth.split(" ")[1]
            key = request.headers.get("Idempotency-Key")
            if key and token:
                # Read response body
                resp_body = [section async for section in response.body_iterator]
                response.body_iterator = iter(resp_body) # reset iterator
                resp_content = b"".join(resp_body)
                
                body_bytes = getattr(request.state, "body_bytes", b"")
                conn = get_db()
                cur = conn.cursor()
                try:
                    cur.execute(
                        "INSERT OR REPLACE INTO idempotency (token, key, path, body_hash, response_status, response_body) VALUES (?, ?, ?, ?, ?, ?)",
                        (token, key, path, body_bytes.decode('utf-8', errors='ignore'), response.status_code, resp_content.decode('utf-8', errors='ignore'))
                    )
                    conn.commit()
                except Exception:
                    pass
                conn.close()
                
    return response

def validate_day_and_stale(body_day: Optional[int]):
    if body_day is not None:
        if not isinstance(body_day, int) or body_day < 0:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid day"}})
        max_d = get_max_day()
        if body_day < max_d:
            raise HTTPException(status_code=409, detail={"error": {"code": "stale_time", "message": "Day is stale"}})

@app.get("/health")
def health():
    return Response(status_code=200)

@app.post("/_test/reset")
async def test_reset(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
    
    teams = body.get("teams")
    deployments = body.get("deployments")
    feed_token = body.get("feed_token")
    scanner_token = body.get("scanner_token")
    ops_token = body.get("ops_token")
    
    if not isinstance(teams, list) or not isinstance(deployments, list) or not feed_token or not scanner_token or not ops_token:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing required reset fields"}})
    
    conn = get_db()
    cur = conn.cursor()
    # Clear all tables
    for table in ["teams", "tokens", "deployments", "releases", "advisories", "scans", "changes", "plans", "idempotency"]:
        cur.execute(f"DELETE FROM {table}")
    
    cur.execute("UPDATE meta SET value = '0' WHERE key = 'max_day'")
    
    team_ids = set()
    for t in teams:
        if not isinstance(t, dict) or "team_id" not in t or "token" not in t:
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid team format"}})
        tid = validate_id(t["team_id"])
        t_token = t["token"]
        team_ids.add(tid)
        cur.execute("INSERT OR IGNORE INTO teams (team_id) VALUES (?)", (tid,))
        cur.execute("INSERT INTO tokens (token, caller_type, team_id) VALUES (?, ?, ?)", (t_token, "team", tid))
        
    for d in deployments:
        if not isinstance(d, dict) or "deployment_id" not in d or "team_id" not in d or "criticality" not in d or "windows" not in d:
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid deployment format"}})
        did = validate_id(d["deployment_id"])
        tid = validate_id(d["team_id"])
        crit = d["criticality"]
        windows = d["windows"]
        if tid not in team_ids:
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Unknown team in deployment"}})
        if not isinstance(crit, int) or not (1 <= crit <= 5):
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid criticality"}})
        if not isinstance(windows, list) or not all(isinstance(w, int) and 0 <= w <= 6 for w in windows):
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid windows"}})
        
        cur.execute("INSERT INTO deployments (deployment_id, team_id, criticality, windows) VALUES (?, ?, ?, ?)",
                    (did, tid, crit, json.dumps(windows)))
                    
    cur.execute("INSERT INTO tokens (token, caller_type, team_id) VALUES (?, ?, NULL)", (feed_token, "feed"))
    cur.execute("INSERT INTO tokens (token, caller_type, team_id) VALUES (?, ?, NULL)", (scanner_token, "scanner"))
    cur.execute("INSERT INTO tokens (token, caller_type, team_id) VALUES (?, ?, NULL)", (ops_token, "ops"))
    
    conn.commit()
    conn.close()
    return Response(status_code=204)

@app.post("/tokens")
async def create_token(request: Request):
    caller = get_caller(request)
    check_permission(caller, ["ops"])
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
        
    day = body.get("day")
    validate_day_and_stale(day)
    
    team_id = body.get("team_id")
    token = body.get("token")
    role = body.get("role")
    feed = body.get("feed")
    scanner = body.get("scanner")
    
    # Exactly one of role, feed, scanner plus team_id or role for feed/scanner
    # Let's check fields
    fields_present = sum(1 for f in [role, feed, scanner] if f is not None)
    if fields_present != 1 or not token:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid token creation body"}})
        
    caller_type = None
    target_team = None
    
    if feed is not None or scanner is not None or role is not None:
        if feed is not None:
            if feed is not True:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid feed field"}})
            caller_type = "feed"
        elif scanner is not None:
            if scanner is not True:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid scanner field"}})
            caller_type = "scanner"
        else:
            if role == "feed":
                caller_type = "feed"
            elif role == "scanner":
                caller_type = "scanner"
            elif role == "team":
                if not team_id:
                    raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing team_id for team role"}})
                caller_type = "team"
                target_team = validate_id(team_id)
            else:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid role"}})
                
    if team_id and caller_type == "team":
        target_team = validate_id(team_id)
    elif team_id and caller_type != "team":
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Team ID provided for non-team role"}})
    elif not team_id and caller_type == "team":
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing team ID for team role"}})

    conn = get_db()
    cur = conn.cursor()
    
    if target_team:
        cur.execute("SELECT * FROM teams WHERE team_id = ?", (target_team,))
        if not cur.fetchone():
            conn.close()
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Unknown team"}})
            
    cur.execute("SELECT * FROM tokens WHERE token = ?", (token,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "token_taken", "message": "Token already taken or held"}})
        
    # Remove old token for caller if updating team/feed/scanner?
    # Wait, the spec says: "Ops gives the feed, the scanner or a team a new token... From then on the caller's old token is unknown and the new one acts as that caller."
    if caller_type in ["feed", "scanner"]:
        cur.execute("DELETE FROM tokens WHERE caller_type = ?", (caller_type,))
    elif caller_type == "team":
        # Delete old tokens for this team? Or does team have multiple tokens? "a team a new token... From then on the caller's old token is unknown"
        cur.execute("DELETE FROM tokens WHERE caller_type = 'team' AND team_id = ?", (target_team,))
        
    cur.execute("INSERT INTO tokens (token, caller_type, team_id) VALUES (?, ?, ?)", (token, caller_type, target_team))
    set_max_day(day)
    conn.commit()
    conn.close()
    
    res = {"token": {}}
    if caller_type == "team":
        res["token"] = {"team_id": target_team, "day": day}
    else:
        res["token"] = {caller_type: True, "day": day}
    return res

@app.post("/releases")
async def create_release(request: Request):
    caller = get_caller(request)
    check_permission(caller, ["feed"])
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
        
    day = body.get("day")
    validate_day_and_stale(day)
    
    package = validate_package(body.get("package", ""))
    version = validate_version(body.get("version", ""))
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM releases WHERE package = ? AND version = ?", (package, version))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_released", "message": "Release already exists"}})
        
    cur.execute("INSERT INTO releases (package, version, day) VALUES (?, ?, ?)", (package, version, day))
    set_max_day(day)
    conn.commit()
    conn.close()
    
    return Response(content=json.dumps({"release": {"package": package, "version": version, "day": day}}), status_code=201, media_type="application/json")

@app.post("/advisories")
async def create_advisory(request: Request):
    caller = get_caller(request)
    check_permission(caller, ["feed"])
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
        
    day = body.get("day")
    validate_day_and_stale(day)
    
    advisory_id = validate_id(body.get("advisory_id", ""))
    package = validate_package(body.get("package", ""))
    ranges = body.get("ranges")
    severity = body.get("severity")
    likelihood = body.get("likelihood")
    
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid ranges length"}})
        
    parsed_ranges = []
    for r in ranges:
        if not isinstance(r, dict) or "introduced" not in r or "fixed" not in r:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid range format"}})
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None:
            intro = validate_version(intro)
        if fixed is not None:
            fixed = validate_version(fixed)
        if intro is not None and fixed is not None:
            if compare_versions(intro, fixed) >= 0:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Introduced must be older than fixed"}})
        parsed_ranges.append({"introduced": intro, "fixed": fixed})
        
    if not isinstance(severity, int) or not (0 <= severity <= 100):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid severity"}})
    if not isinstance(likelihood, int) or not (0 <= likelihood <= 1000):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid likelihood"}})
        
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_exists", "message": "Advisory already exists"}})
        
    cur.execute("INSERT INTO advisories (advisory_id, package, ranges, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (advisory_id, package, json.dumps(parsed_ranges), severity, likelihood, day))
    set_max_day(day)
    conn.commit()
    conn.close()
    
    return Response(content=json.dumps({
        "advisory": {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": parsed_ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None
        }
    }), status_code=201, media_type="application/json")

@app.post("/advisories/{advisory_id}/exploited")
async def flag_exploited(advisory_id: str, request: Request):
    advisory_id = validate_id(advisory_id)
    caller = get_caller(request)
    check_permission(caller, ["feed"])
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
        
    day = body.get("day")
    validate_day_and_stale(day)
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Advisory not found"}})
        
    if row["exploited_day"] is not None:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_exploited", "message": "Already exploited"}})
        
    cur.execute("UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?", (day, advisory_id))
    set_max_day(day)
    conn.commit()
    
    # fetch updated advisory
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    row = cur.fetchone()
    conn.close()
    
    ranges = json.loads(row["ranges"])
    return {
        "advisory": {
            "advisory_id": row["advisory_id"],
            "package": row["package"],
            "ranges": ranges,
            "severity": row["severity"],
            "likelihood": row["likelihood"],
            "published_day": row["published_day"],
            "exploited_day": row["exploited_day"]
        }
    }

@app.get("/advisories/{advisory_id}")
async def get_advisory(advisory_id: str, request: Request):
    advisory_id = validate_id(advisory_id)
    caller = get_caller(request)
    check_permission(caller, ["ops"])
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    row = cur.fetchone()
    conn.close()
    
    if not row:
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Advisory not found"}})
        
    ranges = json.loads(row["ranges"])
    return {
        "advisory": {
            "advisory_id": row["advisory_id"],
            "package": row["package"],
            "ranges": ranges,
            "severity": row["severity"],
            "likelihood": row["likelihood"],
            "published_day": row["published_day"],
            "exploited_day": row["exploited_day"]
        }
    }

@app.post("/deployments/{deployment_id}/scans")
async def report_scan(deployment_id: str, request: Request):
    deployment_id = validate_id(deployment_id)
    caller = get_caller(request)
    check_permission(caller, ["scanner"])
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
        
    day = body.get("day")
    validate_day_and_stale(day)
    
    packages = body.get("packages")
    if not isinstance(packages, list):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid packages format"}})
        
    parsed_packages = []
    seen_packages = set()
    for p in packages:
        if not isinstance(p, dict) or "package" not in p or "version" not in p:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid package entry"}})
        pkg = validate_package(p["package"])
        ver = validate_version(p["version"])
        if pkg in seen_packages:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Duplicate package in scan"}})
        seen_packages.add(pkg)
        parsed_packages.append({"package": pkg, "version": ver})
        
    # Sort packages by package name
    parsed_packages.sort(key=lambda x: x["package"])
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    d_row = cur.fetchone()
    if not d_row:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        
    # Check releases exist
    for p in parsed_packages:
        cur.execute("SELECT * FROM releases WHERE package = ? AND version = ?", (p["package"], p["version"]))
        if not cur.fetchone():
            conn.close()
            raise HTTPException(status_code=409, detail={"error": {"code": "unknown_release", "message": f"Unknown release {p['package']} {p['version']}"}})
            
    cur.execute("INSERT OR REPLACE INTO scans (deployment_id, day, packages) VALUES (?, ?, ?)",
                (deployment_id, day, json.dumps(parsed_packages)))
    set_max_day(day)
    conn.commit()
    conn.close()
    
    # Return deployment record
    return get_deployment_record(deployment_id)

def get_deployment_record(deployment_id: str):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    d_row = cur.fetchone()
    if not d_row:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        
    # Find latest scan up to max_day or overall latest scan?
    # Wait, what does GET /deployments/{id} return? "last_scan_day is null before first scan. packages is in package order."
    # Does it return packages from the latest scan? Yes.
    cur.execute("SELECT * FROM scans WHERE deployment_id = ? ORDER BY day DESC LIMIT 1", (deployment_id,))
    s_row = cur.fetchone()
    conn.close()
    
    packages = []
    last_scan_day = None
    if s_row:
        packages = json.loads(s_row["packages"])
        last_scan_day = s_row["day"]
        
    windows = json.loads(d_row["windows"])
    
    return {
        "deployment": {
            "deployment_id": d_row["deployment_id"],
            "team_id": d_row["team_id"],
            "criticality": d_row["criticality"],
            "windows": windows,
            "packages": packages,
            "last_scan_day": last_scan_day
        }
    }

@app.get("/deployments/{deployment_id}")
async def get_deployment(deployment_id: str, request: Request):
    deployment_id = validate_id(deployment_id)
    caller = get_caller(request)
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    d_row = cur.fetchone()
    conn.close()
    
    if not d_row:
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        
    if caller["caller_type"] == "team" and caller["team_id"] != d_row["team_id"]:
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        
    check_permission(caller, ["team", "ops"], d_row["team_id"])
    return get_deployment_record(deployment_id)

@app.post("/deployments/{deployment_id}/changes")
async def deployment_changes(deployment_id: str, request: Request):
    deployment_id = validate_id(deployment_id)
    caller = get_caller(request)
    check_permission(caller, ["ops"])
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
        
    day = body.get("day")
    validate_day_and_stale(day)
    
    criticality = body.get("criticality")
    windows = body.get("windows")
    
    if criticality is None and windows is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing criticality or windows"}})
        
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    d_row = cur.fetchone()
    if not d_row:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        
    curr_crit = d_row["criticality"]
    curr_windows = json.loads(d_row["windows"])
    
    if criticality is not None:
        if not isinstance(criticality, int) or not (1 <= criticality <= 5):
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid criticality"}})
        curr_crit = criticality
        
    if windows is not None:
        if not isinstance(windows, list) or not all(isinstance(w, int) and 0 <= w <= 6 for w in windows):
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid windows"}})
        curr_windows = windows
        
    cur.execute("INSERT OR REPLACE INTO changes (deployment_id, day, criticality, windows) VALUES (?, ?, ?, ?)",
                (deployment_id, day, curr_crit, json.dumps(curr_windows)))
    set_max_day(day)
    conn.commit()
    conn.close()
    
    return get_deployment_record(deployment_id)

# Helper to get deployment config at a specific day
def get_deployment_at_day(deployment_id: str, day: int):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    d_row = cur.fetchone()
    
    # Get latest change with change.day <= day
    cur.execute("SELECT * FROM changes WHERE deployment_id = ? AND day <= ? ORDER BY day DESC LIMIT 1", (deployment_id, day))
    c_row = cur.fetchone()
    conn.close()
    
    if c_row:
        crit = c_row["criticality"]
        windows = json.loads(c_row["windows"])
    else:
        crit = d_row["criticality"]
        windows = json.loads(d_row["windows"])
        
    return {"criticality": crit, "windows": windows, "team_id": d_row["team_id"]}

# Helper to get packages running on a deployment at day d
# "What a deployment runs is what its latest scan reported."
def get_packages_at_day(deployment_id: str, day: int):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM scans WHERE deployment_id = ? AND day <= ? ORDER BY day DESC LIMIT 1", (deployment_id, day))
    s_row = cur.fetchone()
    conn.close()
    
    if s_row:
        return json.loads(s_row["packages"])
    return []

# Helper to compute exposures
# We need to determine open exposures up to current max_day
def compute_exposures_up_to(max_d: int):
    # This function can compute exposures for all days from 0 to max_d
    # But wait, exposures open and close dynamically.
    # An exposure opens on the day rule 2 starts to hold, and closes on the day it stops holding.
    # Let's trace day by day or event by event, or evaluate for each deployment and advisory across days 0 to max_d.
    pass

# Let's implement robust exposure calculation and summary
def get_all_exposures(max_d: int, filter_deployment_id: Optional[str] = None, filter_team_id: Optional[str] = None):
    # Retrieve all deployments, advisories, scans, changes, plans, releases
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments")
    deployments = cur.fetchall()
    
    cur.execute("SELECT * FROM advisories")
    advisories = cur.fetchall()
    
    cur.execute("SELECT * FROM scans ORDER BY day ASC")
    scans = cur.fetchall()
    
    cur.execute("SELECT * FROM changes ORDER BY day ASC")
    changes = cur.fetchall()
    
    cur.execute("SELECT * FROM plans ORDER BY day ASC")
    plans = cur.fetchall()
    conn.close()
    
    # Map plans to upgrades applied on plan day
    plan_map = {} # day -> set of (deployment_id, package, version)
    for p in plans:
        upgrades = json.loads(p["upgrades"])
        plan_map[p["day"]] = upgrades

    # To accurately track what runs on each deployment on each day:
    # Day 0 to max_d
    # What runs changes when a scan occurs or a plan upgrade is carried out.
    # Wait! Section 8 says: "The scanner reports a deployment on the first day it sees a change in what it runs. What runs changes when a team carries out an upgrade from a plan, and when a team deploys on its own."
    # Wait, how does the system know when a team deploys on its own? Through a scan!
    # So a scan reporting packages updates what the deployment runs from that scan's day onwards.
    # And a plan upgrade carries out on the plan's day, updating what the deployment runs on that day (and the scanner reports it? Wait, does the plan upgrade immediately change what runs on the plan's day?).
    # Section 10: "Each deployment's team carries out the plan's upgrades for it on the plan's day, and the scanner reports the result."
    # So on the plan's day, the upgraded package version runs.
    
    # Let's simulate day by day from 0 to max_d
    deployment_current_packages = {d["deployment_id"]: {} for d in deployments} # pkg -> version
    
    # We can pre-index scans by (deployment_id, day) and plans by day
    scan_map = {}
    for s in scans:
        scan_map.setdefault(s["day"], []).append(s)
        
    # Track continuous open exposures
    # An exposure is uniquely identified by (deployment_id, advisory_id, opened_day)
    # Let's track active exposures per day: day -> list of exposure objects
    
    active_exposures = [] # completed or ongoing
    
    # Let's run simulation day by day from 0 to max_d
    # Wait, what if max_d is large? max_d can be up to 180 days (Data volume table: 180 days).
    # 180 days simulation is extremely fast in Python!
    
    # Also fix_by calculation:
    # "fix_by = opened_day + 7 for severity 90 or more, + 30 for 70 to 89, + 90 for 40 to 69 and + 180 below 40."
    def get_fix_by_offset(severity: int) -> int:
        if severity >= 90:
            return 7
        elif severity >= 70:
            return 30
        elif severity >= 40:
            return 90
        else:
            return 180

    adv_dict = {a["advisory_id"]: a for a in advisories}
    
    # To track exposures precisely:
    # For each deployment and each advisory, check if it's exposed on day d.
    # Exposure rule: "A deployment is exposed to an advisory exactly while it runs the advisory's package at a version inside one of the advisory's ranges."
    # "An exposure opens on the day rule 2 starts to hold, through a scan or through the advisory's publication, and closes on the day it stops holding."
    
    exposures_list = []
    
    # Let's track currently open exposures: key: (deployment_id, advisory_id) -> exposure dict
    currently_open = {}
    
    for d in range(max_d + 1):
        # 1. Apply scans on day d
        if d in scan_map:
            for s in scan_map[d]:
                pkgs = json.loads(s["packages"])
                deployment_current_packages[s["deployment_id"]] = {p["package"]: p["version"] for p in pkgs}
                
        # 2. Apply plan upgrades on day d
        if d in plan_map:
            for up in plan_map[d]:
                did = up["deployment_id"]
                pkg = up["package"]
                ver = up["version"]
                if did in deployment_current_packages:
                    deployment_current_packages[did][pkg] = ver
                    
        # 3. Check exposures for all deployments and advisories on day d
        day_exposed = set() # set of (deployment_id, advisory_id)
        
        for dep in deployments:
            did = dep["deployment_id"]
            run_pkgs = deployment_current_packages.get(did, {})
            
            for adv_id, adv in adv_dict.items():
                pkg = adv["package"]
                if pkg in run_pkgs:
                    ver = run_pkgs[pkg]
                    ranges = json.loads(adv["ranges"])
                    # Check if version is inside any range and advisory is published on or before day d
                    if adv["published_day"] <= d:
                        is_exposed = False
                        for r in ranges:
                            if version_in_range(ver, r["introduced"], r["fixed"]):
                                is_exposed = True
                                break
                        if is_exposed:
                            day_exposed.add((did, adv_id))
                            
        # Update currently_open
        # For each (did, adv_id) newly exposed:
        # If not currently open, open it on day d. Version is current running version.
        # For each currently open (did, adv_id) that is no longer exposed on day d:
        # Close it (record closed_day or keep in historical list).
        
        for key, exp in list(currently_open.items()):
            if key not in day_exposed:
                # Closes on day d (or closed at end of previous day / on day d)
                # Wait, "closes on the day it stops holding."
                exp["closed_day"] = d
                exposures_list.append(exp)
                del currently_open[key]
                
        for key in day_exposed:
            did, adv_id = key
            if key not in currently_open:
                # Opens on day d
                ver = deployment_current_packages[did][adv_dict[adv_id]["package"]]
                severity = adv_dict[adv_id]["severity"]
                fix_by = d + get_fix_by_offset(severity)
                exp = {
                    "deployment_id": did,
                    "advisory_id": adv_id,
                    "package": adv_dict[adv_id]["package"],
                    "version": ver,
                    "opened_day": d,
                    "fix_by": fix_by,
                    "closed_day": None
                }
                currently_open[key] = exp
            else:
                # Update version if version changed while open? Wait, if version changed, does exposure close and reopen or update?
                # "An exposure that closes and later holds again is a new exposure." But what if version changes within ranges?
                # Usually version is the version when it opened or current version?
                # Let's check spec wording: `version` is the version the deployment runs.
                curr_ver = deployment_current_packages[did][adv_dict[adv_id]["package"]]
                currently_open[key]["version"] = curr_ver

    # Add still open exposures (closed_day is None) to exposures_list
    for exp in currently_open.values():
        exposures_list.append(exp)
        
    return exposures_list, adv_dict, deployments, max_d

@app.get("/exposures")
async def get_exposures(request: Request):
    caller = get_caller(request)
    max_d = get_max_day()
    exposures, adv_dict, deployments, _ = get_all_exposures(max_d)
    
    # Filter open exposures (closed_day is None)
    open_exps = [e for e in exposures if e["closed_day"] is None]
    
    # If caller is team, filter to team's deployments
    dep_team_map = {d["deployment_id"]: d["team_id"] for d in deployments}
    
    if caller["caller_type"] == "team":
        t_id = caller["team_id"]
        open_exps = [e for e in open_exps if dep_team_map.get(e["deployment_id"]) == t_id]
        
    # Query parameters
    query_params = request.query_params
    filter_did = query_params.get("deployment_id")
    limit_str = query_params.get("limit", "100")
    after = query_params.get("after")
    
    if filter_did:
        filter_did = validate_id(filter_did)
        if caller["caller_type"] == "team" and dep_team_map.get(filter_did) != caller["team_id"]:
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        if filter_did not in dep_team_map:
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        open_exps = [e for e in open_exps if e["deployment_id"] == filter_did]
        
    try:
        limit = int(limit_str)
        if not (1 <= limit <= 500):
            raise ValueError()
    except ValueError:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid limit"}})
        
    if after:
        if "/" not in after:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid after format"}})
        parts = after.split("/", 1)
        after_did, after_aid = validate_id(parts[0]), validate_id(parts[1])
        # Filter exposures strictly sorting after (deployment_id, advisory_id)
        open_exps = [e for e in open_exps if (e["deployment_id"], e["advisory_id"]) > (after_did, after_aid)]
        
    # Sort open exposures: deployment_id order, then advisory_id
    open_exps.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    
    has_more = False
    if len(open_exps) > limit:
        has_more = True
        open_exps = open_exps[:limit]
        
    formatted_exps = []
    for e in open_exps:
        adv = adv_dict[e["advisory_id"]]
        exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= max_d # wait, exploited is true once advisory has exploited_day
        overdue = max_d > e["fix_by"]
        formatted_exps.append({
            "deployment_id": e["deployment_id"],
            "advisory_id": e["advisory_id"],
            "package": e["package"],
            "version": e["version"],
            "opened_day": e["opened_day"],
            "fix_by": e["fix_by"],
            "exploited": exploited,
            "overdue": overdue
        })
        
    return {
        "exposures": formatted_exps,
        "has_more": has_more
    }

@app.post("/plans")
async def create_plan(request: Request):
    caller = get_caller(request)
    check_permission(caller, ["ops"])
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
        
    day = body.get("day")
    validate_day_and_stale(day)
    
    slots = body.get("slots")
    if not isinstance(slots, int) or not (0 <= slots <= 1000):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid slots"}})
        
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM plans WHERE day = ?", (day,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_planned", "message": "Plan already exists for day"}})
    conn.close()
    
    # Generate plan using the starting policy or greedy optimization
    max_d = get_max_day()
    # Ensure simulation up to day-1 or day
    sim_day = max(max_d, day)
    exposures, adv_dict, deployments, _ = get_all_exposures(sim_day)
    
    # Get deployment windows and criticality at 'day'
    dep_configs = {}
    for d in deployments:
        did = d["deployment_id"]
        cfg = get_deployment_at_day(did, day)
        dep_configs[did] = cfg
        
    # Find open exposures on 'day'
    # An exposure is open on 'day' if opened_day <= day and (closed_day is None or closed_day > day)
    open_on_day = []
    for e in exposures:
        if e["opened_day"] <= day and (e["closed_day"] is None or e["closed_day"] > day):
            # Check if deployment's windows include the plan's day
            cfg = dep_configs.get(e["deployment_id"])
            if cfg and (day % 7) in cfg["windows"]:
                open_on_day.append(e)
                
    # Weight calculation on day:
    # weight = criticality * severity * (10 if exploited_day <= day else 1) * (5 if day > fix_by else 1)
    def compute_weight(e, d):
        did = e["deployment_id"]
        cfg = dep_configs.get(did, {"criticality": 1})
        crit = cfg["criticality"]
        adv = adv_dict[e["advisory_id"]]
        sev = adv["severity"]
        exp_factor = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= d) else 1
        overdue_factor = 5 if d > e["fix_by"] else 1
        return crit * sev * exp_factor * overdue_factor

    # Find candidate upgrades for each open exposure:
    # "some released version newer than the one the deployment runs would close"
    # Get all releases
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM releases")
    all_releases_rows = cur.fetchall()
    conn.close()
    
    pkg_releases = {} # package -> list of versions (sorted)
    for r in all_releases_rows:
        pkg_releases.setdefault(r["package"], []).append(r["version"])
    for pkg in pkg_releases:
        pkg_releases[pkg].sort(key=lambda v: list(map(int, v.split('.'))))

    # We want to rank open exposures by weight on that day, highest first; on a tie, lower deployment_id, then lower advisory_id.
    scored_exposures = []
    for e in open_on_day:
        w = compute_weight(e, day)
        scored_exposures.append((w, e))
        
    scored_exposures.sort(key=lambda x: (-x[0], x[1]["deployment_id"], x[1]["advisory_id"]))
    
    upgrades = []
    upgraded_deploy_pkgs = set() # set of (deployment_id, package)
    
    for w, e in scored_exposures:
        if len(upgrades) >= slots:
            break
        did = e["deployment_id"]
        pkg = e["package"]
        if (did, pkg) in upgraded_deploy_pkgs:
            continue
            
        current_ver = e["version"]
        adv = adv_dict[e["advisory_id"]]
        ranges = json.loads(adv["ranges"])
        
        # Find oldest released version newer than current_ver that lies outside every range of that advisory
        candidates = pkg_releases.get(pkg, [])
        valid_upgrade_ver = None
        for cv in candidates:
            if compare_versions(cv, current_ver) > 0:
                # Check if cv lies outside every range
                outside_all = True
                for r in ranges:
                    if version_in_range(cv, r["introduced"], r["fixed"]):
                        outside_all = False
                        break
                if outside_all:
                    valid_upgrade_ver = cv
                    break
                    
        if valid_upgrade_ver:
            upgrades.append({
                "deployment_id": did,
                "package": pkg,
                "version": valid_upgrade_ver
            })
            upgraded_deploy_pkgs.add((did, pkg))
            
    # Save plan
    conn = get_db()
    cur = conn.cursor()
    cur.execute("INSERT INTO plans (day, slots, upgrades) VALUES (?, ?, ?)",
                (day, slots, json.dumps(upgrades)))
    set_max_day(max(max_d, day))
    conn.commit()
    conn.close()
    
    return Response(content=json.dumps({
        "plan": {
            "day": day,
            "slots": slots,
            "upgrades": upgrades
        }
    }), status_code=201, media_type="application/json")

@app.get("/summary")
async def get_summary(request: Request):
    caller = get_caller(request)
    check_permission(caller, ["ops"])
    
    max_d = get_max_day()
    exposures, adv_dict, deployments, _ = get_all_exposures(max_d)
    
    open_exps = [e for e in exposures if e["closed_day"] is None]
    
    dep_configs = {}
    for d in deployments:
        dep_configs[d["deployment_id"]] = get_deployment_at_day(d["deployment_id"], max_d)
        
    def compute_weight_at(e, d):
        did = e["deployment_id"]
        cfg = dep_configs.get(did, {"criticality": 1})
        crit = cfg["criticality"]
        adv = adv_dict[e["advisory_id"]]
        sev = adv["severity"]
        exp_factor = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= d) else 1
        overdue_factor = 5 if d > e["fix_by"] else 1
        return crit * sev * exp_factor * overdue_factor

    total_risk = sum(compute_weight_at(e, max_d) for e in open_exps)
    exploited_open = sum(1 for e in open_exps if adv_dict[e["advisory_id"]]["exploited_day"] is not None and adv_dict[e["advisory_id"]]["exploited_day"] <= max_d)
    overdue_count = sum(1 for e in open_exps if max_d > e["fix_by"])
    
    return {
        "day": max_d,
        "open_exposures": len(open_exps),
        "overdue": overdue_count,
        "exploited_open": exploited_open,
        "risk": total_risk
    }

@app.get("/_test/export")
async def test_export():
    conn = get_db()
    cur = conn.cursor()
    data = {}
    for table in ["meta", "teams", "tokens", "deployments", "releases", "advisories", "scans", "changes", "plans", "idempotency"]:
        cur.execute(f"SELECT * FROM {table}")
        data[table] = [dict(row) for row in cur.fetchall()]
    conn.close()
    return data

@app.post("/_test/import")
async def test_import(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
        
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid export format"}})
        
    expected_tables = {"meta", "teams", "tokens", "deployments", "releases", "advisories", "scans", "changes", "plans", "idempotency"}
    if not expected_tables.issubset(body.keys()):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing tables in import"}})
        
    conn = get_db()
    cur = conn.cursor()
    try:
        for table in expected_tables:
            cur.execute(f"DELETE FROM {table}")
            rows = body[table]
            if not isinstance(rows, list):
                raise ValueError()
            for r in rows:
                if not isinstance(r, dict):
                    raise ValueError()
                cols = list(r.keys())
                vals = list(r.values())
                placeholders = ", ".join(["?"] * len(cols))
                col_names = ", ".join(cols)
                cur.execute(f"INSERT INTO {table} ({col_names}) VALUES ({placeholders})", vals)
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Failed to import state"}})
    conn.close()
    return Response(status_code=204)
