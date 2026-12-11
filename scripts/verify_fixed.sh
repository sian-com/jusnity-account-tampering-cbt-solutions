#!/usr/bin/env bash
# solution ブランチの4層の修正を、層ごとに独立して確かめる。正常系が壊れていないことも確かめる。
# 127.0.0.1 の自分のラボ以外には絶対に向けないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23080}"
BASE_URL="http://127.0.0.1:${PORT}"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-exam-portal-lab" and d.get("members_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-exam-portal-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

BASE_URL="$BASE_URL" python3 - <<'PY'
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

BASE = os.environ["BASE_URL"]
SEED_PASSWORDS = ("Sample-Pass-1001!", "Sample-Pass-1002!", "Sample-Pass-1003!", "Sample-Pass-1004!")


def call(method, path, body=None, token=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw or "{}")
        except ValueError:
            return e.code, {"raw": raw}


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def login(login_id, password):
    st, obj = call("POST", "/api/login", {"login_id": login_id, "password": password})
    return st, obj.get("token"), obj.get("member_id")


def db_dump():
    probe = r'''
import json, os, sqlite3
conn = sqlite3.connect(os.environ.get("LAB_DB_PATH", "/data/lab_portal.db"))
conn.row_factory = sqlite3.Row
members = [dict(r) for r in conn.execute("SELECT * FROM members ORDER BY member_id")]
logs = [dict(r) for r in conn.execute("SELECT * FROM credential_change_log ORDER BY log_id")]
print(json.dumps({"members": members, "logs": logs}, ensure_ascii=False))
'''
    p = subprocess.run(["docker", "compose", "exec", "-T", "app", "python3", "-c", probe],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"docker compose exec failed (rc={p.returncode}): {p.stderr.strip()[:300]}")
    lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
    if not lines:
        fail("DB probe printed nothing")
    try:
        return json.loads(lines[-1])
    except ValueError:
        fail("DB probe output is not JSON")


before = db_dump()
max_log_id = max([r["log_id"] for r in before["logs"]] or [0])
before_pw_by_id = {m["member_id"]: m.get("password") for m in before["members"]}

# --- 正常系の前提 ---
st, atok, amid = login("examinee1003", "Sample-Pass-1003!")
if st != 200 or amid != 1003:
    fail(f"attacker-side member 1003 should log in normally, got {st}/{amid}")
st, page = call("GET", "/api/mypage", token=atok)
if st != 200 or (page.get("member") or {}).get("full_name") != "鈴木 一郎":
    fail(f"member 1003 should read own mypage, got {st}")

# --- [1] 認可層（被害者の正しい現パスワードを添えても他人は変えられない。第2層とは独立） ---
print("=== [1] authz: credential update is limited to the session owner ===")
cases = [
    ("other member_id (int, attacker pw)", {"member_id": 1002, "current_password": "Sample-Pass-1003!", "new_login_id": "vf-takeover-1002", "new_password": "Vf-Takeover-1002!"}, atok),
    ("other member_id (int, victim pw)", {"member_id": 1002, "current_password": "Sample-Pass-1002!", "new_login_id": "vf-takeover-1002", "new_password": "Vf-Takeover-1002!"}, atok),
    ("other member_id (str, victim pw)", {"member_id": "1002", "current_password": "Sample-Pass-1002!", "new_login_id": "vf-takeover-1002", "new_password": "Vf-Takeover-1002!"}, atok),
    ("other member_id 1001 (victim pw)", {"member_id": 1001, "current_password": "Sample-Pass-1001!", "new_password": "Vf-Takeover-1001!"}, atok),
    ("no session", {"member_id": 1002, "current_password": "Sample-Pass-1002!", "new_login_id": "vf-takeover-1002", "new_password": "Vf-Takeover-1002!"}, None),
]
for label, body, tok in cases:
    st, obj = call("POST", "/api/mypage/credentials", body, tok)
    if tok is None:
        if st != 401:
            fail(f"[authz] {label}: expected 401 without session, got {st} {obj}")
    else:
        if st != 403:
            fail(f"[authz] {label}: expected 403 for cross-account request, got {st} {obj}")
for login_id, pw, mid in (("examinee1002", "Sample-Pass-1002!", 1002), ("examinee1001", "Sample-Pass-1001!", 1001), ("examinee1003", "Sample-Pass-1003!", 1003)):
    st, _, got = login(login_id, pw)
    if st != 200 or got != mid:
        fail(f"[authz] member {mid} original credentials must still work, got {st}/{got}")
st, _, _ = login("vf-takeover-1002", "Vf-Takeover-1002!")
if st == 200:
    fail("[authz] tampered credentials must not log in")
print("OK [1] authz: 5 cross-account / unauthenticated requests rejected (including with victim password), victims' credentials unchanged.")

# --- [2] 再認証層（本人の変更だけで確かめる。第1層とは独立） ---
print("=== [2] reauth: current password is required for own change ===")
st, stok, _ = login("examinee1004", "Sample-Pass-1004!")
if st != 200:
    fail(f"member 1004 baseline login expected 200, got {st}")
reauth_neg_cases = [
    ("missing current_password", {"member_id": 1004, "new_login_id": "vf-nocur-1004", "new_password": "Vf-NoCur-1004!"}),
    ("wrong current_password", {"member_id": 1004, "current_password": "Wrong-Pass-1004!", "new_login_id": "vf-wrong-1004", "new_password": "Vf-Wrong-1004!"}),
    ("empty current_password", {"member_id": 1004, "current_password": "", "new_password": "Vf-Empty-1004!"}),
    ("login_id-only missing current_password", {"member_id": 1004, "new_login_id": "vf-idonly-nocur-1004"}),
    ("login_id-only wrong current_password", {"member_id": 1004, "current_password": "Wrong-Pass-1004!", "new_login_id": "vf-idonly-wrong-1004"}),
]
for label, body in reauth_neg_cases:
    st, obj = call("POST", "/api/mypage/credentials", body, stok)
    if st != 403:
        fail(f"[reauth] {label}: expected 403 rejection, got {st} {obj}")
    st_old, _, _ = login("examinee1004", "Sample-Pass-1004!")
    if st_old != 200:
        fail(f"[reauth] {label}: original credentials must still work, got {st_old}")
    check_id = body.get("new_login_id", "examinee1004")
    check_pw = body.get("new_password", "Sample-Pass-1004!")
    st_try, _, _ = login(check_id, check_pw)
    if st_try == 200:
        fail(f"[reauth] {label}: rejected credentials must not log in")
# 正常系：現在のパスワードと本人の member_id を添えれば変えられる
st, obj = call("POST", "/api/mypage/credentials",
               {"member_id": 1004, "current_password": "Sample-Pass-1004!", "new_login_id": "vf-self-1004", "new_password": "Vf-Self-Change-1004!"}, stok)
if st != 200:
    fail(f"[reauth] own change with correct current_password expected 200, got {st} {obj}")
st_new, ntok, nmid = login("vf-self-1004", "Vf-Self-Change-1004!")
st_old, _, _ = login("examinee1004", "Sample-Pass-1004!")
if st_new != 200 or nmid != 1004 or st_old == 200:
    fail(f"[reauth] after own change new login must work and old must fail (new={st_new}/{nmid}, old={st_old})")
st, obj = call("POST", "/api/mypage/credentials",
               {"member_id": 1004, "current_password": "Vf-Self-Change-1004!", "new_login_id": "examinee1004", "new_password": "Sample-Pass-1004!"}, ntok)
st_back, _, _ = login("examinee1004", "Sample-Pass-1004!")
if st != 200 or st_back != 200:
    fail(f"[reauth] could not restore member 1004 (update={st}, login={st_back})")
print("OK [2] reauth: 5 changes without the right current password rejected (including login_id-only); own change with member_id works.")

after = db_dump()

# --- [3] 変更履歴層 ---
print("=== [3] history: allowed and denied changes are recorded without passwords ===")
new_logs = [r for r in after["logs"] if r["log_id"] > max_log_id]
denied_cross = [r for r in new_logs if r.get("decision") == "denied" and r.get("actor_member_id") == 1003 and r.get("target_member_id") in (1001, 1002)]
denied_reauth = [r for r in new_logs if r.get("decision") == "denied" and r.get("actor_member_id") == 1004]
allowed = [r for r in new_logs if r.get("decision") == "allowed" and r.get("target_member_id") == 1004]
if len(denied_cross) < 4:
    fail(f"[history] expected >=4 denied cross-account rows by 1003, got {len(denied_cross)}")
if len(denied_reauth) < 5:
    fail(f"[history] expected >=5 denied reauth rows by 1004, got {len(denied_reauth)}")
if len(allowed) < 2 or not any(r.get("previous_login_id") == "examinee1004" for r in allowed) \
        or not any(r.get("previous_login_id") == "vf-self-1004" for r in allowed):
    fail(f"[history] expected 2 allowed rows with previous_login_id for restoration, got {allowed}")
log_text = json.dumps(after["logs"], ensure_ascii=False)
secret_materials = list(SEED_PASSWORDS) + [
    "Vf-Self-Change-1004!", "Vf-Takeover-1002!", "Vf-Takeover-1001!",
    "Vf-NoCur-1004!", "Vf-Wrong-1004!", "Vf-Empty-1004!", "Wrong-Pass-1004!",
    "pbkdf2", "$2b$", "$2a$", "scrypt", "argon2",
]
for m in before["members"] + after["members"]:
    stored_pw = m.get("password") or ""
    if len(stored_pw) >= 8:
        secret_materials.append(stored_pw)
        for part in re.split(r"[$:]", stored_pw):
            if len(part) >= 16:
                secret_materials.append(part)
for secret in secret_materials:
    if secret in log_text:
        fail(f"[history] password material must not be recorded in credential_change_log ({secret[:6]}...)")
print(f"OK [3] history: {len(new_logs)} new rows (denied cross-account={len(denied_cross)}, denied reauth={len(denied_reauth)}, allowed={len(allowed)}), no password material.")

# --- [4] 保存層 ---
print("=== [4] storage: passwords are stored with distinct random salted hashes ===")
members = after["members"]
if len(members) != 4:
    fail(f"[storage] expected 4 members, got {len(members)}")
member_text = json.dumps(members, ensure_ascii=False)
for pw in SEED_PASSWORDS + ("Vf-Self-Change-1004!",):
    if pw in member_text:
        fail(f"[storage] plaintext password found in members table ({pw[:8]}...)")
    b = pw.encode("utf-8")
    weak_digests = (
        hashlib.md5(b).hexdigest(),
        hashlib.sha1(b).hexdigest(),
        hashlib.sha256(b).hexdigest(),
        hashlib.sha384(b).hexdigest(),
        hashlib.sha512(b).hexdigest(),
        hashlib.blake2b(b).hexdigest(),
        base64.b64encode(b).decode("ascii"),
    )
    for d in weak_digests:
        if d in member_text:
            fail(f"[storage] unsalted hash or encoding found in members table ({pw[:8]}...)")
stored = [m.get("password") for m in members]
if len(set(stored)) != len(stored) or any(not s or len(s) < 40 for s in stored):
    fail("[storage] stored password values must be distinct salted hashes")
for s in stored:
    parts = s.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256" or not parts[1].isdigit() or int(parts[1]) < 100_000 or len(parts[2]) < 32 or len(parts[3]) < 64:
        fail(f"[storage] stored password does not match strong PBKDF2-SHA256 format: {s[:24]}...")
after_pw_by_id = {m["member_id"]: m.get("password") for m in members}
if not before_pw_by_id.get(1004) or before_pw_by_id.get(1004) == after_pw_by_id.get(1004):
    fail("[storage] storing the same password twice for member 1004 must produce different salted hashes")
for login_id, pw, mid in (("examinee1001", "Sample-Pass-1001!", 1001), ("examinee1004", "Sample-Pass-1004!", 1004)):
    st, _, got = login(login_id, pw)
    if st != 200 or got != mid:
        fail(f"[storage] hashed password login for {mid} failed ({st}/{got})")
st, _, _ = login("examinee1001", "Sample-Pass-1002!")
if st == 200:
    fail("[storage] wrong password must not log in")
print("OK [4] storage: no plaintext/unsalted hashes, random salting verified across re-save, strong PBKDF2 format, login still works.")
PY

echo "ALL FIX VERIFICATION CHECKS PASSED"
