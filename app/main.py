"""教材用の試験申込・受験ポータル（架空）。標準ライブラリだけで動く。

このファイルは main ブランチ（脆弱構成）。実在のシステムとは無関係。
"""
import hmac
import json
import os
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE_ID = "jusnity-exam-portal-lab"
DB_PATH = os.environ.get("LAB_DB_PATH", "/data/lab_portal.db")
LISTEN_PORT = int(os.environ.get("LAB_LISTEN_PORT", "8000"))

SESSIONS: dict[str, int] = {}
SESSION_LOCK = threading.Lock()
DB_LOCK = threading.Lock()

# 架空の受験者データ（実在の人物・団体とは無関係）
SEED_MEMBERS = [
    (1001, "examinee1001", "Sample-Pass-1001!", "山田 太郎", "1990-04-01", "東京都サンプル区1-1-1", "090-0000-0001", "taro.yamada@example.invalid", "サンプル検定 2級"),
    (1002, "examinee1002", "Sample-Pass-1002!", "佐藤 花子", "1992-08-15", "東京都サンプル区2-2-2", "090-0000-0002", "hanako.sato@example.invalid", "サンプル検定 3級"),
    (1003, "examinee1003", "Sample-Pass-1003!", "鈴木 一郎", "1988-12-03", "東京都サンプル区3-3-3", "090-0000-0003", "ichiro.suzuki@example.invalid", "サンプル技能試験"),
    (1004, "examinee1004", "Sample-Pass-1004!", "伊藤 美咲", "1995-02-20", "東京都サンプル区4-4-4", "090-0000-0004", "misaki.ito@example.invalid", "サンプル検定 準2級"),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS members (
    member_id   INTEGER PRIMARY KEY,
    login_id    TEXT NOT NULL UNIQUE,
    password    TEXT NOT NULL,
    full_name   TEXT NOT NULL,
    birth_date  TEXT NOT NULL,
    address     TEXT NOT NULL,
    phone       TEXT NOT NULL,
    email       TEXT NOT NULL,
    exam_name   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credential_change_log (
    log_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_member_id   INTEGER,
    target_member_id  INTEGER,
    decision          TEXT NOT NULL,
    previous_login_id TEXT,
    reason            TEXT,
    changed_at        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


def store_password(plain: str) -> str:
    return plain


def check_password(stored: str, given: str) -> bool:
    return hmac.compare_digest(stored.encode("utf-8"), given.encode("utf-8"))


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with DB_LOCK, connect() as conn:
        conn.executescript(SCHEMA)
        if conn.execute("SELECT count(*) FROM members").fetchone()[0] == 0:
            for m in SEED_MEMBERS:
                row = (m[0], m[1], store_password(m[2])) + m[3:]
                conn.execute("INSERT INTO members VALUES (?,?,?,?,?,?,?,?,?)", row)


def mypage_view(row: sqlite3.Row) -> dict:
    return {k: row[k] for k in ("member_id", "login_id", "full_name", "birth_date", "address", "phone", "email", "exam_name")}


class Handler(BaseHTTPRequestHandler):
    server_version = "LabPortal/1.0"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def session_member(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        with SESSION_LOCK:
            return SESSIONS.get(auth[len("Bearer "):].strip())

    def do_GET(self):
        if self.path == "/ready":
            with connect() as conn:
                n = conn.execute("SELECT count(*) FROM members").fetchone()[0]
            return self.send_json(200, {"service": SERVICE_ID, "status": "ok", "members_seeded": n})
        if self.path == "/api/mypage":
            actor = self.session_member()
            if actor is None:
                return self.send_json(401, {"error": "login required"})
            with connect() as conn:
                row = conn.execute("SELECT * FROM members WHERE member_id = ?", (actor,)).fetchone()
            if row is None:
                return self.send_json(404, {"error": "not found"})
            return self.send_json(200, {"member": mypage_view(row)})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        body = self.read_json()
        if body is None:
            return self.send_json(400, {"error": "invalid json"})
        if self.path == "/api/login":
            return self.handle_login(body)
        if self.path == "/api/mypage/credentials":
            return self.handle_credentials(body)
        return self.send_json(404, {"error": "not found"})

    def handle_login(self, body: dict):
        login_id = str(body.get("login_id") or "")
        password = str(body.get("password") or "")
        with connect() as conn:
            row = conn.execute("SELECT member_id, password FROM members WHERE login_id = ?", (login_id,)).fetchone()
        if row is None or not check_password(row["password"], password):
            return self.send_json(401, {"error": "invalid credentials"})
        token = secrets.token_urlsafe(24)
        with SESSION_LOCK:
            SESSIONS[token] = row["member_id"]
        return self.send_json(200, {"token": token, "member_id": row["member_id"]})

    def handle_credentials(self, body: dict):
        actor = self.session_member()
        if actor is None:
            return self.send_json(401, {"error": "login required"})

        # 画面のフォームは送ってくるが、サーバーでは確かめていない
        _current_password = body.get("current_password")
        new_login_id = body.get("new_login_id")
        new_password = body.get("new_password")
        if not new_login_id and not new_password:
            return self.send_json(400, {"error": "nothing to update"})

        # 画面の hidden 項目 member_id をそのまま更新対象にしている
        try:
            target = int(body.get("member_id", actor))
        except (TypeError, ValueError):
            return self.send_json(400, {"error": "invalid member_id"})

        with DB_LOCK, connect() as conn:
            row = conn.execute("SELECT * FROM members WHERE member_id = ?", (target,)).fetchone()
            if row is None:
                return self.send_json(404, {"error": "not found"})
            login_id = str(new_login_id) if new_login_id else row["login_id"]
            stored = store_password(str(new_password)) if new_password else row["password"]
            try:
                conn.execute("UPDATE members SET login_id = ?, password = ? WHERE member_id = ?", (login_id, stored, target))
            except sqlite3.IntegrityError:
                return self.send_json(409, {"error": "login_id already in use"})
        return self.send_json(200, {"status": "updated", "member_id": target, "login_id": login_id})


def main() -> None:
    init_db()
    ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
