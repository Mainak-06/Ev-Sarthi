"""
EV Sarathi India — SQLite Persistence Layer (data/ev_saarthi.db)
Stores: users (with salted PBKDF2 password hashes), activity_logs, otp_codes,
pilot_inquiries, state_stats, and pending_govt_updates.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "ev_saarthi.db")

INITIAL_STATES = [
    {"ab": "MH", "name": "Maharashtra", "stations": 6985, "prev": 3890, "vahan_ev_share": 8.4},
    {"ab": "KA", "name": "Karnataka", "stations": 6805, "prev": 4210, "vahan_ev_share": 9.6},
    {"ab": "UP", "name": "Uttar Pradesh", "stations": 4493, "prev": 2326, "vahan_ev_share": 11.5},
    {"ab": "TN", "name": "Tamil Nadu", "stations": 3839, "prev": 2045, "vahan_ev_share": 7.9},
    {"ab": "TS", "name": "Telangana", "stations": 3739, "prev": 1980, "vahan_ev_share": 8.1},
    {"ab": "KL", "name": "Kerala", "stations": 3399, "prev": 1820, "vahan_ev_share": 9.8},
    {"ab": "DL", "name": "Delhi", "stations": 3120, "prev": 1940, "vahan_ev_share": 13.5},
    {"ab": "GJ", "name": "Gujarat", "stations": 2845, "prev": 1590, "vahan_ev_share": 6.8},
    {"ab": "RJ", "name": "Rajasthan", "stations": 2610, "prev": 1410, "vahan_ev_share": 10.2},
    {"ab": "WB", "name": "West Bengal", "stations": 1985, "prev": 1090, "vahan_ev_share": 11.8},
    {"ab": "OD", "name": "Odisha", "stations": 1340, "prev": 710, "vahan_ev_share": 8.7},
    {"ab": "BR", "name": "Bihar", "stations": 1185, "prev": 620, "vahan_ev_share": 10.7},
    {"ab": "AS", "name": "Assam", "stations": 980, "prev": 510, "vahan_ev_share": 17.7},
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return f"pbkdf2_sha256${salt}${dk}"


def verify_password(password: str, stored: str) -> bool:
    try:
        alg, salt, dk = stored.split("$", 2)
        if alg != "pbkdf2_sha256":
            return False
        cand = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
        return hmac.compare_digest(cand, dk)
    except Exception:
        return False


def get_conn() -> sqlite3.Connection:
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT DEFAULT '',
                role TEXT DEFAULT 'Member',
                plan TEXT DEFAULT 'Free',
                verified INTEGER DEFAULT 1,
                visit_count INTEGER DEFAULT 1,
                last_login_at TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_email TEXT NOT NULL,
                action TEXT NOT NULL,
                page TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS otp_codes (
                email TEXT PRIMARY KEY,
                code TEXT NOT NULL,
                expires_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pilot_inquiries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                organization TEXT NOT NULL,
                role TEXT NOT NULL,
                planned_hubs TEXT DEFAULT '',
                email TEXT NOT NULL,
                city TEXT DEFAULT '',
                state TEXT DEFAULT '',
                status TEXT DEFAULT 'NEW',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS state_stats (
                ab TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                stations INTEGER NOT NULL,
                prev INTEGER NOT NULL,
                vahan_ev_share REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_govt_updates (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                published_at TEXT DEFAULT '',
                source_name TEXT NOT NULL,
                source_url TEXT NOT NULL,
                parser_engine TEXT NOT NULL,
                summary TEXT NOT NULL,
                policy_highlight TEXT DEFAULT '',
                total_delta INTEGER NOT NULL,
                comparisons_json TEXT NOT NULL
            );
            """
        )

        # Safe column migration if upgrading an existing DB
        cols = {r["name"] for r in cur.execute("PRAGMA table_info(users)").fetchall()}
        if "password_hash" not in cols:
            cur.execute("ALTER TABLE users ADD COLUMN password_hash TEXT DEFAULT ''")
        if "visit_count" not in cols:
            cur.execute("ALTER TABLE users ADD COLUMN visit_count INTEGER DEFAULT 1")
        if "last_login_at" not in cols:
            cur.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT DEFAULT ''")

        if cur.execute("SELECT COUNT(*) FROM state_stats").fetchone()[0] == 0:
            for st in INITIAL_STATES:
                cur.execute(
                    "INSERT INTO state_stats (ab, name, stations, prev, vahan_ev_share) VALUES (?, ?, ?, ?, ?)",
                    (st["ab"], st["name"], st["stations"], st["prev"], st["vahan_ev_share"]),
                )
            cur.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('total_stations', '52718')")
            cur.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('fast_dc_cars', '16561')")
            cur.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('sync_mode', 'official_snapshot')")
            cur.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('sync_badge', 'Verified Official Snapshot — Rajya Sabha Q2333 (29 Jul 2026)')")
            cur.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('last_synced', '2026-07-29T10:30:00Z')")

        conn.commit()
    finally:
        conn.close()


def get_meta(key: str, default: str = "") -> str:
    conn = get_conn()
    try:
        row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default
    finally:
        conn.close()


def set_meta(key: str, value: str) -> None:
    conn = get_conn()
    try:
        conn.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES (?, ?)", (key, str(value)))
        conn.commit()
    finally:
        conn.close()


def list_state_stats() -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT ab, name, stations, prev, vahan_ev_share FROM state_stats ORDER BY stations DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def save_pilot_inquiry(data: Dict[str, str]) -> Dict[str, Any]:
    ts = utc_now()
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO pilot_inquiries (name, organization, role, planned_hubs, email, city, state, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'NEW', ?)
            """,
            (
                data["name"],
                data["organization"],
                data["role"],
                data.get("planned_hubs", ""),
                data["email"],
                data.get("city", ""),
                data.get("state", ""),
                ts,
            ),
        )
        conn.commit()
        return {"id": cur.lastrowid, **data, "status": "NEW", "created_at": ts}
    finally:
        conn.close()


def list_pilot_inquiries(limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM pilot_inquiries ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def create_user_with_password(name: str, email: str, password: str) -> Dict[str, Any]:
    ts = utc_now()
    pw_hash = hash_password(password)
    conn = get_conn()
    try:
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            raise ValueError("An account with this email already exists. Please log in.")
        conn.execute(
            """
            INSERT INTO users (name, email, password_hash, role, plan, verified, visit_count, last_login_at, created_at)
            VALUES (?, ?, ?, 'Member', 'Free', 1, 1, ?, ?)
            """,
            (name, email, pw_hash, ts, ts),
        )
        conn.execute(
            "INSERT INTO activity_logs (user_email, action, page, created_at) VALUES (?, 'ACCOUNT_CREATED', 'signup', ?)",
            (email, ts),
        )
        conn.commit()
        row = conn.execute("SELECT id, name, email, role, plan, verified, visit_count, last_login_at, created_at FROM users WHERE email = ?", (email,)).fetchone()
        return dict(row)
    finally:
        conn.close()


def authenticate_user(email: str, password: str) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not row or not row["password_hash"] or not verify_password(password, row["password_hash"]):
            return None
        ts = utc_now()
        conn.execute("UPDATE users SET visit_count = visit_count + 1, last_login_at = ? WHERE id = ?", (ts, row["id"]))
        conn.execute("INSERT INTO activity_logs (user_email, action, page, created_at) VALUES (?, 'LOGIN', 'dashboard', ?)", (email, ts))
        conn.commit()
        updated = conn.execute("SELECT id, name, email, role, plan, verified, visit_count, last_login_at, created_at FROM users WHERE id = ?", (row["id"],)).fetchone()
        return dict(updated)
    finally:
        conn.close()


def record_activity(email: str, action: str, page: str = "") -> None:
    conn = get_conn()
    try:
        conn.execute(
            "INSERT INTO activity_logs (user_email, action, page, created_at) VALUES (?, ?, ?, ?)",
            (email, action, page, utc_now()),
        )
        conn.commit()
    finally:
        conn.close()


def list_users(limit: int = 200) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT id, name, email, role, plan, verified, visit_count, last_login_at, created_at FROM users ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_activity_logs(limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT id, user_email, action, page, created_at FROM activity_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_pending_updates(limit: int = 30) -> List[Dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM pending_govt_updates ORDER BY detected_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["comparisons"] = json.loads(d.pop("comparisons_json"))
            out.append(d)
        return out
    finally:
        conn.close()
