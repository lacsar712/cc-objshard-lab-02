# -*- coding: utf-8 -*-
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS bucket_book(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bucket_code TEXT NOT NULL,
  region_code TEXT NOT NULL,
  quota_gb REAL NOT NULL,
  storage_class TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS shard_session(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_no TEXT NOT NULL,
  bucket_code TEXT NOT NULL,
  object_key TEXT NOT NULL,
  part_size REAL NOT NULL,
  declared_parts REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS shard_part(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  part_no TEXT NOT NULL,
  session_no TEXT NOT NULL,
  byte_len REAL NOT NULL,
  body_md5 TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS etag_chain(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chain_no TEXT NOT NULL,
  session_no TEXT NOT NULL,
  part_count REAL NOT NULL,
  composite_etag TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS merge_complete(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  merge_no TEXT NOT NULL,
  chain_no TEXT NOT NULL,
  object_etag TEXT NOT NULL,
  merged_bytes REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS lifecycle_policy(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_no TEXT NOT NULL,
  bucket_code TEXT NOT NULL,
  abort_days REAL NOT NULL,
  expire_days REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS outbound_sign(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sign_no TEXT NOT NULL,
  merge_no TEXT NOT NULL,
  signer TEXT NOT NULL,
  ticket TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  table_name TEXT,
  row_id INTEGER,
  action TEXT,
  detail TEXT,
  actor TEXT,
  created_at TEXT
);
"""


def data_dir() -> Path:
    return Path(os.environ.get("OBJSHARD_DATA") or "/data")


def db_path() -> Path:
    folder = data_dir()
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "objshard.sqlite3"


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path(), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def ensure_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        conn.commit()
    _run_migrations()


def _column_names(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(row["name"]) for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _run_migrations() -> None:
    """旧库平滑升级：会话附页合并编号列 + 明细账/合并号唯一索引。"""
    with connect() as conn:
        session_cols = _column_names(conn, "shard_session")
        if session_cols and "merge_no" not in session_cols:
            conn.execute("ALTER TABLE shard_session ADD COLUMN merge_no TEXT")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_shard_part_session_no "
            "ON shard_part(session_no, part_no)"
        )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_merge_complete_merge_no "
            "ON merge_complete(merge_no)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS ix_etag_chain_session_no ON etag_chain(session_no)"
        )
        conn.commit()


def audit(table: str, row_id: int, action: str, detail: str, actor: str) -> None:
    """写审计日志。

    审计是旁路记账，绝不能因为 SQLite 写锁竞争（并发写口 + fsync 抖动）
    把已经过门闩的业务写接口打成 500；这里做有限重试，最终失败只落 stderr。
    """
    import time

    last_exc: Exception | None = None
    for attempt in range(4):
        try:
            with connect() as conn:
                conn.execute(
                    "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at) "
                    "VALUES (?,?,?,?,?,?)",
                    (table, row_id, action, detail, actor, now_iso()),
                )
                conn.commit()
            return
        except sqlite3.OperationalError as exc:  # database is locked / busy
            last_exc = exc
            time.sleep(0.25 * (attempt + 1))
    import sys

    print(f"[audit] 审计写入失败已忽略: {table}/{row_id} {action}: {last_exc}", file=sys.stderr)
