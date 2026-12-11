# -*- coding: utf-8 -*-
"""分片明细账 · 齐套门闩与合并互斥。

本模块是 SES-GAP 类缺片/跳号会话的唯一裁决口：

* 以 ``shard_session.declared_parts`` 为声明片数；
* 对照 ``shard_part`` 落盘明细账，要求序号恰好为 ``1..N``（无缺号、无跳号、
  无重复、无越界），且每片均为核对通过状态、实体长度为正；
* 合并主行 ``merge_complete`` 必须能经 ``etag_chain`` 回溯到会话，且合并字节
  等于各分片实体长度之和、组合 ETag 与明细账摘要按序拼链一致；
* 未齐套时会话恒定为“缺片拒收”，任何合并写口整单退回，不产生影子合并主行；
* 全局写锁 + SQLite 立即事务保证两路并发提交不会互相覆盖、计数拧乱。

页面可见结局只有三种现行态：``缺片拒收`` / ``可合并`` / ``已合并``
（另有终态 ``已关闭``），缺片阻断标记与已合并标记绝不并写。
"""
from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Any, Iterator

from db import audit, connect, now_iso
from services.shard_core import composite_etag

STATE_BLOCKED = "缺片拒收"
STATE_READY = "可合并"
STATE_MERGED = "已合并"
STATE_CLOSED = "已关闭"

# 视为“已落盘并核对通过”的分片状态（与种子 SES-OK 的“已核对”对齐）。
GOOD_PART_STATUSES = {"已核对", "已合并", "已完成", "已签发", "待出站"}
# 异常标记状态：带这些状态的分片/合并行一律不得算作齐套或完成对象。
BAD_MARK_STATUSES = {"缺口", "摘要不符", "尺寸越界", "已中止", "已过期", "失败"}
CLOSED_SESSION_STATUSES = {"已中止", "已过期"}
# 会话原始状态处于这些值时，门闩对账可把它同步为阻断/待合并标记。
WORKFLOW_SESSION_STATUSES = {"草稿", "进行中", "待核", "待合并"}

# 所有“读账 → 判定 → 写主行/回写附页”的临界区统一串行化。
# 单个全局可重入锁即可满足同进程多连接（含 ThreadPool 直调 handle）互斥，
# 且不随会话/压测数量增长，内存曲线保持平稳。
_WRITE_LOCK = threading.RLock()


class GateRejected(ValueError):
    """齐套门闩拒绝整单合并。"""

    def __init__(self, reasons: Any, verdict: dict[str, Any] | None = None, http_status: int = 400):
        if isinstance(reasons, (list, tuple)):
            self.reasons = [str(r) for r in reasons if str(r).strip()]
        else:
            self.reasons = [str(reasons)]
        self.verdict = verdict or {}
        self.http_status = http_status
        super().__init__("；".join(self.reasons))


@contextmanager
def write_lock() -> Iterator[threading.RLock]:
    """合并/落盘写临界区互斥锁（可重入，便于对账函数嵌套调用）。"""
    _WRITE_LOCK.acquire()
    try:
        yield _WRITE_LOCK
    finally:
        _WRITE_LOCK.release()


# --------------------------------------------------------------------------- #
# 基础读取与归一化
# --------------------------------------------------------------------------- #

def as_int(value: Any, default: int | None = None) -> int | None:
    try:
        if value is None or value == "":
            return default
        return int(float(value))
    except (TypeError, ValueError):
        return default


def norm_md5(value: Any) -> str:
    text = str(value or "").strip().lower()
    if len(text) == 32 and all(ch in "0123456789abcdef" for ch in text):
        return text
    return text


def _fetch_session(conn, session_no: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM shard_session WHERE session_no=?", (str(session_no),)
    ).fetchone()
    return dict(row) if row else None


def _fetch_parts(conn, session_no: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM shard_part WHERE session_no=? ORDER BY id", (str(session_no),)
    ).fetchall()
    return [dict(row) for row in rows]


def _fetch_chains(conn, session_no: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM etag_chain WHERE session_no=? ORDER BY id", (str(session_no),)
    ).fetchall()
    return [dict(row) for row in rows]


def _fetch_merges(conn, session: dict[str, Any], chains: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merges: list[dict[str, Any]] = []
    chain_nos = [str(c.get("chain_no") or "") for c in chains if c.get("chain_no")]
    if chain_nos:
        marks = ",".join("?" for _ in chain_nos)
        rows = conn.execute(
            f"SELECT * FROM merge_complete WHERE chain_no IN ({marks}) ORDER BY id", chain_nos
        ).fetchall()
        merges.extend(dict(r) for r in rows)
    pointer = str(session.get("merge_no") or "").strip()
    if pointer:
        row = conn.execute(
            "SELECT * FROM merge_complete WHERE merge_no=?", (pointer,)
        ).fetchone()
        if row:
            merges.append(dict(row))
    seen: set[int] = set()
    out: list[dict[str, Any]] = []
    for row in merges:
        if row["id"] in seen:
            continue
        seen.add(row["id"])
        out.append(row)
    return out


def resolve_session_no(payload: dict[str, Any], conn=None) -> str | None:
    """合并载荷 → 会话号：优先显式 session_no，其次经 chain_no 回溯链登记。"""
    sno = str((payload or {}).get("session_no") or "").strip()
    if sno:
        return sno
    chain_no = str((payload or {}).get("chain_no") or "").strip()
    if not chain_no:
        return None
    own = conn is None
    if own:
        conn = connect()
    try:
        row = conn.execute(
            "SELECT session_no FROM etag_chain WHERE chain_no=? ORDER BY id DESC LIMIT 1",
            (chain_no,),
        ).fetchone()
        return str(row["session_no"]) if row else None
    finally:
        if own:
            conn.close()


# --------------------------------------------------------------------------- #
# 权威判定
# --------------------------------------------------------------------------- #

def merge_matches_ledger(merge: dict[str, Any], verdict: dict[str, Any]) -> bool:
    """一条合并主行是否与分片明细账实吻合（齐套、字节和、组合 ETag）。"""
    if str(merge.get("status") or "") in BAD_MARK_STATUSES:
        return False
    if not verdict.get("structural_ok") or verdict.get("bad_status_parts"):
        return False
    ledger_bytes = float(verdict.get("ledger_bytes") or 0.0)
    try:
        merged_bytes = float(merge.get("merged_bytes") or 0.0)
    except (TypeError, ValueError):
        return False
    if abs(merged_bytes - ledger_bytes) > max(1e-6, ledger_bytes * 1e-6):
        return False
    ledger_etag = verdict.get("ledger_etag")
    merge_etag = str(merge.get("object_etag") or "").strip().lower()
    if ledger_etag and merge_etag:
        if merge_etag != ledger_etag:
            return False
    return True


def evaluate_session(session_no: str, conn=None) -> dict[str, Any]:
    """读取并裁决单个会话的现行结局（纯读，不写库）。"""
    own_conn = conn is None
    if own_conn:
        conn = connect()
    try:
        session = _fetch_session(conn, session_no)
        if session is None:
            return {
                "found": False,
                "session_no": str(session_no),
                "state": STATE_BLOCKED,
                "blocked": True,
                "can_merge": False,
                "merge_no": None,
                "reasons": [f"分片会话 {session_no} 不存在，合并请求整单退回"],
                "declared_parts": 0,
                "landed_count": 0,
                "verified_count": 0,
                "numbers": [],
                "missing_numbers": [],
                "extra_numbers": [],
                "duplicate_numbers": [],
                "parse_bad_numbers": [],
                "bad_status_parts": [],
                "ledger_bytes": 0.0,
                "ledger_etag": None,
                "session": None,
                "parts": [],
                "chains": [],
                "merges": [],
                "valid_merge": None,
                "shadow_merges": [],
            }

        parts = _fetch_parts(conn, session_no)
        chains = _fetch_chains(conn, session_no)
        merges = _fetch_merges(conn, session, chains)

        declared = as_int(session.get("declared_parts"), 0) or 0
        part_views: list[dict[str, Any]] = []
        numbers: list[int] = []
        parse_bad: list[Any] = []
        for part in parts:
            number = as_int(part.get("part_no"))
            byte_len = float(part.get("byte_len") or 0.0)
            status = str(part.get("status") or "")
            view = {
                "id": part.get("id"),
                "part_no": part.get("part_no"),
                "number": number,
                "byte_len": byte_len,
                "body_md5": str(part.get("body_md5") or ""),
                "md5_normalized": norm_md5(part.get("body_md5")),
                "status": status,
                "verified": status in GOOD_PART_STATUSES and number is not None and byte_len > 0,
                "bad_status": status in BAD_MARK_STATUSES,
                "note": part.get("note") or "",
            }
            part_views.append(view)
            if number is None or number < 1:
                parse_bad.append(part.get("part_no"))
            else:
                numbers.append(number)

        number_set = sorted(set(numbers))
        duplicates = sorted({n for n in numbers if numbers.count(n) > 1})
        number_set_set = set(number_set)
        declared_set = set(range(1, declared + 1)) if declared >= 1 else set()
        missing = sorted(declared_set - number_set_set)
        extra = sorted(n for n in number_set if declared >= 1 and n > declared)
        # 声明片数之外、按已见序号区间内部的断档也一并报出（双保险）。
        if number_set:
            internal_gaps = [
                n for n in range(min(number_set), max(number_set) + 1) if n not in number_set_set
            ]
        else:
            internal_gaps = []

        ordered_views = sorted(
            (pv for pv in part_views if pv["number"] is not None),
            key=lambda pv: pv["number"],
        )
        ledger_bytes = round(sum(float(pv["byte_len"]) for pv in ordered_views), 6)
        digests = [pv["md5_normalized"] for pv in ordered_views]
        ledger_etag = composite_etag(digests) if digests and all(len(d) == 32 for d in digests) else None

        verified_count = sum(1 for pv in part_views if pv["verified"])
        bad_status_parts = [
            {"part_no": pv["part_no"], "number": pv["number"], "status": pv["status"]}
            for pv in part_views
            if pv["bad_status"]
        ]

        structural_ok = (
            declared >= 1
            and not parse_bad
            and not duplicates
            and not missing
            and not extra
            and number_set == list(range(1, declared + 1))
        )
        fully_verified = structural_ok and verified_count >= declared and not bad_status_parts

        reasons: list[str] = []
        if str(session.get("status") or "") in CLOSED_SESSION_STATUSES:
            reasons.append(f"会话状态为「{session.get('status')}」，已关闭，拒绝合并放行")
        if declared < 1:
            reasons.append("声明片数必须为正整数")
        if parse_bad:
            reasons.append("分片序号无法读取：" + ",".join(str(x) for x in parse_bad))
        if duplicates:
            reasons.append("分片序号重复：第 " + "、".join(str(n) for n in duplicates) + " 片")
        if missing:
            reasons.append(
                f"声明总片数为 {declared}，已落盘序号 {number_set or '无'}，"
                f"缺少第 " + "、".join(str(n) for n in missing) + " 片（序号断档缺口）"
            )
        if extra:
            reasons.append("存在超出声明片数的序号：第 " + "、".join(str(n) for n in extra) + " 片")
        if not missing and internal_gaps and structural_ok is False and not duplicates:
            extra_gap = [n for n in internal_gaps if n not in missing]
            if extra_gap:
                reasons.append("分片序号存在断档：缺第 " + "、".join(str(n) for n in extra_gap) + " 片")
        for bp in bad_status_parts:
            label = f"第 {bp['number']} 片" if bp["number"] is not None else f"序号 {bp['part_no']}"
            reasons.append(f"{label}落盘状态为「{bp['status']}」，核对未通过，不计入齐套分片")
        if structural_ok and not bad_status_parts and verified_count < declared:
            reasons.append(
                f"已落盘 {len(number_set)} 片但核对通过仅 {verified_count}/{declared} 片，"
                "须全部核验无误后方可合并"
            )

        valid_merge = None
        shadow_merges: list[dict[str, Any]] = []
        for merge in merges:
            if merge_matches_ledger(merge, {
                "structural_ok": structural_ok,
                "bad_status_parts": bad_status_parts,
                "ledger_bytes": ledger_bytes,
                "ledger_etag": ledger_etag,
            }):
                if valid_merge is None:
                    valid_merge = merge
            else:
                shadow_merges.append(merge)

        session_status = str(session.get("status") or "")
        if session_status in CLOSED_SESSION_STATUSES:
            state = STATE_CLOSED
            blocked = True
            can_merge = False
        elif valid_merge is not None:
            state = STATE_MERGED
            blocked = False
            can_merge = False
        elif fully_verified:
            state = STATE_READY
            blocked = False
            can_merge = True
        else:
            state = STATE_BLOCKED
            blocked = True
            can_merge = False
            if not reasons:
                reasons.append("分片明细账未达到声明齐套条件，合并整单退回")

        current_merge_no = (valid_merge or {}).get("merge_no") or session.get("merge_no") or None
        return {
            "found": True,
            "session_no": str(session_no),
            "state": state,
            "blocked": blocked,
            "can_merge": can_merge,
            "reasons": reasons,
            "declared_parts": declared,
            "landed_count": len(part_views),
            "distinct_count": len(number_set),
            "verified_count": verified_count,
            "numbers": number_set,
            "missing_numbers": missing,
            "extra_numbers": extra,
            "duplicate_numbers": duplicates,
            "parse_bad_numbers": parse_bad,
            "bad_status_parts": bad_status_parts,
            "structural_ok": structural_ok,
            "fully_verified": fully_verified,
            "ledger_bytes": ledger_bytes,
            "ledger_etag": ledger_etag,
            "session": session,
            "parts": part_views,
            "chains": chains,
            "merges": merges,
            "valid_merge": valid_merge,
            "shadow_merges": shadow_merges,
            "merge_no": current_merge_no,
        }
    finally:
        if own_conn:
            conn.close()


# --------------------------------------------------------------------------- #
# 对账自愈：清理残留合并编号、隔离影子合并记录、同步会话现行态
# --------------------------------------------------------------------------- #

def _quarantine_merge(conn, merge: dict[str, Any], reason: str, actor: str) -> tuple[int, str, str]:
    """在对账连接内完成隔离 UPDATE；审计写入延迟到事务提交/连接关闭后，
    避免第二个连接在未提交写事务上抢写锁导致 database is locked。"""
    note = f"[门闩对账] 缺片/失配影子合并记录，不计入完成对象：{reason}"
    conn.execute(
        "UPDATE merge_complete SET status='缺口', "
        "note=CASE WHEN note IS NULL OR note='' THEN ? ELSE note || ' | ' || ? END, "
        "updated_at=? WHERE id=?",
        (note, note, now_iso(), merge["id"]),
    )
    return int(merge["id"]), note, actor or "gate"


def reconcile_session(session_no: str, *, actor: str = "gate", apply: bool = True) -> dict[str, Any]:
    """对单个会话执行跨页对账并自愈残留标记，返回最新裁决。"""
    with write_lock():
        conn = connect()
        audit_entries: list[tuple[int, str, str]] = []
        try:
            verdict = evaluate_session(session_no, conn=conn)
            if not verdict.get("found") or not apply:
                return verdict
            session = verdict["session"]
            ts = now_iso()
            sid = session["id"]

            # 1) 影子合并记录一律隔离为“缺口”，绝不计入完成对象。
            for merge in verdict["shadow_merges"]:
                if str(merge.get("status") or "") not in BAD_MARK_STATUSES:
                    audit_entries.append(
                        _quarantine_merge(conn, merge, "；".join(verdict["reasons"])[:180], actor)
                    )

            # 2) 附页合并编号只允许指向唯一有效合并主行；残留编号立即清理。
            valid = verdict["valid_merge"]
            if verdict["state"] == STATE_MERGED and valid is not None:
                if str(session.get("merge_no") or "") != str(valid["merge_no"]) or str(session.get("status") or "") != "已合并":
                    conn.execute(
                        "UPDATE shard_session SET merge_no=?, status='已合并', updated_at=? WHERE id=?",
                        (valid["merge_no"], ts, sid),
                    )
            elif verdict["state"] == STATE_BLOCKED:
                # 缺片拒收是唯一现行结局：无论残留的是提前写入的合并编号还是
                # 假绿状态（如手工置成「已合并」），都一律清回缺片标记，
                # 缺片阻断标记与已合并标记严禁并写。
                if session.get("merge_no"):
                    conn.execute(
                        "UPDATE shard_session SET merge_no=NULL, updated_at=? WHERE id=?", (ts, sid)
                    )
                if str(session.get("status") or "") != STATE_BLOCKED and \
                        str(session.get("status") or "") not in CLOSED_SESSION_STATUSES:
                    conn.execute(
                        "UPDATE shard_session SET status='缺口', updated_at=? WHERE id=?", (ts, sid)
                    )
            elif verdict["state"] == STATE_CLOSED:
                if session.get("merge_no"):
                    conn.execute(
                        "UPDATE shard_session SET merge_no=NULL, updated_at=? WHERE id=?", (ts, sid)
                    )
                # 保留「已中止/已过期」终态，不覆盖。
            elif verdict["state"] == STATE_READY:
                if session.get("merge_no"):
                    conn.execute(
                        "UPDATE shard_session SET merge_no=NULL, updated_at=? WHERE id=?", (ts, sid)
                    )
                # 齐套待合并是 READY 的唯一存储口径；残留的假绿/草稿状态统一归一。
                if str(session.get("status") or "") != "待合并":
                    conn.execute(
                        "UPDATE shard_session SET status='待合并', updated_at=? WHERE id=?", (ts, sid)
                    )
            conn.commit()
            result = evaluate_session(session_no, conn=conn)
        finally:
            conn.close()
        # 事务已落盘、连接已释放后再写审计，杜绝跨连接写锁互等。
        for merge_id, note, act in audit_entries:
            try:
                audit("merge_complete", merge_id, "reconcile_quarantine", note, act)
            except Exception:
                pass
        return result


def attachment(session_no: str, *, actor: str = "gate") -> dict[str, Any]:
    """分片会话附页数据：对账自愈后返回权威现行结局。"""
    ref = str(session_no or "").strip()
    if not ref:
        return {"found": False, "state": STATE_BLOCKED, "blocked": True,
                "can_merge": False, "reasons": ["缺少会话号引用"], "merge_no": None}
    return reconcile_session(ref, actor=actor)


def all_verdicts() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT session_no FROM shard_session ORDER BY id").fetchall()
        nos = [str(r["session_no"]) for r in rows]
    return [evaluate_session(no) for no in nos]


def block_items() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for verdict in all_verdicts():
        if verdict.get("blocked"):
            items.append({
                "kind": "缺片阻断",
                "ref": verdict["session_no"],
                "state": verdict["state"],
                "reason": "；".join(verdict["reasons"]) or "分片未齐套",
                "missing_numbers": verdict.get("missing_numbers", []),
                "declared_parts": verdict.get("declared_parts"),
                "verified_count": verdict.get("verified_count"),
            })
    return items


def overview() -> dict[str, Any]:
    """跨页计数总账：各页片数与合并数必须由此对齐。"""
    verdicts = all_verdicts()
    with connect() as conn:
        merge_total = int(conn.execute("SELECT COUNT(*) AS c FROM merge_complete").fetchone()["c"])
        part_total = int(conn.execute("SELECT COUNT(*) AS c FROM shard_part").fetchone()["c"])
        session_total = int(conn.execute("SELECT COUNT(*) AS c FROM shard_session").fetchone()["c"])
    state_counts = {STATE_BLOCKED: 0, STATE_READY: 0, STATE_MERGED: 0, STATE_CLOSED: 0}
    valid_merge_ids: set[int] = set()
    shadow_merge_count = 0
    for v in verdicts:
        state_counts[v["state"]] = state_counts.get(v["state"], 0) + 1
        if v.get("valid_merge"):
            valid_merge_ids.add(int(v["valid_merge"]["id"]))
        shadow_merge_count += len(v.get("shadow_merges") or [])
    # 无法回溯到任何会话的合并行也是影子/孤儿记录。
    linked_merge_ids: set[int] = set()
    for v in verdicts:
        for m in v.get("merges") or []:
            linked_merge_ids.add(int(m["id"]))
    orphan_merge_count = merge_total - len(linked_merge_ids)
    completed_objects = len(valid_merge_ids)
    consistent = (
        state_counts[STATE_MERGED] == completed_objects
        and shadow_merge_count + len(valid_merge_ids) + orphan_merge_count == merge_total
    )
    return {
        "session_total": session_total,
        "part_total": part_total,
        "merge_rows_total": merge_total,
        "completed_objects": completed_objects,
        "valid_merge_rows": len(valid_merge_ids),
        "shadow_merge_rows": shadow_merge_count,
        "orphan_merge_rows": orphan_merge_count,
        "state_counts": state_counts,
        "consistent": bool(consistent),
        "note": "合并主行必须与落盘分片明细账实吻合；缺片影子合并记录不计入完成对象。",
    }


def reconcile_sweep(*, actor: str = "boot-gate") -> dict[str, Any]:
    """启动/手动全量对账：逐会话自愈，返回总账。"""
    with connect() as conn:
        rows = conn.execute("SELECT session_no FROM shard_session ORDER BY id").fetchall()
        nos = [str(r["session_no"]) for r in rows]
    for no in nos:
        reconcile_session(no, actor=actor)
    return overview()


# --------------------------------------------------------------------------- #
# 写口门闩：合并队列（/api/completes）与落盘写口（/api/parts）
# --------------------------------------------------------------------------- #

def guard_merge_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """合并队列提交前的齐套校验。调用方须持有 write_lock。

    所有合并主行都必须能经 ``session_no`` 或 ``chain_no`` 回溯到分片会话并
    与落盘明细账对账；无法回溯的自由合并单一律整单退回，杜绝绕过门闩的影子行。
    """
    data = payload or {}
    sno = resolve_session_no(data)
    if not sno:
        raise GateRejected([
            "合并请求整单退回：缺少可回溯的 session_no，且 chain_no 未在 ETag 链登记，"
            "合并主行无法与分片明细账对账（缺片门闩）"
        ])
    verdict = evaluate_session(sno)
    if not verdict.get("found"):
        raise GateRejected([f"合并被整单退回：分片会话 {sno} 不存在"], verdict)
    if verdict["state"] in (STATE_BLOCKED, STATE_CLOSED):
        raise GateRejected(
            ["合并请求整单退回，未写入任何合并记录（缺片门闩）"] + verdict["reasons"],
            verdict,
        )
    status = str(data.get("status") or "")
    if status in BAD_MARK_STATUSES:
        raise GateRejected([f"合并记录状态「{status}」是异常阻断标记，不得与齐套合并并写"], verdict)

    merged_bytes = data.get("merged_bytes")
    if merged_bytes not in (None, ""):
        try:
            wanted_bytes = float(merged_bytes)
        except (TypeError, ValueError) as exc:
            raise GateRejected(["合并字节数无法读取"], verdict) from exc
        ledger_bytes = float(verdict["ledger_bytes"] or 0.0)
        if abs(wanted_bytes - ledger_bytes) > max(1e-6, ledger_bytes * 1e-6):
            raise GateRejected([
                f"合并字节 {wanted_bytes:g} 与分片明细账实体长度之和 {ledger_bytes:g} 严重失配"
                f"（差额 {wanted_bytes - ledger_bytes:g}），禁止强行拼接放行"
            ], verdict)

    etag = str(data.get("object_etag") or data.get("expect") or "").strip().lower()
    if etag and verdict.get("ledger_etag") and etag != verdict["ledger_etag"]:
        raise GateRejected([
            f"对象组合摘要 {etag} 与按明细账序号拼链实得 {verdict['ledger_etag']} 不符"
        ], verdict)

    # 已存在唯一有效合并主行时，重复提交不得再插一行（防并发覆盖/计数拧乱）。
    if verdict["state"] == STATE_MERGED and verdict.get("valid_merge"):
        existing = verdict["valid_merge"]
        incoming_no = str(data.get("merge_no") or "").strip()
        if incoming_no and incoming_no != str(existing.get("merge_no")):
            raise GateRejected([
                f"会话 {sno} 已存在有效合并主行 {existing.get('merge_no')}，"
                "同一现行结局不得重复提交合并"
            ], verdict)
    return {"session_no": sno, "verdict": verdict}


def bind_merge_to_session(session_no: str, merge_no: str, actor: str = "system") -> None:
    """合并主行落库后，把会话附页的合并编号与现行态原子绑定。调用方持锁。"""
    with connect() as conn:
        row = conn.execute("SELECT id FROM shard_session WHERE session_no=?", (session_no,)).fetchone()
        if not row:
            return
        conn.execute(
            "UPDATE shard_session SET merge_no=?, status='已合并', updated_at=? WHERE id=?",
            (str(merge_no), now_iso(), int(row["id"])),
        )
        conn.commit()
    audit("shard_session", int(row["id"]), "merge_bind", f"绑定合并编号 {merge_no}", actor)


def guard_part_write(payload: dict[str, Any]) -> dict[str, Any]:
    """落盘写口校验：会话必须存在、序号在声明范围内、同号实体不得冲突。

    返回 ``{"session_no", "part_no_norm", "existing"}``；
    若同会话同号同摘要实体已存在，``existing`` 为既有分片行（幂等回放）。
    调用方须持有 write_lock。
    """
    data = payload or {}
    sno = str(data.get("session_no") or "").strip()
    if not sno:
        raise ValueError("session_no不能为空")
    number = as_int(data.get("part_no"))
    if number is None:
        raise ValueError("分片序号无法读取")
    with connect() as conn:
        session = _fetch_session(conn, sno)
        if session is None:
            raise ValueError(f"分片会话 {sno} 不存在，分片不得挂接落盘")
        declared = as_int(session.get("declared_parts"), 0) or 0
        if declared >= 1 and not (1 <= number <= declared):
            raise ValueError(f"分片序号 {number} 超出声明片数 1..{declared}")
        byte_len = data.get("byte_len")
        try:
            length = float(byte_len)
        except (TypeError, ValueError) as exc:
            raise ValueError("落盘字节数须为数字") from exc
        if length <= 0:
            raise ValueError("落盘字节数必须为正")
        md5 = norm_md5(data.get("body_md5"))
        existing = conn.execute(
            "SELECT * FROM shard_part WHERE session_no=? AND part_no=? ORDER BY id DESC LIMIT 1",
            (sno, str(number)),
        ).fetchone()
        if existing is not None:
            old = dict(existing)
            same_len = abs(float(old.get("byte_len") or 0) - length) <= 1e-6
            same_md5 = not md5 or str(old.get("body_md5") or "").strip().lower() == md5
            if same_len and same_md5:
                return {"session_no": sno, "part_no_norm": str(number), "existing": old}
            raise ValueError(
                f"会话 {sno} 第 {number} 片已存在不同实体（原 {old.get('byte_len')}B/"
                f"{old.get('body_md5')}），禁止同号覆盖"
            )
    return {"session_no": sno, "part_no_norm": str(number), "existing": None}


def after_part_landed(session_no: str, *, actor: str = "parts-write") -> dict[str, Any]:
    """分片落盘后立即对账：齐套则两处同步转可合并，缺片则维持拒收标记。"""
    return reconcile_session(session_no, actor=actor)


# --------------------------------------------------------------------------- #
# 持久化合并提交口 /api/shard/commit（门闩 + 互斥 + 主行原子写入）
# --------------------------------------------------------------------------- #

def merge_trial_from_ledger(payload: dict[str, Any]) -> dict[str, Any]:
    """拼接写口试算：以落盘明细账为准做齐套校验并返回组合结果（不落库）。"""
    data = payload or {}
    sno = str(data.get("session_no") or "").strip() or resolve_session_no(data)
    if not sno:
        return {"status": "失败", "reason": "缺少 session_no，无法对照分片明细账"}
    with write_lock():
        verdict = evaluate_session(sno)
    if not verdict.get("found"):
        return {"status": "失败", "reason": f"分片会话 {sno} 不存在", "state": STATE_BLOCKED}
    if verdict["state"] in (STATE_BLOCKED, STATE_CLOSED):
        return {
            "status": "失败",
            "reason": "；".join(verdict["reasons"]),
            "state": verdict["state"],
            "reasons": verdict["reasons"],
            "session_no": sno,
        }
    digests = [pv["md5_normalized"] for pv in verdict["parts"] if pv["number"] is not None]
    ordered = sorted(
        (pv for pv in verdict["parts"] if pv["number"] is not None), key=lambda pv: pv["number"]
    )
    digests = [pv["md5_normalized"] for pv in ordered]
    etag = composite_etag(digests) if all(len(d) == 32 for d in digests) else verdict.get("ledger_etag")
    expected = str(data.get("expect") or data.get("object_etag") or "").strip().lower()
    if expected and etag and expected != etag:
        return {"status": "失败", "reason": f"ETag链与期望不符：期望{expected} 实得{etag}"}
    return {
        "status": "成功",
        "session_no": sno,
        "object_etag": etag,
        "composite_etag": etag,
        "merged_bytes": int(verdict["ledger_bytes"]) if float(verdict["ledger_bytes"]).is_integer() else verdict["ledger_bytes"],
        "part_count": verdict["declared_parts"],
        "state": verdict["state"],
        "can_merge": True,
    }


def commit_merge(payload: dict[str, Any], actor: str = "system") -> dict[str, Any]:
    """门闩放行后的持久化合并提交：互斥、原子、每会话唯一现行合并主行。"""
    data = payload or {}
    sno = str(data.get("session_no") or "").strip() or resolve_session_no(data)
    if not sno:
        raise GateRejected(["缺少 session_no，无法定位分片会话"])
    with write_lock():
        verdict = evaluate_session(sno)
        if not verdict.get("found"):
            raise GateRejected([f"分片会话 {sno} 不存在"], verdict)
        if verdict["state"] in (STATE_BLOCKED, STATE_CLOSED):
            raise GateRejected(
                ["合并提交被门闩整单退回，未留下任何合并记录"] + verdict["reasons"],
                verdict,
            )

        # 幂等：会话已有有效合并主行时，并发/重复提交收敛到同一主行；
        # 若调用方显式指定了另一个合并号/链号，则属于“同一现行结局重复并写”，整单拒绝。
        if verdict["state"] == STATE_MERGED and verdict.get("valid_merge"):
            existing = verdict["valid_merge"]
            incoming_no = str(data.get("merge_no") or "").strip()
            if incoming_no and incoming_no != str(existing.get("merge_no")):
                raise GateRejected([
                    f"会话 {sno} 已存在有效合并主行 {existing.get('merge_no')}，"
                    f"同一现行结局不得改用合并号 {incoming_no} 重复提交"
                ], verdict)
            incoming_chain = str(data.get("chain_no") or "").strip()
            if incoming_chain and incoming_chain != str(existing.get("chain_no")):
                raise GateRejected([
                    f"会话 {sno} 的有效合并已挂链 {existing.get('chain_no')}，"
                    f"不得改用链号 {incoming_chain} 重复合并"
                ], verdict)
            return {
                "status": "成功",
                "idempotent": True,
                "item": existing,
                "attachment": evaluate_session(sno),
            }

        ordered = sorted(
            (pv for pv in verdict["parts"] if pv["number"] is not None), key=lambda pv: pv["number"]
        )
        digests = [pv["md5_normalized"] for pv in ordered]
        if not all(len(d) == 32 for d in digests):
            raise GateRejected(["分片摘要缺失或长度不对，无法生成组合 ETag"], verdict)
        ledger_etag = composite_etag(digests)
        ledger_bytes = verdict["ledger_bytes"]

        supplied_etag = str(data.get("object_etag") or data.get("expect") or "").strip().lower()
        if supplied_etag and supplied_etag != ledger_etag:
            raise GateRejected([f"对象摘要 {supplied_etag} 与明细账拼链实得 {ledger_etag} 不符"], verdict)
        supplied_bytes = data.get("merged_bytes")
        if supplied_bytes not in (None, ""):
            try:
                if abs(float(supplied_bytes) - float(ledger_bytes)) > 1e-6:
                    raise GateRejected([
                        f"合并字节 {supplied_bytes} 与分片实体长度之和 {ledger_bytes:g} 失配"
                    ], verdict)
            except GateRejected:
                raise
            except (TypeError, ValueError) as exc:
                raise GateRejected(["合并字节数无法读取"], verdict) from exc

        merge_no = str(data.get("merge_no") or f"MRG-{sno}").strip()
        chain_no = str(data.get("chain_no") or f"ET-{sno}").strip()
        merge_status = str(data.get("status") or "已合并")
        if merge_status in BAD_MARK_STATUSES:
            raise GateRejected([f"合并状态「{merge_status}」为异常标记，不得写入合并主行"], verdict)
        note = str(data.get("note") or f"门闩齐套放行：{verdict['verified_count']}/{verdict['declared_parts']} 片核对通过")
        ts = now_iso()

        conn = connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            dup_merge = conn.execute(
                "SELECT * FROM merge_complete WHERE merge_no=?", (merge_no,)
            ).fetchone()
            if dup_merge is not None:
                row = dict(dup_merge)
                conn.rollback()
                if str(row.get("chain_no")) in {c["chain_no"] for c in verdict["chains"]} or \
                        str((verdict.get("session") or {}).get("merge_no") or "") == merge_no:
                    return {
                        "status": "成功", "idempotent": True, "item": row,
                        "attachment": evaluate_session(sno, conn=conn),
                    }
                raise GateRejected([f"合并号 {merge_no} 已被其他对象占用"], verdict)

            chain = conn.execute(
                "SELECT * FROM etag_chain WHERE chain_no=?", (chain_no,)
            ).fetchone()
            if chain is None:
                conn.execute(
                    "INSERT INTO etag_chain(chain_no, session_no, part_count, composite_etag, "
                    "status, note, actor, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (chain_no, sno, float(verdict["declared_parts"]), ledger_etag, "已核对",
                     "门闩按落盘明细账生成组合链", actor or "system", ts, ts),
                )
            else:
                chain_row = dict(chain)
                if str(chain_row.get("session_no")) != sno:
                    conn.rollback()
                    raise GateRejected([f"链号 {chain_no} 已属于其他会话，禁止串链合并"], verdict)
                conn.execute(
                    "UPDATE etag_chain SET part_count=?, composite_etag=?, status='已核对', updated_at=? WHERE id=?",
                    (float(verdict["declared_parts"]), ledger_etag, ts, int(chain_row["id"])),
                )

            cur = conn.execute(
                "INSERT INTO merge_complete(merge_no, chain_no, object_etag, merged_bytes, "
                "status, note, actor, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (merge_no, chain_no, ledger_etag, float(ledger_bytes), merge_status, note,
                 actor or "system", ts, ts),
            )
            merge_id = int(cur.lastrowid)
            conn.execute(
                "UPDATE shard_session SET merge_no=?, status='已合并', updated_at=? WHERE session_no=?",
                (merge_no, ts, sno),
            )
            conn.commit()
            row = dict(conn.execute("SELECT * FROM merge_complete WHERE id=?", (merge_id,)).fetchone())
            final_verdict = evaluate_session(sno, conn=conn)
        except GateRejected:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            if "UNIQUE constraint failed" in str(exc):
                raise GateRejected([f"并发合并冲突，合并号/明细账唯一约束拦截：{exc}"], verdict) from exc
            raise
        finally:
            conn.close()

    audit("merge_complete", row["id"], "gate_commit",
          f"齐套放行合并 {merge_no} bytes={ledger_bytes:g} etag={ledger_etag}", actor or "system")
    return {
        "status": "成功",
        "idempotent": False,
        "item": row,
        "attachment": final_verdict,
    }
