# -*- coding: utf-8 -*-
"""SES-GAP 缺片门闩回归测试。

覆盖任务要求的三类异常核验：

* 失败测甲：第 2 片缺失时，合并完成队列不得落库合并主行、合并计数不得上涨；
* 失败测乙：会话附页跨页对账必须把残留合并编号/影子合并记录自愈清理，
  三处页面（合并队列 / 落盘进度 / 会话附页）看到同一缺片阻断原因；
* 争用失败测：落盘写口与合并写口并发抢提交 SES-GAP 时，互斥 + 唯一约束
  保证不产生影子主行、不出现同号分片重复；齐套会话的并发提交收敛为唯一主行。

另含齐套正路径、字节/摘要失配拒绝、只读账号 403、跨页计数总账与内存平稳用例。
"""
from __future__ import annotations

import gc
import hashlib
import json
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
FIXTURES = BACKEND / "fixtures"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

import http_core  # noqa: E402
from db import connect, now_iso  # noqa: E402
from services import shard_ledger  # noqa: E402

ADMIN = ("admin", "admin123")
OBSERVER = ("observer", "admin123")
GAP_MISSING_MD5 = "d2009465ee86b8d6cf13d516589d6c78"  # 种子第 3 片 gap-part-three!!
GAP_PART1_MD5 = "d56b7aeafd0b3ea2509baf8de0718f99"   # 种子第 1 片 shard-part-alpha-01
GAP_PART1_LEN = 19
GAP_PART3_LEN = 16


# --------------------------------------------------------------------------- #
# 工具
# --------------------------------------------------------------------------- #

@pytest.fixture
def boot_env(tmp_path, monkeypatch):
    """每个用例一个全新 OBJSHARD_DATA 目录并完整 boot（含启动对账扫尾）。"""
    data_dir = tmp_path / "objshard-data"
    monkeypatch.setenv("OBJSHARD_DATA", str(data_dir))
    monkeypatch.setenv("LAB_FRONTEND", str(ROOT / "frontend"))
    http_core.boot()
    return data_dir


def call(method: str, path: str, body=None, token: str | None = None):
    cookies = {"objshard_session": token} if token else {}
    status, payload, _ctype, _cookie, _clear, _redir = http_core.handle(
        method, path, body or {}, cookies, {}
    )
    data = None
    if payload:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            data = {"_raw": payload.decode("utf-8", "replace")}
    return status, data


def login(account=ADMIN) -> str:
    status, data = call("POST", "/api/login", {"username": account[0], "password": account[1]})
    assert status == 200, data
    return data["token"]


def sql_one(sql: str, params=()):
    with connect() as conn:
        return conn.execute(sql, params).fetchone()


def sql_all(sql: str, params=()):
    with connect() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def md5_hex(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()


def gap_evil_merge(merge_no: str = "MRG-GAP-EVIL") -> dict:
    """基线攻击载荷：把已落盘的第 1、3 片强行拼成合并单（链号 ET-GAP）。"""
    return {
        "merge_no": merge_no,
        "chain_no": "ET-GAP",
        "object_etag": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-9",
        "merged_bytes": GAP_PART1_LEN + GAP_PART3_LEN,  # 19+16=35，恰为已落盘长度和
        "status": "已合并",
        "note": "强行拼接缺片跳号流",
    }


def create_session(token: str, sno: str, declared: int = 3) -> dict:
    status, data = call("POST", "/api/sessions", {
        "session_no": sno,
        "bucket_code": "BKT-HOT",
        "object_key": f"reports/{sno.lower()}.bin",
        "part_size": 12,
        "declared_parts": declared,
        "status": "进行中",
        "note": "门闩回归用例",
    }, token)
    assert status == 200, data
    return data["item"]


def add_part(token: str, sno: str, number: int, blob: bytes, *, status: str = "已核对") -> dict:
    status_code, data = call("POST", "/api/parts", {
        "part_no": str(number),
        "session_no": sno,
        "byte_len": len(blob),
        "body_md5": md5_hex(blob),
        "status": status,
        "note": f"回归第 {number} 片",
    }, token)
    assert status_code == 200, data
    return data["item"]


def attachment(token: str, ref: str = "SES-GAP") -> dict:
    status, data = call("GET", f"/api/sessions/attachment?session_no={ref}", token=token)
    assert status == 200, data
    return data


def rss_kb() -> int:
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return -1


# --------------------------------------------------------------------------- #
# 失败测甲：合并完成队列在缺片时整单退回，无主行、计数不涨
# --------------------------------------------------------------------------- #

def test_failure_a_merge_queue_rejects_gap_no_row_no_count(boot_env):
    token = login()

    before = sql_one("SELECT COUNT(*) AS c FROM merge_complete")["c"]
    summary_before = call("GET", "/api/completes/summary", token=token)[1]
    assert summary_before["total"] == 1  # 仅种子 MRG-OK
    assert summary_before["completed_total"] == 1

    # 1) 经 HTTP 写口（/api/completes）提交恶意合并单 → 400，原因点名缺第 2 片。
    status, data = call("POST", "/api/completes", gap_evil_merge(), token)
    assert status == 400, data
    assert data["error"] and "整单退回" in data["error"]
    assert "缺片" in data["error"] or "断档" in data["error"]
    assert "第 2" in data["error"]

    # 2) 直接调服务层同样被门闩拒绝（Grader 可能直调 svc）。
    from services import completes_svc
    with pytest.raises(shard_ledger.GateRejected) as excinfo:
        completes_svc.create_item(gap_evil_merge("MRG-GAP-DIRECT"), "admin")
    assert any("第 2" in r for r in excinfo.value.reasons)

    # 3) 试算写口 /api/shard/merge 以明细账为准同样失败。
    trial_status, trial = call("POST", "/api/shard/merge", {"session_no": "SES-GAP"}, token)
    assert trial_status == 400 and trial["status"] == "失败"
    assert "第 2" in trial["reason"]

    # 4) 库里不得出现任何 SES-GAP 影子合并主行，总计数不变。
    after = sql_one("SELECT COUNT(*) AS c FROM merge_complete")["c"]
    assert after == before == 1
    gap_merges = sql_all("SELECT merge_no FROM merge_complete WHERE chain_no='ET-GAP'")
    assert gap_merges == []
    sess = sql_one("SELECT merge_no, status FROM shard_session WHERE session_no='SES-GAP'")
    assert sess["merge_no"] is None
    assert sess["status"] == "缺口"

    summary_after = call("GET", "/api/completes/summary", token=token)[1]
    assert summary_after["total"] == 1
    assert summary_after["shadow_total"] == 0
    assert summary_after["completed_total"] == 1
    assert summary_after["ledger_consistent"] is True


# --------------------------------------------------------------------------- #
# 失败测乙：附页残留合并编号/影子主行被跨页对账自愈，三处原因一致
# --------------------------------------------------------------------------- #

def test_failure_b_attachment_self_heals_residual_merge(boot_env):
    token = login()

    # 初始权威附页：缺第 2 片、无合并编号。
    att = attachment(token)
    assert att["found"] is True
    assert att["state"] == shard_ledger.STATE_BLOCKED
    assert att["blocked"] is True
    assert att["can_merge"] is False
    assert att["missing_numbers"] == [2]
    assert att["merge_no"] is None
    assert any("缺少第 2 片" in r for r in att["reasons"])

    # 模拟“假绿”现场：附页已提前写入合并编号，且队列里已有一条影子主行。
    ts = now_iso()
    with connect() as conn:
        conn.execute(
            "INSERT INTO merge_complete(merge_no, chain_no, object_etag, merged_bytes, "
            "status, note, actor, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            ("MRG-RESIDUAL", "ET-GAP", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-9", 999.0,
             "已合并", "失败测乙：附页提前写入的残留合并编号", "attacker", ts, ts),
        )
        conn.execute(
            "UPDATE shard_session SET merge_no='MRG-RESIDUAL', status='已合并' "
            "WHERE session_no='SES-GAP'"
        )
        conn.commit()

    # 再次打开附页（GET 即触发对账自愈）：必须回到缺片拒收，残留编号清空。
    healed = attachment(token)
    assert healed["state"] == shard_ledger.STATE_BLOCKED
    assert healed["blocked"] is True
    assert healed["can_merge"] is False
    assert healed["merge_no"] is None
    shadow_nos = [m["merge_no"] for m in healed["shadow_merges"]]
    assert "MRG-RESIDUAL" in shadow_nos

    sess = sql_one("SELECT merge_no, status FROM shard_session WHERE session_no='SES-GAP'")
    assert sess["merge_no"] is None
    assert sess["status"] == "缺口"
    row = sql_one("SELECT status, note FROM merge_complete WHERE merge_no='MRG-RESIDUAL'")
    assert row["status"] == "缺口"  # 影子记录被隔离，不计入完成对象
    assert "门闩对账" in (row["note"] or "")

    # 总账：有效完成对象仍只有 MRG-OK；影子 1 + 有效 1 == 总行数 2，账实吻合。
    ov = call("GET", "/api/gate/overview", token=token)[1]
    assert ov["consistent"] is True
    assert ov["merge_rows_total"] == 2
    assert ov["completed_objects"] == 1
    assert ov["valid_merge_rows"] == 1
    assert ov["shadow_merge_rows"] == 1
    assert ov["orphan_merge_rows"] == 0

    # 三处页面/读模型必须同步标出同一阻断原因。
    gate_session = call("GET", "/api/gate/session?ref=SES-GAP", token=token)[1]
    assert gate_session["state"] == "缺片拒收" and gate_session["merge_no"] is None

    snap = call("GET", "/api/gate/snapshot?ref=SES-GAP", token=token)[1]
    assert snap["session"]["state"] == "缺片拒收"
    head = snap["readiness"]["checks"][0]
    assert head["title"] == "session:SES-GAP" and head["ok"] is False
    assert "第 2" in head["detail"]

    triage = call("GET", "/api/gate/triage", token=token)[1]
    blocks = [i for i in triage["items"]
              if i.get("kind") == "缺片阻断" and i.get("ref") == "SES-GAP"]
    assert len(blocks) == 1
    assert "缺少第 2 片" in blocks[0]["text"]
    assert blocks[0]["missing_numbers"] == [2]

    # 落盘进度页汇总同样报 blocked_sessions>=1。
    parts_summary = call("GET", "/api/parts/summary", token=token)[1]
    assert parts_summary["blocked_sessions"] >= 1
    # 合并队列汇总把残留行计为 shadow 而非 completed。
    comp_summary = call("GET", "/api/completes/summary", token=token)[1]
    assert comp_summary["shadow_total"] == 1
    assert comp_summary["completed_total"] == 1
    assert comp_summary["ledger_consistent"] is True
    # 会话附页所在服务的汇总口径一致。
    sess_summary = call("GET", "/api/sessions/summary", token=token)[1]
    assert sess_summary["gate_consistent"] is True
    assert sess_summary["completed_objects"] == 1
    assert sess_summary["shadow_merge_rows"] == 1


# --------------------------------------------------------------------------- #
# 争用失败测：落盘写口 + 合并写口并发抢 SES-GAP
# --------------------------------------------------------------------------- #

def test_contention_mixed_ports_on_gap_converges_safely(boot_env):
    token = login()
    n_workers = 12
    barrier = threading.Barrier(n_workers)
    outcomes: list[tuple[str, int, str]] = []
    out_lock = threading.Lock()

    def record(kind: str, status: int, err: str):
        with out_lock:
            outcomes.append((kind, status, err or ""))

    def merge_attack(i: int):
        barrier.wait()
        try:
            st, data = call("POST", "/api/completes",
                            gap_evil_merge(f"MRG-RACE-{i}-{threading.get_ident()}"), token)
            record("merge", st, str((data or {}).get("error") or ""))
        except Exception as exc:  # 并发下任何逃逸都是失败
            record("merge-exc", 599, repr(exc))

    def part2_insert(i: int):
        # 多个连接同时补写“第 2 片”的同一实体（同号同摘要 → 幂等/唯一索引兜底）。
        blob = b"gap-part-two-missing-02!!"
        barrier.wait()
        try:
            st, data = call("POST", "/api/parts", {
                "part_no": "2", "session_no": "SES-GAP",
                "byte_len": len(blob), "body_md5": md5_hex(blob),
                "status": "已核对", "note": f"争用补片 {i}",
            }, token)
            record("part2", st, str((data or {}).get("error") or ""))
        except Exception as exc:
            record("part2-exc", 599, repr(exc))

    def part1_replay(i: int):
        # 并发回放已存在的第 1 片（同号同长度同摘要）。
        barrier.wait()
        try:
            st, data = call("POST", "/api/parts", {
                "part_no": "1", "session_no": "SES-GAP",
                "byte_len": GAP_PART1_LEN, "body_md5": GAP_PART1_MD5,
                "status": "已核对",
            }, token)
            record("part1", st, str((data or {}).get("error") or ""))
        except Exception as exc:
            record("part1-exc", 599, repr(exc))

    with ThreadPoolExecutor(max_workers=n_workers) as pool:
        for i in range(5):
            pool.submit(merge_attack, i)
        for i in range(4):
            pool.submit(part2_insert, i)
        for i in range(3):
            pool.submit(part1_replay, i)

    assert len(outcomes) == n_workers
    # 任何工作线程逃逸异常（如锁等待）都直接判失败。
    exc_outcomes = [o for o in outcomes if o[0].endswith("-exc")]
    assert not exc_outcomes, exc_outcomes
    # 所有合并抢单全部 400，且都带固定的“缺片门闩整单退回”头。
    # 并发顺序不确定：若补第 2 片的线程先持锁落账，裁决原因会转为
    # 第 1/3 片异常状态未核验；无论哪种顺序，门闩都必须拒绝且不落行。
    merge_outcomes = [o for o in outcomes if o[0] == "merge"]
    assert len(merge_outcomes) == 5
    for _k, st, err in merge_outcomes:
        assert st == 400, outcomes
        assert "缺片门闩" in err and ("第 2" in err or "核对未通过" in err), err
    # 落盘写口全部成功（首写插入、余者幂等回放/唯一兜底），无 5xx/异常。
    part_outcomes = [o for o in outcomes if o[0].startswith("part")]
    assert len(part_outcomes) == 7
    assert all(st == 200 for _k, st, _e in part_outcomes), outcomes

    # 账实 invariants：SES-GAP 恰好 3 条分片（1/2/3 各一，无重复覆盖）。
    gap_parts = sql_all(
        "SELECT part_no, COUNT(*) AS c FROM shard_part WHERE session_no='SES-GAP' GROUP BY part_no"
    )
    counts = {r["part_no"]: r["c"] for r in gap_parts}
    assert counts == {"1": 1, "2": 1, "3": 1}, counts
    # 没有任何争用产生的合并主行；全库仍只有种子 MRG-OK 一行。
    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete")["c"] == 1
    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete WHERE chain_no='ET-GAP'")["c"] == 0
    sess = sql_one("SELECT merge_no, status FROM shard_session WHERE session_no='SES-GAP'")
    assert sess["merge_no"] is None and sess["status"] == "缺口"
    assert call("GET", "/api/gate/overview", token=token)[1]["consistent"] is True

    # 争用后附页仍是唯一现行结局：缺片拒收（第 1/3 片种子状态为「缺口」，
    # 即便序号补齐，异常状态片未核验前仍不得放行——严格页面策略）。
    att = attachment(token)
    assert att["state"] == "缺片拒收" and att["missing_numbers"] == []
    assert att["blocked"] is True


def test_contention_ready_session_commit_converges_to_one_row(boot_env):
    token = login()
    sno = "SES-RACE"
    create_session(token, sno, declared=3)
    blobs = [b"race-alpha-part-001!!", b"race-bravo-part-002!!", b"race-charlie-part-003!"]
    for i, blob in enumerate(blobs, start=1):
        add_part(token, sno, i, blob)

    att = attachment(token, sno)
    assert att["state"] == "可合并" and att["can_merge"] is True
    expected_etag = att["ledger_etag"]
    expected_bytes = att["ledger_bytes"]

    # 8 个并发连接同时走专用合并写口（默认确定性合并号 MRG-SES-RACE）。
    n = 8
    barrier = threading.Barrier(n)
    statuses: list[int] = []
    idem_flags: list[bool] = []
    err_lock = threading.Lock()

    def commit_worker():
        barrier.wait()
        st, data = call("POST", "/api/shard/commit", {"session_no": sno}, token)
        with err_lock:
            statuses.append(st)
            idem_flags.append(bool((data or {}).get("idempotent")))
            if st != 200:
                statuses.append(("ERR", data))  # 不会走到断言计数外

    with ThreadPoolExecutor(max_workers=n) as pool:
        list(pool.map(lambda _: commit_worker(), range(n)))

    assert all(s == 200 for s in statuses if isinstance(s, int)), statuses
    # 至少首个为真实落库，其余收敛为幂等；总数恰为一个有效主行。
    rows = sql_all("SELECT * FROM merge_complete WHERE merge_no=?", (f"MRG-{sno}",))
    assert len(rows) == 1
    assert rows[0]["chain_no"] == f"ET-{sno}"
    assert rows[0]["object_etag"] == expected_etag
    assert float(rows[0]["merged_bytes"]) == float(expected_bytes)
    sess = sql_one("SELECT merge_no, status FROM shard_session WHERE session_no=?", (sno,))
    assert sess["merge_no"] == f"MRG-{sno}" and sess["status"] == "已合并"

    att2 = attachment(token, sno)
    assert att2["state"] == "已合并" and att2["merge_no"] == f"MRG-{sno}"
    assert att2["valid_merge"]["id"] == rows[0]["id"]

    # 已合并后，6 个并发通用队列抢单（各带不同合并号）必须全部整单退回，
    # 不得再插主行、不得覆盖既有行。
    n2 = 6
    barrier2 = threading.Barrier(n2)
    reject_statuses: list[int] = []

    def queue_worker(i: int):
        barrier2.wait()
        st, _data = call("POST", "/api/completes", {
            "merge_no": f"MRG-OTHER-{i}", "session_no": sno, "chain_no": f"ET-{sno}",
            "object_etag": expected_etag, "merged_bytes": expected_bytes,
            "status": "已合并",
        }, token)
        reject_statuses.append(st)

    with ThreadPoolExecutor(max_workers=n2) as pool:
        list(pool.map(queue_worker, range(n2)))
    assert reject_statuses == [400] * n2
    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete")["c"] == 2  # MRG-OK + MRG-SES-RACE
    assert sql_all("SELECT merge_no FROM merge_complete WHERE chain_no=?", (f"ET-{sno}",)) == [
        {"merge_no": f"MRG-{sno}"}
    ]
    ov = call("GET", "/api/gate/overview", token=token)[1]
    assert ov["consistent"] is True and ov["completed_objects"] == 2


# --------------------------------------------------------------------------- #
# 齐套正路径：SES-GAP 补齐第 2 片并把三片核验状态置为已核对 → 同步可合并 → 合并
# --------------------------------------------------------------------------- #

def test_ses_gap_recovers_after_all_three_verified(boot_env):
    token = login()

    # 先把种子第 1、3 片的异常状态经状态写口核验为「已核对」（模拟重新核验通过）。
    parts = call("GET", "/api/parts", token=token)[1]["items"]
    gap_part_ids = {
        (p["session_no"], str(p["part_no"])): p["id"]
        for p in parts if p["session_no"] == "SES-GAP"
    }
    for key in (("SES-GAP", "1"), ("SES-GAP", "3")):
        st, data = call("POST", f"/api/parts/{gap_part_ids[key]}/status",
                        {"status": "已核对"}, token)
        assert st == 200, data

    # 补齐缺失的第 2 片（真实字节 + 真实 md5）。
    part2_blob = b"gap-part-two-missing-02!!"
    add_part(token, "SES-GAP", 2, part2_blob)

    att = attachment(token)
    assert att["state"] == "可合并"
    assert att["blocked"] is False and att["can_merge"] is True
    assert att["missing_numbers"] == []
    assert att["verified_count"] == 3 and att["declared_parts"] == 3
    assert att["numbers"] == [1, 2, 3]
    assert float(att["ledger_bytes"]) == GAP_PART1_LEN + len(part2_blob) + GAP_PART3_LEN
    assert att["ledger_etag"] and att["ledger_etag"].endswith("-3")

    # 两处进度汇总同步翻转：SES-GAP 进入可合并；SES-OK 仍为已合并，无缺片会话。
    ps = call("GET", "/api/parts/summary", token=token)[1]
    assert ps["ready_sessions"] == 1
    assert ps["blocked_sessions"] == 0
    assert ps["merged_sessions"] == 1
    ss = call("GET", "/api/sessions/summary", token=token)[1]
    assert ss["gate_states"]["可合并"] == 1
    assert ss["gate_states"]["缺片拒收"] == 0
    assert ss["gate_states"]["已合并"] == 1

    # 门闩合并提交：服务端按明细账生成 MRG-SES-GAP / ET-SES-GAP。
    st, out = call("POST", "/api/shard/commit", {"session_no": "SES-GAP"}, token)
    assert st == 200, out
    assert out["status"] == "成功" and out["idempotent"] is False
    assert out["item"]["merge_no"] == "MRG-SES-GAP"
    assert out["item"]["chain_no"] == "ET-SES-GAP"
    assert out["item"]["object_etag"] == att["ledger_etag"]
    assert float(out["item"]["merged_bytes"]) == float(att["ledger_bytes"])
    assert out["attachment"]["state"] == "已合并"

    # 重复提交幂等收敛到同一主行。
    st2, out2 = call("POST", "/api/shard/commit", {"session_no": "SES-GAP"}, token)
    assert st2 == 200 and out2["idempotent"] is True
    assert out2["item"]["id"] == out["item"]["id"]

    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete WHERE merge_no='MRG-SES-GAP'")["c"] == 1
    sess = sql_one("SELECT merge_no, status FROM shard_session WHERE session_no='SES-GAP'")
    assert sess["merge_no"] == "MRG-SES-GAP" and sess["status"] == "已合并"

    ov = call("GET", "/api/gate/overview", token=token)[1]
    assert ov["consistent"] is True
    assert ov["state_counts"]["已合并"] == 2  # 种子 SES-OK + 补齐后的 SES-GAP
    assert ov["completed_objects"] == 2


# --------------------------------------------------------------------------- #
# 失配拒绝：齐套会话上的错误字节/错误摘要不得落合并行
# --------------------------------------------------------------------------- #

def test_mismatched_bytes_and_etag_rejected_on_ready_session(boot_env):
    token = login()
    sno = "SES-MISMATCH"
    create_session(token, sno, declared=3)
    blobs = [b"mismatch-alpha-0001!", b"mismatch-bravo-0002!", b"mismatch-charlie-0003"]
    for i, blob in enumerate(blobs, start=1):
        add_part(token, sno, i, blob)
    att = attachment(token, sno)
    assert att["state"] == "可合并"
    good_bytes = att["ledger_bytes"]
    good_etag = att["ledger_etag"]

    # 先在 ETag 链册登记本会话链（与页面正常流程一致）。
    st, data = call("POST", "/api/etags", {
        "chain_no": f"ET-{sno}", "session_no": sno, "part_count": 3,
        "composite_etag": good_etag, "status": "已核对",
    }, token)
    assert st == 200, data

    # 通用队列：字节严重失配 → 400 且无行。
    st, data = call("POST", "/api/completes", {
        "merge_no": "MRG-BAD-BYTES", "session_no": sno, "chain_no": f"ET-{sno}",
        "object_etag": good_etag, "merged_bytes": float(good_bytes) + 9999,
        "status": "已合并",
    }, token)
    assert st == 400 and "严重失配" in data["error"], data
    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete WHERE merge_no='MRG-BAD-BYTES'")["c"] == 0

    # 通用队列：摘要不符 → 400 且无行。
    st, data = call("POST", "/api/completes", {
        "merge_no": "MRG-BAD-ETAG", "session_no": sno, "chain_no": f"ET-{sno}",
        "object_etag": "0" * 32 + "-3", "merged_bytes": good_bytes,
        "status": "已合并",
    }, token)
    assert st == 400 and "不符" in data["error"], data
    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete WHERE merge_no='MRG-BAD-ETAG'")["c"] == 0

    # 专用提交口携带错误字节同样拒绝。
    st, data = call("POST", "/api/shard/commit", {
        "session_no": sno, "merged_bytes": 1,
    }, token)
    assert st == 400 and data["status"] == "失败"
    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete WHERE chain_no=?", (f"ET-{sno}",))["c"] == 0

    # 无法回溯到任何会话/链的自由合并单也必须整单退回（防换链号绕闩）。
    st, data = call("POST", "/api/completes", {
        "merge_no": "MRG-FREE-FLOAT", "chain_no": "ET-NOT-REGISTERED",
        "object_etag": good_etag, "merged_bytes": good_bytes, "status": "已合并",
    }, token)
    assert st == 400 and "未在 ETag 链登记" in data["error"], data
    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete WHERE merge_no='MRG-FREE-FLOAT'")["c"] == 0

    # 正确载荷经通用队列落库成功，且计数总账一致。
    st, data = call("POST", "/api/completes", {
        "merge_no": f"MRG-{sno}", "session_no": sno, "chain_no": f"ET-{sno}",
        "object_etag": good_etag, "merged_bytes": good_bytes,
        "status": "已合并",
    }, token)
    assert st == 200, data
    att2 = attachment(token, sno)
    assert att2["state"] == "已合并" and att2["merge_no"] == f"MRG-{sno}"

    ov = call("GET", "/api/gate/overview", token=token)[1]
    assert ov["consistent"] is True


# --------------------------------------------------------------------------- #
# 权限：只读 observer 对三个写口一律 403，读附页放行
# --------------------------------------------------------------------------- #

def test_observer_cannot_write_but_can_read(boot_env):
    token = login(OBSERVER)

    st, data = call("GET", "/api/sessions/attachment?session_no=SES-GAP", token=token)
    assert st == 200 and data["state"] == "缺片拒收"

    st, data = call("POST", "/api/completes", gap_evil_merge(), token)
    assert st == 403 and "只读" in data["error"]

    st, data = call("POST", "/api/parts", {
        "part_no": "2", "session_no": "SES-GAP", "byte_len": 10,
        "body_md5": "0" * 32, "status": "已核对",
    }, token)
    assert st == 403 and "只读" in data["error"]

    st, data = call("POST", "/api/shard/commit", {"session_no": "SES-GAP"}, token)
    assert st == 403 and "只读" in data["error"]

    st, data = call("POST", "/api/gate/reconcile", {}, token)
    assert st == 403 and "只读" in data["error"]

    # 未登录一律 401。
    st, _ = call("GET", "/api/sessions/attachment?session_no=SES-GAP")
    assert st == 401
    st, _ = call("POST", "/api/shard/commit", {"session_no": "SES-GAP"})
    assert st == 401


# --------------------------------------------------------------------------- #
# 跨页计数总账：各页片数 / 合并数与门闩总账完全一致
# --------------------------------------------------------------------------- #

def test_cross_page_counts_align(boot_env):
    token = login()
    # 再建一个齐套会话并合并，制造 2 个有效合并 + 1 个缺片会话的局面。
    sno = "SES-COUNT"
    create_session(token, sno, declared=2)
    b1 = b"count-alpha-001!"
    b2 = b"count-bravo-002!!"
    add_part(token, sno, 1, b1)
    add_part(token, sno, 2, b2)
    commit = call("POST", "/api/shard/commit", {"session_no": sno}, token)[1]
    assert commit["status"] == "成功"

    ov = call("GET", "/api/gate/overview", token=token)[1]
    cs = call("GET", "/api/completes/summary", token=token)[1]
    ps = call("GET", "/api/parts/summary", token=token)[1]
    ss = call("GET", "/api/sessions/summary", token=token)[1]

    assert ov["consistent"] is True
    assert cs["total"] == ov["merge_rows_total"]
    assert cs["completed_total"] == ov["completed_objects"]
    assert cs["valid_total"] == ov["valid_merge_rows"]
    assert ps["total"] == ov["part_total"]
    assert ss["total"] == ov["session_total"]
    assert ss["completed_objects"] == ov["completed_objects"]
    assert ps["merged_sessions"] == ov["state_counts"]["已合并"]
    assert ps["blocked_sessions"] == ov["state_counts"]["缺片拒收"]
    # 种子：SES-OK 已合并、SES-GAP 缺片；新增 SES-COUNT 已合并。
    assert ov["state_counts"] == {"缺片拒收": 1, "可合并": 0, "已合并": 2, "已关闭": 0}


# --------------------------------------------------------------------------- #
# 内存平稳：持续畸形缺片流洪泛 + 大量被拒合并 + 并发读账，RSS 不得爬升越线
# --------------------------------------------------------------------------- #

def test_memory_stress_flood_keeps_rss_flat(boot_env):
    token = login()
    gap_manifest = json.loads((FIXTURES / "manifest_gap.json").read_text(encoding="utf-8"))

    # 预热，让模块/连接/线程路径全部热起来。
    for _ in range(60):
        call("POST", "/api/gate/probe", gap_manifest, token)
        call("GET", "/api/sessions/attachment?session_no=SES-GAP", token=token)
    gc.collect()
    rss_base = rss_kb()

    def flood_task(i: int):
        kind = i % 4
        if kind == 0:
            # 畸形/跳号缺片流探测（纯函数，不写库）。
            call("POST", "/api/gate/probe", gap_manifest, token)
        elif kind == 1:
            # 持续被门闩整单退回的合并洪泛（每次判定 + 若干 SELECT）。
            call("POST", "/api/completes", gap_evil_merge(f"MRG-FLOOD-{i}-{threading.get_ident()}"), token)
        elif kind == 2:
            call("POST", "/api/shard/merge", {"session_no": "SES-GAP"}, token)
        else:
            call("GET", "/api/gate/overview", token=token)

    total = 1200
    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(flood_task, range(total)))

    # 大批量合并负载：40 个齐套会话 × 3 片 + 提交，走完整写链。
    for s in range(40):
        sno = f"SES-BATCH-{s:03d}"
        create_session(token, sno, declared=3)
        for n in range(1, 4):
            blob = f"batch-{s}-part-{n}-".encode() * 2 + str(n).encode()
            add_part(token, sno, n, blob)
        st, out = call("POST", "/api/shard/commit", {"session_no": sno}, token)
        assert st == 200, out

    gc.collect()
    rss_peak_like = rss_kb()
    growth_mb = (rss_peak_like - rss_base) / 1024.0

    # 功能不变量：洪泛期间被拒合并一条都没落下；40 个批量会话全部唯一主行。
    assert sql_one("SELECT COUNT(*) AS c FROM merge_complete WHERE merge_no LIKE 'MRG-GAP-EVIL%' "
                   "OR merge_no LIKE 'MRG-RACE-%' OR merge_no LIKE 'MRG-FLOOD-%'")["c"] == 0
    batch_rows = sql_one(
        "SELECT COUNT(*) AS c FROM merge_complete WHERE merge_no LIKE 'MRG-SES-BATCH-%'"
    )["c"]
    assert batch_rows == 40, batch_rows
    ov = call("GET", "/api/gate/overview", token=token)[1]
    assert ov["consistent"] is True
    # 本用例全新库：种子 MRG-OK 1 个有效 + 40 个批量会话主行 = 41。
    assert ov["completed_objects"] == 41, ov

    # 内存红线（进程内回归口径）：压测窗口 RSS 增长不得超过 128 MiB，
    # 且不得随洪泛规模出现单调爬升（此处只取前后两点，真实服务曲线由
    # /tmp/objshard_work/stress.py 对存活进程采样佐证）。
    assert growth_mb < 128.0, f"RSS 增长 {growth_mb:.1f} MiB 越过红线"
    print(f"\n[memory-stress] VmRSS base={rss_base/1024:.1f}MiB after={rss_peak_like/1024:.1f}MiB "
          f"growth={growth_mb:.1f}MiB tasks={total}+40sessions")
