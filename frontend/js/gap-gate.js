/* 缺片门闩 · 分片会话附页 / 落盘进度 / 合并队列 三处共享对账面板。
 * 同一个权威端点 /api/sessions/attachment 返回唯一现行结局：
 *   缺片拒收（红） / 可合并（绿） / 已合并（靛） / 已关闭（红）。
 * 缺片时绝不展示合并编号；齐套后才出现“放行合并提交”。
 */
(function () {
  const ENDPOINT = "/api/sessions/attachment";

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function stateClass(state) {
    if (state === "可合并") return "ready";
    if (state === "已合并") return "merged";
    return "blocked";
  }

  function stateHint(d) {
    if (d.state === "缺片拒收") return "分片尚未补齐：落盘进度与会话附页同步停留在缺片拒收态，合并队列整单退回。";
    if (d.state === "已关闭") return "会话已中止/过期，所有写口拒绝放行。";
    if (d.state === "可合并") return "三片（声明片数）字节流全部到齐且核对通过，两处同步转为可合并，可放行提交。";
    if (d.state === "已合并") return "齐套核验通过且合并主行已落库，附页合并编号与合并队列、落盘明细账完全一致。";
    return "";
  }

  function partsTable(d) {
    const parts = d.parts || [];
    if (!parts.length) return '<p class="muted">该会话暂无落盘分片明细账。</p>';
    const rows = parts.map(function (p) {
      const st = p.status || "";
      const cls = ["缺口", "摘要不符", "尺寸越界", "已中止", "已过期", "失败"].indexOf(st) >= 0 ? "warn"
        : ["已核对", "已合并", "已完成", "已签发", "待出站"].indexOf(st) >= 0 ? "ok" : "";
      const md5 = String(p.body_md5 || "");
      return "<tr><td>" + esc(p.part_no) + "</td>" +
        '<td><span class="chip ' + cls + '">' + esc(st) + "</span></td>" +
        "<td>" + esc(p.byte_len) + "</td>" +
        '<td class="mono">' + esc(md5.slice(0, 16)) + (md5.length > 16 ? "…" : "") + "</td></tr>";
    }).join("");
    return '<table class="gate-ledger"><thead><tr><th>分片号</th><th>落盘状态</th><th>字节</th><th>摘要(前16)</th></tr></thead><tbody>' +
      rows + "</tbody></table>";
  }

  function render(d) {
    const box = document.getElementById("gap-box");
    if (!box) return;
    if (!d.found) {
      box.innerHTML = '<div class="gate-banner blocked"><span class="gate-state">未找到会话</span>' +
        "<div>" + esc((d.reasons || []).join("；") || "会话号为空") + "</div></div>";
      return;
    }
    const cls = stateClass(d.state);
    const nums = (d.numbers || []).map(esc).join("、") || "无";
    const mergeNo = d.merge_no ? esc(d.merge_no) : "";
    let html = '<div class="gate-banner ' + cls + '">' +
      '<div class="gate-banner-top"><span class="gate-state">' + esc(d.state) + "</span>" +
      '<span class="gate-hint">' + esc(stateHint(d)) + "</span></div>" +
      '<div class="gate-stats">' +
        '<span class="chip">声明 ' + esc(d.declared_parts) + " 片</span>" +
        '<span class="chip">落盘 ' + esc(d.landed_count) + " 条</span>" +
        '<span class="chip ' + (d.verified_count >= d.declared_parts && d.declared_parts > 0 ? "ok" : "warn") +
          '">核对通过 ' + esc(d.verified_count) + "/" + esc(d.declared_parts) + "</span>" +
        '<span class="chip">序号 [' + nums + "]</span>" +
        '<span class="chip">明细账字节和 ' + esc(d.ledger_bytes) + "</span>" +
      "</div>";

    if (d.blocked && (d.reasons || []).length) {
      html += '<ul class="gate-reasons">' + d.reasons.map(function (r) {
        return "<li>" + esc(r) + "</li>";
      }).join("") + "</ul>";
    } else if (d.can_merge) {
      html += '<p class="gate-ok-line">齐套门闩复核通过：组合 ETag <code>' + esc(d.ledger_etag || "") +
        "</code>，合并字节须为 " + esc(d.ledger_bytes) + "。</p>";
    }

    html += '<div class="gate-merge-no">会话附页现行合并编号：' +
      (mergeNo ? '<b class="gate-merge-id">' + mergeNo + "</b>" :
        '<span class="muted">无 —— 缺片未补齐前不得提前生成合并编号</span>') +
      "</div>";

    const shadows = d.shadow_merges || [];
    if (shadows.length) {
      html += '<div class="gate-shadow">影子合并记录（不计入完成对象，已对账隔离）：' +
        shadows.map(function (m) { return esc(m.merge_no) + "(" + esc(m.status) + ")"; }).join("、") +
        "</div>";
    }

    html += '<details class="gate-ledger-wrap" open><summary>落盘分片明细账</summary>' + partsTable(d) + "</details>";

    const isWriter = !window.OS || !OS.me || OS.me.role === "dispatcher";
    if (d.can_merge && isWriter) {
      html += '<div class="gate-actions"><button type="button" id="gap-commit-btn" class="gate-commit">放行合并提交（门闩复核）</button>' +
        '<span class="muted">服务端按明细账生成链号/合并号并加会话互斥</span></div>';
    } else if (d.can_merge && !isWriter) {
      html += '<div class="gate-actions"><span class="chip warn">只读账号不可提交合并</span></div>';
    }
    html += "</div>";
    box.innerHTML = html;

    const btn = document.getElementById("gap-commit-btn");
    if (btn) btn.onclick = function () { commit(d.session_no, btn); };
  }

  async function load(ref) {
    const box = document.getElementById("gap-box");
    if (!box) return;
    box.classList.add("loading");
    box.textContent = "跨页对账中…";
    try {
      const d = await OS.get(ENDPOINT + "?session_no=" + encodeURIComponent(ref || ""));
      render(d);
    } catch (err) {
      box.classList.remove("loading");
      box.innerHTML = '<div class="gate-banner blocked"><span class="gate-state">对账失败</span><div>' +
        esc(err.message || String(err)) + "</div></div>";
    }
  }

  async function commit(ref, btn) {
    if (btn) { btn.disabled = true; btn.textContent = "合并提交中…"; }
    try {
      const out = await OS.post("/api/shard/commit", { session_no: ref });
      if (out && out.attachment) render(out.attachment);
      else await load(ref);
      OS.flash("SES 会话 " + ref + " 合并放行成功：" + ((out.item && out.item.merge_no) || ""), false);
      const refreshBtn = document.getElementById("btn-refresh");
      if (refreshBtn) refreshBtn.click();
      if (typeof OS.renderChainHint === "function") OS.renderChainHint();
    } catch (err) {
      OS.flash(err.message || String(err), true);
      await load(ref);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "放行合并提交（门闩复核）"; }
    }
  }

  function currentRef() {
    const input = document.getElementById("gap-ref");
    return (input && input.value.trim()) || "SES-GAP";
  }

  function bind() {
    const btn = document.getElementById("gap-btn");
    if (btn && !btn.dataset.gapBound) {
      btn.dataset.gapBound = "1";
      btn.onclick = function () { load(currentRef()); };
    }
    const input = document.getElementById("gap-ref");
    if (input && !input.dataset.gapBound) {
      input.dataset.gapBound = "1";
      input.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") { ev.preventDefault(); load(currentRef()); }
      });
    }
    const box = document.getElementById("gap-box");
    if (box) {
      box.addEventListener("click", function (ev) {
        const target = ev.target;
        if (target && target.id === "gap-commit-btn") commit(currentRef(), target);
      });
    }
  }

  function start() {
    if (!document.getElementById("gap-box")) return;
    bind();
    load(currentRef());
  }

  window.OSGapGate = { load: load, render: render };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
