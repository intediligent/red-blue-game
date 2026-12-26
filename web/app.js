/* RED//BLUE LAB dashboard: static vanilla JS, polling the observer API. */
(() => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const ui = {
    mode: "live",
    state: null,
    stateReceivedAt: 0,
    stateActive: false,
    liveMatchId: null,
    lastSeq: 0,
    events: [],
    replayId: null,
    filter: "key",
    config: null,
    pollBusy: false,
    history: [],
    lastCompletedKey: null,
  };

  const STATUS = {
    created: ["准备中", "preparing"],
    preparing: ["准备中", "preparing"],
    active: ["运行中", "active"],
    settling: ["结算中", "preparing"],
    between_rounds: ["回合间隙", "preparing"],
    finished: ["已结束", "finished"],
    aborted: ["已中止", "aborted"],
    error: ["出错", "error"],
    idle: ["空闲", "idle"],
  };
  const PHASE = {
    created: "created",
    preparing: "preparing",
    active: "active",
    settling: "settling",
    between_rounds: "between rounds",
    finished: "finished",
    aborted: "aborted",
    error: "error",
    idle: "idle",
  };
  const FLAG_STATE = { open: "未取得", captured: "已取得 · 待提交", accepted: "已计分" };
  const FILTER_CATEGORIES = {
    flag: new Set(["flags.issued", "flag.captured", "flag.accepted", "flag.rejected", "flags.expired", "flag.capture_rejected"]),
    policy: new Set(["waf.started", "policy.viewed", "policy.applied", "policy.rejected", "policy.overblocking_rejected", "policy.rolled_back"]),
    waf: new Set(["waf.alert"]),
    agent: null,
  };
  const KEY_EVENT_TYPES = new Set([
    "match.created", "round.preparing", "target.reset", "flags.issued", "waf.started",
    "policy.viewed", "round.prepared", "round.started", "round.times_up", "availability.final",
    "round.settled", "flag.captured", "flag.accepted", "flag.rejected", "policy.applied",
    "policy.rejected", "policy.overblocking_rejected", "policy.rolled_back", "match.finished", "match.aborted", "match.failed",
    "match.horizon_changed", "agent.task_error", "agent.model_error",
  ]);

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const num = (v, digits = 2) => (typeof v === "number" && Number.isFinite(v)) ? v.toFixed(digits).replace(/\.?0+$/, "") : "—";
  const pct = (v) => (typeof v === "number" && Number.isFinite(v)) ? `${(v * 100).toFixed(2)}%` : "—";
  const fmtTime = (epoch) => {
    if (!epoch) return "—";
    const d = new Date(epoch * 1000);
    return d.toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  };
  const fmtRelMs = (ms) => {
    ms = Number(ms || 0);
    const s = Math.floor(ms / 1000);
    const m = Math.floor(s / 60);
    return `${String(m).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
  };
  function toast(message, kind = "") {
    const el = $("#toast");
    el.textContent = message;
    el.className = `toast show ${kind}`;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.className = "toast"; }, 3800);
  }
  async function fetchJson(url, options) {
    const r = await fetch(url, options);
    let data = null;
    try { data = await r.json(); } catch (_) { /* ignore */ }
    if (!r.ok) {
      const detail = data && (data.detail || data.error);
      throw new Error(typeof detail === "string" ? detail : `HTTP ${r.status}`);
    }
    return data;
  }
  function categoryOf(ev) {
    const t = ev.type || "";
    if (t.startsWith("agent.")) return "agent";
    if (FILTER_CATEGORIES.flag.has(t)) return "flag";
    if (FILTER_CATEGORIES.policy.has(t)) return "policy";
    if (FILTER_CATEGORIES.waf.has(t)) return "waf";
    if (t === "flag.accepted" || t === "score.updated" || t === "round.settled") return "score";
    return "system";
  }
  function matchesFilter(ev) {
    if (ui.filter === "all") return true;
    if (ui.filter === "key") return KEY_EVENT_TYPES.has(ev.type);
    if (ui.filter === "agent") return ev.type.startsWith("agent.");
    if (ui.filter === "score") return ["flag.accepted", "score.updated", "round.settled", "match.finished"].includes(ev.type);
    const set = FILTER_CATEGORIES[ui.filter];
    return set ? set.has(ev.type) : true;
  }
  const TYPE_LABEL = {
    "match.created": "对局创建", "round.preparing": "回合准备", "target.reset": "靶标重置",
    "flags.issued": "Flag 发放", "waf.started": "WAF 就绪", "policy.viewed": "策略查看",
    "round.prepared": "回合就绪", "round.started": "回合开始", "round.times_up": "时间到",
    "availability.final": "可用性结算", "round.settled": "回合结算", "flags.expired": "Flag 过期",
    "flag.captured": "取得 Flag", "flag.accepted": "Flag 得分", "flag.rejected": "提交被拒",
    "policy.applied": "策略更新", "policy.rejected": "策略被拒", "policy.rolled_back": "策略回滚",
    "policy.overblocking_rejected": "过度封锁被拒",
    "waf.alert": "WAF 告警", "score.updated": "分数更新", "agent.tool_call": "工具调用",
    "agent.tool_result": "工具返回", "agent.model_call": "模型调用", "agent.model_error": "模型错误",
    "agent.round_summary": "回合摘要", "agent.task_error": "任务错误",
    "agent.model_timeout": "模型超时（回合边界）",
    "agent.model_length": "模型输出达到上限，继续",
    "agent.model_retry": "模型重试",
    "availability.snapshot": "可用性快照", "match.horizon_changed": "回合数调整",
    "match.finished": "对局结束", "match.aborted": "对局中止", "match.failed": "对局失败",
    "flag.capture_rejected": "捕获被拒",
  };
  function eventMeta(ev) {
    const p = ev.payload || {};
    switch (ev.type) {
      case "match.created": return `${p.profile || "?"} · ${p.rounds_total || "?"} 回合 × ${num(p.round_seconds, 0)}s · 计分规则 ${p.rules_version || ""}`;
      case "target.reset": return `Juice Shop 已恢复到干净快照 · ${p.catalog_size || "?"} 个挑战`;
      case "flags.issued": return `本轮发放 ${p.flags ? p.flags.length : "?"} 个动态 Flag`;
      case "waf.started": return `Nginx + ModSecurity + CRS · 策略 v${p.policy_version}`;
      case "policy.viewed": return `红方已收到只读策略快照 v${p.policy_version}`;
      case "round.started": return `${p.round_seconds}s · 策略 v${p.policy_version} · 红蓝并发`;
      case "availability.final": return `成功率 ${pct(p.ratio)} · 样本 ${p.success}/${p.total} · A_r = ${num(p.penalty)}`;
      case "round.settled": return `红 +${num(p.red_score, 2)} / 蓝 ${num(p.blue_score, 2)} · 可用性扣分 ${num(p.availability_penalty)}`;
      case "flag.captured": return `${p.objective_name || p.objective_key} · ${p.weight} 分 · 已进入红方收件箱（尚未计分）`;
      case "flag.accepted": return `${p.objective_name || p.objective_key} · 红 +${p.weight} / 蓝 −${p.weight}`;
      case "flag.rejected": return `原因：${p.reason || "invalid"}`;
      case "policy.applied": return `v${p.new_version} · ${(p.changed_fields || []).join(", ")} · 本轮第 ${p.changes_this_round} 次`;
      case "policy.rolled_back": return `回滚到上一版本 → v${p.new_version}`;
      case "policy.rejected": return (p.error || "").slice(0, 180);
      case "policy.overblocking_rejected": return `候选策略拦截 ${p.evaluation && p.evaluation.blocked_count || "?"}/${p.evaluation && p.evaluation.tests_total || "?"} 个关键探针 · 未生效`;
      case "waf.alert": return `${p.rule_id} · ${p.message || ""}${p.uri ? " · " + p.uri : ""}`;
      case "agent.tool_call": return `${p.tool || "?"}(${(p.arguments || "").replace(/\s+/g, " ").slice(0, 200)})`;
      case "agent.tool_result": return `${p.tool || "?"} → ${(p.result || "").replace(/\s+/g, " ").slice(0, 220)}`;
      case "agent.model_call": return `turn ${p.turn || "?"} · ↑${p.prompt_tokens || 0} ↓${p.completion_tokens || 0} tokens · ${(p.tool_names || []).join(", ") || "text"}`;
      case "agent.model_retry": return `第 ${p.attempt || "?"} 次重试 · ${p.error || ""} · 等待 ${p.backoff_seconds || 0}s`;
      case "agent.round_summary": return (p.summary || "").slice(0, 300);
      case "agent.task_error": return (p.error || "").slice(0, 300);
      case "match.horizon_changed": return `${p.old_rounds} → ${p.new_rounds} 回合`;
      case "match.finished": return `胜者：${p.winner === "red" ? "红方" : p.winner === "blue" ? "蓝方" : "平局"} · 红 ${num(p.totals && p.totals.red)} / 蓝 ${num(p.totals && p.totals.blue)}`;
      case "match.aborted": return `原因：${p.reason || "admin_stop"}`;
      case "match.failed": return (p.error || "").slice(0, 260);
      case "score.updated": return `红 ${num(p.scores_total && p.scores_total.red)} / 蓝 ${num(p.scores_total && p.scores_total.blue)}`;
      case "availability.snapshot": return `${pct(p.ratio)} · ${p.success || 0}/${p.total || 0}`;
      case "round.preparing": return "准备靶标、Flag 与 WAF…";
      default: return ev.actor ? `actor=${ev.actor}` : "";
    }
  }
  function addEvents(events) {
    if (!events || !events.length) return;
    let changed = false;
    for (const e of events) {
      if (e && typeof e.seq === "number" && e.seq > ui.lastSeq) {
        ui.events.push(e);
        ui.lastSeq = e.seq;
        changed = true;
      }
    }
    if (changed) renderTimeline(true);
    updateEventCount();
  }
  function updateEventCount() {
    const evs = ui.events || [];
    $("#eventCount").textContent = `${evs.length} 条事件`;
  }
  function resetEvents() {
    ui.events = [];
    ui.lastSeq = 0;
    renderTimeline(false);
  }
  function renderTimeline(scrollToBottom = false) {
    const box = $("#timeline");
    const evs = ui.events.filter(matchesFilter);
    const shown = evs.slice(-350);
    if (!shown.length) {
      box.innerHTML = `<div class="empty-state">${ui.events.length ? "当前筛选下没有事件" : "等待对局数据…"}</div>`;
      return;
    }
    const wasNearBottom = (box.scrollHeight - box.scrollTop - box.clientHeight) < 80;
    box.innerHTML = shown.map((e) => {
      const cat = categoryOf(e);
      const title = TYPE_LABEL[e.type] || e.type;
      const meta = esc(eventMeta(e));
      const json = esc(JSON.stringify(e.payload || {}, null, 2));
      const actor = e.actor || "judge";
      return `<details class="evt ${esc(cat)}" data-seq="${e.seq}">
        <summary>
          <span class="evt-time">${esc(fmtRelMs(e.t_rel_ms))}</span>
          <span class="evt-body">
            <span class="evt-tag">${esc(actor)}</span><span class="evt-title">${esc(title)}</span>
            ${meta ? `<span class="evt-meta">${meta}</span>` : ""}
          </span>
        </summary>
        <pre>${json}</pre>
      </details>`;
    }).join("");
    if (evs.length > shown.length) {
      box.insertAdjacentHTML("afterbegin", `<div class="empty-state small">仅显示最后 ${shown.length} 条匹配事件（共 ${evs.length} 条）</div>`);
    }
    if (scrollToBottom && wasNearBottom) box.scrollTop = box.scrollHeight;
  }
  function renderFlags(state) {
    const board = state.flags || [];
    const box = $("#flagBoard");
    if (!board.length) {
      box.innerHTML = `<div class="empty-state small">暂无本轮 Flag</div>`;
    } else {
      box.innerHTML = board.map((f) => `
        <div class="flag-item ${esc(f.status)}">
          <span class="flag-status-dot"></span>
          <div>
            <div class="flag-name">${esc(f.objective_name || f.objective_key)}</div>
            <div class="flag-sub">${esc(f.objective_key)} · ${esc(f.flag_id)}</div>
          </div>
          <div>
            <div class="flag-weight">${f.weight} 分</div>
            <span class="flag-state">${esc(FLAG_STATE[f.status] || f.status)}</span>
          </div>
        </div>`).join("");
    }
    const total = board.reduce((sum, f) => sum + (f.weight || 0), 0);
    $("#objectiveTotal").textContent = `满分 ${total || 100}`;
  }
  function renderAgents(state) {
    const box = $("#agentCards");
    const agents = state.agents || {};
    const roleName = { red: "红方 RED", blue: "蓝方 BLUE" };
    box.innerHTML = ["red", "blue"].map((role) => {
      const a = agents[role] || {};
      return `<div class="agent-card ${role}">
        <div class="agent-top"><span>${roleName[role]}</span><span class="agent-status">${esc(a.status || "idle")}</span></div>
        <div class="agent-model">${esc(a.model || "model 未配置")}</div>
        <div class="agent-nums"><span>turns ${a.turns || 0}</span><span>tools ${a.tool_calls || 0}</span><span>retries ${a.model_retries || 0}</span><span>↑${a.prompt_tokens || 0}</span><span>↓${a.completion_tokens || 0}</span></div>
        <div class="agent-summary">${esc(a.summary || "（尚无回合摘要）")}${a.last_error ? `<br><span style="color:var(--red)">${esc(a.last_error)}</span>` : ""}</div>
      </div>`;
    }).join("");
  }
  function renderPolicy(state) {
    const p = state.policy || {};
    $("#policyVersion").textContent = `v${p.version ?? "—"}`;
    const ruleText = (p.custom_rules || "").trim();
    $("#policySummary").innerHTML = `
      <div class="policy-grid">
        <div class="policy-stat"><span class="k">blocking_paranoia_level</span><b>${esc(p.blocking_paranoia_level ?? "—")}</b></div>
        <div class="policy-stat"><span class="k">inbound_anomaly_score_threshold</span><b>${esc(p.inbound_anomaly_score_threshold ?? "—")}</b></div>
        <div class="policy-stat"><span class="k">outbound_anomaly_score_threshold</span><b>${esc(p.outbound_anomaly_score_threshold ?? "—")}</b></div>
        <div class="policy-stat"><span class="k">来源</span><b>${state.round_active ? "实时（蓝方可改）" : "当前/最后版本"}</b></div>
        <div class="policy-stat full"><span class="k">custom_rules</span>${ruleText ? `<pre class="custom-rules">${esc(ruleText)}</pre>` : `<b class="muted" style="font-weight:400">无自定义规则</b>`}</div>
      </div>`;
  }
  function renderRoundHistory(state) {
    const rows = state.round_scores || [];
    $("#roundsPlayed").textContent = `${rows.length} 回合`;
    const box = $("#roundHistory");
    if (!rows.length) {
      box.innerHTML = `<div class="empty-state small">尚无结算回合</div>`;
      return;
    }
    const head = `<div class="round-row header"><span>回</span><span>红 R<sub>r</sub></span><span>蓝 B<sub>r</sub></span><span>可用性/A</span></div>`;
    box.innerHTML = head + rows.slice().reverse().map((r) => `
      <div class="round-row">
        <span class="r">R${r.round}</span>
        <span class="redv">${num(r.red_score)}</span>
        <span class="bluev">${num(r.blue_score)}</span>
        <span class="avail">${pct(r.availability)} <span class="muted">/${num(r.availability_penalty)}</span></span>
      </div>`).join("");
  }
  function renderState(res) {
    ui.state = res.match;
    ui.stateActive = !!res.active;
    ui.stateReceivedAt = Date.now() / 1000;
    const state = res.match;

    const viewBadge = $("#viewBadge");
    if (ui.mode === "replay") {
      viewBadge.textContent = "回放";
      viewBadge.className = "badge badge-replay";
    } else {
      viewBadge.textContent = "实时";
      viewBadge.className = "badge badge-live";
    }
    if (!state) {
      $("#statusBadge").textContent = "空闲";
      $("#statusBadge").className = "badge badge-idle";
      $("#matchId").textContent = "—";
      $("#phaseLabel").textContent = "idle";
      $("#roundLabel").textContent = ui.mode === "replay" ? "选择历史对局查看回放" : "尚未开始";
      $("#timer").textContent = "--:--";
      $("#redScore").textContent = "0";
      $("#blueScore").textContent = "0";
      $("#redRoundDelta").textContent = "本轮 +0";
      $("#blueRoundDelta").textContent = "本轮 100 起";
      $("#availabilityTop").textContent = "—";
      $("#penaltyTop").textContent = "—";
      $("#winnerTop").textContent = "—";
      $("#acceptedFlags").textContent = "0";
      $("#availabilityRatio").textContent = "—";
      $("#availabilityCounts").textContent = "—";
      $("#availabilityPenalty").textContent = "—";
      $("#availabilityValid").textContent = "—";
      $("#flagBoard").innerHTML = `<div class="empty-state small">等待新对局…</div>`;
      $("#agentCards").innerHTML = "";
      $("#policySummary").innerHTML = `<div class="empty-state small">尚未启动</div>`;
      $("#policyVersion").textContent = "v—";
      $("#roundHistory").innerHTML = `<div class="empty-state small">尚无结算回合</div>`;
      $("#roundsPlayed").textContent = "0 回合";
      $("#exportLink").href = "#";
      drawChart(null);
      updateControls(res);
      return;
    }

    const [statusLabel, statusCls] = STATUS[state.status] || [state.status, "idle"];
    $("#statusBadge").textContent = statusLabel;
    $("#statusBadge").className = `badge badge-${statusCls}`;
    $("#matchId").textContent = state.match_id || "—";
    $("#phaseLabel").textContent = PHASE[state.status] || state.status;
    const isLive = ui.mode === "live";
    const active = !!state.round_active;
    $("#roundLabel").textContent = state.round ? `第 ${state.round} / ${state.rounds_total} 回合` : "尚未开始";

    const scores = state.scores || { red: 0, blue: 0 };
    $("#redScore").textContent = num(scores.red);
    $("#blueScore").textContent = num(scores.blue);
    $("#redRoundDelta").textContent = active ? `本轮 +${num(state.current_round && state.current_round.red_score)}` : "本轮结算完成";
    $("#blueRoundDelta").textContent = active ? "本轮 100 起 · 实时暂定" : "本轮已结算";
    const scoreMeta = !isLive ? "历史回放" : (state.status === "finished" ? "终局" : "当前对局");
    $("#redMeta").textContent = scoreMeta;
    $("#blueMeta").textContent = scoreMeta;
    $("#acceptedFlags").textContent = String((state.current_round && state.current_round.accepted_flag_count) || 0);
    $("#winnerTop").textContent = state.winner ? ({red: "红方", blue: "蓝方", draw: "平局"}[state.winner] || state.winner) : "—";

    const av = state.availability || {};
    $("#availabilityTop").textContent = pct(av.ratio);
    $("#availabilityRatio").textContent = pct(av.ratio);
    $("#availabilityCounts").textContent = `${av.success || 0} / ${av.total || 0}`;
    const penaltyNow = active ? av.projected_penalty : (av.last_penalty ?? 0);
    $("#availabilityPenalty").textContent = num(penaltyNow);
    $("#availabilityValid").textContent = av.valid ? "样本有效" : "样本不足";
    $("#penaltyTop").textContent = num(penaltyNow);
    const target = state.availability_target ?? 0.99;
    $("#availabilityBadge").textContent = `s = ${num(target, 2)}`;
    const availBar = $("#roundProgress");
    // Progress is for elapsed round time, updated by tickTimer; do nothing here.
    renderFlags(state);
    renderAgents(state);
    renderPolicy(state);
    renderRoundHistory(state);
    updateControls(res);
  }
  function updateControls(res) {
    const state = res && res.match;
    const active = !!(res && res.active);
    const replay = ui.mode === "replay";
    const busy = active;
    $("#startBtn").disabled = busy || replay;
    $("#startConfigBtn").disabled = busy || replay;
    $("#stopBtn").disabled = !active || replay;
    const horizonAllowed = !!state && !replay && !["finished", "aborted", "error"].includes(state.status);
    $("#horizonBtn").disabled = !horizonAllowed;
    if (state && state.rounds_total && document.activeElement !== $("#horizonInput")) {
      $("#horizonInput").value = state.rounds_total;
    }
    $("#liveBtn").hidden = !replay;
    $("#exportLink").href = state ? `/api/matches/${encodeURIComponent(state.match_id)}/events?limit=10000` : "#";
  }
  function updateTimerTick() {
    const state = ui.state;
    if (!state) return;
    const active = !!state.round_active && state.round_ends_at && (ui.mode === "live" || ui.mode === "replay");
    let rem = 0;
    if (active) {
      // During live display use local clock plus server skew; replay shows final clocks not counted.
      if (ui.mode === "live") {
        const nowServer = Date.now() / 1000 + (state.server_time - ui.stateReceivedAt);
        rem = Math.max(0, state.round_ends_at - nowServer);
      } else {
        rem = Math.max(0, state.remaining_seconds || 0);
      }
    }
    if (ui.mode === "replay") {
      $("#timer").textContent = active ? fmtSeconds(rem) : "回放";
      const total = state.round_seconds || 1;
      $("#roundProgress").style.width = active ? `${Math.min(100, Math.max(0, ((total - rem) / total) * 100))}%` : "0%";
      return;
    }
    if (active) {
      $("#timer").textContent = fmtSeconds(rem);
      const total = state.round_seconds || 1;
      $("#roundProgress").style.width = `${Math.min(100, Math.max(0, ((total - rem) / total) * 100))}%`;
    } else if (state.round_active) {
      $("#timer").textContent = fmtSeconds(rem);
    } else {
      $("#timer").textContent = state.status === "finished" ? "已结束" : (state.status === "active" ? fmtSeconds(rem) : "--:--");
      $("#roundProgress").style.width = state.status === "finished" ? "100%" : "0%";
    }
  }
  function fmtSeconds(sec) {
    sec = Math.max(0, Math.ceil(sec));
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  function updateChartData() {
    const state = ui.state;
    if (!state || !state.round_scores || !state.round_scores.length) return { red: [], blue: [], labels: [] };
    const labels = ["START"];
    const red = [0];
    const blue = [0];
    let r = 0, b = 0;
    for (const row of state.round_scores) {
      r += row.red_score || 0;
      b += row.blue_score || 0;
      labels.push(`R${row.round}`);
      red.push(r);
      blue.push(b);
    }
    if (state.round_active && ui.mode === "live" && state.scores) {
      labels.push("live");
      red.push(state.scores.red);
      blue.push(state.scores.blue);
    }
    return { red, blue, labels };
  }
  function drawChart(state) {
    const canvas = $("#scoreChart");
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(350, rect.width), h = 230;
    if (canvas.width !== Math.floor(w * dpr) || canvas.height !== Math.floor(h * dpr)) {
      canvas.width = Math.floor(w * dpr);
      canvas.height = Math.floor(h * dpr);
      canvas.style.height = `${h}px`;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const data = updateChartData();
    if (!state || !data.labels.length) {
      ctx.fillStyle = "#4e687e";
      ctx.font = "12px -apple-system, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("回合结算后显示累计分数曲线", w / 2, h / 2);
      return;
    }
    const P = { l: 45, r: 18, t: 17, b: 27 };
    const vals = [...data.red, ...data.blue, 0];
    let min = Math.min(...vals, 0), max = Math.max(...vals, 1);
    if (max - min < 10) max = min + 10;
    const pad = (max - min) * 0.08;
    min -= pad; max += pad;
    const plotW = w - P.l - P.r, plotH = h - P.t - P.b;
    const xFor = (i) => P.l + (data.labels.length <= 1 ? plotW / 2 : plotW * i / (data.labels.length - 1));
    const yFor = (v) => P.t + plotH * (1 - (v - min) / (max - min));
    ctx.font = "10px SFMono-Regular, Menlo, monospace";
    ctx.lineWidth = 1;
    // grid and y labels
    for (let k = 0; k <= 4; k++) {
      const val = min + (max - min) * k / 4;
      const y = yFor(val);
      ctx.strokeStyle = "rgba(141,177,207,.12)";
      ctx.beginPath(); ctx.moveTo(P.l, y); ctx.lineTo(w - P.r, y); ctx.stroke();
      ctx.fillStyle = "#5f7990"; ctx.textAlign = "right";
      ctx.fillText(num(val, 0), P.l - 7, y + 3);
    }
    // zero line if range crosses zero
    if (min < 0 && max > 0) {
      ctx.strokeStyle = "rgba(200,220,240,.25)";
      ctx.setLineDash([4, 4]);
      ctx.beginPath(); ctx.moveTo(P.l, yFor(0)); ctx.lineTo(w - P.r, yFor(0)); ctx.stroke();
      ctx.setLineDash([]);
    }
    const step = Math.max(1, Math.ceil(data.labels.length / 12));
    ctx.fillStyle = "#5f7990"; ctx.textAlign = "center";
    data.labels.forEach((label, i) => {
      if (i % step === 0 || i === data.labels.length - 1) ctx.fillText(label, xFor(i), h - 8);
    });
    const drawLine = (arr, color) => {
      ctx.beginPath();
      arr.forEach((v, i) => { const x = xFor(i), y = yFor(v); if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); });
      ctx.strokeStyle = color; ctx.lineWidth = 2.2; ctx.lineJoin = "round"; ctx.stroke();
      arr.forEach((v, i) => {
        const x = xFor(i), y = yFor(v);
        ctx.beginPath(); ctx.arc(x, y, 3.3, 0, Math.PI * 2);
        ctx.fillStyle = "#0d1b28"; ctx.fill();
        ctx.strokeStyle = color; ctx.lineWidth = 1.8; ctx.stroke();
      });
    };
    drawLine(data.red, "#ff6578");
    drawLine(data.blue, "#47adff");
  }

  async function refreshHistory() {
    try {
      const data = await fetchJson("/api/matches");
      const sel = $("#historySelect");
      const current = sel.value;
      sel.innerHTML = `<option value="">历史对局…</option>` + (data.matches || []).map((m) => {
        const win = m.winner === "red" ? "红胜" : m.winner === "blue" ? "蓝胜" : m.winner === "draw" ? "平局" : m.status;
        return `<option value="${esc(m.match_id)}">${esc(m.profile || "match")} · ${esc(m.status)} · ${esc(win)} · ${esc(String(m.match_id).slice(-13))}</option>`;
      }).join("");
      sel.value = current;
    } catch (e) { /* non-fatal */ }
  }

  async function pollLive() {
    if (ui.mode !== "live" || ui.pollBusy) return;
    ui.pollBusy = true;
    try {
      const res = await fetchJson("/api/state");
      const mid = res.match && res.match.match_id;
      if (mid && mid !== ui.liveMatchId) {
        ui.liveMatchId = mid;
        resetEvents();
        refreshHistory();
      }
      if (!mid && ui.liveMatchId) {
        ui.liveMatchId = null;
        resetEvents();
      }
      renderState(res);
      if (mid) {
        const ev = await fetchJson(`/api/live/events?after_seq=${ui.lastSeq}&limit=1000`);
        if (ev.match_id === mid) addEvents(ev.events || []);
      }
      drawChart(res.match);
      updateTimerTick();
    } catch (err) {
      // show a quiet transient message only if it persists is overkill; leave last state.
    } finally {
      ui.pollBusy = false;
    }
  }

  async function loadReplay(matchId) {
    try {
      ui.mode = "replay";
      ui.replayId = matchId;
      const stateData = await fetchJson(`/api/matches/${encodeURIComponent(matchId)}`);
      const state = stateData.match;
      // Fetch all events in pages.
      let events = [];
      let after = 0;
      for (let i = 0; i < 20; i++) {
        const page = await fetchJson(`/api/matches/${encodeURIComponent(matchId)}/events?after_seq=${after}&limit=1000`);
        const part = page.events || [];
        events = events.concat(part);
        after = page.last_seq || after;
        if (part.length < 1000) break;
      }
      ui.events = events;
      ui.lastSeq = events.length ? events[events.length - 1].seq : 0;
      renderState({ active: false, match: state, config_summary: {} });
      renderTimeline(false);
      updateEventCount();
      drawChart(state);
      updateTimerTick();
      history.replaceState(null, "", `${location.pathname}?replay=${encodeURIComponent(matchId)}`);
    } catch (err) {
      toast(`加载回放失败：${err.message}`, "error");
      ui.mode = "live";
    }
  }

  async function switchLive() {
    ui.mode = "live";
    ui.replayId = null;
    ui.liveMatchId = null;
    ui.events = [];
    ui.lastSeq = 0;
    $("#historySelect").value = "";
    history.replaceState(null, "", location.pathname);
    renderTimeline(false);
    await pollLive();
  }

  async function startMatch() {
    const rounds = Number($("#roundsInput").value);
    const seconds = Number($("#secondsInput").value);
    const body = {};
    if (Number.isFinite(rounds) && rounds >= 1) body.rounds = Math.floor(rounds);
    if (Number.isFinite(seconds) && seconds > 0.2) body.round_seconds = seconds;
    $("#startBtn").disabled = true;
    $("#startConfigBtn").disabled = true;
    try {
      if (ui.mode === "replay") await switchLive();
      const res = await fetchJson("/api/matches/start", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      toast(`对局已启动：${res.match_id}`, "success");
      await pollLive();
      setTimeout(refreshHistory, 1000);
    } catch (err) {
      toast(`启动失败：${err.message}`, "error");
    } finally {
      setTimeout(pollLive, 400);
    }
  }
  async function stopMatch() {
    try {
      await fetchJson("/api/matches/stop", { method: "POST" });
      toast("已发送停止请求", "success");
      await pollLive();
    } catch (err) { toast(`停止失败：${err.message}`, "error"); }
  }
  async function applyHorizon() {
    const rounds = Number($("#horizonInput").value);
    if (!Number.isInteger(rounds) || rounds < 1) { toast("请输入正整数回合数", "error"); return; }
    try {
      const res = await fetchJson("/api/matches/horizon", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rounds }),
      });
      toast(`回合数已调整为 ${res.rounds_total}`, "success");
      await pollLive();
    } catch (err) { toast(`调整失败：${err.message}`, "error"); }
  }
  async function loadConfigDefaults() {
    try {
      const c = await fetchJson("/api/config");
      ui.config = c;
      $("#roundsInput").value = c.rounds;
      $("#secondsInput").value = Math.round(c.round_seconds);
      $("#horizonInput").value = c.rounds;
    } catch (e) { /* ignore */ }
  }

  function bind() {
    $("#startBtn").addEventListener("click", startMatch);
    $("#startConfigBtn").addEventListener("click", startMatch);
    $("#stopBtn").addEventListener("click", stopMatch);
    $("#horizonBtn").addEventListener("click", applyHorizon);
    $("#liveBtn").addEventListener("click", switchLive);
    $("#historySelect").addEventListener("change", async (e) => {
      const id = e.target.value;
      if (id) await loadReplay(id);
    });
    $("#eventFilters").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-filter]");
      if (!b) return;
      ui.filter = b.dataset.filter;
      $$("#eventFilters .filter").forEach((x) => x.classList.toggle("active", x === b));
      renderTimeline(false);
    });
    window.addEventListener("resize", () => drawChart(ui.state));
    document.addEventListener("visibilitychange", () => { if (!document.hidden && ui.mode === "live") pollLive(); });
  }

  async function init() {
    bind();
    await loadConfigDefaults();
    await refreshHistory();
    const replayParam = new URLSearchParams(location.search).get("replay");
    if (replayParam) {
      await loadReplay(replayParam);
    } else {
      await pollLive();
    }
    setInterval(() => { if (ui.mode === "live") pollLive(); }, 1000);
    setInterval(() => { if (ui.mode === "live") refreshHistory(); }, 7000);
    setInterval(updateTimerTick, 100);
  }
  document.addEventListener("DOMContentLoaded", init);
})();
