(function () {
  "use strict";

  const state = {
    projects: [],
    currentProject: null,
    mode: "mask",
    viewMode: "edit",
    highlight: true,
    lastInputText: "",
    lastOutputText: "",
    lastSpans: [],
    lastSuspects: [],
    lastRestoreWarnings: [],
    lastSummary: {},
    jumpCursor: { key: "", index: -1 },
    ignoredSuspects: new Set(),
    auditData: { ignored: [], logs: [] },
    mappingEntries: [],
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg, isError) {
    const el = $("toastArea");
    el.textContent = msg;
    el.style.color = isError ? "#b91c1c" : "#0f766e";
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => {
      el.textContent = "";
    }, 3500);
  }

  async function api(url, options) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function getSelectedVendors() {
    const boxes = document.querySelectorAll('#vendorGroup input[type="checkbox"]');
    const out = [];
    boxes.forEach((b) => {
      if (b.checked) out.push(b.value);
    });
    return out;
  }

  function setSelectedVendors(vendors) {
    const set = new Set((vendors || []).map((v) => v.toLowerCase()));
    document.querySelectorAll('#vendorGroup input[type="checkbox"]').forEach((b) => {
      b.checked = set.has(b.value.toLowerCase());
    });
  }

  async function loadProjects(selectId) {
    const data = await api("/api/projects");
    state.projects = data.projects || [];
    const sel = $("projectSelect");
    sel.innerHTML = "";
    state.projects.forEach((p) => {
      const opt = document.createElement("option");
      opt.value = p.id;
      opt.textContent = `${p.name} (${p.mapping_count})`;
      sel.appendChild(opt);
    });
    const targetId = selectId || (state.currentProject && state.currentProject.id) || (state.projects[0] && state.projects[0].id);
    if (targetId) {
      sel.value = targetId;
      await loadProjectDetail(targetId);
    }
  }

  async function loadProjectDetail(projectId) {
    const data = await api(`/api/projects/${encodeURIComponent(projectId)}`);
    state.currentProject = data.project;
    state.ignoredSuspects.clear();
    state.lastInputText = "";
    state.lastOutputText = "";
    state.lastSpans = [];
    state.lastSuspects = [];
    state.lastRestoreWarnings = [];
    state.lastSummary = {};
    state.jumpCursor = { key: "", index: -1 };
    $("summaryStats").textContent = "";
    setSelectedVendors(state.currentProject.vendors);
    $("ipModeSelect").value = state.currentProject.ip_mode || "subnet_preserve";
    $("maskDescCheck").checked = Boolean(state.currentProject.mask_description);
    $("oneWaySecretsCheck").checked = Boolean(state.currentProject.one_way_secrets);
    $("omitCertChainCheck").checked = Boolean(state.currentProject.omit_cert_chain);
    renderOutput();
    if (state.viewMode === "compare") {
      renderCompareView();
    }
    renderDictionary();
    await Promise.all([loadMapping(), loadAuditData()]);
  }

  async function saveCurrentProjectSettings() {
    if (!state.currentProject) return;
    const payload = {
      ...state.currentProject,
      vendors: getSelectedVendors(),
      ip_mode: $("ipModeSelect").value,
      mask_description: $("maskDescCheck").checked,
      one_way_secrets: $("oneWaySecretsCheck").checked,
      omit_cert_chain: $("omitCertChainCheck").checked,
    };
    const data = await api(`/api/projects/${encodeURIComponent(payload.id)}`, {
      method: "PUT",
      body: JSON.stringify({ project: payload }),
    });
    state.currentProject = data.project;
    renderDictionary();
  }

  async function loadMapping() {
    if (!state.currentProject) return;
    const data = await api(`/api/projects/${encodeURIComponent(state.currentProject.id)}/mapping`);
    state.mappingEntries = data.entries || [];
    $("mappingBadge").textContent = String(state.mappingEntries.length);
    renderMappingTable();
    // Keep project dropdown mapping count in sync
    const opt = Array.from($("projectSelect").options).find((o) => o.value === state.currentProject.id);
    if (opt) {
      opt.textContent = `${state.currentProject.name} (${state.mappingEntries.length})`;
    }
  }

  function renderMappingTable() {
    const q = $("mappingSearch").value.trim().toLowerCase();
    const tbody = $("mappingBody");
    tbody.innerHTML = "";
    const filtered = state.mappingEntries.filter((e) => {
      if (!q) return true;
      return (
        e.original.toLowerCase().includes(q) ||
        e.masked.toLowerCase().includes(q) ||
        e.category.toLowerCase().includes(q)
      );
    });
    if (!filtered.length) {
      const tr = document.createElement("tr");
      tr.innerHTML = '<td colspan="4" class="empty-hint">暂无映射记录</td>';
      tbody.appendChild(tr);
      return;
    }
    const activeOriginals = new Set(state.lastSpans.map((s) => s.original));
    filtered.forEach((e) => {
      const inCurrent = activeOriginals.has(e.original);
      const tr = document.createElement("tr");
      tr.className = `mapping-row ${inCurrent ? "in-current" : "not-in-current"}`;
      tr.title = inCurrent
        ? "点击跳转到对应脱敏行（多次点击可循环跳转）"
        : "当前文本未命中该词条（历史累计映射）";
      tr.innerHTML = `<td>${escapeHtml(e.category)}</td><td>${escapeHtml(e.original)}</td><td>${escapeHtml(e.masked)}</td><td>${e.count}</td>`;
      tr.addEventListener("click", () => jumpToMappingEntry(e));
      tbody.appendChild(tr);
    });
  }

  function renderDictionary() {
    if (!state.currentProject) return;
    const dictUl = $("dictList");
    dictUl.innerHTML = "";
    const dict = state.currentProject.dictionary || [];
    if (!dict.length) {
      dictUl.innerHTML = '<li class="empty-hint">暂无词典条目</li>';
    } else {
      dict.forEach((item, idx) => {
        const li = document.createElement("li");
        const span = document.createElement("span");
        span.innerHTML = `${escapeHtml(item.value)}<span class="item-cat">[${escapeHtml(item.category)}]</span>`;
        const del = document.createElement("button");
        del.className = "btn btn-sm btn-danger";
        del.type = "button";
        del.textContent = "删除";
        del.onclick = async () => {
          state.currentProject.dictionary.splice(idx, 1);
          await saveCurrentProjectSettings();
          showToast("已删除词典条目");
        };
        li.append(span, del);
        dictUl.appendChild(li);
      });
    }

    const wlUl = $("whitelistList");
    wlUl.innerHTML = "";
    const wl = state.currentProject.extra_whitelist || [];
    if (!wl.length) {
      wlUl.innerHTML = '<li class="empty-hint">暂无额外白名单</li>';
    } else {
      wl.forEach((item, idx) => {
        const li = document.createElement("li");
        const span = document.createElement("span");
        span.textContent = item;
        const del = document.createElement("button");
        del.className = "btn btn-sm btn-danger";
        del.type = "button";
        del.textContent = "删除";
        del.onclick = async () => {
          state.currentProject.extra_whitelist.splice(idx, 1);
          await saveCurrentProjectSettings();
          showToast("已删除白名单项");
        };
        li.append(span, del);
        wlUl.appendChild(li);
      });
    }
  }

  function renderOutput() {
    const hlEl = $("outputHighlight");
    const plainEl = $("outputPlain");
    plainEl.value = state.lastOutputText;

    if (!state.highlight || !state.lastSpans.length) {
      hlEl.classList.add("hidden");
      plainEl.classList.remove("hidden");
      return;
    }

    hlEl.classList.remove("hidden");
    plainEl.classList.add("hidden");

    const text = state.lastOutputText;
    const spans = [...state.lastSpans].sort((a, b) => a.masked_start - b.masked_start);
    let html = "";
    let cursor = 0;

    for (const s of spans) {
      if (s.masked_start < cursor || s.masked_end > text.length) continue;
      if (s.masked_start > cursor) {
        html += escapeHtml(text.slice(cursor, s.masked_start));
      }
      const chunk = text.slice(s.masked_start, s.masked_end);
      const title = `[${s.category}] 原值: ${s.original}`;
      html += `<span class="hl-span hl-${escapeHtml(s.category)}" title="${escapeHtml(title)}">${escapeHtml(chunk)}</span>`;
      cursor = s.masked_end;
    }
    if (cursor < text.length) {
      html += escapeHtml(text.slice(cursor));
    }
    hlEl.innerHTML = html || '<span class="empty-hint">（无输出）</span>';
  }

  function setViewMode(view) {
    state.viewMode = view === "compare" ? "compare" : "edit";
    const isCompare = state.viewMode === "compare";
    $("viewEditBtn").classList.toggle("active", !isCompare);
    $("viewCompareBtn").classList.toggle("active", isCompare);
    $("editWorkspace").classList.toggle("hidden", isCompare);
    $("compareWorkspace").classList.toggle("hidden", !isCompare);
    if (isCompare) {
      renderCompareView();
    }
  }

  function buildAlignedRows(origText, spans) {
    if (!origText) return [];
    const sorted = [...spans].sort((a, b) => a.orig_start - b.orig_start);
    const rows = [];
    let origLine = 1;
    let maskedLine = 1;
    let cursor = 0;

    const makeRow = (oLine, mLine) => ({
      origLineStart: oLine,
      origLineEnd: oLine,
      maskedLineStart: mLine,
      maskedLineEnd: mLine,
      origParts: [],
      maskedParts: [],
      spanIndices: [],
    });

    let currentRow = makeRow(origLine, maskedLine);

    const appendPlain = (plain) => {
      const segs = plain.split("\n");
      if (segs[0]) {
        const safe = escapeHtml(segs[0]);
        currentRow.origParts.push(safe);
        currentRow.maskedParts.push(safe);
      }
      for (let i = 1; i < segs.length; i++) {
        rows.push(currentRow);
        origLine += 1;
        maskedLine += 1;
        currentRow = makeRow(origLine, maskedLine);
        if (segs[i]) {
          const safe = escapeHtml(segs[i]);
          currentRow.origParts.push(safe);
          currentRow.maskedParts.push(safe);
        }
      }
    };

    sorted.forEach((s, idx) => {
      if (s.orig_start < cursor || s.orig_end > origText.length) return;
      if (s.orig_start > cursor) {
        appendPlain(origText.slice(cursor, s.orig_start));
      }
      const origChunk = origText.slice(s.orig_start, s.orig_end);
      const maskedChunk = s.masked;
      const title = `[${s.category}] ${s.original} -> ${s.masked}`;
      const catCls = `hl-${escapeHtml(s.category)}`;
      currentRow.spanIndices.push(idx);
      currentRow.origParts.push(
        `<span class="hl-span ${catCls}" data-span-idx="${idx}" title="${escapeHtml(title)}">${escapeHtml(origChunk)}</span>`
      );
      currentRow.maskedParts.push(
        `<span class="hl-span ${catCls}" data-span-idx="${idx}" title="${escapeHtml(title)}">${escapeHtml(maskedChunk)}</span>`
      );
      const origNl = (origChunk.match(/\n/g) || []).length;
      const maskedNl = (maskedChunk.match(/\n/g) || []).length;
      origLine += origNl;
      maskedLine += maskedNl;
      currentRow.origLineEnd = origLine;
      currentRow.maskedLineEnd = maskedLine;
      cursor = s.orig_end;
    });

    if (cursor < origText.length) {
      appendPlain(origText.slice(cursor));
    }
    rows.push(currentRow);
    return rows;
  }

  function renderCompareView() {
    const tbody = $("compareTableBody");
    const statsEl = $("compareStats");
    tbody.innerHTML = "";

    if (state.mode !== "mask" || !state.lastOutputText) {
      statsEl.textContent = "";
      tbody.innerHTML =
        '<tr><td colspan="4" class="empty-hint">请先在「编辑-脱敏」模式下执行脱敏，即可查看左右同行对照。</td></tr>';
      return;
    }

    const rows = buildAlignedRows(state.lastInputText, state.lastSpans);
    const changedCount = rows.filter((r) => r.spanIndices.length > 0).length;
    statsEl.textContent = `共 ${rows.length} 行 · 含脱敏改动 ${changedCount} 行`;

    const frag = document.createDocumentFragment();
    rows.forEach((r) => {
      const tr = document.createElement("tr");
      if (r.spanIndices.length > 0) {
        tr.className = "row-changed";
      }
      const oLabel =
        r.origLineStart === r.origLineEnd
          ? String(r.origLineStart)
          : `${r.origLineStart}-${r.origLineEnd}`;
      const mLabel =
        r.maskedLineStart === r.maskedLineEnd
          ? String(r.maskedLineStart)
          : `${r.maskedLineStart}-${r.maskedLineEnd}`;
      tr.dataset.origLine = oLabel;
      tr.dataset.maskedLine = mLabel;
      tr.innerHTML = `
        <td class="ln-cell">${oLabel}</td>
        <td class="code-cell">${r.origParts.join("") || "&nbsp;"}</td>
        <td class="ln-cell">${mLabel}</td>
        <td class="code-cell">${r.maskedParts.join("") || "&nbsp;"}</td>
      `;
      frag.appendChild(tr);
    });
    tbody.appendChild(frag);
  }

  function jumpToMappingEntry(entry) {
    if (state.mode !== "mask" || !state.lastOutputText) {
      showToast("请先在「编辑-脱敏」模式下执行脱敏，再跳转定位", true);
      return;
    }
    const sorted = [...state.lastSpans].sort((a, b) => a.orig_start - b.orig_start);
    const matchedIndices = [];
    sorted.forEach((s, idx) => {
      if (s.original === entry.original || s.masked === entry.masked) {
        matchedIndices.push(idx);
      }
    });
    if (!matchedIndices.length) {
      showToast(`当前文本未命中 "${entry.original}"（仅存在于历史映射表）`, true);
      return;
    }

    if (state.jumpCursor.key === entry.original) {
      state.jumpCursor.index = (state.jumpCursor.index + 1) % matchedIndices.length;
    } else {
      state.jumpCursor = { key: entry.original, index: 0 };
    }
    const targetSpanIdx = matchedIndices[state.jumpCursor.index];

    if (state.viewMode !== "compare") {
      setViewMode("compare");
    }

    const tbody = $("compareTableBody");
    tbody.querySelectorAll(".jump-active").forEach((el) => el.classList.remove("jump-active"));

    const spans = tbody.querySelectorAll(`span[data-span-idx="${targetSpanIdx}"]`);
    if (!spans.length) {
      showToast("未在对照表中找到对应位置", true);
      return;
    }
    const tr = spans[0].closest("tr");
    if (tr) {
      tr.classList.add("jump-active");
      tr.scrollIntoView({ block: "center", behavior: "smooth" });
    }
    spans.forEach((sp) => sp.classList.add("jump-active"));
    const lineLabel = tr ? tr.dataset.origLine : "";
    showToast(
      `已跳转至第 ${lineLabel} 行：${entry.original} -> ${entry.masked}（${state.jumpCursor.index + 1}/${matchedIndices.length}）`
    );
  }

  function renderAudit() {
    const list = $("auditList");
    const badge = $("auditBadge");
    list.innerHTML = "";

    const active = state.lastSuspects.filter(
      (s) => !state.ignoredSuspects.has(`${s.kind}:${s.value}`)
    );
    const restoreWarnings = state.lastRestoreWarnings || [];
    const warnCount =
      active.filter((s) => s.severity === "warn").length + restoreWarnings.length;
    badge.textContent = String(warnCount);
    badge.classList.toggle("hidden", warnCount === 0);

    if (!active.length && !restoreWarnings.length) {
      list.innerHTML = '<div class="empty-hint">未发现可疑未脱敏残留项。</div>';
      return;
    }

    restoreWarnings.forEach((w) => {
      const div = document.createElement("div");
      div.className = "audit-item";
      div.innerHTML = `
        <div class="audit-meta">
          <div class="audit-val">${escapeHtml(w.location)} · ${escapeHtml(w.value)}</div>
          <div class="audit-reason">${escapeHtml(w.reason)} — ${escapeHtml(w.preview || "")}</div>
        </div>
      `;
      list.appendChild(div);
    });

    active.forEach((s) => {
      const div = document.createElement("div");
      div.className = `audit-item ${s.severity === "info" ? "info" : ""}`;
      div.innerHTML = `
        <div class="audit-meta">
          <div class="audit-val">L${s.line_no} · ${escapeHtml(s.value)}</div>
          <div class="audit-reason">${escapeHtml(s.reason)} — ${escapeHtml(s.line_preview)}</div>
        </div>
      `;
      const actions = document.createElement("div");
      actions.className = "audit-actions";

      const addCatBtn = (label, cat) => {
        const b = document.createElement("button");
        b.className = "btn btn-sm";
        b.type = "button";
        b.textContent = label;
        b.onclick = async () => {
          try {
            const res = await api(
              `/api/projects/${encodeURIComponent(state.currentProject.id)}/dictionary/add`,
              {
                method: "POST",
                body: JSON.stringify({ value: s.value, category: cat }),
              }
            );
            state.currentProject = res.project;
            renderDictionary();
            showToast(`已将 "${s.value}" 加入词典 [${cat}] 并重跑脱敏`);
            await runAction();
          } catch (err) {
            showToast(err.message, true);
          }
        };
        return b;
      };

      const ignoreBtn = document.createElement("button");
      ignoreBtn.className = "btn btn-sm";
      ignoreBtn.type = "button";
      ignoreBtn.textContent = "忽略";
      ignoreBtn.onclick = async () => {
        if (!state.currentProject) return;
        try {
          const auditData = await api(
            `/api/projects/${encodeURIComponent(state.currentProject.id)}/audit/ignore`,
            {
              method: "POST",
              body: JSON.stringify({
                kind: s.kind,
                value: s.value,
                reason: s.reason,
                line_no: s.line_no,
                line_preview: s.line_preview,
              }),
            }
          );
          applyAuditData(auditData);
          renderAudit();
          showToast("已忽略并保存至审计日志（可在审计日志中撤销）");
        } catch (err) {
          showToast(err.message, true);
        }
      };

      actions.append(
        addCatBtn("设为 ORG", "ORG"),
        addCatBtn("设为 PERSON", "PERSON"),
        addCatBtn("设为 CIRCUIT", "CIRCUIT"),
        ignoreBtn
      );
      div.appendChild(actions);
      list.appendChild(div);
    });
  }

  function switchTab(tab) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
    if (tab === "audit") $("tabAudit").classList.add("active");
    if (tab === "auditLog") $("tabAuditLog").classList.add("active");
    if (tab === "mapping") $("tabMapping").classList.add("active");
    if (tab === "dictionary") $("tabDictionary").classList.add("active");
  }

  function applyAuditData(data) {
    state.auditData = {
      ignored: (data && data.ignored) || [],
      logs: (data && data.logs) || [],
    };
    state.ignoredSuspects = new Set(
      state.auditData.ignored.map((item) => `${item.kind}:${item.value}`)
    );
    $("auditLogBadge").textContent = String(state.auditData.logs.length);
    renderAuditLog();
  }

  async function loadAuditData() {
    if (!state.currentProject) return;
    const data = await api(`/api/projects/${encodeURIComponent(state.currentProject.id)}/audit`);
    applyAuditData(data);
    renderAudit();
  }

  function renderAuditLog() {
    const ignoredUl = $("ignoredAuditList");
    ignoredUl.innerHTML = "";
    const ignored = state.auditData.ignored || [];
    if (!ignored.length) {
      ignoredUl.innerHTML = '<li class="empty-hint">暂无已忽略项</li>';
    } else {
      ignored.forEach((item) => {
        const li = document.createElement("li");
        const span = document.createElement("span");
        const linePrefix = item.line_no ? `L${item.line_no} · ` : "";
        span.innerHTML = `${escapeHtml(linePrefix + item.value)}<span class="item-cat">[${escapeHtml(item.kind)}]</span>`;
        const restoreBtn = document.createElement("button");
        restoreBtn.className = "btn btn-sm";
        restoreBtn.type = "button";
        restoreBtn.textContent = "撤销忽略";
        restoreBtn.onclick = async () => {
          if (!state.currentProject) return;
          const data = await api(
            `/api/projects/${encodeURIComponent(state.currentProject.id)}/audit/unignore`,
            {
              method: "POST",
              body: JSON.stringify({ kind: item.kind, value: item.value }),
            }
          );
          applyAuditData(data);
          renderAudit();
          showToast(`已恢复审计提醒 "${item.value}"`);
        };
        li.append(span, restoreBtn);
        ignoredUl.appendChild(li);
      });
    }

    const histEl = $("auditHistoryList");
    histEl.innerHTML = "";
    const logs = state.auditData.logs || [];
    if (!logs.length) {
      histEl.innerHTML = '<div class="empty-hint">暂无已保存的审计日志</div>';
      return;
    }
    const eventLabels = {
      mask: "脱敏扫描",
      manual_save: "手动保存",
      ignore: "忽略告警",
      unignore: "撤销忽略",
      dict_add: "加入词典",
    };
    logs.forEach((log) => {
      const div = document.createElement("div");
      div.className = "audit-log-entry";
      const label = eventLabels[log.event] || log.event;
      const suspects = log.suspects || [];
      let bodyHtml = "";
      if (suspects.length) {
        bodyHtml = suspects
          .map(
            (s) =>
              `<div class="audit-log-line">L${s.line_no} · ${escapeHtml(s.value)} — ${escapeHtml(s.reason)}</div>`
          )
          .join("");
      } else if (log.detail) {
        const d = log.detail;
        const text = d.value
          ? `${d.value}${d.category ? ` [${d.category}]` : ""}${d.kind ? ` (${d.kind})` : ""}`
          : d.note || JSON.stringify(d);
        bodyHtml = `<div class="audit-log-line">${escapeHtml(text)}</div>`;
      } else {
        bodyHtml = '<div class="audit-log-line">无告警项</div>';
      }
      div.innerHTML = `
        <div class="audit-log-head">
          <span class="audit-log-event">${escapeHtml(label)}${suspects.length ? ` (${suspects.length} 条)` : ""}</span>
          <span class="audit-log-time">${escapeHtml(log.timestamp || "")}</span>
        </div>
        <div class="audit-log-suspects">${bodyHtml}</div>
      `;
      histEl.appendChild(div);
    });
  }

  async function runAction() {
    if (!state.currentProject) return;
    const text = $("inputText").value;
    if (!text.trim()) {
      showToast("请先输入或粘贴文本", true);
      return;
    }

    try {
      if (state.mode === "mask") {
        const data = await api("/api/mask", {
          method: "POST",
          body: JSON.stringify({
            project_id: state.currentProject.id,
            text,
            vendors: getSelectedVendors(),
            ip_mode: $("ipModeSelect").value,
            mask_description: $("maskDescCheck").checked,
            one_way_secrets: $("oneWaySecretsCheck").checked,
            omit_cert_chain: $("omitCertChainCheck").checked,
          }),
        });
        state.lastInputText = text;
        state.lastOutputText = data.masked_text || "";
        state.lastSpans = data.spans || [];
        state.lastSuspects = data.suspects || [];
        state.lastRestoreWarnings = [];
        state.lastSummary = data.summary || {};
        state.jumpCursor = { key: "", index: -1 };
        const sum = state.lastSummary;
        $("summaryStats").textContent = `已替换 ${sum.total_replacements || 0} 处 · 风险告警 ${sum.suspect_count || 0} 条`;
        renderOutput();
        if (state.viewMode === "compare") {
          renderCompareView();
        }
        renderAudit();
        await Promise.all([loadMapping(), loadAuditData()]);
        showToast("脱敏完成");
      } else {
        const data = await api("/api/restore", {
          method: "POST",
          body: JSON.stringify({
            project_id: state.currentProject.id,
            text,
          }),
        });
        state.lastInputText = text;
        state.lastOutputText = data.restored_text || "";
        state.lastSpans = [];
        state.lastSuspects = [];
        state.lastRestoreWarnings = data.residual_warnings || [];
        state.jumpCursor = { key: "", index: -1 };
        const bucketCnt = data.bucket_restored_count || 0;
        const warnCnt = state.lastRestoreWarnings.length;
        $("summaryStats").textContent = `已还原 ${data.restored_count || 0} 处（网段反推 ${bucketCnt} 处）${warnCnt ? ` · 残余待核查 ${warnCnt} 处` : ""}`;
        renderOutput();
        if (state.viewMode === "compare") {
          setViewMode("edit");
        }
        renderAudit();
        showToast(`还原完成，共恢复 ${data.restored_count || 0} 处`);
      }
    } catch (err) {
      showToast(`处理失败: ${err.message}`, true);
    }
  }

  async function copyOutput() {
    const text = state.lastOutputText;
    if (!text) {
      showToast("当前没有可复制的结果", true);
      return;
    }
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        await api("/api/clipboard", {
          method: "POST",
          body: JSON.stringify({ text }),
        });
      }
      showToast("已复制到剪贴板");
    } catch {
      try {
        await api("/api/clipboard", {
          method: "POST",
          body: JSON.stringify({ text }),
        });
        showToast("已复制到剪贴板");
      } catch (err) {
        showToast(`复制失败: ${err.message}`, true);
      }
    }
  }

  async function pasteAndRun() {
    try {
      const data = await api("/api/clipboard");
      $("inputText").value = data.text || "";
      if (!$("inputText").value.trim()) {
        showToast("剪贴板为空", true);
        return;
      }
      await runAction();
    } catch (err) {
      showToast(`读取剪贴板失败: ${err.message}`, true);
    }
  }

  async function loadSample(vendor) {
    try {
      const data = await api(`/api/samples/${vendor}`);
      $("inputText").value = data.text || "";
      if (vendor === "cisco") {
        const ciscoBox = document.querySelector('#vendorGroup input[value="cisco"]');
        if (ciscoBox) ciscoBox.checked = true;
      }
      setMode("mask");
      setViewMode("edit");
      showToast(`已加载 ${vendor.toUpperCase()} 示例配置`);
    } catch (err) {
      showToast(`加载示例失败: ${err.message}`, true);
    }
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function downloadBase64Xlsx(filename, b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const blob = new Blob([bytes], {
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function handleXlsxFile(file) {
    if (!state.currentProject || !file) return;
    try {
      const buf = await file.arrayBuffer();
      const content_base64 = arrayBufferToBase64(buf);
      if (state.mode === "mask") {
        const data = await api("/api/mask/xlsx", {
          method: "POST",
          body: JSON.stringify({
            project_id: state.currentProject.id,
            filename: file.name,
            content_base64,
            vendors: getSelectedVendors(),
            ip_mode: $("ipModeSelect").value,
            mask_description: $("maskDescCheck").checked,
            one_way_secrets: $("oneWaySecretsCheck").checked,
            omit_cert_chain: $("omitCertChainCheck").checked,
          }),
        });
        downloadBase64Xlsx(data.filename, data.content_base64);
        state.lastSuspects = data.suspects || [];
        state.lastRestoreWarnings = [];
        const sum = data.summary || {};
        $("summaryStats").textContent = `Excel 脱敏完成：替换 ${sum.total_replacements || 0} 处 · 风险告警 ${sum.suspect_count || 0} 条`;
        renderAudit();
        await Promise.all([loadMapping(), loadAuditData()]);
        showToast(`已生成脱敏文件 ${data.filename}`);
      } else {
        const data = await api("/api/restore/xlsx", {
          method: "POST",
          body: JSON.stringify({
            project_id: state.currentProject.id,
            filename: file.name,
            content_base64,
          }),
        });
        downloadBase64Xlsx(data.filename, data.content_base64);
        state.lastSuspects = [];
        state.lastRestoreWarnings = data.residual_warnings || [];
        const exactCnt = (data.restored_count || 0) - (data.bucket_restored_count || 0);
        const bucketCnt = data.bucket_restored_count || 0;
        const warnCnt = state.lastRestoreWarnings.length;
        $("summaryStats").textContent = `Excel 还原完成：精确 ${exactCnt} 处 · 网段反推 ${bucketCnt} 处 · 残余待核查 ${warnCnt} 处`;
        renderAudit();
        await loadAuditData();
        showToast(`已导出还原文件 ${data.filename}`);
      }
    } catch (err) {
      showToast(`Excel 处理失败: ${err.message}`, true);
    }
  }

  function setMode(mode) {
    state.mode = mode;
    $("modeMaskBtn").classList.toggle("active", mode === "mask");
    $("modeRestoreBtn").classList.toggle("active", mode === "restore");
    $("runActionBtn").textContent = mode === "mask" ? "执行脱敏" : "执行还原";
    $("xlsxActionBtn").textContent = mode === "mask" ? "导入 .xlsx 脱敏" : "导入 .xlsx 还原导回";
    $("vendorGroup").classList.toggle("hidden", mode === "restore");
    $("maskOptionsGroup").classList.toggle("hidden", mode === "restore");
    if (mode === "restore" && state.viewMode === "compare") {
      setViewMode("edit");
    }
  }

  function bindEvents() {
    $("viewEditBtn").addEventListener("click", () => setViewMode("edit"));
    $("viewCompareBtn").addEventListener("click", () => setViewMode("compare"));
    $("compareBackEditBtn").addEventListener("click", () => setViewMode("edit"));
    $("compareCopyOutputBtn").addEventListener("click", copyOutput);
    $("projectSelect").addEventListener("change", (e) => loadProjectDetail(e.target.value));
    $("modeMaskBtn").addEventListener("click", () => setMode("mask"));
    $("modeRestoreBtn").addEventListener("click", () => setMode("restore"));
    $("runActionBtn").addEventListener("click", runAction);
    $("xlsxActionBtn").addEventListener("click", () => $("xlsxFileInput").click());
    $("xlsxFileInput").addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) {
        await handleXlsxFile(file);
        e.target.value = "";
      }
    });
    $("pasteAndRunBtn").addEventListener("click", pasteAndRun);
    $("copyOutputBtn").addEventListener("click", copyOutput);
    $("clearInputBtn").addEventListener("click", () => {
      $("inputText").value = "";
      state.lastInputText = "";
      state.lastOutputText = "";
      state.lastSpans = [];
      state.lastSuspects = [];
      state.lastRestoreWarnings = [];
      state.jumpCursor = { key: "", index: -1 };
      $("summaryStats").textContent = "";
      renderOutput();
      renderCompareView();
      renderAudit();
      renderMappingTable();
    });

    $("sampleHuaweiBtn").addEventListener("click", () => loadSample("huawei"));
    $("sampleH3cBtn").addEventListener("click", () => loadSample("h3c"));
    $("sampleCiscoBtn").addEventListener("click", () => loadSample("cisco"));

    $("toggleHighlightBtn").addEventListener("click", () => {
      state.highlight = !state.highlight;
      $("toggleHighlightBtn").textContent = `高亮: ${state.highlight ? "开" : "关"}`;
      renderOutput();
    });

    document.querySelectorAll('#vendorGroup input[type="checkbox"]').forEach((cb) => {
      cb.addEventListener("change", saveCurrentProjectSettings);
    });
    $("ipModeSelect").addEventListener("change", saveCurrentProjectSettings);
    $("maskDescCheck").addEventListener("change", saveCurrentProjectSettings);
    $("oneWaySecretsCheck").addEventListener("change", saveCurrentProjectSettings);
    $("omitCertChainCheck").addEventListener("change", saveCurrentProjectSettings);

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("jumpToAuditLogBtn").addEventListener("click", () => switchTab("auditLog"));
    $("backToAuditBtn").addEventListener("click", () => switchTab("audit"));
    $("saveAuditLogBtn").addEventListener("click", async () => {
      if (!state.currentProject) return;
      try {
        const data = await api(
          `/api/projects/${encodeURIComponent(state.currentProject.id)}/audit/log`,
          {
            method: "POST",
            body: JSON.stringify({
              suspects: state.lastSuspects,
              summary: state.lastSummary,
              note: "手动保存审计快照",
            }),
          }
        );
        applyAuditData(data);
        switchTab("auditLog");
        showToast("已保存当前审计日志并跳转");
      } catch (err) {
        showToast(err.message, true);
      }
    });
    $("refreshAuditLogBtn").addEventListener("click", loadAuditData);
    $("clearAuditLogBtn").addEventListener("click", async () => {
      if (!state.currentProject) return;
      if (!confirm("确定清空当前项目的审计日志记录吗？（已忽略项列表会保留）")) return;
      const data = await api(
        `/api/projects/${encodeURIComponent(state.currentProject.id)}/audit`,
        { method: "DELETE" }
      );
      applyAuditData(data);
      showToast("历史审计日志已清空");
    });
    $("exportAuditLogBtn").addEventListener("click", () => {
      if (!state.currentProject) return;
      const blob = new Blob([JSON.stringify(state.auditData, null, 2)], {
        type: "application/json;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${state.currentProject.id}.audit.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast("审计日志已导出");
    });

    $("mappingSearch").addEventListener("input", renderMappingTable);
    $("refreshMappingBtn").addEventListener("click", loadMapping);
    $("clearMappingBtn").addEventListener("click", async () => {
      if (!state.currentProject) return;
      if (!confirm("确定清空当前项目的全部映射记录吗？清空后将无法还原历史脱敏文本。")) return;
      await api(`/api/projects/${encodeURIComponent(state.currentProject.id)}/mapping`, {
        method: "DELETE",
      });
      await loadMapping();
      showToast("映射表已清空");
    });

    $("addDictForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.currentProject) return;
      const value = $("dictValueInput").value.trim();
      const category = $("dictCategorySelect").value;
      if (!value) return;
      const res = await api(
        `/api/projects/${encodeURIComponent(state.currentProject.id)}/dictionary/add`,
        { method: "POST", body: JSON.stringify({ value, category }) }
      );
      state.currentProject = res.project;
      $("dictValueInput").value = "";
      renderDictionary();
      await loadAuditData();
      showToast(`已添加词典词 "${value}"`);
    });

    $("addWhitelistForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.currentProject) return;
      const value = $("whitelistValueInput").value.trim();
      if (!value) return;
      if (!state.currentProject.extra_whitelist.includes(value)) {
        state.currentProject.extra_whitelist.push(value);
        await saveCurrentProjectSettings();
      }
      $("whitelistValueInput").value = "";
      showToast(`已添加白名单 "${value}"`);
    });

    // New project modal
    $("newProjectBtn").addEventListener("click", () => {
      $("newProjectModal").classList.remove("hidden");
      $("newProjectName").focus();
    });
    $("cancelNewProjectBtn").addEventListener("click", () => {
      $("newProjectModal").classList.add("hidden");
    });
    $("newProjectForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = $("newProjectName").value.trim();
      const id = $("newProjectId").value.trim() || undefined;
      const ip_mode = $("newProjectIpMode").value;
      try {
        const res = await api("/api/projects", {
          method: "POST",
          body: JSON.stringify({ name, id, ip_mode, vendors: ["huawei", "h3c"] }),
        });
        $("newProjectModal").classList.add("hidden");
        $("newProjectForm").reset();
        await loadProjects(res.project.id);
        showToast(`已创建项目 "${res.project.name}"`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Shortcuts
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        e.preventDefault();
        runAction();
      } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "c") {
        const sel = window.getSelection();
        if (!sel || !sel.toString()) {
          e.preventDefault();
          copyOutput();
        }
      }
    });
  }

  bindEvents();
  loadProjects().catch((err) => showToast(`初始化失败: ${err.message}`, true));
})();
