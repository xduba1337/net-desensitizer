(function () {
  "use strict";

  const state = {
    projects: [],
    currentProject: null,
    mode: "mask",
    highlight: true,
    lastOutputText: "",
    lastSpans: [],
    lastSuspects: [],
    ignoredSuspects: new Set(),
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
    setSelectedVendors(state.currentProject.vendors);
    $("ipModeSelect").value = state.currentProject.ip_mode || "subnet_preserve";
    $("maskDescCheck").checked = Boolean(state.currentProject.mask_description);
    $("oneWaySecretsCheck").checked = Boolean(state.currentProject.one_way_secrets);
    renderDictionary();
    await loadMapping();
  }

  async function saveCurrentProjectSettings() {
    if (!state.currentProject) return;
    const payload = {
      ...state.currentProject,
      vendors: getSelectedVendors(),
      ip_mode: $("ipModeSelect").value,
      mask_description: $("maskDescCheck").checked,
      one_way_secrets: $("oneWaySecretsCheck").checked,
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
    filtered.forEach((e) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${escapeHtml(e.category)}</td><td>${escapeHtml(e.original)}</td><td>${escapeHtml(e.masked)}</td><td>${e.count}</td>`;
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

  function renderAudit() {
    const list = $("auditList");
    const badge = $("auditBadge");
    list.innerHTML = "";

    const active = state.lastSuspects.filter(
      (s) => !state.ignoredSuspects.has(`${s.kind}:${s.value}`)
    );
    const warnCount = active.filter((s) => s.severity === "warn").length;
    badge.textContent = String(warnCount);
    badge.classList.toggle("hidden", warnCount === 0);

    if (!active.length) {
      list.innerHTML = '<div class="empty-hint">未发现可疑未脱敏残留项。</div>';
      return;
    }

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
      ignoreBtn.onclick = () => {
        state.ignoredSuspects.add(`${s.kind}:${s.value}`);
        renderAudit();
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
          }),
        });
        state.lastOutputText = data.masked_text || "";
        state.lastSpans = data.spans || [];
        state.lastSuspects = data.suspects || [];
        const sum = data.summary || {};
        $("summaryStats").textContent = `已替换 ${sum.total_replacements || 0} 处 · 风险告警 ${sum.suspect_count || 0} 条`;
        renderOutput();
        renderAudit();
        await loadMapping();
        showToast("脱敏完成");
      } else {
        const data = await api("/api/restore", {
          method: "POST",
          body: JSON.stringify({
            project_id: state.currentProject.id,
            text,
          }),
        });
        state.lastOutputText = data.restored_text || "";
        state.lastSpans = [];
        state.lastSuspects = [];
        $("summaryStats").textContent = `已还原 ${data.restored_count || 0} 处`;
        renderOutput();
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
      showToast(`已加载 ${vendor.toUpperCase()} 示例配置`);
    } catch (err) {
      showToast(`加载示例失败: ${err.message}`, true);
    }
  }

  function setMode(mode) {
    state.mode = mode;
    $("modeMaskBtn").classList.toggle("active", mode === "mask");
    $("modeRestoreBtn").classList.toggle("active", mode === "restore");
    $("runActionBtn").textContent = mode === "mask" ? "执行脱敏" : "执行还原";
    $("vendorGroup").classList.toggle("hidden", mode === "restore");
    $("maskOptionsGroup").classList.toggle("hidden", mode === "restore");
  }

  function bindEvents() {
    $("projectSelect").addEventListener("change", (e) => loadProjectDetail(e.target.value));
    $("modeMaskBtn").addEventListener("click", () => setMode("mask"));
    $("modeRestoreBtn").addEventListener("click", () => setMode("restore"));
    $("runActionBtn").addEventListener("click", runAction);
    $("pasteAndRunBtn").addEventListener("click", pasteAndRun);
    $("copyOutputBtn").addEventListener("click", copyOutput);
    $("clearInputBtn").addEventListener("click", () => {
      $("inputText").value = "";
      state.lastOutputText = "";
      state.lastSpans = [];
      state.lastSuspects = [];
      $("summaryStats").textContent = "";
      renderOutput();
      renderAudit();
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

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
        btn.classList.add("active");
        const tab = btn.dataset.tab;
        if (tab === "audit") $("tabAudit").classList.add("active");
        if (tab === "mapping") $("tabMapping").classList.add("active");
        if (tab === "dictionary") $("tabDictionary").classList.add("active");
      });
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
