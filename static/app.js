(() => {
  "use strict";

  const TAB_STORAGE_KEY = "ndcs_tab_id";
  let tabId = sessionStorage.getItem(TAB_STORAGE_KEY);
  if (!tabId) {
    tabId =
      window.crypto && typeof window.crypto.randomUUID === "function"
        ? window.crypto.randomUUID()
        : "tab-" + Math.random().toString(36).slice(2, 14);
    sessionStorage.setItem(TAB_STORAGE_KEY, tabId);
  }

  const state = {
    csrfToken: "",
    hasAdmin: true,
    admin: null,
    actions: {},
    deviceTypes: [],
    connState: "Offline", // Offline | Connecting... | Online
    busy: false,
    pollTimer: null,
    paramInputs: {},
    multiMode: false,
  };

  const $ = (id) => document.getElementById(id);

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign(
      { "X-Tab-Id": tabId },
      options.headers || {}
    );
    if (method !== "GET" && method !== "HEAD") {
      headers["X-CSRF-Token"] = state.csrfToken;
      if (options.body && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
    }
    const resp = await fetch(url, {
      method,
      headers,
      body: options.body,
      credentials: "same-origin",
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const err = new Error(data.error || `HTTP ${resp.status}`);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function appendLog(text, tag = null) {
    const term = $("log-terminal");
    const line = document.createElement("div");
    line.className = "log-line";
    if (tag === "ok" || tag === "err") {
      line.classList.add(tag);
    }
    if (typeof text === "string" && text.startsWith("   ")) {
      line.classList.add("indent");
    }
    line.textContent = text;
    term.appendChild(line);
    term.scrollTop = term.scrollHeight;
  }

  function resetLog() {
    const term = $("log-terminal");
    term.textContent = "";
    appendLog("LOG TERMINAL (Console Output)");
  }

  function setStatus(nextState) {
    state.connState = nextState;
    const dot = $("status-dot");
    const txt = $("status-text");
    dot.classList.remove("offline", "online", "connecting");
    if (nextState === "Online") {
      dot.classList.add("online");
    } else if (nextState === "Connecting...") {
      dot.classList.add("connecting");
    } else {
      dot.classList.add("offline");
    }
    txt.textContent = nextState;

    const isOffline = nextState === "Offline";
    const isOnline = nextState === "Online";
    $("btn-connect").disabled = !isOffline || state.busy;
    $("btn-disconnect").disabled = !isOnline;
    updateExecuteButton();

    ["conn-ip", "conn-port", "conn-user", "conn-pass", "conn-type"].forEach(
      (id) => {
        $(id).disabled = !isOffline;
      }
    );
  }

  function updateExecuteButton() {
    const canTarget = state.multiMode || state.connState === "Online";
    $("btn-execute").disabled = !canTarget || state.busy;
  }

  // ---- Multi-device target selection
  async function loadMultiTargets() {
    const list = $("multi-list");
    const previouslyChecked = new Set(
      Array.from(list.querySelectorAll("input:checked")).map((el) => el.value)
    );
    list.textContent = "";
    try {
      const res = await apiFetch("/api/sessions");
      const sessions = res.sessions || [];
      if (!sessions.length) {
        const empty = document.createElement("div");
        empty.className = "param-hint";
        empty.textContent = "ยังไม่มีอุปกรณ์ที่เชื่อมต่ออยู่";
        list.appendChild(empty);
        return;
      }
      for (const s of sessions) {
        const row = document.createElement("label");
        row.className = "multi-item";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.value = s.tab_id;
        cb.checked = previouslyChecked.has(s.tab_id) || s.tab_id === tabId;
        row.appendChild(cb);
        const text = document.createElement("span");
        const mine = s.tab_id === tabId ? " (this window)" : "";
        text.textContent = `${s.hostname} - ${s.host}:${s.port} [${s.device_type}]${mine}`;
        row.appendChild(text);
        list.appendChild(row);
      }
    } catch (err) {
      appendLog(`> Error: ${err.message}`, "err");
    }
  }

  function selectedTargets() {
    return Array.from($("multi-list").querySelectorAll("input:checked")).map(
      (el) => el.value
    );
  }

  function renderActionFields() {
    const actionName = $("select-action").value;
    const spec = state.actions[actionName];
    const container = $("action-params");
    container.textContent = "";
    state.paramInputs = {};
    if (!spec) {
      return;
    }

    for (const field of spec.fields) {
      const row = document.createElement("div");
      row.className = "param-row";

      const lbl = document.createElement("label");
      const inputId = `param-${field.key}`;
      lbl.htmlFor = inputId;
      lbl.textContent = `${field.label} :`;
      row.appendChild(lbl);

      let inputEl;
      if (field.kind === "combo") {
        inputEl = document.createElement("select");
        for (const optVal of field.default) {
          const opt = document.createElement("option");
          opt.value = optVal;
          opt.textContent = optVal;
          inputEl.appendChild(opt);
        }
      } else {
        inputEl = document.createElement("input");
        inputEl.type = "text";
        inputEl.value = field.default || "";
      }
      inputEl.id = inputId;
      row.appendChild(inputEl);
      state.paramInputs[field.key] = inputEl;

      if (field.hint) {
        const hint = document.createElement("span");
        hint.className = "param-hint";
        hint.textContent = field.hint;
        row.appendChild(hint);
      }

      container.appendChild(row);
    }
  }

  function showAuthScreen(hasAdmin, tokenRequired = false) {
    state.hasAdmin = hasAdmin;
    $("app-shell").hidden = true;
    $("auth-screen").hidden = false;
    $("auth-error").hidden = true;

    const isRegister = !hasAdmin;
    $("auth-title").textContent = isRegister
      ? "Create Administrator Account"
      : "Administrator Login";
    $("auth-submit").textContent = isRegister ? "Create Account" : "Login";
    $("auth-name-row").hidden = !isRegister;
    $("auth-confirm-row").hidden = !isRegister;
    $("auth-name").required = isRegister;
    $("auth-confirm").required = isRegister;
    const needToken = isRegister && tokenRequired;
    $("auth-token-row").hidden = !needToken;
    $("auth-token").required = needToken;
    const hint = $("auth-hint");
    hint.hidden = !needToken;
    hint.textContent = needToken
      ? "ยังไม่มีผู้ดูแลระบบ: กรอก Setup Token (NDCS_SETUP_TOKEN) หรือสร้างบัญชีบน Server ด้วย python scripts/create_admin.py"
      : "";
    $("auth-username").focus();
  }

  async function showWorkspace(admin) {
    state.admin = admin;
    $("auth-screen").hidden = true;
    $("app-shell").hidden = false;
    const isOwner = admin.role === "owner";
    $("admin-label").textContent = `${isOwner ? "Owner" : "Admin"} : ${admin.name}`;
    $("btn-add-admin").hidden = !isOwner;
    resetLog();

    const meta = await apiFetch("/api/actions");
    state.deviceTypes = meta.device_types || [];
    state.actions = meta.actions || {};

    const typeSel = $("conn-type");
    typeSel.textContent = "";
    for (const label of state.deviceTypes) {
      const opt = document.createElement("option");
      opt.value = label;
      opt.textContent = label;
      typeSel.appendChild(opt);
    }

    const actionSel = $("select-action");
    actionSel.textContent = "";
    for (const actionName of Object.keys(state.actions)) {
      const opt = document.createElement("option");
      opt.value = actionName;
      opt.textContent = actionName;
      actionSel.appendChild(opt);
    }
    renderActionFields();

    const status = await apiFetch("/api/status");
    if (status.connected) {
      $("conn-ip").value = status.host || "";
      $("conn-port").value = String(status.port || 22);
      if (status.device_type) {
        $("conn-type").value = status.device_type;
      }
      setStatus("Online");
      appendLog(
        `> Active session restored (${status.hostname} / ${status.host}).`,
        "ok"
      );
    } else {
      setStatus("Offline");
    }
  }

  async function init() {
    try {
      const auth = await apiFetch("/api/auth/status");
      state.csrfToken = auth.csrf_token || "";
      if (auth.authenticated && auth.admin) {
        await showWorkspace(auth.admin);
      } else {
        showAuthScreen(Boolean(auth.has_admin), Boolean(auth.setup_token_required));
      }
    } catch (err) {
      appendLog(`> Error: ${err.message}`, "err");
    }
  }

  // Auth submit
  $("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = $("auth-error");
    errBox.hidden = true;

    const isRegister = !state.hasAdmin;
    const url = isRegister ? "/api/auth/register" : "/api/auth/login";
    const payload = {
      username: $("auth-username").value.trim(),
      password: $("auth-password").value,
    };
    if (isRegister) {
      payload.name = $("auth-name").value.trim();
      payload.confirm_password = $("auth-confirm").value;
      payload.setup_token = $("auth-token").value.trim();
    }

    try {
      const res = await apiFetch(url, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.csrfToken = res.csrf_token || state.csrfToken;
      $("auth-password").value = "";
      $("auth-confirm").value = "";
      $("auth-token").value = "";
      await showWorkspace(res.admin);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  });

  // Logout
  $("btn-logout").addEventListener("click", async () => {
    stopPolling();
    try {
      const res = await apiFetch("/api/auth/logout", { method: "POST" });
      state.csrfToken = res.csrf_token || state.csrfToken;
    } catch (_err) {
      // ignore
    }
    state.admin = null;
    setStatus("Offline");
    showAuthScreen(true);
  });

  // New Window -> opens a new browser tab with a fresh sessionStorage tab_id
  $("btn-new-window").addEventListener("click", () => {
    window.open(window.location.href, "_blank", "noopener");
  });

  // Connect (with SSH Host Key verification / Trust On First Use)
  function confirmHostKey(data) {
    const target = `${data.host}:${data.port}`;
    if (data.hostkey === "unknown") {
      return window.confirm(
        [
          `อุปกรณ์ ${target} ยังไม่เคยเชื่อมต่อกับระบบ`,
          "",
          `Host Key (${data.key_type}):`,
          data.fingerprint,
          "",
          "กรุณาตรวจสอบว่า fingerprint ตรงกับอุปกรณ์จริง",
          "(Cisco: show crypto key mypubkey rsa / show ip ssh)",
          "",
          "กด OK เพื่อเชื่อถือและบันทึก Host Key นี้",
        ].join("\n")
      );
    }
    if (data.hostkey === "mismatch" && data.can_replace) {
      return window.confirm(
        [
          `⚠ คำเตือนความปลอดภัย: Host Key ของ ${target} เปลี่ยนไป!`,
          "",
          `เดิม: ${(data.known_fingerprints || []).join(", ")}`,
          `ใหม่ (${data.key_type}): ${data.fingerprint}`,
          "",
          "อาจมีผู้ดักกลางทาง (Man-in-the-Middle) หรืออุปกรณ์ถูกติดตั้ง/รีเซ็ตใหม่",
          "กด OK เฉพาะเมื่อแน่ใจว่าอุปกรณ์ถูกเปลี่ยน Key จริง เพื่อแทนที่ Key เดิม",
        ].join("\n")
      );
    }
    return false;
  }

  async function doConnect(trustFingerprint = null) {
    const host = $("conn-ip").value.trim();
    const port = $("conn-port").value.trim();
    const payload = {
      host,
      port,
      username: $("conn-user").value.trim(),
      password: $("conn-pass").value,
      device_type: $("conn-type").value,
    };
    if (trustFingerprint) {
      payload.trust_fingerprint = trustFingerprint;
    }
    try {
      const res = await apiFetch("/api/connect", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (trustFingerprint) {
        appendLog(`> Host Key trusted: ${trustFingerprint}`, "ok");
      }
      appendLog(`> Login successful (${res.device_type}).`, "ok");
      if (res.warning) {
        appendLog(`> Warning: ${res.warning}`, "err");
      }
      state.busy = false;
      setStatus("Online");
    } catch (err) {
      const data = err.data || {};
      if (data.hostkey && !trustFingerprint) {
        appendLog(`> ${data.error}`, "err");
        appendLog(`   Host Key (${data.key_type}): ${data.fingerprint}`);
        if (confirmHostKey(data)) {
          appendLog("> Retrying with confirmed Host Key...");
          return doConnect(data.fingerprint);
        }
        if (data.hostkey === "mismatch" && !data.can_replace) {
          appendLog("> กรุณาติดต่อ Owner เพื่อตรวจสอบและยืนยัน Host Key ใหม่", "err");
        }
      } else {
        appendLog(`> Connection failed: ${err.message}`, "err");
      }
      state.busy = false;
      setStatus("Offline");
    }
  }

  $("btn-connect").addEventListener("click", async () => {
    if (state.busy) return;
    state.busy = true;
    setStatus("Connecting...");
    appendLog(`> Connecting to ${$("conn-ip").value.trim() || "-"}...`);
    await doConnect();
  });

  // Disconnect
  $("btn-disconnect").addEventListener("click", async () => {
    stopPolling();
    const host = $("conn-ip").value.trim();
    try {
      await apiFetch("/api/disconnect", { method: "POST" });
      appendLog(`> Disconnected from ${host || "device"}.`);
    } catch (err) {
      appendLog(`> Error: ${err.message}`, "err");
    }
    state.busy = false;
    setStatus("Offline");
  });

  // Select Action
  $("select-action").addEventListener("change", renderActionFields);

  // Multi-device mode
  $("multi-mode").addEventListener("change", () => {
    state.multiMode = $("multi-mode").checked;
    $("multi-panel").hidden = !state.multiMode;
    if (state.multiMode) loadMultiTargets();
    updateExecuteButton();
  });
  $("btn-multi-refresh").addEventListener("click", loadMultiTargets);
  $("btn-multi-all").addEventListener("click", () => {
    $("multi-list")
      .querySelectorAll("input[type=checkbox]")
      .forEach((el) => {
        el.checked = true;
      });
  });

  async function pollMultiJobs(jobs) {
    const pending = jobs.filter((j) => !j.done);
    await Promise.all(
      pending.map(async (job) => {
        try {
          const res = await apiFetch(
            `/api/log?job=${encodeURIComponent(job.job_id)}&since=${job.since}`
          );
          for (const line of res.lines || []) {
            appendLog(`[${job.label}] ${line.text}`, line.tag);
          }
          job.since = res.next_since;
          if (res.done) {
            job.done = true;
            job.success = res.success;
            if (res.connected === false && job.tab_id === tabId) {
              setStatus("Offline");
            }
          }
        } catch (err) {
          appendLog(`[${job.label}] Error: ${err.message}`, "err");
          job.done = true;
          job.success = false;
        }
      })
    );
    if (jobs.every((j) => j.done)) {
      const ok = jobs.filter((j) => j.success).length;
      appendLog(
        `> Multi-device summary: ${ok}/${jobs.length} succeeded`,
        ok === jobs.length ? "ok" : "err"
      );
      state.busy = false;
      setStatus(state.connState);
      return;
    }
    state.pollTimer = setTimeout(() => pollMultiJobs(jobs), 500);
  }

  async function executeMulti(action, values) {
    const targets = selectedTargets();
    if (!targets.length) {
      appendLog("> Error: กรุณาเลือกอุปกรณ์อย่างน้อย 1 เครื่อง", "err");
      return;
    }
    state.busy = true;
    updateExecuteButton();
    appendLog(`> Executing "${action}" on ${targets.length} device(s)...`);
    try {
      const res = await apiFetch("/api/execute-multi", {
        method: "POST",
        body: JSON.stringify({ action, values, tab_ids: targets }),
      });
      const jobs = [];
      for (const r of res.results || []) {
        const label = r.hostname ? `${r.hostname} ${r.host}` : r.tab_id;
        if (r.error) {
          appendLog(`[${label}] Skipped: ${r.error}`, "err");
        } else {
          jobs.push({ job_id: r.job_id, tab_id: r.tab_id, label, since: 0, done: false });
        }
      }
      if (!jobs.length) {
        state.busy = false;
        setStatus(state.connState);
        return;
      }
      pollMultiJobs(jobs);
    } catch (err) {
      for (const r of (err.data && err.data.results) || []) {
        appendLog(`[${r.hostname || r.tab_id}] Skipped: ${r.error}`, "err");
      }
      appendLog(`> Error: ${err.message}`, "err");
      state.busy = false;
      setStatus(state.connState);
    }
  }

  // Clear log
  $("btn-clear-log").addEventListener("click", () => {
    resetLog();
    renderActionFields();
  });

  function stopPolling() {
    if (state.pollTimer !== null) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  async function pollJob(jobId, since) {
    try {
      const res = await apiFetch(
        `/api/log?job=${encodeURIComponent(jobId)}&since=${since}`
      );
      for (const line of res.lines || []) {
        appendLog(line.text, line.tag);
      }
      if (res.done) {
        state.busy = false;
        if (res.connected === false) {
          setStatus("Offline");
        } else {
          setStatus(state.connState);
        }
        return;
      }
      state.pollTimer = setTimeout(() => pollJob(jobId, res.next_since), 500);
    } catch (err) {
      appendLog(`> Error: ${err.message}`, "err");
      state.busy = false;
      setStatus(state.connState);
    }
  }

  // Execute
  $("btn-execute").addEventListener("click", async () => {
    if (state.busy) return;
    const action = $("select-action").value;
    const values = {};
    for (const [k, el] of Object.entries(state.paramInputs)) {
      values[k] = el.value;
    }
    if (state.multiMode) {
      await executeMulti(action, values);
      return;
    }
    if (state.connState !== "Online") {
      appendLog("> Error: ยังไม่ได้เชื่อมต่ออุปกรณ์ กรุณากด Connect ก่อน", "err");
      return;
    }

    state.busy = true;
    $("btn-execute").disabled = true;

    try {
      const res = await apiFetch("/api/execute", {
        method: "POST",
        body: JSON.stringify({ action, values }),
      });
      pollJob(res.job_id, 0);
    } catch (err) {
      appendLog(`> Error: ${err.message}`, "err");
      state.busy = false;
      if (err.status === 409) {
        setStatus("Offline");
      } else {
        setStatus(state.connState);
      }
    }
  });

  // History Modal
  async function loadHistory() {
    const tbody = $("history-tbody");
    const out = $("history-output");
    tbody.textContent = "";
    out.textContent = "";

    try {
      const res = await apiFetch("/api/history?limit=300");
      $("history-title").textContent =
        res.scope === "own"
          ? "NDCS - Config History (เฉพาะของฉัน)"
          : "NDCS - Config History (ทั้งหมด)";
      for (const row of res.logs || []) {
        const tr = document.createElement("tr");
        const devText = row.hostname
          ? `${row.hostname} (${row.ip_address})`
          : row.ip_address;
        const cells = [
          row.action_time,
          row.admin_name,
          devText,
          row.template_name,
          row.status,
        ];
        cells.forEach((val, idx) => {
          const td = document.createElement("td");
          td.textContent = val || "-";
          if (idx === 4) {
            td.className = row.status === "Fail" ? "status-fail" : "status-ok";
          }
          tr.appendChild(td);
        });
        tr.addEventListener("click", () => {
          tbody
            .querySelectorAll("tr.selected")
            .forEach((el) => el.classList.remove("selected"));
          tr.classList.add("selected");
          out.textContent = row.cli_output || "";
        });
        tbody.appendChild(tr);
      }
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
    }
  }

  $("btn-history").addEventListener("click", () => {
    $("history-modal").hidden = false;
    loadHistory();
  });
  $("btn-history-refresh").addEventListener("click", loadHistory);
  $("btn-history-close").addEventListener("click", () => {
    $("history-modal").hidden = true;
  });

  // Manage Admins Modal (Owner only)
  async function loadAdmins() {
    const tbody = $("admin-tbody");
    tbody.textContent = "";
    try {
      const res = await apiFetch("/api/admins");
      for (const adm of res.admins || []) {
        const tr = document.createElement("tr");
        [adm.username, adm.name, adm.role].forEach((val) => {
          const td = document.createElement("td");
          td.textContent = val;
          tr.appendChild(td);
        });
        const tdAct = document.createElement("td");
        if (adm.role !== "owner") {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-small btn-danger";
          btn.textContent = "Delete";
          btn.addEventListener("click", async () => {
            if (!window.confirm(`ลบบัญชี ${adm.username} ?`)) return;
            try {
              await apiFetch(`/api/admins/${adm.admin_id}`, { method: "DELETE" });
              appendLog(`> Deleted administrator account: ${adm.username}`, "ok");
              loadAdmins();
            } catch (err) {
              $("add-admin-error").textContent = err.message;
              $("add-admin-error").hidden = false;
            }
          });
          tdAct.appendChild(btn);
        }
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    } catch (err) {
      $("add-admin-error").textContent = err.message;
      $("add-admin-error").hidden = false;
    }
  }

  $("btn-add-admin").addEventListener("click", () => {
    $("add-admin-error").hidden = true;
    $("add-admin-form").reset();
    $("add-admin-modal").hidden = false;
    loadAdmins();
  });
  $("btn-add-admin-close").addEventListener("click", () => {
    $("add-admin-modal").hidden = true;
  });
  $("add-admin-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = $("add-admin-error");
    errBox.hidden = true;
    try {
      const res = await apiFetch("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          name: $("new-admin-name").value.trim(),
          username: $("new-admin-user").value.trim(),
          password: $("new-admin-pass").value,
          confirm_password: $("new-admin-confirm").value,
        }),
      });
      state.csrfToken = res.csrf_token || state.csrfToken;
      $("add-admin-form").reset();
      appendLog(`> Created administrator account: ${res.admin.username}`, "ok");
      loadAdmins();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  });

  init();
})();
