(() => {
  "use strict";

  let snap = null;
  let appVersion = "1.0.13";
  let lastScanRunning = false;
  let activeTab = "connect";
  let appsSubTab = "apps";
  let domainCategory = "direct";
  let serverSearch = "";
  let serverFilter = "all";
  let serverSort = "default";
  let subsExpanded = false;
  let advancedExpanded = false;
  let diagExpanded = false;
  let diagLogKind = "runner";
  let diagLogs = null;
  let availableUpdate = null;
  let updateDismissed = false;
  let updateInstalling = false;
  let updateChecking = false;
  let toastTimer = null;
  let rpcSeq = 1;
  const pendingRpc = new Map();

  const $ = (id) => document.getElementById(id);
  const dialog = $("app-dialog");
  const dialogTitle = $("dialog-title");
  const dialogBody = $("dialog-body");

  const SVG_GEAR = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`;
  const SVG_SPEEDOMETER = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/><circle cx="12" cy="14" r="1.4" fill="currentColor" stroke="none"/></svg>`;
  const SVG_REFRESH = `<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M16.5 4.5v4h-4"/><path d="M3.5 15.5v-4h4"/><path d="M5.1 7.3A6.5 6.5 0 0 1 16 8.5"/><path d="M14.9 12.7A6.5 6.5 0 0 1 4 11.5"/></svg>`;
  const SVG_CLOSE = `<svg width="13" height="13" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M5 5l10 10M15 5L5 15"/></svg>`;
  const SVG_TOAST_INFO = `<svg width="18" height="18" viewBox="0 0 20 20" fill="none"><circle cx="10" cy="10" r="9" fill="var(--toast-info-icon)"/><rect x="9.1" y="8.8" width="1.8" height="5.8" rx="0.9" fill="var(--on-filled)"/><circle cx="10" cy="6.1" r="1.05" fill="var(--on-filled)"/></svg>`;
  const SVG_TOAST_ERR = `<svg width="18" height="18" viewBox="0 0 20 20" fill="none"><circle cx="10" cy="10" r="9" fill="var(--toast-err-icon)"/><rect x="9.1" y="5.4" width="1.8" height="5.8" rx="0.9" fill="var(--on-filled)"/><circle cx="10" cy="13.9" r="1.05" fill="var(--on-filled)"/></svg>`;

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatSpeed(bps) {
    const n = Number(bps) || 0;
    if (n < 1024) return `${n} Б/с`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} КБ/с`;
    return `${(n / (1024 * 1024)).toFixed(1)} МБ/с`;
  }

  function formatBytes(b) {
    const n = Number(b) || 0;
    const kb = 1024;
    const mb = kb * 1024;
    const gb = mb * 1024;
    const tb = gb * 1024;
    if (n >= tb) return `${(n / tb).toFixed(2)} ТБ`;
    if (n >= gb) return `${(n / gb).toFixed(2)} ГБ`;
    if (n >= mb) return `${(n / mb).toFixed(0)} МБ`;
    return `${(n / kb).toFixed(0)} КБ`;
  }

  function formatDateShort(unixSec) {
    if (!unixSec) return "";
    const d = new Date(unixSec * 1000);
    const dd = String(d.getDate()).padStart(2, "0");
    const mm = String(d.getMonth() + 1).padStart(2, "0");
    const yyyy = d.getFullYear();
    return `${dd}.${mm}.${yyyy}`;
  }

  function rpc(cmd, payload = {}) {
    return new Promise((resolve, reject) => {
      const id = rpcSeq++;
      pendingRpc.set(id, { resolve, reject });
      window.ipc.postMessage(JSON.stringify({ id, cmd, payload }));
    });
  }

  window.__ambiRpcResolve = (id, ok, val) => {
    const entry = pendingRpc.get(id);
    if (!entry) return;
    pendingRpc.delete(id);
    if (ok) entry.resolve(val);
    else entry.reject(new Error(typeof val === "string" ? val : "Ошибка"));
  };

  function applySnapshot(nextSnap, isBoot = false) {
    const prevRunning = lastScanRunning;
    const nextScan = nextSnap && nextSnap.scan ? nextSnap.scan : null;
    const nextRunning = !!(nextScan && nextScan.running);
    snap = nextSnap;
    lastScanRunning = nextRunning;
    if (isBoot) {
      subsExpanded = !snap.subscriptions || snap.subscriptions.length === 0;
    }
    renderAll();
    if (!isBoot && prevRunning && !nextRunning && nextScan) {
      const phase = nextScan.phase || "";
      const msg = nextScan.message || "Проверка завершена";
      showNotice(phase === "error", msg);
    }
  }

  window.__ambiEvent = (type, data) => {
    if (type === "snapshot") {
      applySnapshot(data, false);
    } else if (type === "traffic" && snap) {
      snap.up_bps = data.up_bps || 0;
      snap.down_bps = data.down_bps || 0;
      snap.auto_failover_bypass = !!data.auto_failover_bypass;
      if (data.resolved_eu_now !== undefined) snap.resolved_eu_now = data.resolved_eu_now;
      if (data.resolved_ai_now !== undefined) snap.resolved_ai_now = data.resolved_ai_now;
      renderSidebarStatusOnly();
    } else if (type === "notice") {
      showNotice(!!data.is_err, data.text || "");
    } else if (type === "tun_conflicts") {
      openConflictModal(data.mode || "tun", data.report);
    } else if (type === "update_available") {
      availableUpdate = data;
      updateDismissed = false;
      renderUpdateBanner();
      if (activeTab === "settings") renderSettings();
    } else if (type === "deeplink") {
      openDeeplinkModal(data);
    }
  };

  function showNotice(isErr, text) {
    const bar = $("toast-bar");
    const txt = $("toast-text");
    const ico = $("toast-icon");
    if (!text) {
      bar.hidden = true;
      return;
    }
    txt.textContent = text;
    ico.innerHTML = isErr ? SVG_TOAST_ERR : SVG_TOAST_INFO;
    bar.className = `toast-float ${isErr ? "is-err" : "is-ok"}`;
    bar.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      bar.hidden = true;
    }, 5000);
  }

  $("toast-bar").addEventListener("click", () => {
    $("toast-bar").hidden = true;
  });

  $("update-banner-close").addEventListener("click", () => {
    updateDismissed = true;
    renderUpdateBanner();
  });

  $("update-banner-btn").addEventListener("click", async () => {
    if (!availableUpdate || updateInstalling) return;
    updateInstalling = true;
    renderUpdateBanner();
    showNotice(false, `Загрузка обновления Ambi v${availableUpdate.latestVersion}…`);
    try {
      await rpc("install_update", {});
    } catch (e) {
      updateInstalling = false;
      renderUpdateBanner();
      showNotice(true, `Ошибка установки обновления: ${e.message}`);
    }
  });

  function renderUpdateBanner() {
    const bar = $("update-banner");
    if (!availableUpdate || updateDismissed) {
      bar.hidden = true;
      return;
    }
    $("update-banner-text").textContent =
      `Доступно обновление Ambi v${availableUpdate.latestVersion} (текущая v${availableUpdate.currentVersion})`;
    const btn = $("update-banner-btn");
    btn.disabled = updateInstalling;
    btn.textContent = updateInstalling ? "Установка…" : "Обновить";
    bar.hidden = false;
  }

  // Native dialog fallback for closedby="any" when unsupported
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e, dlg) => {
      const r = dlg.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (e) => {
      pressedOutside = dialog.getAttribute("closedby") === "any" && outside(e, dialog);
    });
    dialog.addEventListener("pointerup", (e) => {
      if (pressedOutside && dialog.getAttribute("closedby") === "any" && outside(e, dialog)) {
        dialog.close();
      }
      pressedOutside = false;
    });
  }

  $("dialog-close").addEventListener("click", () => {
    if (dialog.getAttribute("closedby") !== "none") dialog.close();
  });

  dialog.addEventListener("close", () => {
    dialog.returnValue = "";
  });

  function showModal(title, html, { lockClose = false, onMount = null } = {}) {
    dialogTitle.textContent = title;
    dialogBody.innerHTML = html;
    dialog.setAttribute("closedby", lockClose ? "none" : "any");
    $("dialog-close").hidden = lockClose;
    if (!dialog.open) dialog.showModal();
    if (onMount) onMount(dialogBody);
  }

  function closeModal() {
    if (dialog.open) dialog.close();
  }

  // Preserves active input value/selection and scroll offset across background snapshot ticks.
  function withPreservedFocusAndScroll(container, renderFn) {
    const scrollHost = $("main-scroll");
    const prevScroll = scrollHost ? scrollHost.scrollTop : 0;
    const active = document.activeElement;
    let saved = null;
    if (active && container.contains(active) && active.id && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT")) {
      saved = {
        id: active.id,
        value: active.value,
        isText: active.tagName === "TEXTAREA" || (active.tagName === "INPUT" && ["text", "search", "url", "password"].includes(active.type)),
        selStart: active.selectionStart,
        selEnd: active.selectionEnd,
      };
    }
    renderFn();
    if (saved) {
      const next = $(saved.id);
      if (next) {
        if (saved.isText) next.value = saved.value;
        next.focus({ preventScroll: true });
        if (saved.isText && typeof saved.selStart === "number" && typeof saved.selEnd === "number") {
          try {
            next.setSelectionRange(saved.selStart, saved.selEnd);
          } catch {}
        }
      }
    }
    if (scrollHost) scrollHost.scrollTop = prevScroll;
  }

  function isBypassActive() {
    if (!snap || !snap.connected) return false;
    return !!snap.auto_failover_bypass || snap.active_scenario === "bypass";
  }

  function mascotStateName() {
    if (!snap || !snap.connected) return "off";
    return isBypassActive() ? "bypass" : "normal";
  }

  function nodeMetrics(node) {
    if (!snap || !snap.scan || !snap.scan.results) return null;
    return snap.scan.results[node.tag] || snap.scan.results[node.key] || null;
  }

  function isGeminiOk(m) {
    const s = m && m.gemini_status;
    return !!(s && (s.startsWith("ОК") || s.startsWith("OK")));
  }

  function geminiBadgeLabel(m) {
    if (!isGeminiOk(m)) return null;
    const s = m.gemini_status;
    const a = s.indexOf("(");
    const b = s.indexOf(")");
    if (a >= 0 && b > a + 1) return `Gemini · ${s.slice(a + 1, b)}`;
    return "Gemini";
  }

  function roleLabelRu(role) {
    switch (role) {
      case "eu": return "Основной";
      case "aius": return "ИИ";
      case "bypass": return "Обход";
      case "voice": return "Голос";
      case "direct": return "Скрыт";
      default: return "Другое";
    }
  }

  function pluralNodesRu(n) {
    const rem100 = n % 100;
    const rem10 = n % 10;
    if (rem100 >= 11 && rem100 <= 14) return `${n} узлов`;
    if (rem10 === 1) return `${n} узел`;
    if (rem10 >= 2 && rem10 <= 4) return `${n} узла`;
    return `${n} узлов`;
  }

  function renderSidebarStatusOnly() {
    if (!snap) return;
    $("brand-mascot").src = `http://ambi.localhost/mascot/${mascotStateName()}.svg`;
    const dot = $("sidebar-dot");
    dot.className = "status-dot";
    if (snap.busy) dot.classList.add("is-busy");
    else if (snap.connected) dot.classList.add(isBypassActive() ? "is-bypass" : "is-on");

    $("sidebar-status").textContent = snap.status_text;
    const modeLabel = (snap.active_mode || snap.mode) === "tun" ? "TUN" : "Proxy";
    if (snap.connected) {
      $("sidebar-mode").textContent = isBypassActive() ? `${modeLabel} · Автообход` : modeLabel;
      $("sidebar-speed").textContent = `↓ ${formatSpeed(snap.down_bps)}   ↑ ${formatSpeed(snap.up_bps)}`;
    } else {
      $("sidebar-mode").textContent = `Режим: ${modeLabel}`;
      $("sidebar-speed").textContent = "↓ 0 Б/с   ↑ 0 Б/с";
    }

    const failoverBadge = $("hero-failover-badge");
    if (failoverBadge) {
      failoverBadge.hidden = !(snap.connected && snap.auto_failover_bypass);
    }
  }

  function renderAll() {
    renderSidebarStatusOnly();
    renderUpdateBanner();
    if (activeTab === "connect") renderConnect();
    else if (activeTab === "servers") renderServers();
    else if (activeTab === "apps") renderApps();
    else if (activeTab === "settings") renderSettings();
  }

  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.tab === tab);
    });
    ["connect", "servers", "apps", "settings"].forEach((t) => {
      $(`tab-${t}`).hidden = t !== tab;
    });
    $("main-scroll").scrollTop = 0;
    if (tab === "settings" && diagExpanded && !diagLogs) {
      loadDiagnostics();
    }
    renderAll();
  }

  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.addEventListener("click", () => switchTab(b.dataset.tab));
  });

  // ── CONNECT TAB ────────────────────────────────────────────────────────────
  function renderConnect() {
    if (!snap) return;
    const el = $("tab-connect");
    const mode = snap.active_mode || snap.mode;
    const modeLabel =
      mode === "tun"
        ? snap.route_policy === "variant_a"
          ? "Только выбранные программы"
          : "Все программы"
        : "Системный прокси";

    const nodes = snap.nodes || [];
    const findNode = (tag) => (tag ? nodes.find((n) => n.tag === tag) : null);

    const hasStaleScanCache = nodes.some((n) => {
      if (n.role === "direct" || n.isReserve) return false;
      const m = nodeMetrics(n);
      return m && m.phase2_mbps != null && m.measured_via_bridge !== n.needsXrayBridge;
    });

    // Main route card
    const pinnedMainTag = snap.selected_bypass_tag || snap.selected_main_tag;
    const activeMain =
      findNode(pinnedMainTag) || findNode(snap.resolved_eu_now);
    let mainName = "Автовыбор";
    let mainCc = "EU";
    let mainMeta = hasStaleScanCache
      ? "Нужен повторный замер «Пинг и скорость»"
      : "Лучший по задержке и скорости · автообход";
    if (activeMain) {
      mainName = activeMain.displayName;
      mainCc = activeMain.countryCode;
      const m = nodeMetrics(activeMain);
      const parts = [];
      if (m?.ttfb_ms != null) parts.push(`${m.ttfb_ms} мс`);
      if (m?.phase2_mbps != null) parts.push(`${m.phase2_mbps.toFixed(1)} Мбит/с`);
      if (activeMain.role === "bypass") parts.push("Обход");
      if (parts.length) mainMeta = parts.join(" · ");
      else if (!pinnedMainTag && snap.auto_failover_bypass) mainMeta = "Автообход (резервный канал)";
    }

    // AI route card
    const activeAi =
      findNode(snap.selected_ai_tag) ||
      findNode(snap.resolved_ai_now) ||
      findNode(snap.auto_ai_tag) ||
      nodes.find((n) => isGeminiOk(nodeMetrics(n)) && !n.isReserve && n.role !== "bypass");
    let aiName = "Автовыбор ИИ";
    let aiCc = "";
    let aiMeta = "Gemini / ChatGPT";
    let aiBadge = null;
    if (activeAi) {
      aiName = activeAi.displayName;
      aiCc = activeAi.countryCode;
      const m = nodeMetrics(activeAi);
      aiBadge = geminiBadgeLabel(m);
      const parts = [];
      if (m?.ttfb_ms != null) parts.push(`${m.ttfb_ms} мс`);
      if (m?.phase2_mbps != null) parts.push(`${m.phase2_mbps.toFixed(1)} Мбит/с`);
      aiMeta = parts.length ? parts.join(" · ") : `ИИ · ${activeAi.countryCode}`;
    }

    const ctaLabel = snap.busy
      ? "Переключение…"
      : snap.connected
        ? "Отключить"
        : "Подключить";
    const ctaClass = snap.connected ? "btn btn-danger btn-danger-cta" : "btn btn-connect";

    let html = `
      <div class="hero">
        <img src="http://ambi.localhost/mascot/${mascotStateName()}.svg" width="76" height="54" alt="">
        <h1 class="hero-status">${esc(snap.status_text)}</h1>
        <div class="hero-sub">
          ${esc(modeLabel)}
          <span id="hero-failover-badge" class="badge is-warn" ${snap.connected && snap.auto_failover_bypass ? "" : "hidden"}>Автообход активен</span>
        </div>
        <button id="btn-connect-cta" type="button" class="${ctaClass}" ${snap.busy ? "disabled" : ""}>${ctaLabel}</button>
        <div class="segmented hero-policy">
          <button type="button" class="seg-btn ${snap.route_policy === "variant_a" ? "is-active" : ""}" data-policy="variant_a">Только выбранные (${snap.variant_a_count})</button>
          <button type="button" class="seg-btn ${snap.route_policy === "variant_b" ? "is-active" : ""}" data-policy="variant_b">Все, кроме исключений (${snap.variant_b_count})</button>
        </div>
      </div>

      <div class="routes-grid">
        <button id="card-route-main" type="button" class="route-card">
          <div>
            <div class="route-label">Основной маршрут</div>
            <div class="route-main">
              <img src="http://ambi.localhost/flag/${encodeURIComponent(mainCc)}.svg" width="18" height="18" alt="">
              <span>${esc(mainName)}</span>
            </div>
            <div class="route-meta num">${esc(mainMeta)}</div>
          </div>
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M7.5 4.5l5.5 5.5-5.5 5.5"/></svg>
        </button>

        <button id="card-route-ai" type="button" class="route-card">
          <div>
            <div class="route-label">ИИ и сервисы</div>
            <div class="route-main">
              ${
                aiCc
                  ? `<img src="http://ambi.localhost/flag/${encodeURIComponent(aiCc)}.svg" width="18" height="18" alt="">`
                  : `<img src="http://ambi.localhost/flag/GLOBE.svg" width="18" height="18" alt="">`
              }
              <span>${esc(aiName)}</span>
            </div>
            <div class="route-meta num">${aiBadge ? `<span class="badge is-ok">${esc(aiBadge)}</span>` : esc(aiMeta)}</div>
          </div>
          <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M7.5 4.5l5.5 5.5-5.5 5.5"/></svg>
        </button>
      </div>
    `;

    if (!snap.subscriptions || snap.subscriptions.length === 0) {
      html += `
        <div class="alert-banner">
          <span>Нет подписок. Скопируйте ссылку в буфер обмена и нажмите «+ Добавить подписку».</span>
          <button id="btn-empty-add-sub" type="button" class="btn btn-sm">+ Добавить подписку</button>
        </div>
      `;
    }
    if (snap.app_rules_dirty) {
      html += `
        <div class="alert-banner">
          <span>Список программ изменён — переподключитесь для применения.</span>
          <button id="btn-reconnect-dirty" type="button" class="btn btn-sm">Переподключить</button>
        </div>
      `;
    }
    if (snap.has_insecure_nodes && !snap.allow_insecure_tls) {
      html += `
        <div class="alert-banner">
          <span>Некоторые серверы в подписке требуют отключить проверку TLS-сертификата. По умолчанию это запрещено.</span>
          <button id="btn-allow-insecure-connect" type="button" class="btn btn-sm">Разрешить…</button>
        </div>
      `;
    }
    if (snap.last_error) {
      html += `<div class="alert-banner is-err"><span>${esc(snap.last_error)}</span></div>`;
    }

    withPreservedFocusAndScroll(el, () => {
      el.innerHTML = html;
    });

    $("btn-connect-cta").addEventListener("click", handleConnectToggle);
    $("card-route-main").addEventListener("click", () => openNodePicker("main"));
    $("card-route-ai").addEventListener("click", () => openNodePicker("ai"));
    el.querySelectorAll("[data-policy]").forEach((b) => {
      b.addEventListener("click", () => runAction("set_route_policy", { policy: b.dataset.policy }));
    });
    $("btn-empty-add-sub")?.addEventListener("click", handleQuickAddSub);
    $("btn-reconnect-dirty")?.addEventListener("click", () => runAction("reconnect_tun"));
    $("btn-allow-insecure-connect")?.addEventListener("click", openAllowInsecureTlsModal);
  }

  async function handleConnectToggle() {
    if (!snap || snap.busy) return;
    if (snap.connected) {
      await runAction("disconnect");
    } else {
      try {
        const res = await rpc("connect", { mode: snap.mode });
        if (res && res.conflicts) {
          openConflictModal(res.mode || snap.mode, res.report || res.conflicts);
        }
      } catch (e) {
        showNotice(true, e.message);
      }
    }
  }

  async function runAction(cmd, payload = {}, okMsg = null) {
    try {
      const res = await rpc(cmd, payload);
      if (okMsg) showNotice(false, okMsg);
      return res;
    } catch (e) {
      showNotice(true, e.message);
      return null;
    }
  }

  // ── SERVERS TAB ────────────────────────────────────────────────────────────
  function renderServers() {
    if (!snap) return;
    const el = $("tab-servers");
    const scanning = !!(snap.scan && snap.scan.running);
    const subs = snap.subscriptions || [];
    const nodes = (snap.nodes || []).filter((n) => n.role !== "direct");
    const q = serverSearch.trim().toLowerCase();

    let filtered = nodes.filter((n) => {
      if (serverFilter === "primary" && n.isReserve) return false;
      if (serverFilter === "reserve" && !n.isReserve) return false;
      if (serverFilter === "ai" && !isGeminiOk(nodeMetrics(n)) && n.role !== "aius") return false;
      if (serverFilter === "bypass" && n.role !== "bypass") return false;
      if (!q) return true;
      return (
        n.displayName.toLowerCase().includes(q) ||
        n.countryNameRu.toLowerCase().includes(q) ||
        n.countryCode.toLowerCase().includes(q) ||
        n.subscriptionName.toLowerCase().includes(q)
      );
    });

    if (serverSort === "ping") {
      filtered.sort((a, b) => (nodeMetrics(a)?.ttfb_ms ?? 9e9) - (nodeMetrics(b)?.ttfb_ms ?? 9e9));
    } else if (serverSort === "speed") {
      filtered.sort((a, b) => (nodeMetrics(b)?.phase2_mbps ?? -1) - (nodeMetrics(a)?.phase2_mbps ?? -1));
    }

    const currentMainSel = snap.selected_bypass_tag || snap.selected_main_tag;

    let html = `
      <div class="page-header">
        <h1 class="page-title">Серверы и подписки</h1>
        <div class="flex-row">
          <button id="btn-quick-sub" type="button" class="btn btn-primary btn-sm">+ Подписка</button>
          <button id="btn-refresh-all" type="button" class="btn btn-sm">Обновить все</button>
          ${
            scanning
              ? `<button id="btn-stop-scan" type="button" class="btn btn-danger btn-sm">Остановить тест</button>`
              : `<button id="btn-ping-scan" type="button" class="btn btn-sm">Пинг</button>
                 <button id="btn-speed-scan" type="button" class="btn btn-sm">Пинг и скорость</button>`
          }
        </div>
      </div>

      <button id="btn-toggle-subs" type="button" class="collapsible-header">
        <span>Подписки (${subs.length})</span>
        <span style="color:var(--text-muted);font-weight:500;font-size:12.5px">${subsExpanded ? "Свернуть" : "Показать"}</span>
      </button>
    `;

    if (subsExpanded) {
      if (subs.length === 0) {
        html += `<div class="panel muted-empty">Нет подписок. Скопируйте ссылку и нажмите «+ Подписка» или добавьте вручную.</div>`;
      } else {
        html += `<div class="subs-grid">`;
        for (const s of subs) {
          const subText = s.updated_at
            ? `${pluralNodesRu(s.node_count)} · обновлена ${formatDateShort(s.updated_at)}`
            : pluralNodesRu(s.node_count);
          let quotaHtml = "";
          if (s.userinfo) {
            const left = s.userinfo.total_bytes > 0
              ? `Использовано ${formatBytes(s.userinfo.used_bytes)} / ${formatBytes(s.userinfo.total_bytes)}`
              : "Безлимит по трафику";
            const right = s.userinfo.expire_at ? `До ${formatDateShort(s.userinfo.expire_at)}` : "";
            const pct = s.userinfo.total_bytes > 0
              ? Math.min(100, (s.userinfo.used_bytes / s.userinfo.total_bytes) * 100)
              : 0;
            quotaHtml = `
              <div class="flex-row num" style="justify-content:space-between;font-size:12px;color:var(--text-secondary)">
                <span>${left}</span><span>${right}</span>
              </div>
              ${s.userinfo.total_bytes > 0 ? `<div class="progress-track"><div class="progress-fill" style="width:${pct.toFixed(1)}%"></div></div>` : ""}
            `;
          } else if (!s.has_url) {
            quotaHtml = `<div style="font-size:12px;color:var(--text-muted)">Ручной список узлов</div>`;
          }
          html += `
            <div class="sub-card">
              <div class="sub-head">
                <span class="sub-title">${esc(s.name)}</span>
                <div class="flex-row">
                  ${s.priority === "reserve" ? `<span class="badge is-warn">Резерв</span>` : ""}
                  ${s.has_url ? `<button type="button" class="btn-square" data-sub-refresh="${esc(s.id)}" title="Обновить">${SVG_REFRESH}</button>` : ""}
                  <button type="button" class="btn-square" data-sub-edit="${esc(s.id)}" title="Настроить">${SVG_GEAR}</button>
                  <button type="button" class="btn-square is-danger" data-sub-del="${esc(s.id)}" data-sub-name="${esc(s.name)}" title="Удалить">${SVG_CLOSE}</button>
                </div>
              </div>
              <div style="font-size:12px;color:var(--text-secondary)">${esc(subText)}</div>
              ${quotaHtml}
              ${s.last_error ? `<div class="sub-error">${esc(s.last_error)}</div>` : ""}
            </div>
          `;
        }
        html += `</div>`;
      }
      html += `<div><button id="btn-manual-sub" type="button" class="btn btn-sm">Добавить подписку вручную…</button></div>`;
    }

    if (scanning) {
      const done = snap.scan.completed ?? snap.scan.done ?? 0;
      const total = Math.max(1, snap.scan.total || 1);
      const pct = Math.min(100, (done / total) * 100);
      html += `
        <div class="panel" style="display:flex;flex-direction:column;gap:8px">
          <div class="flex-row num" style="justify-content:space-between;font-size:12.5px;color:var(--text-secondary)">
            <span>${esc(snap.scan.message || "Проверка серверов…")}</span>
            <span>${done}/${snap.scan.total}</span>
          </div>
          <div class="progress-track"><div class="progress-fill" style="width:${pct.toFixed(1)}%"></div></div>
        </div>
      `;
    }

    html += `
      <div class="toolbar">
        <input id="srv-search" type="search" class="input input-search" placeholder="Поиск сервера или страны…" value="${esc(serverSearch)}">
        <div class="pills">
          ${[
            ["all", "Все"],
            ["primary", "Основные"],
            ["reserve", "Резерв"],
            ["ai", "ИИ"],
            ["bypass", "Обход"],
          ].map(([k, lbl]) => `<button type="button" class="pill-btn ${serverFilter === k ? "is-active" : ""}" data-filter="${k}">${lbl}</button>`).join("")}
        </div>
        <select id="srv-sort" class="input" style="width:auto">
          <option value="default" ${serverSort === "default" ? "selected" : ""}>По порядку</option>
          <option value="ping" ${serverSort === "ping" ? "selected" : ""}>По пингу</option>
          <option value="speed" ${serverSort === "speed" ? "selected" : ""}>По скорости</option>
        </select>
      </div>
    `;

    if (filtered.length === 0) {
      html += `<div class="panel muted-empty">Нет серверов по выбранным условиям</div>`;
    } else {
      html += `<div class="servers-grid">`;
      for (const n of filtered) {
        const m = nodeMetrics(n);
        const selMain = currentMainSel === n.tag;
        const selAi = snap.selected_ai_tag === n.tag;
        const selected = serverFilter === "ai" ? selAi : selMain;

        let pingHtml = `<span class="num" style="font-size:12px;color:var(--text-muted)">— мс</span>`;
        if (m && m.ttfb_ms != null) {
          pingHtml = `<span class="num" style="font-size:12px;font-weight:600;color:var(--ok-text)">${m.ttfb_ms} мс</span>`;
        } else if (m && m.status_text && m.status_text !== "OK") {
          const st = m.status_text.length > 16 ? "Ошибка" : m.status_text;
          pingHtml = `<span class="badge is-warn">${esc(st)}</span>`;
        }
        const speedHtml = m && m.phase2_mbps != null
          ? `<span style="color:var(--text-muted)">·</span><span class="num" style="font-size:12px;font-weight:600;color:var(--link)">${m.phase2_mbps.toFixed(1)} Мбит/с</span>`
          : "";
        const gLabel = geminiBadgeLabel(m);

        html += `
          <div class="server-card ${selected ? "is-selected" : ""}" data-select-node="${esc(n.tag)}">
            <div class="server-top">
              <img src="http://ambi.localhost/flag/${encodeURIComponent(n.countryCode)}.svg" width="20" height="20" alt="">
              <div class="server-info">
                <div class="server-name">${esc(n.displayName)}</div>
                <div class="server-sub">${esc(n.subscriptionName)} · ${esc(n.protocol.toUpperCase())}</div>
              </div>
              <div class="flex-row" style="flex-shrink:0">
                <button type="button" class="btn-square" data-test-node="${esc(n.tag)}" ${scanning ? "disabled" : ""} title="Тест скорости">${SVG_SPEEDOMETER}</button>
                <button type="button" class="btn-square" data-role-node="${esc(n.key)}" data-role-name="${esc(n.displayName)}" data-role-cur="${esc(n.overrideRole)}" title="Роль сервера">${SVG_GEAR}</button>
              </div>
            </div>
            <div class="server-meta">
              ${pingHtml}
              ${speedHtml}
              ${selAi ? `<span class="badge is-ok">Выбран для ИИ</span>` : n.role !== "eu" ? `<span class="badge">${roleLabelRu(n.role)}</span>` : ""}
              ${selMain && !selAi ? `<span class="badge is-ok">${n.role === "bypass" ? "Выбран (обход)" : "Выбран"}</span>` : ""}
              ${gLabel ? `<span class="badge is-ok">${esc(gLabel)}</span>` : ""}
              ${n.isReserve ? `<span class="badge is-warn">Резерв</span>` : ""}
            </div>
          </div>
        `;
      }
      html += `</div>`;
    }

    withPreservedFocusAndScroll(el, () => {
      el.innerHTML = html;
    });

    $("btn-quick-sub").addEventListener("click", handleQuickAddSub);
    $("btn-manual-sub")?.addEventListener("click", () => openSubModal(null));
    $("btn-refresh-all").addEventListener("click", () => runAction("refresh_all_subscriptions", {}, "Подписки обновлены"));
    $("btn-ping-scan")?.addEventListener("click", () => runAction("start_ping_scan"));
    $("btn-speed-scan")?.addEventListener("click", () => runAction("start_primary_scan"));
    $("btn-stop-scan")?.addEventListener("click", () => runAction("stop_scan"));
    $("btn-toggle-subs").addEventListener("click", () => {
      subsExpanded = !subsExpanded;
      renderServers();
    });
    const searchEl = $("srv-search");
    searchEl.addEventListener("input", (e) => {
      serverSearch = e.target.value;
      renderServers();
    });
    el.querySelectorAll("[data-filter]").forEach((b) => {
      b.addEventListener("click", () => {
        serverFilter = b.dataset.filter;
        renderServers();
      });
    });
    $("srv-sort").addEventListener("change", (e) => {
      serverSort = e.target.value;
      renderServers();
    });
    el.querySelectorAll("[data-sub-refresh]").forEach((b) => {
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        runAction("refresh_subscription", { id: b.dataset.subRefresh }, "Подписка обновлена");
      });
    });
    el.querySelectorAll("[data-sub-edit]").forEach((b) => {
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        const sub = subs.find((s) => s.id === b.dataset.subEdit);
        if (sub) openSubModal(sub);
      });
    });
    el.querySelectorAll("[data-sub-del]").forEach((b) => {
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        openConfirmModal(
          "Удалить подписку?",
          `Подписка «${b.dataset.subName}» и все её серверы будут удалены.`,
          "Удалить",
          true,
          () => runAction("delete_subscription", { id: b.dataset.subDel }, "Подписка удалена")
        );
      });
    });
    el.querySelectorAll("[data-select-node]").forEach((card) => {
      card.addEventListener("click", () => {
        const tag = card.dataset.selectNode;
        if (serverFilter === "ai") runAction("select_ai_node", { tag });
        else runAction("select_main_node", { tag });
      });
    });
    el.querySelectorAll("[data-test-node]").forEach((b) => {
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        runAction("start_single_test", { tag: b.dataset.testNode });
      });
    });
    el.querySelectorAll("[data-role-node]").forEach((b) => {
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        openNodeRoleModal(b.dataset.roleNode, b.dataset.roleName, b.dataset.roleCur);
      });
    });
  }

  async function handleQuickAddSub() {
    try {
      const res = await rpc("quick_add_subscription_clipboard");
      if (res && res.detected) {
        openSubModal(
          null,
          res.clipboard || "",
          res.name || "",
          res.ua_profile || "happ",
          !!res.is_raw
        );
      } else {
        openSubModal(null);
      }
    } catch (e) {
      showNotice(true, e.message);
    }
  }

  // ── APPS & SITES TAB ───────────────────────────────────────────────────────
  function renderApps() {
    if (!snap) return;
    const el = $("tab-apps");
    const totalDomains =
      (snap.domain_rules?.direct?.length || 0) +
      (snap.domain_rules?.eu?.length || 0) +
      (snap.domain_rules?.us?.length || 0) +
      (snap.domain_rules?.block?.length || 0);

    const activeAppsCount =
      snap.route_policy === "variant_a" ? snap.variant_a_count : snap.variant_b_count;

    let html = `
      <div class="page-header">
        <h1 class="page-title">Программы и сайты</h1>
        <div class="segmented">
          <button type="button" class="seg-btn ${appsSubTab === "apps" ? "is-active" : ""}" data-subtab="apps">Программы (${activeAppsCount})</button>
          <button type="button" class="seg-btn ${appsSubTab === "sites" ? "is-active" : ""}" data-subtab="sites">Сайты и домены (${totalDomains})</button>
        </div>
      </div>
    `;

    if (appsSubTab === "apps") {
      const list = snap.route_policy === "variant_a"
        ? (snap.variant_a_apps || [])
        : (snap.variant_b_excluded_apps || []);

      html += `
        <div class="segmented" style="width:100%;display:grid;grid-template-columns:1fr 1fr">
          <button type="button" class="seg-btn ${snap.route_policy === "variant_a" ? "is-active" : ""}" data-policy="variant_a">Только выбранные (${snap.variant_a_count})</button>
          <button type="button" class="seg-btn ${snap.route_policy === "variant_b" ? "is-active" : ""}" data-policy="variant_b">Все, кроме исключений (${snap.variant_b_count})</button>
        </div>

        <div class="apps-actions-col">
          <div class="flex-row">
            <button id="btn-running-procs" type="button" class="btn btn-primary btn-sm">Запущенные процессы…</button>
            <button id="btn-pick-exe" type="button" class="btn btn-sm">Выбрать .exe</button>
            <button id="btn-pick-folder" type="button" class="btn btn-sm">Выбрать папку</button>
          </div>
          <div class="presets-row">
            <span style="font-size:12px;color:var(--text-muted);white-space:nowrap">Наборы:</span>
            <button type="button" class="btn btn-sm" data-preset="browsers">+ Браузеры</button>
            <button type="button" class="btn btn-sm" data-preset="messengers">+ Мессенджеры</button>
            <button type="button" class="btn btn-sm" data-preset="terminals">+ Терминалы</button>
            <button type="button" class="btn btn-sm" data-preset="games">+ Игры</button>
          </div>
        </div>
      `;

      if (list.length === 0) {
        html += `<div class="panel muted-empty">Список пуст. Выберите запущенную программу, .exe-файл или набор.</div>`;
      } else {
        html += `<div class="panel-list">`;
        for (const item of list) {
          const isFolder = item.kind === "process_path_regex";
          const iconHtml = isFolder
            ? `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--text-secondary)" stroke-width="1.8"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>`
            : `<img class="app-icon-img" src="http://ambi.localhost/icon/${encodeURIComponent(item.pattern)}.png" onerror="this.onerror=null;this.src='http://ambi.localhost/icon-default.svg'" alt="">`;
          const subKind = isFolder ? "Все .exe в папке" : item.pattern;
          html += `
            <div class="panel-row">
              <div class="app-row-left">
                ${iconHtml}
                <div class="row-meta">
                  <div class="row-title">${esc(item.label)}</div>
                  <div class="row-sub">${esc(subKind)}</div>
                </div>
              </div>
              <div class="row-actions">
                <input type="checkbox" class="switch-input" data-toggle-app="${esc(item.id)}" ${item.enabled ? "checked" : ""}>
                <button type="button" class="btn-square is-danger" data-del-app="${esc(item.id)}" title="Удалить">${SVG_CLOSE}</button>
              </div>
            </div>
          `;
        }
        html += `</div>`;
      }
    } else {
      const doms = snap.domain_rules?.[domainCategory] || [];
      html += `
        <div class="pills">
          ${[
            ["direct", "Напрямую (РФ)"],
            ["eu", "Через VPN"],
            ["us", "Через ИИ"],
            ["block", "Блокировка"],
          ].map(([k, lbl]) => `<button type="button" class="pill-btn ${domainCategory === k ? "is-active" : ""}" data-dom-cat="${k}">${lbl} (${snap.domain_rules?.[k]?.length || 0})</button>`).join("")}
        </div>
        <div class="field-row">
          <input id="dom-input" type="text" class="input" placeholder="Например: example.com">
          <button id="btn-add-dom" type="button" class="btn btn-primary btn-sm">Добавить</button>
        </div>
      `;
      if (doms.length === 0) {
        html += `<div class="panel muted-empty">В этой категории нет пользовательских доменов.</div>`;
      } else {
        html += `<div class="panel-list">`;
        for (const d of doms) {
          html += `
            <div class="panel-row">
              <span class="mono" style="font-size:13px">${esc(d)}</span>
              <button type="button" class="btn btn-sm" style="color:var(--danger-text)" data-del-dom="${esc(d)}">Удалить</button>
            </div>
          `;
        }
        html += `</div>`;
      }
    }

    if (snap.app_rules_dirty) {
      html += `
        <div class="alert-banner">
          <span>Изменения в списке программ применятся после переподключения TUN.</span>
          <button id="btn-reconnect-apps" type="button" class="btn btn-sm">Переподключить</button>
        </div>
      `;
    }

    withPreservedFocusAndScroll(el, () => {
      el.innerHTML = html;
    });

    el.querySelectorAll("[data-subtab]").forEach((b) => {
      b.addEventListener("click", () => {
        appsSubTab = b.dataset.subtab;
        renderApps();
      });
    });
    el.querySelectorAll("[data-policy]").forEach((b) => {
      b.addEventListener("click", () => runAction("set_route_policy", { policy: b.dataset.policy }));
    });
    $("btn-running-procs")?.addEventListener("click", openRunningProcessesModal);
    $("btn-pick-exe")?.addEventListener("click", () => runAction("pick_exe_file"));
    $("btn-pick-folder")?.addEventListener("click", () => runAction("pick_folder"));
    el.querySelectorAll("[data-preset]").forEach((b) => {
      b.addEventListener("click", async () => {
        const res = await runAction("apply_app_preset", { preset: b.dataset.preset });
        if (res) showNotice(false, res.added ? `Добавлено программ: ${res.added}` : "Все программы из набора уже в списке");
      });
    });
    el.querySelectorAll("[data-toggle-app]").forEach((sw) => {
      sw.addEventListener("change", () => runAction("toggle_app_rule", { id: sw.dataset.toggleApp, enabled: sw.checked }));
    });
    el.querySelectorAll("[data-del-app]").forEach((b) => {
      b.addEventListener("click", () => runAction("delete_app_rule", { id: b.dataset.delApp }));
    });
    el.querySelectorAll("[data-dom-cat]").forEach((b) => {
      b.addEventListener("click", () => {
        domainCategory = b.dataset.domCat;
        renderApps();
      });
    });
    $("btn-add-dom")?.addEventListener("click", async () => {
      const val = $("dom-input").value.trim();
      if (!val) return;
      const ok = await runAction("add_domain_rule", { category: domainCategory, domain: val });
      if (ok !== null) $("dom-input").value = "";
    });
    $("dom-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") $("btn-add-dom")?.click();
    });
    el.querySelectorAll("[data-del-dom]").forEach((b) => {
      b.addEventListener("click", () => runAction("remove_domain_rule", { category: domainCategory, domain: b.dataset.delDom }));
    });
    $("btn-reconnect-apps")?.addEventListener("click", () => runAction("reconnect_tun"));
  }

  // ── SETTINGS TAB ───────────────────────────────────────────────────────────
  function renderSettings() {
    if (!snap) return;
    const el = $("tab-settings");
    const mixedPort = snap.mixed_port || 17808;
    const lpUser = snap.local_proxy_user || "";
    const lpPass = snap.local_proxy_password || "";
    const addr = `127.0.0.1:${mixedPort}`;
    const authAddr = lpUser && lpPass ? `${lpUser}:${lpPass}@${addr}` : addr;
    const socksUrl = `socks5://${authAddr}`;
    const httpUrl = `http://${authAddr}`;
    const proxySub = snap.connected && snap.mixed_port
      ? "Активен сейчас · общий HTTP и SOCKS5 со случайными логином и паролем"
      : "Активируется при подключении · случайные логин и пароль сохраняются";
    const geoDate = snap.geo_rules_updated_at
      ? `Обновлены: ${formatDateShort(snap.geo_rules_updated_at)}`
      : "Файлы не найдены";
    const pkgLabel = snap.is_portable ? "Portable" : "Установленная версия";
    const tunMgr = snap.service_available ? "AmbiService" : "UAC";

    let html = `
      <div class="page-header"><h1 class="page-title">Настройки</h1></div>

      <div class="section-label">Поведение</div>
      <div class="panel-list">
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Сворачивать в трей при закрытии</div>
            <div class="row-sub">При закрытии окна программа остаётся в трее</div>
          </div>
          <input id="sw-tray" type="checkbox" class="switch-input" ${snap.minimize_to_tray ? "checked" : ""}>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Подключаться при запуске Ambi</div>
            <div class="row-sub">Подключаться сразу при старте программы</div>
          </div>
          <input id="sw-autoconnect" type="checkbox" class="switch-input" ${snap.auto_connect_on_launch ? "checked" : ""}>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Запускать вместе с Windows</div>
            <div class="row-sub">Запускать свёрнутым в трей</div>
          </div>
          <input id="sw-autostart" type="checkbox" class="switch-input" ${snap.autostart_enabled ? "checked" : ""}>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Автообновление подписок</div>
            <div class="row-sub">Обновлять основные подписки в фоне (без лимитных)</div>
          </div>
          <input id="sw-autosubs" type="checkbox" class="switch-input" ${snap.auto_update_subscriptions ? "checked" : ""}>
        </div>
        <div class="panel-row">
          <div class="row-meta"><div class="row-title">Интервал обновления</div></div>
          <div class="segmented">
            ${[6, 12, 24, 72].map((h) => `<button type="button" class="seg-btn ${snap.sub_update_interval_hours === h ? "is-active" : ""}" data-sub-int="${h}">${h} ч</button>`).join("")}
          </div>
        </div>
      </div>

      <div class="section-label">Базы и резервные копии</div>
      <div class="panel-list">
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Базы российских сайтов</div>
            <div class="row-sub">${esc(geoDate)}</div>
          </div>
          <button id="btn-geo-upd" type="button" class="btn btn-sm" ${snap.geo_updating ? "disabled" : ""}>${snap.geo_updating ? "Обновление…" : "Обновить базы РФ"}</button>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Резервная копия настроек</div>
            <div class="row-sub">Программы, домены, роли серверов и параметры</div>
          </div>
          <div class="flex-row">
            <button id="btn-export-bk" type="button" class="btn btn-sm">Экспорт</button>
            <button id="btn-import-bk" type="button" class="btn btn-sm">Импорт</button>
          </div>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Сброс настроек</div>
            <div class="row-sub">Вернуть параметры, списки программ и доменов к исходным</div>
          </div>
          <button id="btn-reset-all" type="button" class="btn btn-sm">Сбросить настройки</button>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Удаление Ambi</div>
            <div class="row-sub">${snap.has_uninstaller ? "Удалить приложение и службу AmbiService" : "Отключить автозапуск и открыть папку программы"}</div>
          </div>
          <button id="btn-uninstall" type="button" class="btn btn-danger btn-sm">Удалить Ambi</button>
        </div>
      </div>

      <details id="adv-settings-details" class="adv-details" ${advancedExpanded ? "open" : ""}>
        <summary class="adv-summary">
          <span>Расширенные настройки</span>
          <span class="adv-summary-hint">Сеть, локальный прокси, DNS, HWID и логи</span>
        </summary>
        <div class="adv-content">
          <div class="panel-list">
            <div class="panel-row">
              <div class="row-meta"><div class="row-title">Режим работы</div></div>
              <div class="segmented">
                <button type="button" class="seg-btn ${snap.mode === "tun" ? "is-active" : ""}" data-mode="tun">TUN</button>
                <button type="button" class="seg-btn ${snap.mode === "proxy" ? "is-active" : ""}" data-mode="proxy">Системный прокси</button>
              </div>
            </div>
            <div class="panel-row">
              <div class="row-meta"><div class="row-title">Стек TUN</div></div>
              <div class="segmented">
                <button type="button" class="seg-btn ${snap.stack === "gvisor" ? "is-active" : ""}" data-stack="gvisor">gVisor</button>
                <button type="button" class="seg-btn ${snap.stack === "mixed" ? "is-active" : ""}" data-stack="mixed">Mixed</button>
              </div>
            </div>
            <div class="panel-row">
              <div class="row-meta">
                <div class="row-title">Прямой РФ DNS</div>
                <div class="row-sub">DNS для российских сайтов и исключений</div>
              </div>
              <div class="flex-row" style="flex-wrap:nowrap;flex-shrink:0">
                <input id="inp-dns" type="text" class="input mono" style="width:140px" value="${esc(snap.direct_dns)}">
                <button id="btn-save-dns" type="button" class="btn btn-sm">Применить</button>
              </div>
            </div>
            <div class="panel-row">
              <div class="row-meta">
                <div class="row-title">Device HWID (для подписок)</div>
                <div class="row-sub">Идентификатор устройства для привязки подписки</div>
              </div>
              <div class="flex-row" style="flex-wrap:nowrap;flex-shrink:0">
                <input id="inp-hwid" type="text" class="input mono" style="width:clamp(165px,22vw,228px);font-size:12px" value="${esc(snap.device_hwid)}">
                <button id="btn-save-hwid" type="button" class="btn btn-sm">Сохранить</button>
                <button id="btn-reset-hwid" type="button" class="btn btn-sm">Сбросить</button>
              </div>
            </div>
            <div class="panel-row">
              <div class="row-meta">
                <div class="row-title">Разрешить небезопасный TLS (allowInsecure)</div>
                <div class="row-sub">Отключает проверку сертификата для серверов с allowInsecure=1. Включайте только при доверии к провайдеру.</div>
              </div>
              <input id="sw-allow-insecure" type="checkbox" class="switch-input" ${snap.allow_insecure_tls ? "checked" : ""}>
            </div>
            <div class="panel-row" style="flex-direction:column;align-items:stretch;gap:10px">
              <div class="flex-row" style="justify-content:space-between;align-items:flex-start">
                <div class="row-meta">
                  <div class="row-title">Локальный прокси для программ (HTTP / SOCKS5)</div>
                  <div class="row-sub">${esc(proxySub)}</div>
                </div>
                <button id="btn-regen-proxy" type="button" class="btn btn-sm">Сгенерировать заново</button>
              </div>
              ${snap.local_proxy_dirty ? `
              <div class="proxy-dirty-banner">
                <span>Новые логин и пароль сохранены. Переподключите VPN, чтобы они начали действовать.</span>
                <button id="btn-reconnect-proxy" type="button" class="btn btn-sm">Переподключить</button>
              </div>
              ` : ""}
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary)">Адрес (Hostname)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0">
                  <span class="mono proxy-field-val selectable">127.0.0.1</span>
                  <button type="button" class="btn btn-sm" data-copy="127.0.0.1" data-copy-lbl="Адрес скопирован">Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary)">Порт (Port)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0">
                  <span class="mono proxy-field-val selectable">${mixedPort}</span>
                  <button type="button" class="btn btn-sm" data-copy="${mixedPort}" data-copy-lbl="Порт скопирован">Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary)">Логин (Username)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0">
                  <span class="mono proxy-field-val selectable">${esc(lpUser || "—")}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(lpUser)}" data-copy-lbl="Логин скопирован" ${lpUser ? "" : "disabled"}>Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary)">Пароль (Password)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0">
                  <span class="mono proxy-field-val selectable">${esc(lpPass || "—")}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(lpPass)}" data-copy-lbl="Пароль скопирован" ${lpPass ? "" : "disabled"}>Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary)">SOCKS5 прокси</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0;max-width:70%">
                  <span class="mono proxy-field-val selectable" title="${esc(socksUrl)}">${esc(socksUrl)}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(socksUrl)}" data-copy-lbl="SOCKS5-прокси скопирован">Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary)">HTTP прокси</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0;max-width:70%">
                  <span class="mono proxy-field-val selectable" title="${esc(httpUrl)}">${esc(httpUrl)}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(httpUrl)}" data-copy-lbl="HTTP-прокси скопирован">Копировать</button>
                </div>
              </div>
            </div>
          </div>

          <button id="btn-toggle-diag" type="button" class="collapsible-header">
            <span>Диагностика, Zashboard и логи ядер</span>
            <span style="color:var(--text-muted);font-weight:500;font-size:12.5px">${diagExpanded ? "Свернуть" : "Открыть"}</span>
          </button>
    `;

    if (diagExpanded) {
      const pidStr = snap.runner_pid ?? "—";
      const portsStr = snap.mixed_port && snap.clash_port
        ? `mixed=${snap.mixed_port}, clash=${snap.clash_port}`
        : "не активны";
      const logMap = {
        runner: diagLogs?.runner_log,
        singbox: diagLogs?.singbox_log,
        xray: diagLogs?.xray_log,
        tray: diagLogs?.tray_log,
      };
      const shownLog = (logMap[diagLogKind] || "").trim() || "Лог пуст";
      html += `
          <div class="panel" style="display:flex;flex-direction:column;gap:10px">
            <div class="row-sub">Ядра: <span class="mono">sing-box ${esc(snap.singbox_version)} · Xray ${esc(snap.xray_version)} · TUN: ${esc(tunMgr)}</span></div>
            <div class="row-sub">Адаптер: ${esc(snap.adapter_summary)}</div>
            <div class="row-sub">Папка данных: <span class="mono">${esc(snap.data_root)}</span></div>
            <div class="row-sub num">PID ядра: ${pidStr} · Админ: ${snap.elevated_runner ? "да" : "нет"} · Xray-мост: ${snap.has_xray_bridge ? "активен" : "не требуется"} · Порты: ${portsStr}</div>
            <div class="flex-row">
              <button id="btn-open-data" type="button" class="btn btn-sm">Открыть папку данных</button>
              <button id="btn-open-zash" type="button" class="btn btn-sm">Открыть Zashboard</button>
              <button id="btn-copy-diag" type="button" class="btn btn-primary btn-sm">Скопировать отчёт</button>
              <button id="btn-reset-net" type="button" class="btn btn-danger btn-sm">Сбросить сеть</button>
            </div>
            <div class="flex-row" style="justify-content:space-between">
              <div class="pills">
                ${[
                  ["runner", "runner.log"],
                  ["singbox", "sing-box.log"],
                  ["xray", "xray.log"],
                  ["tray", "tray.log"],
                ].map(([k, lbl]) => `<button type="button" class="pill-btn ${diagLogKind === k ? "is-active" : ""}" data-log-kind="${k}">${lbl}</button>`).join("")}
              </div>
              <button id="btn-reload-logs" type="button" class="btn btn-sm">Обновить логи</button>
            </div>
            <pre class="log-box selectable">${esc(shownLog)}</pre>
          </div>
      `;
    }

    html += `
        </div>
      </details>
    `;

    const updBtnHtml = availableUpdate
      ? `<button id="btn-about-upd" type="button" class="btn btn-primary btn-sm" ${updateInstalling ? "disabled" : ""}>${updateInstalling ? "Установка…" : `Обновить до v${esc(availableUpdate.latestVersion)}`}</button>`
      : `<button id="btn-about-check" type="button" class="btn btn-sm" ${updateChecking ? "disabled" : ""}>${updateChecking ? "Проверка…" : "Проверить обновления"}</button>`;

    html += `
      <div class="panel about-card">
        <div class="about-top">
          <img src="http://ambi.localhost/mascot/normal.svg" width="34" height="24" alt="">
          <div class="row-meta">
            <div class="row-title">Ambi v${esc(appVersion)} · ${esc(pkgLabel)}</div>
            <div class="row-sub">Умная маршрутизация трафика для Windows</div>
          </div>
        </div>
        <div class="about-actions">
          ${updBtnHtml}
          <div class="flex-row">
            <button id="btn-licenses" type="button" class="btn btn-sm">Лицензии</button>
            <button id="btn-exit-app" type="button" class="btn btn-sm">Выйти из Ambi</button>
          </div>
        </div>
      </div>
    `;

    withPreservedFocusAndScroll(el, () => {
      el.innerHTML = html;
    });

    const advDetails = $("adv-settings-details");
    advDetails?.addEventListener("toggle", () => {
      advancedExpanded = advDetails.open;
    });
    el.querySelectorAll("[data-mode]").forEach((b) => {
      b.addEventListener("click", () => runAction("set_mode", { mode: b.dataset.mode }));
    });
    el.querySelectorAll("[data-stack]").forEach((b) => {
      b.addEventListener("click", () => runAction("set_stack", { stack: b.dataset.stack }));
    });
    $("btn-save-dns")?.addEventListener("click", () => runAction("set_direct_dns", { dns: $("inp-dns").value }, "Прямой DNS сохранён"));
    $("btn-save-hwid")?.addEventListener("click", () => runAction("set_hwid", { hwid: $("inp-hwid").value }, "Device HWID сохранён"));
    $("btn-reset-hwid")?.addEventListener("click", () => runAction("reset_hwid", {}, "Device HWID сброшен"));
    $("btn-regen-proxy")?.addEventListener("click", () => runAction(
      "regen_local_proxy",
      {},
      snap?.connected
        ? "Новые логин и пароль сохранены — переподключите VPN"
        : "Новые логин и пароль сгенерированы"
    ));
    $("btn-reconnect-proxy")?.addEventListener("click", () => runAction("reconnect_tun"));
    $("sw-allow-insecure")?.addEventListener("change", (e) => {
      if (e.target.checked) {
        e.target.checked = false;
        openAllowInsecureTlsModal();
      } else {
        runAction("set_allow_insecure_tls", { enabled: false }, "Проверка TLS-сертификатов включена");
      }
    });
    el.querySelectorAll("[data-copy]").forEach((b) => {
      b.addEventListener("click", () => runAction("copy_text", { text: b.dataset.copy }, b.dataset.copyLbl));
    });
    $("sw-tray").addEventListener("change", (e) => runAction("set_minimize_to_tray", { enabled: e.target.checked }));
    $("sw-autoconnect").addEventListener("change", (e) => runAction("set_auto_connect", { enabled: e.target.checked }));
    $("sw-autostart").addEventListener("change", (e) => runAction("set_autostart", { enabled: e.target.checked }));
    $("sw-autosubs").addEventListener("change", (e) => runAction("set_auto_update_subs", { enabled: e.target.checked }));
    el.querySelectorAll("[data-sub-int]").forEach((b) => {
      b.addEventListener("click", () => runAction("set_sub_update_interval", { hours: Number(b.dataset.subInt) }));
    });
    $("btn-geo-upd").addEventListener("click", async () => {
      const r = await runAction("update_geo_databases");
      if (r?.message) showNotice(false, r.message);
    });
    $("btn-export-bk").addEventListener("click", openExportBackupModal);
    $("btn-import-bk").addEventListener("click", handlePickImportBackup);
    $("btn-reset-all").addEventListener("click", () => {
      openConfirmModal(
        "Сбросить все настройки?",
        "Настройки маршрутизации, выбранные программы и домены вернутся к значениям по умолчанию. Подписки сохранятся.",
        "Сбросить",
        true,
        () => runAction("reset_all_settings", {}, "Настройки сброшены")
      );
    });
    $("btn-uninstall").addEventListener("click", () => {
      openConfirmModal(
        "Удалить Ambi?",
        snap.has_uninstaller
          ? "Будет запущен деинсталлятор Ambi. Активный VPN-туннель будет остановлен, а служба AmbiService удалена."
          : "Автозапуск Windows будет отключён и откроется папка с программой для удаления файлов вручную.",
        "Удалить Ambi",
        true,
        async () => {
          const r = await runAction("uninstall_ambi");
          if (r && !r.launched) showNotice(false, "Автозапуск отключён. Папка с программой открыта.");
        }
      );
    });
    $("btn-toggle-diag").addEventListener("click", async () => {
      diagExpanded = !diagExpanded;
      if (diagExpanded) await loadDiagnostics();
      else renderSettings();
    });
    $("btn-open-data")?.addEventListener("click", () => runAction("open_data_dir"));
    $("btn-open-zash")?.addEventListener("click", () => runAction("open_zashboard"));
    $("btn-copy-diag")?.addEventListener("click", async () => {
      const logs = await rpc("load_diagnostics_logs");
      diagLogs = logs;
      await runAction("copy_text", { text: logs.report_text }, "Диагностический отчёт скопирован");
    });
    $("btn-reset-net")?.addEventListener("click", () => runAction("reset_network", {}, "Запущен сброс сети (подтвердите UAC)"));
    el.querySelectorAll("[data-log-kind]").forEach((b) => {
      b.addEventListener("click", () => {
        diagLogKind = b.dataset.logKind;
        renderSettings();
      });
    });
    $("btn-reload-logs")?.addEventListener("click", loadDiagnostics);
    $("btn-about-check")?.addEventListener("click", async () => {
      updateChecking = true;
      renderSettings();
      try {
        const upd = await rpc("check_updates");
        updateChecking = false;
        if (upd) {
          availableUpdate = upd;
          updateDismissed = false;
          renderUpdateBanner();
          showNotice(false, `Доступно обновление Ambi v${upd.latestVersion}`);
        } else {
          availableUpdate = null;
          showNotice(false, `Установлена последняя версия Ambi v${appVersion}`);
        }
      } catch (e) {
        updateChecking = false;
        showNotice(true, `Не удалось проверить обновления: ${e.message}`);
      }
      renderSettings();
    });
    $("btn-about-upd")?.addEventListener("click", () => $("update-banner-btn").click());
    $("btn-licenses").addEventListener("click", () => runAction("open_third_party_notices"));
    $("btn-exit-app").addEventListener("click", () => rpc("force_exit"));
  }

  async function loadDiagnostics() {
    try {
      diagLogs = await rpc("load_diagnostics_logs");
      if (activeTab === "settings") renderSettings();
    } catch (e) {
      showNotice(true, e.message);
    }
  }

  // ── MODALS ─────────────────────────────────────────────────────────────────
  function openNodePicker(target) {
    if (!snap) return;
    const isAi = target === "ai";
    const title = isAi ? "Выбор сервера для ИИ и сервисов" : "Выбор основного сервера";
    const currentSel = isAi
      ? snap.selected_ai_tag
      : (snap.selected_bypass_tag || snap.selected_main_tag);
    let searchVal = "";

    const renderList = (root) => {
      const q = searchVal.trim().toLowerCase();
      let items = (snap.nodes || []).filter((n) => n.role !== "direct");
      if (q) {
        items = items.filter((n) =>
          n.displayName.toLowerCase().includes(q) ||
          n.countryNameRu.toLowerCase().includes(q) ||
          n.countryCode.toLowerCase().includes(q)
        );
      }
      items.sort((a, b) => {
        const ma = nodeMetrics(a);
        const mb = nodeMetrics(b);
        if (isAi) {
          const ga = isGeminiOk(ma) ? 0 : 1;
          const gb = isGeminiOk(mb) ? 0 : 1;
          if (ga !== gb) return ga - gb;
        }
        const ra = a.isReserve ? 1 : 0;
        const rb = b.isReserve ? 1 : 0;
        if (ra !== rb) return ra - rb;
        return (ma?.ttfb_ms ?? 9e9) - (mb?.ttfb_ms ?? 9e9);
      });

      const listEl = root.querySelector(".picker-list");
      let h = `
        <button type="button" class="picker-item ${!currentSel ? "is-selected" : ""}" data-pick-tag="">
          ${isAi ? `<span class="badge">AI</span>` : `<img src="http://ambi.localhost/flag/GLOBE.svg" width="18" height="18" alt="">`}
          <div style="flex:1">
            <div class="row-title">Автовыбор (пинг и скорость)</div>
            <div class="row-sub">${isAi ? "Лучший из Топ-5 для ИИ и сервисов" : "Лучший из Топ-5 + автообход при блокировке"}</div>
          </div>
        </button>
      `;
      for (const n of items) {
        const m = nodeMetrics(n);
        const g = geminiBadgeLabel(m);
        h += `
          <button type="button" class="picker-item ${currentSel === n.tag ? "is-selected" : ""}" data-pick-tag="${esc(n.tag)}">
            <img src="http://ambi.localhost/flag/${encodeURIComponent(n.countryCode)}.svg" width="20" height="20" alt="">
            <div style="flex:1;min-width:0">
              <div class="row-title">${esc(n.displayName)}</div>
              <div class="row-sub">${esc(n.subscriptionName)}</div>
            </div>
            <div class="flex-row">
              ${n.role === "bypass" ? `<span class="badge">Обход</span>` : ""}
              ${g ? `<span class="badge is-ok">${esc(g)}</span>` : ""}
              ${m?.phase2_mbps != null ? `<span class="num" style="font-size:12px;color:var(--link)">${m.phase2_mbps.toFixed(1)} Мбит/с</span>` : ""}
              ${m?.ttfb_ms != null ? `<span class="num" style="font-size:12px;color:var(--ok-text)">${m.ttfb_ms} мс</span>` : ""}
              ${n.isReserve ? `<span class="badge is-warn">Резерв</span>` : ""}
            </div>
          </button>
        `;
      }
      listEl.innerHTML = h;
      listEl.querySelectorAll("[data-pick-tag]").forEach((b) => {
        b.addEventListener("click", async () => {
          const tag = b.dataset.pickTag || null;
          closeModal();
          await runAction(isAi ? "select_ai_node" : "select_main_node", { tag });
        });
      });
    };

    showModal(
      title,
      `<input id="picker-q" type="search" class="input" placeholder="Поиск по названию или стране…" autofocus>
       <div class="picker-list scroller"></div>`,
      {
        onMount: (root) => {
          renderList(root);
          root.querySelector("#picker-q").addEventListener("input", (e) => {
            searchVal = e.target.value;
            renderList(root);
          });
        },
      }
    );
  }

  async function openDeeplinkModal(link) {
    try {
      const info = await rpc("parse_deeplink", { link });
      openSubModal(null, info.url || link, info.name || "", info.ua_profile || "happ");
    } catch {
      openSubModal(null, link);
    }
  }

  function openAllowInsecureTlsModal() {
    openConfirmModal(
      "Отключить проверку TLS-сертификата?",
      "Некоторые серверы в вашей подписке требуют allowInsecure=1. Включение этой опции позволяет подключаться к серверам с самоподписанным или несовпадающим сертификатом, что снижает защиту от подмены трафика (MITM). Применяется после переподключения.",
      "Разрешить allowInsecure",
      true,
      () => runAction("set_allow_insecure_tls", { enabled: true }, "Небезопасный TLS разрешён (переподключите VPN)")
    );
  }

  function openSubModal(sub = null, prefillUrl = "", prefillName = "", prefillUa = null, prefillRaw = false) {
    const isEdit = !!sub;
    let sourceType = prefillRaw ? "raw" : "url";
    const uaInit = sub?.ua_profile || prefillUa || "happ";
    const prioInit = sub ? (sub.priority_manual ? sub.priority : "auto") : "auto";

    showModal(
      isEdit ? "Настройка подписки" : "Добавить подписку",
      `
        ${
          !isEdit
            ? `<div class="pills">
                 <button type="button" class="pill-btn ${sourceType === "url" ? "is-active" : ""}" data-src="url">Ссылка / incy://</button>
                 <button type="button" class="pill-btn ${sourceType === "raw" ? "is-active" : ""}" data-src="raw">Список узлов вручную</button>
               </div>`
            : ""
        }
        <div>
          <label class="field-label" for="sub-name">Название (необязательно)</label>
          <input id="sub-name" class="input" style="width:100%" placeholder="Из подписки" value="${esc(sub?.name || prefillName)}">
        </div>
        <div>
          <label id="sub-url-lbl" class="field-label" for="sub-url">${isEdit ? "Новая ссылка (оставьте пустым, чтобы не менять)" : sourceType === "raw" ? "Строки vless://, vmess://, ss://, trojan://, hy2:// или JSON" : "Ссылка подписки (https://... или incy://crypt1/...)"}</label>
          <div class="field-row">
            <input id="sub-url" class="input" placeholder="https://... или incy://crypt1/..." value="${esc(prefillUrl)}">
            <button id="sub-paste" type="button" class="btn btn-sm">Вставить</button>
          </div>
        </div>
        <div class="field-row">
          <div style="flex:1">
            <label class="field-label" for="sub-ua">Профиль User-Agent</label>
            <select id="sub-ua" class="input" style="width:100%">
              <option value="happ" ${uaInit === "happ" ? "selected" : ""}>Happ (по умолчанию)</option>
              <option value="incy" ${uaInit === "incy" ? "selected" : ""}>INCY</option>
              <option value="ambi" ${uaInit === "ambi" ? "selected" : ""}>Ambi</option>
              <option value="hiddify" ${uaInit === "hiddify" ? "selected" : ""}>Hiddify</option>
              <option value="v2rayn" ${uaInit === "v2rayn" ? "selected" : ""}>v2rayN</option>
              <option value="clash" ${uaInit === "clash" ? "selected" : ""}>Clash</option>
              <option value="flclash" ${uaInit === "flclash" ? "selected" : ""}>FlClash</option>
              <option value="custom" ${uaInit === "custom" ? "selected" : ""}>Свой User-Agent</option>
            </select>
          </div>
          <div style="flex:1">
            <label class="field-label" for="sub-prio">Приоритет подписки</label>
            <select id="sub-prio" class="input" style="width:100%">
              <option value="auto" ${prioInit === "auto" ? "selected" : ""}>Авто (по лимиту трафика)</option>
              <option value="primary" ${prioInit === "primary" ? "selected" : ""}>Основная (безлимитная)</option>
              <option value="reserve" ${prioInit === "reserve" ? "selected" : ""}>Резервная (лимитная)</option>
            </select>
          </div>
        </div>
        <div id="sub-custom-ua-wrap" ${uaInit === "custom" ? "" : "hidden"}>
          <label class="field-label" for="sub-custom-ua">Свой User-Agent</label>
          <input id="sub-custom-ua" class="input" style="width:100%" value="${esc(sub?.custom_ua || "")}">
        </div>
        <div id="sub-err" class="alert-banner is-err" hidden></div>
        <div class="dialog-actions">
          <button id="sub-cancel" type="button" class="btn btn-sm">Отмена</button>
          <button id="sub-save" type="button" class="btn btn-primary btn-sm">${isEdit ? "Сохранить" : "Добавить"}</button>
        </div>
      `,
      {
        onMount: (root) => {
          root.querySelectorAll("[data-src]").forEach((b) => {
            b.addEventListener("click", () => {
              sourceType = b.dataset.src;
              root.querySelectorAll("[data-src]").forEach((x) => x.classList.toggle("is-active", x === b));
              root.querySelector("#sub-url-lbl").textContent =
                sourceType === "raw"
                  ? "Строки vless://, vmess://, ss://, trojan://, hy2:// или JSON"
                  : "Ссылка подписки (https://... или incy://crypt1/...)";
            });
          });
          root.querySelector("#sub-ua").addEventListener("change", (e) => {
            root.querySelector("#sub-custom-ua-wrap").hidden = e.target.value !== "custom";
          });
          root.querySelector("#sub-paste").addEventListener("click", async () => {
            const clip = await rpc("read_clipboard");
            if (clip) root.querySelector("#sub-url").value = clip;
          });
          root.querySelector("#sub-cancel").addEventListener("click", closeModal);
          const submitSub = async (allowHttp) => {
            const saveBtn = root.querySelector("#sub-save");
            const errEl = root.querySelector("#sub-err");
            saveBtn.disabled = true;
            saveBtn.textContent = "Сохранение…";
            errEl.hidden = true;
            const payload = {
              id: sub?.id,
              name: root.querySelector("#sub-name").value,
              is_raw: sourceType === "raw",
              url_or_raw: root.querySelector("#sub-url").value,
              ua_profile: root.querySelector("#sub-ua").value,
              custom_ua: root.querySelector("#sub-custom-ua").value,
              priority: root.querySelector("#sub-prio").value,
              allow_http: allowHttp,
            };
            try {
              await rpc(isEdit ? "update_subscription" : "add_subscription", payload);
              closeModal();
              showNotice(false, isEdit ? "Подписка обновлена" : "Подписка добавлена");
            } catch (e) {
              const msg = String(e.message || "");
              if (msg.startsWith("HTTP_CONFIRM_REQUIRED:") && !allowHttp) {
                const warnText = msg.slice("HTTP_CONFIRM_REQUIRED:".length).trim();
                openConfirmModal(
                  "Незашифрованное HTTP-соединение",
                  warnText,
                  isEdit ? "Всё равно сохранить" : "Всё равно добавить",
                  true,
                  async () => {
                    try {
                      await rpc(isEdit ? "update_subscription" : "add_subscription", {
                        ...payload,
                        allow_http: true,
                      });
                      showNotice(false, isEdit ? "Подписка обновлена" : "Подписка добавлена");
                    } catch (err2) {
                      showNotice(true, err2.message);
                    }
                  }
                );
                return;
              }
              errEl.textContent = msg;
              errEl.hidden = false;
              saveBtn.disabled = false;
              saveBtn.textContent = isEdit ? "Сохранить" : "Добавить";
            }
          };
          root.querySelector("#sub-save").addEventListener("click", () => submitSub(false));
        },
      }
    );
  }

  function openNodeRoleModal(key, name, currentRole) {
    const roles = [
      ["auto", "Авто (по названию сервера)"],
      ["eu", "Основной"],
      ["aius", "ИИ и сервисы"],
      ["bypass", "Обход блокировок (автообход)"],
      ["voice", "Голосовые сервисы"],
      ["direct", "Скрыть (не использовать)"],
    ];
    showModal(
      `Роль: ${name}`,
      `<div class="picker-list">
         ${roles.map(([r, lbl]) => `
           <button type="button" class="picker-item ${currentRole === r ? "is-selected" : ""}" data-role="${r}">
             <span class="row-title">${lbl}</span>
           </button>`).join("")}
       </div>`,
      {
        onMount: (root) => {
          root.querySelectorAll("[data-role]").forEach((b) => {
            b.addEventListener("click", async () => {
              closeModal();
              await runAction("set_node_role", { key, role: b.dataset.role });
            });
          });
        },
      }
    );
  }

  async function openRunningProcessesModal() {
    let procs = [];
    let search = "";
    let showSystem = false;

    const renderProcs = (root) => {
      const q = search.trim().toLowerCase();
      const filtered = procs.filter((p) => {
        if (!showSystem && p.isSystem) return false;
        if (!q) return true;
        return (p.displayName || "").toLowerCase().includes(q) || (p.exeName || "").toLowerCase().includes(q);
      });
      const listEl = root.querySelector(".picker-list");
      if (filtered.length === 0) {
        listEl.innerHTML = `<div class="muted-empty">Ничего не найдено</div>`;
        return;
      }
      listEl.innerHTML = filtered.map((p) => `
        <button type="button" class="picker-item" data-exe="${esc(p.exeName)}" data-lbl="${esc(p.displayName)}">
          <img class="app-icon-img" src="http://ambi.localhost/icon/${encodeURIComponent(p.exeName)}.png" onerror="this.onerror=null;this.src='http://ambi.localhost/icon-default.svg'" alt="">
          <div style="flex:1;min-width:0">
            <div class="row-title">${esc(p.displayName)}</div>
            <div class="row-sub">${esc(p.exeName)}</div>
          </div>
          ${p.isSystem ? `<span class="badge">Системный</span>` : ""}
        </button>
      `).join("");
      listEl.querySelectorAll("[data-exe]").forEach((b) => {
        b.addEventListener("click", async () => {
          closeModal();
          await runAction("add_app_exe", { exe: b.dataset.exe, display: b.dataset.lbl });
        });
      });
    };

    showModal(
      "Запущенные программы",
      `<div class="field-row">
         <input id="proc-q" type="search" class="input" placeholder="Поиск процесса…" autofocus>
         <label class="flex-row" style="font-size:12.5px;color:var(--text-secondary);cursor:pointer">
           <input id="proc-sys" type="checkbox" class="switch-input">
           <span>Системные</span>
         </label>
       </div>
       <div class="picker-list scroller"><div class="muted-empty">Загрузка процессов…</div></div>`,
      {
        onMount: async (root) => {
          root.querySelector("#proc-q").addEventListener("input", (e) => {
            search = e.target.value;
            renderProcs(root);
          });
          root.querySelector("#proc-sys").addEventListener("change", (e) => {
            showSystem = e.target.checked;
            renderProcs(root);
          });
          try {
            procs = await rpc("list_running_processes");
            renderProcs(root);
          } catch (e) {
            root.querySelector(".picker-list").innerHTML = `<div class="alert-banner is-err">${esc(e.message)}</div>`;
          }
        },
      }
    );
  }

  function openConfirmModal(title, message, confirmLabel, isDanger, onConfirm) {
    showModal(
      title,
      `<p style="margin:0;color:var(--text-secondary)">${esc(message)}</p>
       <div class="dialog-actions">
         <button id="conf-cancel" type="button" class="btn btn-sm" autofocus>Отмена</button>
         <button id="conf-ok" type="button" class="btn ${isDanger ? "btn-danger" : "btn-primary"} btn-sm">${esc(confirmLabel)}</button>
       </div>`,
      {
        onMount: (root) => {
          root.querySelector("#conf-cancel").addEventListener("click", closeModal);
          root.querySelector("#conf-ok").addEventListener("click", async () => {
            closeModal();
            await onConfirm();
          });
        },
      }
    );
  }

  function openExportBackupModal() {
    showModal(
      "Экспорт резервной копии",
      `<label class="flex-row" style="justify-content:space-between;cursor:pointer">
         <span>Включить подписки и ключи</span>
         <input id="exp-subs" type="checkbox" class="switch-input">
       </label>
       <div class="row-sub">Если выключено, сохранятся только настройки, правила программ, домены и роли серверов.</div>
       <div class="dialog-actions">
         <button id="exp-cancel" type="button" class="btn btn-sm">Отмена</button>
         <button id="exp-save" type="button" class="btn btn-primary btn-sm">Сохранить файл…</button>
       </div>`,
      {
        onMount: (root) => {
          root.querySelector("#exp-cancel").addEventListener("click", closeModal);
          root.querySelector("#exp-save").addEventListener("click", async () => {
            const includeSubs = root.querySelector("#exp-subs").checked;
            closeModal();
            const r = await runAction("export_backup", { include_subs: includeSubs });
            if (r?.saved) showNotice(false, `Резервная копия сохранена: ${r.path}`);
          });
        },
      }
    );
  }

  async function handlePickImportBackup() {
    const r = await runAction("pick_import_backup");
    if (!r || !r.picked) return;
    const s = r.summary;
    const subsNote = s.subscriptions_imported > 0
      ? `Подписок в файле: ${s.subscriptions_imported} (заменят текущие)`
      : "Подписки не затрагиваются";
    showModal(
      "Импорт резервной копии",
      `<div class="row-sub">Файл: <span class="mono">${esc(r.filename || "backup.json")}</span></div>
       <div class="row-sub">Программы: ${s.apps_count} · Домены: ${s.domains_count} · Роли серверов: ${s.overrides_count}</div>
       <div class="row-sub">${esc(subsNote)}</div>
       <div class="dialog-actions">
         <button id="imp-cancel" type="button" class="btn btn-sm">Отмена</button>
         <button id="imp-ok" type="button" class="btn btn-primary btn-sm">Импортировать</button>
       </div>`,
      {
        onMount: (root) => {
          root.querySelector("#imp-cancel").addEventListener("click", closeModal);
          root.querySelector("#imp-ok").addEventListener("click", async () => {
            closeModal();
            const res = await runAction("apply_import_backup", {});
            if (res?.message) showNotice(false, res.message);
          });
        },
      }
    );
  }

  function openConflictModal(mode, report) {
    const items = report?.items || [];
    const kindLabel = (k) => {
      if (k === "anti_dpi") return ["Анти-DPI", "is-warn"];
      if (k === "foreign_system_proxy") return ["Прокси", "is-warn"];
      return ["VPN-клиент", "is-warn"];
    };
    showModal(
      "Обнаружены конфликты перед запуском TUN",
      `<div style="color:var(--text-secondary);font-size:13px">Перед запуском TUN найдены активные службы или программы, которые могут перехватывать трафик и мешать подключению:</div>
       <div style="display:flex;flex-direction:column;gap:8px">
         ${items.map((it) => {
           const [lbl, cls] = kindLabel(it.kind);
           return `
             <div class="panel" style="padding:10px 12px">
               <div class="flex-row">
                 <span class="badge ${cls}">${lbl}</span>
                 <span style="font-weight:600">${esc(it.title)}</span>
               </div>
               <div class="row-sub" style="margin-top:4px">${esc(it.detail)}</div>
             </div>
           `;
         }).join("")}
       </div>
       <div id="conf-err" class="alert-banner is-err" hidden></div>
       <div class="dialog-actions">
         <button id="tun-cancel" type="button" class="btn btn-sm">Отмена</button>
         <button id="tun-ignore" type="button" class="btn btn-sm">Подключить всё равно</button>
         <button id="tun-resolve" type="button" class="btn btn-primary btn-sm">Отключить и подключить</button>
       </div>`,
      {
        onMount: (root) => {
          const cancelBtn = root.querySelector("#tun-cancel");
          const ignoreBtn = root.querySelector("#tun-ignore");
          const resolveBtn = root.querySelector("#tun-resolve");
          const errEl = root.querySelector("#conf-err");

          cancelBtn.addEventListener("click", closeModal);
          ignoreBtn.addEventListener("click", async () => {
            closeModal();
            await runAction("connect_ignoring_conflicts", { mode });
          });
          resolveBtn.addEventListener("click", async () => {
            dialog.setAttribute("closedby", "none");
            $("dialog-close").hidden = true;
            cancelBtn.disabled = true;
            ignoreBtn.disabled = true;
            resolveBtn.disabled = true;
            resolveBtn.textContent = "Отключение…";
            errEl.hidden = true;
            try {
              const res = await rpc("resolve_conflicts_and_connect", { mode, report });
              closeModal();
              if (res?.warning) showNotice(false, `TUN подключён. Замечания: ${res.warning}`);
            } catch (e) {
              dialog.setAttribute("closedby", "any");
              $("dialog-close").hidden = false;
              cancelBtn.disabled = false;
              ignoreBtn.disabled = false;
              resolveBtn.disabled = false;
              resolveBtn.textContent = "Отключить и подключить";
              errEl.textContent = e.message;
              errEl.hidden = false;
            }
          });
        },
      }
    );
  }

  // Keyboard shortcuts & native feel
  document.addEventListener("keydown", (e) => {
    if (e.key === "F5" || (e.ctrlKey && (e.key === "r" || e.key === "R" || e.key === "p" || e.key === "P"))) {
      e.preventDefault();
      return;
    }
    if (e.ctrlKey && !e.shiftKey && !e.altKey) {
      if (e.key === "1") switchTab("connect");
      else if (e.key === "2") switchTab("servers");
      else if (e.key === "3") switchTab("apps");
      else if (e.key === "4") switchTab("settings");
    }
  });

  document.addEventListener("contextmenu", (e) => {
    if (!e.target.closest("input, textarea, pre, .selectable")) {
      e.preventDefault();
    }
  });

  // Boot handshake
  rpc("ready")
    .then((res) => {
      if (res?.version) appVersion = res.version;
      if (res?.snapshot) {
        applySnapshot(res.snapshot, true);
      }
    })
    .catch((e) => showNotice(true, e.message));
})();
