(() => {
  "use strict";

  let snap = null;
  let appVersion = "1.0.17";
  let lastScanRunning = false;
  let lastMascotState = "";
  let lastHeroMascotState = "";
  let connectPending = false;
  let deferredSnapshot = null;
  let activeTab = "connect";
  let appsSubTab = "apps";
  let domainCategory = "direct";
  let serverSearch = "";
  let serverFilter = "all";
  let serverSort = "default";
  let appSearch = "";
  let appSort = "enabled";
  let subsExpanded = true;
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
  let popoverCounter = 1;

  // ── Shared Icons & Popover Registry ────────────────────────────────────────
  const SVG_REFRESH = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2 5.3M20 4v7h-7"/></svg>`;
  const SVG_CLOSE = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>`;
  const SVG_CHEVRON_RIGHT = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>`;
  const SVG_CHEVRON_DOWN = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg>`;
  const SVG_FOLDER = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--warning)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 7.5a2 2 0 0 1 2-2H10l2 2.2h6.5a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/></svg>`;
  const SVG_TOAST_INFO = `<svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="var(--toast-info-icon)"/><rect x="9.1" y="8.8" width="1.8" height="5.8" rx="0.9" fill="var(--on-filled)"/><circle cx="10" cy="6.1" r="1.05" fill="var(--on-filled)"/></svg>`;
  const SVG_TOAST_ERR = `<svg width="16" height="16" viewBox="0 0 20 20" fill="none" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="var(--toast-err-icon)"/><rect x="9.1" y="5.4" width="1.8" height="5.8" rx="0.9" fill="var(--on-filled)"/><circle cx="10" cy="13.9" r="1.05" fill="var(--on-filled)"/></svg>`;

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function mascotSvgHtml(stateName, size, sway, label = "") {
    const isOff = stateName === "off";
    const gillColor = isOff
      ? "var(--mascot-gill-off)"
      : stateName === "bypass"
        ? "var(--mascot-gill-bypass)"
        : "var(--mascot-gill-on)";
    const bodyColor = isOff ? "var(--mascot-body-off)" : "var(--mascot-body)";
    const eyesHtml = isOff
      ? `<g stroke="var(--mascot-eyes)" stroke-width="20" stroke-linecap="round"><line x1="162" y1="272" x2="214" y2="272"/><line x1="298" y1="272" x2="350" y2="272"/></g>`
      : `<circle cx="188" cy="272" r="22" fill="var(--mascot-eyes)"/><circle cx="324" cy="272" r="22" fill="var(--mascot-eyes)"/>`;
    const roleAttr = label ? `role="img" aria-label="${esc(label)}"` : `aria-hidden="true"`;
    return `<svg class="mascot-svg${sway ? " sway" : ""}" width="${size}" height="${size}" viewBox="48 48 416 416" ${roleAttr}>
      <g class="gl-l" stroke="${gillColor}" stroke-width="50" stroke-linecap="round">
        <line x1="156" y1="212" x2="108" y2="164"/>
        <line x1="144" y1="260" x2="84" y2="244"/>
        <line x1="152" y1="304" x2="102" y2="318"/>
      </g>
      <g class="gl-r" stroke="${gillColor}" stroke-width="50" stroke-linecap="round">
        <line x1="356" y1="212" x2="404" y2="164"/>
        <line x1="368" y1="260" x2="428" y2="244"/>
        <line x1="360" y1="304" x2="410" y2="318"/>
      </g>
      <path d="M 256 168 C 334 168, 386 210, 386 274 C 386 330, 336 360, 256 360 C 176 360, 126 330, 126 274 C 126 210, 178 168, 256 168 Z" fill="${bodyColor}"/>
      ${eyesHtml}
    </svg>`;
  }

  function flagOrGlobeHtml(countryCode, label = "", size = 22) {
    if (!countryCode || countryCode === "GLOBE") {
      return `<img class="globe-ico" width="${size}" height="${size}" src="http://ambi.localhost/flag/GLOBE.svg" alt="">`;
    }
    return `<span class="flag-wrap" style="width:${size}px;height:${size}px"><img src="http://ambi.localhost/flag/${encodeURIComponent(countryCode)}.svg" alt="${esc(label || countryCode)}"></span>`;
  }

  function searchFieldHtml(id, ariaLabel, value) {
    return `
      <div class="search-field">
        <svg class="search-ico" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
          <circle cx="11" cy="11" r="7"/>
          <path d="M20 20l-4-4"/>
        </svg>
        <input id="${esc(id)}" type="search" class="search-input" aria-label="${esc(ariaLabel)}" value="${esc(value)}">
      </div>
    `;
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

  function formatFolderPatternRu(pattern) {
    const s = String(pattern || "");
    if (s.startsWith("(?i)^")) {
      let inner = s.slice(5);
      if (inner.endsWith("\\.*")) inner = inner.slice(0, -3);
      else if (inner.endsWith(".*")) inner = inner.slice(0, -2);
      inner = inner.replace(/\\\\/g, "\\").replace(/\\([.+*?^$()[\]{}|])/g, "$1");
      if (/^[a-z]:\\/.test(inner)) {
        inner = inner[0].toUpperCase() + inner.slice(1);
      }
      if (inner.endsWith("\\") && inner.length > 3) inner = inner.slice(0, -1);
      if (inner) return `${inner} · все .exe в папке`;
    }
    return "Все .exe в папке";
  }

  function pluralRu(n, one, few, many) {
    const abs = Math.abs(n);
    const rem100 = abs % 100;
    const rem10 = abs % 10;
    if (rem100 >= 11 && rem100 <= 14) return `${n} ${many}`;
    if (rem10 === 1) return `${n} ${one}`;
    if (rem10 >= 2 && rem10 <= 4) return `${n} ${few}`;
    return `${n} ${many}`;
  }

  function pluralNodesRu(n) {
    return pluralRu(n, "узел", "узла", "узлов");
  }

  function pluralProgramsRu(n) {
    return pluralRu(n, "программа", "программы", "программ");
  }

  function pluralProgramsAccRu(n) {
    return pluralRu(n, "программу", "программы", "программ");
  }

  function pluralSitesRu(n) {
    return pluralRu(n, "сайт", "сайта", "сайтов");
  }

  // ── Shared Native Popover Dropdowns ────────────────────────────────────────
  function closeAllPopovers() {
    document.querySelectorAll(".popover-menu:popover-open").forEach((p) => {
      try { p.hidePopover(); } catch {}
    });
  }

  function positionPopoverToTrigger(trigger, pop) {
    if (!trigger || !pop) return;
    const rect = trigger.getBoundingClientRect();
    const popRect = pop.getBoundingClientRect();
    const pad = 8;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let left = rect.right - popRect.width;
    if (left < pad) left = rect.left;
    if (left + popRect.width > vw - pad) left = Math.max(pad, vw - popRect.width - pad);

    let top = rect.bottom + 6;
    if (top + popRect.height > vh - pad && rect.top - 6 - popRect.height >= pad) {
      top = rect.top - 6 - popRect.height;
    } else if (top + popRect.height > vh - pad) {
      top = Math.max(pad, vh - popRect.height - pad);
    }
    pop.style.left = `${Math.round(left)}px`;
    pop.style.top = `${Math.round(top)}px`;
  }

  function bindPopoverMenu(triggerEl, items) {
    if (!triggerEl || !Array.isArray(items)) return;
    const popId = `pop-menu-${popoverCounter++}`;
    const pop = document.createElement("div");
    pop.id = popId;
    pop.className = "popover-menu";
    pop.setAttribute("popover", "auto");
    pop.setAttribute("focusgroup", "menu");

    let html = "";
    items.forEach((it, idx) => {
      if (it.separator) {
        html += `<div class="popover-sep" aria-hidden="true"></div>`;
      } else {
        html += `<button type="button" class="popover-item${it.danger ? " is-danger" : ""}" data-pop-idx="${idx}" ${it.disabled ? "disabled" : ""}><span>${esc(it.label)}</span></button>`;
      }
    });
    pop.innerHTML = html;
    triggerEl.after(pop);
    pop.addEventListener("click", (e) => e.stopPropagation());

    pop.querySelectorAll("[data-pop-idx]").forEach((b) => {
      b.addEventListener("click", async (e) => {
        e.stopPropagation();
        const item = items[Number(b.dataset.popIdx)];
        try { pop.hidePopover(); } catch {}
        if (item && typeof item.onSelect === "function") {
          await item.onSelect();
        }
      });
    });

    pop.addEventListener("beforetoggle", (e) => {
      const opening = e.newState === "open";
      triggerEl.setAttribute("aria-expanded", String(opening));
      if (opening) {
        requestAnimationFrame(() => positionPopoverToTrigger(triggerEl, pop));
      }
    });
    pop.addEventListener("toggle", (e) => {
      if (e.newState === "closed" && deferredSnapshot && !document.querySelector(".popover-menu:popover-open")) {
        const next = deferredSnapshot;
        deferredSnapshot = null;
        applySnapshot(next, false);
      }
    });

    if (!("focusGroup" in HTMLElement.prototype)) {
      pop.addEventListener("keydown", (e) => {
        const btns = [...pop.querySelectorAll(".popover-item:not(:disabled)")];
        if (!btns.length) return;
        const cur = btns.indexOf(document.activeElement);
        if (e.key === "ArrowDown") {
          e.preventDefault();
          btns[(cur + 1) % btns.length].focus();
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          btns[(cur - 1 + btns.length) % btns.length].focus();
        } else if (e.key === "Home") {
          e.preventDefault();
          btns[0].focus();
        } else if (e.key === "End") {
          e.preventDefault();
          btns[btns.length - 1].focus();
        }
      });
    }

    if ("commandForElement" in HTMLButtonElement.prototype) {
      triggerEl.setAttribute("commandfor", popId);
      triggerEl.setAttribute("command", "toggle-popover");
      triggerEl.addEventListener("click", (e) => e.stopPropagation());
    } else {
      triggerEl.addEventListener("click", (e) => {
        e.stopPropagation();
        pop.togglePopover();
        if (pop.matches(":popover-open")) {
          positionPopoverToTrigger(triggerEl, pop);
          if (e.detail === 0) {
            pop.querySelector(".popover-item:not(:disabled)")?.focus();
          }
        }
      });
    }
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
      subsExpanded = true;
      deferredSnapshot = null;
    }
    const activePanel = $(`tab-${activeTab}`);
    if (!isBoot && activePanel && activePanel.querySelector(".popover-menu:popover-open")) {
      deferredSnapshot = nextSnap;
      renderSidebarStatusOnly();
      renderUpdateBanner();
    } else {
      deferredSnapshot = null;
      renderAll();
    }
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
      if (data.bypass_failover_reason !== undefined) {
        snap.bypass_failover_reason = data.bypass_failover_reason;
      }
      if (data.resolved_eu_now !== undefined) snap.resolved_eu_now = data.resolved_eu_now;
      if (data.resolved_ai_now !== undefined) snap.resolved_ai_now = data.resolved_ai_now;
      if (data.ai_delay_ms !== undefined) snap.ai_delay_ms = data.ai_delay_ms;
      renderSidebarStatusOnly();
      if (activeTab === "connect") patchConnectLiveMetrics();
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

  // Fallback light-dismiss when native closedby="any" is unsupported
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
    closeAllPopovers();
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

  function withPreservedFocusAndScroll(container, renderFn) {
    const scrollHost = $("main-scroll");
    const prevScroll = scrollHost ? scrollHost.scrollTop : 0;
    const prevLog = container.querySelector(".log-box");
    const prevLogTop = prevLog ? prevLog.scrollTop : 0;
    const prevLogLeft = prevLog ? prevLog.scrollLeft : 0;
    const active = document.activeElement;
    let saved = null;
    if (
      active &&
      container.contains(active) &&
      active.id &&
      (active.tagName === "INPUT" ||
        active.tagName === "TEXTAREA" ||
        active.tagName === "SELECT" ||
        active.tagName === "BUTTON")
    ) {
      const isText =
        active.tagName === "TEXTAREA" ||
        (active.tagName === "INPUT" && ["text", "search", "url", "password"].includes(active.type));
      saved = {
        id: active.id,
        value: active.value,
        isText,
        selStart: isText ? active.selectionStart : null,
        selEnd: isText ? active.selectionEnd : null,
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
    const nextLog = container.querySelector(".log-box");
    if (nextLog && (prevLogTop > 0 || prevLogLeft > 0)) {
      nextLog.scrollTop = prevLogTop;
      nextLog.scrollLeft = prevLogLeft;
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

  function isGeminiGeoblocked(m) {
    const s = m && m.gemini_status;
    return !!(s && (s.startsWith("Геоблок") || s.startsWith("Нет доступа")));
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

  function formatUdpBadgesHtml(m) {
    if (!m) return "";
    let out = "";
    if (m.udp_ok === false) {
      out += `<span class="srv-udp-tag is-err" title="UDP STUN не проходит (игры и голос через этот узел нестабильны)">UDP ✗</span>`;
    } else if (m.udp_ok === true) {
      const loss = Number(m.udp_loss_pct ?? 0);
      const rtt = Number(m.udp_rtt_ms ?? 0);
      const jit = Number(m.udp_jitter_ms ?? 0);
      if (loss >= 3) {
        out += `<span class="srv-udp-tag is-warn" title="UDP STUN: ${rtt} мс, джиттер ${jit} мс, потери ${loss}%">UDP ${loss}%</span>`;
      } else {
        out += `<span class="srv-udp-tag is-ok" title="UDP STUN: ${rtt} мс, джиттер ${jit} мс, потери ${loss}%">UDP ${rtt} мс</span>`;
      }
    }
    if (m.needs_fragment === true) {
      out += `<span class="srv-udp-tag" title="Включена автоматическая TLS-фрагментация для обхода ТСПУ">фрагм.</span>`;
    }
    return out;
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

  function effectiveModeKey(useActive = false) {
    if (!snap) return "tun";
    const m = useActive ? (snap.active_mode || snap.mode) : snap.mode;
    if (m === "tun") return "tun";
    const lp = useActive
      ? (snap.active_mode ? !!snap.active_local_proxy_only : !!snap.local_proxy_only)
      : !!snap.local_proxy_only;
    return lp ? "proxy_only" : "proxy";
  }

  function renderSidebarStatusOnly() {
    if (!snap) return;
    const mState = mascotStateName();
    if (mState !== lastMascotState) {
      lastMascotState = mState;
      $("brand-mascot-wrap").innerHTML = mascotSvgHtml(mState, 22, false, "");
    }
    const dot = $("sidebar-dot");
    dot.className = "status-dot";
    if (snap.busy) dot.classList.add("is-busy");
    else if (snap.connected) dot.classList.add(isBypassActive() ? "is-bypass" : "is-on");

    $("sidebar-status").textContent = snap.status_text;
    const mKey = effectiveModeKey(true);
    const modeLabel = mKey === "tun" ? "TUN" : mKey === "proxy_only" ? "Лок. прокси" : "Proxy";
    const modeEl = $("sidebar-mode");
    if (snap.connected) {
      modeEl.textContent = isBypassActive() ? `${modeLabel} · Автообход` : modeLabel;
      $("sidebar-speed").textContent = `↓ ${formatSpeed(snap.down_bps)}  ↑ ${formatSpeed(snap.up_bps)}`;
    } else {
      modeEl.textContent = `Режим: ${modeLabel}`;
      $("sidebar-speed").textContent = "↓ 0 Б/с  ↑ 0 Б/с";
    }

    const failoverBadge = $("hero-failover-badge");
    if (failoverBadge) {
      failoverBadge.hidden = !(snap.connected && snap.auto_failover_bypass);
      failoverBadge.textContent = snap.bypass_failover_reason === "whitelist"
        ? "Белые списки · Автообход"
        : "Автообход активен";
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
    closeAllPopovers();
    deferredSnapshot = null;
    activeTab = tab;
    document.querySelectorAll(".nav-btn").forEach((b) => {
      const isCur = b.dataset.tab === tab;
      b.classList.toggle("is-active", isCur);
      if (isCur) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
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
  $("main-scroll").addEventListener("scroll", closeAllPopovers, { passive: true });

  // CSP-safe capture-phase image error fallback for exe icons (replaces inline onerror attributes).
  document.addEventListener("error", (e) => {
    const t = e.target;
    if (t && t.tagName === "IMG" && t.classList.contains("app-icon-img") && !t.dataset.fallbackApplied) {
      t.dataset.fallbackApplied = "1";
      t.src = "http://ambi.localhost/icon-default.svg";
    }
  }, true);

  // ── CONNECT TAB ────────────────────────────────────────────────────────────
  function buildSummaryAppIconsHtml(items) {
    const picked = (items || []).slice(0, 3);
    if (!picked.length) return "";
    return `<div class="summary-icons-row">${picked.map((it) => {
      if (it.kind === "process_path_regex") {
        return `<svg class="summary-app-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--warning)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 7.5a2 2 0 0 1 2-2H10l2 2.2h6.5a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/></svg>`;
      }
      return `<img class="summary-app-icon app-icon-img" width="18" height="18" src="http://ambi.localhost/icon/${encodeURIComponent(it.pattern)}.png" alt="">`;
    }).join("")}</div>`;
  }

  function computeConnectRouteView() {
    const nodes = snap.nodes || [];
    const findNode = (tag) => (tag ? nodes.find((n) => n.tag === tag) : null);
    const hasStaleScanCache = nodes.some((n) => {
      if (n.role === "direct" || n.isReserve) return false;
      const m = nodeMetrics(n);
      return m && m.phase2_mbps != null && m.measured_via_bridge !== n.needsXrayBridge;
    });
    const formatRouteRightHtml = (node, fallbackText) => {
      if (!node) return `<span class="route-row-fallback">${esc(fallbackText)}</span>${SVG_CHEVRON_RIGHT}`;
      const m = nodeMetrics(node);
      const pingSpan = m?.ttfb_ms != null ? `<span class="num">${m.ttfb_ms} мс</span>` : "";
      const speedSpan = m?.phase2_mbps != null ? `<span class="num">${m.phase2_mbps.toFixed(1)} Мбит/с</span>` : "";
      if (!pingSpan && !speedSpan) {
        return `<span class="route-row-fallback">${esc(fallbackText)}</span>${SVG_CHEVRON_RIGHT}`;
      }
      return `${pingSpan}${speedSpan}${SVG_CHEVRON_RIGHT}`;
    };
    const pinnedMainTag = snap.selected_bypass_tag || snap.selected_main_tag;
    const activeMain = findNode(pinnedMainTag) || findNode(snap.resolved_eu_now);
    const mainName = activeMain ? activeMain.displayName : "Автовыбор";
    const mainCc = activeMain ? activeMain.countryCode : "GLOBE";
    const mainFallback = hasStaleScanCache
      ? "нужен замер скорости"
      : (!pinnedMainTag && snap.auto_failover_bypass ? "автообход" : "по пингу и скорости");
    const activeAi =
      findNode(snap.selected_ai_tag) ||
      findNode(snap.resolved_ai_now) ||
      findNode(snap.auto_ai_tag) ||
      nodes.find((n) => isGeminiOk(nodeMetrics(n)) && !n.isReserve && n.role !== "bypass");
    const aiName = activeAi ? activeAi.displayName : "Автовыбор ИИ";
    const aiCc = activeAi ? activeAi.countryCode : "GLOBE";
    const mainMetricsHtml = formatRouteRightHtml(activeMain, mainFallback);
    const aiMetricsHtml = snap.connected && snap.ai_delay_ms != null && snap.ai_delay_ms > 900
      ? `<span class="num" style="color:var(--warning)" title="Высокий пинг ИИ-сервера — выберите более быстрый узел">${snap.ai_delay_ms} мс · медленно</span>${SVG_CHEVRON_RIGHT}`
      : formatRouteRightHtml(activeAi, "Gemini, ChatGPT");
    return { mainName, mainCc, mainMetricsHtml, aiName, aiCc, aiMetricsHtml };
  }

  function patchConnectLiveMetrics() {
    if (!snap) return;
    const mState = mascotStateName();
    const sway = !!(snap.connected && !snap.busy);
    const mascotKey = `${mState}:${sway}`;
    const mascotWrap = $("hero-mascot-wrap");
    if (mascotWrap && mascotKey !== lastHeroMascotState) {
      lastHeroMascotState = mascotKey;
      const mascotLabel = `Маскот Ambi, ${mState === "off" ? "отключено" : mState === "bypass" ? "автообход" : "подключено"}`;
      mascotWrap.innerHTML = mascotSvgHtml(mState, 118, sway, mascotLabel);
    }
    const rv = computeConnectRouteView();
    const mainFlag = $("route-main-flag");
    const mainNameEl = $("route-main-name");
    const mainMetricsEl = $("route-main-metrics");
    if (mainFlag) mainFlag.innerHTML = flagOrGlobeHtml(rv.mainCc, rv.mainName, 22);
    if (mainNameEl) mainNameEl.textContent = rv.mainName;
    if (mainMetricsEl) mainMetricsEl.innerHTML = rv.mainMetricsHtml;

    const aiFlag = $("route-ai-flag");
    const aiNameEl = $("route-ai-name");
    const aiMetricsEl = $("route-ai-metrics");
    if (aiFlag) aiFlag.innerHTML = flagOrGlobeHtml(rv.aiCc, rv.aiName, 22);
    if (aiNameEl) aiNameEl.textContent = rv.aiName;
    if (aiMetricsEl) aiMetricsEl.innerHTML = rv.aiMetricsHtml;
  }

  function renderConnect() {
    if (!snap) return;
    const el = $("tab-connect");
    const mode = effectiveModeKey(true);
    const rv = computeConnectRouteView();

    const mState = mascotStateName();
    const mascotLabel = `Маскот Ambi, ${mState === "off" ? "отключено" : mState === "bypass" ? "автообход" : "подключено"}`;
    const sway = !!(snap.connected && !snap.busy);
    lastHeroMascotState = `${mState}:${sway}`;

    const isCtaBusy = !!(snap.busy || connectPending);
    const ctaLabel = isCtaBusy
      ? "Переключение…"
      : snap.connected
        ? "Отключить"
        : "Подключить";
    const ctaClass = snap.connected ? "btn btn-danger btn-danger-cta" : "btn btn-connect";

    // Build real-data traffic summary columns
    const isVariantA = snap.route_policy === "variant_a";
    const activeList = (isVariantA ? snap.variant_a_apps : snap.variant_b_excluded_apps) || [];
    const enabledApps = activeList.filter((a) => a.enabled);
    const tunSitesCount = (snap.domain_rules?.eu?.length || 0) + (snap.domain_rules?.us?.length || 0);
    const directSitesCount = snap.domain_rules?.direct?.length || 0;

    let tunnelColHtml = "";
    let directColHtml = "";
    const rightColTitle = isVariantA ? "Напрямую" : "Напрямую (исключения)";

    if (mode === "proxy_only") {
      tunnelColHtml = `
        <div class="traffic-col-text">
          Программы с прокси
          <span class="traffic-col-sub">socks5h:// или http:// на 127.0.0.1:${snap.mixed_port || 17808}</span>
        </div>
      `;
      directColHtml = `
        <div class="traffic-col-text">
          Всё остальное
          <span class="traffic-col-sub">напрямую · WinINET и TUN не трогаются</span>
        </div>
      `;
    } else if (mode !== "tun") {
      tunnelColHtml = `
        <div class="traffic-col-text">
          Системный прокси
          <span class="traffic-col-sub">браузеры и программы через ${snap.mixed_port || 17808}</span>
        </div>
      `;
      directColHtml = `
        <div class="traffic-col-text">
          Сайты РФ
          <span class="traffic-col-sub">${directSitesCount > 0 ? pluralSitesRu(directSitesCount) : "российские домены"}</span>
        </div>
      `;
    } else if (isVariantA) {
      if (enabledApps.length === 0 && tunSitesCount === 0) {
        tunnelColHtml = `
          <div class="traffic-col-text">
            Ничего не выбрано
            <span class="traffic-col-sub">добавьте программы или сайты</span>
          </div>
        `;
      } else {
        const names = enabledApps.slice(0, 2).map((a) => esc(a.label)).join(", ");
        const restApps = Math.max(0, enabledApps.length - 2);
        const subParts = [];
        if (restApps > 0) subParts.push(`и ещё ${pluralProgramsAccRu(restApps)}`);
        if (tunSitesCount > 0) subParts.push(pluralSitesRu(tunSitesCount));
        tunnelColHtml = `
          ${buildSummaryAppIconsHtml(enabledApps)}
          <div class="traffic-col-text">
            ${names || "Выбранные сайты"}
            ${subParts.length ? `<span class="traffic-col-sub">${esc(subParts.join(" · "))}</span>` : ""}
          </div>
        `;
      }
      directColHtml = `
        <div class="traffic-col-text">
          Всё остальное
          <span class="traffic-col-sub">${directSitesCount > 0 ? `и ${pluralSitesRu(directSitesCount)} РФ` : "остальной трафик и сайты РФ"}</span>
        </div>
      `;
    } else {
      tunnelColHtml = `
        <div class="traffic-col-text">
          Всё остальное
          <span class="traffic-col-sub">кроме исключений</span>
        </div>
      `;
      if (enabledApps.length === 0) {
        directColHtml = `
          <div class="traffic-col-text">
            Системные программы
            <span class="traffic-col-sub">${directSitesCount > 0 ? `и ${pluralSitesRu(directSitesCount)} РФ` : "и сайты РФ"}</span>
          </div>
        `;
      } else {
        const names = enabledApps.slice(0, 2).map((a) => esc(a.label)).join(", ");
        const restApps = Math.max(0, enabledApps.length - 2);
        const subParts = [];
        if (restApps > 0) subParts.push(`и ещё ${restApps}`);
        if (directSitesCount > 0) subParts.push(`${pluralSitesRu(directSitesCount)} РФ`);
        directColHtml = `
          ${buildSummaryAppIconsHtml(enabledApps)}
          <div class="traffic-col-text">
            ${names}
            ${subParts.length ? `<span class="traffic-col-sub">${esc(subParts.join(" · "))}</span>` : ""}
          </div>
        `;
      }
    }

    let html = `
      <div class="connect-center">
        <div class="hero">
          <span id="hero-mascot-wrap">${mascotSvgHtml(mState, 118, sway, mascotLabel)}</span>
          <h1 class="hero-status">${esc(snap.status_text)}</h1>
          <span id="hero-failover-badge" class="badge is-warn" ${snap.connected && snap.auto_failover_bypass ? "" : "hidden"}>${snap.bypass_failover_reason === "whitelist" ? "Белые списки · Автообход" : "Автообход активен"}</span>
        </div>

        <button id="btn-connect-cta" type="button" class="${ctaClass}" ${isCtaBusy ? "disabled" : ""}>${ctaLabel}</button>

        <section class="routes-surface" aria-label="Выбор маршрутов">
          <button id="card-route-main" type="button" class="route-row">
            <span class="route-row-label">Основной трафик</span>
            <span class="route-row-node">
              <span id="route-main-flag">${flagOrGlobeHtml(rv.mainCc, rv.mainName, 22)}</span>
              <span id="route-main-name" class="route-row-name">${esc(rv.mainName)}</span>
            </span>
            <span id="route-main-metrics" class="route-row-metrics">${rv.mainMetricsHtml}</span>
          </button>

          <button id="card-route-ai" type="button" class="route-row">
            <span class="route-row-label">ИИ-сервисы</span>
            <span class="route-row-node">
              <span id="route-ai-flag">${flagOrGlobeHtml(rv.aiCc, rv.aiName, 22)}</span>
              <span id="route-ai-name" class="route-row-name">${esc(rv.aiName)}</span>
            </span>
            <span id="route-ai-metrics" class="route-row-metrics">${rv.aiMetricsHtml}</span>
          </button>
        </section>

        <div class="policy-summary-group">
          <div class="policy-switch-primary" role="group" aria-label="Режим маршрутизации">
            <button type="button" class="seg-btn ${isVariantA ? "is-active" : ""}" aria-pressed="${isVariantA}" data-policy="variant_a">Только выбранные</button>
            <button type="button" class="seg-btn ${!isVariantA ? "is-active" : ""}" aria-pressed="${!isVariantA}" data-policy="variant_b">Все, кроме исключений</button>
          </div>

          <section class="traffic-summary-card">
            <div class="traffic-summary-title">Как пойдёт трафик</div>
            <div class="traffic-cols">
              <div class="traffic-col">
                <span class="traffic-col-label">Через туннель</span>
                <div class="traffic-col-content">${tunnelColHtml}</div>
              </div>
              <div class="traffic-divider" aria-hidden="true"></div>
              <div class="traffic-col">
                <span class="traffic-col-label">${rightColTitle}</span>
                <div class="traffic-col-content">${directColHtml}</div>
              </div>
            </div>
            <div class="traffic-summary-footer">
              <button id="btn-all-rules" type="button" class="link-btn">Все правила</button>
            </div>
          </section>
        </div>
    `;

    if (!snap.subscriptions || snap.subscriptions.length === 0) {
      html += `
        <div class="empty-invite-card">
          <span>Добавьте подписку, чтобы подключиться к серверам</span>
          <button id="btn-empty-add-sub" type="button" class="btn btn-primary btn-sm">Добавить подписку</button>
        </div>
      `;
    }
    if (snap.app_rules_dirty || snap.tunnel_settings_dirty) {
      const dirtyText = snap.app_rules_dirty && snap.tunnel_settings_dirty
        ? "Настройки туннеля и список программ изменены — переподключитесь для применения."
        : snap.tunnel_settings_dirty
          ? "Параметры подключения (режим / стек / MTU / DNS / фрагментация) изменены — переподключитесь для применения."
          : "Список программ изменён — переподключитесь для применения.";
      html += `
        <div class="alert-banner">
          <span>${dirtyText}</span>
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

    html += `</div>`;

    withPreservedFocusAndScroll(el, () => {
      el.innerHTML = html;
    });

    $("btn-connect-cta").addEventListener("click", handleConnectToggle);
    $("card-route-main").addEventListener("click", () => openNodePicker("main"));
    $("card-route-ai").addEventListener("click", () => openNodePicker("ai"));
    $("btn-all-rules").addEventListener("click", () => switchTab("apps"));
    el.querySelectorAll("[data-policy]").forEach((b) => {
      b.addEventListener("click", () => runAction("set_route_policy", { policy: b.dataset.policy }));
    });
    $("btn-empty-add-sub")?.addEventListener("click", handleQuickAddSub);
    $("btn-reconnect-dirty")?.addEventListener("click", handleReconnect);
    $("btn-allow-insecure-connect")?.addEventListener("click", openAllowInsecureTlsModal);
  }

  async function handleReconnect() {
    if (!snap || snap.busy || connectPending) return;
    connectPending = true;
    const cta = $("btn-connect-cta");
    if (cta) cta.disabled = true;
    try {
      const targetMode = effectiveModeKey(false);
      const res = await rpc("reconnect", { mode: targetMode });
      if (res && res.conflicts) {
        openConflictModal(res.mode || targetMode, res.report || res.conflicts);
      }
    } catch (e) {
      showNotice(true, e.message);
    } finally {
      connectPending = false;
      const curCta = $("btn-connect-cta");
      if (curCta && snap && !snap.busy) curCta.disabled = false;
    }
  }

  async function handleConnectToggle() {
    if (!snap || snap.busy || connectPending) return;
    connectPending = true;
    const cta = $("btn-connect-cta");
    if (cta) {
      cta.disabled = true;
      cta.textContent = "Переключение…";
    }
    try {
      if (snap.connected) {
        await runAction("disconnect");
      } else {
        const targetMode = effectiveModeKey(false);
        const res = await rpc("connect", { mode: targetMode });
        if (res && res.conflicts) {
          openConflictModal(res.mode || targetMode, res.report || res.conflicts);
        }
      }
    } catch (e) {
      showNotice(true, e.message);
    } finally {
      connectPending = false;
      if (activeTab === "connect") renderConnect();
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

    const filtered = nodes.filter((n) => {
      if (serverFilter === "primary" && n.isReserve) return false;
      if (serverFilter === "reserve" && !n.isReserve) return false;
      if (serverFilter === "ai") {
        if (snap.active_scenario !== "bypass" && n.role === "bypass") return false;
        if (!isGeminiOk(nodeMetrics(n)) && n.role !== "aius") return false;
      }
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
    const sortArrow = (col) => (serverSort === col ? (col === "ping" ? " ↑" : " ↓") : "");

    let html = `
      <div class="page-header">
        <h1 class="page-title">Серверы и подписки</h1>
        <div class="flex-row">
          <button id="btn-quick-sub" type="button" class="btn btn-primary">Добавить подписку</button>
          ${scanning ? `<button id="btn-stop-scan" type="button" class="btn btn-danger">Остановить тест</button>` : ""}
          <div class="split-btn">
            <button id="btn-refresh-all" type="button" class="btn split-main">Обновить подписки</button>
            <button id="btn-check-menu" type="button" class="btn split-caret" aria-label="Варианты обновления и проверки" aria-haspopup="menu" aria-expanded="false">${SVG_CHEVRON_DOWN}</button>
          </div>
        </div>
      </div>

      <section class="panel-list">
        <div class="subs-header-row">
          <button id="btn-toggle-subs" type="button" class="subs-header-btn" aria-expanded="${subsExpanded}">
            <span>Подписки <span class="count-muted seg-count num">${subs.length}</span></span>
          </button>
          <button id="btn-manual-sub" type="button" class="link-btn is-sm">Добавить вручную…</button>
        </div>
    `;

    if (subsExpanded) {
      if (subs.length === 0) {
        html += `<div class="muted-empty" style="border-top:1px solid var(--border)">Нет подписок. Скопируйте ссылку и нажмите «Добавить подписку» или добавьте вручную.</div>`;
      } else {
        for (const s of subs) {
          const subText = s.updated_at
            ? `${pluralNodesRu(s.node_count)} · обновлена ${formatDateShort(s.updated_at)}`
            : pluralNodesRu(s.node_count);
          let quotaRight = "";
          let progressHtml = "";
          if (s.userinfo) {
            const left = s.userinfo.total_bytes > 0
              ? `${formatBytes(s.userinfo.used_bytes)} из ${formatBytes(s.userinfo.total_bytes)}`
              : "Безлимит";
            const exp = s.userinfo.expire_at ? ` · до ${formatDateShort(s.userinfo.expire_at)}` : "";
            quotaRight = `${left}${exp}`;
            if (s.userinfo.total_bytes > 0) {
              const pct = Math.min(100, (s.userinfo.used_bytes / s.userinfo.total_bytes) * 100);
              progressHtml = `<div class="sub-progress-wrap"><div class="progress-track"><div class="progress-fill" style="width:${pct.toFixed(1)}%"></div></div></div>`;
            }
          } else if (!s.has_url) {
            quotaRight = "Ручной список";
          }
          html += `
            <div class="sub-row">
              <div class="sub-main-col">
                <div class="sub-name-line">
                  <span class="sub-name-text">${esc(s.name)}</span>
                  ${s.priority === "reserve" ? `<span class="mono sub-prio-tag">резерв</span>` : ""}
                </div>
                <div class="row-sub">${esc(subText)}</div>
              </div>
              ${quotaRight ? `<div class="sub-quota-text num">${esc(quotaRight)}</div>` : ""}
              <div class="sub-actions">
                ${s.has_url ? `<button type="button" class="btn-square btn-square-sub" data-sub-refresh="${esc(s.id)}" aria-label="Обновить подписку">${SVG_REFRESH}</button>` : ""}
                <button type="button" class="btn-square btn-square-sub" data-sub-menu="${esc(s.id)}" aria-label="Действия с подпиской" aria-haspopup="menu" aria-expanded="false">⋯</button>
              </div>
              ${progressHtml}
              ${s.last_error ? `<div class="sub-error">${esc(s.last_error)}</div>` : ""}
            </div>
          `;
        }
      }
    }
    html += `</section>`;

    if (scanning) {
      const done = snap.scan.completed ?? snap.scan.done ?? 0;
      const total = Math.max(1, snap.scan.total || 1);
      const pct = Math.min(100, (done / total) * 100);
      html += `
        <div class="panel" style="display:flex;flex-direction:column;gap:6px">
          <div class="flex-row num" style="justify-content:space-between;font-size:12px;color:var(--text-secondary)">
            <span>${esc(snap.scan.message || "Проверка серверов…")}</span>
            <span>${done}/${snap.scan.total}</span>
          </div>
          <div class="progress-track"><div class="progress-fill" style="width:${pct.toFixed(1)}%"></div></div>
        </div>
      `;
    }

    html += `
      <div class="toolbar">
        ${searchFieldHtml("srv-search", "Поиск сервера или страны", serverSearch)}
        <div class="segmented on-surface" role="group" aria-label="Фильтр серверов">
          ${[
            ["all", "Все"],
            ["primary", "Основные"],
            ["reserve", "Резерв"],
            ["ai", "ИИ"],
            ["bypass", "Обход"],
          ].map(([k, lbl]) => `<button type="button" class="seg-btn ${serverFilter === k ? "is-active" : ""}" aria-pressed="${serverFilter === k}" data-filter="${k}">${lbl}</button>`).join("")}
        </div>
      </div>
    `;

    if (filtered.length === 0) {
      html += `<section class="panel-list"><div class="muted-empty">Нет серверов по выбранным условиям</div></section>`;
    } else {
      html += `
        <section class="panel-list">
          <div class="srv-grid-row srv-header">
            <span></span>
            <button type="button" class="srv-sort-btn ${serverSort === "default" ? "is-active" : ""}" aria-pressed="${serverSort === "default"}" data-sort="default">Сервер</button>
            <span>Роль</span>
            <button type="button" class="srv-sort-btn is-right ${serverSort === "speed" ? "is-active" : ""}" aria-pressed="${serverSort === "speed"}" data-sort="speed">Скорость, Мбит/с${sortArrow("speed")}</button>
            <button type="button" class="srv-sort-btn is-right ${serverSort === "ping" ? "is-active" : ""}" aria-pressed="${serverSort === "ping"}" data-sort="ping">Пинг${sortArrow("ping")}</button>
            <span></span>
          </div>
      `;
      for (const n of filtered) {
        const m = nodeMetrics(n);
        const selMain = currentMainSel === n.tag;
        const selAi = snap.selected_ai_tag === n.tag;
        const selected = serverFilter === "ai" ? selAi : selMain;

        const hasProblem = !!(m && m.ttfb_ms == null && m.status_text && m.status_text !== "OK");
        const isAiGeoblocked = !hasProblem && serverFilter === "ai" && isGeminiGeoblocked(m);
        const problemText = hasProblem
          ? (m.status_text.length > 18 ? "Таймаут проверки" : m.status_text)
          : "";
        let roleText = "";
        if (hasProblem) {
          roleText = problemText;
        } else if (n.isReserve) {
          roleText = "Резерв";
        } else if (n.role === "bypass") {
          roleText = roleLabelRu(n.role);
        } else if (isAiGeoblocked) {
          roleText = "Геоблок ИИ";
        } else if (n.role === "aius" || n.role === "voice") {
          roleText = roleLabelRu(n.role);
        } else if (isGeminiOk(m)) {
          roleText = geminiBadgeLabel(m) || "ИИ";
        } else {
          roleText = "Основной";
        }

        const speedText = m?.phase2_mbps != null ? m.phase2_mbps.toFixed(1) : "—";
        const pingText = m?.ttfb_ms != null ? `${m.ttfb_ms} мс` : "—";

        html += `
          <div class="srv-grid-row srv-row${selected ? " is-selected" : ""}" role="button" aria-pressed="${selected}" data-select-node="${esc(n.tag)}" tabindex="0">
            ${flagOrGlobeHtml(n.countryCode, n.countryNameRu || n.countryCode, 22)}
            <div class="srv-name-col">
              <div class="srv-name-line">
                <span class="srv-name-text">${esc(n.displayName)}</span>
                ${selected ? `<span class="srv-active-dot" aria-label="Выбран"></span>` : ""}
              </div>
              <div class="srv-sub-line">${esc(n.subscriptionName)} <span class="mono" style="font-size:11px">${esc(n.protocol.toUpperCase())}</span> ${formatUdpBadgesHtml(m)}</div>
            </div>
            <span class="srv-role-col${hasProblem || isAiGeoblocked ? " is-warn" : ""}" title="${esc(hasProblem && m?.status_text ? m.status_text : roleText)}">${esc(roleText)}</span>
            <span class="srv-speed-col mono">${speedText}</span>
            <span class="srv-ping-col mono">${pingText}</span>
            <button type="button" class="btn-square btn-row-menu" data-srv-menu="${esc(n.tag)}" aria-label="Действия с сервером" aria-haspopup="menu" aria-expanded="false">⋯</button>
          </div>
        `;
      }
      html += `</section>`;
    }

    withPreservedFocusAndScroll(el, () => {
      el.innerHTML = html;
    });

    $("btn-quick-sub").addEventListener("click", handleQuickAddSub);
    $("btn-manual-sub")?.addEventListener("click", () => openSubModal(null));
    $("btn-refresh-all").addEventListener("click", () => runAction("refresh_all_subscriptions", {}, "Подписки обновлены"));
    $("btn-stop-scan")?.addEventListener("click", () => runAction("stop_scan"));

    const splitMenuItems = [
      { label: "Обновить подписки", onSelect: () => runAction("refresh_all_subscriptions", {}, "Подписки обновлены") },
      { label: "Пинг", disabled: scanning, onSelect: () => runAction("start_ping_scan") },
      { label: "Пинг и скорость", disabled: scanning, onSelect: () => runAction("start_primary_scan") },
    ];
    if (scanning) {
      splitMenuItems.push({ separator: true });
      splitMenuItems.push({ label: "Остановить тест", danger: true, onSelect: () => runAction("stop_scan") });
    }
    bindPopoverMenu($("btn-check-menu"), splitMenuItems);

    $("btn-toggle-subs").addEventListener("click", () => {
      subsExpanded = !subsExpanded;
      renderServers();
    });
    $("srv-search").addEventListener("input", (e) => {
      serverSearch = e.target.value;
      renderServers();
    });
    el.querySelectorAll("[data-filter]").forEach((b) => {
      b.addEventListener("click", () => {
        serverFilter = b.dataset.filter;
        renderServers();
      });
    });
    el.querySelectorAll("[data-sort]").forEach((b) => {
      b.addEventListener("click", () => {
        const next = b.dataset.sort;
        serverSort = serverSort === next && next !== "default" ? "default" : next;
        renderServers();
      });
    });
    el.querySelectorAll("[data-sub-refresh]").forEach((b) => {
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        runAction("refresh_subscription", { id: b.dataset.subRefresh }, "Подписка обновлена");
      });
    });
    el.querySelectorAll("[data-sub-menu]").forEach((b) => {
      const sub = subs.find((s) => s.id === b.dataset.subMenu);
      if (!sub) return;
      bindPopoverMenu(b, [
        { label: "Настроить", onSelect: () => openSubModal(sub) },
        { label: "Добавить подписку вручную…", onSelect: () => openSubModal(null) },
        { separator: true },
        {
          label: "Удалить",
          danger: true,
          onSelect: () => openConfirmModal(
            "Удалить подписку?",
            `Подписка «${sub.name}» и все её серверы будут удалены.`,
            "Удалить",
            true,
            () => runAction("delete_subscription", { id: sub.id }, "Подписка удалена")
          ),
        },
      ]);
    });
    el.querySelectorAll("[data-select-node]").forEach((row) => {
      const selectNode = () => {
        const tag = row.dataset.selectNode;
        if (serverFilter === "ai") runAction("select_ai_node", { tag });
        else runAction("select_main_node", { tag });
      };
      row.addEventListener("click", selectNode);
      row.addEventListener("keydown", (e) => {
        if (e.target === row && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault();
          selectNode();
        }
      });
    });
    el.querySelectorAll("[data-srv-menu]").forEach((b) => {
      const node = filtered.find((n) => n.tag === b.dataset.srvMenu);
      if (!node) return;
      bindPopoverMenu(b, [
        { label: "Выбрать для основного", onSelect: () => runAction("select_main_node", { tag: node.tag }) },
        { label: "Выбрать для ИИ", onSelect: () => runAction("select_ai_node", { tag: node.tag }) },
        {
          label: "Замерить скорость",
          disabled: scanning,
          onSelect: () => runAction("start_single_test", { tag: node.tag }),
        },
        { separator: true },
        {
          label: "Назначить роль…",
          onSelect: () => openNodeRoleModal(node.key, node.displayName, node.overrideRole),
        },
      ]);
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

    const isVariantA = snap.route_policy === "variant_a";
    const activeAppsCount = isVariantA ? snap.variant_a_count : snap.variant_b_count;

    let html = `
      <div class="page-header">
        <h1 class="page-title">Программы и сайты</h1>
        <div class="segmented on-surface" role="group" aria-label="Раздел правил">
          <button type="button" class="seg-btn ${appsSubTab === "apps" ? "is-active" : ""}" aria-pressed="${appsSubTab === "apps"}" data-subtab="apps">Программы<span class="seg-count num">${activeAppsCount}</span></button>
          <button type="button" class="seg-btn ${appsSubTab === "sites" ? "is-active" : ""}" aria-pressed="${appsSubTab === "sites"}" data-subtab="sites">Сайты и домены<span class="seg-count num">${totalDomains}</span></button>
        </div>
      </div>
    `;

    if (appsSubTab === "apps") {
      const rawList = isVariantA
        ? (snap.variant_a_apps || [])
        : (snap.variant_b_excluded_apps || []);
      const enabledCount = rawList.filter((it) => it.enabled).length;
      const aq = appSearch.trim().toLowerCase();

      const filtered = rawList.filter((it) => {
        if (!aq) return true;
        return (
          (it.label || "").toLowerCase().includes(aq) ||
          (it.pattern || "").toLowerCase().includes(aq)
        );
      });

      const list = [...filtered];
      if (appSort === "enabled") {
        list.sort((a, b) => {
          if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
          return (a.label || "").localeCompare(b.label || "", "ru");
        });
      } else {
        list.sort((a, b) => (a.label || "").localeCompare(b.label || "", "ru"));
      }

      const policyExplain = isVariantA
        ? "Через туннель пойдут только программы из списка"
        : "Через туннель пойдут все программы, кроме исключений";

      html += `
        <div class="policy-inline-row">
          <div class="segmented on-surface" role="group" aria-label="Режим программ">
            <button type="button" class="seg-btn ${isVariantA ? "is-active" : ""}" aria-pressed="${isVariantA}" data-policy="variant_a">Только выбранные</button>
            <button type="button" class="seg-btn ${!isVariantA ? "is-active" : ""}" aria-pressed="${!isVariantA}" data-policy="variant_b">Все, кроме исключений</button>
          </div>
          <span class="policy-explain">${policyExplain}</span>
        </div>

        <div class="toolbar">
          ${searchFieldHtml("app-search", "Поиск программы", appSearch)}
          <button id="btn-running-procs" type="button" class="btn btn-primary">Запущенные…</button>
          <button id="btn-pick-exe" type="button" class="btn">Выбрать .exe</button>
          <button id="btn-pick-folder" type="button" class="btn">Папка</button>
          <button id="btn-presets-menu" type="button" class="btn" aria-haspopup="menu" aria-expanded="false">Набор ${SVG_CHEVRON_DOWN}</button>
        </div>
      `;

      if (rawList.length === 0) {
        html += `<section class="panel-list"><div class="muted-empty">Список пуст. Выберите запущенную программу, файл .exe или готовый набор.</div></section>`;
      } else {
        html += `
          <section class="panel-list">
            <div class="list-meta-header">
              <span class="num">Включено ${enabledCount} из ${rawList.length}</span>
              <button id="btn-apps-sort" type="button" class="list-sort-btn">${appSort === "enabled" ? "Сначала включённые" : "По алфавиту"}</button>
            </div>
        `;
        if (list.length === 0) {
          html += `<div class="muted-empty" style="border-top:1px solid var(--border)">Ничего не найдено</div>`;
        } else {
          for (const item of list) {
            const isFolder = item.kind === "process_path_regex";
            const iconHtml = isFolder
              ? SVG_FOLDER
              : `<img class="app-icon-bare app-icon-img" width="20" height="20" src="http://ambi.localhost/icon/${encodeURIComponent(item.pattern)}.png" alt="">`;
            const subKind = isFolder ? formatFolderPatternRu(item.pattern) : item.pattern;
            html += `
              <div class="app-item-row">
                ${iconHtml}
                <div class="row-meta">
                  <div class="row-title">${esc(item.label)}</div>
                  <div class="row-sub-ellipsis mono" title="${esc(subKind)}">${esc(subKind)}</div>
                </div>
                <div class="row-actions">
                  <input type="checkbox" class="switch-input" aria-label="${esc(item.label)}" data-toggle-app="${esc(item.id)}" ${item.enabled ? "checked" : ""}>
                  <button type="button" class="btn-square" data-del-app="${esc(item.id)}" aria-label="Удалить">${SVG_CLOSE}</button>
                </div>
              </div>
            `;
          }
        }
        html += `</section>`;
      }
    } else {
      const doms = snap.domain_rules?.[domainCategory] || [];
      html += `
        <div class="segmented on-surface" role="group" aria-label="Категория доменов" style="flex-wrap:wrap">
          ${[
            ["direct", "Напрямую (РФ)"],
            ["eu", "Через VPN"],
            ["us", "Через ИИ"],
            ["block", "Блокировка"],
          ].map(([k, lbl]) => `<button type="button" class="seg-btn ${domainCategory === k ? "is-active" : ""}" aria-pressed="${domainCategory === k}" data-dom-cat="${k}">${lbl}<span class="seg-count num">${snap.domain_rules?.[k]?.length || 0}</span></button>`).join("")}
        </div>
        <div class="field-row">
          <input id="dom-input" type="text" class="input" placeholder="Например: example.com" aria-label="Домен для добавления">
          <button id="btn-add-dom" type="button" class="btn btn-primary">Добавить</button>
        </div>
      `;
      if (doms.length === 0) {
        html += `<section class="panel-list"><div class="muted-empty">В этой категории нет пользовательских доменов.</div></section>`;
      } else {
        html += `<section class="panel-list">`;
        for (const d of doms) {
          html += `
            <div class="app-item-row" style="min-height:42px">
              <div class="row-meta">
                <div class="mono" style="font-size:12.5px">${esc(d)}</div>
              </div>
              <button type="button" class="btn-square" data-del-dom="${esc(d)}" aria-label="Удалить домен">${SVG_CLOSE}</button>
            </div>
          `;
        }
        html += `</section>`;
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
    $("app-search")?.addEventListener("input", (e) => {
      appSearch = e.target.value;
      renderApps();
    });
    $("btn-apps-sort")?.addEventListener("click", () => {
      appSort = appSort === "enabled" ? "alpha" : "enabled";
      renderApps();
    });
    $("btn-running-procs")?.addEventListener("click", openRunningProcessesModal);
    $("btn-pick-exe")?.addEventListener("click", () => runAction("pick_exe_file"));
    $("btn-pick-folder")?.addEventListener("click", () => runAction("pick_folder"));
    if ($("btn-presets-menu")) {
      const presetDefs = [
        ["browsers", "Браузеры"],
        ["messengers", "Мессенджеры"],
        ["terminals", "Терминалы"],
        ["games", "Игры"],
        ["torrents", "Торренты"],
      ];
      bindPopoverMenu($("btn-presets-menu"), presetDefs.map(([key, label]) => ({
        label,
        onSelect: async () => {
          const res = await runAction("apply_app_preset", { preset: key });
          if (res) showNotice(false, res.added ? `Добавлено программ: ${res.added}` : "Все программы из набора уже в списке");
        },
      })));
    }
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
      const inp = $("dom-input");
      if (!inp) return;
      const val = inp.value.trim();
      if (!val) return;
      const ok = await runAction("add_domain_rule", { category: domainCategory, domain: val });
      const cur = $("dom-input");
      if (ok !== null && cur && cur.value.trim() === val) {
        cur.value = "";
      }
    });
    $("dom-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") $("btn-add-dom")?.click();
    });
    el.querySelectorAll("[data-del-dom]").forEach((b) => {
      b.addEventListener("click", () => runAction("remove_domain_rule", { category: domainCategory, domain: b.dataset.delDom }));
    });
    $("btn-reconnect-apps")?.addEventListener("click", handleReconnect);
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
    const socks5hUrl = `socks5h://${authAddr}`;
    const socksUrl = `socks5://${authAddr}`;
    const httpUrl = `http://${authAddr}`;
    const cfgMode = effectiveModeKey(false);
    const activeModeKey = effectiveModeKey(true);
    const proxySub = snap.connected && snap.mixed_port
      ? (activeModeKey === "proxy_only"
        ? "Активен сейчас · только локальный HTTP / SOCKS5h (без TUN и WinINET)"
        : "Активен сейчас · HTTP и SOCKS5 со случайными логином и паролем")
      : "Активируется при подключении · случайные логин и пароль сохраняются";
    const geoDate = snap.geo_rules_updated_at
      ? `Обновлены ${formatDateShort(snap.geo_rules_updated_at)}`
      : "Файлы не найдены";
    const pkgLabel = snap.is_portable ? "Portable" : "Установленная версия";
    const tunMgr = snap.service_available ? "AmbiService" : "UAC";
    const versionSub = availableUpdate
      ? `${pkgLabel} · доступна v${availableUpdate.latestVersion}`
      : `${pkgLabel} · установлена последняя версия`;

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

    const updBtnHtml = availableUpdate
      ? `<button id="btn-about-upd" type="button" class="btn btn-primary" ${updateInstalling ? "disabled" : ""}>${updateInstalling ? "Установка…" : `Обновить до v${esc(availableUpdate.latestVersion)}`}</button>`
      : `<button id="btn-about-check" type="button" class="btn" ${updateChecking ? "disabled" : ""}>${updateChecking ? "Проверка…" : "Проверить обновления"}</button>`;

    const html = `
      <div class="page-header"><h1 class="page-title">Настройки</h1></div>
      ${snap.tunnel_settings_dirty ? `
        <div class="alert-banner">
          <span>Параметры подключения изменены — переподключитесь, чтобы применить их.</span>
          <button id="btn-reconnect-settings" type="button" class="btn btn-sm">Переподключить</button>
        </div>
      ` : ""}

      <div class="section-label">Поведение</div>
      <section class="panel-list">
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Сворачивать в трей при закрытии</div>
            <div class="row-sub">Окно закроется, Ambi останется в трее</div>
          </div>
          <input id="sw-tray" type="checkbox" class="switch-input" aria-label="Сворачивать в трей при закрытии" ${snap.minimize_to_tray ? "checked" : ""}>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Подключаться при запуске</div>
          </div>
          <input id="sw-autoconnect" type="checkbox" class="switch-input" aria-label="Подключаться при запуске" ${snap.auto_connect_on_launch ? "checked" : ""}>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Запускать вместе с Windows</div>
            <div class="row-sub">Свёрнутым в трей</div>
          </div>
          <input id="sw-autostart" type="checkbox" class="switch-input" aria-label="Запускать вместе с Windows" ${snap.autostart_enabled ? "checked" : ""}>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Автообновление подписок</div>
            <div class="row-sub">Основные подписки, в фоне</div>
          </div>
          <input id="sw-autosubs" type="checkbox" class="switch-input" aria-label="Автообновление подписок" ${snap.auto_update_subscriptions ? "checked" : ""}>
        </div>
        <div class="panel-row">
          <div class="row-meta"><div class="row-title">Интервал обновления</div></div>
          <div class="segmented on-surface">
            ${[6, 12, 24, 72].map((h) => `<button type="button" class="seg-btn ${snap.sub_update_interval_hours === h ? "is-active" : ""}" aria-pressed="${snap.sub_update_interval_hours === h}" data-sub-int="${h}">${h} ч</button>`).join("")}
          </div>
        </div>
      </section>

      <div class="section-label">Данные</div>
      <section class="panel-list">
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Базы российских сайтов</div>
            <div class="row-sub">${esc(geoDate)}</div>
          </div>
          <button id="btn-geo-upd" type="button" class="btn" ${snap.geo_updating ? "disabled" : ""}>${snap.geo_updating ? "Обновление…" : "Обновить"}</button>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Резервная копия</div>
            <div class="row-sub">Программы, домены, роли серверов</div>
          </div>
          <div class="flex-row">
            <button id="btn-export-bk" type="button" class="btn">Экспорт</button>
            <button id="btn-import-bk" type="button" class="btn">Импорт</button>
          </div>
        </div>
      </section>

      <div class="section-label">Дополнительно</div>
      <section class="panel-list">
        <div class="panel-row" style="padding:0">
          <button id="btn-toggle-adv" type="button" class="panel-row panel-disclosure" aria-expanded="${advancedExpanded}">
            <div class="row-meta">
              <div class="row-title">Расширенные настройки</div>
              <div class="row-sub">Режим работы, TUN, DNS, HWID, локальный прокси</div>
            </div>
            <span class="panel-disclosure-chevron">${SVG_CHEVRON_RIGHT}</span>
          </button>
        </div>
        ${advancedExpanded ? `
        <div class="disclosure-body">
          <div class="panel-list">
            <div class="panel-row" style="flex-wrap:wrap">
              <div class="row-meta">
                <div class="row-title">Режим работы</div>
                <div class="row-sub">Локальный прокси не создаёт TUN и не меняет системный прокси Windows — удобно рядом с Kordon / Zapret</div>
              </div>
              <div class="segmented on-surface">
                <button type="button" class="seg-btn ${cfgMode === "tun" ? "is-active" : ""}" aria-pressed="${cfgMode === "tun"}" data-mode="tun">TUN</button>
                <button type="button" class="seg-btn ${cfgMode === "proxy" ? "is-active" : ""}" aria-pressed="${cfgMode === "proxy"}" data-mode="proxy">Системный прокси</button>
                <button type="button" class="seg-btn ${cfgMode === "proxy_only" ? "is-active" : ""}" aria-pressed="${cfgMode === "proxy_only"}" data-mode="proxy_only">Локальный прокси</button>
              </div>
            </div>
            <div class="panel-row">
              <div class="row-meta">
                <div class="row-title">Стек TUN</div>
                <div class="row-sub">System — ниже задержка для игр; gVisor — выше совместимость</div>
              </div>
              <div class="segmented on-surface">
                <button type="button" class="seg-btn ${snap.stack === "gvisor" ? "is-active" : ""}" aria-pressed="${snap.stack === "gvisor"}" data-stack="gvisor">gVisor</button>
                <button type="button" class="seg-btn ${snap.stack === "mixed" ? "is-active" : ""}" aria-pressed="${snap.stack === "mixed"}" data-stack="mixed">Mixed</button>
                <button type="button" class="seg-btn ${snap.stack === "system" ? "is-active" : ""}" aria-pressed="${snap.stack === "system"}" data-stack="system">System</button>
              </div>
            </div>
            <div class="panel-row" style="flex-wrap:wrap">
              <div class="row-meta">
                <div class="row-title">TUN MTU</div>
                <div class="row-sub">Размер пакета туннеля (применится после переподключения)</div>
              </div>
              <div class="segmented on-surface">
                ${[
                  ["", "Авто (1400)"],
                  ["1280", "1280"],
                  ["1360", "1360"],
                  ["1400", "1400"],
                  ["1420", "1420"],
                ].map(([val, lbl]) => {
                  const cur = snap.tun_mtu == null ? "" : String(snap.tun_mtu);
                  return `<button type="button" class="seg-btn ${cur === val ? "is-active" : ""}" aria-pressed="${cur === val}" data-mtu="${val}">${lbl}</button>`;
                }).join("")}
              </div>
            </div>
            <div class="panel-row" style="flex-wrap:wrap">
              <div class="row-meta">
                <div class="row-title">Прямой РФ DNS</div>
                <div class="row-sub">DNS для российских сайтов и исключений</div>
              </div>
              <div class="settings-inline-ctrl">
                <input id="inp-dns" type="text" class="input mono" style="width:140px" value="${esc(snap.direct_dns)}" aria-label="Прямой РФ DNS">
                <button id="btn-save-dns" type="button" class="btn btn-sm">Применить</button>
              </div>
            </div>
            <div class="panel-row" style="flex-wrap:wrap">
              <div class="row-meta">
                <div class="row-title">Device HWID</div>
                <div class="row-sub">Идентификатор устройства для привязки подписки</div>
              </div>
              <div class="settings-inline-ctrl">
                <input id="inp-hwid" type="text" class="input mono" style="width:clamp(155px,22vw,224px);font-size:11.5px" value="${esc(snap.device_hwid)}" aria-label="Device HWID">
                <button id="btn-save-hwid" type="button" class="btn btn-sm">Сохранить</button>
                <button id="btn-reset-hwid" type="button" class="btn btn-sm">Сбросить</button>
              </div>
            </div>
            <div class="panel-row">
              <div class="row-meta">
                <div class="row-title">Разрешить небезопасный TLS (allowInsecure)</div>
                <div class="row-sub">Отключает проверку сертификата для серверов с allowInsecure=1</div>
              </div>
              <input id="sw-allow-insecure" type="checkbox" class="switch-input" aria-label="Разрешить небезопасный TLS" ${snap.allow_insecure_tls ? "checked" : ""}>
            </div>
            <div class="panel-row">
              <div class="row-meta">
                <div class="row-title">Усиленный обход ТСПУ (фрагментация ClientHello)</div>
                <div class="row-sub">Дробит TLS ClientHello на мелкие фрагменты для серверов без встроенного finalmask (после переподключения)</div>
              </div>
              <input id="sw-force-tls-frag" type="checkbox" class="switch-input" aria-label="Усиленный обход ТСПУ" ${snap.force_tls_fragment ? "checked" : ""}>
            </div>
            <div class="panel-row" style="flex-direction:column;align-items:stretch;gap:10px">
              <div class="flex-row" style="justify-content:space-between;align-items:flex-start">
                <div class="row-meta">
                  <div class="row-title">Локальный прокси (HTTP / SOCKS5)</div>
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
                <span style="color:var(--text-secondary);font-size:12px">Адрес (Hostname)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0">
                  <span class="mono proxy-field-val selectable">127.0.0.1</span>
                  <button type="button" class="btn btn-sm" data-copy="127.0.0.1" data-copy-lbl="Адрес скопирован">Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary);font-size:12px">Порт (Port)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0">
                  <span class="mono proxy-field-val selectable">${mixedPort}</span>
                  <button type="button" class="btn btn-sm" data-copy="${mixedPort}" data-copy-lbl="Порт скопирован">Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary);font-size:12px">Логин (Username)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0">
                  <span class="mono proxy-field-val selectable">${esc(lpUser || "—")}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(lpUser)}" data-copy-lbl="Логин скопирован" ${lpUser ? "" : "disabled"}>Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary);font-size:12px">Пароль (Password)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0">
                  <span class="mono proxy-field-val selectable">${esc(lpPass || "—")}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(lpPass)}" data-copy-lbl="Пароль скопирован" ${lpPass ? "" : "disabled"}>Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary);font-size:12px">SOCKS5h (DNS через прокси)</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0;max-width:65%">
                  <span class="mono proxy-field-val selectable" title="${esc(socks5hUrl)}">${esc(socks5hUrl)}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(socks5hUrl)}" data-copy-lbl="SOCKS5h-прокси скопирован">Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary);font-size:12px">SOCKS5 прокси</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0;max-width:65%">
                  <span class="mono proxy-field-val selectable" title="${esc(socksUrl)}">${esc(socksUrl)}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(socksUrl)}" data-copy-lbl="SOCKS5-прокси скопирован">Копировать</button>
                </div>
              </div>
              <div class="proxy-field-row">
                <span style="color:var(--text-secondary);font-size:12px">HTTP прокси</span>
                <div class="flex-row" style="flex-wrap:nowrap;min-width:0;max-width:65%">
                  <span class="mono proxy-field-val selectable" title="${esc(httpUrl)}">${esc(httpUrl)}</span>
                  <button type="button" class="btn btn-sm" data-copy="${esc(httpUrl)}" data-copy-lbl="HTTP-прокси скопирован">Копировать</button>
                </div>
              </div>
            </div>
          </div>
        </div>
        ` : ""}
        <div class="panel-row" style="padding:0">
          <button id="btn-toggle-diag" type="button" class="panel-row panel-disclosure" aria-expanded="${diagExpanded}">
            <div class="row-meta">
              <div class="row-title">Диагностика и логи</div>
              <div class="row-sub">Ядра, отчёт, сброс сети</div>
            </div>
            <span class="panel-disclosure-chevron">${SVG_CHEVRON_RIGHT}</span>
          </button>
        </div>
        ${diagExpanded ? `
        <div class="disclosure-body">
          <div class="row-sub">Ядра: <span class="mono">sing-box ${esc(snap.singbox_version)} · Xray ${esc(snap.xray_version)} · TUN: ${esc(tunMgr)}</span></div>
          <div class="row-sub">Адаптер: ${esc(snap.adapter_summary)}</div>
          <div class="row-sub">Папка данных: <span class="mono">${esc(snap.data_root)}</span></div>
          <div class="row-sub num">PID: ${pidStr} · Админ: ${snap.elevated_runner ? "да" : "нет"} · Xray-мост: ${snap.has_xray_bridge ? "активен" : "не требуется"} · Порты: ${portsStr}</div>
          <div class="flex-row">
            <button id="btn-open-data" type="button" class="btn btn-sm">Папка данных</button>
            <button id="btn-open-zash" type="button" class="btn btn-sm">Zashboard</button>
            <button id="btn-copy-diag" type="button" class="btn btn-primary btn-sm">Скопировать отчёт</button>
            <button id="btn-reset-net" type="button" class="btn btn-outline-danger btn-sm">Сбросить сеть</button>
          </div>
          <div class="flex-row" style="justify-content:space-between">
            <div class="segmented on-surface">
              ${[
                ["runner", "runner.log"],
                ["singbox", "sing-box.log"],
                ["xray", "xray.log"],
                ["tray", "tray.log"],
              ].map(([k, lbl]) => `<button type="button" class="seg-btn ${diagLogKind === k ? "is-active" : ""}" aria-pressed="${diagLogKind === k}" data-log-kind="${k}">${lbl}</button>`).join("")}
            </div>
            <button id="btn-reload-logs" type="button" class="btn btn-sm">Обновить логи</button>
          </div>
          <pre class="log-box selectable">${esc(shownLog)}</pre>
        </div>
        ` : ""}
      </section>

      <div class="section-label">О программе</div>
      <section class="panel-list">
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Ambi <span class="mono">${esc(appVersion)}</span></div>
            <div class="row-sub">${esc(versionSub)}</div>
          </div>
          ${updBtnHtml}
        </div>
        <div class="panel-row" style="padding:0">
          <button id="btn-licenses" type="button" class="panel-row panel-disclosure">
            <div class="row-meta">
              <div class="row-title">Лицензии</div>
            </div>
            <span class="panel-disclosure-chevron">${SVG_CHEVRON_RIGHT}</span>
          </button>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Выйти из Ambi</div>
          </div>
          <button id="btn-exit-app" type="button" class="btn">Выйти</button>
        </div>
      </section>

      <div class="section-label">Опасная зона</div>
      <section class="panel-list">
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Сбросить настройки</div>
            <div class="row-sub">Параметры, программы и домены вернутся к исходным</div>
          </div>
          <button id="btn-reset-all" type="button" class="btn btn-outline-danger">Сбросить</button>
        </div>
        <div class="panel-row">
          <div class="row-meta">
            <div class="row-title">Удалить Ambi</div>
            <div class="row-sub">${snap.has_uninstaller ? "Служба, ядра и данные будут удалены" : "Отключить автозапуск и открыть папку программы"}</div>
          </div>
          <button id="btn-uninstall" type="button" class="btn btn-danger">Удалить Ambi</button>
        </div>
      </section>
    `;

    withPreservedFocusAndScroll(el, () => {
      el.innerHTML = html;
    });

    $("btn-reconnect-settings")?.addEventListener("click", handleReconnect);
    $("btn-toggle-adv").addEventListener("click", () => {
      advancedExpanded = !advancedExpanded;
      renderSettings();
    });
    el.querySelectorAll("[data-mode]").forEach((b) => {
      b.addEventListener("click", () => runAction("set_mode", { mode: b.dataset.mode }));
    });
    el.querySelectorAll("[data-stack]").forEach((b) => {
      b.addEventListener("click", () => runAction("set_stack", { stack: b.dataset.stack }));
    });
    el.querySelectorAll("[data-mtu]").forEach((b) => {
      b.addEventListener("click", () => {
        const raw = b.dataset.mtu;
        runAction("set_tun_mtu", { mtu: raw ? Number(raw) : null });
      });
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
    $("btn-reconnect-proxy")?.addEventListener("click", handleReconnect);
    $("sw-allow-insecure")?.addEventListener("change", (e) => {
      if (e.target.checked) {
        e.target.checked = false;
        openAllowInsecureTlsModal();
      } else {
        runAction("set_allow_insecure_tls", { enabled: false }, "Проверка TLS-сертификатов включена");
      }
    });
    $("sw-force-tls-frag")?.addEventListener("change", (e) => {
      const on = !!e.target.checked;
      runAction(
        "set_force_tls_fragment",
        { enabled: on },
        on ? "Фрагментация ClientHello включена (переподключите VPN)" : "Фрагментация ClientHello отключена"
      );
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
      try {
        const logs = await rpc("load_diagnostics_logs");
        diagLogs = logs;
        await runAction("copy_text", { text: logs.report_text }, "Диагностический отчёт скопирован");
      } catch (e) {
        showNotice(true, e.message);
      }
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
    $("btn-exit-app").addEventListener("click", () => runAction("force_exit"));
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
    let currentTarget = target === "ai" ? "ai" : "main";
    let searchVal = "";

    const renderPickerContent = (root) => {
      const isAi = currentTarget === "ai";
      const currentSel = isAi
        ? snap.selected_ai_tag
        : (snap.selected_bypass_tag || snap.selected_main_tag);

      root.querySelectorAll("[data-picker-target]").forEach((b) => {
        const on = b.dataset.pickerTarget === currentTarget;
        b.classList.toggle("is-active", on);
        b.setAttribute("aria-pressed", String(on));
      });
      root.querySelector("#picker-note").textContent = isAi
        ? "Через этот сервер пойдут запросы к ИИ-сервисам."
        : (snap.route_policy === "variant_a"
          ? "Через этот сервер пойдёт всё, что выбрано в «Программах и сайтах»."
          : "Через этот сервер пойдёт весь трафик, кроме исключений.");

      const q = searchVal.trim().toLowerCase();
      let items = (snap.nodes || []).filter((n) => n.role !== "direct");
      if (isAi && snap.active_scenario !== "bypass") {
        items = items.filter((n) => n.role !== "bypass");
      }
      if (q) {
        items = items.filter((n) =>
          n.displayName.toLowerCase().includes(q) ||
          n.countryNameRu.toLowerCase().includes(q) ||
          n.countryCode.toLowerCase().includes(q) ||
          n.subscriptionName.toLowerCase().includes(q)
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
          ${flagOrGlobeHtml("GLOBE", "", 22)}
          <div class="row-meta">
            <div class="row-title">${isAi ? "Автовыбор ИИ" : "Автовыбор"}</div>
            <div class="row-sub-ellipsis">${isAi ? "Лучший из Топ-5 для ИИ и сервисов" : "Лучший из топ-5 · автообход при блокировке"}</div>
          </div>
        </button>
      `;
      for (const n of items) {
        const m = nodeMetrics(n);
        const roleHint = n.isReserve
          ? "Резерв"
          : n.role === "bypass"
            ? "Обход"
            : isAi && isGeminiGeoblocked(m)
              ? "Геоблок ИИ"
              : n.role === "aius"
                ? "ИИ"
                : (isGeminiOk(m) ? (geminiBadgeLabel(m) || "ИИ") : roleLabelRu(n.role));
        const metricsParts = [];
        if (m?.ttfb_ms != null) metricsParts.push(`${m.ttfb_ms} мс`);
        if (m?.phase2_mbps != null) metricsParts.push(m.phase2_mbps.toFixed(1));
        const metricsText = metricsParts.join(" · ");

        h += `
          <button type="button" class="picker-item ${currentSel === n.tag ? "is-selected" : ""}" data-pick-tag="${esc(n.tag)}">
            ${flagOrGlobeHtml(n.countryCode, n.countryNameRu || n.countryCode, 22)}
            <div class="row-meta">
              <div class="row-title">${esc(n.displayName)}</div>
              <div class="row-sub-ellipsis">${esc(n.subscriptionName)} <span class="mono" style="font-size:11px">${esc(n.protocol.toUpperCase())}</span> ${formatUdpBadgesHtml(m)}</div>
            </div>
            ${roleHint ? `<span class="picker-role-hint">${esc(roleHint)}</span>` : ""}
            ${metricsText ? `<span class="picker-metrics mono">${esc(metricsText)}</span>` : ""}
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
      "Выбор сервера",
      `
        <div class="segmented is-full" role="group" aria-label="Маршрут для выбора">
          <button type="button" class="seg-btn" data-picker-target="main" aria-pressed="${currentTarget === "main"}">Основной трафик</button>
          <button type="button" class="seg-btn" data-picker-target="ai" aria-pressed="${currentTarget === "ai"}">ИИ-сервисы</button>
        </div>
        <p id="picker-note" class="dialog-note"></p>
        ${searchFieldHtml("picker-q", "Поиск сервера или страны", searchVal)}
        <div class="picker-list scroller"></div>
      `,
      {
        onMount: (root) => {
          renderPickerContent(root);
          root.querySelectorAll("[data-picker-target]").forEach((b) => {
            b.addEventListener("click", () => {
              currentTarget = b.dataset.pickerTarget;
              renderPickerContent(root);
            });
          });
          root.querySelector("#picker-q").addEventListener("input", (e) => {
            searchVal = e.target.value;
            renderPickerContent(root);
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
    let sourceType = isEdit
      ? (sub.source_type === "raw" ? "raw" : "url")
      : (prefillRaw ? "raw" : "url");
    const showUaSection = !isEdit || !!sub?.has_url;
    const uaInit = sub?.ua_profile || prefillUa || "happ";
    const prioInit = sub ? (sub.priority_manual ? sub.priority : "auto") : "auto";
    const buildSubFieldHtml = (srcType, val) => {
      if (srcType === "raw") {
        return `<textarea id="sub-url" class="input mono" rows="4" style="width:100%;resize:vertical" placeholder="vless://...&#10;hy2://...">${esc(val)}</textarea>`;
      }
      return `<input id="sub-url" class="input mono" placeholder="https://... или incy://crypt1/..." value="${esc(val)}">`;
    };

    showModal(
      isEdit ? "Настройка подписки" : "Добавить подписку",
      `
        ${
          !isEdit
            ? `<div class="segmented is-full" role="group" aria-label="Тип источника подписки">
                 <button type="button" class="seg-btn ${sourceType === "url" ? "is-active" : ""}" aria-pressed="${sourceType === "url"}" data-src="url">Ссылка / incy://</button>
                 <button type="button" class="seg-btn ${sourceType === "raw" ? "is-active" : ""}" aria-pressed="${sourceType === "raw"}" data-src="raw">Список узлов вручную</button>
               </div>`
            : ""
        }
        <div>
          <label class="field-label" for="sub-name">Название (необязательно)</label>
          <input id="sub-name" class="input" style="width:100%" placeholder="Из подписки" value="${esc(sub?.name || prefillName)}">
        </div>
        <div>
          <label id="sub-url-lbl" class="field-label" for="sub-url">${isEdit ? (sourceType === "raw" ? "Новые строки узлов (оставьте пустым, чтобы не менять)" : "Новая ссылка (оставьте пустым, чтобы не менять)") : sourceType === "raw" ? "Строки vless://, vmess://, ss://, trojan://, hy2:// или JSON" : "Ссылка подписки (https://... или incy://crypt1/...)"}</label>
          <div class="field-row" style="align-items:flex-start">
            <div id="sub-url-slot" style="flex:1;min-width:0;display:flex">${buildSubFieldHtml(sourceType, prefillUrl)}</div>
            <button id="sub-paste" type="button" class="btn">Вставить</button>
          </div>
        </div>
        <div class="field-row">
          <div id="sub-ua-wrap" style="flex:1" ${showUaSection && sourceType === "url" ? "" : "hidden"}>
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
        <div id="sub-custom-ua-wrap" ${showUaSection && sourceType === "url" && uaInit === "custom" ? "" : "hidden"}>
          <label class="field-label" for="sub-custom-ua">Свой User-Agent</label>
          <input id="sub-custom-ua" class="input mono" style="width:100%" value="${esc(sub?.custom_ua || "")}">
        </div>
        <div id="sub-http-warn" class="alert-banner" style="flex-direction:column;align-items:stretch;gap:8px" hidden>
          <span id="sub-http-warn-text"></span>
          <div class="flex-row" style="justify-content:flex-end">
            <button id="sub-http-cancel" type="button" class="btn btn-sm">Отмена</button>
            <button id="sub-http-confirm" type="button" class="btn btn-danger btn-sm">${isEdit ? "Всё равно сохранить" : "Всё равно добавить"}</button>
          </div>
        </div>
        <div id="sub-err" class="alert-banner is-err" hidden></div>
        <div class="dialog-actions">
          <button id="sub-cancel" type="button" class="btn">Отмена</button>
          <button id="sub-save" type="button" class="btn btn-primary">${isEdit ? "Сохранить" : "Добавить"}</button>
        </div>
      `,
      {
        onMount: (root) => {
          const syncUaVisibility = () => {
            const uaWrap = root.querySelector("#sub-ua-wrap");
            const customWrap = root.querySelector("#sub-custom-ua-wrap");
            const showUa = showUaSection && sourceType === "url";
            if (uaWrap) uaWrap.hidden = !showUa;
            if (customWrap) customWrap.hidden = !(showUa && root.querySelector("#sub-ua").value === "custom");
          };
          root.querySelectorAll("[data-src]").forEach((b) => {
            b.addEventListener("click", () => {
              const nextSrc = b.dataset.src;
              if (nextSrc === sourceType) return;
              const prevVal = root.querySelector("#sub-url")?.value || "";
              sourceType = nextSrc;
              root.querySelectorAll("[data-src]").forEach((x) => {
                const on = x === b;
                x.classList.toggle("is-active", on);
                x.setAttribute("aria-pressed", String(on));
              });
              root.querySelector("#sub-url-lbl").textContent =
                sourceType === "raw"
                  ? "Строки vless://, vmess://, ss://, trojan://, hy2:// или JSON"
                  : "Ссылка подписки (https://... или incy://crypt1/...)";
              root.querySelector("#sub-url-slot").innerHTML = buildSubFieldHtml(sourceType, prevVal);
              root.querySelector("#sub-http-warn").hidden = true;
              syncUaVisibility();
            });
          });
          root.querySelector("#sub-ua").addEventListener("change", syncUaVisibility);
          root.querySelector("#sub-paste").addEventListener("click", async () => {
            try {
              const clip = await rpc("read_clipboard");
              const inp = root.querySelector("#sub-url");
              if (clip && inp) inp.value = clip;
            } catch (e) {
              showNotice(true, e.message);
            }
          });
          root.querySelector("#sub-cancel").addEventListener("click", closeModal);
          const httpWarn = root.querySelector("#sub-http-warn");
          const httpWarnText = root.querySelector("#sub-http-warn-text");
          const saveBtn = root.querySelector("#sub-save");
          const errEl = root.querySelector("#sub-err");
          const resetSaveBtn = () => {
            saveBtn.disabled = false;
            saveBtn.textContent = isEdit ? "Сохранить" : "Добавить";
          };
          const submitSub = async (allowHttp) => {
            saveBtn.disabled = true;
            saveBtn.textContent = "Сохранение…";
            errEl.hidden = true;
            if (!allowHttp) httpWarn.hidden = true;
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
                httpWarnText.textContent = msg.slice("HTTP_CONFIRM_REQUIRED:".length).trim();
                httpWarn.hidden = false;
                resetSaveBtn();
                return;
              }
              httpWarn.hidden = true;
              errEl.textContent = msg;
              errEl.hidden = false;
              resetSaveBtn();
            }
          };
          root.querySelector("#sub-http-cancel").addEventListener("click", () => {
            httpWarn.hidden = true;
            resetSaveBtn();
          });
          root.querySelector("#sub-http-confirm").addEventListener("click", () => submitSub(true));
          saveBtn.addEventListener("click", () => submitSub(false));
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
          <img class="app-icon-bare app-icon-img" width="20" height="20" src="http://ambi.localhost/icon/${encodeURIComponent(p.exeName)}.png" alt="">
          <div class="row-meta">
            <div class="row-title">${esc(p.displayName)}</div>
            <div class="row-sub-ellipsis mono">${esc(p.exeName)}</div>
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
         ${searchFieldHtml("proc-q", "Поиск процесса", search)}
         <label class="flex-row" style="font-size:12px;color:var(--text-secondary);cursor:pointer;flex:none">
           <input id="proc-sys" type="checkbox" class="switch-input">
           <span>Системные</span>
         </label>
       </div>
       <div class="picker-list scroller"><div class="muted-empty">Загрузка процессов…</div></div>`,
      {
        onMount: async (root) => {
          const pq = root.querySelector("#proc-q");
          pq.focus();
          pq.addEventListener("input", (e) => {
            search = e.target.value;
            renderProcs(root);
          });
          root.querySelector("#proc-sys").addEventListener("change", (e) => {
            showSystem = e.target.checked;
            renderProcs(root);
          });
          try {
            const res = await rpc("list_running_processes");
            procs = Array.isArray(res) ? res : [];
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
      `<p class="dialog-note">${esc(message)}</p>
       <div class="dialog-actions">
         <button id="conf-cancel" type="button" class="btn" autofocus>Отмена</button>
         <button id="conf-ok" type="button" class="btn ${isDanger ? "btn-danger" : "btn-primary"}">${esc(confirmLabel)}</button>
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
         <button id="exp-cancel" type="button" class="btn">Отмена</button>
         <button id="exp-save" type="button" class="btn btn-primary">Сохранить файл…</button>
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
         <button id="imp-cancel" type="button" class="btn">Отмена</button>
         <button id="imp-ok" type="button" class="btn btn-primary">Импортировать</button>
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
      `<p class="dialog-note">Перед запуском TUN найдены активные службы или программы, которые могут перехватывать трафик и мешать подключению:</p>
       <div class="panel-list">
         ${items.map((it) => {
           const [lbl, cls] = kindLabel(it.kind);
           return `
             <div class="panel-row" style="flex-direction:column;align-items:flex-start;gap:4px">
               <div class="flex-row">
                 <span class="badge ${cls}">${lbl}</span>
                 <span class="row-title">${esc(it.title)}</span>
               </div>
               <div class="row-sub">${esc(it.detail)}</div>
             </div>
           `;
         }).join("")}
       </div>
       <div id="conf-err" class="alert-banner is-err" hidden></div>
       <div class="dialog-actions">
         <button id="tun-cancel" type="button" class="btn">Отмена</button>
         <button id="tun-ignore" type="button" class="btn">Подключить всё равно</button>
         <button id="tun-resolve" type="button" class="btn btn-primary">Отключить и подключить</button>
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

  rpc("ready")
    .then((res) => {
      if (res?.version) appVersion = res.version;
      if (res?.snapshot) {
        applySnapshot(res.snapshot, true);
      }
    })
    .catch((e) => showNotice(true, e.message));
})();
