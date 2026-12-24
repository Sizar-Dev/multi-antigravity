/* Multi-Antigravity — Main Control Center SPA
 * Zero innerHTML, zero inline style=, zero inline event handlers, zero mock data.
 * Connects strictly to authenticated local ag_server.py REST & SSE endpoints.
 */
(function () {
  "use strict";

  const API = window.MA_API;
  const I18N = window.MA_I18N;
  const UI = window.MA_UI;
  const el = UI.el;
  const t = I18N.t;

  const VIEW_IDS = ["profiles", "backups", "inspector", "settings", "doctor"];

  const appState = {
    data: null,
    view: "profiles",
    backupsTab: "snapshots",
    sseConnected: false,
    profileSearch: "",
    profileFilter: "all",
    highlightUnlinked: false,
    dismissedRecovery: false,
    dismissedReminders: new Set(),
    dismissedReminderSummary: false,

    // Backups & Transfer state
    backups: [],
    failedBackups: [],
    backupLoaded: false,
    backupScope: "main",
    backupIncludeSecrets: false,
    backupIncludeIde: true,
    backupIncludeSkills: true,

    txSource: "main",
    txTarget: "",
    txMode: "copy",
    txQuery: "",
    txIncludeSub: true,
    txShowChildren: false,
    txSyncProjects: true,
    txSyncMedia: false,
    txRewriteUris: "auto",
    txPage: 0,
    txLimit: 50,
    txItems: [],
    txTotal: 0,
    txSelected: new Map(), // id -> item metadata
    txPreview: null,
    txLoading: false,
    txError: "",

    // Inspector state
    inspectorProfileId: "",
    inspectorDetails: null,
    inspectorLoading: false,
    inspectorSizeLoading: false,
    inspectorSizeRequested: false,
    inspectorError: "",

    // Doctor state
    doctorData: null,
    doctorLoading: false,

    // Settings / Reset / UI state
    settingsDirty: false,
    resetting: false,

    // Jobs & Activity Log (strictly in-memory + SSE — no /api/logs route)
    jobs: new Map(),
    activityLog: [],

    // Timers
    pollTimer: null,
    jobFallbackTimer: null,
    txSearchTimer: null,
  };

  let staticControlsBound = false;
  let txRequestSeq = 0;
  let inspectorRequestSeq = 0;

  async function withButtonBusy(btn, fn) {
    if (!btn || btn.disabled) return;
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      return await fn();
    } finally {
      if (btn && btn.isConnected) {
        btn.disabled = false;
        btn.removeAttribute("aria-busy");
      }
    }
  }

  function localizedLevel(level) {
    const up = String(level || "").toUpperCase();
    if (up === "OK") return t("status.ok");
    if (up === "WARN") return t("status.warn");
    if (up === "FAIL") return t("status.fail");
    if (up === "INFO") return t("status.info");
    return String(level || "");
  }

  function verifiedAgVersion() {
    const compat = (appState.data && appState.data.compat) || {};
    const appInfo = (appState.data && appState.data.app) || {};
    return compat.verified_version || appInfo.verified_ag_version || t("status.unknown");
  }

  function resolveProfileDiskPath(p) {
    if (!p) return "";
    if (p.full_path) return String(p.full_path);
    const raw = String(p.path || "");
    if (!raw) return "";
    if (p.is_external || /^[A-Za-z]:[\\/]/.test(raw) || raw.startsWith("\\\\")) return raw;
    const root = appState.data && appState.data.storage_root ? String(appState.data.storage_root).replace(/[\\/]+$/, "") : "";
    return root ? root + "\\profiles\\" + raw : raw;
  }

  function isFormControlFocusedInMain() {
    const main = document.getElementById("main-content");
    const active = document.activeElement;
    if (!main || !active || !main.contains(active)) return false;
    return active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT";
  }

  function clearAllTimers() {
    if (appState.pollTimer) {
      window.clearInterval(appState.pollTimer);
      appState.pollTimer = null;
    }
    if (appState.jobFallbackTimer) {
      window.clearInterval(appState.jobFallbackTimer);
      appState.jobFallbackTimer = null;
    }
    if (appState.txSearchTimer) {
      window.clearTimeout(appState.txSearchTimer);
      appState.txSearchTimer = null;
    }
  }

  function addLog(level, area, message) {
    const ts = new Date().toISOString();
    appState.activityLog.unshift({ ts: ts, level: level || "INFO", area: area || "App", message: String(message || "") });
    if (appState.activityLog.length > 150) {
      appState.activityLog.length = 150;
    }
    if (appState.view === "doctor") {
      renderLogListOnly();
    }
  }

  function hasRunningJobs() {
    for (const j of appState.jobs.values()) {
      if (j.status === "running") return true;
    }
    return false;
  }

  function hasRunningProfiles() {
    if (!appState.data || !Array.isArray(appState.data.profiles)) return false;
    return appState.data.profiles.some(function (p) {
      return Boolean(p.running);
    });
  }

  function isBusyForStorageSwitch() {
    return (
      hasRunningProfiles() ||
      hasRunningJobs() ||
      Boolean(
        appState.data &&
          (appState.data.active_tasks > 0 || appState.data.updater_running || appState.data.elevated_blocker)
      )
    );
  }

  function renderRichTemplate(template, tokenMap) {
    const frag = document.createDocumentFragment();
    const parts = String(template || "").split(/(\{\w+\})/g);
    parts.forEach(function (part) {
      const m = part.match(/^\{(\w+)\}$/);
      if (m && tokenMap && Object.prototype.hasOwnProperty.call(tokenMap, m[1])) {
        const val = tokenMap[m[1]];
        if (val && val.nodeType) frag.appendChild(val);
        else frag.appendChild(document.createTextNode(String(val ?? "")));
      } else if (part) {
        frag.appendChild(document.createTextNode(part));
      }
    });
    return frag;
  }

  function pathBasename(rawPath) {
    const parts = String(rawPath || "").split(/[\\/]+/).filter(Boolean);
    return parts.length ? parts[parts.length - 1] : String(rawPath || "");
  }

  function formatRegistryRecovery(rec) {
    if (!rec) return "";
    if (typeof rec === "string") return rec;
    if (typeof rec !== "object") return String(rec);
    const reasons = [];
    if (rec.recovered_from_bak) reasons.push(t("profiles.recovery_from_bak"));
    const orphans = Array.isArray(rec.recovered_orphans) ? rec.recovered_orphans : [];
    if (orphans.length > 0) {
      reasons.push(t("profiles.recovery_orphans", { count: I18N.formatNumber(orphans.length) }));
    }
    if (!reasons.length && rec.reason) reasons.push(String(rec.reason));
    return t("profiles.recovery_summary", {
      count: I18N.formatNumber(rec.profile_count || 0),
      reason: reasons.join(", ") || t("status.ok"),
    });
  }

  function installsToRows(installs) {
    if (Array.isArray(installs)) {
      return installs.map(function (ins) {
        return {
          name: ins.kind || ins.name || "Antigravity",
          path: ins.exe || ins.path || "",
          version: ins.version || "",
        };
      });
    }
    if (!installs || typeof installs !== "object") return [];
    const rows = [];
    if (installs.app_exe) {
      rows.push({ name: t("doctor.install_app"), path: installs.app_exe, version: installs.app_version || "" });
    }
    if (installs.ide_exe) {
      rows.push({ name: t("doctor.install_ide"), path: installs.ide_exe, version: installs.ide_version || "" });
    }
    if (installs.agy_cli) {
      rows.push({ name: t("doctor.install_cli"), path: installs.agy_cli, version: "" });
    }
    if (installs.edge_exe) {
      rows.push({ name: t("doctor.install_edge"), path: installs.edge_exe, version: "" });
    }
    if (installs.chrome_exe) {
      rows.push({ name: t("doctor.install_chrome"), path: installs.chrome_exe, version: "" });
    }
    return rows;
  }

  function localizedAuthLabel(auth) {
    if (!auth) return t("status.unknown");
    if (auth.status === "isolated-token") return t("inspector.auth_isolated");
    if (auth.status === "needs-resignin") return t("inspector.auth_resignin");
    if (auth.status === "ready") return t("inspector.auth_ready");
    return auth.label || auth.status || t("status.unknown");
  }

  function localizedSourceKind(kind) {
    if (kind === "main") return t("backups.scope_main");
    if (kind === "all") return t("app.all");
    if (kind === "profile") return t("backups.source_profile");
    return kind || t("backups.scope_main");
  }

  function localizedCompatSource(src) {
    const val = String(src || "").trim();
    if (!val || val === "none") return t("doctor.compat_source_none");
    if (val === "pe_fixed" || val === "pe_product" || val === "file_version" || val === "product_version") {
      return el("span", { className: "row-wrap" }, t("doctor.compat_source_pe"), UI.bdiLtr(val, true));
    }
    return UI.bdiLtr(val, true);
  }

  function profileById(id) {
    if (!appState.data || !Array.isArray(appState.data.profiles)) return null;
    return appState.data.profiles.find(function (p) {
      return p.id === id;
    }) || null;
  }

  function endpointLabel(ref) {
    if (ref === "main") return t("target.main");
    const rec = profileById(ref);
    return rec ? rec.name : ref;
  }

  function ensureTransferDefaults() {
    const profiles = (appState.data && appState.data.profiles) || [];
    if (appState.txSource !== "main" && !profileById(appState.txSource)) {
      appState.txSource = "main";
    }
    if (!appState.txTarget || (appState.txTarget !== "main" && !profileById(appState.txTarget))) {
      appState.txTarget = profiles.length ? profiles[0].id : "main";
    }
    if (appState.txSource === appState.txTarget && profiles.length) {
      appState.txTarget = appState.txSource === "main" ? profiles[0].id : "main";
    }
  }

  function ensureInspectorDefault() {
    const profiles = (appState.data && appState.data.profiles) || [];
    if (!appState.inspectorProfileId || !profileById(appState.inspectorProfileId)) {
      appState.inspectorProfileId = profiles.length ? profiles[0].id : "";
      appState.inspectorDetails = null;
      appState.inspectorSizeRequested = false;
    }
  }

  // ---------------- Theme & Language Controls ----------------

  function updateThemeButton() {
    const btn = document.getElementById("header-theme-btn");
    if (!btn) return;
    const pref = (appState.data && appState.data.settings && appState.data.settings.theme) || "dark";
    const resolved = UI.resolvedTheme();
    const iconName = pref === "system" ? "monitor" : resolved === "light" ? "sun" : "moon";
    const label =
      pref === "system"
        ? t("nav.theme_system_current", { mode: resolved === "light" ? t("nav.theme_light") : t("nav.theme_dark") })
        : resolved === "light"
          ? t("nav.theme_switch_to_dark")
          : t("nav.theme_switch_to_light");
    btn.textContent = "";
    btn.appendChild(UI.svgIcon(iconName, "icon"));
    btn.setAttribute("title", label);
    btn.setAttribute("aria-label", label);
  }

  async function changeTheme(nextTheme) {
    UI.applyTheme(nextTheme);
    if (appState.data && appState.data.settings) {
      appState.data.settings.theme = nextTheme;
    }
    updateThemeButton();
    try {
      await API.saveSettings({ theme: nextTheme });
    } catch (_) {
      /* keep visual change even if save fails transiently */
    }
  }

  async function changeLanguage(lang, persist) {
    await I18N.setLanguage(lang, true);
    if (appState.data && appState.data.settings) {
      appState.data.settings.language = lang;
    }
    updateThemeButton();
    renderChrome();
    renderCurrentView();
    renderJobTray();
    if (persist !== false && API.hasToken()) {
      try {
        await API.saveSettings({ language: lang });
      } catch (_) {
        /* ignore */
      }
    }
  }

  // ---------------- Chrome (Sidebar, Bottom Nav, Header, Footer) ----------------

  function navItemsMeta() {
    const dueCount =
      appState.data && appState.data.backup_reminder_summary && appState.data.backup_reminder_summary.enabled
        ? appState.data.backup_reminder_summary.due_count || 0
        : 0;
    return [
      { id: "profiles", label: t("nav.profiles"), icon: "grid", badge: dueCount > 0 ? dueCount : 0 },
      { id: "backups", label: t("nav.backups"), icon: "archive", badge: 0 },
      { id: "inspector", label: t("nav.inspector"), icon: "search", badge: 0 },
      { id: "settings", label: t("nav.settings"), icon: "settings", badge: 0 },
      { id: "doctor", label: t("nav.doctor"), icon: "activity", badge: 0 },
    ];
  }

  async function changeWindowMode(nextMode, selEl, prevMode) {
    if (selEl) selEl.disabled = true;
    try {
      await API.saveSettings({ window_mode: nextMode });
      if (appState.data && appState.data.settings) {
        appState.data.settings.window_mode = nextMode;
      }
      UI.showToast(t("toast.settings_saved"), "ok");
    } catch (err) {
      if (selEl && prevMode) selEl.value = prevMode;
      UI.showToast(err.message || t("app.error_generic"), "error");
    } finally {
      if (selEl && selEl.isConnected) selEl.disabled = false;
    }
  }

  function switchView(viewId) {
    if (appState.resetting || !VIEW_IDS.includes(viewId)) return;
    if (appState.view === "settings" && viewId !== "settings") {
      appState.settingsDirty = false;
      appState.highlightUnlinked = false;
    }
    appState.view = viewId;
    renderChrome();
    renderCurrentView();
    if (viewId === "backups") {
      if (appState.backupsTab === "snapshots") loadBackups();
      else loadConversations();
    } else if (viewId === "inspector") {
      ensureInspectorDefault();
      if (appState.inspectorProfileId) loadInspectorDetails(false);
    } else if (viewId === "doctor" && !appState.doctorData && !appState.doctorLoading) {
      loadDoctor(false);
    }
  }

  function compatVisualInfo() {
    const c = (appState.data && appState.data.compat) || {};
    const ver = c.version || "";
    const status = c.status || "missing";
    if (appState.data && appState.data.updater_running) {
      return { tone: "warn", dot: "warn", statusIcon: "clock", ver: "", full: t("compat.pill_updater"), compact: t("compat.pill_updater") };
    }
    if (!ver) {
      return { tone: "danger", dot: "danger", statusIcon: "alert", ver: "", full: t("compat.pill_unknown"), compact: t("compat.missing") };
    }
    if (status === "verified") {
      return { tone: "ok", dot: "ok", statusIcon: "check", ver: ver, full: t("compat.pill_verified", { version: ver }), compact: t("compat.pill_compact", { version: ver }) };
    }
    if (status === "newer-markers-ok") {
      return { tone: "warn", dot: "warn", statusIcon: "alert", ver: ver, full: t("compat.pill_newer", { version: ver }), compact: t("compat.pill_compact", { version: ver }) };
    }
    if (status === "incompatible") {
      return { tone: "danger", dot: "danger", statusIcon: "alert", ver: ver, full: t("compat.pill_incompatible", { version: ver }), compact: t("compat.pill_compact", { version: ver }) };
    }
    return { tone: "warn", dot: "warn", statusIcon: "alert", ver: ver, full: t("compat.pill_changed", { version: ver }), compact: t("compat.pill_compact", { version: ver }) };
  }

  function renderChrome() {
    const appInfo = (appState.data && appState.data.app) || {};
    const verText = t("app.version_pill", { version: appInfo.version || "1.0.0" });
    const hVer = document.getElementById("header-version-pill");
    const sVer = document.getElementById("sidebar-version");
    if (hVer) hVer.textContent = verText;
    if (sVer) sVer.textContent = verText;

    // External footer links from live backend contract
    const authorLink = document.getElementById("footer-author-link");
    const repoLink = document.getElementById("footer-repo-link");
    const guideLink = document.getElementById("footer-guide-link");
    if (authorLink && appInfo.author_url) authorLink.setAttribute("href", appInfo.author_url);
    if (authorLink && appInfo.author_name) authorLink.textContent = appInfo.author_name;
    if (repoLink && appInfo.repo_url) repoLink.setAttribute("href", appInfo.repo_url);
    if (guideLink) guideLink.setAttribute("href", "/guide.html?lang=" + encodeURIComponent(I18N.getLanguage()));

    // Header Compat Pill
    const pillBtn = document.getElementById("header-compat-pill");
    const dotEl = document.getElementById("header-compat-dot");
    const fullEl = document.getElementById("header-compat-full");
    const compEl = document.getElementById("header-compat-compact");
    if (pillBtn && dotEl && fullEl && compEl) {
      const info = compatVisualInfo();
      pillBtn.className = "pill pill-btn pill-" + info.tone;
      dotEl.className = "status-dot status-dot-" + info.dot;
      fullEl.textContent = info.full;
      compEl.textContent = "";
      if (info.ver) {
        compEl.appendChild(UI.bdiLtr(info.compact));
      } else {
        compEl.appendChild(document.createTextNode(info.compact));
      }
      compEl.appendChild(UI.svgIcon(info.statusIcon, "icon-sm"));
    }

    // Live SSE status (sidebar + mobile header dot)
    const liveDot = document.getElementById("live-dot");
    const liveDotHeader = document.getElementById("live-dot-header");
    const liveLabel = document.getElementById("live-label");
    const liveClass = appState.sseConnected ? "status-dot status-dot-ok" : "status-dot status-dot-warn";
    const liveText = appState.sseConnected ? t("status.live_connected") : t("status.live_reconnecting");
    if (liveDot && liveLabel) {
      liveDot.className = liveClass;
      liveLabel.textContent = liveText;
    }
    if (liveDotHeader) {
      liveDotHeader.className = liveClass + " mobile-only-live";
      liveDotHeader.setAttribute("title", liveText);
      liveDotHeader.setAttribute("aria-label", liveText);
    }

    // Sidebar nav
    const sideNav = document.getElementById("side-nav");
    const bottomNav = document.getElementById("bottom-nav");
    const items = navItemsMeta();
    if (sideNav) {
      sideNav.textContent = "";
      items.forEach(function (it) {
        const btn = el(
          "button",
          {
            type: "button",
            className: "nav-item",
            title: it.label,
            "aria-current": appState.view === it.id ? "page" : undefined,
            on: {
              click: function () {
                switchView(it.id);
              },
            },
          },
          UI.svgIcon(it.icon, "icon"),
          el("span", { className: "nav-label" }, it.label),
          it.badge > 0 ? el("span", { className: "nav-badge tabular" }, I18N.formatNumber(it.badge)) : null
        );
        sideNav.appendChild(btn);
      });
    }
    if (bottomNav) {
      bottomNav.textContent = "";
      items.forEach(function (it) {
        bottomNav.appendChild(
          el(
            "button",
            {
              type: "button",
              className: "bottom-nav-btn",
              "aria-current": appState.view === it.id ? "page" : undefined,
              on: {
                click: function () {
                  switchView(it.id);
                },
              },
            },
            UI.svgIcon(it.icon, "icon-sm"),
            el("span", null, it.label),
            it.badge > 0 ? el("span", { className: "bottom-nav-badge tabular" }, I18N.formatNumber(it.badge)) : null
          )
        );
      });
    }
  }

  // ---------------- Data Loading & SSE ----------------

  function mergeJobs(list) {
    if (!Array.isArray(list)) return;
    list.forEach(function (j) {
      if (j && j.job_id) {
        appState.jobs.set(j.job_id, j);
      }
    });
    updateJobFallbackPolling();
    renderJobTray();
  }

  function updateJobFallbackPolling() {
    const needPoll = hasRunningJobs() && !appState.sseConnected;
    if (needPoll && !appState.jobFallbackTimer) {
      appState.jobFallbackTimer = window.setInterval(pollRunningJobs, 2000);
    } else if (!needPoll && appState.jobFallbackTimer) {
      window.clearInterval(appState.jobFallbackTimer);
      appState.jobFallbackTimer = null;
    }
  }

  async function pollRunningJobs() {
    if (appState.resetting || !API.hasToken()) return;
    const ids = [];
    appState.jobs.forEach(function (j, id) {
      if (j.status === "running") ids.push(id);
    });
    if (!ids.length) {
      updateJobFallbackPolling();
      return;
    }
    for (const id of ids) {
      if (appState.resetting) return;
      try {
        const res = await API.getJob(id);
        if (res && res.job) {
          handleJobEvent(res.job.status === "running" ? "job_progress" : "job_done", res.job);
        }
      } catch (_) {
        /* ignore transient */
      }
    }
  }

  function handleJobEvent(evName, job) {
    if (appState.resetting || !job || !job.job_id) return;
    const prev = appState.jobs.get(job.job_id);
    if (prev && prev._cancelling && job.status === "running") {
      job._cancelling = true;
    }
    appState.jobs.set(job.job_id, job);
    updateJobFallbackPolling();
    renderJobTray();

    if (evName === "job_done" && (!prev || prev.status === "running")) {
      if (job.status === "done") {
        if (job.kind === "verify" && job.result) {
          const ok = Boolean(job.result.ok);
          UI.showToast(
            ok ? t("backups.verify_ok") : t("backups.verify_fail", { error: (job.result.errors || []).join("; ") || t("status.fail") }),
            ok ? "ok" : "warn"
          );
        } else {
          UI.showToast(t("toast.job_done"), "ok");
        }
        addLog("OK", job.kind, job.message || t("toast.job_done"));
        refreshState(false);
        if (job.kind === "transfer") {
          appState.txPreview = null;
          if (appState.view === "backups" && appState.backupsTab === "transfer") {
            loadConversations();
          }
        } else if (job.kind === "restore") {
          appState.txPreview = null;
          if (appState.view === "backups") {
            if (appState.backupsTab === "snapshots") loadBackups();
            else loadConversations();
          }
        } else if (appState.view === "backups" && appState.backupsTab === "snapshots") {
          loadBackups();
        }
      } else if (job.status === "cancelled") {
        UI.showToast(t("toast.job_cancelled"), "warn");
        addLog("WARN", job.kind, job.message || t("toast.job_cancelled"));
      } else if (job.status === "error") {
        const msg = (job.error && job.error.message) || job.message || t("app.error_generic");
        UI.showToast(t("toast.job_error", { error: msg }), "error");
        addLog("FAIL", job.kind, msg);
      }
    }
  }

  async function refreshState(rerender) {
    if (appState.resetting || !API.hasToken()) return;
    try {
      const data = await API.getState();
      if (appState.resetting) return;
      appState.data = data;
      ensureTransferDefaults();
      ensureInspectorDefault();
      if (Array.isArray(data.jobs)) {
        mergeJobs(data.jobs);
      }
      renderChrome();
      if (rerender !== false) {
        renderCurrentView();
      }
    } catch (err) {
      if (!appState.resetting) addLog("FAIL", "State", err.message || String(err));
    }
  }

  function startSseAndPolling() {
    API.connectEvents({
      onConnectionChange: function (connected) {
        if (appState.resetting) return;
        appState.sseConnected = connected;
        renderChrome();
        updateJobFallbackPolling();
        if (connected) {
          addLog("OK", "SSE", t("status.live_connected"));
        }
      },
      onEvent: function (evName, payload) {
        if (appState.resetting) return;
        if (evName === "app_reset") {
          enterResetCompleteState(payload);
          return;
        }
        if (evName === "status") {
          if (appState.data && payload) {
            appState.data.active_clients = payload.active_clients;
            appState.data.active_tasks = payload.active_tasks;
          }
          renderChrome();
        } else if (evName === "job_progress" || evName === "job_done") {
          handleJobEvent(evName, payload);
        } else if (evName === "profiles_changed") {
          addLog("INFO", "Profiles", String((payload && payload.reason) || "updated"));
          const protectSettings =
            appState.view === "settings" && (appState.settingsDirty || isFormControlFocusedInMain());
          const dialogOpen = Boolean(document.querySelector("dialog[open]"));
          refreshState(!protectSettings && !dialogOpen);
        }
      },
    });

    if (appState.pollTimer) window.clearInterval(appState.pollTimer);
    appState.pollTimer = window.setInterval(function () {
      if (appState.resetting || document.visibilityState !== "visible" || !API.hasToken()) return;
      const active = document.activeElement;
      const typing = active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT");
      const dialogOpen = Boolean(document.querySelector("dialog[open]"));
      const shouldRerender = !typing && !dialogOpen && (appState.view === "profiles" || appState.view === "inspector");
      refreshState(shouldRerender);
    }, 8000);
  }

  // ---------------- Job Tray ----------------

  function jobKindLabel(kind) {
    if (kind === "backup") return t("jobs.kind_backup");
    if (kind === "verify") return t("jobs.kind_verify");
    if (kind === "restore") return t("jobs.kind_restore");
    if (kind === "transfer") return t("jobs.kind_transfer");
    return String(kind || "");
  }

  function renderJobTray() {
    const tray = document.getElementById("job-tray");
    if (!tray) return;
    const list = Array.from(appState.jobs.values()).slice().reverse();
    if (!list.length) {
      tray.hidden = true;
      tray.textContent = "";
      return;
    }
    const visible = list.filter(function (j) {
      return j.status === "running" || !j._dismissed;
    });
    if (!visible.length) {
      tray.hidden = true;
      tray.textContent = "";
      return;
    }
    tray.hidden = false;
    tray.textContent = "";

    const anyDone = visible.some(function (j) {
      return j.status !== "running";
    });
    tray.appendChild(
      el(
        "div",
        { className: "row-between" },
        el("strong", null, t("jobs.tray_title")),
        anyDone
          ? el(
              "button",
              {
                type: "button",
                className: "btn btn-ghost btn-sm",
                on: {
                  click: function () {
                    appState.jobs.forEach(function (j) {
                      if (j.status !== "running") j._dismissed = true;
                    });
                    renderJobTray();
                  },
                },
              },
              t("jobs.dismiss_done")
            )
          : null
      )
    );

    visible.slice(0, 6).forEach(function (job) {
      const pct = Math.max(0, Math.min(100, Math.round((Number(job.progress) || 0) * 100)));
      const isCancelling =
        job.status === "running" &&
        Boolean(job._cancelling || job.cancel_requested || job.message === "Cancelling safely...");
      const stTone =
        job.status === "done" ? "ok" : job.status === "error" ? "danger" : job.status === "cancelled" || isCancelling ? "warn" : "accent";
      const stLabel =
        job.status === "done"
          ? t("status.complete")
          : job.status === "error"
            ? t("status.error")
            : job.status === "cancelled"
              ? t("status.cancelled")
              : isCancelling
                ? t("jobs.cancelling")
                : t("status.running");

      const cancelBtn =
        job.status === "running"
          ? el(
              "button",
              {
                type: "button",
                className: "btn btn-sm",
                disabled: Boolean(job.cancel_locked || isCancelling),
                title: job.cancel_locked ? t("jobs.cancel_locked_hint") : isCancelling ? t("jobs.cancelling") : t("action.cancel"),
                on: {
                  click: async function () {
                    if (job.cancel_locked || isCancelling) return;
                    cancelBtn.disabled = true;
                    try {
                      await API.cancelJob(job.job_id);
                      job._cancelling = true;
                      renderJobTray();
                      UI.showToast(t("toast.cancel_sent"), "info");
                    } catch (err) {
                      if (err.code === "cancel_locked" && err.data && err.data.job) {
                        handleJobEvent("job_progress", err.data.job);
                      }
                      UI.showToast(err.message || t("app.error_generic"), "warn");
                      if (err.code !== "cancel_locked") cancelBtn.disabled = false;
                    }
                  },
                },
              },
              job.cancel_locked ? UI.svgIcon("lock", "icon-sm") : null,
              isCancelling ? t("jobs.cancelling") : t("action.cancel")
            )
          : null;

      tray.appendChild(
        el(
          "div",
          { className: "job-item" },
          el(
            "div",
            { className: "job-item-head" },
            el("div", { className: "row-wrap" }, el("strong", null, jobKindLabel(job.kind)), UI.pill(stLabel, stTone)),
            cancelBtn
          ),
          el("progress", { className: "ma-progress", max: "100", value: String(pct), "aria-label": jobKindLabel(job.kind) }),
          el(
            "div",
            { className: "row-between caption" },
            el("span", null, isCancelling ? t("jobs.cancelling") : (job.message || (job.phase ? t("jobs.phase_label", { reason: job.phase }) : ""))),
            el("span", { className: "tabular" }, I18N.formatNumber(pct) + "%")
          ),
          job.status === "running" && job.cancel_locked
            ? el("div", { className: "caption" }, t("jobs.cancel_locked_hint"))
            : null
        )
      );
    });

    if (visible.length > 6) {
      tray.appendChild(
        el(
          "div",
          { className: "caption tabular" },
          t("jobs.more", { count: I18N.formatNumber(visible.length - 6) })
        )
      );
    }
  }

  // ---------------- Shared Pickers (Color / Icon) ----------------

  function buildSwatchPicker(selectedHex, onSelect) {
    const colors = (appState.data && appState.data.accent_colors) || [];
    const wrap = el("div", { className: "swatch-grid", role: "group", "aria-label": t("profiles.field_color") });
    colors.forEach(function (c) {
      const label = t("profiles.color_" + c.id);
      const btn = el("button", {
        type: "button",
        className: "swatch-btn",
        dataset: { color: c.hex },
        title: label,
        "aria-label": label,
        "aria-pressed": selectedHex === c.hex ? "true" : "false",
        on: {
          click: function () {
            wrap.querySelectorAll(".swatch-btn").forEach(function (b) {
              b.setAttribute("aria-pressed", "false");
            });
            btn.setAttribute("aria-pressed", "true");
            onSelect(c.hex);
          },
        },
      });
      wrap.appendChild(btn);
    });
    return wrap;
  }

  function buildIconPicker(selectedIcon, onSelect) {
    const ids = (appState.data && appState.data.icon_ids) || [];
    const wrap = el("div", { className: "icon-grid", role: "group", "aria-label": t("profiles.field_icon") });
    ids.forEach(function (id) {
      const localized = t("profiles.icon_" + id);
      const label = localized === "profiles.icon_" + id ? id : localized;
      const btn = el(
        "button",
        {
          type: "button",
          className: "icon-pick-btn",
          title: label,
          "aria-label": label,
          "aria-pressed": selectedIcon === id ? "true" : "false",
          on: {
            click: function () {
              wrap.querySelectorAll(".icon-pick-btn").forEach(function (b) {
                b.setAttribute("aria-pressed", "false");
              });
              btn.setAttribute("aria-pressed", "true");
              onSelect(id);
            },
          },
        },
        UI.svgIcon(id, "icon")
      );
      wrap.appendChild(btn);
    });
    return wrap;
  }

  function buildProfileSelect(id, value, includeMain, onChange) {
    const sel = el("select", {
      id: id,
      className: "select",
      on: {
        change: function () {
          onChange(sel.value);
        },
      },
    });
    if (includeMain) {
      sel.appendChild(el("option", { value: "main", selected: value === "main" }, t("target.main")));
    }
    ((appState.data && appState.data.profiles) || []).forEach(function (p) {
      sel.appendChild(el("option", { value: p.id, selected: value === p.id }, p.name + " (" + p.id + ")"));
    });
    return sel;
  }

  // ---------------- View Dispatcher ----------------

  function renderCurrentView() {
    const main = document.getElementById("main-content");
    if (!main) return;
    main.textContent = "";
    if (!appState.data) {
      main.appendChild(el("div", { className: "panel empty-state" }, el("p", { className: "empty-title" }, t("app.loading"))));
      return;
    }
    const root = el("div", { className: "view-root" });
    if (appState.view === "profiles") renderProfilesView(root);
    else if (appState.view === "backups") renderBackupsView(root);
    else if (appState.view === "inspector") renderInspectorView(root);
    else if (appState.view === "settings") renderSettingsView(root);
    else if (appState.view === "doctor") renderDoctorView(root);
    main.appendChild(root);
  }

  // ---------------- VIEW 1: Profiles ----------------

  function computeLeftoverSummary(d) {
    if (d && d.leftover_summary && typeof d.leftover_summary === "object") {
      return d.leftover_summary;
    }
    const unlinkedProfiles = Array.isArray(d && d.unlinked_profiles) ? d.unlinked_profiles : [];
    const legacy = (d && d.legacy_profiles) || {};
    const pendingLegacy = (legacy.candidates || []).filter(function (c) {
      return !c.already_imported && (c.has_db || c.has_roam);
    });
    const total = unlinkedProfiles.length + pendingLegacy.length;
    return {
      managed_count: unlinkedProfiles.length,
      legacy_count: pendingLegacy.length,
      total_count: total,
      unseen_count: total,
      button_visible: total > 0,
      button_hidden: false,
    };
  }

  function renderProfilesView(root) {
    const d = appState.data;
    const profiles = d.profiles || [];
    const runningCount = profiles.filter(function (p) { return p.running; }).length;
    const stoppedCount = profiles.length - runningCount;
    const leftoverSummary = computeLeftoverSummary(d);

    const leftoverBtn =
      leftoverSummary.button_visible && leftoverSummary.total_count > 0
        ? el(
            "button",
            {
              type: "button",
              className: "btn btn-leftover",
              id: "btn-leftover-folders",
              title: t("profiles.leftover_btn_title"),
              on: {
                click: function () {
                  appState.highlightUnlinked = true;
                  switchView("settings");
                  window.requestAnimationFrame(function () {
                    const sec = document.getElementById("section-unlinked");
                    if (sec) {
                      const reduced =
                        window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
                      sec.scrollIntoView({
                        behavior: reduced ? "auto" : "smooth",
                        block: "start",
                      });
                    }
                  });
                },
              },
            },
            UI.svgIcon("folder", "icon-sm"),
            t("profiles.leftover_btn", { count: I18N.formatNumber(leftoverSummary.total_count) })
          )
        : null;

    root.appendChild(
      el(
        "div",
        { className: "view-header" },
        el(
          "div",
          null,
          el("h1", { className: "page-title" }, t("profiles.title")),
          el("p", { className: "page-subtitle" }, t("profiles.subtitle")),
          el(
            "p",
            { className: "caption tabular" },
            t("profiles.summary_counts", {
              total: I18N.formatNumber(profiles.length),
              running: I18N.formatNumber(runningCount),
              stopped: I18N.formatNumber(stoppedCount),
            })
          )
        ),
        el(
          "div",
          { className: "view-header-actions" },
          leftoverBtn,
          el(
            "button",
            { type: "button", className: "btn", on: { click: openBatchCreateModal } },
            UI.svgIcon("layers", "icon-sm"),
            t("action.batch_create")
          ),
          el(
            "button",
            { type: "button", className: "btn btn-primary", on: { click: function () { openProfileFormModal(null); } } },
            UI.svgIcon("plus", "icon-sm"),
            t("action.new_profile")
          )
        )
      )
    );

    if (d.updater_running) {
      root.appendChild(UI.banner({ tone: "warn", icon: "alert", title: t("compat.updating"), desc: t("doctor.updater_warn") }));
    }
    if (d.elevated_blocker) {
      root.appendChild(UI.banner({ tone: "warn", icon: "shield", title: t("status.unknown_elevated"), desc: t("doctor.elevated_warn") }));
    }

    if (d.last_registry_recovery && !appState.dismissedRecovery) {
      root.appendChild(
        UI.banner({
          tone: "info",
          icon: "info",
          title: t("profiles.recovery_banner", { msg: formatRegistryRecovery(d.last_registry_recovery) }),
          actions: [
            el("button", { type: "button", className: "btn btn-ghost btn-sm", on: { click: function () { appState.dismissedRecovery = true; renderCurrentView(); } } }, t("app.dismiss")),
          ],
        })
      );
    }

    const remSum = d.backup_reminder_summary || {};
    if (remSum.enabled && remSum.due_count > 0 && !appState.dismissedReminderSummary) {
      root.appendChild(
        UI.banner({
          tone: "warn",
          icon: "clock",
          title: t("profiles.reminder_summary", { count: I18N.formatNumber(remSum.due_count) }),
          actions: [
            el(
              "button",
              {
                type: "button",
                className: "btn btn-sm",
                on: {
                  click: function () {
                    appState.backupsTab = "snapshots";
                    switchView("backups");
                  },
                },
              },
              t("action.backup")
            ),
            el("button", { type: "button", className: "btn btn-ghost btn-sm", on: { click: function () { appState.dismissedReminderSummary = true; renderCurrentView(); } } }, t("app.dismiss")),
          ],
        })
      );
    }

    if (profiles.length === 0) {
      root.appendChild(
        UI.emptyState(
          "users",
          t("profiles.empty_title"),
          t("profiles.empty_desc"),
          el(
            "button",
            { type: "button", className: "btn btn-primary", on: { click: function () { openProfileFormModal(null); } } },
            UI.svgIcon("plus", "icon-sm"),
            t("action.create_first")
          )
        )
      );
      return;
    }

    // Search & filter toolbar
    const searchInput = el("input", {
      type: "search",
      className: "input",
      value: appState.profileSearch,
      placeholder: t("profiles.search_placeholder"),
      "aria-label": t("app.search"),
      on: {
        input: function () {
          appState.profileSearch = searchInput.value;
          updateProfilesGridOnly();
        },
      },
    });

    const filterGroup = el("div", { className: "segmented", role: "group", "aria-label": t("app.search") });
    [
      { id: "all", label: t("profiles.filter_all") },
      { id: "running", label: t("profiles.filter_running") },
      { id: "stopped", label: t("profiles.filter_stopped") },
      { id: "due", label: t("profiles.filter_due") },
    ].forEach(function (f) {
      const chipBtn = el(
        "button",
        {
          type: "button",
          className: "seg-btn",
          dataset: { filterId: f.id },
          "aria-pressed": appState.profileFilter === f.id ? "true" : "false",
          on: {
            click: function () {
              appState.profileFilter = f.id;
              filterGroup.querySelectorAll(".seg-btn").forEach(function (b) {
                b.setAttribute("aria-pressed", b.dataset.filterId === f.id ? "true" : "false");
              });
              updateProfilesGridOnly();
            },
          },
        },
        f.label
      );
      filterGroup.appendChild(chipBtn);
    });

    root.appendChild(
      el(
        "div",
        { className: "toolbar" },
        el("div", { className: "search-box" }, UI.svgIcon("search", "icon-sm search-icon"), searchInput),
        filterGroup,
        el(
          "button",
          {
            type: "button",
            className: "btn btn-icon",
            title: t("app.refresh"),
            "aria-label": t("app.refresh"),
            on: { click: function () { refreshState(true); } },
          },
          UI.svgIcon("refresh", "icon-sm")
        )
      )
    );

    const gridContainer = el("div", { id: "profiles-grid-container" });
    root.appendChild(gridContainer);
    updateProfilesGridOnly(gridContainer);
  }

  function updateProfilesGridOnly(hostOverride) {
    const host = hostOverride || document.getElementById("profiles-grid-container");
    if (!host || !appState.data) return;
    host.textContent = "";
    const q = appState.profileSearch.trim().toLowerCase();
    const list = (appState.data.profiles || []).filter(function (p) {
      if (appState.profileFilter === "running" && !p.running) return false;
      if (appState.profileFilter === "stopped" && p.running) return false;
      if (appState.profileFilter === "due" && !(p.backup_reminder && p.backup_reminder.due)) return false;
      if (q) {
        const hay = (p.name + " " + (p.badge_label || "") + " " + p.id + " " + (p.notes || "")).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!list.length) {
      host.appendChild(
        UI.emptyState(
          "search",
          t("profiles.filtered_empty_title"),
          t("profiles.filtered_empty_desc"),
          el(
            "button",
            {
              type: "button",
              className: "btn",
              on: {
                click: function () {
                  appState.profileSearch = "";
                  appState.profileFilter = "all";
                  renderCurrentView();
                },
              },
            },
            t("action.clear_filters")
          )
        )
      );
      return;
    }

    const grid = el("div", { className: "profiles-grid" });
    list.forEach(function (p) {
      grid.appendChild(buildProfileCard(p));
    });
    host.appendChild(grid);
  }

  function buildProfileCard(p) {
    const isoLabel =
      p.isolation_mode === "ssh-only" ? t("iso.ssh") : p.isolation_mode === "force-file-only" ? t("iso.file") : t("iso.standard");
    const extLabel = p.mode === "shared-ext" ? t("ext.shared") : t("ext.separate");
    const tgtLabel = p.target === "ide" ? t("target.ide") : p.target === "app" ? t("target.app") : t("target.auto");

    const rem = p.backup_reminder || {};
    const showReminder = rem.enabled && rem.due && !appState.dismissedReminders.has(p.id);
    const reminderPill = showReminder
      ? el(
          "span",
          { className: "pill pill-warn" },
          UI.svgIcon("clock", "icon-sm"),
          rem.reason === "never" ? t("profiles.reminder_never") : t("profiles.reminder_days", { days: I18N.formatNumber(Math.floor(rem.days_since_backup || 0)) }),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-ghost btn-icon-sm",
              "aria-label": t("app.dismiss"),
              on: {
                click: function () {
                  appState.dismissedReminders.add(p.id);
                  updateProfilesGridOnly();
                },
              },
            },
            UI.svgIcon("x", "icon-sm")
          )
        )
      : null;

    const statusBadge = p.running
      ? UI.pill(
          p.running_pids && p.running_pids.length
            ? el(
                "span",
                null,
                t("status.running") + " · ",
                renderRichTemplate(t("status.pid"), { id: UI.bdiLtr(p.running_pids[0], true) }),
                p.running_pids.length > 1
                  ? " · " + t("status.processes", { count: I18N.formatNumber(p.running_pids.length) })
                  : null
              )
            : t("status.running"),
          "ok",
          "ok"
        )
      : UI.pill(t("status.stopped"), "", "");

    const launchBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-primary btn-sm",
        on: {
          click: function () {
            handleLaunchProfile(p, false, launchBtn);
          },
        },
      },
      UI.svgIcon("play", "icon-sm"),
      t("action.launch")
    );
    const repairScBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-icon-sm btn-ghost",
        title: t("action.repair_shortcut"),
        "aria-label": t("action.repair_shortcut"),
        on: {
          click: function () {
            withButtonBusy(repairScBtn, function () {
              return handleRepairShortcut(p.id);
            });
          },
        },
      },
      UI.svgIcon("wrench", "icon-sm")
    );
    const quickBackupBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-icon-sm btn-ghost",
        title: t("action.backup"),
        "aria-label": t("action.backup"),
        on: {
          click: function () {
            withButtonBusy(quickBackupBtn, function () {
              return startQuickBackup(p.id);
            });
          },
        },
      },
      UI.svgIcon("archive", "icon-sm")
    );

    return el(
      "article",
      { className: "profile-card" },
      el(
        "div",
        { className: "profile-card-head" },
        el(
          "div",
          { className: "profile-card-id-group" },
          UI.profileAvatar(p.color, p.icon, false),
          el(
            "div",
            { className: "profile-card-names" },
            el("h2", { className: "profile-card-title" }, p.name),
            el(
              "div",
              { className: "profile-card-meta" },
              UI.bdiLtr(p.id, true),
              p.badge_label ? UI.pill(p.badge_label, "accent") : null
            )
          )
        ),
        statusBadge
      ),
      p.notes ? el("p", { className: "profile-card-notes" }, p.notes) : null,
      el(
        "div",
        { className: "profile-card-badges" },
        UI.pill(extLabel),
        UI.pill(tgtLabel),
        UI.pill(isoLabel),
        reminderPill
      ),
      el(
        "div",
        { className: "caption tabular" },
        t("profiles.last_launched") + ": " + (p.last_launched_at ? I18N.formatDate(p.last_launched_at) : t("profiles.never_launched"))
      ),
      el(
        "div",
        { className: "profile-card-actions" },
        launchBtn,
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            on: { click: function () { openProfileFormModal(p); } },
          },
          UI.svgIcon("edit", "icon-sm"),
          t("action.edit")
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-icon-sm btn-ghost",
            title: t("action.clone"),
            "aria-label": t("action.clone"),
            on: { click: function () { openCloneModal(p); } },
          },
          UI.svgIcon("copy", "icon-sm")
        ),
        repairScBtn,
        quickBackupBtn,
        el(
          "button",
          {
            type: "button",
            className: "btn btn-icon-sm btn-ghost",
            title: t("action.delete"),
            "aria-label": t("action.delete"),
            on: { click: function () { openDeleteModal(p); } },
          },
          UI.svgIcon("trash", "icon-sm")
        )
      )
    );
  }

  async function handleLaunchProfile(p, skipCompat, btn) {
    const compat = (appState.data && appState.data.compat) || {};
    const verifiedVer = verifiedAgVersion();
    if (!skipCompat && compat.status === "incompatible") {
      UI.confirmSheet({
        title: t("profiles.launch_compat_title"),
        description: renderRichTemplate(t("profiles.launch_compat_desc"), {
          version: UI.bdiLtr(compat.version || "?", true),
          verified: UI.bdiLtr(verifiedVer, true),
        }),
        confirmLabel: t("profiles.launch_compat_proceed"),
        confirmTone: "danger",
        onConfirm: async function () {
          await handleLaunchProfile(p, true, null);
        },
      });
      return;
    }
    const doLaunch = async function () {
      try {
        await API.launchProfile(p.id, { skip_compat_check: Boolean(skipCompat) });
        if (compat.status === "newer-markers-ok") {
          UI.showToast(
            t("profiles.launch_newer_notice", {
              version: compat.version || "?",
              verified: verifiedVer,
            }),
            "warn"
          );
        } else {
          UI.showToast(t("toast.profile_launched", { name: p.name }), "ok");
        }
        addLog("OK", "Launch", p.name + " (" + p.id + ")");
        window.setTimeout(function () { refreshState(true); }, 1500);
      } catch (err) {
        UI.showToast(err.message || t("app.error_generic"), "error");
      }
    };
    if (btn) await withButtonBusy(btn, doLaunch);
    else await doLaunch();
  }

  async function handleRepairShortcut(profileId) {
    try {
      const res = await API.repairProfileShortcuts(profileId);
      UI.showToast(
        t("toast.shortcuts_repaired", {
          repaired: I18N.formatNumber(res.repaired || 0),
          created: I18N.formatNumber(res.created || 0),
          unchanged: I18N.formatNumber(res.unchanged || 0),
        }),
        "ok"
      );
    } catch (err) {
      UI.showToast(err.message || t("app.error_generic"), "error");
    }
  }

  async function startQuickBackup(scope) {
    try {
      const res = await API.createBackup({
        scope: scope,
        include_secrets_config: false,
        include_ide: true,
        include_agents_skills: true,
      });
      if (res.job) mergeJobs([res.job]);
      UI.showToast(t("toast.job_started"), "info");
    } catch (err) {
      UI.showToast(err.message || t("app.error_generic"), "error");
    }
  }

  async function runQuickLegacyImport() {
    try {
      const res = await API.importLegacy({ skip_empty: true, create_shortcuts: false });
      const count = Array.isArray(res.imported) ? res.imported.length : 0;
      UI.showToast(t("toast.legacy_imported", { count: I18N.formatNumber(count) }), "ok");
      addLog("OK", "Import", t("toast.legacy_imported", { count: count }));
      refreshState(true);
    } catch (err) {
      UI.showToast(err.message || t("app.error_generic"), "error");
    }
  }

  function openProfileFormModal(existing) {
    const isEdit = Boolean(existing);
    const defs = (appState.data && appState.data.settings) || {};
    let color = isEdit ? existing.color || "#0a84ff" : "#0a84ff";
    let icon = isEdit ? existing.icon || "user" : "briefcase";
    let extMode = isEdit ? existing.mode || "full" : defs.default_profile_mode || "full";
    let targetMode = isEdit ? existing.target || "auto" : defs.default_target_mode || "auto";
    let isoMode = isEdit ? existing.isolation_mode || "strict" : defs.default_isolation_mode || "strict";

    const nameInput = el("input", {
      id: "pf-name",
      type: "text",
      className: "input",
      value: isEdit ? existing.name : "",
      placeholder: t("profiles.field_name_placeholder"),
      required: true,
      autofocus: true,
    });
    const badgeInput = el("input", {
      id: "pf-badge",
      type: "text",
      className: "input",
      value: isEdit ? existing.badge_label || "" : "",
      placeholder: t("profiles.field_badge_placeholder"),
      maxLength: 24,
    });
    const notesInput = el("textarea", {
      id: "pf-notes",
      className: "textarea",
      placeholder: t("profiles.field_notes_placeholder"),
      rows: 2,
    });
    notesInput.value = isEdit ? existing.notes || "" : "";

    const extSelect = el(
      "select",
      { id: "pf-ext", className: "select", disabled: isEdit, on: { change: function () { extMode = extSelect.value; } } },
      el("option", { value: "full", selected: extMode === "full" }, t("ext.separate")),
      el("option", { value: "shared-ext", selected: extMode === "shared-ext" }, t("ext.shared"))
    );
    const targetSelect = el(
      "select",
      { id: "pf-target", className: "select", on: { change: function () { targetMode = targetSelect.value; } } },
      el("option", { value: "auto", selected: targetMode === "auto" }, t("target.auto")),
      el("option", { value: "app", selected: targetMode === "app" }, t("target.app")),
      el("option", { value: "ide", selected: targetMode === "ide" }, t("target.ide"))
    );
    const isoHintEl = el("span", { className: "field-hint" }, isoHintFor(isoMode));
    const isoSelect = el(
      "select",
      {
        id: "pf-iso",
        className: "select",
        on: {
          change: function () {
            isoMode = isoSelect.value;
            isoHintEl.textContent = isoHintFor(isoMode);
          },
        },
      },
      el("option", { value: "strict", selected: isoMode === "strict" }, t("iso.standard")),
      el("option", { value: "ssh-only", selected: isoMode === "ssh-only" }, t("iso.ssh")),
      el("option", { value: "force-file-only", selected: isoMode === "force-file-only" }, t("iso.file"))
    );
    const shortcutChk = el("input", {
      type: "checkbox",
      id: "pf-shortcut",
      checked: isEdit ? false : Boolean(defs.create_desktop_shortcuts !== false),
    });
    const errEl = el("div", { className: "field-error", role: "alert", hidden: true });

    const advBody = [
      el(
        "div",
        { className: "field" },
        el("label", { for: "pf-ext", className: "field-label" }, t("profiles.field_ext_mode")),
        extSelect,
        el("span", { className: "field-hint" }, isEdit ? t("profiles.ext_mode_locked_hint") : t("ext.shared_ntfs_note"))
      ),
      el("div", { className: "field" }, el("label", { for: "pf-target", className: "field-label" }, t("profiles.field_target")), targetSelect),
      el("div", { className: "field" }, el("label", { for: "pf-iso", className: "field-label" }, t("profiles.field_isolation")), isoSelect, isoHintEl),
      el(
        "label",
        { className: "check-row", for: "pf-shortcut" },
        shortcutChk,
        el("span", { className: "check-text" }, isEdit ? t("profiles.field_update_shortcut") : t("profiles.field_create_shortcuts"))
      ),
    ];

    let sheet = null;
    const saveBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-primary",
        on: {
          click: async function () {
            const cleanName = nameInput.value.trim();
            if (!cleanName) {
              errEl.textContent = t("profiles.name_required");
              errEl.hidden = false;
              nameInput.focus();
              return;
            }
            errEl.hidden = true;
            saveBtn.disabled = true;
            try {
              if (isEdit) {
                await API.updateProfile(existing.id, {
                  name: cleanName,
                  color: color,
                  icon: icon,
                  badge_label: badgeInput.value.trim(),
                  notes: notesInput.value.trim(),
                  target: targetMode,
                  isolation_mode: isoMode,
                  update_shortcut: shortcutChk.checked,
                });
                UI.showToast(t("toast.profile_updated", { name: cleanName }), "ok");
              } else {
                await API.createProfile({
                  name: cleanName,
                  mode: extMode,
                  target: targetMode,
                  isolation_mode: isoMode,
                  color: color,
                  icon: icon,
                  badge_label: badgeInput.value.trim(),
                  notes: notesInput.value.trim(),
                  create_shortcuts: shortcutChk.checked,
                });
                UI.showToast(t("toast.profile_created", { name: cleanName }), "ok");
              }
              if (sheet) sheet.close("saved");
              refreshState(true);
            } catch (err) {
              errEl.textContent = err.message || t("app.error_generic");
              errEl.hidden = false;
              saveBtn.disabled = false;
            }
          },
        },
      },
      t("app.save")
    );

    sheet = UI.openSheet({
      title: isEdit ? t("profiles.edit_title") : t("profiles.create_title"),
      body: [
        el("div", { className: "field" }, el("label", { for: "pf-name", className: "field-label" }, t("profiles.field_name")), nameInput),
        el("div", { className: "field" }, el("span", { className: "field-label" }, t("profiles.field_color")), buildSwatchPicker(color, function (c) { color = c; })),
        el("div", { className: "field" }, el("span", { className: "field-label" }, t("profiles.field_icon")), buildIconPicker(icon, function (i) { icon = i; })),
        el("div", { className: "field" }, el("label", { for: "pf-badge", className: "field-label" }, t("profiles.field_badge")), badgeInput),
        el("div", { className: "field" }, el("label", { for: "pf-notes", className: "field-label" }, t("profiles.field_notes")), notesInput),
        UI.disclosure(t("app.advanced"), advBody, false),
        errEl,
      ],
      footer: [
        el("button", { type: "button", className: "btn", on: { click: function () { if (sheet) sheet.close("cancel"); } } }, t("action.cancel")),
        saveBtn,
      ],
    });
  }

  function isoHintFor(mode) {
    if (mode === "ssh-only") return t("iso.ssh_desc");
    if (mode === "force-file-only") return t("iso.file_desc");
    return t("iso.standard_desc");
  }

  function openBatchCreateModal() {
    const defs = (appState.data && appState.data.settings) || {};
    const defaultPrefix = t("profiles.batch_default_prefix");
    const fallbackPrefix = t("profiles.batch_fallback_prefix");
    let color = "#32ade6";
    let icon = "layers";
    const countInput = el("input", { id: "bc-count", type: "number", className: "input tabular", min: "1", max: "50", value: "3", autofocus: true });
    const prefixInput = el("input", { id: "bc-prefix", type: "text", className: "input", value: defaultPrefix, placeholder: t("profiles.field_batch_prefix_placeholder") });
    const hintEl = el("span", { className: "field-hint" }, t("profiles.batch_hint", { prefix: defaultPrefix }));
    prefixInput.addEventListener("input", function () {
      hintEl.textContent = t("profiles.batch_hint", { prefix: prefixInput.value.trim() || fallbackPrefix });
    });
    const shortcutChk = el("input", { type: "checkbox", id: "bc-sc", checked: Boolean(defs.create_desktop_shortcuts !== false) });
    const errEl = el("div", { className: "field-error", role: "alert", hidden: true });
    let sheet = null;
    const goBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-primary",
        on: {
          click: async function () {
            errEl.hidden = true;
            errEl.textContent = "";
            const cnt = parseInt(countInput.value, 10);
            if (!Number.isFinite(cnt) || cnt < 1 || cnt > 50) {
              errEl.textContent = t("profiles.batch_range_err");
              errEl.hidden = false;
              return;
            }
            goBtn.disabled = true;
            try {
              const res = await API.batchCreateProfiles({
                count: cnt,
                prefix: prefixInput.value.trim() || fallbackPrefix,
                mode: defs.default_profile_mode || "full",
                target: defs.default_target_mode || "auto",
                isolation_mode: defs.default_isolation_mode || "strict",
                color: color,
                icon: icon,
                badge_label: "",
                create_shortcuts: shortcutChk.checked,
              });
              UI.showToast(t("toast.profiles_created", { count: I18N.formatNumber((res.profiles || []).length) }), "ok");
              if (sheet) sheet.close("done");
              refreshState(true);
            } catch (err) {
              errEl.textContent = err.message || t("app.error_generic");
              errEl.hidden = false;
              goBtn.disabled = false;
            }
          },
        },
      },
      t("action.batch_create")
    );
    sheet = UI.openSheet({
      title: t("profiles.batch_title"),
      body: [
        el("div", { className: "field" }, el("label", { for: "bc-count", className: "field-label" }, t("profiles.field_batch_count")), countInput),
        el("div", { className: "field" }, el("label", { for: "bc-prefix", className: "field-label" }, t("profiles.field_batch_prefix")), prefixInput, hintEl),
        el("div", { className: "field" }, el("span", { className: "field-label" }, t("profiles.field_color")), buildSwatchPicker(color, function (c) { color = c; })),
        el("div", { className: "field" }, el("span", { className: "field-label" }, t("profiles.field_icon")), buildIconPicker(icon, function (i) { icon = i; })),
        el("label", { className: "check-row", for: "bc-sc" }, shortcutChk, el("span", { className: "check-text" }, t("profiles.field_create_shortcuts"))),
        errEl,
      ],
      footer: [
        el("button", { type: "button", className: "btn", on: { click: function () { if (sheet) sheet.close("cancel"); } } }, t("action.cancel")),
        goBtn,
      ],
    });
  }

  function openCloneModal(p) {
    const nameInput = el("input", { id: "cl-name", type: "text", className: "input", value: p.name + " " + t("profiles.clone_suffix"), autofocus: true });
    const scChk = el("input", { type: "checkbox", id: "cl-sc", checked: true });
    const errEl = el("div", { className: "field-error", role: "alert", hidden: true });
    let sheet = null;
    const goBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-primary",
        on: {
          click: async function () {
            errEl.hidden = true;
            errEl.textContent = "";
            const nm = nameInput.value.trim();
            if (!nm) {
              errEl.textContent = t("profiles.name_required");
              errEl.hidden = false;
              return;
            }
            goBtn.disabled = true;
            try {
              await API.cloneProfile(p.id, { name: nm, create_shortcuts: scChk.checked });
              UI.showToast(t("toast.profile_cloned", { name: nm }), "ok");
              if (sheet) sheet.close("done");
              refreshState(true);
            } catch (err) {
              errEl.textContent = err.message || t("app.error_generic");
              errEl.hidden = false;
              goBtn.disabled = false;
            }
          },
        },
      },
      t("action.clone")
    );
    sheet = UI.openSheet({
      title: t("profiles.clone_title"),
      body: [
        el("p", { className: "text-secondary" }, t("profiles.clone_note")),
        el("div", { className: "field" }, el("label", { for: "cl-name", className: "field-label" }, t("profiles.field_clone_name")), nameInput),
        el("label", { className: "check-row", for: "cl-sc" }, scChk, el("span", { className: "check-text" }, t("profiles.field_create_shortcuts"))),
        errEl,
      ],
      footer: [
        el("button", { type: "button", className: "btn", on: { click: function () { if (sheet) sheet.close("cancel"); } } }, t("action.cancel")),
        goBtn,
      ],
    });
  }

  function showDeletedToast(p, res) {
    if (res && (res.files_deleted !== undefined || res.shortcuts_removed !== undefined)) {
      UI.showToast(
        t("toast.profile_deleted_details", {
          name: p.name,
          files: res.files_deleted ? t("app.yes") : t("app.no"),
          shortcuts: I18N.formatNumber(res.shortcuts_removed || 0),
        }),
        "ok"
      );
    } else {
      UI.showToast(t("toast.profile_deleted", { name: p.name }), "ok");
    }
  }

  function openDeleteModal(p) {
    // External/imported profiles ALWAYS default delete_files to false
    const isExtOrImported = Boolean(p.is_external || p.imported_from);
    const delChk = el("input", { type: "checkbox", id: "del-files", checked: false });
    const diskPath = resolveProfileDiskPath(p);
    const notes = [];
    if (p.running) {
      notes.push(UI.banner({ tone: "danger", icon: "alert", title: t("profiles.delete_running_note") }));
    }
    if (diskPath) {
      notes.push(makePathKvRow(t("profiles.delete_path_label"), diskPath));
    }
    const shortcutsNoteEl = el(
      "p",
      { className: "caption" },
      t("profiles.delete_shortcuts_note_keep")
    );
    delChk.addEventListener("change", function () {
      shortcutsNoteEl.textContent = delChk.checked
        ? t("profiles.delete_shortcuts_note_remove")
        : t("profiles.delete_shortcuts_note_keep");
    });
    notes.push(shortcutsNoteEl);
    if (isExtOrImported) {
      notes.push(UI.banner({ tone: "warn", icon: "info", desc: t("profiles.delete_external_note") }));
    }
    notes.push(el("label", { className: "check-row", for: "del-files" }, delChk, el("span", { className: "check-text" }, t("profiles.delete_files_label"))));
    UI.confirmSheet({
      title: t("profiles.delete_title"),
      description: renderRichTemplate(t("profiles.delete_desc"), {
        name: el("bdi", null, p.name),
        id: UI.bdiLtr(p.id, true),
      }),
      confirmLabel: t("action.delete"),
      confirmTone: "danger",
      confirmDisabled: Boolean(p.running),
      extraNodes: el("div", { className: "stack-sm" }, notes),
      onConfirm: async function (_okBtn, sheet1) {
        if (isExtOrImported && delChk.checked) {
          // Open sheet 2 before closing sheet 1 so activeDialogs never drops to 0 (no backdrop/toast flash)
          UI.confirmSheet({
            title: t("profiles.delete_ext_confirm2_title"),
            description: renderRichTemplate(t("profiles.delete_ext_confirm2_desc"), {
              name: el("bdi", null, p.name),
              id: UI.bdiLtr(p.id, true),
            }),
            confirmLabel: t("profiles.delete_ext_confirm2_btn"),
            confirmTone: "danger",
            onConfirm: async function () {
              const res = await API.deleteProfile(p.id, true);
              showDeletedToast(p, res);
              refreshState(true);
            },
          });
          if (sheet1) sheet1.close("escalated");
          return true;
        }
        const res = await API.deleteProfile(p.id, delChk.checked);
        showDeletedToast(p, res);
        refreshState(true);
      },
    });
  }

  // ---------------- VIEW 2: Backups & Transfer ----------------

  function renderBackupsView(root) {
    root.appendChild(
      el(
        "div",
        { className: "view-header" },
        el("div", null, el("h1", { className: "page-title" }, t("backups.title")), el("p", { className: "page-subtitle" }, t("backups.subtitle")))
      )
    );

    function activateBackupsTab(nextTab, focusTab) {
      appState.backupsTab = nextTab;
      renderCurrentView();
      if (focusTab) {
        const nextBtn = document.getElementById(nextTab === "snapshots" ? "tab-snapshots" : "tab-transfer");
        if (nextBtn) nextBtn.focus();
      }
      if (nextTab === "snapshots") loadBackups();
      else loadConversations();
    }

    function onTabKeyDown(e) {
      const isRtl = I18N.isRtl();
      const prevKey = isRtl ? "ArrowRight" : "ArrowLeft";
      const nextKey = isRtl ? "ArrowLeft" : "ArrowRight";
      if (e.key === prevKey || e.key === nextKey) {
        e.preventDefault();
        const nextTab = appState.backupsTab === "snapshots" ? "transfer" : "snapshots";
        activateBackupsTab(nextTab, true);
      } else if (e.key === "Home") {
        e.preventDefault();
        activateBackupsTab("snapshots", true);
      } else if (e.key === "End") {
        e.preventDefault();
        activateBackupsTab("transfer", true);
      }
    }

    const tabSnap = el(
      "button",
      {
        type: "button",
        role: "tab",
        id: "tab-snapshots",
        className: "tab-btn",
        "aria-controls": "panel-snapshots",
        "aria-selected": appState.backupsTab === "snapshots" ? "true" : "false",
        tabIndex: appState.backupsTab === "snapshots" ? 0 : -1,
        on: {
          click: function () {
            activateBackupsTab("snapshots", false);
          },
          keydown: onTabKeyDown,
        },
      },
      UI.svgIcon("archive", "icon-sm"),
      t("backups.tab_snapshots")
    );
    const tabTransfer = el(
      "button",
      {
        type: "button",
        role: "tab",
        id: "tab-transfer",
        className: "tab-btn",
        "aria-controls": "panel-transfer",
        "aria-selected": appState.backupsTab === "transfer" ? "true" : "false",
        tabIndex: appState.backupsTab === "transfer" ? 0 : -1,
        on: {
          click: function () {
            activateBackupsTab("transfer", false);
          },
          keydown: onTabKeyDown,
        },
      },
      UI.svgIcon("swap", "icon-sm"),
      t("backups.tab_transfer")
    );

    const tablist = el("div", { className: "tablist-bar", role: "tablist", "aria-label": t("backups.tab_label") }, tabSnap, tabTransfer);
    root.appendChild(tablist);

    const snapPanel = el("div", {
      id: "panel-snapshots",
      role: "tabpanel",
      "aria-labelledby": "tab-snapshots",
      hidden: appState.backupsTab !== "snapshots" ? "until-found" : false,
    });
    const txPanel = el("div", {
      id: "panel-transfer",
      role: "tabpanel",
      "aria-labelledby": "tab-transfer",
      hidden: appState.backupsTab !== "transfer" ? "until-found" : false,
    });

    snapPanel.addEventListener("beforematch", function () {
      activateBackupsTab("snapshots", false);
    });
    txPanel.addEventListener("beforematch", function () {
      activateBackupsTab("transfer", false);
    });

    const snapWrap = el("div", { className: "stack-md" });
    buildSnapshotsContent(snapWrap);
    snapPanel.appendChild(snapWrap);

    const txWrap = el("div", { className: "stack-md" });
    buildTransferContent(txWrap);
    txPanel.appendChild(txWrap);

    root.appendChild(snapPanel);
    root.appendChild(txPanel);
  }

  async function loadBackups() {
    try {
      const res = await API.listBackups();
      appState.backups = res.backups || [];
      appState.failedBackups = res.failed_backups || [];
      appState.backupLoaded = true;
      if (appState.view === "backups" && appState.backupsTab === "snapshots") {
        renderCurrentView();
      }
    } catch (err) {
      UI.showToast(err.message || t("app.error_generic"), "error");
    }
  }

  function buildSnapshotsContent(host) {
    const remSum = (appState.data && appState.data.backup_reminder_summary) || {};
    if (remSum.enabled && remSum.due_count > 0) {
      host.appendChild(
        UI.banner({
          tone: "warn",
          icon: "clock",
          title: t("backups.reminder_banner", { count: I18N.formatNumber(remSum.due_count), days: I18N.formatNumber(remSum.interval_days || 7) }),
        })
      );
    }

    const scopeSel = el("select", {
      id: "bk-scope",
      className: "select",
      on: { change: function () { appState.backupScope = scopeSel.value; } },
    });
    scopeSel.appendChild(el("option", { value: "main", selected: appState.backupScope === "main" }, t("backups.scope_main")));
    scopeSel.appendChild(el("option", { value: "all", selected: appState.backupScope === "all" }, t("backups.scope_all")));
    ((appState.data && appState.data.profiles) || []).forEach(function (p) {
      scopeSel.appendChild(el("option", { value: p.id, selected: appState.backupScope === p.id }, p.name + " (" + p.id + ")"));
    });

    const secChk = el("input", { type: "checkbox", id: "bk-sec", checked: appState.backupIncludeSecrets, on: { change: function () { appState.backupIncludeSecrets = secChk.checked; } } });
    const ideChk = el("input", { type: "checkbox", id: "bk-ide", checked: appState.backupIncludeIde, on: { change: function () { appState.backupIncludeIde = ideChk.checked; } } });
    const skChk = el("input", { type: "checkbox", id: "bk-skills", checked: appState.backupIncludeSkills, on: { change: function () { appState.backupIncludeSkills = skChk.checked; } } });

    host.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("backups.create_title")),
        el("div", { className: "field" }, el("label", { for: "bk-scope", className: "field-label" }, t("backups.scope_label")), scopeSel),
        el(
          "label",
          { className: "check-row", for: "bk-sec" },
          secChk,
          el("span", { className: "check-text" }, el("span", null, t("backups.include_secrets")), el("span", { className: "field-hint" }, t("backups.include_secrets_hint")))
        ),
        el("label", { className: "check-row", for: "bk-ide" }, ideChk, el("span", { className: "check-text" }, t("backups.include_ide"))),
        el("label", { className: "check-row", for: "bk-skills" }, skChk, el("span", { className: "check-text" }, t("backups.include_skills"))),
        el(
          "div",
          { className: "row-wrap" },
          (function () {
            const startBtn = el(
              "button",
              {
                type: "button",
                className: "btn btn-primary",
                on: {
                  click: function () {
                    withButtonBusy(startBtn, async function () {
                      try {
                        const res = await API.createBackup({
                          scope: appState.backupScope,
                          include_secrets_config: appState.backupIncludeSecrets,
                          include_ide: appState.backupIncludeIde,
                          include_agents_skills: appState.backupIncludeSkills,
                        });
                        if (res.job) mergeJobs([res.job]);
                        UI.showToast(t("toast.job_started"), "info");
                      } catch (err) {
                        UI.showToast(err.message || t("app.error_generic"), "error");
                      }
                    });
                  },
                },
              },
              UI.svgIcon("archive", "icon-sm"),
              t("backups.start_backup")
            );
            return startBtn;
          })(),
          el("button", { type: "button", className: "btn", on: { click: loadBackups } }, UI.svgIcon("refresh", "icon-sm"), t("app.refresh"))
        )
      )
    );

    if (appState.failedBackups.length > 0) {
      const failedNames = el("span", { className: "row-wrap" });
      appState.failedBackups.slice(0, 3).forEach(function (fp, idx) {
        if (idx > 0) failedNames.appendChild(document.createTextNode(", "));
        failedNames.appendChild(UI.bdiLtr(pathBasename(fp), true));
      });
      host.appendChild(
        UI.banner({
          tone: "warn",
          icon: "alert",
          title: t("backups.failed_title", { count: I18N.formatNumber(appState.failedBackups.length) }),
          desc: el("span", null, t("backups.failed_desc") + " ", failedNames),
        })
      );
    }

    const listPanel = el(
      "section",
      { className: "panel" },
      el("div", { className: "panel-header" }, el("h2", { className: "panel-title" }, t("backups.snapshots_title")))
    );

    if (!appState.backupLoaded) {
      listPanel.appendChild(el("p", { className: "caption" }, t("app.loading")));
    } else if (!appState.backups.length) {
      listPanel.appendChild(el("div", { className: "empty-state" }, el("h3", { className: "empty-title" }, t("backups.snapshots_empty_title")), el("p", { className: "empty-desc" }, t("backups.snapshots_empty_desc"))));
    } else {
      const ul = el("ul", { className: "data-list" });
      appState.backups.forEach(function (bk) {
        const badges = [];
        if (bk.is_safety) badges.push(UI.pill(t("status.safety_backup"), "accent"));
        if (bk.degraded) badges.push(UI.pill(t("status.degraded"), "warn"));
        if (Array.isArray(bk.root_dbs_missing) && bk.root_dbs_missing.length > 0) badges.push(UI.pill(t("backups.root_db_missing"), "danger"));
        badges.push(UI.pill(t("backups.meta_files", { count: I18N.formatNumber(bk.file_count || 0) })));
        if (bk.ag_version) badges.push(UI.pill(t("backups.meta_ag", { version: bk.ag_version })));

        ul.appendChild(
          el(
            "li",
            { className: "data-row" },
            el(
              "div",
              { className: "stack-sm" },
              el("div", { className: "row-wrap" }, UI.bdiLtr(bk.name, true), badges),
              el(
                "div",
                { className: "caption tabular" },
                I18N.formatDate(bk.created_at_utc) + " · " + localizedSourceKind(bk.source_kind),
                bk.profile_id ? el("span", null, " (", UI.bdiLtr(bk.profile_id, true), ")") : null
              )
            ),
            el(
              "div",
              { className: "row-wrap" },
              (function () {
                const verifyBtn = el(
                  "button",
                  {
                    type: "button",
                    className: "btn btn-sm",
                    on: {
                      click: function () {
                        withButtonBusy(verifyBtn, async function () {
                          try {
                            const res = await API.verifyBackup(bk.name);
                            if (res.job) mergeJobs([res.job]);
                            UI.showToast(t("toast.job_started"), "info");
                          } catch (err) {
                            UI.showToast(err.message || t("app.error_generic"), "error");
                          }
                        });
                      },
                    },
                  },
                  UI.svgIcon("check", "icon-sm"),
                  t("action.verify")
                );
                return verifyBtn;
              })(),
              el(
                "button",
                {
                  type: "button",
                  className: "btn btn-sm btn-primary",
                  on: { click: function () { openRestoreModal(bk); } },
                },
                UI.svgIcon("download", "icon-sm"),
                t("action.restore")
              )
            )
          )
        );
      });
      listPanel.appendChild(ul);
    }
    host.appendChild(listPanel);
  }

  function openRestoreModal(bk) {
    let targetRef = bk.profile_id && profileById(bk.profile_id) ? bk.profile_id : "main";
    const runningWarnDesc = el("span", null, t("backups.restore_target_running_warn"));
    const runningWarn = UI.banner({ tone: "danger", icon: "alert", desc: runningWarnDesc });
    const targetSel = buildProfileSelect("rst-target", targetRef, true, function (v) {
      targetRef = v;
      syncRestoreState();
    });
    const chk = el("input", { type: "checkbox", id: "rst-confirm" });
    const curVer = (appState.data && appState.data.compat && appState.data.compat.version) || "";
    const extra = [
      el("div", { className: "field" }, el("label", { for: "rst-target", className: "field-label" }, t("backups.restore_target_label")), targetSel),
      runningWarn,
      UI.banner({ tone: "info", icon: "shield", desc: t("backups.restore_safety_note") }),
    ];
    if (bk.ag_version && curVer && bk.ag_version !== curVer) {
      extra.push(
        UI.banner({
          tone: "warn",
          icon: "alert",
          desc: renderRichTemplate(t("backups.restore_version_warn"), {
            version: UI.bdiLtr(bk.ag_version, true),
            verified: UI.bdiLtr(curVer, true),
          }),
        })
      );
    }
    extra.push(el("label", { className: "check-row", for: "rst-confirm" }, chk, el("span", { className: "check-text" }, t("backups.restore_confirm_check"))));

    const ctrl = UI.confirmSheet({
      title: t("backups.restore_title"),
      description: renderRichTemplate(t("backups.restore_desc"), { name: UI.bdiLtr(bk.name, true) }),
      confirmLabel: t("backups.restore_confirm_btn"),
      confirmTone: "danger",
      confirmDisabled: true,
      extraNodes: el("div", { className: "stack-sm" }, extra),
      onConfirm: async function () {
        const res = await API.executeTransfer({
          mode: "restore",
          name: bk.name,
          target: targetRef,
          confirmed: true,
        });
        if (res.job) mergeJobs([res.job]);
        UI.showToast(t("toast.job_started"), "info");
      },
    });
    function syncRestoreState() {
      const targetRec = targetRef !== "main" ? profileById(targetRef) : null;
      const isMainRunning = targetRef === "main" && Boolean(appState.data && appState.data.main_running);
      const isTargetRunning = isMainRunning || Boolean(targetRec && targetRec.running);
      runningWarnDesc.textContent = isMainRunning
        ? t("backups.restore_main_running_warn")
        : t("backups.restore_target_running_warn");
      runningWarn.hidden = !isTargetRunning;
      ctrl.confirmBtn.disabled = !chk.checked || isTargetRunning;
    }
    chk.addEventListener("change", syncRestoreState);
    syncRestoreState();
  }

  // ---------------- Transfer Chats Tab ----------------

  async function loadConversations() {
    if (appState.txSource === appState.txTarget) {
      appState.txItems = [];
      appState.txTotal = 0;
      appState.txLoading = false;
      appState.txError = t("transfer.same_endpoint_err");
      if (appState.view === "backups" && appState.backupsTab === "transfer") renderCurrentView();
      return;
    }
    const seq = ++txRequestSeq;
    appState.txLoading = true;
    appState.txError = "";
    if (appState.view === "backups" && appState.backupsTab === "transfer") {
      renderCurrentView();
    }
    try {
      const res = await API.listConversations({
        source: appState.txSource,
        target: appState.txTarget,
        limit: appState.txLimit,
        offset: appState.txPage * appState.txLimit,
        q: appState.txQuery,
        include_sub: appState.txShowChildren ? 1 : 0,
      });
      if (seq !== txRequestSeq) return;
      appState.txItems = res.items || [];
      appState.txTotal = Number(res.total || 0);
    } catch (err) {
      if (seq !== txRequestSeq) return;
      appState.txError = err.message || t("app.error_generic");
      appState.txItems = [];
      appState.txTotal = 0;
    } finally {
      if (seq === txRequestSeq) {
        appState.txLoading = false;
        if (appState.view === "backups" && appState.backupsTab === "transfer") renderCurrentView();
      }
    }
  }

  function buildTransferContent(host) {
    ensureTransferDefaults();

    const srcSel = buildProfileSelect("tx-source", appState.txSource, true, function (v) {
      appState.txSource = v;
      appState.txPage = 0;
      appState.txSelected.clear();
      appState.txPreview = null;
      loadConversations();
    });
    const dstSel = buildProfileSelect("tx-target", appState.txTarget, true, function (v) {
      appState.txTarget = v;
      appState.txPreview = null;
      loadConversations();
    });

    const swapBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-icon",
        title: t("transfer.swap_btn"),
        "aria-label": t("transfer.swap_btn"),
        on: {
          click: function () {
            const tmp = appState.txSource;
            appState.txSource = appState.txTarget;
            appState.txTarget = tmp;
            appState.txPage = 0;
            appState.txSelected.clear();
            appState.txPreview = null;
            loadConversations();
          },
        },
      },
      UI.svgIcon("swap", "icon-sm")
    );

    const copyCard = el(
      "button",
      {
        type: "button",
        className: "choice-card",
        "aria-pressed": appState.txMode === "copy" ? "true" : "false",
        on: {
          click: function () {
            appState.txMode = "copy";
            appState.txPreview = null;
            renderCurrentView();
          },
        },
      },
      UI.svgIcon("copy", "icon"),
      el("div", null, el("div", { className: "choice-title" }, t("action.copy")), el("div", { className: "choice-desc" }, t("transfer.copy_desc")))
    );
    const moveCard = el(
      "button",
      {
        type: "button",
        className: "choice-card",
        "aria-pressed": appState.txMode === "move" ? "true" : "false",
        on: {
          click: function () {
            appState.txMode = "move";
            appState.txPreview = null;
            renderCurrentView();
          },
        },
      },
      UI.svgIcon("alert", "icon"),
      el("div", null, el("div", { className: "choice-title" }, t("action.move")), el("div", { className: "choice-desc" }, t("transfer.move_desc")))
    );

    let previewHost = null;
    function clearStalePreview() {
      appState.txPreview = null;
      if (previewHost) previewHost.textContent = "";
    }

    const subChk = el("input", {
      type: "checkbox",
      id: "tx-sub",
      checked: appState.txIncludeSub,
      on: { change: function () { appState.txIncludeSub = subChk.checked; clearStalePreview(); } },
    });
    const showChildrenChk = el("input", {
      type: "checkbox",
      id: "tx-show-child",
      checked: appState.txShowChildren,
      on: {
        change: function () {
          appState.txShowChildren = showChildrenChk.checked;
          appState.txPage = 0;
          loadConversations();
        },
      },
    });
    const projChk = el("input", { type: "checkbox", id: "tx-proj", checked: appState.txSyncProjects, on: { change: function () { appState.txSyncProjects = projChk.checked; clearStalePreview(); } } });
    const mediaChk = el("input", { type: "checkbox", id: "tx-media", checked: appState.txSyncMedia, on: { change: function () { appState.txSyncMedia = mediaChk.checked; clearStalePreview(); } } });
    const uriSel = el(
      "select",
      { id: "tx-uri", className: "select", on: { change: function () { appState.txRewriteUris = uriSel.value; clearStalePreview(); } } },
      el("option", { value: "auto", selected: appState.txRewriteUris !== "off" }, t("transfer.uri_auto")),
      el("option", { value: "off", selected: appState.txRewriteUris === "off" }, t("transfer.uri_force_off"))
    );

    const searchInput = el("input", {
      type: "search",
      className: "input",
      value: appState.txQuery,
      placeholder: t("transfer.search_placeholder"),
      "aria-label": t("app.search"),
      on: {
        input: function () {
          appState.txQuery = searchInput.value;
          appState.txPage = 0;
          if (appState.txSearchTimer) window.clearTimeout(appState.txSearchTimer);
          appState.txSearchTimer = window.setTimeout(loadConversations, 280);
        },
      },
    });

    const configPanel = el(
      "section",
      { className: "panel stack-md" },
      el("div", null, el("h2", { className: "panel-title" }, t("transfer.title")), el("p", { className: "panel-subtitle" }, t("transfer.desc"))),
      el(
        "div",
        { className: "transfer-endpoints" },
        el("div", { className: "field" }, el("label", { for: "tx-source", className: "field-label" }, t("transfer.source_label")), srcSel),
        swapBtn,
        el("div", { className: "field" }, el("label", { for: "tx-target", className: "field-label" }, t("transfer.target_label")), dstSel)
      ),
      el("div", { className: "two-col-grid" }, copyCard, moveCard),
      el("label", { className: "check-row", for: "tx-sub" }, subChk, el("span", { className: "check-text" }, t("transfer.include_sub_label"))),
      UI.disclosure(
        t("app.advanced"),
        [
          el("label", { className: "check-row", for: "tx-show-child" }, showChildrenChk, el("span", { className: "check-text" }, t("transfer.show_children_label"))),
          el("label", { className: "check-row", for: "tx-proj" }, projChk, el("span", { className: "check-text" }, t("transfer.adv_projects_label"))),
          el(
            "label",
            { className: "check-row", for: "tx-media" },
            mediaChk,
            el("span", { className: "check-text" }, el("span", null, t("transfer.adv_media_label")), el("span", { className: "field-hint" }, t("transfer.adv_media_hint")))
          ),
          el(
            "div",
            { className: "field" },
            el("label", { for: "tx-uri", className: "field-label" }, t("transfer.adv_uri_label")),
            uriSel,
            el("span", { className: "field-hint" }, t("transfer.adv_uri_hint")),
            el("span", { className: "field-hint" }, t("transfer.uri_force_on_hint"))
          ),
        ],
        false
      )
    );
    host.appendChild(configPanel);

    // Picker panel
    const pickerPanel = el("section", { className: "panel stack-md" });
    pickerPanel.appendChild(
      el(
        "div",
        { className: "toolbar" },
        el("div", { className: "search-box" }, UI.svgIcon("search", "icon-sm search-icon"), searchInput),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            on: {
              click: function () {
                appState.txItems.forEach(function (it) {
                  appState.txSelected.set(it.conversation_id, it);
                });
                appState.txPreview = null;
                renderCurrentView();
              },
            },
          },
          t("action.select_page")
        ),
        appState.txSelected.size > 0
          ? el(
              "button",
              {
                type: "button",
                className: "btn btn-ghost btn-sm",
                on: {
                  click: function () {
                    appState.txSelected.clear();
                    appState.txPreview = null;
                    renderCurrentView();
                  },
                },
              },
              t("action.clear_selection")
            )
          : null,
        el(
          "span",
          { className: "pill pill-accent tabular" },
          appState.txSelected.size > 0 ? t("transfer.selected_count", { count: I18N.formatNumber(appState.txSelected.size) }) : t("transfer.all_mode_note")
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-icon",
            disabled: appState.txLoading,
            title: t("app.refresh"),
            "aria-label": t("app.refresh"),
            on: { click: loadConversations },
          },
          UI.svgIcon("refresh", "icon-sm")
        )
      )
    );

    if (appState.txError) {
      pickerPanel.appendChild(UI.banner({ tone: "danger", icon: "alert", desc: appState.txError }));
    } else if (appState.txLoading) {
      pickerPanel.appendChild(el("p", { className: "caption" }, t("app.loading")));
    } else if (!appState.txItems.length) {
      pickerPanel.appendChild(el("div", { className: "empty-state" }, el("h3", { className: "empty-title" }, t("transfer.empty_title")), el("p", { className: "empty-desc" }, t("transfer.empty_desc"))));
    } else {
      const table = el("table", { className: "data-table" });
      table.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col" }, el("span", { className: "visually-hidden" }, t("transfer.col_select"))),
            el("th", { scope: "col" }, t("transfer.col_chat")),
            el("th", { scope: "col" }, t("transfer.col_status")),
            el("th", { scope: "col" }, t("transfer.col_steps")),
            el("th", { scope: "col" }, t("transfer.col_modified"))
          )
        )
      );
      const tbody = el("tbody");
      appState.txItems.forEach(function (item) {
        const checked = appState.txSelected.has(item.conversation_id);
        const cb = el("input", {
          type: "checkbox",
          checked: checked,
          "aria-label": item.title || item.conversation_id,
          on: {
            change: function () {
              if (cb.checked) appState.txSelected.set(item.conversation_id, item);
              else appState.txSelected.delete(item.conversation_id);
              appState.txPreview = null;
              renderCurrentView();
            },
          },
        });
        const pills = [];
        if (item.has_db) pills.push(UI.pill(t("chat.full"), "ok"));
        else pills.push(UI.pill(t("chat.title_only"), "warn"));
        if (item.has_brain) pills.push(UI.pill(t("chat.has_brain")));
        if (item.linked_sub_count > 0) pills.push(UI.pill(t("chat.linked_count", { count: I18N.formatNumber(item.linked_sub_count) }), "accent"));
        if (item.nesting_depth > 0) pills.push(UI.pill(t("chat.helper_badge")));
        if (item.exists_in_target) pills.push(UI.pill(t("chat.exists_skip")));

        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", null, cb),
            el(
              "td",
              null,
              el("div", { className: "chat-title-cell" }, item.title || UI.bdiLtr(item.conversation_id, true)),
              item.preview ? el("div", { className: "chat-preview" }, String(item.preview).slice(0, 120)) : null,
              el("div", { className: "caption" }, UI.bdiLtr(item.conversation_id, true))
            ),
            el("td", null, el("div", { className: "row-wrap" }, pills)),
            el("td", { className: "tabular" }, I18N.formatNumber(item.step_count || 0)),
            el("td", { className: "tabular caption" }, item.last_modified_time ? I18N.formatDate(item.last_modified_time) : "—")
          )
        );
      });
      table.appendChild(tbody);
      pickerPanel.appendChild(el("div", { className: "table-wrap" }, table));

      const totalPages = Math.max(1, Math.ceil(appState.txTotal / appState.txLimit));
      pickerPanel.appendChild(
        el(
          "div",
          { className: "row-between" },
          el(
            "span",
            { className: "caption tabular" },
            t("transfer.page_info", { page: I18N.formatNumber(appState.txPage + 1) + " / " + I18N.formatNumber(totalPages), total: I18N.formatNumber(appState.txTotal) })
          ),
          el(
            "div",
            { className: "row-wrap" },
            el(
              "button",
              {
                type: "button",
                className: "btn btn-sm",
                disabled: appState.txPage <= 0,
                on: { click: function () { appState.txPage -= 1; loadConversations(); } },
              },
              t("transfer.prev_page")
            ),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-sm",
                disabled: (appState.txPage + 1) >= totalPages,
                on: { click: function () { appState.txPage += 1; loadConversations(); } },
              },
              t("transfer.next_page")
            )
          )
        )
      );
    }

    const rewriteVal = appState.txRewriteUris === "off" ? false : null;
    const selectedIds = appState.txSelected.size > 0 ? Array.from(appState.txSelected.keys()) : null;
    const hasSummaryOnlySelected =
      selectedIds !== null &&
      Array.from(appState.txSelected.values()).some(function (it) { return !it.has_db; });

    const previewBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-primary",
        disabled: appState.txSource === appState.txTarget,
        on: {
          click: function () {
            withButtonBusy(previewBtn, async function () {
              try {
                const prev = await API.previewTransfer({
                  source: appState.txSource,
                  target: appState.txTarget,
                  conversation_ids: selectedIds,
                  mode: appState.txMode,
                  include_subagents: appState.txIncludeSub,
                  sync_projects: appState.txSyncProjects,
                  sync_media_cas: appState.txSyncMedia,
                  rewrite_uris: rewriteVal,
                });
                appState.txPreview = prev;
                renderCurrentView();
              } catch (err) {
                UI.showToast(err.message || t("app.error_generic"), "error");
              }
            });
          },
        },
      },
      UI.svgIcon("search", "icon-sm"),
      t("action.preview")
    );

    pickerPanel.appendChild(
      el(
        "div",
        { className: "row-wrap" },
        previewBtn,
        appState.txMode === "move" && hasSummaryOnlySelected
          ? UI.pill(t("transfer.move_blocked_summary"), "warn")
          : null
      )
    );
    host.appendChild(pickerPanel);

    previewHost = el("div", { className: "stack-md" });
    if (appState.txPreview) {
      const pv = appState.txPreview;
      const stats = [
        { k: t("transfer.stat_to_copy"), v: I18N.formatNumber((pv.to_copy || []).length) },
        { k: t("transfer.stat_sub_chats"), v: I18N.formatNumber((pv.linked_sub_chats || []).length) },
        { k: t("transfer.stat_skipped"), v: I18N.formatNumber((pv.skipped_existing || []).length) },
        { k: t("transfer.stat_summary_only"), v: I18N.formatNumber((pv.summary_only_ids || []).length) },
        { k: t("transfer.stat_projects"), v: I18N.formatNumber((pv.project_configs || []).length) },
        { k: t("transfer.stat_media"), v: I18N.formatNumber((pv.media_cas_files || []).length) },
        { k: t("transfer.stat_uri_rewrites"), v: pv.rewrite_uris_active ? t("transfer.uri_active_yes") : t("transfer.uri_active_no") },
        { k: t("transfer.stat_est_size"), v: I18N.formatBytes(pv.estimated_bytes || 0) },
        { k: t("transfer.stat_free_source"), v: I18N.formatBytes(pv.source_free_bytes || 0) },
        { k: t("transfer.stat_free_target"), v: I18N.formatBytes(pv.target_free_bytes || 0) },
      ];
      const pvPanel = el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("transfer.preview_title")),
        el(
          "div",
          { className: "stats-grid" },
          stats.map(function (s) {
            return el("div", { className: "stat-item" }, el("div", { className: "stat-label" }, s.k), el("div", { className: "stat-value" }, s.v));
          })
        )
      );
      if (Array.isArray(pv.warnings) && pv.warnings.length) {
        pvPanel.appendChild(UI.banner({ tone: "warn", icon: "alert", title: t("transfer.warnings_label"), desc: pv.warnings.join(" · ") }));
      }
      if (Array.isArray(pv.errors) && pv.errors.length) {
        pvPanel.appendChild(UI.banner({ tone: "danger", icon: "alert", title: t("transfer.errors_label"), desc: pv.errors.join(" · ") }));
      }
      const hasPreviewSummaryOnly = Array.isArray(pv.summary_only_ids) && pv.summary_only_ids.length > 0;
      if (appState.txMode === "move" && (hasSummaryOnlySelected || hasPreviewSummaryOnly)) {
        pvPanel.appendChild(UI.banner({ tone: "warn", icon: "alert", desc: t("transfer.move_blocked_summary") }));
      }
      const blocked = (pv.errors && pv.errors.length > 0) || (appState.txMode === "move" && (hasSummaryOnlySelected || hasPreviewSummaryOnly));
      const execCopyBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-primary",
          disabled: blocked,
          on: {
            click: function () {
              withButtonBusy(execCopyBtn, async function () {
                try {
                  const res = await API.executeTransfer({
                    mode: "copy",
                    source: appState.txSource,
                    target: appState.txTarget,
                    conversation_ids: selectedIds,
                    include_subagents: appState.txIncludeSub,
                    sync_projects: appState.txSyncProjects,
                    sync_media_cas: appState.txSyncMedia,
                    rewrite_uris: rewriteVal,
                  });
                  if (res.job) mergeJobs([res.job]);
                  UI.showToast(t("toast.job_started"), "info");
                } catch (err) {
                  UI.showToast(err.message || t("app.error_generic"), "error");
                }
              });
            },
          },
        },
        UI.svgIcon("copy", "icon-sm"),
        t("transfer.execute_copy")
      );
      pvPanel.appendChild(
        el(
          "div",
          { className: "row-wrap" },
          appState.txMode === "copy"
            ? execCopyBtn
            : el(
                "button",
                {
                  type: "button",
                  className: "btn btn-danger",
                  disabled: blocked,
                  on: {
                    click: function () {
                      openMoveDoubleConfirm(selectedIds, rewriteVal);
                    },
                  },
                },
                UI.svgIcon("alert", "icon-sm"),
                t("transfer.execute_move")
              )
        )
      );
      previewHost.appendChild(pvPanel);
    }
    host.appendChild(previewHost);
  }

  function openMoveDoubleConfirm(selectedIds, rewriteVal) {
    const c1 = el("input", { type: "checkbox", id: "mv-c1" });
    const c2 = el("input", { type: "checkbox", id: "mv-c2" });
    const ctrl = UI.confirmSheet({
      title: t("transfer.move_confirm_title"),
      description: t("transfer.move_confirm_desc"),
      confirmLabel: t("transfer.move_confirm_btn"),
      confirmTone: "danger",
      confirmDisabled: true,
      extraNodes: el(
        "div",
        { className: "stack-sm" },
        el("label", { className: "check-row", for: "mv-c1" }, c1, el("span", { className: "check-text" }, t("transfer.move_check_1"))),
        el("label", { className: "check-row", for: "mv-c2" }, c2, el("span", { className: "check-text" }, t("transfer.move_check_2")))
      ),
      onConfirm: async function () {
        const res = await API.executeTransfer({
          mode: "move",
          source: appState.txSource,
          target: appState.txTarget,
          conversation_ids: selectedIds,
          include_subagents: appState.txIncludeSub,
          sync_projects: appState.txSyncProjects,
          sync_media_cas: appState.txSyncMedia,
          rewrite_uris: rewriteVal,
          confirm_move: true,
          confirm_move_twice: true,
        });
        if (res.job) mergeJobs([res.job]);
        UI.showToast(t("toast.job_started"), "info");
      },
    });
    function sync() {
      ctrl.confirmBtn.disabled = !(c1.checked && c2.checked);
    }
    c1.addEventListener("change", sync);
    c2.addEventListener("change", sync);
  }

  // ---------------- VIEW 3: Inspector ----------------

  async function loadInspectorDetails(computeSize) {
    if (!appState.inspectorProfileId) return;
    const seq = ++inspectorRequestSeq;
    appState.inspectorLoading = !computeSize;
    appState.inspectorSizeLoading = Boolean(computeSize);
    appState.inspectorError = "";
    if (!computeSize) appState.inspectorDetails = null;
    if (appState.view === "inspector") renderCurrentView();
    try {
      const res = await API.getProfileDetails(appState.inspectorProfileId, computeSize);
      if (seq !== inspectorRequestSeq) return;
      appState.inspectorDetails = res;
      if (computeSize) appState.inspectorSizeRequested = true;
    } catch (err) {
      if (seq !== inspectorRequestSeq) return;
      appState.inspectorError = err.message || t("app.error_generic");
    } finally {
      if (seq === inspectorRequestSeq) {
        appState.inspectorLoading = false;
        appState.inspectorSizeLoading = false;
        if (appState.view === "inspector") renderCurrentView();
      }
    }
  }

  function makePathKvRow(label, pathStr) {
    if (!pathStr) return null;
    return el(
      "div",
      { className: "kv-row" },
      el("span", { className: "kv-key" }, label),
      el(
        "span",
        { className: "kv-val kv-val-path" },
        el("span", { className: "path-pill" }, UI.bdiLtr(pathStr, false)),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-ghost btn-icon-sm",
            title: t("action.copy_path"),
            "aria-label": t("action.copy_path"),
            on: { click: function () { UI.copyText(pathStr); } },
          },
          UI.svgIcon("copy", "icon-sm")
        )
      )
    );
  }

  function makeKvRow(label, valNode) {
    return el("div", { className: "kv-row" }, el("span", { className: "kv-key" }, label), el("span", { className: "kv-val tabular" }, valNode));
  }

  function renderInspectorView(root) {
    const profiles = (appState.data && appState.data.profiles) || [];
    root.appendChild(
      el(
        "div",
        { className: "view-header" },
        el("div", null, el("h1", { className: "page-title" }, t("inspector.title")), el("p", { className: "page-subtitle" }, t("inspector.subtitle"))),
        profiles.length
          ? el(
              "div",
              { className: "field" },
              el("label", { for: "ins-profile", className: "field-label" }, t("inspector.select_profile")),
              buildProfileSelect("ins-profile", appState.inspectorProfileId, false, function (v) {
                appState.inspectorProfileId = v;
                appState.inspectorSizeRequested = false;
                loadInspectorDetails(false);
              })
            )
          : null
      )
    );

    const mi = (appState.data && appState.data.main_info) || {};
    const mainCard = el(
      "section",
      { className: "panel stack-md" },
      el("h2", { className: "panel-title" }, t("inspector.main_card_title")),
      el(
        "div",
        { className: "kv-list" },
        makeKvRow(t("inspector.db_status"), UI.pill(mi.has_db ? t("inspector.db_present") : t("inspector.db_missing"), mi.has_db ? "ok" : "warn")),
        makeKvRow(t("inspector.conversations"), I18N.formatNumber(mi.conversation_count || 0)),
        makeKvRow(t("inspector.ext_count_label"), I18N.formatNumber(mi.extensions_count || 0)),
        makeKvRow(t("inspector.ide_ext_count_label"), I18N.formatNumber(mi.ide_extensions_count || 0)),
        makeKvRow(t("inspector.unified_flag"), mi.has_unified_session_flag ? t("app.yes") : t("app.no")),
        makeKvRow(t("inspector.cred_scope"), mi.has_credential_scope ? t("app.yes") : t("app.no")),
        makePathKvRow(t("inspector.path_gemini"), mi.gemini_dir),
        makePathKvRow(t("inspector.path_roaming"), mi.roaming_dir),
        makePathKvRow(t("inspector.path_ext"), mi.extensions_dir),
        makePathKvRow(t("inspector.path_ide_ext"), mi.ide_extensions_dir)
      ),
      UI.disclosure(
        t("app.technical_details"),
        [
          el("div", { className: "field-label" }, t("inspector.cred_targets")),
          Array.isArray(mi.credential_targets) && mi.credential_targets.length
            ? el("ul", { className: "data-list" }, mi.credential_targets.map(function (c) { return el("li", { className: "data-row" }, UI.bdiLtr(c, true)); }))
            : el("p", { className: "caption" }, t("inspector.cred_none")),
        ],
        false
      )
    );

    if (!profiles.length) {
      root.appendChild(el("div", { className: "two-col-grid" }, mainCard, UI.emptyState("search", t("inspector.no_profiles_title"), t("inspector.no_profiles_desc"))));
      return;
    }

    const pCard = el("section", { className: "panel stack-md" });
    if (appState.inspectorError) {
      pCard.appendChild(UI.banner({ tone: "danger", icon: "alert", desc: appState.inspectorError }));
    } else if (appState.inspectorLoading || !appState.inspectorDetails) {
      pCard.appendChild(el("h2", { className: "panel-title" }, t("inspector.profile_card_title")));
      pCard.appendChild(el("p", { className: "caption" }, t("app.loading")));
    } else {
      const det = appState.inspectorDetails;
      const rec = det.record || {};
      const auth = det.auth || {};
      pCard.appendChild(
        el(
          "div",
          { className: "panel-header" },
          el("div", { className: "row-wrap" }, UI.profileAvatar(rec.color, rec.icon, true), el("h2", { className: "panel-title" }, rec.name || t("inspector.profile_card_title"))),
          UI.pill(det.running ? t("status.running") : t("status.stopped"), det.running ? "ok" : "", det.running ? "ok" : "")
        )
      );
      if (det.shortcut_renamed_externally) {
        pCard.appendChild(UI.banner({ tone: "warn", icon: "info", desc: t("inspector.shortcut_renamed_warn") }));
      }
      const envEntries = Object.entries(det.isolation_env || {});
      pCard.appendChild(
        el(
          "div",
          { className: "kv-list" },
          makeKvRow(t("inspector.db_status"), UI.pill(det.has_db ? t("inspector.db_present") : t("inspector.db_missing"), det.has_db ? "ok" : "warn")),
          makeKvRow(t("inspector.conversations"), I18N.formatNumber(det.conversation_count || 0)),
          makeKvRow(
            t("inspector.ext_count_label"),
            det.extensions_is_link
              ? t("inspector.ext_link_note")
              : I18N.formatNumber(Math.max(0, det.extensions_count || 0)) + " (" + t("inspector.ext_own_note") + ")"
          ),
          makeKvRow(
            t("inspector.ide_ext_count_label"),
            det.extensions_is_link && (det.ide_extensions_count === undefined || det.ide_extensions_count < 0)
              ? t("inspector.ext_link_note")
              : I18N.formatNumber(Math.max(0, det.ide_extensions_count || 0))
          ),
          makeKvRow(t("inspector.auth_state"), localizedAuthLabel(auth)),
          makeKvRow(t("inspector.token_files"), I18N.formatNumber((auth.token_files || []).length)),
          makeKvRow(t("inspector.keyring_markers"), I18N.formatNumber((auth.keyring_markers || []).length)),
          makeKvRow(t("inspector.pids"), det.running_pids && det.running_pids.length ? UI.bdiLtr(det.running_pids.join(", "), true) : "—"),
          makeKvRow(
            t("inspector.disk_size"),
            appState.inspectorSizeLoading
              ? el("span", { className: "caption" }, t("inspector.size_calculating"))
              : det.size_bytes >= 0
                ? UI.bdiLtr(det.size_text || I18N.formatBytes(det.size_bytes))
                : el("button", { type: "button", className: "btn btn-sm", on: { click: function () { loadInspectorDetails(true); } } }, t("action.calculate_size"))
          ),
          makePathKvRow(t("inspector.path_profile"), det.profile_dir),
          makePathKvRow(t("inspector.path_gemini"), det.gemini_dir),
          makePathKvRow(t("inspector.path_roaming"), det.roaming_dir),
          makePathKvRow(t("inspector.path_ext"), det.extensions_dir),
          makePathKvRow(t("inspector.path_ide_ext"), det.ide_extensions_dir)
        )
      );
      pCard.appendChild(
        UI.disclosure(
          t("app.technical_details"),
          [
            el("div", { className: "field-label" }, t("inspector.env_vars")),
            el("p", { className: "caption" }, t("inspector.env_vars_note")),
            envEntries.length
              ? el("div", { className: "kv-list" }, envEntries.map(function (kv) { return makeKvRow(UI.bdiLtr(kv[0], true), UI.bdiLtr(kv[1], true)); }))
              : el("p", { className: "caption" }, t("inspector.env_none")),
            el("div", { className: "field-label" }, t("inspector.shortcuts")),
            Array.isArray(det.shortcuts) && det.shortcuts.length
              ? el("ul", { className: "data-list" }, det.shortcuts.map(function (s) { return el("li", { className: "data-row" }, UI.bdiLtr(s.path || s.name || "", true)); }))
              : el("p", { className: "caption" }, t("inspector.shortcuts_none")),
          ],
          false
        )
      );
    }

    root.appendChild(el("div", { className: "two-col-grid" }, mainCard, pCard));
  }

  // ---------------- VIEW 4: Settings & Storage ----------------

  function renderSettingsView(root) {
    const d = appState.data;
    const s = Object.assign({}, d.settings || {});
    const blocked = isBusyForStorageSwitch();

    root.appendChild(
      el(
        "div",
        { className: "view-header" },
        el("div", null, el("h1", { className: "page-title" }, t("settings.title")), el("p", { className: "page-subtitle" }, t("settings.subtitle")))
      )
    );

    if (d.is_admin) {
      root.appendChild(UI.banner({ tone: "warn", icon: "alert", title: t("settings.admin_running_notice") }));
    }

    // General & Appearance (both theme and window_mode save immediately)
    let curWinMode = s.window_mode || "app";
    const winSel = el(
      "select",
      {
        id: "st-win",
        className: "select",
        on: {
          change: function () {
            const prev = curWinMode;
            const next = winSel.value;
            curWinMode = next;
            changeWindowMode(next, winSel, prev);
          },
        },
      },
      el("option", { value: "app", selected: curWinMode === "app" }, t("settings.window_mode_app")),
      el("option", { value: "tab", selected: curWinMode === "tab" }, t("settings.window_mode_tab"))
    );
    const themeSel = el(
      "select",
      { id: "st-theme", className: "select", on: { change: function () { changeTheme(themeSel.value); } } },
      el("option", { value: "dark", selected: (s.theme || "dark") === "dark" }, t("nav.theme_dark")),
      el("option", { value: "light", selected: s.theme === "light" }, t("nav.theme_light")),
      el("option", { value: "system", selected: s.theme === "system" }, t("nav.theme_system"))
    );
    const markSettingsDirty = function () {
      appState.settingsDirty = true;
    };
    const remSel = el(
      "select",
      { id: "st-rem", className: "select", on: { change: markSettingsDirty } },
      el("option", { value: "7", selected: Number(s.backup_reminder_days) === 7 }, t("settings.reminder_7")),
      el("option", { value: "14", selected: Number(s.backup_reminder_days) === 14 }, t("settings.reminder_14")),
      el("option", { value: "30", selected: Number(s.backup_reminder_days) === 30 }, t("settings.reminder_30")),
      el("option", { value: "0", selected: Number(s.backup_reminder_days) === 0 }, t("settings.reminder_off"))
    );
    const keepErrEl = el("div", { className: "field-error", role: "alert", hidden: true });
    const keepInput = el("input", {
      id: "st-keep",
      type: "number",
      className: "input tabular",
      min: "1",
      max: "100",
      step: "1",
      value: String(s.backup_keep_count || 7),
      on: {
        input: function () {
          markSettingsDirty();
          keepErrEl.hidden = true;
          keepErrEl.textContent = "";
        },
      },
    });
    const bkRootInput = el("input", {
      id: "st-bkroot",
      type: "text",
      className: "input mono",
      dir: "ltr",
      value: s.backup_root || "",
      placeholder: t("settings.backup_root_placeholder"),
      on: { input: markSettingsDirty },
    });
    const defIsoSel = el(
      "select",
      { id: "st-iso", className: "select", on: { change: markSettingsDirty } },
      el("option", { value: "strict", selected: (s.default_isolation_mode || "strict") === "strict" }, t("iso.standard")),
      el("option", { value: "ssh-only", selected: s.default_isolation_mode === "ssh-only" }, t("iso.ssh")),
      el("option", { value: "force-file-only", selected: s.default_isolation_mode === "force-file-only" }, t("iso.file"))
    );
    const defExtSel = el(
      "select",
      { id: "st-ext", className: "select", on: { change: markSettingsDirty } },
      el("option", { value: "full", selected: (s.default_profile_mode || "full") === "full" }, t("ext.separate")),
      el("option", { value: "shared-ext", selected: s.default_profile_mode === "shared-ext" }, t("ext.shared"))
    );
    const defTgtSel = el(
      "select",
      { id: "st-tgt", className: "select", on: { change: markSettingsDirty } },
      el("option", { value: "auto", selected: (s.default_target_mode || "auto") === "auto" }, t("target.auto")),
      el("option", { value: "app", selected: s.default_target_mode === "app" }, t("target.app")),
      el("option", { value: "ide", selected: s.default_target_mode === "ide" }, t("target.ide"))
    );
    const customExeInput = el("input", {
      id: "st-exe",
      type: "text",
      className: "input mono",
      dir: "ltr",
      value: s.custom_app_exe || "",
      placeholder: t("settings.custom_exe_placeholder"),
      on: { input: markSettingsDirty },
    });
    const deskChk = el("input", { type: "checkbox", id: "st-desk", checked: Boolean(s.create_desktop_shortcuts !== false), on: { change: markSettingsDirty } });
    const startChk = el("input", { type: "checkbox", id: "st-start", checked: Boolean(s.create_start_menu_shortcuts), on: { change: markSettingsDirty } });
    const clearSshChk = el("input", { type: "checkbox", id: "st-ssh", checked: Boolean(s.clear_ssh_in_terminal), on: { change: markSettingsDirty } });

    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("settings.section_general")),
        el(
          "div",
          { className: "form-grid-2" },
          el("div", { className: "field" }, el("label", { for: "st-theme", className: "field-label" }, t("nav.theme_label")), themeSel),
          el("div", { className: "field" }, el("label", { for: "st-win", className: "field-label" }, t("settings.window_mode")), winSel, el("span", { className: "field-hint" }, t("settings.window_mode_note")))
        )
      )
    );

    // Storage Location + Safe Switch Wizard
    const storageModeKey =
      s.storage_mode === "desktop"
        ? "settings.storage_mode_desktop"
        : s.storage_mode === "custom"
          ? "settings.storage_mode_custom"
          : "settings.storage_mode_portable";
    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el(
          "div",
          { className: "panel-header" },
          el("h2", { className: "panel-title" }, t("settings.section_storage")),
          UI.pill(t(storageModeKey), s.storage_mode === "portable" ? "ok" : "accent")
        ),
        makePathKvRow(t("storage.current_root"), d.storage_root),
        makePathKvRow(t("storage.backup_root"), d.backup_root),
        blocked
          ? UI.banner({
              tone: "warn",
              icon: "alert",
              desc: d.elevated_blocker
                ? t("doctor.elevated_warn")
                : d.updater_running
                  ? t("doctor.updater_warn")
                  : t("storage.switch_blocked"),
            })
          : null,
        el(
          "div",
          { className: "row-wrap" },
          el(
            "button",
            {
              type: "button",
              className: "btn btn-primary",
              disabled: blocked,
              on: { click: openStorageSwitchModal },
            },
            UI.svgIcon("hardDrive", "icon-sm"),
            t("action.switch_storage")
          )
        )
      )
    );

    // Backups & Defaults
    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("settings.section_backups")),
        el(
          "div",
          { className: "form-grid-2" },
          el("div", { className: "field" }, el("label", { for: "st-rem", className: "field-label" }, t("settings.reminder_label")), remSel),
          el("div", { className: "field" }, el("label", { for: "st-keep", className: "field-label" }, t("settings.keep_count")), keepInput, keepErrEl)
        ),
        el(
          "div",
          { className: "field" },
          el("label", { for: "st-bkroot", className: "field-label" }, t("settings.backup_root_label")),
          el(
            "div",
            { className: "input-row" },
            bkRootInput,
            el(
              "button",
              {
                type: "button",
                className: "btn",
                on: {
                  click: async function () {
                    try {
                      const res = await API.pickFolder(bkRootInput.value || d.backup_root || "", t("settings.backup_root_label"));
                      if (res && res.path) {
                        bkRootInput.value = res.path;
                        markSettingsDirty();
                      }
                    } catch (err) {
                      UI.showToast(err.message || t("app.error_generic"), "error");
                    }
                  },
                },
              },
              t("app.browse")
            )
          )
        ),
        el("hr", { className: "divider" }),
        el("h3", { className: "panel-title" }, t("settings.section_defaults")),
        el(
          "div",
          { className: "form-grid-2" },
          el("div", { className: "field" }, el("label", { for: "st-iso", className: "field-label" }, t("profiles.field_isolation")), defIsoSel),
          el("div", { className: "field" }, el("label", { for: "st-ext", className: "field-label" }, t("profiles.field_ext_mode")), defExtSel),
          el("div", { className: "field" }, el("label", { for: "st-tgt", className: "field-label" }, t("profiles.field_target")), defTgtSel),
          el("div", { className: "field" }, el("label", { for: "st-exe", className: "field-label" }, t("settings.custom_exe_label")), customExeInput)
        ),
        el("label", { className: "check-row", for: "st-desk" }, deskChk, el("span", { className: "check-text" }, t("settings.desktop_shortcuts"))),
        el("label", { className: "check-row", for: "st-start" }, startChk, el("span", { className: "check-text" }, t("settings.start_menu_shortcuts"))),
        el(
          "label",
          { className: "check-row", for: "st-ssh" },
          clearSshChk,
          el("span", { className: "check-text" }, el("span", null, t("settings.clear_ssh_label")), el("span", { className: "field-hint" }, t("settings.clear_ssh_hint")))
        ),
        el(
          "div",
          { className: "row-wrap" },
          (function () {
            const saveSettingsBtn = el(
              "button",
              {
                type: "button",
                className: "btn btn-primary",
                on: {
                  click: function () {
                    const rawKeep = keepInput.value.trim();
                    const keepNum = Number(rawKeep);
                    if (!rawKeep || !Number.isInteger(keepNum) || keepNum < 1 || keepNum > 100) {
                      keepErrEl.textContent = t("settings.keep_count_err");
                      keepErrEl.hidden = false;
                      keepInput.focus();
                      return;
                    }
                    keepErrEl.hidden = true;
                    keepErrEl.textContent = "";
                    withButtonBusy(saveSettingsBtn, async function () {
                      try {
                        await API.saveSettings({
                          backup_reminder_days: parseInt(remSel.value, 10) || 0,
                          backup_keep_count: keepNum,
                          backup_root: bkRootInput.value.trim(),
                          default_isolation_mode: defIsoSel.value,
                          default_profile_mode: defExtSel.value,
                          default_target_mode: defTgtSel.value,
                          custom_app_exe: customExeInput.value.trim(),
                          create_desktop_shortcuts: deskChk.checked,
                          create_start_menu_shortcuts: startChk.checked,
                          clear_ssh_in_terminal: clearSshChk.checked,
                        });
                        appState.settingsDirty = false;
                        UI.showToast(t("toast.settings_saved"), "ok");
                        refreshState(true);
                      } catch (err) {
                        UI.showToast(err.message || t("app.error_generic"), "error");
                      }
                    });
                  },
                },
              },
              t("app.save")
            );
            return saveSettingsBtn;
          })()
        )
      )
    );

    // Shortcuts & Legacy Import
    const impSkipChk = el("input", { type: "checkbox", id: "imp-skip", checked: true });
    const impScChk = el("input", { type: "checkbox", id: "imp-sc", checked: false });
    const repairAllBtn = el(
      "button",
      {
        type: "button",
        className: "btn",
        on: {
          click: function () {
            withButtonBusy(repairAllBtn, async function () {
              try {
                const res = await API.repairAllShortcuts();
                UI.showToast(
                  t("toast.shortcuts_repaired", {
                    repaired: I18N.formatNumber(res.repaired || 0),
                    created: I18N.formatNumber(res.created || 0),
                    unchanged: I18N.formatNumber(res.unchanged || 0),
                  }),
                  "ok"
                );
              } catch (err) {
                UI.showToast(err.message || t("app.error_generic"), "error");
              }
            });
          },
        },
      },
      UI.svgIcon("wrench", "icon-sm"),
      t("action.repair_shortcuts")
    );
    const importLegacyBtn = el(
      "button",
      {
        type: "button",
        className: "btn",
        on: {
          click: function () {
            withButtonBusy(importLegacyBtn, async function () {
              try {
                const res = await API.importLegacy({ skip_empty: impSkipChk.checked, create_shortcuts: impScChk.checked });
                UI.showToast(t("toast.legacy_imported", { count: I18N.formatNumber((res.imported || []).length) }), "ok");
                refreshState(true);
              } catch (err) {
                UI.showToast(err.message || t("app.error_generic"), "error");
              }
            });
          },
        },
      },
      UI.svgIcon("download", "icon-sm"),
      t("action.import_legacy")
    );
    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("settings.section_shortcuts")),
        el("p", { className: "caption" }, t("settings.repair_all_hint")),
        el("div", { className: "row-wrap" }, repairAllBtn),
        el("hr", { className: "divider" }),
        el("p", { className: "caption" }, t("settings.import_legacy_hint")),
        el("label", { className: "check-row", for: "imp-skip" }, impSkipChk, el("span", { className: "check-text" }, t("settings.import_skip_empty"))),
        el("label", { className: "check-row", for: "imp-sc" }, impScChk, el("span", { className: "check-text" }, t("settings.import_create_shortcuts"))),
        el("div", { className: "row-wrap" }, importLegacyBtn)
      )
    );

    // Unlinked & Leftover Folders
    root.appendChild(buildUnlinkedFoldersSection(d));

    // Optional discrete Admin Repair
    const adminRepairBtn = el(
      "button",
      {
        type: "button",
        className: "btn",
        on: {
          click: function () {
            UI.confirmSheet({
              title: t("settings.admin_confirm_title"),
              description: t("settings.admin_confirm_desc"),
              confirmLabel: t("settings.admin_confirm_btn"),
              onConfirm: async function () {
                await withButtonBusy(adminRepairBtn, async function () {
                  try {
                    await API.adminRepair();
                    UI.showToast(t("toast.admin_repair_ok"), "ok");
                  } catch (err) {
                    UI.showToast(err.message || t("app.error_generic"), "warn");
                  }
                });
              },
            });
          },
        },
      },
      UI.svgIcon("shield", "icon-sm"),
      t("action.admin_repair")
    );
    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("settings.admin_title")),
        el("p", { className: "text-secondary" }, t("settings.admin_desc")),
        el("div", { className: "row-wrap" }, adminRepairBtn)
      )
    );

    // Reset & Clear Cache (Progressive 3-Option Section)
    const jobsRunning = hasRunningJobs();
    const wizardBtn = el(
      "button",
      {
        type: "button",
        className: "btn",
        disabled: jobsRunning,
        on: {
          click: function () {
            withButtonBusy(wizardBtn, async function () {
              try {
                await API.resetApp({ mode: "onboarding" });
                appState.settingsDirty = false;
                UI.showToast(t("toast.reset_onboarding_ok"), "ok");
                await refreshState(true);
                openOnboardingModal();
              } catch (err) {
                UI.showToast(t("toast.reset_failed", { error: err.message || t("app.error_generic") }), "error");
              }
            });
          },
        },
      },
      UI.svgIcon("refresh", "icon-sm"),
      t("settings.reset_opt1_btn")
    );

    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("div", null, el("h2", { className: "panel-title" }, t("settings.section_reset")), el("p", { className: "panel-subtitle" }, t("settings.reset_desc"))),
        jobsRunning ? UI.banner({ tone: "warn", icon: "alert", desc: t("settings.reset_blocked_jobs") }) : null,
        el(
          "div",
          { className: "reset-option-row" },
          el(
            "div",
            { className: "reset-option-text" },
            el("div", { className: "choice-title" }, t("settings.reset_opt1_title")),
            el("div", { className: "choice-desc" }, t("settings.reset_opt1_desc"))
          ),
          wizardBtn
        ),
        el(
          "div",
          { className: "reset-option-row" },
          el(
            "div",
            { className: "reset-option-text" },
            el("div", { className: "choice-title" }, t("settings.reset_opt2_title")),
            el("div", { className: "choice-desc" }, t("settings.reset_opt2_desc"))
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-danger-soft",
              disabled: jobsRunning,
              on: { click: function () { openResetModal("settings_cache"); } },
            },
            UI.svgIcon("refresh", "icon-sm"),
            t("settings.reset_opt2_btn")
          )
        ),
        el(
          "div",
          { className: "danger-zone" },
          el(
            "div",
            { className: "reset-option-text" },
            el("div", { className: "choice-title" }, t("settings.reset_opt3_title")),
            el("div", { className: "choice-desc" }, t("settings.reset_opt3_desc"))
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-danger",
              disabled: jobsRunning,
              on: { click: function () { openResetModal("full_reset"); } },
            },
            UI.svgIcon("trash", "icon-sm"),
            t("settings.reset_opt3_btn")
          )
        )
      )
    );
  }

  function openDeleteUnlinkedModal(u) {
    UI.confirmSheet({
      title: t("settings.unlinked_delete_title"),
      description: renderRichTemplate(t("settings.unlinked_delete_desc"), {
        id: UI.bdiLtr(u.id, true),
      }),
      confirmLabel: t("settings.unlinked_delete_btn"),
      confirmTone: "danger",
      extraNodes: el(
        "div",
        { className: "stack-sm" },
        u.path ? makePathKvRow(t("profiles.delete_path_label"), u.path) : null,
        UI.banner({ tone: "danger", icon: "alert", desc: t("settings.unlinked_delete_warn") })
      ),
      onConfirm: async function () {
        const res = await API.deleteUnlinkedProfile({ id: u.id, confirmed: true });
        UI.showToast(
          t("toast.unlinked_deleted", {
            id: (res && res.id) || u.id,
            shortcuts: I18N.formatNumber((res && res.shortcuts_removed) || 0),
          }),
          "ok"
        );
        addLog("OK", "Unlinked", "deleted " + ((res && res.id) || u.id));
        refreshState(true);
      },
    });
  }

  function makeCompactPathCopyRow(pathStr) {
    if (!pathStr) return null;
    return el(
      "div",
      { className: "unlinked-path-row" },
      el("span", { className: "path-pill" }, UI.bdiLtr(pathStr, false)),
      el(
        "button",
        {
          type: "button",
          className: "btn btn-ghost btn-icon-sm",
          title: t("action.copy_path"),
          "aria-label": t("action.copy_path"),
          on: {
            click: function () {
              UI.copyText(pathStr);
            },
          },
        },
        UI.svgIcon("copy", "icon-sm")
      )
    );
  }

  function openHideLeftoverConfirmModal(totalCount) {
    UI.confirmSheet({
      title: t("settings.unlinked_hide_confirm_title"),
      description: t("settings.unlinked_hide_confirm_desc", {
        count: I18N.formatNumber(totalCount),
      }),
      confirmLabel: t("settings.unlinked_hide_confirm_btn"),
      confirmTone: "primary",
      onConfirm: async function () {
        await API.hideLeftoverButton(true);
        UI.showToast(t("toast.leftover_btn_hidden"), "ok");
        addLog("INFO", "Leftovers", "hid button in Profiles");
        await refreshState(true);
      },
    });
  }

  function attachUnlinkedHighlightClear(secEl) {
    if (!secEl || !appState.highlightUnlinked) return;
    function clearHighlight() {
      if (!appState.highlightUnlinked) return;
      appState.highlightUnlinked = false;
      secEl.classList.remove("section-highlighted");
      secEl.removeEventListener("pointerdown", clearHighlight);
      secEl.removeEventListener("click", clearHighlight);
      secEl.removeEventListener("focusin", clearHighlight);
    }
    secEl.addEventListener("pointerdown", clearHighlight);
    secEl.addEventListener("click", clearHighlight);
    secEl.addEventListener("focusin", clearHighlight);
  }

  function buildUnlinkedFoldersSection(d) {
    const unlinkedProfiles = Array.isArray(d.unlinked_profiles) ? d.unlinked_profiles : [];
    const legacy = d.legacy_profiles || {};
    const pendingLegacy = (legacy.candidates || []).filter(function (c) {
      return !c.already_imported && (c.has_db || c.has_roam);
    });
    const leftoverSummary = computeLeftoverSummary(d);
    const totalCount = unlinkedProfiles.length + pendingLegacy.length;
    const isHighlighted = Boolean(appState.highlightUnlinked);
    const secClass = isHighlighted ? "panel stack-md section-highlighted" : "panel stack-md";

    let visibilityBtn = null;
    if (totalCount > 0) {
      if (leftoverSummary.button_hidden) {
        const showBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            id: "btn-unlinked-show",
            on: {
              click: function () {
                withButtonBusy(showBtn, async function () {
                  try {
                    await API.showLeftoverButton();
                    UI.showToast(t("toast.leftover_btn_shown"), "ok");
                    addLog("INFO", "Leftovers", "shown button in Profiles");
                    await refreshState(true);
                  } catch (err) {
                    UI.showToast((err && err.message) || t("app.error_generic"), "error");
                  }
                });
              },
            },
          },
          UI.svgIcon("eye", "icon-sm"),
          t("settings.unlinked_show_btn")
        );
        visibilityBtn = showBtn;
      } else {
        visibilityBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-ghost btn-sm",
            id: "btn-unlinked-hide",
            on: {
              click: function () {
                openHideLeftoverConfirmModal(totalCount);
              },
            },
          },
          UI.svgIcon("eyeOff", "icon-sm"),
          t("settings.unlinked_hide_btn")
        );
      }
    }

    const headerEl = el(
      "div",
      { className: "panel-header" },
      el("h2", { className: "panel-title" }, t("settings.section_unlinked")),
      visibilityBtn
    );

    const children = [headerEl];

    if (!unlinkedProfiles.length && !pendingLegacy.length) {
      children.push(el("p", { className: "caption" }, t("settings.unlinked_empty")));
      const emptySec = el("section", { className: secClass, id: "section-unlinked" }, children);
      attachUnlinkedHighlightClear(emptySec);
      return emptySec;
    }

    if (leftoverSummary.button_hidden) {
      children.push(
        UI.banner({ tone: "info", icon: "eyeOff", desc: t("settings.unlinked_hidden_note") })
      );
    }

    if (unlinkedProfiles.length > 0) {
      children.push(el("p", { className: "caption" }, t("settings.unlinked_desc")));
      const ul = el("ul", { className: "data-list" });
      unlinkedProfiles.forEach(function (u) {
        const pills = [];
        if (u.has_db) pills.push(UI.pill(t("settings.unlinked_badge_db"), "ok"));
        if (u.has_roam) pills.push(UI.pill(t("settings.unlinked_badge_appdata")));
        if (!u.has_db && !u.has_roam) pills.push(UI.pill(t("settings.unlinked_badge_empty"), "warn"));
        if (u.mode === "shared-ext") pills.push(UI.pill(t("ext.shared")));
        else if (u.mode === "full") pills.push(UI.pill(t("ext.separate")));

        const relinkBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            on: {
              click: function () {
                withButtonBusy(relinkBtn, async function () {
                  try {
                    const res = await API.relinkUnlinkedProfile({ id: u.id, create_shortcuts: false });
                    const warnList = res && Array.isArray(res.warnings) ? res.warnings : [];
                    const name = (res && res.profile && res.profile.name) || u.name || u.id;
                    UI.showToast(
                      t("toast.unlinked_relinked", { name: name }),
                      warnList.length ? "warn" : "ok"
                    );
                    addLog(
                      warnList.length ? "WARN" : "OK",
                      "Relink",
                      warnList.length ? u.id + ": " + warnList.join(" · ") : u.id
                    );
                    refreshState(true);
                  } catch (err) {
                    UI.showToast((err && err.message) || t("app.error_generic"), "error");
                  }
                });
              },
            },
          },
          UI.svgIcon("refresh", "icon-sm"),
          t("settings.unlinked_relink_btn")
        );

        const deleteBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-danger-soft btn-sm",
            on: {
              click: function () {
                openDeleteUnlinkedModal(u);
              },
            },
          },
          UI.svgIcon("trash", "icon-sm"),
          t("action.delete")
        );

        ul.appendChild(
          el(
            "li",
            { className: "data-row" },
            el(
              "div",
              { className: "stack-sm unlinked-row-main" },
              el(
                "div",
                { className: "row-wrap" },
                UI.bdiLtr(u.id, true),
                u.name && u.name !== u.id ? el("span", { className: "caption" }, el("bdi", null, u.name)) : null,
                pills
              ),
              u.last_used
                ? el(
                    "div",
                    { className: "caption tabular" },
                    t("settings.unlinked_last_used", { date: I18N.formatDate(u.last_used) })
                  )
                : null,
              makeCompactPathCopyRow(u.path)
            ),
            el("div", { className: "row-wrap" }, relinkBtn, deleteBtn)
          )
        );
      });
      children.push(ul);
    }

    if (pendingLegacy.length > 0) {
      if (unlinkedProfiles.length > 0) {
        children.push(el("hr", { className: "divider" }));
      }
      const quickImportBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-sm",
          on: {
            click: function () {
              withButtonBusy(quickImportBtn, runQuickLegacyImport);
            },
          },
        },
        UI.svgIcon("download", "icon-sm"),
        t("action.import_legacy")
      );
      children.push(
        el(
          "div",
          { className: "row-between" },
          el(
            "div",
            { className: "stack-sm unlinked-row-main" },
            el("div", { className: "field-label" }, t("settings.unlinked_legacy_heading")),
            el("p", { className: "caption" }, t("settings.unlinked_legacy_hint"))
          ),
          quickImportBtn
        )
      );
      const legacyUl = el("ul", { className: "data-list" });
      pendingLegacy.forEach(function (c) {
        const pills = [];
        if (c.has_db) pills.push(UI.pill(t("settings.unlinked_badge_db"), "ok"));
        if (c.has_roam) pills.push(UI.pill(t("settings.unlinked_badge_appdata")));
        legacyUl.appendChild(
          el(
            "li",
            { className: "data-row" },
            el(
              "div",
              { className: "stack-sm unlinked-row-main" },
              el(
                "div",
                { className: "row-wrap" },
                el("strong", null, el("bdi", null, c.name || "")),
                pills
              ),
              makeCompactPathCopyRow(c.path)
            )
          )
        );
      });
      children.push(legacyUl);
    }

    const sec = el("section", { className: secClass, id: "section-unlinked" }, children);
    attachUnlinkedHighlightClear(sec);
    return sec;
  }

  function enterResetCompleteState(info) {
    if (appState.resetting) return;
    appState.resetting = true;
    API.suppressAuthErrors(true);
    API.disconnectEvents();
    clearAllTimers();

    document.querySelectorAll("dialog[open]").forEach(function (dlg) {
      try { dlg.close("app_reset"); } catch (_) { /* ignore */ }
    });

    const tray = document.getElementById("job-tray");
    if (tray) {
      tray.hidden = true;
      tray.textContent = "";
    }

    document.querySelectorAll("#side-nav button, #bottom-nav button, #btn-quit-sidebar, #btn-quit-header, #header-compat-pill, .lang-btn, #header-theme-btn").forEach(function (btn) {
      btn.disabled = true;
    });

    const winMode = (info && info.window_mode) || (appState.data && appState.data.window_mode) || "app";
    const main = document.getElementById("main-content");
    if (!main) return;
    main.textContent = "";

    const msgEl = el(
      "p",
      { className: "empty-desc" },
      renderRichTemplate(
        winMode === "tab" ? t("settings.reset_done_tab") : t("settings.reset_done_app"),
        { file: UI.bdiLtr("Run-Multi-Antigravity.bat", true) }
      )
    );
    const panel = el(
      "div",
      { className: "panel empty-state reset-complete-panel", role: "status", "aria-live": "polite" },
      el("span", { className: "empty-icon", "aria-hidden": "true" }, UI.svgIcon("check", "icon-lg")),
      el("h1", { className: "page-title" }, t("settings.reset_done_title")),
      msgEl
    );
    main.appendChild(panel);

    if (winMode !== "tab") {
      window.setTimeout(function () {
        try { window.close(); } catch (_) { /* ignore */ }
      }, 150);
      window.setTimeout(function () {
        msgEl.textContent = "";
        msgEl.appendChild(
          renderRichTemplate(t("settings.reset_done_app_fallback"), {
            file: UI.bdiLtr("Run-Multi-Antigravity.bat", true),
          })
        );
      }, 700);
    }
  }

  function openResetModal(mode) {
    const isFull = mode === "full_reset";
    const d = appState.data || {};
    const s = d.settings || {};
    const paths = d.app_paths || {};
    const winMode = d.window_mode === "tab" ? "tab" : "app";

    const pathRows = [];
    if (paths.settings_path) pathRows.push(makePathKvRow(t("settings.reset_path_settings"), paths.settings_path));
    if (paths.ui_profile_dir) pathRows.push(makePathKvRow(t("settings.reset_path_ui_profile"), paths.ui_profile_dir));
    if (isFull) {
      if (paths.server_log_dir) pathRows.push(makePathKvRow(t("settings.reset_path_server_logs"), paths.server_log_dir));
      if (paths.manager_log_dir) pathRows.push(makePathKvRow(t("settings.reset_path_manager_logs"), paths.manager_log_dir));
    }

    const safetyList = el(
      "ul",
      { className: "safety-list" },
      el("li", null, t("settings.reset_safe_profiles")),
      el("li", null, t("settings.reset_safe_backups")),
      el("li", null, t("settings.reset_safe_shortcuts")),
      el("li", null, t("settings.reset_safe_accounts")),
      el("li", null, t("settings.reset_safe_windows")),
      el("li", null, t("settings.reset_safe_browsers"))
    );

    const isNonPortable = Boolean(s.storage_mode && s.storage_mode !== "portable");
    const hasCustomBackup = Boolean(s.backup_root && String(s.backup_root).trim() !== "");
    const hasCustomPointers = isNonPortable || hasCustomBackup;
    const preserveChk = el("input", {
      type: "checkbox",
      id: "rst-preserve-ptrs",
      checked: hasCustomPointers,
    });
    const doubleChk = el("input", {
      type: "checkbox",
      id: "rst-confirm-twice",
      checked: false,
    });

    const extra = [
      pathRows.length
        ? el("div", { className: "stack-sm" }, el("div", { className: "field-label" }, t("settings.reset_paths_label")), el("div", { className: "kv-list" }, pathRows))
        : null,
      el("div", { className: "stack-sm" }, el("div", { className: "field-label" }, t("settings.reset_safe_title")), safetyList),
    ];

    if (hasCustomPointers) {
      const pointerParts = el("span", { className: "row-wrap" });
      if (isNonPortable && d.storage_root) pointerParts.appendChild(UI.bdiLtr(d.storage_root, true));
      if (hasCustomBackup) pointerParts.appendChild(UI.bdiLtr(String(s.backup_root).trim(), true));
      extra.push(
        UI.banner({
          tone: "warn",
          icon: "alert",
          desc: renderRichTemplate(t("settings.reset_pointers_warn"), { paths: pointerParts }),
        })
      );
      extra.push(
        el("label", { className: "check-row", for: "rst-preserve-ptrs" }, preserveChk, el("span", { className: "check-text" }, t("settings.reset_preserve_pointers")))
      );
    }

    if ((d.active_clients || 0) > 1) {
      extra.push(
        UI.banner({
          tone: "warn",
          icon: "alert",
          desc: t("settings.reset_multi_client_warn", { count: I18N.formatNumber(d.active_clients) }),
        })
      );
    }

    extra.push(
      UI.banner({
        tone: "info",
        icon: "info",
        desc: renderRichTemplate(
          winMode === "tab" ? t("settings.reset_close_tab") : t("settings.reset_close_app"),
          { file: UI.bdiLtr("Run-Multi-Antigravity.bat", true) }
        ),
      })
    );

    if (isFull) {
      extra.push(
        el("label", { className: "check-row", for: "rst-confirm-twice" }, doubleChk, el("span", { className: "check-text" }, t("settings.reset_confirm_twice")))
      );
    }

    const ctrl = UI.confirmSheet({
      title: isFull ? t("settings.reset_modal_title_full") : t("settings.reset_modal_title_settings"),
      description: t("settings.reset_modal_intro"),
      confirmLabel: isFull ? t("settings.reset_confirm_btn_full") : t("settings.reset_confirm_btn_settings"),
      confirmTone: "danger",
      confirmDisabled: isFull,
      extraNodes: el("div", { className: "stack-sm" }, extra),
      onConfirm: async function () {
        const payload = {
          mode: mode,
          confirmed: true,
        };
        if (isFull) payload.confirm_reset_twice = true;
        if (hasCustomPointers) payload.preserve_storage_pointers = Boolean(preserveChk.checked);
        const res = await API.resetApp(payload);
        enterResetCompleteState(res);
        return true;
      },
    });

    if (isFull) {
      doubleChk.addEventListener("change", function () {
        ctrl.confirmBtn.disabled = !doubleChk.checked;
      });
    }
  }

  function openStorageSwitchModal() {
    let strategy = "move";
    const pathInput = el("input", { id: "sw-path", type: "text", className: "input mono", dir: "ltr", value: "", placeholder: "D:\\Multi-Antigravity" });
    const errEl = el("div", { className: "field-error", role: "alert", hidden: true });
    const stratWrap = el("div", { className: "stack-sm" });
    const strategies = [
      { id: "move", title: t("storage.strategy_move"), desc: t("storage.strategy_move_desc") },
      { id: "copy", title: t("storage.strategy_copy"), desc: t("storage.strategy_copy_desc") },
      { id: "connect", title: t("storage.strategy_connect"), desc: t("storage.strategy_connect_desc") },
      { id: "fresh", title: t("storage.strategy_fresh"), desc: t("storage.strategy_fresh_desc") },
    ];
    function paintStrats() {
      stratWrap.textContent = "";
      strategies.forEach(function (st) {
        stratWrap.appendChild(
          el(
            "button",
            {
              type: "button",
              className: "choice-card",
              "aria-pressed": strategy === st.id ? "true" : "false",
              on: { click: function () { strategy = st.id; paintStrats(); } },
            },
            el("div", null, el("div", { className: "choice-title" }, st.title), el("div", { className: "choice-desc" }, st.desc))
          )
        );
      });
    }
    paintStrats();

    const recents = (appState.data && appState.data.settings && appState.data.settings.recent_roots) || [];
    let sheet = null;
    const goBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-primary",
        on: {
          click: async function () {
            errEl.hidden = true;
            errEl.textContent = "";
            const p = pathInput.value.trim();
            if (!p) {
              errEl.textContent = t("storage.path_required");
              errEl.hidden = false;
              return;
            }
            goBtn.disabled = true;
            try {
              await API.switchStorage(p, strategy);
              UI.showToast(t("toast.storage_switched", { path: p }), "ok");
              if (sheet) sheet.close("done");
              refreshState(true);
            } catch (err) {
              errEl.textContent = err.message || t("app.error_generic");
              errEl.hidden = false;
              goBtn.disabled = false;
            }
          },
        },
      },
      t("app.confirm")
    );
    sheet = UI.openSheet({
      title: t("storage.switch_title"),
      wide: true,
      body: [
        el("p", { className: "text-secondary" }, t("storage.switch_desc")),
        el(
          "div",
          { className: "field" },
          el("label", { for: "sw-path", className: "field-label" }, t("storage.new_folder")),
          el(
            "div",
            { className: "input-row" },
            pathInput,
            el(
              "button",
              {
                type: "button",
                className: "btn",
                on: {
                  click: async function () {
                    try {
                      const res = await API.pickFolder(appState.data.storage_root || "", t("storage.switch_title"));
                      if (res && res.path) pathInput.value = res.path;
                    } catch (err) {
                      UI.showToast(err.message || t("app.error_generic"), "error", { allowInModal: true });
                    }
                  },
                },
              },
              t("app.browse")
            )
          ),
          el("span", { className: "field-hint" }, t("storage.safety_note"))
        ),
        recents.length
          ? el(
              "div",
              { className: "field" },
              el("span", { className: "field-label" }, t("storage.recent_roots")),
              el(
                "div",
                { className: "row-wrap" },
                recents.slice(0, 4).map(function (r) {
                  return el("button", { type: "button", className: "btn btn-sm", on: { click: function () { pathInput.value = r; } } }, UI.bdiLtr(r, true));
                })
              )
            )
          : null,
        el("div", { className: "field" }, el("span", { className: "field-label" }, t("storage.strategy_label")), stratWrap),
        errEl,
      ],
      footer: [
        el("button", { type: "button", className: "btn", on: { click: function () { if (sheet) sheet.close("cancel"); } } }, t("action.cancel")),
        goBtn,
      ],
    });
  }

  // ---------------- VIEW 5: Doctor & Help ----------------

  async function loadDoctor(manual) {
    appState.doctorLoading = true;
    if (appState.view === "doctor") renderCurrentView();
    try {
      const res = await API.getDoctor();
      if (appState.resetting) return;
      appState.doctorData = res;
      addLog("OK", "Doctor", t("toast.doctor_done"));
      if (manual === true) {
        UI.showToast(t("toast.doctor_done"), "ok");
      }
    } catch (err) {
      if (!appState.resetting) UI.showToast(err.message || t("app.error_generic"), "error");
    } finally {
      appState.doctorLoading = false;
      if (!appState.resetting && appState.view === "doctor") renderCurrentView();
    }
  }

  function localizedCompatSummary(c) {
    const lang = I18N.getLanguage();
    if (lang === "ar") return c.summary_ar || c.summary_en || "";
    if (lang === "fr") return c.summary_fr || c.summary_en || "";
    return c.summary_en || "";
  }

  function localizedAuthNote(c) {
    const lang = I18N.getLanguage();
    if (lang === "ar") return c.auth_provider_note_ar || c.auth_provider_note_en || "";
    if (lang === "fr") return c.auth_provider_note_fr || c.auth_provider_note_en || "";
    return c.auth_provider_note_en || "";
  }

  function renderLogListOnly(ulOverride) {
    const ul = ulOverride || document.getElementById("doctor-log-list");
    if (!ul) return;
    ul.textContent = "";
    if (!appState.activityLog.length) {
      ul.appendChild(el("li", { className: "data-row caption" }, t("doctor.log_empty")));
      return;
    }
    appState.activityLog.slice(0, 60).forEach(function (entry) {
      const tone = entry.level === "OK" ? "ok" : entry.level === "WARN" ? "warn" : entry.level === "FAIL" ? "danger" : "accent";
      ul.appendChild(
        el(
          "li",
          { className: "data-row" },
          el(
            "div",
            { className: "row-wrap" },
            UI.pill(localizedLevel(entry.level), tone),
            el("strong", null, el("bdi", null, entry.area)),
            el("bdi", null, entry.message)
          ),
          el("span", { className: "caption tabular" }, I18N.formatDate(entry.ts))
        )
      );
    });
  }

  function renderDoctorView(root) {
    const d = appState.doctorData || appState.data || {};
    const c = d.compat || (appState.data && appState.data.compat) || {};
    const checks = (appState.doctorData && appState.doctorData.checks) || [];
    const installRows = installsToRows(d.installs || (appState.data && appState.data.installs));

    root.appendChild(
      el(
        "div",
        { className: "view-header" },
        el("div", null, el("h1", { className: "page-title" }, t("doctor.title")), el("p", { className: "page-subtitle" }, t("doctor.subtitle"))),
        el(
          "button",
          { type: "button", className: "btn btn-primary", disabled: appState.doctorLoading, on: { click: function () { loadDoctor(true); } } },
          UI.svgIcon("refresh", "icon-sm"),
          appState.doctorLoading ? t("doctor.loading") : t("doctor.run_again")
        )
      )
    );

    if (d.updater_running) {
      root.appendChild(UI.banner({ tone: "warn", icon: "alert", desc: t("doctor.updater_warn") }));
    }
    if (d.elevated_blocker) {
      root.appendChild(UI.banner({ tone: "warn", icon: "shield", desc: t("doctor.elevated_warn") }));
    }

    const compatInfo = compatVisualInfo();
    const markers = c.markers || {};
    const coreSet = new Set(["shouldBypassKeyring", "SSH_CONNECTION"]);
    const markerRows = Object.keys(markers).map(function (mk) {
      const found = Boolean(markers[mk]);
      return el(
        "li",
        { className: "data-row" },
        el("div", { className: "row-wrap" }, UI.bdiLtr(mk, true), UI.pill(coreSet.has(mk) ? t("doctor.marker_core") : t("doctor.marker_secondary"))),
        UI.pill(found ? t("doctor.marker_found") : t("doctor.marker_missing"), found ? "ok" : coreSet.has(mk) ? "danger" : "warn")
      );
    });

    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("div", { className: "panel-header" }, el("h2", { className: "panel-title" }, t("doctor.compat_title")), UI.pill(compatInfo.full, compatInfo.tone, compatInfo.dot)),
        el("p", { className: "text-secondary" }, localizedCompatSummary(c)),
        el(
          "div",
          { className: "kv-list" },
          makeKvRow(t("doctor.compat_version"), UI.bdiLtr(c.version || t("compat.missing"), true)),
          makeKvRow(t("doctor.compat_verified"), UI.bdiLtr(verifiedAgVersion(), true)),
          makeKvRow(t("doctor.compat_source"), localizedCompatSource(c.version_source)),
          c.exe ? makePathKvRow(t("doctor.compat_exe"), c.exe) : makeKvRow(t("doctor.compat_exe"), "—"),
          makeKvRow(
            t("doctor.compat_ls_label"),
            el(
              "span",
              { className: "row-wrap" },
              UI.pill(c.ls_exists ? t("doctor.compat_ls_ok") : t("doctor.compat_ls_missing"), c.ls_exists ? "ok" : "danger"),
              c.ls_cached ? UI.pill(t("doctor.compat_ls_cached")) : null
            )
          )
        ),
        markerRows.length ? el("div", null, el("h3", { className: "section-heading" }, t("doctor.markers_title")), el("ul", { className: "data-list" }, markerRows)) : null,
        localizedAuthNote(c) ? UI.banner({ tone: "info", icon: "info", title: t("doctor.auth_note_title"), desc: localizedAuthNote(c) }) : null
      )
    );

    // Audit checks
    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("doctor.checks_title")),
        appState.doctorLoading && !checks.length
          ? el("p", { className: "caption" }, t("doctor.loading"))
          : checks.length
            ? el(
                "ul",
                { className: "data-list" },
                checks.map(function (ch) {
                  const tone = ch.level === "OK" ? "ok" : ch.level === "WARN" ? "warn" : ch.level === "INFO" ? "accent" : "danger";
                  return el(
                    "li",
                    { className: "data-row" },
                    el(
                      "div",
                      { className: "row-wrap" },
                      UI.pill(localizedLevel(ch.level), tone),
                      el("strong", null, el("bdi", null, ch.area)),
                      el("bdi", null, ch.message)
                    )
                  );
                })
              )
            : el("p", { className: "caption" }, t("doctor.checks_empty"))
      )
    );

    // Installs
    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("doctor.installs_title")),
        installRows.length
          ? el(
              "ul",
              { className: "data-list" },
              installRows.map(function (ins) {
                return el(
                  "li",
                  { className: "data-row" },
                  el(
                    "div",
                    { className: "stack-sm" },
                    el("strong", null, ins.name),
                    el(
                      "div",
                      { className: "row-wrap" },
                      el("span", { className: "path-pill" }, UI.bdiLtr(ins.path, false)),
                      ins.path
                        ? el(
                            "button",
                            {
                              type: "button",
                              className: "btn btn-ghost btn-icon-sm",
                              title: t("action.copy_path"),
                              "aria-label": t("action.copy_path"),
                              on: { click: function () { UI.copyText(ins.path); } },
                            },
                            UI.svgIcon("copy", "icon-sm")
                          )
                        : null
                    )
                  ),
                  ins.version ? UI.pill(UI.bdiLtr(ins.version), "accent") : null
                );
              })
            )
          : el("p", { className: "caption" }, t("doctor.installs_empty"))
      )
    );

    // Live Activity Log (client-side SSE + jobs, zero /api/logs call)
    const logListEl = el("ul", { className: "data-list", id: "doctor-log-list" });
    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el(
          "div",
          { className: "panel-header" },
          el("div", null, el("h2", { className: "panel-title" }, t("doctor.log_title")), el("p", { className: "caption" }, t("doctor.log_session_note"))),
          el("button", { type: "button", className: "btn btn-ghost btn-sm", on: { click: function () { appState.activityLog = []; renderLogListOnly(logListEl); } } }, t("doctor.log_clear"))
        ),
        logListEl
      )
    );
    renderLogListOnly(logListEl);

    // Quick Help + Full Guide + License
    root.appendChild(
      el(
        "section",
        { className: "panel stack-md" },
        el("h2", { className: "panel-title" }, t("doctor.help_title")),
        UI.disclosure(t("doctor.help_1_q"), [el("p", { className: "text-secondary" }, t("doctor.help_1_a"))], false),
        UI.disclosure(t("doctor.help_2_q"), [el("p", { className: "text-secondary" }, t("doctor.help_2_a"))], false),
        UI.disclosure(t("doctor.help_3_q"), [el("p", { className: "text-secondary" }, t("doctor.help_3_a"))], false),
        UI.disclosure(t("doctor.help_4_q"), [el("p", { className: "text-secondary" }, t("doctor.help_4_a"))], false),
        el("hr", { className: "divider" }),
        el(
          "div",
          { className: "row-between" },
          el("div", null, el("strong", null, t("doctor.guide_title")), el("p", { className: "caption" }, t("doctor.guide_desc"))),
          el(
            "div",
            { className: "row-wrap" },
            el(
              "a",
              { href: "/guide.html?lang=" + encodeURIComponent(I18N.getLanguage()), target: "_blank", rel: "noopener noreferrer", className: "btn btn-primary" },
              UI.svgIcon("book", "icon-sm"),
              t("action.open_guide")
            ),
            el(
              "button",
              { type: "button", className: "btn", on: { click: openLicenseModal } },
              t("action.license")
            )
          )
        )
      )
    );
  }

  // ---------------- Modals: License, Quit, Onboarding ----------------

  async function openLicenseModal() {
    const body = el("div", { className: "stack-md" }, el("p", { className: "caption" }, t("license.loading")));
    const sheet = UI.openSheet({
      title: t("license.title"),
      wide: true,
      closedBy: "any",
      body: body,
      footer: [el("button", { type: "button", className: "btn btn-primary", on: { click: function () { sheet.close(); } } }, t("app.close"))],
    });
    try {
      const lic = await API.getLicense();
      body.textContent = "";
      body.appendChild(el("p", { className: "text-secondary" }, t("license.source_available")));
      body.appendChild(
        UI.banner({
          tone: "info",
          icon: "info",
          title: t("license.required_notice"),
          desc: lic.required_notice || "",
        })
      );
      body.appendChild(
        el(
          "div",
          { className: "row-wrap" },
          el("a", { href: lic.license_url || "https://polyformproject.org/licenses/noncommercial/1.0.0", target: "_blank", rel: "noopener noreferrer", className: "btn btn-sm" }, UI.svgIcon("external", "icon-sm"), t("license.official_link")),
          el("a", { href: lic.repo_url || "https://github.com/Sizar-Dev/multi-antigravity", target: "_blank", rel: "noopener noreferrer", className: "btn btn-sm" }, UI.svgIcon("external", "icon-sm"), t("footer.repo"))
        )
      );
      if (lic.license_text) {
        body.appendChild(el("pre", { className: "pre-box" }, lic.license_text));
      }
    } catch (err) {
      body.textContent = "";
      body.appendChild(UI.banner({ tone: "danger", icon: "alert", desc: t("license.error", { error: err.message || String(err) }) }));
    }
  }

  function openOnboardingModal() {
    let step = 1;
    const origStorageMode = (appState.data && appState.data.settings && appState.data.settings.storage_mode) || "portable";
    const origCustomPath = (appState.data && appState.data.settings && appState.data.settings.custom_storage_root) || "";
    let storageMode = origStorageMode;
    let customPath = origCustomPath;
    const body = el("div", { className: "stack-md" });
    const errEl = el("div", { className: "field-error", role: "alert", hidden: true });
    const footer = el("div", { className: "row-between onboarding-footer" });
    let sheet = null;

    async function finishOnboarding(nextAction) {
      errEl.hidden = true;
      errEl.textContent = "";
      try {
        const updates = { onboarding_done: true };
        const cleanCustom = customPath.trim();
        const storageChanged =
          storageMode !== origStorageMode ||
          (storageMode === "custom" && cleanCustom !== origCustomPath.trim());
        if (nextAction !== "skip" && storageChanged && (storageMode !== "custom" || cleanCustom)) {
          updates.storage_mode = storageMode;
          if (storageMode === "custom") updates.custom_storage_root = cleanCustom;
        }
        await API.saveSettings(updates);
        if (appState.data && appState.data.settings) {
          appState.data.settings.onboarding_done = true;
        }
      } catch (err) {
        errEl.textContent = (err && err.message) ? err.message : t("app.error_generic");
        errEl.hidden = false;
        return;
      }
      if (sheet) sheet.close("done");
      await refreshState(true);
      if (nextAction === "create") openProfileFormModal(null);
      else if (nextAction === "import") await runQuickLegacyImport();
    }

    function renderStep() {
      body.textContent = "";
      footer.textContent = "";
      errEl.hidden = true;
      errEl.textContent = "";
      if (sheet && sheet.setTitle) sheet.setTitle(t("onboarding.title"));
      body.appendChild(
        el(
          "div",
          { className: "step-indicator" },
          el("span", { className: "step-pill", dataset: { active: step === 1, done: step > 1 } }, t("onboarding.step_1")),
          el("span", { className: "step-pill", dataset: { active: step === 2, done: step > 2 } }, t("onboarding.step_2")),
          el("span", { className: "step-pill", dataset: { active: step === 3, done: false } }, t("onboarding.step_3"))
        )
      );

      if (step === 1) {
        body.appendChild(el("p", { className: "text-secondary" }, t("onboarding.subtitle")));
        body.appendChild(el("div", { className: "field-label" }, t("onboarding.lang_hint")));
        const langGrid = el("div", { className: "three-col-grid" });
        [
          { code: "en", label: "English", dir: "ltr" },
          { code: "fr", label: "Français", dir: "ltr" },
          { code: "ar", label: "العربية", dir: "rtl" },
        ].forEach(function (l) {
          langGrid.appendChild(
            el(
              "button",
              {
                type: "button",
                className: "choice-card onboarding-lang-card",
                lang: l.code,
                dir: l.dir,
                "aria-pressed": I18N.getLanguage() === l.code ? "true" : "false",
                on: {
                  click: async function () {
                    await changeLanguage(l.code, true);
                    renderStep();
                  },
                },
              },
              el("span", { className: "choice-title" }, l.label)
            )
          );
        });
        body.appendChild(langGrid);

        body.appendChild(el("div", { className: "field-label" }, t("onboarding.theme_hint")));
        const curTheme = (appState.data && appState.data.settings && appState.data.settings.theme) || "dark";
        const themeGrid = el("div", { className: "three-col-grid" });
        [
          { id: "dark", label: t("nav.theme_dark"), icon: "moon" },
          { id: "light", label: t("nav.theme_light"), icon: "sun" },
          { id: "system", label: t("nav.theme_system"), icon: "monitor" },
        ].forEach(function (th) {
          themeGrid.appendChild(
            el(
              "button",
              {
                type: "button",
                className: "choice-card",
                "aria-pressed": curTheme === th.id ? "true" : "false",
                on: {
                  click: async function () {
                    await changeTheme(th.id);
                    renderStep();
                  },
                },
              },
              UI.svgIcon(th.icon, "icon-sm"),
              el("span", { className: "choice-title" }, th.label)
            )
          );
        });
        body.appendChild(themeGrid);
      } else if (step === 2) {
        body.appendChild(el("h2", { className: "panel-title" }, t("onboarding.storage_title")));
        body.appendChild(el("p", { className: "text-secondary" }, t("onboarding.storage_hint")));
        const grid = el("div", { className: "three-col-grid" });
        [
          { id: "portable", title: t("storage.beside"), desc: t("storage.beside_desc"), icon: "folder" },
          { id: "desktop", title: t("storage.desktop"), desc: t("storage.desktop_desc"), icon: "monitor" },
          { id: "custom", title: t("storage.custom"), desc: t("storage.custom_desc"), icon: "hardDrive" },
        ].forEach(function (opt) {
          grid.appendChild(
            el(
              "button",
              {
                type: "button",
                className: "choice-card",
                "aria-pressed": storageMode === opt.id ? "true" : "false",
                on: { click: function () { storageMode = opt.id; renderStep(); } },
              },
              UI.svgIcon(opt.icon, "icon"),
              el("div", null, el("div", { className: "choice-title" }, opt.title), el("div", { className: "choice-desc" }, opt.desc))
            )
          );
        });
        body.appendChild(grid);
        if (storageMode === "desktop") {
          body.appendChild(UI.banner({ tone: "info", icon: "info", desc: t("storage.desktop_note") }));
        }
        if (storageMode === "custom") {
          const inp = el("input", {
            type: "text",
            className: "input mono",
            dir: "ltr",
            value: customPath,
            placeholder: "D:\\Multi-Antigravity",
            on: {
              input: function () {
                customPath = inp.value;
                errEl.hidden = true;
                errEl.textContent = "";
              },
            },
          });
          body.appendChild(
            el(
              "div",
              { className: "input-row" },
              inp,
              el(
                "button",
                {
                  type: "button",
                  className: "btn",
                  on: {
                    click: async function () {
                      try {
                        const res = await API.pickFolder(customPath, t("storage.custom"));
                        if (res && res.path) {
                          customPath = res.path;
                          inp.value = res.path;
                        }
                      } catch (err) {
                        UI.showToast(err.message || t("app.error_generic"), "error", { allowInModal: true });
                      }
                    },
                  },
                },
                t("app.browse")
              )
            )
          );
        }
        body.appendChild(el("p", { className: "caption" }, t("storage.safety_note")));
      } else {
        const legacy = (appState.data && appState.data.legacy_profiles) || {};
        const pendingLegacy = (legacy.candidates || []).filter(function (c) {
          return !c.already_imported && (c.has_db || c.has_roam);
        });
        body.appendChild(el("h2", { className: "panel-title" }, t("onboarding.ready_title")));
        body.appendChild(el("p", { className: "text-secondary" }, t("onboarding.ready_hint")));
        if (legacy.exists && pendingLegacy.length > 0) {
          body.appendChild(
            UI.banner({
              tone: "info",
              icon: "download",
              title: t("onboarding.legacy_title"),
              desc: renderRichTemplate(t("onboarding.legacy_desc"), {
                count: I18N.formatNumber(pendingLegacy.length),
                path: UI.bdiLtr(legacy.root || "", true),
              }),
              actions: [
                el("button", { type: "button", className: "btn btn-primary btn-sm", on: { click: function () { finishOnboarding("import"); } } }, t("onboarding.legacy_btn")),
              ],
            })
          );
        }
        body.appendChild(
          el(
            "div",
            { className: "row-wrap" },
            el("button", { type: "button", className: "btn btn-primary", on: { click: function () { finishOnboarding("create"); } } }, UI.svgIcon("plus", "icon-sm"), t("action.create_first")),
            el("button", { type: "button", className: "btn", on: { click: function () { finishOnboarding("dashboard"); } } }, t("action.go_dashboard"))
          )
        );
      }

      footer.appendChild(
        el("button", { type: "button", className: "btn btn-ghost", on: { click: function () { finishOnboarding("skip"); } } }, t("app.skip"))
      );
      const navBtns = el("div", { className: "row-wrap" });
      if (step > 1) {
        navBtns.appendChild(el("button", { type: "button", className: "btn", on: { click: function () { step -= 1; renderStep(); } } }, t("app.back")));
      }
      if (step < 3) {
        navBtns.appendChild(
          el(
            "button",
            {
              type: "button",
              className: "btn btn-primary",
              on: {
                click: function () {
                  if (step === 2 && storageMode === "custom" && !customPath.trim()) {
                    errEl.textContent = t("storage.path_required");
                    errEl.hidden = false;
                    return;
                  }
                  step += 1;
                  renderStep();
                },
              },
            },
            t("app.next")
          )
        );
      }
      footer.appendChild(navBtns);
    }

    sheet = UI.openSheet({
      title: t("onboarding.title"),
      wide: true,
      body: [body, errEl],
      footer: [footer],
    });
    renderStep();
  }

  async function performShutdown() {
    if (appState.resetting) return;
    try {
      await API.shutdown();
    } catch (_) {
      /* server may stop immediately */
    }
    API.disconnectEvents();
    clearAllTimers();
    UI.showToast(t("toast.shutting_down"), "info", { persistent: true });
    window.setTimeout(function () {
      try { window.close(); } catch (_) { /* ignore */ }
    }, 300);
  }

  function handleQuit() {
    if (appState.resetting) return;
    const jobsBusy = hasRunningJobs();
    const profsBusy = hasRunningProfiles();
    if (jobsBusy || profsBusy) {
      const descKey =
        jobsBusy && profsBusy
          ? "quit.confirm_desc_both"
          : jobsBusy
            ? "quit.confirm_desc_jobs"
            : "quit.confirm_desc_profiles";
      UI.confirmSheet({
        title: t("quit.confirm_title"),
        description: t(descKey),
        confirmLabel: t("quit.confirm_btn"),
        confirmTone: jobsBusy ? "danger" : "primary",
        onConfirm: async function () {
          await performShutdown();
        },
      });
      return;
    }
    performShutdown();
  }

  // ---------------- Global Event Wiring & Boot ----------------

  function bindStaticControls() {
    if (staticControlsBound) return;
    staticControlsBound = true;

    document.querySelectorAll(".lang-btn[data-lang]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const lang = btn.getAttribute("data-lang");
        if (lang) changeLanguage(lang, true);
      });
    });

    const themeBtn = document.getElementById("header-theme-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        const cur = (appState.data && appState.data.settings && appState.data.settings.theme) || "dark";
        const next = cur === "dark" ? "light" : cur === "light" ? "system" : "dark";
        changeTheme(next);
      });
    }

    const compatBtn = document.getElementById("header-compat-pill");
    if (compatBtn) {
      compatBtn.addEventListener("click", function () {
        switchView("doctor");
      });
    }

    const quitBtn = document.getElementById("btn-quit-sidebar");
    if (quitBtn) quitBtn.addEventListener("click", handleQuit);
    const quitHeaderBtn = document.getElementById("btn-quit-header");
    if (quitHeaderBtn) quitHeaderBtn.addEventListener("click", handleQuit);

    const licBtn = document.getElementById("footer-license-btn");
    if (licBtn) licBtn.addEventListener("click", openLicenseModal);

    if (window.matchMedia) {
      const mq = window.matchMedia("(prefers-color-scheme: light)");
      mq.addEventListener("change", function () {
        updateThemeButton();
      });
    }
  }

  function showAuthError(err) {
    if (appState.resetting) return;
    const main = document.getElementById("main-content");
    if (!main) return;
    main.textContent = "";
    main.appendChild(
      UI.emptyState(
        "lock",
        t("auth.title"),
        renderRichTemplate(err && err.status === 401 ? t("auth.expired") : t("auth.desc"), {
          file: UI.bdiLtr("Run-Multi-Antigravity.bat", true),
        })
      )
    );
  }

  async function boot() {
    await I18N.init("en");
    bindStaticControls();
    updateThemeButton();
    API.setAuthErrorHandler(function (err) {
      if (appState.resetting) return;
      API.disconnectEvents();
      clearAllTimers();
      document.querySelectorAll("dialog[open]").forEach(function (dlg) {
        try { dlg.close("auth_error"); } catch (_) { /* ignore */ }
      });
      showAuthError(err);
    });
    try {
      await API.bootstrapAuth();
      const state = await API.getState();
      appState.data = state;
      const settings = state.settings || {};
      await I18N.setLanguage(settings.language || "en", true);
      UI.applyTheme(settings.theme || "dark");
      updateThemeButton();
      if (Array.isArray(state.jobs)) mergeJobs(state.jobs);
      ensureTransferDefaults();
      ensureInspectorDefault();
      renderChrome();
      renderCurrentView();
      startSseAndPolling();
      if (!settings.onboarding_done) {
        openOnboardingModal();
      }
    } catch (err) {
      if (err && (err.status === 401 || err.status === 403)) {
        showAuthError(err);
      } else {
        const main = document.getElementById("main-content");
        if (main) {
          main.textContent = "";
          main.appendChild(
            UI.emptyState(
              "alert",
              t("app.error_generic"),
              t("app.error_load", { error: err && err.message ? err.message : String(err) }),
              el("button", { type: "button", className: "btn btn-primary", on: { click: boot } }, t("app.retry"))
            )
          );
        }
      }
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
