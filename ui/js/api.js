/* Multi-Antigravity — Authenticated Local API Client & SSE Stream
 * Security contract:
 *  - Parses #boot=<code> once, immediately strips it with history.replaceState(null, "", "/").
 *  - Exchanges boot code via POST /api/auth/exchange (HttpOnly cookie + CSRF token).
 *  - On reload (F5) when #boot= is absent, calls POST /api/auth/refresh (cookie-gated).
 *  - Keeps csrf_token strictly inside closure memory (NEVER localStorage / sessionStorage).
 *  - EventSource('/api/events') relies solely on HttpOnly cookie (zero URL tokens).
 */
(function () {
  "use strict";

  let csrfToken = null;
  let eventSource = null;
  let reconnectTimer = null;
  let stopped = false;
  let authErrorHandler = null;
  let authErrorFired = false;
  let authErrorsSuppressed = false;

  class ApiError extends Error {
    constructor(status, code, message, data) {
      super(message || code || "API error");
      this.name = "ApiError";
      this.ok = false;
      this.status = status;
      this.code = code || "error";
      this.error = this.message;
      this.data = data || null;
    }
  }

  function extractBootCode() {
    const hash = window.location.hash || "";
    const match = hash.match(/boot=([^&]+)/);
    if (match && match[1]) {
      try {
        return decodeURIComponent(match[1]);
      } catch (_) {
        return match[1];
      }
    }
    return "";
  }

  async function rawPostJson(path, payload, sendCsrf) {
    const headers = { "Content-Type": "application/json" };
    if (sendCsrf && csrfToken) {
      headers["X-MA-Token"] = csrfToken;
    }
    const resp = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: JSON.stringify(payload || {}),
      cache: "no-store",
    });
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = null;
    }
    if (!resp.ok || (data && data.ok === false)) {
      throw new ApiError(
        resp.status,
        data && data.code ? data.code : "http_" + resp.status,
        data && data.error ? data.error : resp.statusText || "Request failed",
        data
      );
    }
    return data || { ok: true };
  }

  async function bootstrapAuth() {
    const boot = extractBootCode();
    if (boot) {
      try {
        window.history.replaceState(null, "", "/");
      } catch (_) {
        /* ignore */
      }
      const res = await rawPostJson("/api/auth/exchange", { boot: boot }, false);
      if (res && res.csrf_token) {
        csrfToken = String(res.csrf_token);
        return true;
      }
      throw new ApiError(401, "invalid_boot_code", "Missing CSRF token in exchange response");
    }

    const res = await rawPostJson("/api/auth/refresh", {}, false);
    if (res && res.csrf_token) {
      csrfToken = String(res.csrf_token);
      return true;
    }
    throw new ApiError(401, "auth_required", "Could not refresh session");
  }

  async function request(path, options) {
    const opts = options || {};
    const method = (opts.method || "GET").toUpperCase();
    const headers = {};
    if (csrfToken) {
      headers["X-MA-Token"] = csrfToken;
    }
    let body;
    if (method !== "GET" && method !== "HEAD" && opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(opts.body);
    } else if (method !== "GET" && method !== "HEAD") {
      headers["Content-Type"] = "application/json";
      body = "{}";
    }
    const resp = await fetch(path, {
      method: method,
      credentials: "same-origin",
      headers: headers,
      body: body,
      cache: "no-store",
    });
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = null;
    }
    if (!resp.ok || (data && data.ok === false)) {
      const apiErr = new ApiError(
        resp.status,
        data && data.code ? data.code : "http_" + resp.status,
        data && data.error ? data.error : resp.statusText || "Request failed",
        data
      );
      if (resp.status === 401 && !authErrorsSuppressed && typeof authErrorHandler === "function" && !authErrorFired) {
        authErrorFired = true;
        authErrorHandler(apiErr);
      }
      throw apiErr;
    }
    return data || { ok: true };
  }

  function disconnectEvents() {
    stopped = true;
    if (reconnectTimer) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (eventSource) {
      try {
        eventSource.close();
      } catch (_) {
        /* ignore */
      }
      eventSource = null;
    }
  }

  function connectEvents(handlers) {
    const cb = handlers || {};
    stopped = false;
    let backoffMs = 1500;

    function open() {
      if (stopped) return;
      if (eventSource) {
        try {
          eventSource.close();
        } catch (_) {
          /* ignore */
        }
      }
      const es = new EventSource("/api/events", { withCredentials: true });
      eventSource = es;

      es.addEventListener("open", function () {
        backoffMs = 1500;
        if (cb.onConnectionChange) cb.onConnectionChange(true);
      });

      ["status", "heartbeat", "job_progress", "job_done", "profiles_changed", "app_reset"].forEach(function (evName) {
        es.addEventListener(evName, function (ev) {
          let payload = null;
          try {
            payload = JSON.parse(ev.data || "{}");
          } catch (_) {
            payload = {};
          }
          if (cb.onEvent) cb.onEvent(evName, payload);
        });
      });

      es.addEventListener("error", function () {
        if (cb.onConnectionChange) cb.onConnectionChange(false);
        try {
          es.close();
        } catch (_) {
          /* ignore */
        }
        eventSource = null;
        if (!stopped) {
          reconnectTimer = window.setTimeout(open, backoffMs);
          backoffMs = Math.min(backoffMs * 1.5, 10000);
        }
      });
    }

    open();
  }

  function encodeQuery(params) {
    const sp = new URLSearchParams();
    Object.keys(params || {}).forEach(function (k) {
      const v = params[k];
      if (v !== undefined && v !== null && v !== "") {
        sp.set(k, String(v));
      }
    });
    const qs = sp.toString();
    return qs ? "?" + qs : "";
  }

  window.MA_API = {
    ApiError: ApiError,
    bootstrapAuth: bootstrapAuth,
    setAuthErrorHandler: function (fn) {
      authErrorHandler = typeof fn === "function" ? fn : null;
      authErrorFired = false;
    },
    suppressAuthErrors: function (flag) {
      authErrorsSuppressed = Boolean(flag);
    },
    hasToken: function () {
      return Boolean(csrfToken);
    },
    connectEvents: connectEvents,
    disconnectEvents: disconnectEvents,

    // Core & Settings
    getState: function () {
      return request("/api/state");
    },
    saveSettings: function (updates) {
      return request("/api/settings", { method: "POST", body: updates });
    },
    switchStorage: function (newRoot, strategy) {
      return request("/api/storage/switch", {
        method: "POST",
        body: { new_root: newRoot, strategy: strategy },
      });
    },
    resetApp: function (payload) {
      return request("/api/app/reset", { method: "POST", body: payload || {} });
    },
    shutdown: function () {
      return request("/api/shutdown", { method: "POST", body: {} });
    },

    // Profiles
    createProfile: function (payload) {
      return request("/api/profiles", { method: "POST", body: payload });
    },
    batchCreateProfiles: function (payload) {
      return request("/api/profiles/batch", { method: "POST", body: payload });
    },
    updateProfile: function (id, payload) {
      return request("/api/profiles/" + encodeURIComponent(id), { method: "PATCH", body: payload });
    },
    deleteProfile: function (id, deleteFiles) {
      return request("/api/profiles/" + encodeURIComponent(id), {
        method: "DELETE",
        body: { delete_files: Boolean(deleteFiles) },
      });
    },
    launchProfile: function (id, opts) {
      return request("/api/profiles/" + encodeURIComponent(id) + "/launch", {
        method: "POST",
        body: opts || {},
      });
    },
    cloneProfile: function (id, payload) {
      return request("/api/profiles/" + encodeURIComponent(id) + "/clone", {
        method: "POST",
        body: payload,
      });
    },
    repairProfileShortcuts: function (id) {
      return request("/api/profiles/" + encodeURIComponent(id) + "/shortcuts/repair", {
        method: "POST",
        body: {},
      });
    },
    getProfileDetails: function (id, computeSize) {
      return request(
        "/api/profiles/" + encodeURIComponent(id) + "/details" + encodeQuery({ size: computeSize ? 1 : 0 })
      );
    },
    relinkUnlinkedProfile: function (payload) {
      return request("/api/profiles/unlinked/relink", { method: "POST", body: payload || {} });
    },
    deleteUnlinkedProfile: function (payload) {
      return request("/api/profiles/unlinked/delete", { method: "POST", body: payload || {} });
    },
    hideLeftoverButton: function (confirmed) {
      return request("/api/leftovers/hide", { method: "POST", body: { confirmed: Boolean(confirmed) } });
    },
    showLeftoverButton: function () {
      return request("/api/leftovers/show", { method: "POST", body: {} });
    },

    // Shortcuts / Legacy / Doctor / Dialog / License / Admin
    repairAllShortcuts: function () {
      return request("/api/shortcuts/repair-all", { method: "POST", body: {} });
    },
    importLegacy: function (opts) {
      return request("/api/import-legacy", { method: "POST", body: opts || {} });
    },
    getDoctor: function () {
      return request("/api/doctor");
    },
    pickFolder: function (initialDir, title) {
      return request("/api/dialog/pick-folder", {
        method: "POST",
        body: { initial_dir: initialDir || "", title: title || "" },
      });
    },
    getLicense: function () {
      return request("/api/license");
    },
    adminRepair: function () {
      return request("/api/admin-repair", { method: "POST", body: {} });
    },

    // Conversations, Backups & Transfers
    listConversations: function (params) {
      return request("/api/conversations" + encodeQuery(params));
    },
    listBackups: function () {
      return request("/api/backups");
    },
    createBackup: function (payload) {
      return request("/api/backups", { method: "POST", body: payload });
    },
    verifyBackup: function (name) {
      return request("/api/backups/verify", { method: "POST", body: { name: name } });
    },
    previewTransfer: function (payload) {
      return request("/api/transfer/preview", { method: "POST", body: payload });
    },
    executeTransfer: function (payload) {
      return request("/api/transfer/execute", { method: "POST", body: payload });
    },

    // Jobs
    listJobs: function () {
      return request("/api/jobs");
    },
    getJob: function (jobId) {
      return request("/api/jobs/" + encodeURIComponent(jobId));
    },
    cancelJob: function (jobId) {
      return request("/api/jobs/" + encodeURIComponent(jobId) + "/cancel", {
        method: "POST",
        body: {},
      });
    },
  };
})();
