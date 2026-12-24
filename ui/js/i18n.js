/* Multi-Antigravity — Trilingual i18n loader (EN / FR / AR)
 * Zero external deps, flat JSON dictionaries, Western digits in Arabic (ar-EG-u-nu-latn).
 */
(function () {
  "use strict";

  const SUPPORTED = ["en", "fr", "ar"];
  const dicts = { en: {}, fr: {}, ar: {} };
  const loaded = { en: false, fr: false, ar: false };
  let currentLang = "en";

  async function loadLocale(lang) {
    const code = SUPPORTED.includes(lang) ? lang : "en";
    if (loaded[code]) return dicts[code];
    try {
      const resp = await fetch("locales/" + code + ".json", { cache: "no-store" });
      if (resp.ok) {
        const data = await resp.json();
        if (data && typeof data === "object") {
          dicts[code] = data;
          loaded[code] = true;
        }
      }
    } catch (_) {
      /* fallback stays empty -> falls through to EN or key */
    }
    return dicts[code];
  }

  async function init(initialLang) {
    await loadLocale("en");
    const target = SUPPORTED.includes(initialLang) ? initialLang : "en";
    if (target !== "en") {
      await loadLocale(target);
    }
    setLanguage(target, false);
  }

  function t(key, vars) {
    const active = dicts[currentLang] || {};
    const fallback = dicts.en || {};
    let str = Object.prototype.hasOwnProperty.call(active, key)
      ? active[key]
      : Object.prototype.hasOwnProperty.call(fallback, key)
        ? fallback[key]
        : key;
    if (vars && typeof vars === "object") {
      str = String(str).replace(/\{(\w+)\}/g, function (_, name) {
        return Object.prototype.hasOwnProperty.call(vars, name) && vars[name] !== undefined && vars[name] !== null
          ? String(vars[name])
          : "{" + name + "}";
      });
    }
    return String(str);
  }

  function applyDom(root) {
    const scope = root || document;
    scope.querySelectorAll("[data-i18n]").forEach(function (node) {
      const key = node.getAttribute("data-i18n");
      if (key) node.textContent = t(key);
    });
    scope.querySelectorAll("[data-i18n-placeholder]").forEach(function (node) {
      const key = node.getAttribute("data-i18n-placeholder");
      if (key) node.setAttribute("placeholder", t(key));
    });
    scope.querySelectorAll("[data-i18n-title]").forEach(function (node) {
      const key = node.getAttribute("data-i18n-title");
      if (key) node.setAttribute("title", t(key));
    });
    scope.querySelectorAll("[data-i18n-aria-label]").forEach(function (node) {
      const key = node.getAttribute("data-i18n-aria-label");
      if (key) node.setAttribute("aria-label", t(key));
    });
  }

  async function setLanguage(lang, loadIfNeeded) {
    const code = SUPPORTED.includes(lang) ? lang : "en";
    if (loadIfNeeded !== false && !loaded[code]) {
      await loadLocale(code);
    }
    currentLang = code;
    const html = document.documentElement;
    html.setAttribute("lang", code);
    html.setAttribute("dir", code === "ar" ? "rtl" : "ltr");
    document.title = t("app.name");
    document.querySelectorAll(".lang-btn[data-lang]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-lang") === code ? "true" : "false");
    });
    applyDom(document);
    return code;
  }

  function getLanguage() {
    return currentLang;
  }

  function isRtl() {
    return currentLang === "ar";
  }

  function localeTag() {
    if (currentLang === "ar") return "ar-EG-u-nu-latn";
    if (currentLang === "fr") return "fr-FR";
    return "en-US";
  }

  function formatNumber(val) {
    const num = Number(val);
    if (!Number.isFinite(num)) return String(val ?? "");
    try {
      return new Intl.NumberFormat(localeTag(), { numberingSystem: "latn" }).format(num);
    } catch (_) {
      return String(num);
    }
  }

  function formatDate(raw) {
    if (!raw) return "";
    const txt = String(raw).trim();
    const normalized = txt.includes("T") ? txt : txt.replace(" ", "T");
    const dt = new Date(normalized);
    if (Number.isNaN(dt.getTime())) return txt;
    try {
      return new Intl.DateTimeFormat(localeTag(), {
        dateStyle: "medium",
        timeStyle: "short",
        numberingSystem: "latn",
      }).format(dt);
    } catch (_) {
      return txt;
    }
  }

  function formatBytes(bytes) {
    const num = Number(bytes);
    if (!Number.isFinite(num) || num < 0) return "";
    if (num < 1024) return formatNumber(num) + " B";
    const units = ["KB", "MB", "GB", "TB"];
    let val = num / 1024;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    const rounded = val >= 100 ? Math.round(val) : Math.round(val * 10) / 10;
    return formatNumber(rounded) + " " + units[idx];
  }

  window.MA_I18N = {
    SUPPORTED: SUPPORTED,
    init: init,
    loadLocale: loadLocale,
    setLanguage: setLanguage,
    getLanguage: getLanguage,
    isRtl: isRtl,
    t: t,
    applyDom: applyDom,
    formatNumber: formatNumber,
    formatDate: formatDate,
    formatBytes: formatBytes,
  };
})();
