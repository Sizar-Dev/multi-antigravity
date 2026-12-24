/* Multi-Antigravity — Reusable Liquid Glass UI Components & Inline SVG Icons
 * Strict CSP compliance:
 *  - ZERO innerHTML / outerHTML / insertAdjacentHTML / document.write.
 *  - ZERO inline style="" attributes. Uses data-color attributes & CSS classes.
 *  - Native <dialog> via showModal() with closedby progressive-enhancement fallback.
 *  - Accessible toasts with live-region fallback and modal suppression queue.
 */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  // Crisp stroke-based inline SVG paths (viewBox="0 0 24 24", stroke-width="1.65")
  const ICON_PATHS = {
    // 14 profile identity icons (matching ag_core.PROFILE_ICON_IDS verbatim)
    briefcase: [
      ["rect", { x: "3", y: "7", width: "18", height: "13", rx: "2" }],
      ["path", { d: "M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" }],
      ["path", { d: "M3 12h18" }],
    ],
    home: [
      ["path", { d: "M3 10.5 12 3l9 7.5" }],
      ["path", { d: "M5 9.5V20a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9.5" }],
      ["path", { d: "M9 21v-6h6v6" }],
    ],
    code: [
      ["polyline", { points: "16 18 22 12 16 6" }],
      ["polyline", { points: "8 6 2 12 8 18" }],
    ],
    globe: [
      ["circle", { cx: "12", cy: "12", r: "9" }],
      ["path", { d: "M3 12h18" }],
      ["path", { d: "M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18" }],
    ],
    layers: [
      ["polygon", { points: "12 3 2 8.5 12 14 22 8.5 12 3" }],
      ["polyline", { points: "2 13.5 12 19 22 13.5" }],
      ["polyline", { points: "2 17.5 12 22 22 17.5" }],
    ],
    shield: [
      ["path", { d: "M12 2.5 4.5 6v5.5c0 4.6 3.2 8.8 7.5 10 4.3-1.2 7.5-5.4 7.5-10V6L12 2.5z" }],
      ["path", { d: "m9.2 12.2 2 2 3.8-4.2" }],
    ],
    star: [
      ["polygon", { points: "12 3 14.8 8.7 21 9.6 16.5 14 17.6 20.2 12 17.2 6.4 20.2 7.5 14 3 9.6 9.2 8.7 12 3" }],
    ],
    terminal: [
      ["rect", { x: "3", y: "4", width: "18", height: "16", rx: "2" }],
      ["polyline", { points: "7 9 10.5 12 7 15" }],
      ["line", { x1: "12.5", y1: "15", x2: "17", y2: "15" }],
    ],
    user: [
      ["circle", { cx: "12", cy: "8", r: "4" }],
      ["path", { d: "M4.5 20a7.5 7.5 0 0 1 15 0" }],
    ],
    users: [
      ["circle", { cx: "9", cy: "8.5", r: "3.5" }],
      ["path", { d: "M2.5 19.5a6.5 6.5 0 0 1 13 0" }],
      ["path", { d: "M16 5.5a3.5 3.5 0 0 1 0 6.5" }],
      ["path", { d: "M18.5 14.5a5 5 0 0 1 3 5" }],
    ],
    folder: [
      ["path", { d: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" }],
    ],
    compass: [
      ["circle", { cx: "12", cy: "12", r: "9" }],
      ["polygon", { points: "15.8 8.2 13.7 13.7 8.2 15.8 10.3 10.3 15.8 8.2" }],
    ],
    cpu: [
      ["rect", { x: "6", y: "6", width: "12", height: "12", rx: "2" }],
      ["rect", { x: "9.5", y: "9.5", width: "5", height: "5", rx: "0.5" }],
      ["path", { d: "M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" }],
    ],
    bookmark: [
      ["path", { d: "M6 4a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v17l-6-4-6 4V4z" }],
    ],

    // UI Chrome Icons
    archive: [
      ["rect", { x: "3", y: "4", width: "18", height: "4", rx: "1" }],
      ["path", { d: "M5 8v11a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8" }],
      ["line", { x1: "10", y1: "13", x2: "14", y2: "13" }],
    ],
    search: [
      ["circle", { cx: "11", cy: "11", r: "7" }],
      ["line", { x1: "20", y1: "20", x2: "16.2", y2: "16.2" }],
    ],
    settings: [
      ["circle", { cx: "12", cy: "12", r: "3" }],
      ["path", { d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" }],
    ],
    activity: [
      ["polyline", { points: "3 12 7 12 10 5 14 19 17 12 21 12" }],
    ],
    plus: [
      ["line", { x1: "12", y1: "5", x2: "12", y2: "19" }],
      ["line", { x1: "5", y1: "12", x2: "19", y2: "12" }],
    ],
    play: [
      ["polygon", { points: "6 4 20 12 6 20 6 4" }],
    ],
    copy: [
      ["rect", { x: "9", y: "9", width: "11", height: "11", rx: "2" }],
      ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }],
    ],
    trash: [
      ["polyline", { points: "3 6 5 6 21 6" }],
      ["path", { d: "M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2" }],
      ["path", { d: "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" }],
      ["line", { x1: "10", y1: "11", x2: "10", y2: "17" }],
      ["line", { x1: "14", y1: "11", x2: "14", y2: "17" }],
    ],
    edit: [
      ["path", { d: "M12 20h9" }],
      ["path", { d: "M16.5 3.5a2.1 2.1 0 1 1 3 3L7 19l-4 1 1-4 12.5-12.5z" }],
    ],
    wrench: [
      ["path", { d: "M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4 2.6-2.6z" }],
    ],
    swap: [
      ["polyline", { points: "17 3 21 7 17 11" }],
      ["line", { x1: "3", y1: "7", x2: "21", y2: "7" }],
      ["polyline", { points: "7 21 3 17 7 13" }],
      ["line", { x1: "21", y1: "17", x2: "3", y2: "17" }],
    ],
    refresh: [
      ["path", { d: "M21 12a9 9 0 1 1-2.6-6.4L21 8" }],
      ["polyline", { points: "21 3 21 8 16 8" }],
    ],
    sun: [
      ["circle", { cx: "12", cy: "12", r: "4" }],
      ["path", { d: "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" }],
    ],
    moon: [
      ["path", { d: "M21 12.8A8.5 8.5 0 1 1 11.2 3a6.8 6.8 0 0 0 9.8 9.8z" }],
    ],
    monitor: [
      ["rect", { x: "2", y: "3", width: "20", height: "14", rx: "2" }],
      ["line", { x1: "8", y1: "21", x2: "16", y2: "21" }],
      ["line", { x1: "12", y1: "17", x2: "12", y2: "21" }],
    ],
    x: [
      ["line", { x1: "18", y1: "6", x2: "6", y2: "18" }],
      ["line", { x1: "6", y1: "6", x2: "18", y2: "18" }],
    ],
    check: [
      ["polyline", { points: "20 6 9 17 4 12" }],
    ],
    alert: [
      ["path", { d: "M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" }],
      ["line", { x1: "12", y1: "9", x2: "12", y2: "13" }],
      ["line", { x1: "12", y1: "17", x2: "12.01", y2: "17" }],
    ],
    info: [
      ["circle", { cx: "12", cy: "12", r: "9" }],
      ["line", { x1: "12", y1: "11", x2: "12", y2: "16" }],
      ["line", { x1: "12", y1: "8", x2: "12.01", y2: "8" }],
    ],
    chevron: [
      ["polyline", { points: "9 6 15 12 9 18" }],
    ],
    download: [
      ["path", { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }],
      ["polyline", { points: "7 10 12 15 17 10" }],
      ["line", { x1: "12", y1: "15", x2: "12", y2: "3" }],
    ],
    upload: [
      ["path", { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }],
      ["polyline", { points: "17 8 12 3 7 8" }],
      ["line", { x1: "12", y1: "3", x2: "12", y2: "15" }],
    ],
    lock: [
      ["rect", { x: "5", y: "11", width: "14", height: "10", rx: "2" }],
      ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }],
    ],
    external: [
      ["path", { d: "M14 4h6v6" }],
      ["line", { x1: "10", y1: "14", x2: "20", y2: "4" }],
      ["path", { d: "M18 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h5" }],
    ],
    book: [
      ["path", { d: "M4 5a2 2 0 0 1 2-2h6v18H6a2 2 0 0 1-2-2V5z" }],
      ["path", { d: "M20 5a2 2 0 0 0-2-2h-6v18h6a2 2 0 0 0 2-2V5z" }],
    ],
    hardDrive: [
      ["path", { d: "M4 13h16l-2-8H6l-2 8z" }],
      ["rect", { x: "4", y: "13", width: "16", height: "6", rx: "1" }],
      ["line", { x1: "8", y1: "16", x2: "8.01", y2: "16" }],
    ],
    database: [
      ["ellipse", { cx: "12", cy: "5.5", rx: "8", ry: "3" }],
      ["path", { d: "M4 5.5v13c0 1.7 3.6 3 8 3s8-1.3 8-3v-13" }],
      ["path", { d: "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3" }],
    ],
    clock: [
      ["circle", { cx: "12", cy: "12", r: "9" }],
      ["polyline", { points: "12 7 12 12 15.5 14" }],
    ],
    grid: [
      ["rect", { x: "3", y: "3", width: "7", height: "7", rx: "1.5" }],
      ["rect", { x: "14", y: "3", width: "7", height: "7", rx: "1.5" }],
      ["rect", { x: "3", y: "14", width: "7", height: "7", rx: "1.5" }],
      ["rect", { x: "14", y: "14", width: "7", height: "7", rx: "1.5" }],
    ],
    cloneIcon: [
      ["rect", { x: "9", y: "9", width: "11", height: "11", rx: "2" }],
      ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }],
    ],
    arrowLeft: [
      ["line", { x1: "19", y1: "12", x2: "5", y2: "12" }],
      ["polyline", { points: "11 6 5 12 11 18" }],
    ],
    arrowRight: [
      ["line", { x1: "5", y1: "12", x2: "19", y2: "12" }],
      ["polyline", { points: "13 6 19 12 13 18" }],
    ],
    eye: [
      ["path", { d: "M2 12s3.6-6 10-6 10 6 10 6-3.6 6-10 6-10-6-10-6z" }],
      ["circle", { cx: "12", cy: "12", r: "2.5" }],
    ],
    eyeOff: [
      ["path", { d: "M17.94 17.94A10.94 10.94 0 0 1 12 18c-6.4 0-10-6-10-6a19.7 19.7 0 0 1 5.06-5.94" }],
      ["path", { d: "M9.9 4.24A9.77 9.77 0 0 1 12 4c6.4 0 10 6 10 6a19.7 19.7 0 0 1-2.16 3.19" }],
      ["path", { d: "M14.12 14.12a3 3 0 1 1-4.24-4.24" }],
      ["line", { x1: "2", y1: "2", x2: "22", y2: "22" }],
    ],
  };

  const DIRECTIONAL_ICONS = new Set(["chevron", "arrowLeft", "arrowRight", "swap"]);

  function svgIcon(name, extraClass, titleText) {
    const svg = document.createElementNS(SVG_NS, "svg");
    const cls = ["icon"];
    if (extraClass) cls.push(extraClass);
    if (DIRECTIONAL_ICONS.has(name)) cls.push("icon-dir");
    svg.setAttribute("class", cls.join(" "));
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.65");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    if (titleText) {
      svg.setAttribute("role", "img");
      svg.setAttribute("aria-label", titleText);
    } else {
      svg.setAttribute("aria-hidden", "true");
    }
    const defs = ICON_PATHS[name] || ICON_PATHS.user;
    defs.forEach(function (pair) {
      const node = document.createElementNS(SVG_NS, pair[0]);
      const attrs = pair[1];
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, attrs[k]);
      });
      svg.appendChild(node);
    });
    return svg;
  }

  function appendChildSafe(parent, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) {
      child.forEach(function (c) {
        appendChildSafe(parent, c);
      });
      return;
    }
    if (typeof child === "string" || typeof child === "number") {
      parent.appendChild(document.createTextNode(String(child)));
      return;
    }
    if (child && child.nodeType) {
      parent.appendChild(child);
    }
  }

  function el(tag, props) {
    const node = document.createElement(tag);
    if (props && typeof props === "object") {
      Object.keys(props).forEach(function (key) {
        const val = props[key];
        if (val === undefined || val === null || val === false) return;
        if (key === "className") {
          node.className = val;
        } else if (key === "text") {
          node.textContent = String(val);
        } else if (key === "dataset" && typeof val === "object") {
          Object.keys(val).forEach(function (dk) {
            if (val[dk] !== undefined && val[dk] !== null) {
              node.dataset[dk] = String(val[dk]);
            }
          });
        } else if (key === "on" && typeof val === "object") {
          Object.keys(val).forEach(function (ev) {
            if (typeof val[ev] === "function") {
              node.addEventListener(ev, val[ev]);
            }
          });
        } else if (key === "checked" || key === "disabled" || key === "required" || key === "selected" || key === "open" || key === "hidden" || key === "autofocus" || key === "readOnly") {
          node[key] = Boolean(val);
        } else if (key === "value") {
          node.value = String(val);
        } else if (key === "id" || key === "type" || key === "name" || key === "for" || key === "href" || key === "target" || key === "rel" || key === "placeholder" || key === "min" || key === "max" || key === "step" || key === "maxLength" || key === "autocomplete" || key === "tabIndex" || key === "role" || key === "title" || key === "rows") {
          if (key === "for") {
            node.setAttribute("for", String(val));
          } else if (key === "tabIndex") {
            node.tabIndex = Number(val);
          } else if (key === "maxLength") {
            node.maxLength = Number(val);
          } else {
            node.setAttribute(key, String(val));
          }
        } else {
          node.setAttribute(key, val === true ? "" : String(val));
        }
      });
    }
    for (let i = 2; i < arguments.length; i += 1) {
      appendChildSafe(node, arguments[i]);
    }
    return node;
  }

  function bdiLtr(text, mono) {
    return el("bdi", { dir: "ltr", className: mono ? "mono" : "" }, String(text ?? ""));
  }

  function profileAvatar(color, iconId, small) {
    const safeColor = color || "#0a84ff";
    return el(
      "span",
      {
        className: small ? "profile-avatar profile-avatar-sm" : "profile-avatar",
        dataset: { color: safeColor },
        "aria-hidden": "true",
      },
      svgIcon(iconId || "user", small ? "icon-sm" : "")
    );
  }

  function pill(label, tone, dotTone) {
    const cls = ["pill"];
    if (tone) cls.push("pill-" + tone);
    const children = [];
    if (dotTone) {
      children.push(el("span", { className: "status-dot status-dot-" + dotTone, "aria-hidden": "true" }));
    }
    children.push(label);
    return el("span", { className: cls.join(" ") }, children);
  }

  function banner(opts) {
    const o = opts || {};
    const cls = ["banner"];
    if (o.tone) cls.push("banner-" + o.tone);
    const iconEl = o.icon ? svgIcon(o.icon, "icon") : null;
    const body = el("div", { className: "banner-body" });
    if (o.title) body.appendChild(el("div", { className: "banner-title" }, o.title));
    if (o.desc) body.appendChild(el("div", { className: "banner-desc" }, o.desc));
    const node = el(
      "div",
      { className: cls.join(" "), role: o.tone === "danger" ? "alert" : undefined },
      el("div", { className: "banner-content" }, iconEl, body)
    );
    if (o.actions && o.actions.length) {
      node.appendChild(el("div", { className: "banner-actions" }, o.actions));
    }
    return node;
  }

  function disclosure(label, contentNodes, openByDefault) {
    const sum = el("summary", null, svgIcon("chevron", "icon-sm disclosure-chevron"), label);
    const body = el("div", { className: "disclosure-body" }, contentNodes);
    const det = el("details", { className: "disclosure", open: Boolean(openByDefault) }, sum, body);
    return det;
  }

  function emptyState(iconName, title, desc, ctaNode) {
    return el(
      "div",
      { className: "panel empty-state" },
      el("span", { className: "empty-icon", "aria-hidden": "true" }, svgIcon(iconName, "icon-lg")),
      el("h2", { className: "empty-title" }, title),
      desc ? el("p", { className: "empty-desc" }, desc) : null,
      ctaNode || null
    );
  }

  // ---------------- Theme Management ----------------

  function applyTheme(theme) {
    const mode = theme === "light" || theme === "system" ? theme : "dark";
    document.documentElement.setAttribute("data-theme", mode);
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      meta.setAttribute("content", mode === "system" ? "dark light" : mode);
    }
  }

  function resolvedTheme() {
    const attr = document.documentElement.getAttribute("data-theme");
    if (attr === "light" || attr === "dark") return attr;
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      return "light";
    }
    return "dark";
  }

  // ---------------- Native <dialog> Sheet Manager ----------------

  let activeDialogs = 0;
  const queuedToasts = [];

  function attachLightDismissFallback(dialog) {
    if ("closedBy" in HTMLDialogElement.prototype) return;
    if (dialog.getAttribute("closedby") !== "any") return;
    const isOutside = function (e) {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", function (e) {
      pressedOutside = isOutside(e);
    });
    dialog.addEventListener("pointerup", function (e) {
      if (pressedOutside && isOutside(e)) {
        dialog.close();
      }
    });
  }

  function openSheet(opts) {
    const o = opts || {};
    const host = document.getElementById("dialog-root") || document.body;
    const titleId = "sheet-title-" + Math.random().toString(36).slice(2, 9);
    const dialog = el("dialog", {
      className: o.wide ? "sheet sheet-wide" : "sheet",
      "aria-labelledby": titleId,
      closedby: o.closedBy || "closerequest",
    });

    const closeBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-icon-sm",
        "aria-label": window.MA_I18N.t("app.close"),
        title: window.MA_I18N.t("app.close"),
        on: {
          click: function () {
            dialog.close("dismiss");
          },
        },
      },
      svgIcon("x", "icon-sm")
    );

    const titleEl = el("h2", { id: titleId, className: "sheet-title" }, o.title || "");
    const header = el(
      "div",
      { className: "sheet-header" },
      titleEl,
      o.hideClose ? null : closeBtn
    );
    const body = el("div", { className: "sheet-body" }, o.body || null);
    dialog.appendChild(header);
    dialog.appendChild(body);
    if (o.footer && o.footer.length) {
      dialog.appendChild(el("div", { className: "sheet-footer" }, o.footer));
    }

    attachLightDismissFallback(dialog);

    dialog.addEventListener("close", function () {
      const rv = dialog.returnValue;
      dialog.returnValue = "";
      activeDialogs = Math.max(0, activeDialogs - 1);
      if (o.onClose) o.onClose(rv);
      dialog.remove();
      if (activeDialogs === 0 && queuedToasts.length) {
        while (queuedToasts.length) {
          const item = queuedToasts.shift();
          showToast(item.message, item.tone, item.opts);
        }
      }
    });

    if (o.preventCancel) {
      dialog.addEventListener("cancel", function (e) {
        e.preventDefault();
      });
    }

    host.appendChild(dialog);
    activeDialogs += 1;
    dialog.showModal();
    return {
      dialog: dialog,
      body: body,
      close: function (val) {
        dialog.close(val || "");
      },
      setTitle: function (nextTitle) {
        titleEl.textContent = nextTitle || "";
        if (!o.hideClose) {
          const closeLabel = window.MA_I18N.t("app.close");
          closeBtn.setAttribute("aria-label", closeLabel);
          closeBtn.setAttribute("title", closeLabel);
        }
      },
    };
  }

  function confirmSheet(opts) {
    const o = opts || {};
    const t = window.MA_I18N.t;
    let sheet = null;
    const cancelBtn = el(
      "button",
      {
        type: "button",
        className: "btn",
        autofocus: o.confirmTone === "danger",
        on: {
          click: function () {
            if (sheet) sheet.close("cancel");
          },
        },
      },
      o.cancelLabel || t("action.cancel")
    );
    const errEl = el("div", { className: "field-error", role: "alert", hidden: true });
    const okBtn = el(
      "button",
      {
        type: "button",
        className: o.confirmTone === "danger" ? "btn btn-danger" : "btn btn-primary",
        disabled: Boolean(o.confirmDisabled),
        on: {
          click: async function () {
            errEl.hidden = true;
            errEl.textContent = "";
            okBtn.disabled = true;
            try {
              const keepOpen = o.onConfirm ? await o.onConfirm(okBtn, sheet) : false;
              if (!keepOpen && sheet) sheet.close("confirm");
            } catch (err) {
              const msg = (err && err.message) ? err.message : t("app.error_generic");
              errEl.textContent = msg;
              errEl.hidden = false;
              okBtn.disabled = false;
            }
          },
        },
      },
      o.confirmLabel || t("app.confirm")
    );
    const bodyNodes = [];
    if (o.description) bodyNodes.push(el("p", { className: "text-secondary" }, o.description));
    if (o.extraNodes) bodyNodes.push(o.extraNodes);
    bodyNodes.push(errEl);

    sheet = openSheet({
      title: o.title || t("app.confirm"),
      body: bodyNodes,
      footer: [cancelBtn, okBtn],
      closedBy: o.closedBy || "closerequest",
      onClose: o.onClose,
    });
    return { sheet: sheet, confirmBtn: okBtn };
  }

  // ---------------- Accessible Toast Notifications ----------------

  let lastFocusBeforeToast = null;

  function announce(text, assertive) {
    if (typeof document.ariaNotify === "function") {
      try {
        document.ariaNotify(text, { priority: assertive ? "high" : "normal" });
        return;
      } catch (_) {
        /* fallback to live region */
      }
    }
    const target = document.getElementById(assertive ? "sr-assertive" : "sr-polite");
    if (!target) return;
    target.textContent = "";
    window.setTimeout(function () {
      target.textContent = text;
    }, 25);
  }

  function showToast(message, tone, opts) {
    const o = opts || {};
    const text = String(message || "").trim();
    if (!text) return;

    // Suppress non-critical background toasts while a modal dialog is open
    if (activeDialogs > 0 && !o.allowInModal) {
      queuedToasts.push({ message: text, tone: tone, opts: o });
      return;
    }

    const region = document.getElementById("toast-region");
    if (!region) return;

    const iconName =
      tone === "ok" ? "check" : tone === "warn" ? "alert" : tone === "error" ? "alert" : "info";
    const cls = ["toast-item"];
    if (tone === "ok" || tone === "warn" || tone === "error") cls.push("toast-" + tone);

    let timer = null;
    let toastEl = null;

    function removeToast() {
      if (timer) window.clearTimeout(timer);
      if (!toastEl || !toastEl.parentNode) return;
      const hadFocus = toastEl.contains(document.activeElement);
      const next = toastEl.nextElementSibling || toastEl.previousElementSibling;
      toastEl.remove();
      if (hadFocus) {
        if (next) {
          const btn = next.querySelector("button");
          if (btn) btn.focus();
        } else if (lastFocusBeforeToast && typeof lastFocusBeforeToast.focus === "function") {
          lastFocusBeforeToast.focus();
          lastFocusBeforeToast = null;
        }
      }
    }

    const closeBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-icon-sm",
        "aria-label": window.MA_I18N.t("app.dismiss"),
        on: {
          click: removeToast,
        },
      },
      svgIcon("x", "icon-sm")
    );

    toastEl = el(
      "div",
      {
        className: cls.join(" "),
        on: {
          focusin: function () {
            lastFocusBeforeToast = document.activeElement;
            if (timer) {
              window.clearTimeout(timer);
              timer = null;
            }
          },
          focusout: function () {
            if (!o.persistent) {
              timer = window.setTimeout(removeToast, 3200);
            }
          },
        },
      },
      el("div", { className: "toast-body" }, svgIcon(iconName, "icon-sm"), el("bdi", null, text)),
      closeBtn
    );

    region.appendChild(toastEl);
    announce(text, tone === "error");

    const ms = o.duration || (tone === "error" ? 6500 : tone === "warn" ? 5500 : 4200);
    if (!o.persistent) {
      timer = window.setTimeout(removeToast, ms);
    }
  }

  async function copyText(text) {
    const val = String(text || "");
    if (!val) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(val);
        showToast(window.MA_I18N.t("toast.path_copied"), "ok");
        return true;
      }
    } catch (_) {
      /* fallback below */
    }
    try {
      const ta = el("textarea", { value: val, className: "visually-hidden" });
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      showToast(window.MA_I18N.t(ok ? "toast.path_copied" : "toast.copy_failed"), ok ? "ok" : "warn");
      return ok;
    } catch (_) {
      showToast(window.MA_I18N.t("toast.copy_failed"), "warn");
      return false;
    }
  }

  window.MA_UI = {
    svgIcon: svgIcon,
    el: el,
    bdiLtr: bdiLtr,
    profileAvatar: profileAvatar,
    pill: pill,
    banner: banner,
    disclosure: disclosure,
    emptyState: emptyState,
    applyTheme: applyTheme,
    resolvedTheme: resolvedTheme,
    openSheet: openSheet,
    confirmSheet: confirmSheet,
    showToast: showToast,
    announce: announce,
    copyText: copyText,
  };
})();
