// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
(function () {
  "use strict";

  const EXPIRY_SOON_DAYS = 30;
  const EXPIRY_SOON_MS = EXPIRY_SOON_DAYS * 24 * 60 * 60 * 1000;
  const DOM_PROPS = new Set([
    "value",
    "checked",
    "disabled",
    "hidden",
    "required",
    "selected",
    "novalidate",
    "spellcheck",
    "multiple",
    "readOnly",
  ]);

  const I18N = window.RWAF_I18N || {};

  const SUPPORTED_LANGS = ["tr", "en", "de"];

  function detectLanguage() {
    try {
      const saved = localStorage.getItem("rwaf.lang");
      if (saved && SUPPORTED_LANGS.includes(saved)) return saved;
    } catch (err) {
      /* storage may be unavailable */
    }
    const nav =
      typeof navigator !== "undefined"
        ? navigator.language || (Array.isArray(navigator.languages) ? navigator.languages[0] : "")
        : "";
    const lower = String(nav || "").toLowerCase();
    if (lower.startsWith("tr")) return "tr";
    if (lower.startsWith("de")) return "de";
    return "en";
  }

  function t(text) {
    if (typeof text !== "string" || !text) return text;
    if (state && state.lang === "en") return text;
    const table = I18N[state ? state.lang : "en"];
    if (table && Object.prototype.hasOwnProperty.call(table, text)) return table[text];
    return text;
  }

  function tf(text, vars) {
    let out = t(text);
    if (vars) {
      for (const [key, value] of Object.entries(vars)) {
        out = out.split(`{${key}}`).join(String(value));
      }
    }
    return out;
  }

  function setLanguage(lang) {
    if (!SUPPORTED_LANGS.includes(lang)) return;
    state.lang = lang;
    try {
      localStorage.setItem("rwaf.lang", lang);
    } catch (err) {
      /* storage may be unavailable */
    }
    applyStaticI18n();
    syncLanguageSelectors();
    if (dom.shell && !dom.shell.hidden) {
      applySidebarCollapsed(dom.shell.classList.contains("sidebar-collapsed"));
      if (dom.roleBadge) dom.roleBadge.textContent = t(state.role || "admin");
      navigate(state.view);
    } else if (dom.auth && !dom.auth.hidden) {
      showAuth(state.authMode);
    } else if (dom.boot && !dom.boot.hidden) {
      dom.bootText.textContent = t("Initializing console…");
    }
  }

  function syncLanguageSelectors() {
    document.querySelectorAll("[data-lang-select]").forEach((select) => {
      select.value = state.lang;
    });
  }

  function applyStaticI18n() {
    document.documentElement.lang = state.lang;
    document.title = t("rwaf — Admin Console");
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      if (key) node.textContent = t(key);
    });
    document.querySelectorAll("[data-i18n-title]").forEach((node) => {
      const key = node.getAttribute("data-i18n-title");
      if (key) node.setAttribute("title", t(key));
    });
    document.querySelectorAll("[data-i18n-aria-label]").forEach((node) => {
      const key = node.getAttribute("data-i18n-aria-label");
      if (key) node.setAttribute("aria-label", t(key));
    });
  }

  const state = {
    csrfToken: "",
    username: "",
    role: "admin",
    version: "",
    view: "dashboard",
    settingsTab: "waf",
    renderSeq: 0,
    hosts: [],
    certs: [],
    settings: null,
    lang: detectLanguage(),
    authMode: "login",
  };

  const VIEW_META = {
    dashboard: { group: "Overview", label: "Dashboard" },
    logs: { group: "Overview", label: "Logs" },
    hosts: { group: "Traffic & Routing", label: "Proxy Hosts" },
    "load-balancing": { group: "Traffic & Routing", label: "Load Balancing" },
    "health-checks": { group: "Traffic & Routing", label: "Health Checks" },
    pooling: { group: "Traffic & Routing", label: "Connection Pooling" },
    "rate-limit": { group: "Edge Security", label: "Rate Limiting" },
    honeypot: { group: "Edge Security", label: "Honeypot" },
    bots: { group: "Edge Security", label: "Bot Management" },
    certificates: { group: "Edge Security", label: "SSL Certificates" },
    settings: { group: "Configuration", label: "Settings" },
  };

  const SETTINGS_TABS = [
    { id: "waf", label: "WAF & Rules" },
    { id: "protection", label: "Access & Protection" },
    { id: "http", label: "HTTP & Cache" },
    { id: "tls", label: "TLS & ACME" },
    { id: "integrations", label: "Integrations" },
    { id: "system", label: "System & RBAC" },
  ];

  const SETTINGS_TAB_IDS = SETTINGS_TABS.map((item) => item.id);

  const dom = {
    boot: document.getElementById("boot-screen"),
    bootText: document.getElementById("boot-text"),
    bootError: document.getElementById("boot-error"),
    bootActions: document.getElementById("boot-actions"),
    auth: document.getElementById("auth-screen"),
    authHeading: document.getElementById("auth-heading"),
    authSub: document.getElementById("auth-sub"),
    authError: document.getElementById("auth-error"),
    setupForm: document.getElementById("setup-form"),
    setupValidation: document.getElementById("setup-validation"),
    loginForm: document.getElementById("login-form"),
    shell: document.getElementById("shell"),
    sidebar: document.getElementById("sidebar"),
    sidebarBackdrop: document.getElementById("sidebar-backdrop"),
    sidebarOpenBtn: document.getElementById("sidebar-open-btn"),
    sidebarCloseBtn: document.getElementById("sidebar-close-btn"),
    sidebarCollapseBtn: document.getElementById("sidebar-collapse-btn"),
    topbarGroup: document.getElementById("topbar-group"),
    topbarView: document.getElementById("topbar-view"),
    cmdPaletteBtn: document.getElementById("cmd-palette-btn"),
    versionLabel: document.getElementById("version-label"),
    userLabel: document.getElementById("user-label"),
    roleBadge: document.getElementById("role-badge"),
    logoutBtn: document.getElementById("logout-btn"),
    viewRoot: document.getElementById("view-root"),
    toastRegion: document.getElementById("toast-region"),
    modalRoot: document.getElementById("modal-root"),
  };

  let fieldSeq = 0;
  let activeModal = null;

  /* ---------- DOM helpers ---------- */

  function appendChildren(node, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        appendChildren(node, child);
      } else if (child instanceof Node) {
        node.appendChild(child);
      } else {
        node.appendChild(document.createTextNode(t(String(child))));
      }
    }
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === "class") {
          node.className = value;
        } else if (key === "text") {
          node.textContent = t(value);
        } else if (key === "dataset") {
          Object.assign(node.dataset, value);
        } else if (key.startsWith("on") && typeof value === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (DOM_PROPS.has(key)) {
          continue;
        } else if (key === "placeholder" || key === "title" || key === "aria-label") {
          node.setAttribute(key, t(String(value)));
        } else {
          node.setAttribute(key, value === true ? "" : String(value));
        }
      }
      for (const [key, value] of Object.entries(attrs)) {
        if (DOM_PROPS.has(key) && value !== null && value !== undefined) {
          node[key] = value;
        }
      }
    }
    appendChildren(node, children);
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function field(labelText, control, hint) {
    let id = control.id;
    if (!id) {
      id = `field-${++fieldSeq}`;
      control.id = id;
    }
    const wrapper = el("div", { class: "field" }, el("label", { for: id, text: t(labelText) }), control);
    if (hint) wrapper.appendChild(el("p", { class: "hint", text: t(hint) }));
    return wrapper;
  }

  function checkboxField(labelText, control, hint) {
    if (!control.id) control.id = `field-${++fieldSeq}`;
    const wrapper = el(
      "div",
      { class: "field field-check" },
      el("label", { for: control.id, class: "check-label" }, control, el("span", { text: t(labelText) }))
    );
    if (hint) wrapper.appendChild(el("p", { class: "hint", text: t(hint) }));
    return wrapper;
  }

  function setFieldError(node, message) {
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      return;
    }
    node.textContent = t(message);
    node.hidden = false;
  }

  function setAlert(node, message, tone) {
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      node.className = "view-alert";
      return;
    }
    node.className = `view-alert alert alert-${tone || "error"}`;
    node.textContent = t(message);
    node.hidden = false;
  }

  function setPending(button, pending, pendingText, idleText) {
    button.disabled = pending;
    button.textContent = pending ? t(pendingText) : t(idleText);
    button.setAttribute("aria-busy", pending ? "true" : "false");
  }

  function parseList(value) {
    return String(value || "")
      .split(/[\n,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }

  function splitLines(value) {
    return String(value || "")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  function badge(text, tone) {
    return el("span", { class: `badge badge-${tone || "neutral"}`, text: text });
  }

  function formatExpiry(unixSeconds) {
    if (typeof unixSeconds !== "number" || !Number.isFinite(unixSeconds)) return "—";
    const date = new Date(unixSeconds * 1000);
    if (Number.isNaN(date.getTime())) return "—";
    const iso = date.toISOString();
    return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
  }

  function expiryTone(status) {
    if (status === "active") return "ok";
    if (status === "pending") return "warn";
    if (status === "error") return "danger";
    return "neutral";
  }

  /* ---------- Toasts ---------- */

  function toast(message, kind) {
    const tone = kind === "success" ? "ok" : kind || "info";
    const mark = tone === "error" ? "!" : tone === "ok" ? "OK" : "i";
    const node = el(
      "div",
      { class: `toast toast-${tone}`, role: tone === "error" ? "alert" : "status" },
      el("span", { class: "toast-mark", "aria-hidden": "true", text: mark }),
      el("span", { text: message })
    );
    dom.toastRegion.appendChild(node);
    window.setTimeout(() => {
      node.classList.add("toast-out");
      window.setTimeout(() => node.remove(), 240);
    }, 4200);
  }

  /* ---------- API ---------- */

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.name = "ApiError";
      this.status = status;
    }
  }

  async function api(path, options) {
    const opts = options || {};
    const method = opts.method || "GET";
    const request = {
      method: method,
      credentials: "same-origin",
      headers: {},
    };
    if (opts.body !== undefined) {
      request.headers["Content-Type"] = "application/json";
      request.body = JSON.stringify(opts.body);
    }
    if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
      request.headers["X-CSRF-Token"] = state.csrfToken;
    }

    let response;
    try {
      response = await fetch(path, request);
    } catch (err) {
      throw new ApiError(0, "Network error — the admin server could not be reached.");
    }

    let data = null;
    let raw = "";
    try {
      raw = await response.text();
      if (raw) {
        data = JSON.parse(raw);
      }
    } catch (err) {
      data = null;
    }

    if (!response.ok) {
      if (response.status === 401 && !opts.skipAuthRedirect) {
        handleUnauthenticated();
      }
      const message =
        data && typeof data.error === "string"
          ? data.error
          : tf("Request failed with status {status}.", { status: response.status });
      throw new ApiError(response.status, message);
    }
    return data;
  }

  function handleUnauthenticated() {
    state.csrfToken = "";
    state.username = "";
    setVersion("");
    state.renderSeq += 1;
    closeActiveModal();
    clear(dom.viewRoot);
    showAuth("login");
    setAuthError("Session expired or unauthorized. Sign in again.");
  }

  function adoptSession(data) {
    state.csrfToken = data && typeof data.csrf_token === "string" ? data.csrf_token : "";
    state.username = data && typeof data.username === "string" ? data.username : "";
    state.role = data && typeof data.role === "string" ? data.role : "admin";
  }

  function setVersion(version) {
    const text = typeof version === "string" ? version.trim() : "";
    state.version = text;
    if (dom.versionLabel) {
      dom.versionLabel.textContent = text ? `rwaf v${text}` : "rwaf";
    }
  }

  /* ---------- Modals ---------- */

  function closeActiveModal() {
    if (activeModal) activeModal.close();
  }

  function openModal(options) {
    closeActiveModal();
    const titleId = "modal-title";
    const previousFocus = document.activeElement;
    const overlay = el("div", { class: "modal-overlay" });
    const dialog = el("div", {
      class: "modal",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": titleId,
      tabindex: "-1",
    });
    const bodyContent = options.bodyNode || options.content || null;
    const closeBtn = el("button", {
      type: "button",
      class: "icon-btn modal-close",
      "aria-label": "Close",
      text: "×",
    });
    const head = el(
      "div",
      { class: "modal-head" },
      el("h2", { id: titleId, class: "modal-title", text: t(options.title) }),
      closeBtn
    );
    const bodyEl = el("div", { class: "modal-body" }, bodyContent);
    const footEl = el("div", { class: "modal-foot" });
    dialog.append(head, bodyEl, footEl);
    overlay.appendChild(dialog);
    dom.modalRoot.appendChild(overlay);
    document.body.classList.add("modal-open");

    let closed = false;
    function close() {
      if (closed) return;
      closed = true;
      document.removeEventListener("keydown", onKey, true);
      overlay.remove();
      document.body.classList.remove("modal-open");
      if (activeModal && activeModal.dialog === dialog) activeModal = null;
      if (options.onClose) {
        try {
          options.onClose();
        } catch (err) {
          /* closing must never throw */
        }
      }
      if (previousFocus && typeof previousFocus.focus === "function") {
        previousFocus.focus();
      }
    }
    closeBtn.addEventListener("click", close);

    function focusables() {
      return Array.from(
        dialog.querySelectorAll(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )
      ).filter((node) => node.getClientRects().length > 0);
    }

    function onKey(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        close();
        return;
      }
      if (event.key !== "Tab") return;
      const items = focusables();
      if (!items.length) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener("keydown", onKey, true);
    overlay.addEventListener("mousedown", (event) => {
      if (event.target === overlay) close();
    });

    let footerNodes = [];
    if (typeof options.footer === "function") {
      footerNodes = options.footer(close);
    } else if (Array.isArray(options.footer)) {
      footerNodes = options.footer;
    } else if (typeof options.onConfirm === "function") {
      const confirmLabel = t(options.confirmText || options.confirmLabel || "Confirm");
      const cancelBtn = el("button", { type: "button", class: "btn", text: "Cancel", onclick: close });
      const confirmBtn = el("button", {
        type: "button",
        class: options.danger ? "btn btn-danger" : "btn btn-primary",
        text: confirmLabel,
        onclick: async () => {
          setPending(confirmBtn, true, "Saving…", confirmLabel);
          cancelBtn.disabled = true;
          try {
            const result = await options.onConfirm(close);
            if (result !== false) close();
          } finally {
            if (!closed) {
              cancelBtn.disabled = false;
              setPending(confirmBtn, false, "Saving…", confirmLabel);
            }
          }
        },
      });
      footerNodes = [cancelBtn, confirmBtn];
    }
    if (footerNodes.length) {
      appendChildren(footEl, footerNodes);
    } else {
      footEl.hidden = true;
    }

    activeModal = { dialog: dialog, close: close };
    const autofocus = dialog.querySelector("[data-autofocus]");
    if (autofocus) autofocus.focus();
    else dialog.focus();
    return { dialog: dialog, body: bodyEl, close: close };
  }

  function confirmDialog(options) {
    return new Promise((resolve) => {
      let settled = false;
      function finish(value) {
        if (settled) return;
        settled = true;
        resolve(value);
      }
      openModal({
        title: options.title,
        bodyNode: el("p", { class: "confirm-text", text: t(options.message) }),
        onClose: () => finish(false),
        footer: (close) => [
          el("button", { type: "button", class: "btn", text: "Cancel", onclick: () => { finish(false); close(); } }),
          el("button", {
            type: "button",
            class: options.danger === false ? "btn btn-primary" : "btn btn-danger",
            text: t(options.confirmLabel || "Confirm"),
            "data-autofocus": true,
            onclick: () => { finish(true); close(); },
          }),
        ],
      });
    });
  }

  /* ---------- Auth screen ---------- */

  function showBoot() {
    dom.boot.hidden = false;
    dom.auth.hidden = true;
    dom.shell.hidden = true;
    dom.bootText.textContent = t("Initializing console…");
    dom.bootError.hidden = true;
    dom.bootError.textContent = "";
    dom.bootActions.hidden = true;
  }

  function showBootError(message) {
    dom.bootText.textContent = t("Console could not start.");
    dom.bootError.textContent = message;
    dom.bootError.hidden = false;
    dom.bootActions.hidden = false;
  }

  function showAuth(mode) {
    const setup = mode === "setup";
    dom.boot.hidden = true;
    dom.shell.hidden = true;
    dom.auth.hidden = false;
    dom.setupForm.hidden = !setup;
    dom.loginForm.hidden = setup;
    state.authMode = setup ? "setup" : "login";
    dom.authHeading.textContent = setup ? t("Set up admin account") : t("Sign in");
    dom.authSub.textContent = setup
      ? t("No admin account exists yet. Create the single administrator for this console.")
      : t("Enter admin credentials to manage proxy hosts, certificates and WAF policy.");
    setAuthError("");
    setFieldError(dom.setupValidation, "");
    const target = document.getElementById(setup ? "setup-username" : "login-username");
    if (target) target.focus();
  }

  function setAuthError(message) {
    if (!message) {
      dom.authError.hidden = true;
      dom.authError.textContent = "";
      return;
    }
    dom.authError.textContent = t(message);
    dom.authError.hidden = false;
  }

  function showShell() {
    dom.boot.hidden = true;
    dom.auth.hidden = true;
    dom.shell.hidden = false;
    dom.userLabel.textContent = state.username || "admin";
    const role = state.role || "admin";
    if (dom.roleBadge) {
      dom.roleBadge.textContent = t(role);
      dom.roleBadge.className = `badge badge-${role === "admin" ? "ok" : role === "operator" ? "info" : "neutral"}`;
    }
  }

  function bindAuthForms() {
    dom.setupForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(dom.setupValidation, "");
      setAuthError("");
      const usernameInput = document.getElementById("setup-username");
      const passwordInput = document.getElementById("setup-password");
      const confirmInput = document.getElementById("setup-confirm");
      const username = usernameInput.value.trim();
      const password = passwordInput.value;
      const confirm = confirmInput.value;
      if (!username) {
        setFieldError(dom.setupValidation, "Username is required.");
        usernameInput.focus();
        return;
      }
      if (password.length < 8) {
        setFieldError(dom.setupValidation, "Password must be at least 8 characters.");
        passwordInput.focus();
        return;
      }
      if (password !== confirm) {
        setFieldError(dom.setupValidation, "Passwords do not match.");
        confirmInput.focus();
        return;
      }
      const submit = document.getElementById("setup-submit");
      setPending(submit, true, "Creating account…", "Create admin account");
      try {
        const data = await api("/api/setup", {
          method: "POST",
          body: { username: username, password: password },
          skipAuthRedirect: true,
        });
        adoptSession(data);
        dom.setupForm.reset();
        showShell();
        navigate("dashboard");
        toast("Admin account created.", "ok");
      } catch (err) {
        setAuthError(err && err.message ? err.message : "Setup failed.");
      } finally {
        setPending(submit, false, "Creating account…", "Create admin account");
      }
    });

    dom.loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      setAuthError("");
      const usernameInput = document.getElementById("login-username");
      const passwordInput = document.getElementById("login-password");
      const username = usernameInput.value.trim();
      const password = passwordInput.value;
      if (!username || !password) {
        setAuthError("Enter both username and password.");
        (username ? passwordInput : usernameInput).focus();
        return;
      }
      const submit = document.getElementById("login-submit");
      setPending(submit, true, "Signing in…", "Sign in");
      try {
        const data = await api("/api/login", {
          method: "POST",
          body: { username: username, password: password },
          skipAuthRedirect: true,
        });
        adoptSession(data);
        dom.loginForm.reset();
        showShell();
        navigate("dashboard");
      } catch (err) {
        setAuthError(err && err.message ? err.message : "Sign in failed.");
      } finally {
        setPending(submit, false, "Signing in…", "Sign in");
      }
    });
  }

  function bindLogout() {
    dom.logoutBtn.addEventListener("click", async () => {
      dom.logoutBtn.disabled = true;
      try {
        await api("/api/logout", { method: "POST", skipAuthRedirect: true });
      } catch (err) {
        if (err.status !== 401) toast(err.message || "Logout failed.", "error");
      } finally {
        dom.logoutBtn.disabled = false;
        state.csrfToken = "";
        state.username = "";
        state.hosts = [];
        state.certs = [];
        state.settings = null;
        setVersion("");
        state.renderSeq += 1;
        closeActiveModal();
        clear(dom.viewRoot);
        showAuth("login");
      }
    });
  }

  /* ---------- Navigation ---------- */

  function parseRouteHash(rawHash) {
    const cleaned = String(rawHash || "").replace(/^#/, "").trim();
    if (!cleaned) return { view: "", settingsTab: "" };
    const [viewPart, tabPart] = cleaned.split("/");
    return {
      view: viewPart || "",
      settingsTab: tabPart && SETTINGS_TAB_IDS.includes(tabPart) ? tabPart : "",
    };
  }

  function updateNavCounts(counts) {
    if (!counts) return;
    for (const key of ["hosts", "certificates"]) {
      if (typeof counts[key] !== "number") continue;
      const badgeNode = document.querySelector(`[data-nav-count="${key}"]`);
      if (!badgeNode) continue;
      if (counts[key] > 0) {
        badgeNode.textContent = String(counts[key]);
        badgeNode.hidden = false;
      } else {
        badgeNode.textContent = "";
        badgeNode.hidden = true;
      }
    }
  }

  function closeMobileSidebar() {
    if (dom.sidebar) dom.sidebar.classList.remove("open");
    if (dom.sidebarBackdrop) dom.sidebarBackdrop.hidden = true;
  }

  function openMobileSidebar() {
    if (dom.sidebar) dom.sidebar.classList.add("open");
    if (dom.sidebarBackdrop) dom.sidebarBackdrop.hidden = false;
    if (dom.sidebarCloseBtn) dom.sidebarCloseBtn.focus();
  }

  function applySidebarCollapsed(collapsed) {
    if (!dom.shell) return;
    dom.shell.classList.toggle("sidebar-collapsed", Boolean(collapsed));
    if (dom.sidebarCollapseBtn) {
      dom.sidebarCollapseBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
      const label = t(collapsed ? "Expand sidebar" : "Collapse sidebar");
      dom.sidebarCollapseBtn.setAttribute("aria-label", label);
      dom.sidebarCollapseBtn.setAttribute("title", label);
    }
  }

  function initSidebar() {
    let savedCollapsed = false;
    try {
      savedCollapsed = localStorage.getItem("rwaf.sidebarCollapsed") === "1";
    } catch (err) {
      /* storage may be unavailable */
    }
    applySidebarCollapsed(savedCollapsed);
    if (dom.sidebarCollapseBtn) {
      dom.sidebarCollapseBtn.addEventListener("click", () => {
        const next = !dom.shell.classList.contains("sidebar-collapsed");
        applySidebarCollapsed(next);
        try {
          localStorage.setItem("rwaf.sidebarCollapsed", next ? "1" : "0");
        } catch (err) {
          /* storage may be unavailable */
        }
      });
    }
    if (dom.sidebarOpenBtn) {
      dom.sidebarOpenBtn.addEventListener("click", openMobileSidebar);
    }
    if (dom.sidebarCloseBtn) {
      dom.sidebarCloseBtn.addEventListener("click", closeMobileSidebar);
    }
    if (dom.sidebarBackdrop) {
      dom.sidebarBackdrop.addEventListener("click", closeMobileSidebar);
    }
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && dom.sidebar && dom.sidebar.classList.contains("open")) {
        closeMobileSidebar();
      }
    });
  }

  function updateNav(view) {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const btnView = btn.dataset.view;
      if (btnView === view) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
      const meta = VIEW_META[btnView];
      if (meta) btn.setAttribute("title", t(meta.label));
    });
    const meta = VIEW_META[view] || VIEW_META.dashboard;
    if (dom.topbarGroup) dom.topbarGroup.textContent = t(meta.group);
    if (dom.topbarView) dom.topbarView.textContent = t(meta.label);
    document.title = `${t(meta.label)} · ${t("rwaf — Admin Console")}`;
  }

  function openCommandPalette() {
    if (!state.authenticated || activeModal) return;
    const destinations = [
      ...Object.entries(VIEW_META)
        .filter(([view]) => view !== "settings")
        .map(([view, meta]) => ({
          label: meta.label,
          group: meta.group,
          keywords: `${view} ${meta.label} ${meta.group}`,
          action: () => navigate(view),
        })),
      ...SETTINGS_TABS.map((tab) => ({
        label: tab.label,
        group: "Settings",
        keywords: `settings ${tab.id} ${tab.label}`,
        action: () => navigate("settings", { settingsTab: tab.id }),
      })),
      {
        label: "WAF dry-run rule tester",
        group: "Settings / WAF & Rules",
        keywords: "waf test dry run simulator",
        action: () => navigate("settings", { settingsTab: "waf", scrollTo: "ops-tools-title" }),
      },
      {
        label: "Access Lists",
        group: "Settings / Access & Protection",
        keywords: "acl access list basic auth ip allow deny",
        action: () => navigate("settings", { settingsTab: "protection", scrollTo: "acl-panel-title" }),
      },
      {
        label: "Cache statistics",
        group: "Settings / HTTP & Cache",
        keywords: "cache purge stats http",
        action: () => navigate("settings", { settingsTab: "http", scrollTo: "cache-panel-title" }),
      },
      {
        label: "Config backup & restore",
        group: "Settings / System & RBAC",
        keywords: "backup restore json export import",
        action: () => navigate("settings", { settingsTab: "system", scrollTo: "br-panel-title" }),
      },
      {
        label: "Admin audit log",
        group: "Settings / System & RBAC",
        keywords: "audit log history",
        action: () => navigate("settings", { settingsTab: "system", scrollTo: "audit-panel-title" }),
      },
    ];
    if (state.role === "admin") {
      destinations.push({
        label: "Admin Users (RBAC)",
        group: "Settings / System & RBAC",
        keywords: "users rbac roles viewer operator admin",
        action: () => navigate("settings", { settingsTab: "system", scrollTo: "users-panel-title" }),
      });
    }

    const searchInput = el("input", {
      type: "text",
      class: "cmd-input",
      placeholder: "Jump to page or setting…",
      "aria-label": "Jump to page or setting…",
      "data-autofocus": true,
      spellcheck: false,
    });
    const listNode = el("div", { class: "cmd-list", role: "listbox" });
    let filtered = destinations.slice();
    let activeIdx = 0;

    let closePalette = () => {};
    function runItem(item) {
      if (!item) return;
      closePalette();
      item.action();
    }

    function renderItems() {
      clear(listNode);
      if (!filtered.length) {
        listNode.appendChild(el("p", { class: "cmd-empty", text: "No matching destinations." }));
        return;
      }
      if (activeIdx >= filtered.length) activeIdx = 0;
      filtered.forEach((item, idx) => {
        const btn = el(
          "button",
          {
            type: "button",
            role: "option",
            class: `cmd-item${idx === activeIdx ? " active" : ""}`,
            "aria-selected": idx === activeIdx ? "true" : "false",
            onclick: () => runItem(item),
          },
          el("span", { text: t(item.label) }),
          el("span", { class: "cmd-item-group", text: t(item.group) })
        );
        listNode.appendChild(btn);
      });
      const activeEl = listNode.children[activeIdx];
      if (activeEl && typeof activeEl.scrollIntoView === "function") {
        activeEl.scrollIntoView({ block: "nearest" });
      }
    }

    searchInput.addEventListener("input", () => {
      const q = searchInput.value.trim().toLowerCase();
      filtered = destinations.filter((item) => {
        if (!q) return true;
        const hay = `${item.keywords} ${t(item.label)} ${t(item.group)}`.toLowerCase();
        return hay.includes(q);
      });
      activeIdx = 0;
      renderItems();
    });

    searchInput.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        if (filtered.length) {
          activeIdx = (activeIdx + 1) % filtered.length;
          renderItems();
        }
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        if (filtered.length) {
          activeIdx = (activeIdx - 1 + filtered.length) % filtered.length;
          renderItems();
        }
      } else if (event.key === "Enter") {
        event.preventDefault();
        if (filtered[activeIdx]) runItem(filtered[activeIdx]);
      }
    });

    renderItems();
    const wrap = el(
      "div",
      { class: "cmd-search-wrap" },
      searchInput,
      listNode,
      el("p", { class: "cmd-hint", text: "Navigate with ↑↓ · Enter to open · Esc to close" })
    );
    const modal = openModal({ title: "Quick jump", bodyNode: wrap });
    closePalette = modal.close;
  }

  function navigate(view, opts) {
    const allowed = Object.keys(VIEW_META);
    const parsed = typeof view === "string" ? parseRouteHash(view) : { view: "", settingsTab: "" };
    const target = allowed.includes(parsed.view) ? parsed.view : "dashboard";
    const requestedTab =
      (opts && opts.settingsTab && SETTINGS_TAB_IDS.includes(opts.settingsTab)
        ? opts.settingsTab
        : parsed.settingsTab) || "";
    if (target === "settings" && requestedTab) {
      state.settingsTab = requestedTab;
    }
    state.view = target;
    const targetHash =
      target === "settings" ? `#settings/${state.settingsTab || "waf"}` : `#${target}`;
    if (!(opts && opts.fromHash) && window.location.hash !== targetHash) {
      window.location.hash = targetHash;
    }
    closeMobileSidebar();
    updateNav(target);
    closeActiveModal();
    const seq = ++state.renderSeq;
    clear(dom.viewRoot);
    const mount = el("div", { class: "view" });
    dom.viewRoot.appendChild(mount);
    const main = document.getElementById("main");
    if (target === "dashboard") renderDashboard(mount, seq);
    else if (target === "hosts") renderHosts(mount, seq);
    else if (target === "load-balancing") renderLoadBalancing(mount, seq);
    else if (target === "health-checks") renderHealthChecks(mount, seq);
    else if (target === "pooling") renderConnectionPooling(mount, seq);
    else if (target === "rate-limit") renderRateLimiting(mount, seq);
    else if (target === "honeypot") renderHoneypot(mount, seq);
    else if (target === "bots") renderBots(mount, seq);
    else if (target === "certificates") renderCertificates(mount, seq);
    else if (target === "logs") renderLogs(mount, seq, opts);
    else renderSettings(mount, seq, { scrollTo: opts && opts.scrollTo });
    if (main) main.focus({ preventScroll: true });
  }

  function bindNav() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.dataset.view) navigate(btn.dataset.view);
      });
    });
    if (dom.cmdPaletteBtn) {
      dom.cmdPaletteBtn.addEventListener("click", openCommandPalette);
    }
    document.addEventListener("keydown", (event) => {
      if ((event.ctrlKey || event.metaKey) && String(event.key).toLowerCase() === "k") {
        if (!state.authenticated || activeModal) return;
        event.preventDefault();
        openCommandPalette();
      }
    });
    window.addEventListener("hashchange", () => {
      if (!state.authenticated) return;
      const parsed = parseRouteHash(window.location.hash);
      if (!parsed.view) return;
      const sameView = parsed.view === state.view;
      const sameTab =
        parsed.view !== "settings" ||
        !parsed.settingsTab ||
        parsed.settingsTab === state.settingsTab;
      if (!sameView || !sameTab) {
        navigate(window.location.hash, { fromHash: true });
      }
    });
  }

  /* ---------- Shared render parts ---------- */

  function pageHeader(eyebrow, title, subtitle, actions) {
    return el(
      "header",
      { class: "page-head" },
      el(
        "div",
        { class: "page-head-text" },
        el("p", { class: "eyebrow", text: eyebrow }),
        el("h1", { text: title }),
        subtitle ? el("p", { class: "page-sub", text: subtitle }) : null
      ),
      actions ? el("div", { class: "page-actions" }, actions) : null
    );
  }

  function loadingBlock(label) {
    return el(
      "div",
      { class: "loading", role: "status", "aria-live": "polite" },
      el("span", { class: "spinner", "aria-hidden": "true" }),
      el("span", { text: label || "Loading…" })
    );
  }

  function errorBlock(message, onRetry) {
    return el(
      "div",
      { class: "alert alert-error alert-block", role: "alert" },
      el(
        "div",
        { class: "alert-body" },
        el("strong", { text: "Request failed." }),
        el("span", { text: message })
      ),
      onRetry ? el("button", { type: "button", class: "btn btn-small", text: "Retry", onclick: onRetry }) : null
    );
  }

  function statCard(label, value, note, tone, onClick) {
    const tag = typeof onClick === "function" ? "button" : "div";
    const attrs = {
      class: `stat-card${tone ? ` stat-${tone}` : ""}${onClick ? " stat-card-link" : ""}`,
    };
    if (onClick) {
      attrs.type = "button";
      attrs.onclick = onClick;
    }
    return el(
      tag,
      attrs,
      el("span", { class: "stat-label", text: label }),
      el("span", { class: "stat-value", text: value }),
      el("span", { class: "stat-note", text: note })
    );
  }

  function domainsCell(domains) {
    const list = Array.isArray(domains) ? domains : [];
    if (!list.length) return el("span", { class: "dash", text: "—" });
    return el(
      "div",
      { class: "domain-list" },
      list.map((domain) => el("span", { class: "domain-chip", text: String(domain) }))
    );
  }

  function certTable(certs, onDelete) {
    const table = el("table", { class: "data-table" });
    table.appendChild(
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Domains" }),
          el("th", { scope: "col", text: "Source" }),
          el("th", { scope: "col", text: "Expires" }),
          el("th", { scope: "col", text: "Status" }),
          el("th", { scope: "col", text: "Last error" }),
          onDelete ? el("th", { scope: "col", class: "col-actions", text: "Actions" }) : null
        )
      )
    );
    const tbody = el("tbody");
    for (const cert of certs) {
      const domains = Array.isArray(cert.domains) ? cert.domains : [];
      const label = domains.join(", ") || cert.id;
      const nowMs = Date.now();
      const expiryMs =
        typeof cert.not_after_unix === "number" ? cert.not_after_unix * 1000 : null;
      const isExpired = expiryMs !== null && expiryMs <= nowMs;
      const isExpiringSoon =
        cert.status === "active" &&
        expiryMs !== null &&
        !isExpired &&
        expiryMs - nowMs <= EXPIRY_SOON_MS;
      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", { class: "cell-domains" }, domainsCell(domains)),
          el(
            "td",
            null,
            badge(
              cert.source === "acme" ? "acme" : String(cert.source || "custom"),
              cert.source === "acme" ? "info" : "neutral"
            )
          ),
          el("td", { class: "mono", text: formatExpiry(cert.not_after_unix) }),
          el(
            "td",
            null,
            el(
              "span",
              { class: "waf-cell" },
              badge(String(cert.status || "unknown"), expiryTone(cert.status)),
              isExpired
                ? badge("Expired", "danger")
                : isExpiringSoon
                  ? badge("Expiring soon", "warn")
                  : null
            )
          ),
          el(
            "td",
            { class: "cell-error" },
            cert.last_error
              ? el("span", { class: "error-text", text: String(cert.last_error) })
              : el("span", { class: "dash", text: "—" })
          ),
          onDelete
            ? el(
                "td",
                { class: "col-actions" },
                el("button", {
                  type: "button",
                  class: "btn btn-small btn-danger-ghost",
                  text: "Delete",
                  "aria-label": tf("Delete certificate for {label}", { label: label }),
                  onclick: () => onDelete(cert),
                })
              )
            : null
        )
      );
    }
    table.appendChild(tbody);
    return el("div", { class: "table-wrap" }, table);
  }

  /* ---------- Dashboard ---------- */

  function updatePanel(currentVersion) {
    const panel = el("section", { class: "panel", "aria-labelledby": "update-title" });
    const statusBadge = badge("Checking…", "neutral");
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Maintenance" }),
          el("h2", { id: "update-title", text: "Software update" })
        ),
        statusBadge
      )
    );

    const currentValue = el("span", {
      class: "mono",
      text: currentVersion ? `v${currentVersion}` : "—",
    });
    const currentLine = el(
      "p",
      { class: "update-current" },
      el("span", { class: "muted", text: "Current version: " }),
      currentValue
    );
    const resultText = el("p", { class: "update-text", text: "Checking for updates…" });
    const summaryRow = el("div", { class: "update-summary" }, currentLine, resultText);
    const feedback = el("div", {
      class: "alert",
      role: "status",
      "aria-live": "polite",
      hidden: true,
    });
    const updateBtn = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Update",
      disabled: true,
      title: "Checking for updates…",
    });
    const checkBtn = el("button", { type: "button", class: "btn", text: "Check for updates" });
    const actions = el("div", { class: "form-actions update-actions" }, updateBtn, checkBtn);
    panel.appendChild(
      el("div", { class: "form-body update-body" }, summaryRow, actions, feedback)
    );

    let updateAvailable = false;
    let updateIdleLabel = "Update";
    let updateTargetLabel = "latest";

    function setStatusBadge(label, tone) {
      statusBadge.className = `badge badge-${tone || "neutral"}`;
      statusBadge.textContent = t(label);
    }

    function showFeedback(message, tone) {
      if (!message) {
        feedback.hidden = true;
        feedback.textContent = "";
        feedback.className = "alert";
        return;
      }
      feedback.className = `alert alert-${tone || "info"}`;
      feedback.textContent = t(message);
      feedback.hidden = false;
    }

    let checkingUpdates = false;
    async function checkForUpdates() {
      if (checkingUpdates) return;
      checkingUpdates = true;
      updateAvailable = false;
      showFeedback("", "info");
      setStatusBadge("Checking…", "neutral");
      resultText.textContent = t("Checking for updates…");
      updateBtn.textContent = t("Update");
      updateBtn.disabled = true;
      updateBtn.setAttribute("title", t("Checking for updates…"));
      setPending(checkBtn, true, "Checking…", "Check for updates");
      try {
        const info = await api("/api/update/status");
        if (!panel.isConnected) return;
        if (info && typeof info.current_version === "string" && info.current_version) {
          setVersion(info.current_version);
          currentValue.textContent = `v${info.current_version}`;
        }
        if (info && info.error) {
          setStatusBadge("Check failed", "danger");
          resultText.textContent = "";
          updateBtn.textContent = t("Update");
          updateBtn.disabled = true;
          updateBtn.setAttribute("title", t("No newer release available."));
          showFeedback(tf("Could not check for updates: {error}", { error: info.error }), "warn");
          return;
        }
        if (info && info.update_available) {
          const latest = info.latest_version ? `v${info.latest_version}` : t("a newer release");
          updateAvailable = true;
          updateTargetLabel = latest;
          updateIdleLabel = tf("Update to {version}", { version: info.latest_version || "latest" });
          setStatusBadge("Update available", "warn");
          resultText.textContent = tf("Latest version: {latest}", { latest: latest });
          updateBtn.textContent = updateIdleLabel;
          updateBtn.disabled = false;
          updateBtn.removeAttribute("title");
        } else {
          setStatusBadge("Up to date", "ok");
          resultText.textContent = t("You are on the latest version.");
          updateBtn.textContent = t("Update");
          updateBtn.disabled = true;
          updateBtn.setAttribute("title", t("No newer release available."));
        }
      } catch (err) {
        if (err.status === 401 || !panel.isConnected) return;
        setStatusBadge("Check failed", "danger");
        resultText.textContent = "";
        updateBtn.textContent = t("Update");
        updateBtn.disabled = true;
        updateBtn.setAttribute("title", t("No newer release available."));
        showFeedback(
          tf("Could not check for updates: {error}", { error: err.message || t("request failed") }),
          "warn"
        );
      } finally {
        checkingUpdates = false;
        setPending(checkBtn, false, "Checking…", "Check for updates");
      }
    }

    checkBtn.addEventListener("click", () => {
      void checkForUpdates();
    });

    updateBtn.addEventListener("click", async () => {
      if (!updateAvailable) return;
      const targetLabel = updateTargetLabel;
      const confirmed = await confirmDialog({
        title: "Install update",
        message: tf(
          "Download and replace the running rwaf binary with {target}? Managed Linux services restart automatically; other setups need a manual restart.",
          { target: targetLabel }
        ),
        confirmLabel: "Update now",
        danger: false,
      });
      if (!confirmed) return;
      showFeedback("Downloading and applying update…", "info");
      setPending(updateBtn, true, "Updating…", updateIdleLabel);
      checkBtn.disabled = true;
      try {
        const result = await api("/api/update", { method: "POST" });
        if (!result) throw new Error("Empty update response.");
        if (result.updated) {
          const versionLabel = result.version ? `v${result.version}` : t("the new version");
          let message = tf("Updated to {version}.", { version: versionLabel });
          if (result.message && !result.restarting) {
            const detail = String(result.message).trim();
            message += detail.endsWith(".") ? ` ${detail}` : ` ${detail}.`;
          }
          updateAvailable = false;
          setStatusBadge("Up to date", "ok");
          updateBtn.setAttribute("title", t("No newer release available."));
          if (result.restarting) {
            message += " " + t("Restarting rwaf service automatically…");
            showFeedback(message, "ok");
            toast("Update installed — rwaf is restarting.", "ok");
            const waitForRestart = async () => {
              try {
                const session = await api("/api/session", { skipAuthRedirect: true });
                if (session && session.authenticated === false) {
                  window.location.reload();
                  return;
                }
              } catch (err) {
                /* service is restarting */
              }
              window.setTimeout(waitForRestart, 1500);
            };
            window.setTimeout(waitForRestart, 1500);
          } else {
            if (result.restart_required) {
              message += " " + t("Restart rwaf (systemctl restart rwaf, rc-service rwaf restart, or Restart-ScheduledTask rwaf) to apply.");
            }
            showFeedback(message, "ok");
            toast("Update installed — restart rwaf to apply.", "ok");
          }
        } else {
          updateAvailable = false;
          setStatusBadge("Up to date", "ok");
          updateBtn.setAttribute("title", t("No newer release available."));
          showFeedback(result.message || "Already up to date.", "info");
          toast("Already up to date.", "ok");
        }
      } catch (err) {
        if (err.status === 401) return;
        showFeedback(tf("Update failed: {error}", { error: err.message || t("request failed") }), "error");
      } finally {
        checkBtn.disabled = false;
        setPending(updateBtn, false, "Updating…", updateAvailable ? updateIdleLabel : "Update");
        updateBtn.disabled = !updateAvailable;
      }
    });

    window.setTimeout(() => {
      void checkForUpdates();
    }, 0);

    return panel;
  }

  async function renderDashboard(mount, seq) {
    mount.appendChild(pageHeader("Overview", "Dashboard", "Live edge proxy and certificate status."));
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading overview…"));

    let status;
    let certs;
    let recentBlocks;
    try {
      const results = await Promise.all([
        api("/api/status"),
        api("/api/certificates"),
        api("/api/logs?action=block&limit=5"),
      ]);
      status = results[0];
      certs = results[1];
      recentBlocks = results[2];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load dashboard.", () => navigate("dashboard")));
      return;
    }
    if (seq !== state.renderSeq) return;

    const currentVersion =
      status && typeof status.version === "string" ? status.version.trim() : "";
    setVersion(currentVersion);

    const certList = Array.isArray(certs) ? certs : [];
    const recentAttackEntries =
      recentBlocks && Array.isArray(recentBlocks.entries) ? recentBlocks.entries : [];
    state.certs = certList;
    updateNavCounts({
      hosts: status && typeof status.hosts === "number" ? status.hosts : undefined,
      certificates: status && typeof status.certificates === "number" ? status.certificates : certList.length,
    });
    const nowMs = Date.now();
    const expiring = certList
      .filter(
        (cert) =>
          typeof cert.not_after_unix === "number" &&
          cert.not_after_unix * 1000 - nowMs <= EXPIRY_SOON_MS
      )
      .sort((a, b) => a.not_after_unix - b.not_after_unix);

    clear(body);
    body.appendChild(
      el(
        "div",
        { class: "stat-grid" },
        statCard(
          "Proxy hosts",
          String(status && status.hosts != null ? status.hosts : 0),
          "routes on the edge",
          "",
          () => navigate("hosts")
        ),
        statCard(
          "Certificates",
          String(status && status.certificates != null ? status.certificates : 0),
          "stored TLS records",
          "",
          () => navigate("certificates")
        ),
        statCard(
          tf("Expiring ≤ {days} days", { days: EXPIRY_SOON_DAYS }),
          String(expiring.length),
          expiring.length ? "action recommended" : "all clear",
          expiring.length ? "warn" : "ok",
          () => navigate("certificates")
        ),
        statCard(
          "Total requests",
          String(status && status.total_requests != null ? status.total_requests : 0),
          "all traffic logged",
          "info",
          () => navigate("logs")
        ),
        statCard(
          "Blocked requests",
          String(status && status.blocked_requests != null ? status.blocked_requests : 0),
          "403 / 429 / 413",
          status && status.blocked_requests > 0 ? "danger" : "ok",
          () => navigate("logs")
        ),
        statCard(
          "Monitored requests",
          String(status && status.monitored_requests != null ? status.monitored_requests : 0),
          "log only",
          "info",
          () => navigate("logs")
        ),
        statCard(
          "Dropped log / syslog",
          `${status && status.log_dropped_disk_writes ? status.log_dropped_disk_writes : 0} / ${status && status.syslog_dropped_messages ? status.syslog_dropped_messages : 0} / ${status && status.syslog_errors ? status.syslog_errors : 0}`,
          "disk / queue / errors",
          status &&
            ((status.log_dropped_disk_writes || 0) > 0 ||
              (status.syslog_dropped_messages || 0) > 0 ||
              (status.syslog_errors || 0) > 0)
            ? "warn"
            : "ok"
        )
      )
    );

    body.appendChild(updatePanel(currentVersion));

    const panel = el("section", { class: "panel", "aria-labelledby": "expiring-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Certificate watch" }),
          el("h2", {
            id: "expiring-title",
            text: tf("Certificates expiring within {days} days", { days: EXPIRY_SOON_DAYS }),
          })
        ),
        el("button", { type: "button", class: "btn btn-small", text: "Refresh", onclick: () => navigate("dashboard") })
      )
    );

    if (!expiring.length) {
      panel.appendChild(
        el(
          "div",
          { class: "empty-state empty-ok" },
          el("span", { class: "empty-mark", "aria-hidden": "true", text: "OK" }),
          el("p", { text: "No certificates expiring soon." }),
          el("p", { class: "muted", text: "All stored certificates are valid for more than 30 days." })
        )
      );
    } else {
      const table = el("table", { class: "data-table" });
      table.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col", text: "Domains" }),
            el("th", { scope: "col", text: "Expires" }),
            el("th", { scope: "col", text: "Remaining" }),
            el("th", { scope: "col", text: "Status" })
          )
        )
      );
      const tbody = el("tbody");
      for (const cert of expiring) {
        const days = Math.ceil((cert.not_after_unix * 1000 - nowMs) / 86400000);
        const remaining =
          days < 0
            ? tf("expired {days}d ago", { days: Math.abs(days) })
            : days === 0
              ? t("expires today")
              : tf("in {days} days", { days: days });
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "cell-domains" }, domainsCell(cert.domains)),
            el("td", { class: "mono", text: formatExpiry(cert.not_after_unix) }),
            el("td", { class: "mono", text: remaining }),
            el("td", null, badge(String(cert.status || "unknown"), days <= 0 ? "danger" : "warn"))
          )
        );
      }
      table.appendChild(tbody);
      panel.appendChild(el("div", { class: "table-wrap" }, table));
    }
    body.appendChild(panel);

    const attacksPanel = el("section", { class: "panel", "aria-labelledby": "recent-attacks-title" });
    attacksPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Security watch" }),
          el("h2", { id: "recent-attacks-title", text: "Recent attacks" })
        ),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Open logs",
          onclick: () => navigate("logs"),
        })
      )
    );
    if (!recentAttackEntries.length) {
      attacksPanel.appendChild(
        el(
          "div",
          { class: "empty-state empty-ok" },
          el("span", { class: "empty-mark", "aria-hidden": "true", text: "OK" }),
          el("p", { text: "No blocked requests logged yet." }),
          el("p", { class: "muted", text: "Blocked attacks and WAF detections will appear here." })
        )
      );
    } else {
      const table = el("table", { class: "data-table" });
      table.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col", text: "Time" }),
            el("th", { scope: "col", text: "Status" }),
            el("th", { scope: "col", text: "Client IP" }),
            el("th", { scope: "col", text: "Host" }),
            el("th", { scope: "col", text: "Request" }),
            el("th", { scope: "col", text: "Reason / Rules" })
          )
        )
      );
      const tbody = el("tbody");
      for (const entry of recentAttackEntries) {
        const rules = Array.isArray(entry.matched_rules) && entry.matched_rules.length
          ? `${entry.reason} · ${entry.matched_rules.join(", ")}`
          : String(entry.reason || "—");
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "mono", text: formatLogTime(entry.timestamp_unix) }),
            el("td", { class: "mono", text: String(entry.status || 0) }),
            el("td", { class: "mono", text: String(entry.client_ip || "—") }),
            el("td", { class: "mono", text: String(entry.host || "—") }),
            el("td", { class: "mono cell-path", text: `${entry.method || "GET"} ${entry.path || "/"}` }),
            el("td", { class: "mono cell-rules", text: entry.risk_score ? `${rules} (${entry.risk_score})` : rules })
          )
        );
      }
      table.appendChild(tbody);
      attacksPanel.appendChild(el("div", { class: "table-wrap" }, table));
    }
    body.appendChild(attacksPanel);
  }

  /* ---------- Proxy Hosts ---------- */

  function hostTable(hosts, certs, handlers) {
    const table = el("table", { class: "data-table" });
    table.appendChild(
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Domains" }),
          el("th", { scope: "col", text: "Upstream" }),
          el("th", { scope: "col", text: "Certificate" }),
          el("th", { scope: "col", text: "WAF" }),
          el("th", { scope: "col", text: "Status" }),
          el("th", { scope: "col", class: "col-actions", text: "Actions" })
        )
      )
    );
    const tbody = el("tbody");
    for (const host of hosts) {
      const domains = Array.isArray(host.domains) ? host.domains : [];
      const domainLabel = domains.join(", ") || host.id;
      const hostType = host.host_type || "proxy";
      const extraCount = Array.isArray(host.extra_upstreams) ? host.extra_upstreams.length : 0;
      const pathCount = Array.isArray(host.path_routes) ? host.path_routes.length : 0;
      const hasMtls = Boolean(host.upstream_tls && host.upstream_tls.has_client_key);
      const hasCustomTls = Boolean(host.upstream_tls && !hasMtls);
      const lbBadge =
        hostType === "proxy" &&
        host.lb_algorithm &&
        host.lb_algorithm !== "weighted_round_robin"
          ? badge(host.lb_algorithm === "least_connections" ? "least-conn" : "ip-hash", "info")
          : null;
      let upstreamCell;
      if (hostType === "redirect") {
        upstreamCell = el(
          "span",
          { class: "upstream-cell" },
          badge(`${host.redirect_status || 301}`, "info"),
          el("span", { text: `→ ${host.redirect_to || ""}` }),
          host.force_https ? badge("HTTPS→", "info") : null,
          host.cors && host.cors.enabled ? badge("CORS", "info") : null
        );
      } else if (hostType === "block404") {
        upstreamCell = el(
          "span",
          { class: "upstream-cell" },
          badge("404", "warn"),
          el("span", { text: "404 Not Found" }),
          host.force_https ? badge("HTTPS→", "info") : null,
          host.cors && host.cors.enabled ? badge("CORS", "info") : null
        );
      } else {
        const upstream = `${host.scheme || "http"}://${host.upstream_host}:${host.upstream_port}${extraCount ? ` (+${extraCount})` : ""}`;
        upstreamCell = el(
          "span",
          { class: "upstream-cell" },
          el("span", { text: upstream }),
          host.force_https ? badge("HTTPS→", "info") : null,
          pathCount ? badge(`+${pathCount} path`, "info") : null,
          lbBadge,
          host.cors && host.cors.enabled ? badge("CORS", "info") : null,
          hasMtls ? badge("mTLS", "ok") : hasCustomTls ? badge("custom TLS", "info") : null
        );
      }
      const cert = host.certificate_id
        ? certs.find((item) => item.id === host.certificate_id)
        : null;
      let certNode;
      if (!host.certificate_id) {
        certNode = el("span", { class: "dash", text: "none" });
      } else if (cert) {
        const certDomains = Array.isArray(cert.domains) ? cert.domains.join(", ") : "";
        certNode = el(
          "span",
          { class: "mono cert-cell", title: tf("Certificate ID: {id}", { id: cert.id }) },
          el("span", { text: certDomains || cert.id }),
          badge(String(cert.status || "unknown"), expiryTone(cert.status))
        );
      } else {
        certNode = el("span", { class: "mono", text: host.certificate_id });
      }

      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", { class: "cell-domains" }, domainsCell(domains)),
          el("td", { class: "cell-upstream" }, upstreamCell),
          el("td", null, certNode),
          el(
            "td",
            null,
            el(
              "span",
              { class: "waf-cell" },
              badge(host.waf_enabled ? "on" : "off", host.waf_enabled ? "ok" : "neutral"),
              host.waf_enabled && host.waf_policy ? badge("custom", "info") : null
            )
          ),
          el(
            "td",
            null,
            badge(host.enabled === false ? "disabled" : "enabled", host.enabled === false ? "warn" : "ok")
          ),
          el(
            "td",
            { class: "col-actions" },
            el(
              "div",
              { class: "row-actions" },
              el("button", {
                type: "button",
                class: "btn btn-small",
                text: host.enabled === false ? "Enable" : "Disable",
                "aria-label":
                  host.enabled === false
                    ? tf("Enable proxy host {label}", { label: domainLabel })
                    : tf("Disable proxy host {label}", { label: domainLabel }),
                onclick: () => handlers.onToggle(host),
              }),
              el("button", {
                type: "button",
                class: "btn btn-small",
                text: "Edit",
                "aria-label": tf("Edit proxy host {label}", { label: domainLabel }),
                onclick: () => handlers.onEdit(host),
              }),
              el("button", {
                type: "button",
                class: "btn btn-small btn-danger-ghost",
                text: "Delete",
                "aria-label": tf("Delete proxy host {label}", { label: domainLabel }),
                onclick: () => handlers.onDelete(host),
              })
            )
          )
        )
      );
    }
    table.appendChild(tbody);
    return el("div", { class: "table-wrap" }, table);
  }

  function normalizeDomainValue(value) {
    return String(value || "").trim().toLowerCase().replace(/\.+$/, "");
  }

  function domainPatternMatches(pattern, domain) {
    const normalizedPattern = normalizeDomainValue(pattern);
    const normalizedDomain = normalizeDomainValue(domain);
    if (!normalizedPattern || !normalizedDomain) return false;
    if (normalizedPattern === normalizedDomain) return true;
    if (!normalizedPattern.startsWith("*.")) return false;
    const suffix = normalizedPattern.slice(2);
    if (!suffix) return false;
    const marker = `.${suffix}`;
    if (!normalizedDomain.endsWith(marker)) return false;
    const prefix = normalizedDomain.slice(0, -marker.length);
    return Boolean(prefix) && !prefix.startsWith(".") && !prefix.endsWith(".") && !prefix.includes("..");
  }

  function certCoversDomains(cert, domains) {
    const patterns = Array.isArray(cert && cert.domains) ? cert.domains : [];
    return domains.every((domain) =>
      patterns.some((pattern) => domainPatternMatches(pattern, domain))
    );
  }

  function certsOverlapDomains(cert, domains) {
    const patterns = Array.isArray(cert && cert.domains) ? cert.domains : [];
    return domains.some((domain) =>
      patterns.some(
        (pattern) =>
          domainPatternMatches(pattern, domain) || domainPatternMatches(domain, pattern)
      )
    );
  }

  function certOptionText(cert) {
    const domains = Array.isArray(cert.domains) ? cert.domains.join(", ") : "";
    const source = cert.source === "acme" ? t("acme") : t(String(cert.source || "custom"));
    const status = t(String(cert.status || "unknown"));
    return `${domains || cert.id} — ${source} · ${status}`;
  }

  const BUILTIN_CATEGORIES = [
    { key: "sqli", label: "SQL Injection (SQLi)" },
    { key: "xss", label: "Cross-Site Scripting (XSS)" },
    { key: "lfi", label: "Path Traversal / File Leak (LFI)" },
    { key: "rce", label: "Command Execution (RCE)" },
    { key: "scanner", label: "Scanner Bots" },
    { key: "ssrf", label: "SSRF Protection" },
    { key: "xxe", label: "XML External Entity (XXE)" },
    { key: "ssti", label: "Template Injection (SSTI)" },
    { key: "jndi", label: "JNDI / Log4Shell" },
    { key: "nosqli", label: "NoSQL Injection" },
    { key: "protocol", label: "Protocol Anomalies" },
  ];

  function createCategoryCheckboxes(disabledList, idPrefix) {
    const disabledSet = new Set(
      (Array.isArray(disabledList) ? disabledList : []).map((c) => String(c).toLowerCase())
    );
    const inputs = {};
    const container = el("div", { class: "cat-grid" });
    for (const cat of BUILTIN_CATEGORIES) {
      const box = el("input", { id: `${idPrefix}-${cat.key}`, type: "checkbox" });
      box.checked = !disabledSet.has(cat.key);
      inputs[cat.key] = box;
      container.appendChild(checkboxField(cat.label, box));
    }
    return {
      container,
      getDisabled() {
        return BUILTIN_CATEGORIES.filter((cat) => !inputs[cat.key].checked).map((cat) => cat.key);
      },
    };
  }

  function createRulesEditor(initialRules, emptyText) {
    const rulesTbody = el("tbody");
    const emptyRulesRow = el(
      "tr",
      { class: "empty-row" },
      el(
        "td",
        { colspan: "9" },
        el("span", {
          class: "muted",
          text: emptyText || "No custom rules yet. Built-in protections stay active in Auto mode.",
        })
      )
    );

    function refreshEmpty() {
      const hasRows = rulesTbody.querySelectorAll("tr.rule-row").length > 0;
      if (hasRows && emptyRulesRow.parentNode) emptyRulesRow.remove();
      if (!hasRows && !emptyRulesRow.parentNode) rulesTbody.appendChild(emptyRulesRow);
    }

    function addRuleRow(rule, focusId) {
      const idInput = el("input", {
        type: "text",
        "data-field": "id",
        "aria-label": "Rule ID",
        spellcheck: false,
        autocomplete: "off",
      });
      idInput.value = rule && rule.id ? rule.id : "";
      const categoryInput = el("input", {
        type: "text",
        "data-field": "category",
        "aria-label": "Rule category",
        spellcheck: false,
        autocomplete: "off",
      });
      categoryInput.value = rule && rule.category ? rule.category : "";
      const kindSelect = el(
        "select",
        { "data-field": "kind", "aria-label": "Rule kind" },
        el("option", { value: "literal", text: "literal" }),
        el("option", { value: "regex", text: "regex" })
      );
      kindSelect.value = rule && rule.kind === "regex" ? "regex" : "literal";
      const targetOptions = ["any", "path", "query", "headers", "user_agent", "referer", "cookie", "body"];
      const targetSelect = el(
        "select",
        { "data-field": "target", "aria-label": "Rule target" },
        targetOptions.map((opt) => el("option", { value: opt, text: opt }))
      );
      targetSelect.value =
        rule && targetOptions.includes(rule.target) ? rule.target : "any";
      const patternInput = el("input", {
        type: "text",
        "data-field": "pattern",
        "aria-label": "Rule pattern",
        spellcheck: false,
        autocomplete: "off",
      });
      patternInput.value = rule && rule.pattern ? rule.pattern : "";
      const scoreInput = el("input", {
        type: "number",
        min: "1",
        step: "1",
        "data-field": "score",
        "aria-label": "Rule score",
      });
      scoreInput.value = String(rule && rule.score != null ? rule.score : 5);
      const paranoiaSelect = el(
        "select",
        { "data-field": "paranoia_level", "aria-label": "Paranoia level" },
        el("option", { value: "1", text: "1" }),
        el("option", { value: "2", text: "2" }),
        el("option", { value: "3", text: "3" }),
        el("option", { value: "4", text: "4" })
      );
      paranoiaSelect.value = String(
        rule && rule.paranoia_level != null ? rule.paranoia_level : 1
      );
      const transformsInput = el("input", {
        type: "text",
        "data-field": "transforms",
        "aria-label": "Transforms",
        spellcheck: false,
        autocomplete: "off",
        placeholder: "lowercase, url_decode_uni",
      });
      transformsInput.value =
        rule && Array.isArray(rule.transforms) ? rule.transforms.join(", ") : "";
      const removeBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        "aria-label": "Remove rule row",
        onclick: () => {
          row.remove();
          refreshEmpty();
        },
      });
      const row = el(
        "tr",
        { class: "rule-row" },
        el("td", null, idInput),
        el("td", null, categoryInput),
        el("td", null, kindSelect),
        el("td", null, targetSelect),
        el("td", { class: "cell-pattern" }, patternInput),
        el("td", null, scoreInput),
        el("td", null, paranoiaSelect),
        el("td", null, transformsInput),
        el("td", { class: "col-actions" }, removeBtn)
      );
      row.dataset.crsId = rule && rule.crs_id != null ? String(rule.crs_id) : "";
      rulesTbody.appendChild(row);
      refreshEmpty();
      if (focusId) idInput.focus();
    }

    const addButton = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Add rule",
      onclick: () =>
        addRuleRow({ id: "", category: "custom", kind: "literal", target: "any", pattern: "", score: 5 }, true),
    });

    const table = el(
      "table",
      { class: "data-table rules-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "ID" }),
          el("th", { scope: "col", text: "Category" }),
          el("th", { scope: "col", text: "Kind" }),
          el("th", { scope: "col", text: "Target" }),
          el("th", { scope: "col", text: "Pattern" }),
          el("th", { scope: "col", text: "Score" }),
          el("th", { scope: "col", text: "PL" }),
          el("th", { scope: "col", text: "Transforms" }),
          el("th", { scope: "col", class: "col-actions", text: "" })
        )
      ),
      rulesTbody
    );

    for (const rule of Array.isArray(initialRules) ? initialRules : []) addRuleRow(rule, false);
    refreshEmpty();

    return {
      node: el("div", { class: "table-wrap" }, table),
      addButton,
      addRules(rules) {
        const existing = new Set();
        rulesTbody.querySelectorAll("tr.rule-row").forEach((row) => {
          existing.add((row.querySelector('[data-field="id"]').value || "").trim());
        });
        let added = 0;
        let duplicates = 0;
        for (const rule of Array.isArray(rules) ? rules : []) {
          const id = rule && rule.id != null ? String(rule.id).trim() : "";
          if (existing.has(id)) {
            duplicates += 1;
            continue;
          }
          existing.add(id);
          addRuleRow(rule, false);
          added += 1;
        }
        refreshEmpty();
        return { added, duplicates };
      },
      collect() {
        const rules = [];
        rulesTbody.querySelectorAll("tr.rule-row").forEach((row, index) => {
          const id = (row.querySelector('[data-field="id"]').value || "").trim();
          const category = (row.querySelector('[data-field="category"]').value || "").trim();
          const kind = row.querySelector('[data-field="kind"]').value === "regex" ? "regex" : "literal";
          const target = row.querySelector('[data-field="target"]').value || "any";
          const pattern = row.querySelector('[data-field="pattern"]').value || "";
          const scoreRaw = (row.querySelector('[data-field="score"]').value || "").trim();
          const score = Number(scoreRaw);
          if (!Number.isInteger(score) || score < 1) {
            throw new Error(tf("Rule row {row}: score must be a positive integer.", { row: index + 1 }));
          }
          if (pattern === "") {
            throw new Error(tf("Rule row {row}: pattern must not be empty.", { row: index + 1 }));
          }
          const plRaw = (row.querySelector('[data-field="paranoia_level"]').value || "1").trim();
          const paranoiaLevel = Number(plRaw);
          if (!Number.isInteger(paranoiaLevel) || paranoiaLevel < 1 || paranoiaLevel > 4) {
            throw new Error(tf("Rule row {row}: paranoia level must be between 1 and 4.", { row: index + 1 }));
          }
          const transforms = (row.querySelector('[data-field="transforms"]').value || "")
            .split(/[,\s]+/)
            .map((value) => value.trim())
            .filter(Boolean);
          const rule = { id, category, kind, target, pattern, score, paranoia_level: paranoiaLevel };
          if (transforms.length) rule.transforms = transforms;
          const crsId = row.dataset.crsId;
          if (crsId && /^\d+$/.test(crsId)) rule.crs_id = Number(crsId);
          rules.push(rule);
        });
        return rules;
      },
    };
  }

  function splitNonEmptyLines(value) {
    return String(value || "")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  function validateBodyInspectionInputs(excludedInput, contentTypesInput, errorNode) {
    const excludedPaths = splitNonEmptyLines(excludedInput.value);
    for (const p of excludedPaths) {
      if (!p.startsWith("/")) {
        setFieldError(errorNode, tf("Excluded path '{path}' must start with '/'.", { path: p }));
        excludedInput.focus();
        return null;
      }
    }
    const contentTypes = splitNonEmptyLines(contentTypesInput.value);
    for (const ct of contentTypes) {
      if (/\s/.test(ct)) {
        setFieldError(errorNode, tf("Content type '{ct}' must not contain spaces.", { ct }));
        contentTypesInput.focus();
        return null;
      }
    }
    return { excludedPaths, contentTypes };
  }

  function openHostModal(host, onSaved) {
    const isEdit = Boolean(host);
    const certs = state.certs || [];
    const initialCert =
      isEdit && host.certificate_id
        ? certs.find((cert) => cert.id === host.certificate_id) || null
        : null;

    const domainsInput = el("textarea", {
      id: "host-domains",
      rows: "2",
      required: true,
      spellcheck: false,
      placeholder: "app.example.com, www.example.com",
      "data-autofocus": true,
    });
    if (isEdit) domainsInput.value = (host.domains || []).join(", ");

    const hostTypeSelect = el(
      "select",
      { id: "host-type" },
      el("option", { value: "proxy", text: "Reverse proxy" }),
      el("option", { value: "redirect", text: "HTTP redirect" }),
      el("option", { value: "block404", text: "404 Not Found" })
    );
    hostTypeSelect.value =
      isEdit && (host.host_type === "redirect" || host.host_type === "block404")
        ? host.host_type
        : "proxy";

    const forceHttpsCheckbox = el("input", { id: "host-force-https", type: "checkbox" });
    forceHttpsCheckbox.checked = Boolean(isEdit && host.force_https);

    const redirectToInput = el("input", {
      id: "host-redirect-to",
      type: "url",
      spellcheck: false,
      placeholder: "https://example.com",
    });
    if (isEdit && host.redirect_to) redirectToInput.value = host.redirect_to;

    const redirectStatusSelect = el(
      "select",
      { id: "host-redirect-status" },
      el("option", { value: "301", text: "301 Moved Permanently" }),
      el("option", { value: "302", text: "302 Found (temporary)" }),
      el("option", { value: "307", text: "307 Temporary Redirect" }),
      el("option", { value: "308", text: "308 Permanent Redirect" })
    );
    redirectStatusSelect.value = String(
      isEdit && [301, 302, 307, 308].includes(host.redirect_status)
        ? host.redirect_status
        : 301
    );

    const redirectPreservePathCheckbox = el("input", {
      id: "host-redirect-preserve-path",
      type: "checkbox",
    });
    redirectPreservePathCheckbox.checked = isEdit ? host.redirect_preserve_path !== false : true;

    const schemeSelect = el(
      "select",
      { id: "host-scheme" },
      el("option", { value: "http", text: "http" }),
      el("option", { value: "https", text: "https" })
    );
    if (isEdit && host.scheme === "https") schemeSelect.value = "https";
    const upstreamHttp2Checkbox = el("input", { id: "host-upstream-http2", type: "checkbox" });
    upstreamHttp2Checkbox.checked = Boolean(isEdit && host.upstream_http2);

    const hostInput = el("input", {
      id: "host-upstream-host",
      type: "text",
      placeholder: "127.0.0.1",
      spellcheck: false,
      autocomplete: "off",
    });
    if (isEdit) hostInput.value = host.upstream_host || "";

    const portInput = el("input", {
      id: "host-upstream-port",
      type: "number",
      min: "1",
      max: "65535",
      step: "1",
      placeholder: "8080",
    });
    if (isEdit && host.upstream_port) portInput.value = String(host.upstream_port);

    const upstreamHostHeaderInput = el("input", {
      id: "host-upstream-host-header",
      type: "text",
      spellcheck: false,
      placeholder: "$upstream or api.internal",
    });
    if (isEdit && host.upstream_host_header) {
      upstreamHostHeaderInput.value = host.upstream_host_header;
    }

    const hostCacheOverrideSelect = el(
      "select",
      { id: "host-cache-override" },
      el("option", { value: "inherit", text: "Inherit global" }),
      el("option", { value: "on", text: "Enabled" }),
      el("option", { value: "off", text: "Disabled" })
    );
    hostCacheOverrideSelect.value =
      isEdit && host.cache_enabled === true
        ? "on"
        : isEdit && host.cache_enabled === false
          ? "off"
          : "inherit";

    const hostCacheTtlInput = el("input", {
      id: "host-cache-ttl",
      type: "number",
      min: "1",
      max: "604800",
      placeholder: "Inherit",
    });
    if (isEdit && host.cache_ttl_secs != null) {
      hostCacheTtlInput.value = String(host.cache_ttl_secs);
    }

    const hostAccessListSelect = el(
      "select",
      { id: "host-access-list" },
      el("option", { value: "", text: "None (public)" })
    );
    const initialHostAclId = isEdit && host.access_list_id ? host.access_list_id : "";
    const pathRouteAclSelects = [];
    const populateAclSelect = (selectEl, lists, selectedId) => {
      clear(selectEl);
      selectEl.appendChild(el("option", { value: "", text: "None (public)" }));
      for (const item of lists) {
        selectEl.appendChild(el("option", { value: item.id, text: item.name }));
      }
      if (selectedId && !lists.some((item) => item.id === selectedId)) {
        selectEl.appendChild(el("option", { value: selectedId, text: selectedId }));
      }
      selectEl.value = selectedId || "";
    };
    let loadedAccessLists = [];
    api("/api/access-lists")
      .then((res) => {
        loadedAccessLists = res && Array.isArray(res.access_lists) ? res.access_lists : [];
        populateAclSelect(hostAccessListSelect, loadedAccessLists, hostAccessListSelect.value || initialHostAclId);
        for (const item of pathRouteAclSelects) {
          populateAclSelect(item.select, loadedAccessLists, item.select.value || item.initial);
        }
      })
      .catch(() => {
        /* ignore if unavailable */
      });

    const lbAlgorithmSelect = el(
      "select",
      { id: "host-lb-algorithm" },
      el("option", { value: "weighted_round_robin", text: "Weighted round-robin" }),
      el("option", { value: "least_connections", text: "Least connections" }),
      el("option", { value: "ip_hash", text: "IP hash (sticky)" })
    );
    lbAlgorithmSelect.value =
      isEdit &&
      (host.lb_algorithm === "least_connections" || host.lb_algorithm === "ip_hash")
        ? host.lb_algorithm
        : "weighted_round_robin";

    const passiveMaxFailsInput = el("input", {
      id: "host-passive-max-fails",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "3",
    });
    if (isEdit && host.passive_max_fails != null) {
      passiveMaxFailsInput.value = String(host.passive_max_fails);
    }

    const passiveFailTimeoutInput = el("input", {
      id: "host-passive-fail-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30",
    });
    if (isEdit && host.passive_fail_timeout_secs != null) {
      passiveFailTimeoutInput.value = String(host.passive_fail_timeout_secs);
    }

    const existingCustomHeaders = isEdit && host.custom_headers ? host.custom_headers : {};
    const formatHeaderRules = (rules) =>
      Array.isArray(rules) ? rules.map((r) => `${r.name}: ${r.value}`).join("\n") : "";
    const hasCustomHeaders =
      (Array.isArray(existingCustomHeaders.set_request_headers) &&
        existingCustomHeaders.set_request_headers.length > 0) ||
      (Array.isArray(existingCustomHeaders.remove_request_headers) &&
        existingCustomHeaders.remove_request_headers.length > 0) ||
      (Array.isArray(existingCustomHeaders.set_response_headers) &&
        existingCustomHeaders.set_response_headers.length > 0) ||
      (Array.isArray(existingCustomHeaders.remove_response_headers) &&
        existingCustomHeaders.remove_response_headers.length > 0);
    const customHeadersToggle = el("input", { id: "host-custom-headers-toggle", type: "checkbox" });
    customHeadersToggle.checked = hasCustomHeaders;
    const setReqHeadersInput = el("textarea", {
      id: "host-set-req-headers",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Edge-Env: prod",
    });
    setReqHeadersInput.value = formatHeaderRules(existingCustomHeaders.set_request_headers);
    const removeReqHeadersInput = el("textarea", {
      id: "host-rm-req-headers",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Internal-Token",
    });
    removeReqHeadersInput.value = Array.isArray(existingCustomHeaders.remove_request_headers)
      ? existingCustomHeaders.remove_request_headers.join("\n")
      : "";
    const setRespHeadersInput = el("textarea", {
      id: "host-set-resp-headers",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Served-By: rwaf",
    });
    setRespHeadersInput.value = formatHeaderRules(existingCustomHeaders.set_response_headers);
    const removeRespHeadersInput = el("textarea", {
      id: "host-rm-resp-headers",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Powered-By",
    });
    removeRespHeadersInput.value = Array.isArray(existingCustomHeaders.remove_response_headers)
      ? existingCustomHeaders.remove_response_headers.join("\n")
      : "";
    const customHeadersDetails = el(
      "div",
      { class: "host-tls-details", hidden: !hasCustomHeaders },
      field("Set request headers (Name: Value, one per line)", setReqHeadersInput),
      field("Remove request headers (one name per line)", removeReqHeadersInput),
      field("Set response headers (Name: Value, one per line)", setRespHeadersInput),
      field("Remove response headers (one name per line)", removeRespHeadersInput)
    );
    customHeadersToggle.addEventListener("change", () => {
      customHeadersDetails.hidden = !customHeadersToggle.checked;
    });

    const existingCors = isEdit && host.cors ? host.cors : {};
    const corsEnabledCheckbox = el("input", { id: "host-cors-enabled", type: "checkbox" });
    corsEnabledCheckbox.checked = Boolean(existingCors.enabled);
    const corsOriginsInput = el("textarea", {
      id: "host-cors-origins",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "https://app.example.com",
    });
    corsOriginsInput.value = Array.isArray(existingCors.allowed_origins)
      ? existingCors.allowed_origins.join("\n")
      : "";
    const corsMethodsInput = el("input", {
      id: "host-cors-methods",
      type: "text",
      spellcheck: false,
      class: "mono",
      placeholder: "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    });
    corsMethodsInput.value =
      Array.isArray(existingCors.allowed_methods) && existingCors.allowed_methods.length
        ? existingCors.allowed_methods.join(", ")
        : "GET, POST, PUT, PATCH, DELETE, OPTIONS";
    const corsHeadersInput = el("input", {
      id: "host-cors-headers",
      type: "text",
      spellcheck: false,
      class: "mono",
      placeholder: "Authorization, Content-Type",
    });
    corsHeadersInput.value = Array.isArray(existingCors.allowed_headers)
      ? existingCors.allowed_headers.join(", ")
      : "";
    const corsExposeInput = el("input", {
      id: "host-cors-expose",
      type: "text",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Request-Id",
    });
    corsExposeInput.value = Array.isArray(existingCors.expose_headers)
      ? existingCors.expose_headers.join(", ")
      : "";
    const corsCredentialsCheckbox = el("input", { id: "host-cors-credentials", type: "checkbox" });
    corsCredentialsCheckbox.checked = Boolean(existingCors.allow_credentials);
    const corsMaxAgeInput = el("input", {
      id: "host-cors-max-age",
      type: "number",
      min: "0",
      step: "1",
      placeholder: "600",
    });
    if (existingCors.max_age_secs != null) {
      corsMaxAgeInput.value = String(existingCors.max_age_secs);
    }
    const corsDetails = el(
      "div",
      { class: "host-tls-details", hidden: !corsEnabledCheckbox.checked },
      field(
        "Allowed origins (one per line)",
        corsOriginsInput,
        "Use exact origins like https://app.example.com or * (without credentials)."
      ),
      field("Allowed methods", corsMethodsInput),
      field("Allowed headers (comma or newline separated)", corsHeadersInput),
      field("Expose headers (comma or newline separated)", corsExposeInput),
      checkboxField(
        "Allow credentials",
        corsCredentialsCheckbox,
        "Cannot be combined with * in allowed origins."
      ),
      field("Preflight max age (s)", corsMaxAgeInput)
    );
    corsEnabledCheckbox.addEventListener("change", () => {
      corsDetails.hidden = !corsEnabledCheckbox.checked;
    });

    const sslCheckbox = el("input", { id: "host-ssl-enabled", type: "checkbox" });
    sslCheckbox.checked = Boolean(isEdit && host.certificate_id);

    const certSourceSelect = el(
      "select",
      { id: "host-cert-source" },
      el("option", { value: "letsencrypt", text: "Let's Encrypt (ACME)" }),
      el("option", { value: "manual", text: "Manual SSL certificate" })
    );
    certSourceSelect.value =
      isEdit && host.certificate_id && (!initialCert || initialCert.source !== "acme")
        ? "manual"
        : "letsencrypt";

    const manualCerts = certs.filter((cert) => cert.source !== "acme");
    const manualCertSelect = el("select", { id: "host-manual-cert" });
    for (const cert of manualCerts) {
      manualCertSelect.appendChild(
        el("option", { value: cert.id, text: certOptionText(cert) })
      );
    }
    if (isEdit && host.certificate_id && !initialCert) {
      manualCertSelect.appendChild(
        el("option", {
          value: host.certificate_id,
          text: `${host.certificate_id} ${t("(not found)")}`,
        })
      );
    }
    manualCertSelect.appendChild(
      el("option", { value: "__new__", text: "Upload new manual certificate…" })
    );
    if (isEdit && host.certificate_id && !initialCert) {
      manualCertSelect.value = host.certificate_id;
    } else if (isEdit && host.certificate_id && initialCert && initialCert.source !== "acme") {
      manualCertSelect.value = host.certificate_id;
    } else if (manualCerts.length) {
      manualCertSelect.value = manualCerts[0].id;
    } else {
      manualCertSelect.value = "__new__";
    }

    const manualCertInput = el("textarea", {
      id: "host-manual-cert-pem",
      rows: "4",
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder: "-----BEGIN CERTIFICATE-----",
    });
    const manualKeyInput = el("textarea", {
      id: "host-manual-key-pem",
      rows: "4",
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder: "-----BEGIN PRIVATE KEY-----",
    });

    const letsencryptNote = el(
      "div",
      { class: "alert alert-info", role: "note" },
      el("p", {
        text: "Saves the host and requests a Let's Encrypt (ACME HTTP-01) certificate for the domains above. Requires ACME email configured in Settings and port 80 reachable from the internet. An existing matching ACME certificate is reused.",
      })
    );

    const manualCertField = field(
      "Manual certificate",
      manualCertSelect,
      "Select an uploaded manual certificate or upload a new one."
    );
    const manualFields = el(
      "div",
      { class: "manual-cert-fields" },
      field(
        "Manual certificate PEM",
        manualCertInput,
        "PEM certificate chain covering the domains above."
      ),
      field(
        "Manual private key PEM",
        manualKeyInput,
        "Key material is stored in state and never returned by the API."
      )
    );

    const sslDetails = el(
      "div",
      { class: "ssl-details" },
      field(
        "Certificate source",
        certSourceSelect,
        "Choose automatic Let's Encrypt (ACME) issuance or a manual PEM certificate."
      ),
      letsencryptNote,
      manualCertField,
      manualFields
    );

    const enabledCheckbox = el("input", { id: "host-enabled", type: "checkbox" });
    enabledCheckbox.checked = isEdit ? host.enabled !== false : true;

    const wafCheckbox = el("input", { id: "host-waf", type: "checkbox" });
    wafCheckbox.checked = isEdit ? Boolean(host.waf_enabled) : true;

    const challengeCheckbox = el("input", { id: "host-challenge", type: "checkbox" });
    challengeCheckbox.checked = isEdit ? Boolean(host.challenge_enabled) : false;

    const maxBodyInput = el("input", {
      id: "host-max-body",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Inherit global",
    });
    if (isEdit && host.max_request_body_bytes != null) {
      maxBodyInput.value = String(host.max_request_body_bytes);
    }

    const extraUpstreamsInput = el("textarea", {
      id: "host-extra-upstreams",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "127.0.0.1:8081@3\n127.0.0.1:8082@1",
    });
    if (isEdit && Array.isArray(host.extra_upstreams) && host.extra_upstreams.length) {
      extraUpstreamsInput.value = host.extra_upstreams
        .map(formatWeightedUpstream)
        .join("\n");
    }

    const connectTimeoutInput = el("input", {
      id: "host-connect-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "5000",
    });
    if (isEdit && host.connect_timeout_ms != null) {
      connectTimeoutInput.value = String(host.connect_timeout_ms);
    }

    const readTimeoutInput = el("input", {
      id: "host-read-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30000",
    });
    if (isEdit && host.read_timeout_ms != null) {
      readTimeoutInput.value = String(host.read_timeout_ms);
    }

    const writeTimeoutInput = el("input", {
      id: "host-write-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30000",
    });
    if (isEdit && host.write_timeout_ms != null) {
      writeTimeoutInput.value = String(host.write_timeout_ms);
    }

    const healthCheckInput = el("input", {
      id: "host-hc-interval",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "10",
    });
    if (isEdit && host.health_check_interval_secs != null) {
      healthCheckInput.value = String(host.health_check_interval_secs);
    }
    const existingHealthHttp = isEdit && host.health_check_http ? host.health_check_http : null;
    const healthCheckPathInput = el("input", {
      id: "host-hc-path",
      type: "text",
      placeholder: "/healthz",
      spellcheck: false,
    });
    if (existingHealthHttp && existingHealthHttp.path) {
      healthCheckPathInput.value = existingHealthHttp.path;
    }
    const healthCheckStatusInput = el("input", {
      id: "host-hc-status",
      type: "number",
      min: "100",
      max: "599",
      step: "1",
      placeholder: "200-399",
    });
    if (existingHealthHttp && existingHealthHttp.expected_status != null) {
      healthCheckStatusInput.value = String(existingHealthHttp.expected_status);
    }
    const healthCheckHostInput = el("input", {
      id: "host-hc-host",
      type: "text",
      placeholder: "Host header (optional)",
      spellcheck: false,
    });
    if (existingHealthHttp && existingHealthHttp.host) {
      healthCheckHostInput.value = existingHealthHttp.host;
    }

    const existingPolicy = isEdit && host.waf_policy ? host.waf_policy : null;
    const hostWafCustomCheckbox = el("input", { id: "host-waf-custom", type: "checkbox" });
    hostWafCustomCheckbox.checked = Boolean(existingPolicy);

    const hwModeSelect = el(
      "select",
      { id: "hw-mode" },
      el("option", { value: "", text: "Inherit global setting" }),
      el("option", { value: "block", text: "Block" }),
      el("option", { value: "monitor", text: "Monitor (log only)" })
    );
    hwModeSelect.value = existingPolicy && existingPolicy.mode ? existingPolicy.mode : "";

    const hwThresholdInput = el("input", {
      id: "hw-threshold",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Inherit global",
    });
    if (existingPolicy && existingPolicy.threshold != null) {
      hwThresholdInput.value = String(existingPolicy.threshold);
    }
    const hwParanoiaInput = el("input", {
      id: "hw-paranoia",
      type: "number",
      min: "1",
      max: "4",
      step: "1",
      placeholder: "Inherit global",
    });
    if (existingPolicy && existingPolicy.paranoia_level != null) {
      hwParanoiaInput.value = String(existingPolicy.paranoia_level);
    }

    const hwRuleModeSelect = el(
      "select",
      { id: "hw-rule-mode" },
      el("option", { value: "", text: "Inherit global setting" }),
      el("option", { value: "auto", text: "Auto (built-in protections + custom rules)" }),
      el("option", { value: "custom_only", text: "Custom list only (ignore built-in rules)" })
    );
    hwRuleModeSelect.value =
      existingPolicy && existingPolicy.rule_mode ? existingPolicy.rule_mode : "";

    const hwOverrideCatsCheckbox = el("input", { id: "hw-override-cats", type: "checkbox" });
    hwOverrideCatsCheckbox.checked = Boolean(
      existingPolicy && Array.isArray(existingPolicy.disabled_builtin_categories)
    );
    const hwCats = createCategoryCheckboxes(
      existingPolicy ? existingPolicy.disabled_builtin_categories : [],
      "hw-cat"
    );

    const existingBi = existingPolicy && existingPolicy.body_inspection ? existingPolicy.body_inspection : null;
    const hwBiModeSelect = el(
      "select",
      { id: "hw-bi-mode" },
      el("option", { value: "", text: "Inherit global setting" }),
      el("option", { value: "auto", text: "Auto (form/JSON/text, skip uploads)" }),
      el("option", { value: "custom", text: "Custom list (selected content types only)" }),
      el("option", { value: "off", text: "Off (do not inspect request bodies)" })
    );
    hwBiModeSelect.value = existingBi && existingBi.mode ? existingBi.mode : "";

    const hwBiLimitInput = el("input", {
      id: "hw-bi-limit",
      type: "number",
      min: "1",
      max: "10485760",
      step: "1",
      placeholder: "Inherit global",
    });
    if (existingPolicy && existingPolicy.body_inspection_limit_bytes != null) {
      hwBiLimitInput.value = String(existingPolicy.body_inspection_limit_bytes);
    }

    const hwBiMultipartCheckbox = el("input", { id: "hw-bi-multipart", type: "checkbox" });
    hwBiMultipartCheckbox.checked = Boolean(existingBi && existingBi.inspect_multipart);
    const hwBiExcludedInput = el("textarea", {
      id: "hw-bi-excluded",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "/upload\n/media",
    });
    hwBiExcludedInput.value = existingBi && Array.isArray(existingBi.excluded_paths)
      ? existingBi.excluded_paths.join("\n")
      : "";

    const hwBiTypesInput = el("textarea", {
      id: "hw-bi-types",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "application/json\ntext/",
    });
    hwBiTypesInput.value = existingBi && Array.isArray(existingBi.content_types)
      ? existingBi.content_types.join("\n")
      : "";

    const hwBiExcludedField = field(
      "Excluded paths (one prefix per line)",
      hwBiExcludedInput,
      "Paths starting with these prefixes skip body inspection (e.g. /upload)."
    );
    const hwBiTypesField = field(
      "Allowed content types (one per line)",
      hwBiTypesInput,
      "Used only in Custom list mode (e.g. application/json, text/)."
    );
    const hwRulesEditor = createRulesEditor(
      existingPolicy ? existingPolicy.custom_rules : [],
      "No custom rules configured."
    );

    const hostWafCustomCheckWrap = checkboxField(
      "Customize WAF for this domain",
      hostWafCustomCheckbox,
      "Override global WAF mode, threshold, categories, body inspection, or rules just for this domain."
    );
    const hostWafDetails = el(
      "div",
      { class: "host-waf-details" },
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("WAF mode", hwModeSelect),
        field("Anomaly threshold", hwThresholdInput),
        field("Paranoia level", hwParanoiaInput),
        field("Rule mode", hwRuleModeSelect)
      ),
      checkboxField("Override built-in categories for this domain", hwOverrideCatsCheckbox),
      hwCats.container,
      el(
        "div",
        { class: "form-grid" },
        field("Body inspection mode", hwBiModeSelect),
        field("Body inspection limit (bytes)", hwBiLimitInput)
      ),
      hwBiExcludedField,
      hwBiTypesField,
      checkboxField(
        "Inspect multipart/form-data fields & filenames (skips binary uploads)",
        hwBiMultipartCheckbox,
        "Scans form field names, values, and filenames while skipping binary file payloads."
      ),
      el(
        "div",
        { class: "section-head" },
        el("h3", { text: "Domain custom rules" }),
        hwRulesEditor.addButton
      ),
      hwRulesEditor.node
    );

    const existingTls = isEdit && host.upstream_tls ? host.upstream_tls : null;
    const hostTlsToggle = el("input", { id: "host-tls-custom", type: "checkbox" });
    hostTlsToggle.checked = Boolean(existingTls);
    const tlsSniInput = el("input", {
      id: "host-tls-sni",
      type: "text",
      spellcheck: false,
      placeholder: "backend.internal",
    });
    if (existingTls && existingTls.sni) tlsSniInput.value = existingTls.sni;
    const tlsCaInput = el("textarea", {
      id: "host-tls-ca",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "-----BEGIN CERTIFICATE-----",
    });
    if (existingTls && existingTls.ca_pem) tlsCaInput.value = existingTls.ca_pem;
    const tlsInsecureCheckbox = el("input", { id: "host-tls-insecure", type: "checkbox" });
    tlsInsecureCheckbox.checked = Boolean(existingTls && existingTls.insecure_skip_verify);
    const tlsCertInput = el("textarea", {
      id: "host-tls-cert",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "-----BEGIN CERTIFICATE-----",
    });
    if (existingTls && existingTls.client_cert_pem) tlsCertInput.value = existingTls.client_cert_pem;
    const tlsKeyInput = el("textarea", {
      id: "host-tls-key",
      rows: "3",
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder:
        existingTls && existingTls.has_client_key
          ? t("Leave empty to keep the saved private key.")
          : "-----BEGIN PRIVATE KEY-----",
    });
    const hostTlsDetails = el(
      "div",
      { class: "host-tls-details", hidden: !existingTls },
      field(
        "Custom TLS SNI",
        tlsSniInput,
        "Optional hostname sent during the HTTPS handshake with the backend."
      ),
      field(
        "Backend CA certificate (PEM)",
        tlsCaInput,
        "Optional private CA bundle used to verify the backend certificate."
      ),
      checkboxField(
        "Skip backend TLS verification (insecure)",
        tlsInsecureCheckbox,
        "Disables backend certificate and hostname checks. Prefer Backend CA when possible."
      ),
      field("mTLS client certificate (PEM)", tlsCertInput),
      field(
        existingTls && existingTls.has_client_key
          ? `${t("mTLS client private key (PEM)")} (${t("Saved")})`
          : "mTLS client private key (PEM)",
        tlsKeyInput,
        existingTls && existingTls.has_client_key
          ? "Leave empty to keep the saved private key."
          : ""
      )
    );
    hostTlsToggle.addEventListener("change", () => {
      hostTlsDetails.hidden = !hostTlsToggle.checked;
    });

    const pathRoutesList = el("div", { class: "path-routes-editor" });
    const pathRouteEmpty = el("p", {
      class: "muted",
      text: "No path routes configured. All traffic uses the default upstream.",
    });
    const pathRouteEntries = [];

    function refreshPathRouteEmpty() {
      const hasAny = pathRouteEntries.length > 0;
      if (hasAny && pathRouteEmpty.parentNode) pathRouteEmpty.remove();
      if (!hasAny && !pathRouteEmpty.parentNode) pathRoutesList.appendChild(pathRouteEmpty);
    }

    function createRouteTlsEditor(existingTls) {
      const tls = existingTls || null;
      const toggle = el("input", { type: "checkbox" });
      toggle.checked = Boolean(tls);
      const sniInput = el("input", {
        type: "text",
        spellcheck: false,
        placeholder: "backend.internal",
      });
      if (tls && tls.sni) sniInput.value = tls.sni;
      const caInput = el("textarea", {
        rows: "2",
        spellcheck: false,
        class: "mono",
        placeholder: "-----BEGIN CERTIFICATE-----",
      });
      if (tls && tls.ca_pem) caInput.value = tls.ca_pem;
      const insecureCheckbox = el("input", {
        type: "checkbox",
        class: "route-tls-insecure",
      });
      insecureCheckbox.checked = Boolean(tls && tls.insecure_skip_verify);
      const certInput = el("textarea", {
        rows: "2",
        spellcheck: false,
        class: "mono",
        placeholder: "-----BEGIN CERTIFICATE-----",
      });
      if (tls && tls.client_cert_pem) certInput.value = tls.client_cert_pem;
      const keyInput = el("textarea", {
        rows: "2",
        spellcheck: false,
        autocomplete: "off",
        class: "mono",
        placeholder:
          tls && tls.has_client_key
            ? t("Leave empty to keep the saved private key.")
            : "-----BEGIN PRIVATE KEY-----",
      });
      const details = el(
        "div",
        { class: "host-tls-details route-tls-details", hidden: !tls },
        field("Custom TLS SNI", sniInput, "Optional hostname sent during the HTTPS handshake with the backend."),
        field(
          "Backend CA certificate (PEM)",
          caInput,
          "Optional private CA bundle used to verify the backend certificate."
        ),
        checkboxField(
          "Skip backend TLS verification (insecure)",
          insecureCheckbox,
          "Disables backend certificate and hostname checks. Prefer Backend CA when possible."
        ),
        field("mTLS client certificate (PEM)", certInput),
        field(
          tls && tls.has_client_key
            ? `${t("mTLS client private key (PEM)")} (${t("Saved")})`
            : "mTLS client private key (PEM)",
          keyInput,
          tls && tls.has_client_key ? "Leave empty to keep the saved private key." : ""
        )
      );
      toggle.addEventListener("change", () => {
        details.hidden = !toggle.checked;
      });
      return {
        toggle,
        sniInput,
        caInput,
        insecureCheckbox,
        certInput,
        keyInput,
        existing: tls,
        node: el(
          "div",
          { class: "route-tls-editor" },
          checkboxField(
            "Configure custom backend TLS / mTLS for this path",
            toggle,
            "Override SNI, trust a custom backend CA, or present an mTLS client certificate to this path's pool."
          ),
          details
        ),
      };
    }

    function addPathRouteRow(route) {
      const prefixInput = el("input", {
        type: "text",
        spellcheck: false,
        class: "mono",
        placeholder: "/api",
      });
      prefixInput.value = route && route.path_prefix ? route.path_prefix : "";
      const prSchemeSelect = el(
        "select",
        null,
        el("option", { value: "http", text: "http" }),
        el("option", { value: "https", text: "https" })
      );
      prSchemeSelect.value = route && route.scheme === "https" ? "https" : "http";
      const prHostInput = el("input", {
        type: "text",
        spellcheck: false,
        placeholder: "127.0.0.1",
      });
      prHostInput.value = route && route.upstream_host ? route.upstream_host : "";
      const prPortInput = el("input", {
        type: "number",
        min: "1",
        max: "65535",
        step: "1",
        placeholder: "8080",
      });
      prPortInput.value = route && route.upstream_port != null ? String(route.upstream_port) : "";
      const prExtraInput = el("input", {
        type: "text",
        spellcheck: false,
        class: "mono",
        placeholder: "127.0.0.1:8082, 127.0.0.1:8083",
      });
      if (route && Array.isArray(route.extra_upstreams) && route.extra_upstreams.length) {
        prExtraInput.value = route.extra_upstreams.map(formatWeightedUpstream).join(", ");
      }
      const prConnectInput = el("input", {
        type: "number",
        min: "1",
        step: "1",
        placeholder: "5000",
      });
      if (route && route.connect_timeout_ms != null) prConnectInput.value = String(route.connect_timeout_ms);
      const prReadInput = el("input", {
        type: "number",
        min: "1",
        step: "1",
        placeholder: "30000",
      });
      if (route && route.read_timeout_ms != null) prReadInput.value = String(route.read_timeout_ms);
      const prWriteInput = el("input", {
        type: "number",
        min: "1",
        step: "1",
        placeholder: "30000",
      });
      if (route && route.write_timeout_ms != null) prWriteInput.value = String(route.write_timeout_ms);
      const prWeightInput = el("input", {
        type: "number",
        min: "1",
        max: "1000",
        step: "1",
        placeholder: "1",
      });
      prWeightInput.value = String(route && route.upstream_weight != null ? route.upstream_weight : 1);
      const prHttp2Checkbox = el("input", { type: "checkbox" });
      prHttp2Checkbox.checked = Boolean(route && route.upstream_http2);
      const prStripPrefixCheckbox = el("input", { type: "checkbox" });
      prStripPrefixCheckbox.checked = Boolean(route && route.strip_prefix);
      const prRewritePrefixInput = el("input", {
        type: "text",
        spellcheck: false,
        class: "mono",
        placeholder: "/v2",
      });
      if (route && route.rewrite_prefix) prRewritePrefixInput.value = route.rewrite_prefix;
      const prHostHeaderInput = el("input", {
        type: "text",
        spellcheck: false,
        placeholder: "$upstream or api.internal",
      });
      if (route && route.upstream_host_header) {
        prHostHeaderInput.value = route.upstream_host_header;
      }
      const prAccessListSelect = el("select", null, el("option", { value: "", text: "Inherit host" }));
      const initialPrAclId = route && route.access_list_id ? route.access_list_id : "";
      populateAclSelect(prAccessListSelect, loadedAccessLists, initialPrAclId);
      prAccessListSelect.options[0].textContent = t("Inherit host");
      pathRouteAclSelects.push({ select: prAccessListSelect, initial: initialPrAclId });
      const routeTls = createRouteTlsEditor(route && route.upstream_tls ? route.upstream_tls : null);
      const entry = {
        prefixInput,
        prStripPrefixCheckbox,
        prRewritePrefixInput,
        prHostHeaderInput,
        prAccessListSelect,
        prSchemeSelect,
        prHostInput,
        prPortInput,
        prExtraInput,
        prConnectInput,
        prReadInput,
        prWriteInput,
        prWeightInput,
        prHttp2Checkbox,
        routeTls,
        existingRoute: route || null,
        row: null,
      };
      const removeBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        onclick: () => {
          const idx = pathRouteEntries.indexOf(entry);
          if (idx >= 0) pathRouteEntries.splice(idx, 1);
          entry.row.remove();
          refreshPathRouteEmpty();
        },
      });
      entry.row = el(
        "div",
        { class: "path-route-row" },
        el(
          "div",
          { class: "path-route-head" },
          el("span", { class: "eyebrow", text: "Path route" }),
          removeBtn
        ),
        el(
          "div",
          { class: "path-route-grid" },
          field("Path prefix", prefixInput),
          field("Scheme", prSchemeSelect),
          field("Upstream host", prHostInput),
          field("Upstream port", prPortInput)
        ),
        el(
          "div",
          { class: "form-grid" },
          field(
            "Rewrite prefix",
            prRewritePrefixInput,
            "Optional prefix prepended to the forwarded path (e.g. /v2). Enable 'Strip matched prefix' to replace the matched prefix."
          ),
          field(
            "Upstream Host header",
            prHostHeaderInput,
            "Optional override sent to the upstream. Use $upstream to forward the selected backend host:port."
          )
        ),
        checkboxField(
          "Strip matched prefix",
          prStripPrefixCheckbox,
          "Remove the matched path prefix before forwarding to the upstream."
        ),
        field("Access list", prAccessListSelect, "Optional override for this path prefix."),
        field(
          "Additional upstreams (host:port@weight)",
          prExtraInput,
          "Comma separated host:port or host:port@weight (weight 1–1000)."
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Weight", prWeightInput, "Primary upstream weight (1–1000)."),
          field("Connect timeout (ms)", prConnectInput, "Default 5000 ms."),
          field("Read timeout (ms)", prReadInput, "Default 30000 ms."),
          field("Write timeout (ms)", prWriteInput, "Default 30000 ms.")
        ),
        checkboxField(
          "Upstream HTTP/2 (gRPC/h2c)",
          prHttp2Checkbox,
          "Use HTTP/2 to the upstream pool (strict h2 for gRPC; TLS uses ALPN h2)."
        ),
        routeTls.node
      );
      pathRouteEntries.push(entry);
      pathRoutesList.appendChild(entry.row);
      refreshPathRouteEmpty();
    }

    if (isEdit && Array.isArray(host.path_routes)) {
      for (const route of host.path_routes) addPathRouteRow(route);
    }
    refreshPathRouteEmpty();

    const addPathRouteBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Add path route",
      onclick: () => addPathRouteRow(null),
    });
    const pathRoutesSection = el(
      "div",
      { class: "form-section" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { text: "Path-based routing" }),
        addPathRouteBtn
      ),
      el("p", {
        class: "hint",
        text: "Route specific URL prefixes (e.g. /api, /static) to separate upstream pools. Longest prefix wins.",
      }),
      pathRoutesList
    );

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });

    const redirectSection = el(
      "div",
      { class: "form-section" },
      field(
        "Redirect target URL",
        redirectToInput,
        "Destination starting with http:// or https://."
      ),
      field("Redirect status", redirectStatusSelect),
      checkboxField(
        "Preserve request path and query string",
        redirectPreservePathCheckbox,
        "Append the original path and query string to the redirect target URL."
      )
    );

    const upstreamSection = el(
      "div",
      { class: "form-section" },
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field("Upstream scheme", schemeSelect, "Protocol used to contact the upstream service."),
        field("Upstream host", hostInput, "Hostname or IP address of the backend."),
        field("Upstream port", portInput, "1–65535.")
      ),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Upstream Host header",
          upstreamHostHeaderInput,
          "Optional override sent to the upstream. Use $upstream to forward the selected backend host:port."
        ),
        field("Load balancing algorithm", lbAlgorithmSelect)
      ),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Passive max fails",
          passiveMaxFailsInput,
          "Eject an endpoint after consecutive 502/503/504 responses (leave empty to disable)."
        ),
        field(
          "Passive fail timeout (s)",
          passiveFailTimeoutInput,
          "Seconds before an ejected endpoint is tried again (default 30)."
        )
      ),
      el(
        "div",
        { class: "form-grid" },
        field("Cache override", hostCacheOverrideSelect, "Override global HTTP response cache for this host."),
        field("Cache TTL (s)", hostCacheTtlInput, "Fallback TTL when upstream sends no Cache-Control."),
        field("Access list", hostAccessListSelect, "Optional IP / Basic Auth access list.")
      ),
      checkboxField(
        "Upstream HTTP/2 (gRPC/h2c)",
        upstreamHttp2Checkbox,
        "Use HTTP/2 to the upstream pool (strict h2 for gRPC; TLS uses ALPN h2)."
      ),
      field(
        "Additional upstreams (host:port@weight, one per line)",
        extraUpstreamsInput,
        "Optional failover/load-balanced backend targets (weight 1–1000)."
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Connect timeout (ms)", connectTimeoutInput, "Default 5000 ms."),
        field("Read timeout (ms)", readTimeoutInput, "Default 30000 ms."),
        field("Write timeout (ms)", writeTimeoutInput, "Default 30000 ms.")
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Health check interval (s)", healthCheckInput),
        field("HTTP health check path", healthCheckPathInput),
        field("HTTP health check status", healthCheckStatusInput)
      ),
      field("HTTP health check Host header", healthCheckHostInput),
      pathRoutesSection,
      checkboxField(
        "Configure custom backend TLS / mTLS",
        hostTlsToggle,
        "Override SNI, trust a custom backend CA, or present an mTLS client certificate to HTTPS upstreams."
      ),
      hostTlsDetails
    );

    const form = el(
      "form",
      { novalidate: true, class: "form-body host-form" },
      field("Domains", domainsInput, "Comma or newline separated hostnames routed to this upstream."),
      field(
        "Host type",
        hostTypeSelect,
        "Choose whether this host proxies to an upstream, issues an HTTP redirect, or returns 404."
      ),
      checkboxField(
        "Force HTTPS redirect",
        forceHttpsCheckbox,
        "Redirect plain HTTP requests to HTTPS using the configured redirect status."
      ),
      redirectSection,
      upstreamSection,
      checkboxField(
        "Enable SSL certificate",
        sslCheckbox,
        "Serve HTTPS for these domains using a certificate."
      ),
      sslDetails,
      checkboxField(
        "Configure custom request & response headers",
        customHeadersToggle,
        "Add or remove headers forwarded to the backend or returned to the client."
      ),
      customHeadersDetails,
      checkboxField(
        "Enable CORS",
        corsEnabledCheckbox,
        "Handle CORS headers and OPTIONS preflight requests for this host."
      ),
      corsDetails,
      checkboxField(
        "Proxy host enabled",
        enabledCheckbox,
        "When disabled, requests for these domains are not proxied and fall back to the default route."
      ),
      checkboxField(
        "WAF protection enabled",
        wafCheckbox,
        "Apply WAF inspection and rate limiting to requests for this host."
      ),
      hostWafCustomCheckWrap,
      hostWafDetails,
      checkboxField(
        "JS Challenge enabled",
        challengeCheckbox,
        "Require browser Proof-of-Work verification for all visitors to this host (when global JS Challenge is enabled)."
      ),
      field(
        "Max request body (bytes)",
        maxBodyInput,
        "Optional per-host override in bytes. Leave empty to use global setting."
      ),
      errorNode
    );

    function syncHostTypeControls() {
      const kind = hostTypeSelect.value;
      redirectSection.hidden = kind !== "redirect";
      upstreamSection.hidden = kind !== "proxy";
    }
    hostTypeSelect.addEventListener("change", syncHostTypeControls);
    syncHostTypeControls();

    function syncSslControls() {
      const enabled = sslCheckbox.checked;
      const source = certSourceSelect.value;
      sslDetails.hidden = !enabled;
      letsencryptNote.hidden = !enabled || source !== "letsencrypt";
      manualCertField.hidden = !enabled || source !== "manual";
      const needsUpload =
        enabled && source === "manual" && manualCertSelect.value === "__new__";
      manualFields.hidden = !needsUpload;
    }
    sslCheckbox.addEventListener("change", syncSslControls);
    certSourceSelect.addEventListener("change", syncSslControls);
    manualCertSelect.addEventListener("change", syncSslControls);
    function syncHostWafControls() {
      const wafOn = wafCheckbox.checked;
      hostWafCustomCheckWrap.hidden = !wafOn;
      const customOn = wafOn && hostWafCustomCheckbox.checked;
      hostWafDetails.hidden = !customOn;
      hwCats.container.hidden = !customOn || !hwOverrideCatsCheckbox.checked || hwRuleModeSelect.value === "custom_only";
      const biMode = hwBiModeSelect.value;
      hwBiExcludedField.hidden = !biMode || biMode === "off";
      hwBiTypesField.hidden = biMode !== "custom";
    }
    wafCheckbox.addEventListener("change", syncHostWafControls);
    hostWafCustomCheckbox.addEventListener("change", syncHostWafControls);
    hwOverrideCatsCheckbox.addEventListener("change", syncHostWafControls);
    hwRuleModeSelect.addEventListener("change", syncHostWafControls);
    hwBiModeSelect.addEventListener("change", syncHostWafControls);
    syncHostWafControls();
    syncSslControls();

    let closed = false;
    const modal = openModal({
      title: isEdit ? "Edit proxy host" : "Add proxy host",
      bodyNode: form,
      onClose: () => {
        closed = true;
      },
      footer: (close) => [
        el("button", { type: "button", class: "btn", text: "Cancel", onclick: close }),
        el("button", {
          type: "button",
          class: "btn btn-primary",
          text: isEdit ? "Save host" : "Create host",
          "data-save": "true",
          onclick: () => {
            submitHost();
          },
        }),
      ],
    });

    const saveButton = modal.dialog.querySelector('[data-save="true"]');

    async function submitHost() {
      setFieldError(errorNode, "");
      const domains = parseList(domainsInput.value);
      if (!domains.length) {
        setFieldError(errorNode, "Enter at least one domain.");
        domainsInput.focus();
        return;
      }
      const hostType = hostTypeSelect.value;
      let redirectTo = null;
      const redirectStatus = Number(redirectStatusSelect.value) || 301;
      if (hostType === "redirect") {
        redirectTo = redirectToInput.value.trim();
        if (!/^https?:\/\/\S+$/.test(redirectTo) || /[\r\n]/.test(redirectTo)) {
          setFieldError(
            errorNode,
            "Redirect target URL must start with http:// or https:// and contain no whitespace."
          );
          redirectToInput.focus();
          return;
        }
      }
      let upstreamHost = "";
      let port = 0;
      if (hostType === "proxy") {
        upstreamHost = hostInput.value.trim();
        if (!upstreamHost) {
          setFieldError(errorNode, "Enter the upstream host.");
          hostInput.focus();
          return;
        }
        const portRaw = portInput.value.trim();
        port = Number(portRaw);
        if (!portRaw || !Number.isInteger(port) || port < 1 || port > 65535) {
          setFieldError(errorNode, "Upstream port must be an integer between 1 and 65535.");
          portInput.focus();
          return;
        }
      }
      const upstreamHostHeader = upstreamHostHeaderInput.value.trim() || null;
      if (upstreamHostHeader && /\s/.test(upstreamHostHeader)) {
        setFieldError(errorNode, "Upstream Host header must not contain whitespace.");
        upstreamHostHeaderInput.focus();
        return;
      }
      const sslEnabled = sslCheckbox.checked;
      const source = certSourceSelect.value;
      if (sslEnabled && source === "manual") {
        if (!manualCertSelect.value) {
          setFieldError(errorNode, "Select a manual certificate or upload a new one.");
          manualCertSelect.focus();
          return;
        }
        if (manualCertSelect.value === "__new__") {
          if (!manualCertInput.value.trim()) {
            setFieldError(errorNode, "Paste the manual certificate PEM.");
            manualCertInput.focus();
            return;
          }
          if (!manualKeyInput.value.trim()) {
            setFieldError(errorNode, "Paste the manual private key PEM.");
            manualKeyInput.focus();
            return;
          }
        }
      }

      let maxBodyBytes = null;
      if (maxBodyInput.value.trim() !== "") {
        maxBodyBytes = Number(maxBodyInput.value.trim());
        if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1) {
          setFieldError(errorNode, "Max request body must be a positive integer or left empty.");
          maxBodyInput.focus();
          return;
        }
      }

      const extraUpstreams = [];
      const extraLines = String(extraUpstreamsInput.value || "")
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);
      for (const line of extraLines) {
        const parsed = parseWeightedUpstreamEntry(line);
        if (!parsed.value) {
          setFieldError(errorNode, parsed.error);
          extraUpstreamsInput.focus();
          return;
        }
        extraUpstreams.push(parsed.value);
      }

      const parseOptPositiveInt = (input) => {
        const raw = input.value.trim();
        if (raw === "") return null;
        const num = Number(raw);
        if (!Number.isInteger(num) || num < 1) {
          setFieldError(errorNode, "Timeout and health check values must be positive integers or left empty.");
          input.focus();
          return undefined;
        }
        return num;
      };
      const connectTimeoutMs = parseOptPositiveInt(connectTimeoutInput);
      if (connectTimeoutMs === undefined) return;
      const readTimeoutMs = parseOptPositiveInt(readTimeoutInput);
      if (readTimeoutMs === undefined) return;
      const writeTimeoutMs = parseOptPositiveInt(writeTimeoutInput);
      if (writeTimeoutMs === undefined) return;
      const healthCheckIntervalSecs = parseOptPositiveInt(healthCheckInput);
      if (healthCheckIntervalSecs === undefined) return;
      const passiveMaxFails = parseOptPositiveInt(passiveMaxFailsInput);
      if (passiveMaxFails === undefined) return;
      const passiveFailTimeoutSecs = parseOptPositiveInt(passiveFailTimeoutInput);
      if (passiveFailTimeoutSecs === undefined) return;

      const parseHeaderRuleLines = (input) => {
        const out = [];
        const lines = String(input.value || "")
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        for (const line of lines) {
          const sep = line.indexOf(":");
          if (sep <= 0) {
            setFieldError(errorNode, "Header rule must be in 'Name: Value' format.");
            input.focus();
            return undefined;
          }
          const name = line.slice(0, sep).trim();
          const value = line.slice(sep + 1).trim();
          if (!/^[A-Za-z0-9-]+$/.test(name)) {
            setFieldError(errorNode, "Invalid header name.");
            input.focus();
            return undefined;
          }
          out.push({ name, value });
        }
        return out;
      };
      const parseHeaderNameLines = (input) => {
        const out = [];
        const lines = String(input.value || "")
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        for (const name of lines) {
          if (!/^[A-Za-z0-9-]+$/.test(name)) {
            setFieldError(errorNode, "Invalid header name.");
            input.focus();
            return undefined;
          }
          out.push(name);
        }
        return out;
      };
      let customHeaders = {
        set_request_headers: [],
        remove_request_headers: [],
        set_response_headers: [],
        remove_response_headers: [],
      };
      if (customHeadersToggle.checked) {
        const sReq = parseHeaderRuleLines(setReqHeadersInput);
        if (sReq === undefined) return;
        const rReq = parseHeaderNameLines(removeReqHeadersInput);
        if (rReq === undefined) return;
        const sResp = parseHeaderRuleLines(setRespHeadersInput);
        if (sResp === undefined) return;
        const rResp = parseHeaderNameLines(removeRespHeadersInput);
        if (rResp === undefined) return;
        customHeaders = {
          set_request_headers: sReq,
          remove_request_headers: rReq,
          set_response_headers: sResp,
          remove_response_headers: rResp,
        };
      }

      const corsEnabled = corsEnabledCheckbox.checked;
      const corsOrigins = parseList(corsOriginsInput.value);
      const corsMethods = parseList(corsMethodsInput.value).map((m) => m.toUpperCase());
      const corsHeaders = parseList(corsHeadersInput.value);
      const corsExpose = parseList(corsExposeInput.value);
      const corsCredentials = corsCredentialsCheckbox.checked;
      let corsMaxAge = null;
      if (corsMaxAgeInput.value.trim() !== "") {
        corsMaxAge = Number(corsMaxAgeInput.value.trim());
        if (!Number.isInteger(corsMaxAge) || corsMaxAge < 0) {
          setFieldError(
            errorNode,
            "CORS preflight max age must be a non-negative integer or left empty."
          );
          corsMaxAgeInput.focus();
          return;
        }
      }
      if (corsEnabled) {
        if (!corsOrigins.length) {
          setFieldError(errorNode, "Enter at least one allowed CORS origin.");
          corsOriginsInput.focus();
          return;
        }
        if (corsCredentials && corsOrigins.includes("*")) {
          setFieldError(
            errorNode,
            "CORS allow credentials cannot be combined with wildcard '*' origin."
          );
          corsCredentialsCheckbox.focus();
          return;
        }
      }
      const corsConfig = {
        enabled: corsEnabled,
        allowed_origins: corsOrigins,
        allowed_methods: corsMethods.length
          ? corsMethods
          : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allowed_headers: corsHeaders,
        expose_headers: corsExpose,
        allow_credentials: corsCredentials,
        max_age_secs: corsMaxAge,
      };

      let healthCheckHttp = null;
      const healthCheckPath = healthCheckPathInput.value.trim();
      if (healthCheckPath) {
        if (!healthCheckPath.startsWith("/") || /\s/.test(healthCheckPath)) {
          setFieldError(errorNode, "HTTP health check path must start with '/' and contain no spaces.");
          healthCheckPathInput.focus();
          return;
        }
        let healthCheckStatus = null;
        if (healthCheckStatusInput.value.trim() !== "") {
          healthCheckStatus = Number(healthCheckStatusInput.value.trim());
          if (
            !Number.isInteger(healthCheckStatus) ||
            healthCheckStatus < 100 ||
            healthCheckStatus > 599
          ) {
            setFieldError(errorNode, "HTTP health check status must be between 100 and 599 or left empty.");
            healthCheckStatusInput.focus();
            return;
          }
        }
        const healthCheckHost = healthCheckHostInput.value.trim();
        if (healthCheckHost && /\s/.test(healthCheckHost)) {
          setFieldError(errorNode, "HTTP health check Host header must not contain whitespace.");
          healthCheckHostInput.focus();
          return;
        }
        healthCheckHttp = {
          path: healthCheckPath,
          expected_status: healthCheckStatus,
          host: healthCheckHost || null,
        };
      }

      let wafPolicy = null;
      if (wafCheckbox.checked && hostWafCustomCheckbox.checked) {
        let hwThreshold = null;
        if (hwThresholdInput.value.trim() !== "") {
          hwThreshold = Number(hwThresholdInput.value.trim());
          if (!Number.isInteger(hwThreshold) || hwThreshold < 1) {
            setFieldError(errorNode, "Anomaly threshold must be a positive integer.");
            hwThresholdInput.focus();
            return;
          }
        }
        let hwParanoia = null;
        if (hwParanoiaInput.value.trim() !== "") {
          hwParanoia = Number(hwParanoiaInput.value.trim());
          if (!Number.isInteger(hwParanoia) || hwParanoia < 1 || hwParanoia > 4) {
            setFieldError(errorNode, "Paranoia level must be an integer between 1 and 4.");
            hwParanoiaInput.focus();
            return;
          }
        }
        let hwBiLimit = null;
        if (hwBiLimitInput.value.trim() !== "") {
          hwBiLimit = Number(hwBiLimitInput.value.trim());
          if (!Number.isInteger(hwBiLimit) || hwBiLimit < 1 || hwBiLimit > 10485760) {
            setFieldError(errorNode, "Body inspection limit must be between 1 and 10485760 bytes or left empty.");
            hwBiLimitInput.focus();
            return;
          }
        }
        let hwBodyInspection = null;
        if (hwBiModeSelect.value !== "") {
          const parsedBi = validateBodyInspectionInputs(hwBiExcludedInput, hwBiTypesInput, errorNode);
          if (!parsedBi) return;
          hwBodyInspection = {
            mode: hwBiModeSelect.value,
            content_types: parsedBi.contentTypes,
            excluded_paths: parsedBi.excludedPaths,
            inspect_multipart: hwBiMultipartCheckbox.checked,
          };
        }
        let hwRules;
        try {
          hwRules = hwRulesEditor.collect();
        } catch (err) {
          setFieldError(errorNode, err.message);
          return;
        }
        wafPolicy = {
          mode: hwModeSelect.value || null,
          threshold: hwThreshold,
          paranoia_level: hwParanoia,
          rule_mode: hwRuleModeSelect.value || null,
          disabled_builtin_categories: hwOverrideCatsCheckbox.checked ? hwCats.getDisabled() : null,
          custom_rules: hwRules,
          body_inspection_limit_bytes: hwBiLimit,
          body_inspection: hwBodyInspection,
        };
      }

      const pathRoutes = [];
      const seenPrefixes = new Set();
      for (const entry of pathRouteEntries) {
        const prefixRaw = entry.prefixInput.value.trim();
        if (!prefixRaw.startsWith("/") || /[\s?#]/.test(prefixRaw)) {
          setFieldError(errorNode, "Path route prefix must start with '/'.");
          entry.prefixInput.focus();
          return;
        }
        const normalizedPrefix = prefixRaw.replace(/\/+$/, "") || "/";
        if (seenPrefixes.has(normalizedPrefix)) {
          setFieldError(errorNode, "Duplicate path route prefix.");
          entry.prefixInput.focus();
          return;
        }
        seenPrefixes.add(normalizedPrefix);
        const prHost = entry.prHostInput.value.trim();
        if (!prHost) {
          setFieldError(errorNode, "Path route upstream host is required.");
          entry.prHostInput.focus();
          return;
        }
        const prPortRaw = entry.prPortInput.value.trim();
        const prPort = Number(prPortRaw);
        if (!prPortRaw || !Number.isInteger(prPort) || prPort < 1 || prPort > 65535) {
          setFieldError(errorNode, "Path route upstream port must be an integer between 1 and 65535.");
          entry.prPortInput.focus();
          return;
        }
        const prExtras = [];
        const prExtraTokens = parseList(entry.prExtraInput.value);
        for (const token of prExtraTokens) {
          const parsed = parseWeightedUpstreamEntry(token);
          if (!parsed.value) {
            setFieldError(errorNode, parsed.error);
            entry.prExtraInput.focus();
            return;
          }
          prExtras.push(parsed.value);
        }
        const prWeightRaw = entry.prWeightInput.value.trim() || "1";
        const prWeight = Number(prWeightRaw);
        if (!Number.isInteger(prWeight) || prWeight < 1 || prWeight > 1000) {
          setFieldError(errorNode, "Path route upstream weight must be an integer between 1 and 1000.");
          entry.prWeightInput.focus();
          return;
        }
        const prConnect = parseOptPositiveInt(entry.prConnectInput);
        if (prConnect === undefined) return;
        const prRead = parseOptPositiveInt(entry.prReadInput);
        if (prRead === undefined) return;
        const prWrite = parseOptPositiveInt(entry.prWriteInput);
        if (prWrite === undefined) return;
        let prTls = null;
        if (entry.routeTls.toggle.checked) {
          const prSni = entry.routeTls.sniInput.value.trim() || null;
          const prCaPem = entry.routeTls.caInput.value.trim() || null;
          const prInsecure = entry.routeTls.insecureCheckbox.checked;
          const prClientCert = entry.routeTls.certInput.value.trim() || null;
          const prClientKey = entry.routeTls.keyInput.value.trim() || null;
          const hasSavedKey = Boolean(entry.routeTls.existing && entry.routeTls.existing.has_client_key);
          if ((prClientCert && !prClientKey && !hasSavedKey) || (!prClientCert && prClientKey)) {
            setFieldError(errorNode, "Both client certificate and private key are required for mTLS.");
            (prClientCert ? entry.routeTls.keyInput : entry.routeTls.certInput).focus();
            return;
          }
          if (prSni || prCaPem || prClientCert || prClientKey || prInsecure) {
            prTls = {
              sni: prSni,
              ca_pem: prCaPem,
              client_cert_pem: prClientCert,
              client_key_pem: prClientKey,
              insecure_skip_verify: prInsecure,
            };
          }
        }
        const prRewritePrefix = entry.prRewritePrefixInput.value.trim() || null;
        if (prRewritePrefix && (!prRewritePrefix.startsWith("/") || /[\s?#]/.test(prRewritePrefix))) {
          setFieldError(
            errorNode,
            "Path route rewrite prefix must start with '/' and contain no whitespace, '?' or '#'."
          );
          entry.prRewritePrefixInput.focus();
          return;
        }
        const prHostHeader = entry.prHostHeaderInput.value.trim() || null;
        if (prHostHeader && /\s/.test(prHostHeader)) {
          setFieldError(errorNode, "Upstream Host header must not contain whitespace.");
          entry.prHostHeaderInput.focus();
          return;
        }
        pathRoutes.push({
          path_prefix: normalizedPrefix,
          strip_prefix: entry.prStripPrefixCheckbox.checked,
          rewrite_prefix: prRewritePrefix,
          upstream_host_header: prHostHeader,
          access_list_id: entry.prAccessListSelect.value || null,
          scheme: entry.prSchemeSelect.value === "https" ? "https" : "http",
          upstream_host: prHost,
          upstream_port: prPort,
          upstream_weight: prWeight,
          upstream_http2: entry.prHttp2Checkbox.checked,
          extra_upstreams: prExtras,
          connect_timeout_ms: prConnect,
          read_timeout_ms: prRead,
          write_timeout_ms: prWrite,
          upstream_tls: prTls,
        });
      }

      let upstreamTls = null;
      if (hostTlsToggle.checked) {
        const sni = tlsSniInput.value.trim() || null;
        const caPem = tlsCaInput.value.trim() || null;
        const insecureSkipVerify = tlsInsecureCheckbox.checked;
        const clientCertPem = tlsCertInput.value.trim() || null;
        const clientKeyPem = tlsKeyInput.value.trim() || null;
        const hasSavedKey = Boolean(existingTls && existingTls.has_client_key);
        if ((clientCertPem && !clientKeyPem && !hasSavedKey) || (!clientCertPem && clientKeyPem)) {
          setFieldError(errorNode, "Both client certificate and private key are required for mTLS.");
          (clientCertPem ? tlsKeyInput : tlsCertInput).focus();
          return;
        }
        if (sni || caPem || clientCertPem || clientKeyPem || insecureSkipVerify) {
          upstreamTls = {
            sni: sni,
            ca_pem: caPem,
            client_cert_pem: clientCertPem,
            client_key_pem: clientKeyPem,
            insecure_skip_verify: insecureSkipVerify,
          };
        }
      }

      const basePayload = (certificateId) => ({
        domains: domains,
        host_type: hostType,
        force_https: forceHttpsCheckbox.checked,
        redirect_to: hostType === "redirect" ? redirectTo : null,
        redirect_status: redirectStatus,
        redirect_preserve_path: redirectPreservePathCheckbox.checked,
        scheme: schemeSelect.value === "https" ? "https" : "http",
        upstream_host: hostType === "proxy" ? upstreamHost : "",
        upstream_port: hostType === "proxy" ? port : 0,
        upstream_weight: isEdit ? (host.upstream_weight ?? 1) : 1,
        upstream_http2: upstreamHttp2Checkbox.checked,
        upstream_host_header: upstreamHostHeader,
        lb_algorithm: lbAlgorithmSelect.value || "weighted_round_robin",
        passive_max_fails: passiveMaxFails,
        passive_fail_timeout_secs: passiveFailTimeoutSecs,
        extra_upstreams: hostType === "proxy" ? extraUpstreams : [],
        connect_timeout_ms: connectTimeoutMs,
        read_timeout_ms: readTimeoutMs,
        write_timeout_ms: writeTimeoutMs,
        health_check_interval_secs: healthCheckIntervalSecs,
        health_check_http: healthCheckHttp,
        certificate_id: certificateId || null,
        waf_enabled: wafCheckbox.checked,
        challenge_enabled: challengeCheckbox.checked,
        waf_policy: wafPolicy,
        enabled: enabledCheckbox.checked,
        max_request_body_bytes: maxBodyBytes,
        path_routes: hostType === "proxy" ? pathRoutes : [],
        upstream_tls: hostType === "proxy" ? upstreamTls : null,
        custom_headers: customHeaders,
        cors: corsConfig,
        cache_enabled:
          hostCacheOverrideSelect.value === "on"
            ? true
            : hostCacheOverrideSelect.value === "off"
              ? false
              : null,
        cache_ttl_secs: hostCacheTtlInput.value.trim() ? Number(hostCacheTtlInput.value.trim()) : null,
        access_list_id: hostAccessListSelect.value || null,
      });
      const saveHost = async (certificateId) => {
        const payload = basePayload(certificateId);
        if (isEdit) {
          await api(`/api/hosts/${encodeURIComponent(host.id)}`, { method: "PUT", body: payload });
        } else {
          await api("/api/hosts", { method: "POST", body: payload });
        }
      };

      const oldCert =
        isEdit && host.certificate_id
          ? certs.find((cert) => cert.id === host.certificate_id) || null
          : null;
      const detachOldCertificate = async (cert) => {
        const shared = state.hosts.some(
          (item) => item.id !== host.id && item.certificate_id === cert.id
        );
        if (shared) {
          throw new Error(
            tf(
              "Existing certificate ({cert}) is also used by another host. Change that host first or manage it on SSL Certificates.",
              { cert: certOptionText(cert) }
            )
          );
        }
        await saveHost(null);
        await api(`/api/certificates/${encodeURIComponent(cert.id)}`, { method: "DELETE" });
      };

      let certificateId = null;
      let createdCertId = null;
      const idleLabel = isEdit ? "Save host" : "Create host";
      setPending(saveButton, true, "Saving…", idleLabel);
      try {
        if (sslEnabled) {
          if (source === "manual") {
            const selected = manualCertSelect.value;
            if (selected === "__new__") {
              if (oldCert && certsOverlapDomains(oldCert, domains)) {
                await detachOldCertificate(oldCert);
              }
              const created = await api("/api/certificates/upload", {
                method: "POST",
                body: {
                  domains: domains,
                  cert_pem: manualCertInput.value,
                  key_pem: manualKeyInput.value,
                },
              });
              createdCertId = created.id;
              certificateId = created.id;
            } else {
              certificateId = selected;
            }
          } else {
            const reusable = certs.find(
              (cert) =>
                cert.source === "acme" &&
                (cert.status === "active" || cert.status === "pending") &&
                certCoversDomains(cert, domains)
            );
            if (reusable) {
              certificateId = reusable.id;
            } else {
              const conflict = certs.find(
                (cert) =>
                  (cert.status === "active" || cert.status === "pending") &&
                  certsOverlapDomains(cert, domains) &&
                  !(oldCert && cert.id === oldCert.id)
              );
              if (conflict) {
                throw new Error(
                  tf(
                    "A certificate already covers one of these domains ({cert}). Delete it on SSL Certificates or choose Manual SSL certificate.",
                    { cert: certOptionText(conflict) }
                  )
                );
              }
              const created = await api("/api/certificates/acme", {
                method: "POST",
                body: { domains: domains },
              });
              createdCertId = created.id;
              if (oldCert && certsOverlapDomains(oldCert, domains)) {
                await detachOldCertificate(oldCert);
              }
              certificateId = created.id;
            }
          }
        }
        await saveHost(certificateId);
        toast(isEdit ? "Proxy host updated." : "Proxy host created.", "ok");
        closed = true;
        modal.close();
        if (typeof onSaved === "function") {
          void Promise.resolve(onSaved()).catch(() => {});
        }
      } catch (err) {
        if (err && err.status === 401) return;
        if (createdCertId) {
          try {
            await api(`/api/certificates/${encodeURIComponent(createdCertId)}`, {
              method: "DELETE",
            });
          } catch (cleanupErr) {
            /* best-effort cleanup */
          }
        }
        if (!closed) {
          setFieldError(errorNode, err && err.message ? err.message : "Failed to save proxy host.");
        }
      } finally {
        if (!closed) setPending(saveButton, false, "Saving…", idleLabel);
      }
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      submitHost();
    });
  }

  async function renderHosts(mount, seq) {
    const alertSlot = el("div", { class: "view-alert", role: "alert", hidden: true });
    const listBody = el("div", { class: "panel-body-flush" });

    const panel = el("section", { class: "panel", "aria-labelledby": "hosts-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Routing" }),
          el("h2", { id: "hosts-title", text: "Configured proxy hosts" })
        )
      )
    );
    panel.appendChild(alertSlot);
    panel.appendChild(listBody);

    const addButton = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Add proxy host",
      onclick: () => openHostModal(null, () => reload()),
    });

    mount.appendChild(
      pageHeader(
        "Routing",
        "Proxy Hosts",
        "Map domains to upstream services and toggle WAF per host.",
        addButton
      )
    );
    const body = el("div", { class: "view-body" });
    body.appendChild(panel);
    mount.appendChild(body);

    async function load(initial) {
      if (initial) {
        clear(listBody);
        listBody.appendChild(loadingBlock("Loading proxy hosts…"));
      }
      let hostData;
      let certData;
      try {
        const results = await Promise.all([api("/api/hosts"), api("/api/certificates")]);
        hostData = results[0];
        certData = results[1];
      } catch (err) {
        if (seq !== state.renderSeq || err.status === 401) return;
        clear(listBody);
        listBody.appendChild(errorBlock(err.message || "Failed to load proxy hosts.", () => navigate("hosts")));
        return;
      }
      if (seq !== state.renderSeq) return;
      const hosts = Array.isArray(hostData) ? hostData : [];
      const certs = Array.isArray(certData) ? certData : [];
      state.hosts = hosts;
      state.certs = certs;
      updateNavCounts({ hosts: hosts.length, certificates: certs.length });
      clear(listBody);
      if (!hosts.length) {
        listBody.appendChild(
          el(
            "div",
            { class: "empty-state" },
            el("span", { class: "empty-mark", "aria-hidden": "true", text: "00" }),
            el("p", { text: "No proxy hosts configured." }),
            el("p", { class: "muted", text: "Add a host to route a domain to an upstream service." }),
            el("button", {
              type: "button",
              class: "btn btn-primary",
              text: "Add proxy host",
              onclick: () => openHostModal(null, () => reload()),
            })
          )
        );
        return;
      }
      listBody.appendChild(
        hostTable(hosts, certs, {
          onToggle: async (host) => {
            const nextEnabled = host.enabled === false;
            try {
              await api(`/api/hosts/${encodeURIComponent(host.id)}`, {
                method: "PUT",
                body: {
                  domains: host.domains,
                  host_type: host.host_type || "proxy",
                  force_https: Boolean(host.force_https),
                  redirect_to: host.redirect_to || null,
                  redirect_status: host.redirect_status ?? 301,
                  redirect_preserve_path: host.redirect_preserve_path !== false,
                  scheme: host.scheme || "http",
                  upstream_host: host.upstream_host || "",
                  upstream_port: host.upstream_port ?? 0,
                  upstream_weight: host.upstream_weight ?? 1,
                  upstream_http2: host.upstream_http2 === true,
                  upstream_host_header: host.upstream_host_header || null,
                  lb_algorithm: host.lb_algorithm || "weighted_round_robin",
                  passive_max_fails: host.passive_max_fails ?? null,
                  passive_fail_timeout_secs: host.passive_fail_timeout_secs ?? null,
                  extra_upstreams: Array.isArray(host.extra_upstreams) ? host.extra_upstreams : [],
                  connect_timeout_ms: host.connect_timeout_ms ?? null,
                  read_timeout_ms: host.read_timeout_ms ?? null,
                  write_timeout_ms: host.write_timeout_ms ?? null,
                  health_check_interval_secs: host.health_check_interval_secs ?? null,
                  health_check_http: host.health_check_http ?? null,
                  certificate_id: host.certificate_id || null,
                  waf_enabled: Boolean(host.waf_enabled),
                  challenge_enabled: Boolean(host.challenge_enabled),
                  waf_policy: host.waf_policy || null,
                  enabled: nextEnabled,
                  max_request_body_bytes: host.max_request_body_bytes ?? null,
                  custom_headers: host.custom_headers || {
                    set_request_headers: [],
                    remove_request_headers: [],
                    set_response_headers: [],
                    remove_response_headers: [],
                  },
                  cors: host.cors || {
                    enabled: false,
                    allowed_origins: [],
                    allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                    allowed_headers: [],
                    expose_headers: [],
                    allow_credentials: false,
                    max_age_secs: null,
                  },
                  cache_enabled: host.cache_enabled ?? null,
                  cache_ttl_secs: host.cache_ttl_secs ?? null,
                  access_list_id: host.access_list_id || null,
                  path_routes: Array.isArray(host.path_routes)
                    ? host.path_routes.map((pr) => ({
                        path_prefix: pr.path_prefix,
                        strip_prefix: Boolean(pr.strip_prefix),
                        rewrite_prefix: pr.rewrite_prefix || null,
                        upstream_host_header: pr.upstream_host_header || null,
                        access_list_id: pr.access_list_id || null,
                        scheme: pr.scheme || "http",
                        upstream_host: pr.upstream_host,
                        upstream_port: pr.upstream_port,
                        upstream_weight: pr.upstream_weight ?? 1,
                        upstream_http2: pr.upstream_http2 === true,
                        extra_upstreams: Array.isArray(pr.extra_upstreams) ? pr.extra_upstreams : [],
                        connect_timeout_ms: pr.connect_timeout_ms ?? null,
                        read_timeout_ms: pr.read_timeout_ms ?? null,
                        write_timeout_ms: pr.write_timeout_ms ?? null,
                        upstream_tls: pr.upstream_tls
                          ? {
                              sni: pr.upstream_tls.sni || null,
                              ca_pem: pr.upstream_tls.ca_pem || null,
                              client_cert_pem: pr.upstream_tls.client_cert_pem || null,
                              client_key_pem: null,
                              insecure_skip_verify: Boolean(pr.upstream_tls.insecure_skip_verify),
                            }
                          : null,
                      }))
                    : [],
                  upstream_tls: host.upstream_tls
                    ? {
                        sni: host.upstream_tls.sni || null,
                        ca_pem: host.upstream_tls.ca_pem || null,
                        client_cert_pem: host.upstream_tls.client_cert_pem || null,
                        client_key_pem: null,
                        insecure_skip_verify: Boolean(host.upstream_tls.insecure_skip_verify),
                      }
                    : null,
                },
              });
              toast(nextEnabled ? "Proxy host enabled." : "Proxy host disabled.", "ok");
              setAlert(alertSlot, "", "error");
              await reload();
            } catch (err) {
              if (err.status === 401) return;
              setAlert(alertSlot, err.message || "Failed to update proxy host.", "error");
            }
          },
          onEdit: (host) => openHostModal(host, () => reload()),
          onDelete: async (host) => {
            const domains = Array.isArray(host.domains) ? host.domains.join(", ") : host.id;
            const confirmed = await confirmDialog({
              title: "Delete proxy host",
              message: tf(
                "Remove the route for {domains}? Requests for these domains will fall back to the default route.",
                { domains: domains }
              ),
              confirmLabel: "Delete host",
            });
            if (!confirmed) return;
            try {
              await api(`/api/hosts/${encodeURIComponent(host.id)}`, { method: "DELETE" });
              toast("Proxy host deleted.", "ok");
              setAlert(alertSlot, "", "error");
              await reload();
            } catch (err) {
              if (err.status === 401) return;
              setAlert(alertSlot, err.message || "Failed to delete proxy host.", "error");
            }
          },
        })
      );
    }

    function reload() {
      setAlert(alertSlot, "", "error");
      return load(false);
    }

    await load(true);
  }

  /* ---------- SSL Certificates ---------- */

  function uploadCertPanel(requestRefresh) {
    const panel = el("section", { class: "panel", "aria-labelledby": "upload-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Custom" }),
          el("h2", { id: "upload-title", text: "Upload certificate" })
        )
      )
    );

    const domainsInput = el("textarea", {
      id: "upload-domains",
      rows: "2",
      required: true,
      spellcheck: false,
      placeholder: "example.com, www.example.com",
    });
    const certInput = el("textarea", {
      id: "upload-cert",
      rows: "5",
      required: true,
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder: "-----BEGIN CERTIFICATE-----",
    });
    const keyInput = el("textarea", {
      id: "upload-key",
      rows: "5",
      required: true,
      spellcheck: false,
      autocomplete: "off",
      class: "mono",
      placeholder: "-----BEGIN PRIVATE KEY-----",
    });
    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const submit = el("button", { type: "submit", class: "btn btn-primary", text: "Upload certificate" });

    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      field("Domains", domainsInput, "Comma or newline separated. Must match the certificate SANs."),
      field("Certificate PEM", certInput, "Public certificate chain in PEM format."),
      field("Private key PEM", keyInput, "Key material is sent once and never returned by the API."),
      errorNode,
      el("div", { class: "form-actions" }, submit)
    );

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      const domains = parseList(domainsInput.value);
      if (!domains.length) {
        setFieldError(errorNode, "Enter at least one domain.");
        domainsInput.focus();
        return;
      }
      if (!certInput.value.trim()) {
        setFieldError(errorNode, "Paste the certificate PEM.");
        certInput.focus();
        return;
      }
      if (!keyInput.value.trim()) {
        setFieldError(errorNode, "Paste the private key PEM.");
        keyInput.focus();
        return;
      }
      setPending(submit, true, "Uploading…", "Upload certificate");
      try {
        await api("/api/certificates/upload", {
          method: "POST",
          body: { domains: domains, cert_pem: certInput.value, key_pem: keyInput.value },
        });
        domainsInput.value = "";
        certInput.value = "";
        keyInput.value = "";
        toast("Certificate uploaded.", "ok");
        if (typeof requestRefresh === "function") requestRefresh();
      } catch (err) {
        if (err.status !== 401) setFieldError(errorNode, err.message || "Upload failed.");
      } finally {
        setPending(submit, false, "Uploading…", "Upload certificate");
      }
    });

    panel.appendChild(el("div", { class: "panel-body" }, form));
    return panel;
  }

  function acmeCertPanel(requestRefresh) {
    const panel = el("section", { class: "panel", "aria-labelledby": "acme-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Automated" }),
          el("h2", { id: "acme-title", text: "Request Let's Encrypt certificate" })
        )
      )
    );

    const domainsInput = el("textarea", {
      id: "acme-domains",
      rows: "2",
      required: true,
      spellcheck: false,
      placeholder: "example.com, *.example.com",
    });
    const challengeSelect = el(
      "select",
      { id: "acme-challenge-type" },
      el("option", { value: "", text: "Auto (DNS-01 for wildcards)" }),
      el("option", { value: "http01", text: "HTTP-01" }),
      el("option", { value: "dns01", text: "DNS-01 (wildcard)" })
    );
    const feedback = el("div", { class: "alert", role: "status", hidden: true });
    const submit = el("button", { type: "submit", class: "btn btn-primary", text: "Request certificate" });

    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      field("Domains", domainsInput, "HTTP-01 requires port 80; DNS-01 supports *.example.com wildcards via the configured DNS provider."),
      field("Challenge type", challengeSelect),
      el("p", { class: "hint", text: "Automated issuance is available when ACME is configured on the server. Custom upload works now." }),
      feedback,
      el("div", { class: "form-actions" }, submit)
    );

    function showAcmeFeedback(message, tone) {
      feedback.className = `alert alert-${tone}`;
      feedback.textContent = t(message);
      feedback.hidden = false;
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      feedback.hidden = true;
      feedback.textContent = "";
      const domains = parseList(domainsInput.value);
      if (!domains.length) {
        showAcmeFeedback("Enter at least one domain.", "error");
        domainsInput.focus();
        return;
      }
      setPending(submit, true, "Requesting…", "Request certificate");
      try {
        const reqBody = { domains: domains };
        if (challengeSelect.value) reqBody.challenge_type = challengeSelect.value;
        await api("/api/certificates/acme", {
          method: "POST",
          body: reqBody,
        });
        showAcmeFeedback("Certificate request accepted. Issuance is pending.", "ok");
        toast("Let's Encrypt request accepted.", "ok");
        if (typeof requestRefresh === "function") requestRefresh();
      } catch (err) {
        if (err.status === 401) return;
        if (err.status === 501) {
          showAcmeFeedback(
            tf(
              "Automatic issuance is not available ({error}). Upload a custom certificate in the meantime.",
              { error: err.message }
            ),
            "info"
          );
        } else {
          showAcmeFeedback(err.message || "Certificate request failed.", "error");
        }
      } finally {
        setPending(submit, false, "Requesting…", "Request certificate");
      }
    });

    panel.appendChild(el("div", { class: "panel-body" }, form));
    return panel;
  }

  async function renderCertificates(mount, seq) {
    mount.appendChild(
      pageHeader("TLS", "SSL Certificates", "Upload custom PEM certificates or request automated issuance.")
    );

    const alertSlot = el("div", { class: "view-alert", role: "alert", hidden: true });
    const listBody = el("div", { class: "panel-body-flush" });
    const listPanel = el("section", { class: "panel", "aria-labelledby": "certs-title" });
    listPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Store" }),
          el("h2", { id: "certs-title", text: "Installed certificates" })
        ),
        el("button", { type: "button", class: "btn btn-small", text: "Refresh", onclick: () => navigate("certificates") })
      )
    );
    listPanel.appendChild(alertSlot);
    listPanel.appendChild(listBody);

    let refreshCertList = null;

    const body = el("div", { class: "view-body" });
    body.appendChild(listPanel);
    const forms = el(
      "div",
      { class: "split-grid" },
      uploadCertPanel(() => {
        if (refreshCertList) refreshCertList();
      }),
      acmeCertPanel(() => {
        if (refreshCertList) refreshCertList();
      })
    );
    body.appendChild(forms);
    mount.appendChild(body);

    async function load(initial) {
      if (initial) {
        clear(listBody);
        listBody.appendChild(loadingBlock("Loading certificates…"));
      }
      let certs;
      try {
        certs = await api("/api/certificates");
      } catch (err) {
        if (seq !== state.renderSeq || err.status === 401) return;
        clear(listBody);
        listBody.appendChild(errorBlock(err.message || "Failed to load certificates.", () => navigate("certificates")));
        return;
      }
      if (seq !== state.renderSeq) return;
      const list = Array.isArray(certs) ? certs : [];
      state.certs = list;
      updateNavCounts({ certificates: list.length });
      clear(listBody);
      if (!list.length) {
        listBody.appendChild(
          el(
            "div",
            { class: "empty-state" },
            el("span", { class: "empty-mark", "aria-hidden": "true", text: "TLS" }),
            el("p", { text: "No certificates installed." }),
            el("p", { class: "muted", text: "Upload a PEM certificate and key to enable HTTPS for proxy hosts." })
          )
        );
        return;
      }
      listBody.appendChild(
        certTable(list, async (cert) => {
          const domains = Array.isArray(cert.domains) ? cert.domains.join(", ") : cert.id;
          const confirmed = await confirmDialog({
            title: "Delete certificate",
            message: tf(
              "Remove the certificate for {domains}? Hosts referencing it must be updated first.",
              { domains: domains }
            ),
            confirmLabel: "Delete certificate",
          });
          if (!confirmed) return;
          try {
            await api(`/api/certificates/${encodeURIComponent(cert.id)}`, { method: "DELETE" });
            toast("Certificate deleted.", "ok");
            setAlert(alertSlot, "", "error");
            await load(false);
          } catch (err) {
            if (err.status === 401) return;
            setAlert(alertSlot, err.message || "Failed to delete certificate.", "error");
          }
        })
      );
    }

    refreshCertList = () => {
      setAlert(alertSlot, "", "error");
      return load(false);
    };

    await load(true);
  }

  /* ---------- Logs ---------- */

  function logActionTone(action) {
    if (action === "block") return "danger";
    if (action === "challenge") return "warn";
    if (action === "honeypot") return "honeypot";
    if (action === "monitor") return "info";
    return "ok";
  }

  function formatLogTime(unixSeconds) {
    if (typeof unixSeconds !== "number" || !Number.isFinite(unixSeconds)) return "—";
    const iso = new Date(unixSeconds * 1000).toISOString();
    return `${iso.slice(5, 10)} ${iso.slice(11, 19)}`;
  }

  async function renderLogs(mount, seq, opts) {
    const alertSlot = el("div", { class: "view-alert", role: "alert", hidden: true });
    const statsGrid = el("div", { class: "stat-grid" });
    const actionSelect = el(
      "select",
      { id: "log-action-filter", "aria-label": t("Action") },
      el("option", { value: "", text: "All actions" }),
      el("option", { value: "allow", text: "allow" }),
      el("option", { value: "block", text: "block" }),
      el("option", { value: "challenge", text: "challenge" }),
      el("option", { value: "honeypot", text: "honeypot" }),
      el("option", { value: "monitor", text: "monitor" })
    );
    const botCategorySelect = el(
      "select",
      { id: "log-bot-filter", "aria-label": t("Bot category") },
      el("option", { value: "", text: "All traffic" }),
      el("option", { value: "ai_crawler", text: "AI Crawlers" }),
      el("option", { value: "search_engine", text: "Search Engines" }),
      el("option", { value: "social_preview", text: "Social & Previews" }),
      el("option", { value: "seo_crawler", text: "SEO Crawlers" }),
      el("option", { value: "monitoring", text: "Monitoring" }),
      el("option", { value: "security_scanner", text: "Security Scanners" }),
      el("option", { value: "automation", text: "Automation" }),
      el("option", { value: "empty_ua", text: "Empty User-Agent" }),
      el("option", { value: "custom", text: "Custom" })
    );
    const searchInput = el("input", {
      id: "log-search-filter",
      type: "search",
      class: "log-filter-input",
      placeholder: t("Filter by IP, host, path, rule, request ID…"),
      spellcheck: false,
      autocomplete: "off",
    });
    if (opts && opts.search) searchInput.value = String(opts.search);
    if (opts && opts.botCategory) botCategorySelect.value = String(opts.botCategory);
    const ipInput = el("input", {
      id: "log-ip-filter",
      type: "text",
      class: "log-filter-input",
      placeholder: t("Client IP"),
      spellcheck: false,
      autocomplete: "off",
    });
    const hostInput = el("input", {
      id: "log-host-filter",
      type: "text",
      class: "log-filter-input",
      placeholder: t("Host"),
      spellcheck: false,
      autocomplete: "off",
    });
    const reasonInput = el("input", {
      id: "log-reason-filter",
      type: "text",
      class: "log-filter-input",
      placeholder: t("Reason (e.g. waf)"),
      spellcheck: false,
      autocomplete: "off",
    });
    const statusInput = el("input", {
      id: "log-status-filter",
      type: "number",
      min: "100",
      max: "599",
      step: "1",
      class: "log-filter-input",
      placeholder: t("Status"),
      autocomplete: "off",
    });
    const exportCsvLink = el("a", {
      id: "log-export-csv",
      class: "btn btn-small",
      href: "/api/logs/export?format=csv",
      download: "rwaf-logs.csv",
      text: "Export CSV",
    });
    const exportJsonLink = el("a", {
      id: "log-export-json",
      class: "btn btn-small",
      href: "/api/logs/export?format=json",
      download: "rwaf-logs.json",
      text: "Export JSON",
    });
    const autoCheckbox = el("input", { id: "log-auto-refresh", type: "checkbox" });
    autoCheckbox.checked = true;
    const autoLabel = el(
      "label",
      { for: "log-auto-refresh", class: "log-auto-refresh" },
      autoCheckbox,
      el("span", { text: "Auto-refresh" })
    );
    const refreshBtn = el("button", { type: "button", class: "btn btn-small", text: "Refresh" });
    const clearBtn = el("button", {
      type: "button",
      class: "btn btn-small btn-danger-ghost",
      text: "Clear logs",
    });

    const toolbar = el(
      "div",
      { class: "log-toolbar" },
      actionSelect,
      botCategorySelect,
      searchInput,
      ipInput,
      hostInput,
      reasonInput,
      statusInput,
      exportCsvLink,
      exportJsonLink,
      autoLabel,
      refreshBtn,
      clearBtn
    );
    const analyticsSlot = el("div", { class: "log-analytics" });
    const listBody = el("div", { class: "panel-body-flush" });
    const footerSlot = el("div", { class: "log-footer", hidden: true });
    const loadOlderBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Load older",
    });
    footerSlot.appendChild(loadOlderBtn);

    const panel = el("section", { class: "panel", "aria-labelledby": "logs-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Telemetry" }),
          el("h2", { id: "logs-title", text: "Traffic & security logs" })
        )
      )
    );
    panel.appendChild(alertSlot);
    panel.appendChild(toolbar);
    panel.appendChild(analyticsSlot);
    panel.appendChild(listBody);
    panel.appendChild(footerSlot);

    mount.appendChild(
      pageHeader(
        "Telemetry",
        "Logs",
        "Live WAF events, blocks, challenges and access logs."
      )
    );
    const body = el("div", { class: "view-body" }, statsGrid, panel);
    mount.appendChild(body);

    let entries = [];
    let debounceTimer = null;
    let pollTimer = null;
    let lastPageCount = 0;

    function filterParams() {
      const qs = new URLSearchParams();
      if (actionSelect.value) qs.set("action", actionSelect.value);
      if (botCategorySelect.value) qs.set("bot_category", botCategorySelect.value);
      const q = searchInput.value.trim();
      if (q) qs.set("search", q);
      const ip = ipInput.value.trim();
      if (ip) qs.set("ip", ip);
      const host = hostInput.value.trim();
      if (host) qs.set("host", host);
      const reason = reasonInput.value.trim();
      if (reason) qs.set("reason", reason);
      const status = statusInput.value.trim();
      if (status) qs.set("status", status);
      return qs;
    }

    function buildQuery(beforeId) {
      const qs = filterParams();
      qs.set("limit", "100");
      if (beforeId != null) qs.set("before_id", String(beforeId));
      return `/api/logs?${qs.toString()}`;
    }

    function updateExportLinks() {
      const csv = filterParams();
      csv.set("format", "csv");
      exportCsvLink.href = `/api/logs/export?${csv.toString()}`;
      const json = filterParams();
      json.set("format", "json");
      exportJsonLink.href = `/api/logs/export?${json.toString()}`;
    }

    function renderStats(stats) {
      clear(statsGrid);
      const s = stats || {};
      statsGrid.append(
        statCard("Total requests", String(s.total_requests || 0), s.persisted_enabled ? "redb + memory" : "memory"),
        statCard("Blocked", String(s.blocked_requests || 0), "403 / 429 / 413", (s.blocked_requests || 0) > 0 ? "danger" : "ok"),
        statCard("Challenged", String(s.challenged_requests || 0), "JS PoW", (s.challenged_requests || 0) > 0 ? "warn" : "ok"),
        statCard("Honeypot", String(s.honeypot_requests || 0), "decoy", (s.honeypot_requests || 0) > 0 ? "warn" : "ok"),
        statCard("Monitored", String(s.monitored_requests || 0), "log only", "info")
      );
    }

    function analyticsList(title, items) {
      const list = el("ul", { class: "analytics-list" });
      const rows = Array.isArray(items) ? items : [];
      if (!rows.length) {
        list.appendChild(el("li", { class: "analytics-empty", text: "No data yet." }));
      } else {
        for (const item of rows) {
          list.appendChild(
            el(
              "li",
              null,
              el("span", {
                class: "analytics-name",
                text: String(item.name || "—"),
                title: String(item.name || "—"),
              }),
              el("span", { class: "analytics-count", text: String(item.count || 0) })
            )
          );
        }
      }
      return el(
        "div",
        { class: "analytics-card" },
        el("h3", { text: title }),
        list
      );
    }

    function renderAnalytics(analytics) {
      clear(analyticsSlot);
      if (!analytics) return;
      const SVG_NS = "http://www.w3.org/2000/svg";
      function svgEl(tag, attrs, ...children) {
        const node = document.createElementNS(SVG_NS, tag);
        if (attrs) {
          for (const [k, v] of Object.entries(attrs)) {
            if (v !== null && v !== undefined && v !== false) node.setAttribute(k, String(v));
          }
        }
        for (const ch of children) {
          if (ch) node.appendChild(ch);
        }
        return node;
      }
      const buckets = Array.isArray(analytics.buckets) ? analytics.buckets : [];
      const peakTotal = buckets.reduce((max, bucket) => Math.max(max, bucket.total || 0), 0);
      const scaleMax = peakTotal || 1;
      const count = Math.max(buckets.length, 1);
      const slotW = 600 / count;
      const barW = Math.max(2, slotW - 2.5);
      const svg = svgEl("svg", {
        class: "log-chart-svg",
        viewBox: "0 0 600 100",
        preserveAspectRatio: "none",
        role: "img",
        "aria-label": t("Traffic per minute (last 60 minutes)"),
      });
      for (const y of [25, 50, 75]) {
        svg.appendChild(
          svgEl("line", { class: "log-svg-grid", x1: "0", y1: y, x2: "600", y2: y })
        );
      }
      buckets.forEach((bucket, idx) => {
        const total = bucket.total || 0;
        const blocked = bucket.blocked || 0;
        const x = (idx * slotW + 1.25).toFixed(2);
        const slotX = (idx * slotW).toFixed(2);
        const label = `${formatLogTime(bucket.minute_start)} — total ${total}, blocked ${blocked}`;
        const titleNode = document.createElementNS(SVG_NS, "title");
        titleNode.textContent = label;
        const g = svgEl(
          "g",
          { class: "log-svg-bar" },
          titleNode,
          svgEl("rect", { class: "log-svg-hit", x: slotX, y: "0", width: slotW.toFixed(2), height: "100" })
        );
        if (total > 0) {
          const totalH = Math.max(3, Math.round((total / scaleMax) * 96));
          g.appendChild(
            svgEl("rect", {
              class: "log-svg-total",
              x,
              y: String(100 - totalH),
              width: barW.toFixed(2),
              height: String(totalH),
              rx: "1",
            })
          );
        }
        if (blocked > 0) {
          const blockedH = Math.max(3, Math.round((blocked / scaleMax) * 96));
          g.appendChild(
            svgEl("rect", {
              class: "log-svg-blocked",
              x,
              y: String(100 - blockedH),
              width: barW.toFixed(2),
              height: String(blockedH),
              rx: "1",
            })
          );
        }
        svg.appendChild(g);
      });
      const firstBucket = buckets.length ? buckets[0].minute_start : null;
      const lastBucket = buckets.length ? buckets[buckets.length - 1].minute_start : null;
      analyticsSlot.appendChild(
        el(
          "div",
          { class: "analytics-card analytics-chart" },
          el(
            "div",
            { class: "log-chart-head" },
            el("h3", { text: "Traffic per minute (last 60 minutes)" }),
            el(
              "div",
              { class: "log-chart-legend", "aria-label": "Chart legend" },
              el("span", null, el("i", { class: "legend-total" }), "Total"),
              el("span", null, el("i", { class: "legend-blocked" }), "Blocked")
            )
          ),
          el("div", { class: "log-chart" }, svg),
          el(
            "div",
            { class: "log-chart-axis" },
            el("span", { text: firstBucket != null ? formatLogTime(firstBucket) : "—" }),
            el("span", { text: `max ${peakTotal}/min` }),
            el("span", { text: lastBucket != null ? formatLogTime(lastBucket) : "—" })
          )
        )
      );
      const grid = el(
        "div",
        { class: "analytics-grid" },
        analyticsList("Top attacker IPs", analytics.top_ips),
        analyticsList("Top triggered rules", analytics.top_rules),
        analyticsList("Top blocked paths", analytics.top_paths),
        analyticsList("Reason breakdown", analytics.by_reason)
      );
      analyticsSlot.appendChild(grid);
    }

    async function applyIpPolicy(ip, mode) {
      try {
        const current = await api("/api/settings");
        const targetKey = mode === "block" ? "blacklist_ips" : "allowlist_ips";
        const otherKey = mode === "block" ? "allowlist_ips" : "blacklist_ips";
        const target = Array.isArray(current[targetKey]) ? current[targetKey].slice() : [];
        if (!target.includes(ip)) target.push(ip);
        current[targetKey] = target;
        if (Array.isArray(current[otherKey])) {
          current[otherKey] = current[otherKey].filter((item) => item !== ip);
        }
        await api("/api/settings", { method: "PUT", body: current });
        toast(mode === "block" ? "IP added to blacklist." : "IP added to allowlist.", "ok");
      } catch (err) {
        if (err.status !== 401) toast(err.message || "Failed to update settings.", "error");
      }
    }

    async function excludePathPolicy(path) {
      if (!path || !path.startsWith("/")) return;
      try {
        const current = await api("/api/settings");
        const excluded =
          current.body_inspection && Array.isArray(current.body_inspection.excluded_paths)
            ? current.body_inspection.excluded_paths.slice()
            : [];
        if (!excluded.includes(path)) excluded.push(path);
        if (!current.body_inspection) current.body_inspection = {};
        current.body_inspection.excluded_paths = excluded;
        await api("/api/settings", { method: "PUT", body: current });
        toast("Path added to body inspection exclusions.", "ok");
      } catch (err) {
        if (err.status !== 401) toast(err.message || "Failed to update settings.", "error");
      }
    }

    function renderRows() {
      clear(listBody);
      if (!entries.length) {
        listBody.appendChild(
          el(
            "div",
            { class: "empty-state" },
            el("span", { class: "empty-mark", "aria-hidden": "true", text: "00" }),
            el("p", { text: "No log entries match the current filters." })
          )
        );
        footerSlot.hidden = true;
        return;
      }
      const table = el("table", { class: "data-table log-table" });
      table.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col", text: "Time" }),
            el("th", { scope: "col", text: "Action" }),
            el("th", { scope: "col", text: "Status" }),
            el("th", { scope: "col", text: "Client IP" }),
            el("th", { scope: "col", text: "Host" }),
            el("th", { scope: "col", text: "Request" }),
            el("th", { scope: "col", text: "Reason / Rules" }),
            el("th", { scope: "col", text: "Latency" }),
            el("th", { scope: "col", class: "col-actions", text: "Actions" })
          )
        )
      );
      const tbody = el("tbody");
      for (const entry of entries) {
        const ipText = entry.country ? `${entry.client_ip} (${entry.country})` : String(entry.client_ip || "—");
        const rules = Array.isArray(entry.matched_rules) && entry.matched_rules.length
          ? `${entry.reason} · ${entry.matched_rules.join(", ")}`
          : String(entry.reason || "—");
        const reqText = `${entry.method || "GET"} ${entry.path || "/"}`;
        const reqIdFull = String(entry.request_id || "");
        const reqIdShort = reqIdFull.length > 8 ? reqIdFull.slice(0, 8) : reqIdFull;
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "mono", text: formatLogTime(entry.timestamp_unix) }),
            el("td", null, badge(String(entry.action || "allow"), logActionTone(entry.action))),
            el("td", { class: "mono", text: String(entry.status || 0) }),
            el("td", { class: "mono", text: ipText }),
            el("td", { class: "mono", text: String(entry.host || "—") }),
            el(
              "td",
              { class: "mono cell-path", title: reqIdFull ? `${reqText} [${reqIdFull}]` : reqText },
              el("div", { text: reqText }),
              reqIdShort ? el("div", { class: "log-req-id", text: reqIdShort }) : null,
              entry.ja4h ? el("div", { class: "log-req-id", title: `JA4H: ${entry.ja4h}`, text: entry.ja4h }) : null
            ),
            el(
              "td",
              { class: "mono cell-rules" },
              el("div", { text: entry.risk_score ? `${rules} (${entry.risk_score})` : rules }),
              entry.bot_name
                ? (() => {
                    const chip = document.createElement("span");
                    chip.className = `badge log-bot-chip ${botCategoryBadgeClass(entry.bot_category)}`;
                    chip.textContent = entry.bot_name;
                    chip.title = entry.bot_category || "bot";
                    return chip;
                  })()
                : null
            ),
            el("td", { class: "mono", text: `${entry.latency_ms != null ? entry.latency_ms : 0} ms` }),
            el(
              "td",
              { class: "col-actions" },
              el(
                "div",
                { class: "row-actions log-row-actions" },
                entry.client_ip && entry.client_ip !== "—"
                  ? el("button", {
                      type: "button",
                      class: "btn btn-small btn-danger-ghost",
                      text: "Block IP",
                      onclick: () => applyIpPolicy(entry.client_ip, "block"),
                    })
                  : null,
                entry.client_ip && entry.client_ip !== "—"
                  ? el("button", {
                      type: "button",
                      class: "btn btn-small",
                      text: "Allow IP",
                      onclick: () => applyIpPolicy(entry.client_ip, "allow"),
                    })
                  : null,
                entry.path && String(entry.path).startsWith("/")
                  ? el("button", {
                      type: "button",
                      class: "btn btn-small",
                      text: "Exclude path",
                      onclick: () => excludePathPolicy(entry.path),
                    })
                  : null
              )
            )
          )
        );
      }
      table.appendChild(tbody);
      listBody.appendChild(el("div", { class: "table-wrap" }, table));
      footerSlot.hidden = lastPageCount < 100;
    }

    async function fetchLogs(opts) {
      const append = Boolean(opts && opts.append);
      const initial = Boolean(opts && opts.initial);
      if (initial) {
        clear(listBody);
        listBody.appendChild(loadingBlock("Loading logs…"));
      }
      const beforeId = append && entries.length ? entries[entries.length - 1].id : null;
      try {
        const data = await api(buildQuery(beforeId));
        if (seq !== state.renderSeq) return;
        const page = Array.isArray(data && data.entries) ? data.entries : [];
        lastPageCount = page.length;
        entries = append ? entries.concat(page) : page;
        renderStats(data && data.stats);
        renderAnalytics(data && data.analytics);
        renderRows();
        setAlert(alertSlot, "", "error");
      } catch (err) {
        if (seq !== state.renderSeq || err.status === 401) return;
        if (initial) {
          clear(listBody);
          listBody.appendChild(errorBlock(err.message || "Failed to load logs.", () => navigate("logs")));
        } else {
          setAlert(alertSlot, err.message || "Failed to load logs.", "error");
        }
      }
    }

    function schedulePoll() {
      if (pollTimer) {
        window.clearTimeout(pollTimer);
        pollTimer = null;
      }
      if (seq !== state.renderSeq || !autoCheckbox.checked || !mount.isConnected) return;
      pollTimer = window.setTimeout(async () => {
        if (seq !== state.renderSeq || !mount.isConnected) return;
        if (autoCheckbox.checked) await fetchLogs({ append: false });
        schedulePoll();
      }, 3000);
    }

    function scheduleFetch() {
      updateExportLinks();
      if (debounceTimer) window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => {
        void fetchLogs({ append: false });
      }, 250);
    }

    actionSelect.addEventListener("change", () => {
      updateExportLinks();
      void fetchLogs({ append: false });
    });
    botCategorySelect.addEventListener("change", () => {
      updateExportLinks();
      void fetchLogs({ append: false });
    });
    for (const input of [searchInput, ipInput, hostInput, reasonInput, statusInput]) {
      input.addEventListener("input", scheduleFetch);
    }
    updateExportLinks();
    autoCheckbox.addEventListener("change", schedulePoll);
    refreshBtn.addEventListener("click", () => {
      void fetchLogs({ append: false });
    });
    loadOlderBtn.addEventListener("click", () => {
      void fetchLogs({ append: true });
    });
    clearBtn.addEventListener("click", async () => {
      const confirmed = await confirmDialog({
        title: "Clear logs",
        message: "Clear all stored traffic logs?",
        confirmLabel: "Clear logs",
      });
      if (!confirmed) return;
      try {
        await api("/api/logs", { method: "DELETE" });
        toast("Logs cleared.", "ok");
        entries = [];
        lastPageCount = 0;
        await fetchLogs({ append: false });
      } catch (err) {
        if (err.status === 401) return;
        setAlert(alertSlot, err.message || "Failed to clear logs.", "error");
      }
    });

    await fetchLogs({ initial: true });
    schedulePoll();
  }

  function parseWeightedUpstreamEntry(token) {
    const raw = String(token || "").trim();
    if (!raw) return { error: "" };
    let hostPort = raw;
    let weight = 1;
    const at = raw.lastIndexOf("@");
    if (at > 0) {
      const wRaw = raw.slice(at + 1).trim();
      weight = Number(wRaw);
      hostPort = raw.slice(0, at).trim();
    }
    if (!Number.isInteger(weight) || weight < 1 || weight > 1000) {
      return {
        error: tf("Weight for upstream '{line}' must be an integer between 1 and 1000.", {
          line: raw,
        }),
      };
    }
    const sep = hostPort.lastIndexOf(":");
    if (sep <= 0 || sep === hostPort.length - 1) {
      return {
        error: tf(
          "Additional upstream '{line}' must be in host:port format with port 1–65535 (optional @weight).",
          { line: raw }
        ),
      };
    }
    const host = hostPort.slice(0, sep).trim();
    const portRaw = hostPort.slice(sep + 1).trim();
    const port = Number(portRaw);
    if (!host || !/^\d+$/.test(portRaw) || !Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        error: tf(
          "Additional upstream '{line}' must be in host:port format with port 1–65535 (optional @weight).",
          { line: raw }
        ),
      };
    }
    return { value: { host, port, weight } };
  }

  function formatWeightedUpstream(ep) {
    const weight = ep && ep.weight != null ? Number(ep.weight) : 1;
    return `${ep.host}:${ep.port}${Number.isInteger(weight) && weight !== 1 ? `@${weight}` : ""}`;
  }

  function hostUpdatePayload(host, overrides = {}) {
    const payload = {
      domains: host.domains,
      scheme: host.scheme || "http",
      upstream_host: host.upstream_host,
      upstream_port: host.upstream_port,
      upstream_weight: host.upstream_weight ?? 1,
      upstream_http2: host.upstream_http2 === true,
      extra_upstreams: Array.isArray(host.extra_upstreams)
        ? host.extra_upstreams.map((ep) => ({
            host: ep.host,
            port: ep.port,
            weight: ep.weight ?? 1,
          }))
        : [],
      connect_timeout_ms: host.connect_timeout_ms ?? null,
      read_timeout_ms: host.read_timeout_ms ?? null,
      write_timeout_ms: host.write_timeout_ms ?? null,
      health_check_interval_secs: host.health_check_interval_secs ?? null,
      health_check_http: host.health_check_http ?? null,
      certificate_id: host.certificate_id || null,
      waf_enabled: Boolean(host.waf_enabled),
      challenge_enabled: Boolean(host.challenge_enabled),
      waf_policy: host.waf_policy || null,
      enabled: host.enabled !== false,
      max_request_body_bytes: host.max_request_body_bytes ?? null,
      path_routes: Array.isArray(host.path_routes)
        ? host.path_routes.map((pr) => ({
            path_prefix: pr.path_prefix,
            scheme: pr.scheme || "http",
            upstream_host: pr.upstream_host,
            upstream_port: pr.upstream_port,
            upstream_weight: pr.upstream_weight ?? 1,
            upstream_http2: pr.upstream_http2 === true,
            extra_upstreams: Array.isArray(pr.extra_upstreams)
              ? pr.extra_upstreams.map((ep) => ({
                  host: ep.host,
                  port: ep.port,
                  weight: ep.weight ?? 1,
                }))
              : [],
            connect_timeout_ms: pr.connect_timeout_ms ?? null,
            read_timeout_ms: pr.read_timeout_ms ?? null,
            write_timeout_ms: pr.write_timeout_ms ?? null,
            upstream_tls: pr.upstream_tls
              ? {
                  sni: pr.upstream_tls.sni || null,
                  ca_pem: pr.upstream_tls.ca_pem || null,
                  client_cert_pem: pr.upstream_tls.client_cert_pem || null,
                  client_key_pem: null,
                  insecure_skip_verify: Boolean(pr.upstream_tls.insecure_skip_verify),
                }
              : null,
          }))
        : [],
      upstream_tls: host.upstream_tls
        ? {
            sni: host.upstream_tls.sni || null,
            ca_pem: host.upstream_tls.ca_pem || null,
            client_cert_pem: host.upstream_tls.client_cert_pem || null,
            client_key_pem: null,
            insecure_skip_verify: Boolean(host.upstream_tls.insecure_skip_verify),
          }
        : null,
    };
    return { ...payload, ...overrides };
  }

  function endpointHealthList(upstreams) {
    const list = Array.isArray(upstreams) ? upstreams : [];
    if (!list.length) return el("span", { class: "muted", text: "—" });
    return el(
      "div",
      { class: "endpoint-list" },
      ...list.map((ep) =>
        el(
          "span",
          { class: "endpoint-item" },
          el("span", { class: "mono", text: `${ep.host}:${ep.port}` }),
          ep.weight != null
            ? el("span", { class: "muted", text: `×${ep.weight}` })
            : null,
          ep.healthy === null || ep.healthy === undefined
            ? null
            : badge(ep.healthy ? "healthy" : "unhealthy", ep.healthy ? "ok" : "danger")
        )
      )
    );
  }

  async function saveSettingsPatch(patch) {
    const current = await api("/api/settings");
    const next = { ...current, ...patch };
    return api("/api/settings", { method: "PUT", body: next });
  }

  async function renderLoadBalancing(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Load Balancing",
        "Inspect upstream pools and edit round-robin/failover targets and pool timeouts per host."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading load balancing…"));

    let hosts;
    let status;
    try {
      const results = await Promise.all([api("/api/hosts"), api("/api/routing/status")]);
      hosts = results[0];
      status = results[1];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load load balancing.", () => navigate("load-balancing")));
      return;
    }
    if (seq !== state.renderSeq) return;
    const hostList = Array.isArray(hosts) ? hosts : [];
    const statusById = new Map(
      (status && Array.isArray(status.hosts) ? status.hosts : []).map((item) => [item.host_id, item])
    );
    clear(body);

    const alertSlot = el("div", { class: "view-alert", role: "alert", hidden: true });
    const panel = el("section", { class: "panel", "aria-labelledby": "lb-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { id: "lb-title", text: "Upstream pools" })
        ),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Refresh",
          onclick: () => navigate("load-balancing"),
        })
      )
    );
    panel.appendChild(alertSlot);
    const listBody = el("div", { class: "panel-body-flush" });
    panel.appendChild(listBody);
    body.appendChild(panel);

    if (!hostList.length) {
      listBody.appendChild(
        el(
          "div",
          { class: "empty-state" },
          el("p", { text: "No proxy hosts configured." }),
          el("p", { class: "muted", text: "Add a proxy host first, then configure its upstream pool here." }),
          el("button", {
            type: "button",
            class: "btn btn-primary",
            text: "Add proxy host",
            onclick: () => openHostModal(null, () => navigate("load-balancing")),
          })
        )
      );
      return;
    }

    const table = el(
      "table",
      { class: "data-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Host" }),
          el("th", { scope: "col", text: "Pool" }),
          el("th", { scope: "col", text: "Algorithm" }),
          el("th", { scope: "col", text: "Upstreams / health" }),
          el("th", { scope: "col", class: "col-actions", text: "Actions" })
        )
      )
    );
    const tbody = el("tbody");
    for (const host of hostList) {
      const domains = Array.isArray(host.domains) ? host.domains.join(", ") : host.id;
      const statusHost = statusById.get(host.id);
      const defaultStatus = statusHost ? statusHost.default_pool : null;
      const defaultUpstreams =
        defaultStatus && Array.isArray(defaultStatus.upstreams)
          ? defaultStatus.upstreams
          : [
              { host: host.upstream_host, port: host.upstream_port, weight: host.upstream_weight ?? 1, healthy: null },
              ...(Array.isArray(host.extra_upstreams)
                ? host.extra_upstreams.map((ep) => ({ host: ep.host, port: ep.port, weight: ep.weight ?? 1, healthy: null }))
                : []),
            ];
      tbody.appendChild(
        el(
          "tr",
          null,
          el(
            "td",
            { class: "cell-domains" },
            el("span", { class: "mono", text: domains }),
            host.enabled === false ? badge("disabled", "warn") : null
          ),
          el("td", { text: "default" }),
          el("td", null, badge("weighted round-robin + failover", "info")),
          el("td", null, endpointHealthList(defaultUpstreams)),
          el(
            "td",
            { class: "col-actions" },
            el("button", {
              type: "button",
              class: "btn btn-small",
              text: "Edit pool",
              onclick: () => openLoadBalanceModal(host, () => navigate("load-balancing")),
            })
          )
        )
      );
      for (const pr of Array.isArray(host.path_routes) ? host.path_routes : []) {
        const statusRoute = statusHost
          ? (statusHost.path_routes || []).find((item) => item.path_prefix === pr.path_prefix)
          : null;
        const poolStatus = statusRoute ? statusRoute.pool : null;
        const routeUpstreams =
          poolStatus && Array.isArray(poolStatus.upstreams)
            ? poolStatus.upstreams
            : [
                { host: pr.upstream_host, port: pr.upstream_port, weight: pr.upstream_weight ?? 1, healthy: null },
                ...(Array.isArray(pr.extra_upstreams)
                  ? pr.extra_upstreams.map((ep) => ({ host: ep.host, port: ep.port, weight: ep.weight ?? 1, healthy: null }))
                  : []),
              ];
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "muted", text: "↳ path route" }),
            el("td", { class: "mono", text: pr.path_prefix }),
            el("td", null, badge("weighted round-robin + failover", "info")),
            el("td", null, endpointHealthList(routeUpstreams)),
            el("td", { class: "col-actions" }, el("span", { class: "muted", text: "Edit in Proxy Hosts" }))
          )
        );
      }
    }
    table.appendChild(tbody);
    listBody.appendChild(el("div", { class: "table-wrap" }, table));
  }

  function openLoadBalanceModal(host, onSaved) {
    const extraInput = el("textarea", {
      id: "lb-extra-upstreams",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "127.0.0.1:8081\n127.0.0.1:8082",
    });
    if (Array.isArray(host.extra_upstreams)) {
      extraInput.value = host.extra_upstreams.map(formatWeightedUpstream).join("\n");
    }
    const primaryWeightInput = el("input", {
      id: "lb-primary-weight",
      type: "number",
      min: "1",
      max: "1000",
      step: "1",
      placeholder: "1",
    });
    primaryWeightInput.value = String(host.upstream_weight != null ? host.upstream_weight : 1);
    const lbHttp2Checkbox = el("input", { id: "lb-upstream-http2", type: "checkbox" });
    lbHttp2Checkbox.checked = host.upstream_http2 === true;
    const connectInput = el("input", {
      id: "lb-connect-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "5000",
    });
    if (host.connect_timeout_ms != null) connectInput.value = String(host.connect_timeout_ms);
    const readInput = el("input", {
      id: "lb-read-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30000",
    });
    if (host.read_timeout_ms != null) readInput.value = String(host.read_timeout_ms);
    const writeInput = el("input", {
      id: "lb-write-timeout",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "30000",
    });
    if (host.write_timeout_ms != null) writeInput.value = String(host.write_timeout_ms);
    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      el("p", {
        class: "hint",
        text: "Requests use smooth weighted round-robin over healthy upstreams with failover to the next untried endpoint.",
      }),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Primary upstream",
          el("input", {
            type: "text",
            value: `${host.upstream_host}:${host.upstream_port}`,
            readOnly: true,
            class: "mono",
          })
        ),
        field("Primary weight", primaryWeightInput, "Integer 1–1000 (default 1).")
      ),
      checkboxField(
        "Upstream HTTP/2 (gRPC/h2c)",
        lbHttp2Checkbox,
        "Use HTTP/2 to the upstream pool (strict h2 for gRPC; TLS uses ALPN h2)."
      ),
      field(
        "Additional upstreams (host:port@weight)",
        extraInput,
        "One target per line: host:port or host:port@weight (weight 1–1000)."
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Connect timeout (ms)", connectInput, "Default 5000 ms."),
        field("Read timeout (ms)", readInput, "Default 30000 ms."),
        field("Write timeout (ms)", writeInput, "Default 30000 ms.")
      ),
      errorNode
    );
    let modal;
    const parseOptional = (input, label) => {
      const raw = input.value.trim();
      if (raw === "") return null;
      const num = Number(raw);
      if (!Number.isInteger(num) || num < 1) {
        setFieldError(errorNode, `${label} must be a positive integer or left empty.`);
        input.focus();
        throw new Error("invalid");
      }
      return num;
    };
    const submit = async (close) => {
      setFieldError(errorNode, "");
      try {
        const extraUpstreams = [];
        for (const line of String(extraInput.value || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean)) {
          const parsed = parseWeightedUpstreamEntry(line);
          if (!parsed.value) throw new Error(parsed.error);
          extraUpstreams.push(parsed.value);
        }
        const primaryWeightRaw = primaryWeightInput.value.trim() || "1";
        const upstream_weight = Number(primaryWeightRaw);
        if (!Number.isInteger(upstream_weight) || upstream_weight < 1 || upstream_weight > 1000) {
          setFieldError(errorNode, "Primary weight must be an integer between 1 and 1000.");
          primaryWeightInput.focus();
          throw new Error("invalid");
        }
        const connect_timeout_ms = parseOptional(connectInput, "Connect timeout");
        const read_timeout_ms = parseOptional(readInput, "Read timeout");
        const write_timeout_ms = parseOptional(writeInput, "Write timeout");
        await api(`/api/hosts/${encodeURIComponent(host.id)}`, {
          method: "PUT",
          body: hostUpdatePayload(host, {
            upstream_weight,
            upstream_http2: lbHttp2Checkbox.checked,
            extra_upstreams: extraUpstreams,
            connect_timeout_ms,
            read_timeout_ms,
            write_timeout_ms,
          }),
        });
        toast("Load balancing settings saved.", "ok");
        close();
        onSaved();
      } catch (err) {
        if (err && err.message === "invalid") return;
        if (err.status === 401) return;
        setFieldError(errorNode, err.message || "Failed to save load balancing settings.");
      }
    };
    modal = openModal({
      title: "Edit upstream pool",
      bodyNode: form,
      footer: (close) => [
        el("button", { type: "button", class: "btn", text: "Cancel", onclick: close }),
        el("button", {
          type: "button",
          class: "btn btn-primary",
          text: "Save pool",
          onclick: () => void submit(close),
        }),
      ],
    });
    void modal;
  }

  async function renderHealthChecks(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Health Checks",
        "View live upstream health and configure TCP/HTTP health probes per host."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading health checks…"));

    let hosts;
    let status;
    try {
      const results = await Promise.all([api("/api/hosts"), api("/api/routing/status")]);
      hosts = results[0];
      status = results[1];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load health checks.", () => navigate("health-checks")));
      return;
    }
    if (seq !== state.renderSeq) return;
    const hostList = Array.isArray(hosts) ? hosts : [];
    const statusById = new Map(
      (status && Array.isArray(status.hosts) ? status.hosts : []).map((item) => [item.host_id, item])
    );
    clear(body);

    const panel = el("section", { class: "panel", "aria-labelledby": "hc-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { id: "hc-title", text: "Health checks" })
        ),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Refresh",
          onclick: () => navigate("health-checks"),
        })
      )
    );
    const listBody = el("div", { class: "panel-body-flush" });
    panel.appendChild(listBody);
    body.appendChild(panel);

    if (!hostList.length) {
      listBody.appendChild(
        el("div", { class: "empty-state" }, el("p", { text: "No proxy hosts configured." }))
      );
      return;
    }
    const table = el(
      "table",
      { class: "data-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Host" }),
          el("th", { scope: "col", text: "Interval" }),
          el("th", { scope: "col", text: "Probe" }),
          el("th", { scope: "col", text: "Endpoint health" }),
          el("th", { scope: "col", class: "col-actions", text: "Actions" })
        )
      )
    );
    const tbody = el("tbody");
    for (const host of hostList) {
      const domains = Array.isArray(host.domains) ? host.domains.join(", ") : host.id;
      const statusHost = statusById.get(host.id);
      const defaultPool = statusHost ? statusHost.default_pool : null;
      const endpoints =
        defaultPool && Array.isArray(defaultPool.upstreams)
          ? defaultPool.upstreams
          : [
              { host: host.upstream_host, port: host.upstream_port, weight: host.upstream_weight ?? 1, healthy: null },
              ...(Array.isArray(host.extra_upstreams)
                ? host.extra_upstreams.map((ep) => ({ host: ep.host, port: ep.port, weight: ep.weight ?? 1, healthy: null }))
                : []),
            ];
      for (const pr of Array.isArray(host.path_routes) ? host.path_routes : []) {
        const routeStatus = statusHost
          ? (statusHost.path_routes || []).find((item) => item.path_prefix === pr.path_prefix)
          : null;
        if (routeStatus && routeStatus.pool && Array.isArray(routeStatus.pool.upstreams)) {
          for (const ep of routeStatus.pool.upstreams) {
            if (!endpoints.some((e) => e.host === ep.host && e.port === ep.port)) endpoints.push(ep);
          }
        }
      }
      const interval =
        host.health_check_interval_secs != null
          ? `${host.health_check_interval_secs}s`
          : statusHost && statusHost.health_check_interval_secs != null
            ? `${statusHost.health_check_interval_secs}s (auto)`
            : "off";
      const hc = host.health_check_http;
      const probe = hc
        ? `HTTP ${hc.path}${hc.expected_status ? ` → ${hc.expected_status}` : ""}${hc.host ? ` (Host ${hc.host})` : ""}`
        : "TCP connect";
      tbody.appendChild(
        el(
          "tr",
          null,
          el(
            "td",
            { class: "cell-domains" },
            el("span", { class: "mono", text: domains }),
            host.enabled === false ? badge("disabled", "warn") : null
          ),
          el("td", { class: "mono", text: interval }),
          el("td", { class: "mono", text: probe }),
          el("td", null, endpointHealthList(endpoints)),
          el(
            "td",
            { class: "col-actions" },
            el("button", {
              type: "button",
              class: "btn btn-small",
              text: "Edit checks",
              onclick: () => openHealthCheckModal(host, () => navigate("health-checks")),
            })
          )
        )
      );
    }
    table.appendChild(tbody);
    listBody.appendChild(el("div", { class: "table-wrap" }, table));
  }

  function openHealthCheckModal(host, onSaved) {
    const intervalInput = el("input", {
      id: "hc-interval",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "10",
    });
    if (host.health_check_interval_secs != null) intervalInput.value = String(host.health_check_interval_secs);
    const existing = host.health_check_http || null;
    const pathInput = el("input", { id: "hc-path", type: "text", spellcheck: false, placeholder: "/healthz" });
    if (existing && existing.path) pathInput.value = existing.path;
    const statusInput = el("input", {
      id: "hc-status",
      type: "number",
      min: "100",
      max: "599",
      step: "1",
      placeholder: "200-399",
    });
    if (existing && existing.expected_status != null) statusInput.value = String(existing.expected_status);
    const hostHeaderInput = el("input", {
      id: "hc-host",
      type: "text",
      spellcheck: false,
      placeholder: "Host header (optional)",
    });
    if (existing && existing.host) hostHeaderInput.value = existing.host;
    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      el("p", {
        class: "hint",
        text: "Leave interval empty to disable active probing (multi-upstream hosts default to 10s). Leave HTTP path empty for TCP connect probes.",
      }),
      field("Health check interval (s)", intervalInput, "Positive integer seconds, or empty to disable."),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("HTTP health check path", pathInput, "HTTP GET path, e.g. /healthz."),
        field("Expected status", statusInput, "Optional single HTTP status code (100–599)."),
        field("Host header", hostHeaderInput, "Optional Host override for the probe.")
      ),
      errorNode
    );
    const submit = async (close) => {
      setFieldError(errorNode, "");
      let interval = null;
      if (intervalInput.value.trim() !== "") {
        interval = Number(intervalInput.value.trim());
        if (!Number.isInteger(interval) || interval < 1) {
          setFieldError(errorNode, "Health check interval must be a positive integer or left empty.");
          intervalInput.focus();
          return;
        }
      }
      let health_check_http = null;
      const path = pathInput.value.trim();
      if (path) {
        if (!path.startsWith("/") || /\s/.test(path)) {
          setFieldError(errorNode, "HTTP health check path must start with '/' and contain no spaces.");
          pathInput.focus();
          return;
        }
        let expected_status = null;
        if (statusInput.value.trim() !== "") {
          expected_status = Number(statusInput.value.trim());
          if (!Number.isInteger(expected_status) || expected_status < 100 || expected_status > 599) {
            setFieldError(errorNode, "Expected status must be between 100 and 599 or left empty.");
            statusInput.focus();
            return;
          }
        }
        const hostHeader = hostHeaderInput.value.trim();
        if (hostHeader && /\s/.test(hostHeader)) {
          setFieldError(errorNode, "Host header must not contain whitespace.");
          hostHeaderInput.focus();
          return;
        }
        health_check_http = { path, expected_status, host: hostHeader || null };
      }
      try {
        await api(`/api/hosts/${encodeURIComponent(host.id)}`, {
          method: "PUT",
          body: hostUpdatePayload(host, {
            health_check_interval_secs: interval,
            health_check_http,
          }),
        });
        toast("Health check settings saved.", "ok");
        close();
        onSaved();
      } catch (err) {
        if (err.status === 401) return;
        setFieldError(errorNode, err.message || "Failed to save health check settings.");
      }
    };
    openModal({
      title: "Edit health checks",
      bodyNode: form,
      footer: (close) => [
        el("button", { type: "button", class: "btn", text: "Cancel", onclick: close }),
        el("button", {
          type: "button",
          class: "btn btn-primary",
          text: "Save health checks",
          onclick: () => void submit(close),
        }),
      ],
    });
  }

  async function renderConnectionPooling(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Connection Pooling",
        "Tune Pingora's built-in upstream connection reuse and TCP keepalive settings."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading connection pool settings…"));
    let settings;
    try {
      settings = await api("/api/settings");
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load connection pool settings.", () => navigate("pooling")));
      return;
    }
    if (seq !== state.renderSeq) return;
    clear(body);
    const pool = settings && settings.connection_pool ? settings.connection_pool : {};
    const idleInput = el("input", {
      id: "pool-idle",
      type: "number",
      min: "1",
      max: "86400",
      step: "1",
      placeholder: "Pingora default",
    });
    if (pool.idle_timeout_secs != null) idleInput.value = String(pool.idle_timeout_secs);
    const kaIdleInput = el("input", {
      id: "pool-ka-idle",
      type: "number",
      min: "1",
      max: "86400",
      step: "1",
      placeholder: "Disabled",
    });
    if (pool.tcp_keepalive_idle_secs != null) kaIdleInput.value = String(pool.tcp_keepalive_idle_secs);
    const kaIntervalInput = el("input", {
      id: "pool-ka-interval",
      type: "number",
      min: "1",
      max: "86400",
      step: "1",
      placeholder: "Same as idle",
    });
    if (pool.tcp_keepalive_interval_secs != null) kaIntervalInput.value = String(pool.tcp_keepalive_interval_secs);
    const kaCountInput = el("input", {
      id: "pool-ka-count",
      type: "number",
      min: "1",
      max: "100",
      step: "1",
      placeholder: "3",
    });
    if (pool.tcp_keepalive_count != null) kaCountInput.value = String(pool.tcp_keepalive_count);
    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const saveBtn = el("button", { type: "submit", class: "btn btn-primary", text: "Save pool settings" });
    const form = el(
      "form",
      { class: "panel settings-form", novalidate: true },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { text: "Upstream connection pool" })
        )
      ),
      el(
        "div",
        { class: "form-body" },
        el("p", {
          class: "hint",
          text: "Pingora automatically pools and reuses upstream HTTP connections. Empty fields keep Pingora defaults; these values apply globally to upstream peers.",
        }),
        field(
          "Pool idle timeout (s)",
          idleInput,
          "Seconds an idle upstream connection stays in the reuse pool before closing (empty = Pingora default)."
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field(
            "TCP keepalive idle (s)",
            kaIdleInput,
            "Enable TCP keepalive after this idle time (empty disables keepalive)."
          ),
          field(
            "TCP keepalive interval (s)",
            kaIntervalInput,
            "Seconds between keepalive probes (defaults to idle time)."
          ),
          field("TCP keepalive count", kaCountInput, "Probes before closing (default 3).")
        ),
        errorNode,
        el("div", { class: "form-actions" }, saveBtn)
      )
    );
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      const parseOpt = (input, label, max) => {
        if (input.value.trim() === "") return null;
        const num = Number(input.value.trim());
        if (!Number.isInteger(num) || num < 1 || num > max) {
          setFieldError(
            errorNode,
            tf("{label} must be an integer between 1 and {max}, or empty.", {
              label: t(label),
              max: max,
            })
          );
          input.focus();
          return undefined;
        }
        return num;
      };
      const idle_timeout_secs = parseOpt(idleInput, "Pool idle timeout", 86400);
      if (idle_timeout_secs === undefined) return;
      const tcp_keepalive_idle_secs = parseOpt(kaIdleInput, "TCP keepalive idle", 86400);
      if (tcp_keepalive_idle_secs === undefined) return;
      const tcp_keepalive_interval_secs = parseOpt(kaIntervalInput, "TCP keepalive interval", 86400);
      if (tcp_keepalive_interval_secs === undefined) return;
      const tcp_keepalive_count = parseOpt(kaCountInput, "TCP keepalive count", 100);
      if (tcp_keepalive_count === undefined) return;
      if (tcp_keepalive_interval_secs != null && tcp_keepalive_idle_secs == null) {
        setFieldError(errorNode, "TCP keepalive idle must be set when interval is configured.");
        kaIdleInput.focus();
        return;
      }
      setPending(saveBtn, true, "Saving…", "Save pool settings");
      try {
        await saveSettingsPatch({
          connection_pool: {
            idle_timeout_secs,
            tcp_keepalive_idle_secs,
            tcp_keepalive_interval_secs,
            tcp_keepalive_count,
          },
        });
        toast("Connection pool settings saved.", "ok");
      } catch (err) {
        if (err.status !== 401) setFieldError(errorNode, err.message || "Failed to save connection pool settings.");
      } finally {
        setPending(saveBtn, false, "Saving…", "Save pool settings");
      }
    });
    body.appendChild(form);
  }

  async function renderRateLimiting(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Rate Limiting",
        "Configure fast per-client-IP and per-path rate limits. IP allowlist/blocklist stays in Settings."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading rate limiting settings…"));
    let settings;
    try {
      settings = await api("/api/settings");
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load rate limiting settings.", () => navigate("rate-limit")));
      return;
    }
    if (seq !== state.renderSeq) return;
    clear(body);
    const rate = settings && settings.rate_limit ? settings.rate_limit : {};
    const ipRpsInput = el("input", { id: "rl-ip-rps", type: "number", min: "1", step: "1", required: true });
    ipRpsInput.value = String(rate.requests_per_second != null ? rate.requests_per_second : 100);
    const ipBurstInput = el("input", { id: "rl-ip-burst", type: "number", min: "1", step: "1", placeholder: "Automatic" });
    if (rate.burst_size != null) ipBurstInput.value = String(rate.burst_size);
    const uriRpsInput = el("input", { id: "rl-uri-rps", type: "number", min: "1", step: "1", placeholder: "Disabled" });
    if (rate.uri_requests_per_second != null) uriRpsInput.value = String(rate.uri_requests_per_second);
    const uriBurstInput = el("input", { id: "rl-uri-burst", type: "number", min: "1", step: "1", placeholder: "Automatic" });
    if (rate.uri_burst_size != null) uriBurstInput.value = String(rate.uri_burst_size);
    const scopedEntries = [];
    const scopedList = el("div", { class: "path-routes-editor" });
    const scopedEmpty = el("p", { class: "muted", text: "No scoped rate-limit rules configured." });
    function syncScopedEmpty() {
      if (scopedEntries.length && scopedEmpty.parentNode) scopedEmpty.remove();
      if (!scopedEntries.length && !scopedEmpty.parentNode) scopedList.appendChild(scopedEmpty);
    }
    function addScopedRow(rule) {
      const idInput = el("input", { type: "text", spellcheck: false, placeholder: "api-limit" });
      idInput.value = rule && rule.id ? rule.id : "";
      const nameInput = el("input", { type: "text", placeholder: "API Limit" });
      nameInput.value = rule && rule.name ? rule.name : "";
      const enabledBox = el("input", { type: "checkbox" });
      enabledBox.checked = rule ? rule.enabled !== false : true;
      const hostInput = el("input", { type: "text", spellcheck: false, placeholder: "*.example.com" });
      hostInput.value = rule && rule.host ? rule.host : "";
      const pathInput = el("input", { type: "text", spellcheck: false, class: "mono", placeholder: "/api/" });
      pathInput.value = rule && rule.path_prefix ? rule.path_prefix : "";
      const methodsInput = el("input", { type: "text", spellcheck: false, placeholder: "POST, PUT" });
      methodsInput.value = rule && Array.isArray(rule.methods) ? rule.methods.join(", ") : "";
      const rpsInput = el("input", { type: "number", min: "1", step: "1", placeholder: "10" });
      rpsInput.value = String(rule && rule.requests_per_second != null ? rule.requests_per_second : 10);
      const burstInput = el("input", { type: "number", min: "1", step: "1", placeholder: "Automatic" });
      if (rule && rule.burst_size != null) burstInput.value = String(rule.burst_size);
      const actionSelect = el(
        "select",
        null,
        el("option", { value: "block429", text: "Return 429" }),
        el("option", { value: "challenge", text: "Serve challenge" }),
        el("option", { value: "ban", text: "Temporarily ban" })
      );
      actionSelect.value =
        rule && ["block429", "challenge", "ban"].includes(rule.action) ? rule.action : "block429";
      const banTtlInput = el("input", { type: "number", min: "1", step: "1", placeholder: "600" });
      if (rule && rule.ban_ttl_secs != null) banTtlInput.value = String(rule.ban_ttl_secs);
      const entry = {
        idInput,
        nameInput,
        enabledBox,
        hostInput,
        pathInput,
        methodsInput,
        rpsInput,
        burstInput,
        actionSelect,
        banTtlInput,
        row: null,
      };
      const rmBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        onclick: () => {
          const idx = scopedEntries.indexOf(entry);
          if (idx >= 0) scopedEntries.splice(idx, 1);
          entry.row.remove();
          syncScopedEmpty();
        },
      });
      entry.row = el(
        "div",
        { class: "path-route-row" },
        el(
          "div",
          { class: "path-route-head" },
          checkboxField("Enabled", enabledBox),
          rmBtn
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Rule ID", idInput),
          field("Rule name", nameInput),
          field("Action", actionSelect)
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Host (optional, supports *.domain)", hostInput),
          field("Path prefix (optional)", pathInput),
          field("Methods (comma separated, empty = all)", methodsInput)
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Requests per second", rpsInput),
          field("Burst size", burstInput),
          field("Ban TTL (s)", banTtlInput)
        )
      );
      scopedEntries.push(entry);
      scopedList.appendChild(entry.row);
      syncScopedEmpty();
    }
    if (Array.isArray(rate.rules)) {
      for (const rule of rate.rules) addScopedRow(rule);
    }
    syncScopedEmpty();

    const bfEntries = [];
    const bfList = el("div", { class: "path-routes-editor" });
    const bfEmpty = el("p", { class: "muted", text: "No brute-force rules configured." });
    function syncBfEmpty() {
      if (bfEntries.length && bfEmpty.parentNode) bfEmpty.remove();
      if (!bfEntries.length && !bfEmpty.parentNode) bfList.appendChild(bfEmpty);
    }
    function addBfRow(rule) {
      const idInput = el("input", { type: "text", spellcheck: false, placeholder: "login-bf" });
      idInput.value = rule && rule.id ? rule.id : "";
      const nameInput = el("input", { type: "text", placeholder: "Login protection" });
      nameInput.value = rule && rule.name ? rule.name : "";
      const enabledBox = el("input", { type: "checkbox" });
      enabledBox.checked = rule ? rule.enabled !== false : true;
      const hostInput = el("input", { type: "text", spellcheck: false, placeholder: "*.example.com" });
      hostInput.value = rule && rule.host ? rule.host : "";
      const pathInput = el("input", { type: "text", spellcheck: false, class: "mono", placeholder: "/login" });
      pathInput.value = rule && rule.path_prefix ? rule.path_prefix : "/login";
      const methodsInput = el("input", { type: "text", spellcheck: false, placeholder: "POST" });
      methodsInput.value =
        rule && Array.isArray(rule.methods) && rule.methods.length ? rule.methods.join(", ") : "POST";
      const statusInput = el("input", { type: "text", spellcheck: false, placeholder: "401, 403" });
      statusInput.value =
        rule && Array.isArray(rule.status_codes) && rule.status_codes.length
          ? rule.status_codes.join(", ")
          : "401, 403";
      const maxFailInput = el("input", { type: "number", min: "1", step: "1", placeholder: "5" });
      maxFailInput.value = String(rule && rule.max_failures != null ? rule.max_failures : 5);
      const windowInput = el("input", { type: "number", min: "1", step: "1", placeholder: "60" });
      windowInput.value = String(rule && rule.window_secs != null ? rule.window_secs : 60);
      const banInput = el("input", { type: "number", min: "1", step: "1", placeholder: "900" });
      banInput.value = String(rule && rule.ban_ttl_secs != null ? rule.ban_ttl_secs : 900);
      const entry = {
        idInput,
        nameInput,
        enabledBox,
        hostInput,
        pathInput,
        methodsInput,
        statusInput,
        maxFailInput,
        windowInput,
        banInput,
        row: null,
      };
      const rmBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        onclick: () => {
          const idx = bfEntries.indexOf(entry);
          if (idx >= 0) bfEntries.splice(idx, 1);
          entry.row.remove();
          syncBfEmpty();
        },
      });
      entry.row = el(
        "div",
        { class: "path-route-row" },
        el("div", { class: "path-route-head" }, checkboxField("Enabled", enabledBox), rmBtn),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Rule ID", idInput),
          field("Rule name", nameInput),
          field("Host (optional, supports *.domain)", hostInput)
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Path prefix (optional)", pathInput),
          field("Methods (comma separated, empty = all)", methodsInput),
          field("Status codes (comma separated)", statusInput)
        ),
        el(
          "div",
          { class: "form-grid form-grid-3" },
          field("Max failures", maxFailInput),
          field("Window (s)", windowInput),
          field("Ban TTL (s)", banInput)
        )
      );
      bfEntries.push(entry);
      bfList.appendChild(entry.row);
      syncBfEmpty();
    }
    if (Array.isArray(rate.brute_force)) {
      for (const rule of rate.brute_force) addBfRow(rule);
    }
    syncBfEmpty();

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const saveBtn = el("button", { type: "submit", class: "btn btn-primary", text: "Save rate limits" });
    const form = el(
      "form",
      { class: "panel settings-form", novalidate: true },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { text: "Rate limiting" })
        )
      ),
      el(
        "div",
        { class: "form-body" },
        el("p", {
          class: "hint",
          text: "GCRA rate limiting runs before WAF/upstream using fixed memory. Allowlisted IPs bypass all limits.",
        }),
        el("h4", { class: "sub-title", text: "Per client IP" }),
        el(
          "div",
          { class: "form-grid" },
          field("Requests per second", ipRpsInput, "Sustained limit for one client IP."),
          field("Burst size", ipBurstInput, "Allowed short burst; empty = same as RPS.")
        ),
        el("h4", { class: "sub-title", text: "Per path / per URI" }),
        el(
          "div",
          { class: "form-grid" },
          field("Requests per second", uriRpsInput, "Limit keyed by client IP + host + path; empty disables."),
          field("Burst size", uriBurstInput, "Burst for per-URI limit; empty = same as per-URI RPS.")
        ),
        el(
          "div",
          { class: "section-head" },
          el("h4", { class: "sub-title", text: "Scoped rate-limit rules" }),
          el("button", {
            type: "button",
            class: "btn btn-small",
            text: "Add scoped rule",
            onclick: () => addScopedRow(null),
          })
        ),
        scopedList,
        el(
          "div",
          { class: "section-head" },
          el("h4", { class: "sub-title", text: "Login brute-force protection" }),
          el("button", {
            type: "button",
            class: "btn btn-small",
            text: "Add brute-force rule",
            onclick: () => addBfRow(null),
          })
        ),
        bfList,
        errorNode,
        el("div", { class: "form-actions" }, saveBtn)
      )
    );
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      const rps = Number(ipRpsInput.value.trim());
      if (!ipRpsInput.value.trim() || !Number.isInteger(rps) || rps < 1) {
        setFieldError(errorNode, "Requests per second must be a positive integer.");
        ipRpsInput.focus();
        return;
      }
      let burst = null;
      if (ipBurstInput.value.trim() !== "") {
        burst = Number(ipBurstInput.value.trim());
        if (!Number.isInteger(burst) || burst < 1) {
          setFieldError(errorNode, "Burst size must be a positive integer or left empty.");
          ipBurstInput.focus();
          return;
        }
      }
      let uriRps = null;
      if (uriRpsInput.value.trim() !== "") {
        uriRps = Number(uriRpsInput.value.trim());
        if (!Number.isInteger(uriRps) || uriRps < 1) {
          setFieldError(errorNode, "Per-URI requests per second must be a positive integer or left empty.");
          uriRpsInput.focus();
          return;
        }
      }
      let uriBurst = null;
      if (uriBurstInput.value.trim() !== "") {
        uriBurst = Number(uriBurstInput.value.trim());
        if (!Number.isInteger(uriBurst) || uriBurst < 1) {
          setFieldError(errorNode, "Per-URI burst size must be a positive integer or left empty.");
          uriBurstInput.focus();
          return;
        }
        if (uriRps === null) {
          setFieldError(errorNode, "Per-URI burst size requires per-URI requests per second.");
          uriRpsInput.focus();
          return;
        }
      }
      const scopedRules = [];
      for (const e of scopedEntries) {
        const id = e.idInput.value.trim();
        if (!id || /\s/.test(id)) {
          setFieldError(errorNode, "Scoped rule ID is required.");
          e.idInput.focus();
          return;
        }
        const srRps = Number(e.rpsInput.value.trim());
        if (!Number.isInteger(srRps) || srRps < 1) {
          setFieldError(errorNode, "Scoped rule RPS must be a positive integer.");
          e.rpsInput.focus();
          return;
        }
        const srBurstRaw = e.burstInput.value.trim();
        const srBurst = srBurstRaw === "" ? null : Number(srBurstRaw);
        const srBanRaw = e.banTtlInput.value.trim();
        const srBan = srBanRaw === "" ? null : Number(srBanRaw);
        scopedRules.push({
          id,
          name: e.nameInput.value.trim(),
          enabled: e.enabledBox.checked,
          host: e.hostInput.value.trim() || null,
          path_prefix: e.pathInput.value.trim() || null,
          methods: parseList(e.methodsInput.value).map((m) => m.toUpperCase()),
          requests_per_second: srRps,
          burst_size: srBurst,
          action: e.actionSelect.value || "block429",
          ban_ttl_secs: srBan,
        });
      }
      const bfRules = [];
      for (const e of bfEntries) {
        const id = e.idInput.value.trim();
        const pathPrefix = e.pathInput.value.trim();
        if (!id || /\s/.test(id) || !pathPrefix.startsWith("/")) {
          setFieldError(
            errorNode,
            "Brute-force rule ID and path prefix starting with '/' are required."
          );
          e.idInput.focus();
          return;
        }
        const maxFailures = Number(e.maxFailInput.value.trim());
        const windowSecs = Number(e.windowInput.value.trim());
        const banTtlSecs = Number(e.banInput.value.trim());
        if (
          !Number.isInteger(maxFailures) ||
          maxFailures < 1 ||
          !Number.isInteger(windowSecs) ||
          windowSecs < 1 ||
          !Number.isInteger(banTtlSecs) ||
          banTtlSecs < 1
        ) {
          setFieldError(
            errorNode,
            "Brute-force max failures, window, and ban TTL must be positive integers."
          );
          e.maxFailInput.focus();
          return;
        }
        const statusCodes = parseList(e.statusInput.value)
          .map((s) => Number(s))
          .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599);
        bfRules.push({
          id,
          name: e.nameInput.value.trim(),
          enabled: e.enabledBox.checked,
          host: e.hostInput.value.trim() || null,
          path_prefix: pathPrefix,
          methods: parseList(e.methodsInput.value).map((m) => m.toUpperCase()),
          status_codes: statusCodes.length ? statusCodes : [401, 403],
          max_failures: maxFailures,
          window_secs: windowSecs,
          ban_ttl_secs: banTtlSecs,
        });
      }
      setPending(saveBtn, true, "Saving…", "Save rate limits");
      try {
        await saveSettingsPatch({
          rate_limit: {
            requests_per_second: rps,
            burst_size: burst,
            uri_requests_per_second: uriRps,
            uri_burst_size: uriBurst,
            rules: scopedRules,
            brute_force: bfRules,
          },
        });
        toast("Rate limit settings saved.", "ok");
      } catch (err) {
        if (err.status !== 401) setFieldError(errorNode, err.message || "Failed to save rate limits.");
      } finally {
        setPending(saveBtn, false, "Saving…", "Save rate limits");
      }
    });
    body.appendChild(form);
  }

  async function renderHoneypot(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Traffic",
        "Honeypot",
        "Route suspicious or WAF-blocked traffic to an external decoy or the built-in honeypot server."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading honeypot…"));

    let settings;
    let serverStatus;
    try {
      const results = await Promise.all([api("/api/settings"), api("/api/honeypot/status")]);
      settings = results[0];
      serverStatus = results[1];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(
        errorBlock(err.message || "Failed to load honeypot settings.", () => navigate("honeypot"))
      );
      return;
    }
    if (seq !== state.renderSeq) return;
    clear(body);

    const hpCfg = settings && settings.honeypot ? settings.honeypot : {};
    const embeddedCfg =
      hpCfg.embedded_server && typeof hpCfg.embedded_server === "object"
        ? hpCfg.embedded_server
        : {};

    const statusBadgeSlot = el("span");
    const statusListen = el("span", { class: "mono" });
    const statusHits = el("span", { class: "mono" });
    const statusLastHit = el("span", { class: "mono" });
    const statusError = el("p", { class: "field-error", role: "alert", hidden: true });

    function renderStatus(status) {
      const s = status && typeof status === "object" ? status : {};
      clear(statusBadgeSlot);
      if (s.running) statusBadgeSlot.appendChild(badge("running", "ok"));
      else if (s.error) statusBadgeSlot.appendChild(badge("error", "danger"));
      else statusBadgeSlot.appendChild(badge("stopped", "neutral"));
      statusListen.textContent = s.listen || embeddedCfg.listen || "-";
      statusHits.textContent = s.hits != null ? String(s.hits) : "0";
      statusLastHit.textContent = s.last_hit_unix
        ? new Date(s.last_hit_unix * 1000).toLocaleString()
        : t("Never");
      if (s.error) {
        statusError.textContent = s.error;
        statusError.hidden = false;
      } else {
        statusError.textContent = "";
        statusError.hidden = true;
      }
    }
    renderStatus(serverStatus);

    async function refreshStatus() {
      try {
        const status = await api("/api/honeypot/status");
        if (seq !== state.renderSeq) return null;
        serverStatus = status;
        renderStatus(status);
        return status;
      } catch (err) {
        if (err.status !== 401) {
          statusError.textContent = err.message || t("Failed to load honeypot status.");
          statusError.hidden = false;
        }
        return null;
      }
    }

    async function refreshStatusAfterSave(expectedRunning) {
      for (let attempt = 0; attempt < 20; attempt += 1) {
        const status = await api("/api/honeypot/status");
        if (seq !== state.renderSeq) return status;
        serverStatus = status;
        renderStatus(status);
        if (status && status.error) return status;
        if (status && Boolean(status.running) === expectedRunning) return status;
        await new Promise((resolve) => setTimeout(resolve, 150));
      }
      return refreshStatus();
    }

    const statusPanel = el(
      "section",
      { class: "panel", "aria-labelledby": "hp-server-title" },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Honeypot" }),
          el("h2", { id: "hp-server-title", text: "Built-in honeypot server" })
        ),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Refresh status",
          onclick: () => refreshStatus(),
        })
      ),
      el(
        "div",
        { class: "panel-body panel-pad" },
        el(
          "div",
          { class: "form-grid" },
          field("Server status", statusBadgeSlot),
          field("Listen", statusListen),
          field("Hits", statusHits),
          field("Last hit", statusLastHit)
        ),
        statusError
      )
    );
    body.appendChild(statusPanel);

    // ---- Honeypot Activity / Live Capture Log ----
    function rawEl(tag, className, rawText) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      node.textContent = rawText != null ? String(rawText) : "";
      return node;
    }

    const hpActivityCountBadge = badge("0 / 500", "neutral");
    const hpAutoRefreshCb = el("input", { id: "hp-auto-refresh", type: "checkbox" });
    hpAutoRefreshCb.checked = true;
    const hpSearchInput = el("input", {
      id: "hp-activity-search",
      type: "search",
      class: "hp-search-input",
      placeholder: "Filter by IP, path, user-agent, payload, credential…",
      spellcheck: false,
    });
    const hpStatsStrip = el("div", { class: "hp-stats-strip" });
    const hpActivityBody = el("div", { class: "panel-body-flush" });
    const hpPager = el("div", { class: "table-pager", hidden: true });
    const hpPageSizeSelect = el(
      "select",
      { id: "hp-page-size", class: "pager-select", "aria-label": "Rows per page" },
      el("option", { value: "15", text: "15" }),
      el("option", { value: "25", text: "25" }),
      el("option", { value: "50", text: "50" }),
      el("option", { value: "100", text: "100" })
    );
    hpPageSizeSelect.value = "15";
    const hpClearBtn =
      state.role !== "viewer"
        ? el("button", {
            type: "button",
            class: "btn btn-small btn-danger-ghost",
            text: "Clear",
          })
        : null;
    let hpSearchTimer = null;
    let hpPollTimer = null;
    let hpPage = 1;
    let hpPageSize = 15;
    let hpReqSeq = 0;

    function openHoneypotEventModal(ev) {
      const detailGrid = el("div", { class: "hp-detail-grid" });
      const addDetail = (label, value) => {
        detailGrid.appendChild(
          el(
            "div",
            { class: "hp-detail-item" },
            el("span", { class: "hp-detail-label", text: label }),
            rawEl("span", "hp-detail-val", value || "—")
          )
        );
      };
      addDetail("Time", ev.timestamp_unix ? new Date(ev.timestamp_unix * 1000).toLocaleString() : "—");
      addDetail("Client IP", ev.client_ip || "unknown");
      addDetail("Host", ev.host || "—");
      addDetail("Request ID", ev.request_id || "—");
      addDetail("Trigger", ev.reason || "direct");
      addDetail("Method", ev.method || "—");
      addDetail("Path", ev.path || "—");
      addDetail("Content-Type", ev.content_type || "—");
      addDetail("User-Agent", ev.user_agent || "—");

      const content = el("div", { class: "cmd-search-wrap" }, detailGrid);

      if (ev.credentials && (ev.credentials.username || ev.credentials.password)) {
        const credsBox = el(
          "div",
          { class: "hp-creds-box" },
          el("h3", { text: "Captured credentials" }),
          el(
            "div",
            { class: "hp-detail-grid" },
            el(
              "div",
              { class: "hp-detail-item" },
              el("span", { class: "hp-detail-label", text: "Username" }),
              rawEl("span", "hp-detail-val", ev.credentials.username || "—")
            ),
            el(
              "div",
              { class: "hp-detail-item" },
              el("span", { class: "hp-detail-label", text: "Password" }),
              rawEl("span", "hp-detail-val", ev.credentials.password || "—")
            )
          )
        );
        content.appendChild(credsBox);
      }

      if (Array.isArray(ev.headers) && ev.headers.length) {
        const hTable = el("table", { class: "data-table" });
        const hBody = el("tbody");
        for (const pair of ev.headers) {
          if (!Array.isArray(pair) || pair.length < 2) continue;
          const tr = document.createElement("tr");
          tr.appendChild(rawEl("td", "mono", pair[0]));
          tr.appendChild(rawEl("td", "mono", pair[1]));
          hBody.appendChild(tr);
        }
        hTable.appendChild(
          el(
            "thead",
            null,
            el("tr", null, el("th", { text: "Header" }), el("th", { text: "Value" }))
          )
        );
        hTable.appendChild(hBody);
        content.appendChild(el("h3", { class: "sub-title", text: "Captured headers" }));
        content.appendChild(el("div", { class: "table-wrap" }, hTable));
      }

      if (ev.body_preview || ev.body_truncated) {
        const headRow = el(
          "div",
          { class: "section-head" },
          el("h3", { class: "sub-title", text: "Captured payload" }),
          badge(
            ev.body_truncated
              ? tf("{bytes} B (truncated)", { bytes: ev.body_size || 0 })
              : tf("{bytes} B", { bytes: ev.body_size || 0 }),
            ev.body_truncated ? "warn" : "neutral"
          )
        );
        content.appendChild(headRow);
        if (ev.body_preview) {
          content.appendChild(rawEl("pre", "code-block mono", ev.body_preview));
        } else {
          content.appendChild(
            el("p", {
              class: "muted",
              text: "Payload exceeded the capture buffer and was omitted.",
            })
          );
        }
      }

      openModal({
        title: "Honeypot event details",
        bodyNode: content,
        footer: (close) => [
          el("button", {
            type: "button",
            class: "btn",
            text: "Copy IP",
            onclick: async () => {
              try {
                if (navigator.clipboard && ev.client_ip) {
                  await navigator.clipboard.writeText(ev.client_ip);
                  toast("IP copied.", "ok");
                }
              } catch (err) {
                toast("Could not copy IP.", "error");
              }
            },
          }),
          el("button", {
            type: "button",
            class: "btn",
            text: "Open in Logs",
            onclick: () => {
              close();
              navigate("logs");
            },
          }),
          el("button", { type: "button", class: "btn btn-primary", text: "Close", onclick: close }),
        ],
      });
    }

    function renderActivityStats(events, totalCaptured, summary) {
      clear(hpStatsStrip);
      let uniqueIpCount = 0;
      let credCount = 0;
      let postCount = 0;
      if (summary && typeof summary === "object") {
        uniqueIpCount = typeof summary.unique_ips === "number" ? summary.unique_ips : 0;
        credCount = typeof summary.credential_attempts === "number" ? summary.credential_attempts : 0;
        postCount = typeof summary.post_payloads === "number" ? summary.post_payloads : 0;
      } else {
        const uniqueIps = new Set();
        for (const ev of events) {
          if (ev.client_ip) uniqueIps.add(ev.client_ip);
          if (ev.credentials && (ev.credentials.username || ev.credentials.password)) credCount += 1;
          if (ev.method === "POST" || (ev.body_size || 0) > 0) postCount += 1;
        }
        uniqueIpCount = uniqueIps.size;
      }
      hpStatsStrip.appendChild(
        el(
          "div",
          { class: "stat-mini-grid" },
          el(
            "div",
            { class: "stat-mini" },
            el("span", { class: "stat-mini-label", text: "Captured events" }),
            rawEl("span", "stat-mini-value", String(totalCaptured))
          ),
          el(
            "div",
            { class: "stat-mini" },
            el("span", { class: "stat-mini-label", text: "Unique IPs" }),
            rawEl("span", "stat-mini-value", String(uniqueIpCount))
          ),
          el(
            "div",
            { class: "stat-mini" },
            el("span", { class: "stat-mini-label", text: "Credential attempts" }),
            rawEl("span", "stat-mini-value", String(credCount))
          ),
          el(
            "div",
            { class: "stat-mini" },
            el("span", { class: "stat-mini-label", text: "POST payloads" }),
            rawEl("span", "stat-mini-value", String(postCount))
          )
        )
      );
    }

    function buildPagerItems(current, total) {
      if (total <= 7) {
        const all = [];
        for (let i = 1; i <= total; i += 1) all.push(i);
        return all;
      }
      const items = [1];
      const start = Math.max(2, current - 1);
      const end = Math.min(total - 1, current + 1);
      if (start > 2) items.push("ellipsis");
      for (let i = start; i <= end; i += 1) items.push(i);
      if (end < total - 1) items.push("ellipsis");
      items.push(total);
      return items;
    }

    function renderHoneypotPager(offset, pageCount, totalMatched) {
      clear(hpPager);
      if (totalMatched <= 0 || pageCount <= 0) {
        hpPager.hidden = true;
        return;
      }
      const totalPages = Math.max(1, Math.ceil(totalMatched / hpPageSize));
      const startIdx = offset + 1;
      const endIdx = offset + pageCount;
      const info = rawEl(
        "span",
        "pager-info",
        tf("Showing {start}–{end} of {total}", {
          start: startIdx,
          end: endIdx,
          total: totalMatched,
        })
      );

      const pageButtons = el("div", { class: "pager-pages" });
      for (const item of buildPagerItems(hpPage, totalPages)) {
        if (item === "ellipsis") {
          pageButtons.appendChild(rawEl("span", "pager-ellipsis", "…"));
          continue;
        }
        const isCurrent = item === hpPage;
        const btn = el("button", {
          type: "button",
          class: isCurrent ? "btn btn-small btn-primary" : "btn btn-small",
          "aria-current": isCurrent ? "page" : null,
          onclick: () => {
            if (hpPage === item) return;
            hpPage = item;
            void loadHoneypotEvents();
          },
        });
        btn.textContent = String(item);
        pageButtons.appendChild(btn);
      }

      const prevBtn = el("button", {
        type: "button",
        class: "btn btn-small",
        text: "Previous",
        disabled: hpPage <= 1,
        onclick: () => {
          if (hpPage <= 1) return;
          hpPage -= 1;
          void loadHoneypotEvents();
        },
      });
      const nextBtn = el("button", {
        type: "button",
        class: "btn btn-small",
        text: "Next",
        disabled: hpPage >= totalPages,
        onclick: () => {
          if (hpPage >= totalPages) return;
          hpPage += 1;
          void loadHoneypotEvents();
        },
      });

      const sizeControl = el(
        "label",
        { class: "pager-size", for: "hp-page-size" },
        el("span", { text: "Per page" }),
        hpPageSizeSelect
      );

      hpPager.appendChild(info);
      hpPager.appendChild(
        el("div", { class: "pager-controls" }, sizeControl, prevBtn, pageButtons, nextBtn)
      );
      hpPager.hidden = false;
    }

    async function loadHoneypotEvents(allowClampRetry = true) {
      if (seq !== state.renderSeq || !hpActivityBody.isConnected) return;
      const reqId = ++hpReqSeq;
      const q = hpSearchInput.value.trim();
      const offset = (hpPage - 1) * hpPageSize;
      const qs = new URLSearchParams({ limit: String(hpPageSize), offset: String(offset) });
      if (q) qs.set("search", q);
      try {
        const res = await api(`/api/honeypot/events?${qs.toString()}`);
        if (seq !== state.renderSeq || reqId !== hpReqSeq || !hpActivityBody.isConnected) return;
        const events = res && Array.isArray(res.events) ? res.events : [];
        const totalCaptured = res && typeof res.total_captured === "number" ? res.total_captured : events.length;
        const totalMatched = res && typeof res.total_matched === "number" ? res.total_matched : totalCaptured;
        const capacity = res && typeof res.capacity === "number" ? res.capacity : 500;
        const summary = res && res.summary ? res.summary : null;
        const totalPages = Math.max(1, Math.ceil(totalMatched / hpPageSize));
        if (allowClampRetry && totalMatched > 0 && hpPage > totalPages) {
          hpPage = totalPages;
          return loadHoneypotEvents(false);
        }

        hpActivityCountBadge.textContent = `${totalCaptured} / ${capacity}`;
        hpActivityCountBadge.className = `badge badge-${totalCaptured > 0 ? "warn" : "neutral"}`;
        renderActivityStats(events, totalCaptured, summary);

        clear(hpActivityBody);
        if (!events.length) {
          hpPager.hidden = true;
          clear(hpPager);
          const isEmptySearch = Boolean(q) && totalCaptured > 0;
          hpActivityBody.appendChild(
            el(
              "div",
              { class: "empty-state" },
              el("span", { class: "empty-mark", "aria-hidden": "true", text: "HP" }),
              el("p", {
                text: isEmptySearch ? "No matching honeypot events." : "No honeypot activity captured yet.",
              }),
              el("p", {
                class: "muted",
                text: isEmptySearch
                  ? "Try clearing or adjusting the search filter."
                  : "Requests routed to the built-in honeypot server appear here with paths, headers, payloads, and login attempts.",
              })
            )
          );
          return;
        }

        const table = el("table", { class: "data-table" });
        table.appendChild(
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { scope: "col", text: "Time" }),
              el("th", { scope: "col", text: "Client IP" }),
              el("th", { scope: "col", text: "Request" }),
              el("th", { scope: "col", text: "Trigger / Credentials" }),
              el("th", { scope: "col", text: "Payload / Agent" }),
              el("th", { scope: "col", class: "col-actions", text: "Actions" })
            )
          )
        );
        const tbody = el("tbody");
        for (const ev of events) {
          const reqCell = el("td");
          const reqTop = el("div", { class: "hp-cell-stack" });
          reqTop.appendChild(rawEl("span", "badge badge-method", ev.method || "GET"));
          reqTop.appendChild(rawEl("span", "mono", ev.path || "/"));
          reqCell.appendChild(reqTop);
          if (ev.host && ev.host !== "-") {
            reqCell.appendChild(rawEl("span", "hp-sub-meta", ev.host));
          }

          const triggerCell = el("td");
          const triggerStack = el("div", { class: "hp-cell-stack" });
          triggerStack.appendChild(
            rawEl(
              "span",
              `badge badge-${ev.reason === "honeypot_trap" ? "danger" : "honeypot"}`,
              ev.reason || "direct"
            )
          );
          if (ev.credentials && (ev.credentials.username || ev.credentials.password)) {
            triggerStack.appendChild(badge("creds", "warn"));
          }
          triggerCell.appendChild(triggerStack);

          const previewText = ev.credentials
            ? `${ev.credentials.username || "—"} : ${ev.credentials.password || "—"}`
            : ev.body_preview || ev.user_agent || "—";
          const previewCell = el("td");
          const previewNode = rawEl("span", "hp-cell-preview", previewText);
          previewNode.title = previewText;
          previewCell.appendChild(previewNode);

          tbody.appendChild(
            el(
              "tr",
              null,
              rawEl(
                "td",
                "mono",
                ev.timestamp_unix ? new Date(ev.timestamp_unix * 1000).toLocaleTimeString() : "—"
              ),
              rawEl("td", "mono", ev.client_ip || "unknown"),
              reqCell,
              triggerCell,
              previewCell,
              el(
                "td",
                { class: "col-actions" },
                el("button", {
                  type: "button",
                  class: "btn btn-small",
                  text: "Inspect",
                  onclick: () => openHoneypotEventModal(ev),
                })
              )
            )
          );
        }
        table.appendChild(tbody);
        hpActivityBody.appendChild(el("div", { class: "table-wrap" }, table));
        renderHoneypotPager(offset, events.length, totalMatched);
      } catch (err) {
        if (seq !== state.renderSeq || reqId !== hpReqSeq || err.status === 401 || !hpActivityBody.isConnected) return;
        hpPager.hidden = true;
        clear(hpPager);
        clear(hpActivityBody);
        hpActivityBody.appendChild(
          el("p", {
            class: "field-error view-alert",
            text: err.message || t("Failed to load honeypot events."),
          })
        );
      }
    }

    if (hpClearBtn) {
      hpClearBtn.addEventListener("click", async () => {
        const ok = await confirmDialog({
          title: "Clear honeypot activity",
          message: "Remove all captured honeypot events from memory?",
          confirmLabel: "Clear",
          danger: true,
        });
        if (!ok) return;
        try {
          const res = await api("/api/honeypot/events", { method: "DELETE" });
          hpPage = 1;
          toast(tf("Cleared {count} honeypot events.", { count: res.cleared || 0 }), "ok");
          void loadHoneypotEvents();
          void refreshStatus();
        } catch (err) {
          if (err.status !== 401) toast(err.message || t("Failed to clear honeypot events."), "error");
        }
      });
    }

    hpPageSizeSelect.addEventListener("change", () => {
      const parsed = Number(hpPageSizeSelect.value);
      if ([15, 25, 50, 100].includes(parsed)) {
        hpPageSize = parsed;
      } else {
        hpPageSize = 15;
        hpPageSizeSelect.value = "15";
      }
      hpPage = 1;
      void loadHoneypotEvents();
    });

    hpSearchInput.addEventListener("input", () => {
      if (hpSearchTimer) window.clearTimeout(hpSearchTimer);
      hpSearchTimer = window.setTimeout(() => {
        hpPage = 1;
        void loadHoneypotEvents();
      }, 250);
    });

    const hpRefreshEventsBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Refresh",
      onclick: () => {
        void loadHoneypotEvents();
        void refreshStatus();
      },
    });

    function scheduleHpPoll() {
      if (hpPollTimer) {
        window.clearInterval(hpPollTimer);
        hpPollTimer = null;
      }
      if (!hpAutoRefreshCb.checked) return;
      hpPollTimer = window.setInterval(() => {
        if (seq !== state.renderSeq || !hpActivityBody.isConnected) {
          window.clearInterval(hpPollTimer);
          hpPollTimer = null;
          return;
        }
        void loadHoneypotEvents();
        void refreshStatus();
      }, 5000);
    }
    hpAutoRefreshCb.addEventListener("change", scheduleHpPoll);

    const activityPanel = el(
      "section",
      { class: "panel", "aria-labelledby": "hp-activity-title" },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Live capture" }),
          el("h2", { id: "hp-activity-title", text: "Honeypot activity" })
        ),
        el(
          "div",
          { class: "row-actions" },
          hpActivityCountBadge,
          hpRefreshEventsBtn,
          hpClearBtn
        )
      ),
      el(
        "div",
        { class: "hp-toolbar" },
        hpSearchInput,
        el(
          "label",
          { class: "log-auto-refresh", for: "hp-auto-refresh" },
          hpAutoRefreshCb,
          el("span", { text: "Auto-refresh" })
        )
      ),
      hpStatsStrip,
      hpActivityBody,
      hpPager
    );
    body.appendChild(activityPanel);
    void loadHoneypotEvents();
    scheduleHpPoll();

    const hpEnabledCheckbox = el("input", { id: "hp-enabled", type: "checkbox" });
    hpEnabledCheckbox.checked = Boolean(hpCfg.enabled);
    const hpSchemeSelect = el(
      "select",
      { id: "hp-scheme" },
      el("option", { value: "http", text: "http" }),
      el("option", { value: "https", text: "https" })
    );
    hpSchemeSelect.value = hpCfg.scheme === "https" ? "https" : "http";
    const hpHostInput = el("input", {
      id: "hp-host",
      type: "text",
      spellcheck: false,
      placeholder: "127.0.0.1",
    });
    hpHostInput.value = hpCfg.upstream_host || "";
    const hpPortInput = el("input", {
      id: "hp-port",
      type: "number",
      min: "1",
      max: "65535",
      step: "1",
      placeholder: "9999",
    });
    if (hpCfg.upstream_port) hpPortInput.value = String(hpCfg.upstream_port);
    const hpBlockedCheckbox = el("input", { id: "hp-blocked", type: "checkbox" });
    hpBlockedCheckbox.checked = hpCfg.route_blocked_waf !== false;
    const hpScoreInput = el("input", {
      id: "hp-score",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Disabled",
    });
    if (hpCfg.score_threshold != null) hpScoreInput.value = String(hpCfg.score_threshold);
    const hpTrapPathsInput = el("textarea", {
      id: "hp-trap-paths",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "/.env\n/wp-login.php\n/.git/config",
    });
    hpTrapPathsInput.value = Array.isArray(hpCfg.trap_paths) ? hpCfg.trap_paths.join("\n") : "";
    const hpAutoBlacklistCheckbox = el("input", { id: "hp-auto-blacklist", type: "checkbox" });
    hpAutoBlacklistCheckbox.checked = Boolean(hpCfg.auto_blacklist);
    const hpBlacklistTtlInput = el("input", {
      id: "hp-blacklist-ttl",
      type: "number",
      min: "1",
      max: "2592000",
      step: "1",
      placeholder: "3600",
    });
    if (hpCfg.blacklist_ttl_secs != null) {
      hpBlacklistTtlInput.value = String(hpCfg.blacklist_ttl_secs);
    }

    const hpUseEmbeddedCheckbox = el("input", { id: "hp-use-embedded", type: "checkbox" });
    hpUseEmbeddedCheckbox.checked = Boolean(hpCfg.use_embedded);
    const hpEmbeddedEnabledCheckbox = el("input", {
      id: "hp-embedded-enabled",
      type: "checkbox",
    });
    hpEmbeddedEnabledCheckbox.checked = Boolean(embeddedCfg.enabled);
    const hpListenInput = el("input", {
      id: "hp-embedded-listen",
      type: "text",
      spellcheck: false,
      class: "mono",
      placeholder: "127.0.0.1:9999",
    });
    hpListenInput.value = embeddedCfg.listen || "127.0.0.1:9999";

    const externalTargetWrap = el(
      "div",
      { class: "form-section", hidden: hpUseEmbeddedCheckbox.checked },
      el("h4", { class: "sub-title", text: "External decoy target" }),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field("Honeypot scheme", hpSchemeSelect),
        field("Honeypot host", hpHostInput),
        field("Honeypot port", hpPortInput)
      )
    );
    hpUseEmbeddedCheckbox.addEventListener("change", () => {
      externalTargetWrap.hidden = hpUseEmbeddedCheckbox.checked;
    });

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const saveBtn = el("button", {
      type: "submit",
      class: "btn btn-primary",
      text: "Save honeypot settings",
    });
    const revertBtn = el("button", {
      type: "button",
      class: "btn",
      text: "Revert changes",
      onclick: () => navigate("honeypot"),
    });

    const form = el(
      "form",
      { class: "panel settings-form", novalidate: true },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Traffic" }),
          el("h2", { text: "Honeypot routing" })
        )
      ),
      el(
        "div",
        { class: "form-body" },
        checkboxField(
          "Enable honeypot routing",
          hpEnabledCheckbox,
          "Silently route suspicious or WAF-blocked traffic to an isolated decoy server instead of returning 403."
        ),
        checkboxField(
          "Route blocked WAF hits to honeypot",
          hpBlockedCheckbox,
          "When enabled, WAF blocks are silently sent to the honeypot instead of returning 403."
        ),
        field(
          "Honeypot score threshold",
          hpScoreInput,
          "Optional WAF risk score that routes suspicious traffic to the honeypot before blocking."
        ),
        field(
          "Trap paths (one per line)",
          hpTrapPathsInput,
          "Paths that are immediately routed to the honeypot when requested (for example /.env or /.git/config)."
        ),
        checkboxField(
          "Automatically blacklist honeypot hits",
          hpAutoBlacklistCheckbox,
          "Adds the client IP to an in-memory ban list when it triggers the honeypot."
        ),
        field(
          "Blacklist TTL (seconds)",
          hpBlacklistTtlInput,
          "Leave empty for a permanent ban until restart (1–2592000 seconds when set)."
        ),
        el("h3", { class: "sub-title", text: "Honeypot target" }),
        checkboxField(
          "Use built-in decoy server as honeypot target",
          hpUseEmbeddedCheckbox,
          "Route honeypot traffic to the embedded decoy listener instead of an external server."
        ),
        externalTargetWrap,
        checkboxField(
          "Run built-in honeypot server",
          hpEmbeddedEnabledCheckbox,
          "Start/stop the built-in decoy listener. Changes apply live when settings are saved."
        ),
        field(
          "Listen address",
          hpListenInput,
          "Bind address IP:port. Prefer 127.0.0.1; use 0.0.0.0 only behind a firewall."
        ),
        errorNode,
        el("div", { class: "form-actions" }, revertBtn, saveBtn)
      )
    );

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      const hpEnabled = hpEnabledCheckbox.checked;
      const hpUseEmbedded = hpUseEmbeddedCheckbox.checked;
      const hpEmbeddedEnabled = hpEmbeddedEnabledCheckbox.checked;
      const listenRaw = hpListenInput.value.trim();
      const host = hpHostInput.value.trim();
      const portRaw = hpPortInput.value.trim();
      const port = portRaw ? Number(portRaw) : 0;

      const lastColon = listenRaw.lastIndexOf(":");
      const listenPort = Number(listenRaw.slice(lastColon + 1));
      if (
        !listenRaw ||
        lastColon <= 0 ||
        !Number.isInteger(listenPort) ||
        listenPort < 1 ||
        listenPort > 65535
      ) {
        setFieldError(
          errorNode,
          "Listen address must be in IP:port format (e.g. 127.0.0.1:9999)."
        );
        hpListenInput.focus();
        return;
      }
      if (hpEnabled && !hpUseEmbedded) {
        if (!host) {
          setFieldError(errorNode, "Honeypot host is required when honeypot routing is enabled.");
          hpHostInput.focus();
          return;
        }
        if (!portRaw || !Number.isInteger(port) || port < 1 || port > 65535) {
          setFieldError(errorNode, "Honeypot port must be an integer between 1 and 65535.");
          hpPortInput.focus();
          return;
        }
      }
      if (hpUseEmbedded && hpEnabled && !hpEmbeddedEnabled) {
        setFieldError(
          errorNode,
          "Built-in decoy target requires the built-in honeypot server to be enabled."
        );
        hpEmbeddedEnabledCheckbox.focus();
        return;
      }
      let hpScore = null;
      if (hpScoreInput.value.trim() !== "") {
        hpScore = Number(hpScoreInput.value.trim());
        if (!Number.isInteger(hpScore) || hpScore < 1) {
          setFieldError(
            errorNode,
            "Honeypot score threshold must be a positive integer or left empty."
          );
          hpScoreInput.focus();
          return;
        }
      }
      const hpTrapPaths = splitLines(hpTrapPathsInput.value);
      if (hpTrapPaths.length > 64) {
        setFieldError(errorNode, "Honeypot trap paths must be at most 64 entries.");
        hpTrapPathsInput.focus();
        return;
      }
      for (const trapPath of hpTrapPaths) {
        if (!trapPath.startsWith("/") || trapPath.length > 256 || /[\s?#]/.test(trapPath)) {
          setFieldError(
            errorNode,
            tf(
              "Honeypot trap path '{line}' must start with '/' and contain no whitespace, query, or fragment.",
              { line: trapPath }
            )
          );
          hpTrapPathsInput.focus();
          return;
        }
      }
      let hpBlacklistTtl = null;
      if (hpBlacklistTtlInput.value.trim() !== "") {
        hpBlacklistTtl = Number(hpBlacklistTtlInput.value.trim());
        if (!Number.isInteger(hpBlacklistTtl) || hpBlacklistTtl < 1 || hpBlacklistTtl > 2592000) {
          setFieldError(
            errorNode,
            "Honeypot blacklist TTL must be an integer between 1 and 2592000 seconds or left empty."
          );
          hpBlacklistTtlInput.focus();
          return;
        }
      }

      const honeypot = {
        enabled: hpEnabled,
        scheme: hpSchemeSelect.value === "https" ? "https" : "http",
        upstream_host: host,
        upstream_port: port,
        score_threshold: hpScore,
        route_blocked_waf: hpBlockedCheckbox.checked,
        trap_paths: hpTrapPaths,
        auto_blacklist: hpAutoBlacklistCheckbox.checked,
        blacklist_ttl_secs: hpBlacklistTtl,
        use_embedded: hpUseEmbedded,
        embedded_server: {
          enabled: hpEmbeddedEnabled,
          listen: listenRaw,
        },
      };

      setPending(saveBtn, true, "Saving…", "Save honeypot settings");
      try {
        await saveSettingsPatch({ honeypot });
        toast("Honeypot settings saved.", "ok");
        await refreshStatusAfterSave(hpEmbeddedEnabled);
      } catch (err) {
        if (err.status !== 401) {
          setFieldError(errorNode, err.message || "Failed to save honeypot settings.");
        }
      } finally {
        setPending(saveBtn, false, "Saving…", "Save honeypot settings");
      }
    });

    body.appendChild(form);
  }

  /* ---------- Bot Management ---------- */

  const BOT_CATEGORIES = [
    {
      id: "ai_crawler",
      label: "AI Crawlers",
      examples: "GPTBot, ClaudeBot, PerplexityBot, Google-Extended, Bytespider, CCBot",
    },
    {
      id: "search_engine",
      label: "Search Engines",
      examples: "Googlebot, Bingbot, YandexBot, DuckDuckBot, Applebot, Baiduspider",
    },
    {
      id: "social_preview",
      label: "Social & Previews",
      examples: "Twitterbot, Facebook Preview, LinkedInBot, Slackbot, Discordbot, TelegramBot",
    },
    {
      id: "seo_crawler",
      label: "SEO Crawlers",
      examples: "AhrefsBot, SemrushBot, MJ12bot, DotBot, DataForSeoBot, Screaming Frog",
    },
    {
      id: "monitoring",
      label: "Monitoring",
      examples: "UptimeRobot, Pingdom, Datadog, Better Stack, Prometheus, Uptime Kuma",
    },
    {
      id: "security_scanner",
      label: "Security Scanners",
      examples: "sqlmap, Nikto, Nuclei, Nmap, WPScan, Gobuster, ZGrab, Censys",
    },
    {
      id: "automation",
      label: "Automation",
      examples: "HeadlessChrome, Playwright, Puppeteer, curl, python-requests, Scrapy",
    },
    {
      id: "empty_ua",
      label: "Empty User-Agent",
      examples: "Missing or blank User-Agent header",
    },
  ];

  function botCategoryLabel(catId) {
    const found = BOT_CATEGORIES.find((c) => c.id === catId);
    if (found) return t(found.label);
    if (catId === "custom") return t("Custom");
    return String(catId || "unknown");
  }

  function botCategoryBadgeClass(catId) {
    if (catId === "ai_crawler") return "badge-bot-ai";
    if (catId === "search_engine") return "badge-bot-search";
    if (catId === "social_preview") return "badge-bot-social";
    if (catId === "seo_crawler") return "badge-bot-seo";
    if (catId === "monitoring") return "badge-bot-monitor";
    if (catId === "security_scanner") return "badge-danger";
    if (catId === "automation" || catId === "empty_ua") return "badge-bot-auto";
    return "badge-neutral";
  }

  function botActionSelect(value, ariaLabel) {
    const sel = el(
      "select",
      { "aria-label": ariaLabel },
      el("option", { value: "allow", text: "Allow" }),
      el("option", { value: "monitor", text: "Monitor (log only)" }),
      el("option", { value: "challenge", text: "Challenge" }),
      el("option", { value: "honeypot", text: "Honeypot" }),
      el("option", { value: "block", text: "Block (403)" })
    );
    sel.value = ["allow", "monitor", "challenge", "honeypot", "block"].includes(value)
      ? value
      : "allow";
    return sel;
  }

  function rawBotEl(tag, className, rawText) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = rawText != null ? String(rawText) : "";
    return node;
  }

  async function renderBots(mount, seq) {
    mount.appendChild(
      pageHeader(
        "Edge Security",
        "Bot Management",
        "Classify incoming bots (AI crawlers, search engines, SEO, scanners, automation), inspect traffic, and enforce allow/block/honeypot policies."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading bot policy…"));

    let settings;
    let stats;
    try {
      const results = await Promise.all([api("/api/settings"), api("/api/bots/stats")]);
      settings = results[0];
      stats = results[1];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(
        errorBlock(err.message || "Failed to load bot settings.", () => navigate("bots"))
      );
      return;
    }
    if (seq !== state.renderSeq) return;
    clear(body);

    const botCfg = settings && settings.bots ? settings.bots : {};
    const statsGrid = el("div", { class: "stat-grid" });
    const observedBody = el("div", { class: "panel-body-flush" });
    const botSearchInput = el("input", {
      id: "bot-search-input",
      type: "search",
      class: "hp-search-input",
      placeholder: "Filter observed bots by name, category, or IP…",
      spellcheck: false,
    });
    const catCountSlots = new Map();
    let latestStats = stats || { total_requests: 0, bot_requests: 0, human_requests: 0, by_category: [], bots: [] };
    const customRuleRows = [];
    let customRuleEmpty = null;
    const customRulesBody = el("tbody");

    function getCatStat(catId) {
      const list = Array.isArray(latestStats.by_category) ? latestStats.by_category : [];
      return list.find((c) => c.category === catId) || { total: 0, allowed: 0, blocked: 0, honeypot: 0, challenged: 0, monitored: 0 };
    }

    function renderBotStats() {
      clear(statsGrid);
      const ai = getCatStat("ai_crawler").total || 0;
      const search = getCatStat("search_engine").total || 0;
      const catList = Array.isArray(latestStats.by_category) ? latestStats.by_category : [];
      const blockedOrTrap = catList.reduce((acc, c) => acc + (c.blocked || 0) + (c.honeypot || 0), 0);
      const distinct = Array.isArray(latestStats.bots) ? latestStats.bots.length : 0;

      statsGrid.appendChild(
        statCard(
          "Total bot requests",
          String(latestStats.bot_requests || 0),
          tf("{humans} human requests", { humans: latestStats.human_requests || 0 }),
          "info"
        )
      );
      statsGrid.appendChild(
        statCard("AI Crawlers", String(ai), "GPTBot, ClaudeBot, etc.", ai > 0 ? "warn" : "")
      );
      statsGrid.appendChild(
        statCard("Search Engines", String(search), "Googlebot, Bingbot, etc.", search > 0 ? "ok" : "")
      );
      statsGrid.appendChild(
        statCard("Blocked / Trapped", String(blockedOrTrap), "403 / honeypot", blockedOrTrap > 0 ? "danger" : "ok")
      );
      statsGrid.appendChild(
        statCard("Distinct bots seen", String(distinct), "tracked in memory")
      );

      for (const [catId, slot] of catCountSlots.entries()) {
        const st = getCatStat(catId);
        slot.textContent = String(st.total || 0);
      }

      clear(observedBody);
      const q = botSearchInput.value.trim().toLowerCase();
      const allBots = Array.isArray(latestStats.bots) ? latestStats.bots : [];
      const filtered = q
        ? allBots.filter(
            (b) =>
              String(b.name || "").toLowerCase().includes(q) ||
              String(b.category || "").toLowerCase().includes(q) ||
              String(b.last_ip || "").toLowerCase().includes(q)
          )
        : allBots;

      if (!filtered.length) {
        observedBody.appendChild(
          el(
            "div",
            { class: "empty-state" },
            el("span", { class: "empty-mark", "aria-hidden": "true", text: "BOT" }),
            el("p", { text: "No bots observed yet." }),
            el("p", {
              class: "muted",
              text: "Incoming bot traffic (AI crawlers, search engines, SEO tools, scanners, and HTTP clients) will appear here automatically.",
            })
          )
        );
        return;
      }

      const table = el("table", { class: "data-table" });
      table.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col", text: "Bot" }),
            el("th", { scope: "col", text: "Category" }),
            el("th", { scope: "col", text: "Total" }),
            el("th", { scope: "col", text: "Allowed" }),
            el("th", { scope: "col", text: "Blocked" }),
            el("th", { scope: "col", text: "Honeypot" }),
            el("th", { scope: "col", text: "Last IP" }),
            el("th", { scope: "col", text: "Last seen" }),
            el("th", { scope: "col", class: "col-actions", text: "Actions" })
          )
        )
      );
      const tbody = el("tbody");
      for (const b of filtered) {
        const catBadge = rawBotEl("span", `badge ${botCategoryBadgeClass(b.category)}`, botCategoryLabel(b.category));
        tbody.appendChild(
          el(
            "tr",
            null,
            rawBotEl("td", "mono", b.name),
            el("td", null, catBadge),
            rawBotEl("td", "mono", String(b.total || 0)),
            rawBotEl("td", "mono", String(b.allowed || 0)),
            rawBotEl("td", "mono", String(b.blocked || 0)),
            rawBotEl("td", "mono", String(b.honeypot || 0)),
            rawBotEl("td", "mono", b.last_ip || "—"),
            rawBotEl(
              "td",
              "mono nowrap",
              b.last_seen_unix ? new Date(b.last_seen_unix * 1000).toLocaleString() : "—"
            ),
            el(
              "td",
              { class: "col-actions" },
              el(
                "div",
                { class: "row-actions" },
                el("button", {
                  type: "button",
                  class: "btn btn-small",
                  text: "Logs",
                  onclick: () => navigate("logs", { search: b.name }),
                }),
                el("button", {
                  type: "button",
                  class: "btn btn-small",
                  text: "+ Rule",
                  onclick: () => {
                    addCustomRuleRow({
                      id: `bot-${Date.now().toString(36)}`,
                      name: b.name,
                      pattern: b.name,
                      category: b.category || "custom",
                      action: "block",
                      enabled: true,
                    });
                    customRulesSection.scrollIntoView({ behavior: "smooth", block: "center" });
                  },
                })
              )
            )
          )
        );
      }
      table.appendChild(tbody);
      observedBody.appendChild(el("div", { class: "table-wrap" }, table));
    }

    async function refreshBotStats() {
      try {
        const res = await api("/api/bots/stats");
        if (seq !== state.renderSeq) return;
        latestStats = res || latestStats;
        renderBotStats();
      } catch (err) {
        if (err.status !== 401) toast(err.message || t("Failed to load bot stats."), "error");
      }
    }

    body.appendChild(statsGrid);

    const resetStatsBtn =
      state.role !== "viewer"
        ? el("button", {
            type: "button",
            class: "btn btn-small btn-danger-ghost",
            text: "Reset stats",
            onclick: async () => {
              const ok = await confirmDialog({
                title: "Reset bot statistics",
                message: "Clear all in-memory bot telemetry counters?",
                confirmLabel: "Reset",
                danger: true,
              });
              if (!ok) return;
              try {
                await api("/api/bots/stats", { method: "DELETE" });
                toast("Bot statistics reset.", "ok");
                await refreshBotStats();
              } catch (err) {
                if (err.status !== 401) toast(err.message || t("Failed to reset bot stats."), "error");
              }
            },
          })
        : null;

    const observedPanel = el(
      "section",
      { class: "panel", "aria-labelledby": "bots-observed-title" },
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Live telemetry" }),
          el("h2", { id: "bots-observed-title", text: "Observed bots" })
        ),
        el(
          "div",
          { class: "row-actions" },
          el("button", { type: "button", class: "btn btn-small", text: "Refresh", onclick: () => void refreshBotStats() }),
          resetStatsBtn
        )
      ),
      el("div", { class: "hp-toolbar" }, botSearchInput),
      observedBody
    );
    botSearchInput.addEventListener("input", renderBotStats);
    body.appendChild(observedPanel);

    // ---- Policy & Category Matrix ----
    const form = el("form", { class: "panel", novalidate: true });
    const enabledCb = el("input", { id: "bot-enabled", type: "checkbox" });
    enabledCb.checked = botCfg.enabled !== false;

    const categorySelects = new Map();
    const policyTbody = el("tbody");
    for (const cat of BOT_CATEGORIES) {
      const sel = botActionSelect(botCfg[cat.id] || "allow", t(cat.label));
      categorySelects.set(cat.id, sel);
      const countSlot = el("span", { class: "mono", text: "0" });
      catCountSlots.set(cat.id, countSlot);
      policyTbody.appendChild(
        el(
          "tr",
          null,
          el(
            "td",
            null,
            el("span", { class: `badge ${botCategoryBadgeClass(cat.id)}`, text: cat.label }),
            el("span", { class: "bot-cat-hint", text: cat.examples })
          ),
          el("td", null, countSlot),
          el("td", null, sel)
        )
      );
    }

    function applyPreset(map) {
      for (const [catId, sel] of categorySelects.entries()) {
        if (map[catId]) sel.value = map[catId];
      }
      toast("Preset applied. Click Save bot policy to activate.", "info");
    }

    const presetRow = el(
      "div",
      { class: "bot-preset-row" },
      el("span", { class: "hint", text: "Quick presets:" }),
      el("button", {
        type: "button",
        class: "btn btn-small",
        text: "Observe only",
        onclick: () =>
          applyPreset({
            ai_crawler: "allow",
            search_engine: "allow",
            social_preview: "allow",
            seo_crawler: "allow",
            monitoring: "allow",
            security_scanner: "allow",
            automation: "allow",
            empty_ua: "allow",
          }),
      }),
      el("button", {
        type: "button",
        class: "btn btn-small",
        text: "Block AI & SEO",
        onclick: () =>
          applyPreset({
            ai_crawler: "block",
            search_engine: "allow",
            social_preview: "allow",
            seo_crawler: "block",
            monitoring: "allow",
            security_scanner: "block",
            automation: "monitor",
            empty_ua: "monitor",
          }),
      }),
      el("button", {
        type: "button",
        class: "btn btn-small",
        text: "Trap AI & Scanners",
        onclick: () =>
          applyPreset({
            ai_crawler: "honeypot",
            search_engine: "allow",
            social_preview: "allow",
            seo_crawler: "honeypot",
            monitoring: "allow",
            security_scanner: "honeypot",
            automation: "challenge",
            empty_ua: "monitor",
          }),
      })
    );

    const policyTable = el(
      "table",
      { class: "data-table bot-policy-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { scope: "col", text: "Category" }),
          el("th", { scope: "col", text: "Hits" }),
          el("th", { scope: "col", text: "Action" })
        )
      ),
      policyTbody
    );

    // ---- Custom Bot Rules / Exceptions ----
    function syncCustomEmpty() {
      if (customRuleRows.length === 0) {
        if (!customRuleEmpty) {
          customRuleEmpty = el(
            "tr",
            { class: "empty-row" },
            el("td", { colspan: "6", text: "No custom bot rules configured. Custom rules run before category policies." })
          );
        }
        if (!customRuleEmpty.parentNode) customRulesBody.appendChild(customRuleEmpty);
      } else if (customRuleEmpty && customRuleEmpty.parentNode) {
        customRuleEmpty.remove();
      }
    }

    function addCustomRuleRow(rule) {
      const id = rule && rule.id ? String(rule.id) : `bot-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
      const nameInput = el("input", { type: "text", placeholder: "Allow OpenAI Search", spellcheck: false });
      nameInput.value = rule && rule.name ? String(rule.name) : "";
      const patternInput = el("input", { type: "text", class: "mono", placeholder: "OAI-SearchBot", spellcheck: false });
      patternInput.value = rule && rule.pattern ? String(rule.pattern) : "";
      const catSelect = el("select");
      for (const c of BOT_CATEGORIES) {
        catSelect.appendChild(el("option", { value: c.id, text: c.label }));
      }
      catSelect.appendChild(el("option", { value: "custom", text: "Custom" }));
      catSelect.value = rule && rule.category ? String(rule.category) : "custom";
      const actSelect = botActionSelect(rule && rule.action ? String(rule.action) : "allow", "Action");
      const ruleEnabledCb = el("input", { type: "checkbox" });
      ruleEnabledCb.checked = !rule || rule.enabled !== false;

      const entry = { id, nameInput, patternInput, catSelect, actSelect, ruleEnabledCb };
      const tr = el(
        "tr",
        null,
        el("td", null, nameInput),
        el("td", { class: "cell-pattern" }, patternInput),
        el("td", null, catSelect),
        el("td", null, actSelect),
        el("td", null, ruleEnabledCb),
        el(
          "td",
          { class: "col-actions" },
          el("button", {
            type: "button",
            class: "btn btn-small btn-danger-ghost",
            text: "Remove",
            onclick: () => {
              const idx = customRuleRows.indexOf(entry);
              if (idx >= 0) customRuleRows.splice(idx, 1);
              tr.remove();
              syncCustomEmpty();
            },
          })
        )
      );
      entry.row = tr;
      customRuleRows.push(entry);
      customRulesBody.appendChild(tr);
      syncCustomEmpty();
    }

    for (const r of Array.isArray(botCfg.custom_rules) ? botCfg.custom_rules : []) {
      addCustomRuleRow(r);
    }
    syncCustomEmpty();

    const customRulesSection = el(
      "section",
      { class: "form-section" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { text: "Custom bot rules & exceptions" }),
        el("button", {
          type: "button",
          class: "btn btn-small",
          text: "Add bot rule",
          onclick: () => addCustomRuleRow(null),
        })
      ),
      el("p", {
        class: "hint",
        text: "Custom rules are matched first (case-insensitive substring). Use them to allow specific AI search bots while blocking the rest of the category.",
      }),
      el(
        "div",
        { class: "table-wrap" },
        el(
          "table",
          { class: "data-table rules-table" },
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { text: "Name" }),
              el("th", { text: "Pattern" }),
              el("th", { text: "Category" }),
              el("th", { text: "Action" }),
              el("th", { text: "Enabled" }),
              el("th", { class: "col-actions", text: "Actions" })
            )
          ),
          customRulesBody
        )
      )
    );

    const errNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const saveBtn = el("button", { type: "submit", class: "btn btn-primary", text: "Save bot policy" });
    form.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Policy" }),
          el("h2", { text: "Bot category policy" })
        )
      )
    );
    form.appendChild(
      el(
        "div",
        { class: "form-body" },
        checkboxField(
          "Enable bot classification & policy",
          enabledCb,
          "Classify incoming User-Agent headers and enforce per-category and custom bot rules live."
        ),
        presetRow,
        el("div", { class: "table-wrap" }, policyTable),
        customRulesSection,
        errNode,
        el("div", { class: "form-actions" }, saveBtn)
      )
    );

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errNode, "");
      const customRules = [];
      for (const entry of customRuleRows) {
        const name = entry.nameInput.value.trim();
        const pattern = entry.patternInput.value.trim();
        if (!name || !pattern) {
          setFieldError(errNode, "Each custom bot rule requires both name and pattern.");
          (name ? entry.patternInput : entry.nameInput).focus();
          return;
        }
        customRules.push({
          id: entry.id,
          name,
          pattern,
          category: entry.catSelect.value,
          action: entry.actSelect.value,
          enabled: entry.ruleEnabledCb.checked,
        });
      }
      const bots = {
        enabled: enabledCb.checked,
        ai_crawler: categorySelects.get("ai_crawler").value,
        search_engine: categorySelects.get("search_engine").value,
        social_preview: categorySelects.get("social_preview").value,
        seo_crawler: categorySelects.get("seo_crawler").value,
        monitoring: categorySelects.get("monitoring").value,
        security_scanner: categorySelects.get("security_scanner").value,
        automation: categorySelects.get("automation").value,
        empty_ua: categorySelects.get("empty_ua").value,
        custom_rules: customRules,
      };
      setPending(saveBtn, true, "Saving…", "Save bot policy");
      try {
        await saveSettingsPatch({ bots });
        toast("Bot policy saved and applied live.", "ok");
      } catch (err) {
        if (err.status !== 401) setFieldError(errNode, err.message || "Failed to save bot policy.");
      } finally {
        setPending(saveBtn, false, "Saving…", "Save bot policy");
      }
    });
    body.appendChild(form);

    // ---- Bot Classifier Tester ----
    const testInput = el("input", {
      id: "bot-test-ua",
      type: "text",
      class: "mono",
      placeholder: "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
      spellcheck: false,
    });
    const testResult = el("div", { class: "hint", role: "status" });
    const testBtn = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Test User-Agent",
      onclick: async () => {
        clear(testResult);
        setPending(testBtn, true, "Loading…", "Test User-Agent");
        try {
          const res = await api("/api/bots/test", {
            method: "POST",
            body: { user_agent: testInput.value },
          });
          if (!res || !res.matched) {
            testResult.appendChild(badge("Human / Browser", "ok"));
            testResult.appendChild(rawBotEl("span", "mono", " · action=allow"));
          } else {
            testResult.appendChild(rawBotEl("span", `badge ${botCategoryBadgeClass(res.category)}`, res.name));
            testResult.appendChild(rawBotEl("span", "mono", ` · ${botCategoryLabel(res.category)} · `));
            testResult.appendChild(
              badge(
                String(res.action || "allow"),
                res.action === "block"
                  ? "danger"
                  : res.action === "honeypot"
                    ? "warn"
                    : res.action === "allow"
                      ? "ok"
                      : "info"
              )
            );
            if (res.is_custom && res.matched_rule_id) {
              testResult.appendChild(rawBotEl("span", "mono", ` · custom:${res.matched_rule_id}`));
            }
          }
        } catch (err) {
          if (err.status !== 401) {
            testResult.appendChild(rawBotEl("span", "error-text", err.message || t("Failed to test User-Agent.")));
          }
        } finally {
          setPending(testBtn, false, "Loading…", "Test User-Agent");
        }
      },
    });
    body.appendChild(
      el(
        "section",
        { class: "panel", "aria-labelledby": "bot-test-title" },
        el(
          "div",
          { class: "panel-head" },
          el(
            "div",
            null,
            el("p", { class: "eyebrow", text: "Diagnostics" }),
            el("h2", { id: "bot-test-title", text: "Bot classifier tester" })
          )
        ),
        el(
          "div",
          { class: "form-body" },
          field("User-Agent header", testInput, "Check how the active policy classifies any User-Agent string."),
          el("div", { class: "form-actions" }, testBtn, testResult)
        )
      )
    );

    renderBotStats();
  }

  function buildSettingsForm(settings, acme, feedStatuses, onTabRequest) {
    const rate = settings && settings.rate_limit ? settings.rate_limit : {};
    const form = el("form", { class: "panel settings-form", novalidate: true });
    form.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Policy" }),
          el("h2", { text: "WAF and traffic settings" })
        )
      )
    );

    const body = el("div", { class: "form-body" });
    form.appendChild(body);

    const rpsInput = el("input", { id: "set-rps", type: "number", min: "1", step: "1", required: true });
    rpsInput.value = String(rate.requests_per_second != null ? rate.requests_per_second : 100);
    const burstInput = el("input", {
      id: "set-burst",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Automatic",
    });
    if (rate.burst_size != null) burstInput.value = String(rate.burst_size);
    const thresholdInput = el("input", { id: "set-threshold", type: "number", min: "1", step: "1", required: true });
    thresholdInput.value = String(settings && settings.threshold != null ? settings.threshold : 5);
    const paranoiaLevelInput = el("input", {
      id: "set-paranoia-level",
      type: "number",
      min: "1",
      max: "4",
      step: "1",
      required: true,
    });
    paranoiaLevelInput.value = String(
      settings && settings.paranoia_level != null ? settings.paranoia_level : 1
    );
    const modeSelect = el(
      "select",
      { id: "set-mode" },
      el("option", { value: "block", text: "Block" }),
      el("option", { value: "monitor", text: "Monitor (log only)" })
    );
    modeSelect.value = settings && settings.mode === "monitor" ? "monitor" : "block";
    const maxBodyInput = el("input", {
      id: "set-max-body",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Unlimited",
    });
    if (settings && settings.max_request_body_bytes != null) {
      maxBodyInput.value = String(settings.max_request_body_bytes);
    }
    const bodyInspectInput = el("input", {
      id: "set-body-inspect",
      type: "number",
      min: "1",
      max: "10485760",
      step: "1",
      placeholder: "Disabled",
    });
    if (settings && settings.body_inspection_limit_bytes != null) {
      bodyInspectInput.value = String(settings.body_inspection_limit_bytes);
    }
    const uriRpsInput = el("input", {
      id: "set-uri-rps",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Disabled",
    });
    if (rate.uri_requests_per_second != null) {
      uriRpsInput.value = String(rate.uri_requests_per_second);
    }
    const uriBurstInput = el("input", {
      id: "set-uri-burst",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Automatic",
    });
    if (rate.uri_burst_size != null) {
      uriBurstInput.value = String(rate.uri_burst_size);
    }
    const blacklistInput = el("textarea", {
      id: "set-blacklist",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "203.0.113.10\n198.51.100.0/24",
    });
    blacklistInput.value = Array.isArray(settings && settings.blacklist_ips)
      ? settings.blacklist_ips.join("\n")
      : "";
    const allowlistInput = el("textarea", {
      id: "set-allowlist",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "10.0.0.0/8\n192.168.1.5",
    });
    allowlistInput.value = Array.isArray(settings && settings.allowlist_ips)
      ? settings.allowlist_ips.join("\n")
      : "";
    const trustedProxiesInput = el("textarea", {
      id: "set-trusted-proxies",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "127.0.0.1\n10.0.0.0/8",
    });
    trustedProxiesInput.value = Array.isArray(settings && settings.trusted_proxies)
      ? settings.trusted_proxies.join("\n")
      : "";

    const trafficSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-traffic-title", "data-settings-tab": "waf" },
      el("h3", { id: "set-traffic-title", text: "Traffic controls" }),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field(
          "Anomaly threshold",
          thresholdInput,
          "Requests reaching or exceeding this score are blocked."
        ),
        field(
          "Paranoia level",
          paranoiaLevelInput,
          "Higher levels enable stricter imported CRS rules (1–4)."
        ),
        field(
          "WAF mode",
          modeSelect,
          "Enforce WAF rule blocks (403) or log detections without blocking. Rate limits, IP blacklist and size limits stay active."
        ),
        field(
          "Max request body (bytes)",
          maxBodyInput,
          "Optional (default 10485760 = 10 MiB). Leave empty for unlimited."
        ),
        field(
          "Body inspection limit (bytes)",
          bodyInspectInput,
          "Inspect up to N bytes of JSON/form/text request bodies (default 65536 = 64 KiB, max 10 MiB). Leave empty to disable."
        )
      )
    );
    body.appendChild(trafficSection);

    const ipListsSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-ip-lists-title", "data-settings-tab": "protection" },
      el("h3", { id: "set-ip-lists-title", text: "IP access lists" }),
      field(
        "Blacklisted IPs / CIDRs",
        blacklistInput,
        "One IP address or CIDR range per line (e.g. 203.0.113.10 or 198.51.100.0/24)."
      ),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Allowlisted IPs / CIDRs",
          allowlistInput,
          "Trusted IPs or CIDRs that bypass blacklist, rate limiting and WAF rules."
        ),
        field(
          "Trusted proxies (CIDRs)",
          trustedProxiesInput,
          "Upstream proxy/LB IPs or CIDRs trusted for X-Forwarded-For / X-Real-IP headers."
        )
      )
    );
    body.appendChild(ipListsSection);

    const feedEntries = [];
    const feedStatusById = new Map();
    for (const status of Array.isArray(feedStatuses) ? feedStatuses : []) {
      if (status && status.id) feedStatusById.set(status.id, status);
    }
    const savedFeedIds = new Set(
      (Array.isArray(settings && settings.ip_feeds) ? settings.ip_feeds : [])
        .map((feed) => feed && feed.id)
        .filter(Boolean)
    );
    const feedList = el("div", { class: "feed-list" });
    const feedEmpty = el("p", { class: "muted", text: "No IP feeds configured." });

    function makeFeedId() {
      return `feed-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    }

    function formatFeedTime(unix) {
      if (!unix) return "—";
      const locale = state.lang === "tr" ? "tr-TR" : state.lang === "de" ? "de-DE" : "en-US";
      return new Date(unix * 1000).toLocaleString(locale);
    }

    function renderFeedStatus(node, status) {
      if (!status) {
        node.textContent = t("No data yet.");
        node.className = "feed-status muted";
        node.title = "";
        return;
      }
      const parts = [tf("{count} entries", { count: status.entry_count || 0 })];
      if (!status.enabled) {
        parts.push(t("Disabled"));
      } else if (status.active) {
        parts.push(t("Active"));
      } else {
        parts.push(t("Not active yet"));
      }
      if (status.last_success_unix) {
        parts.push(`${t("Last success")}: ${formatFeedTime(status.last_success_unix)}`);
      }
      if (status.last_error) {
        parts.push(`${t("Last error")}: ${status.last_error}`);
      }
      node.textContent = parts.join(" · ");
      node.className = status.last_error ? "feed-status feed-status-error" : "feed-status";
      node.title = status.last_error || "";
    }

    function updateAllFeedStatuses() {
      for (const entry of feedEntries) {
        renderFeedStatus(entry.statusNode, feedStatusById.get(entry.id));
      }
    }

    function refreshFeedEmpty() {
      const hasAny = feedEntries.length > 0;
      if (hasAny && feedEmpty.parentNode) feedEmpty.remove();
      if (!hasAny && !feedEmpty.parentNode) feedList.appendChild(feedEmpty);
    }

    function addFeedRow(feed) {
      const data = feed || {};
      const entry = {
        id: typeof data.id === "string" && data.id ? data.id : makeFeedId(),
      };
      const nameInput = el("input", {
        type: "text",
        spellcheck: false,
        placeholder: "Spamhaus DROP",
        "aria-label": "Feed name",
      });
      nameInput.value = typeof data.name === "string" ? data.name : "";
      const urlInput = el("input", {
        type: "url",
        spellcheck: false,
        placeholder: "https://www.spamhaus.org/drop/drop.txt",
        "aria-label": "Feed URL",
      });
      urlInput.value = typeof data.url === "string" ? data.url : "";
      const formatSelect = el(
        "select",
        { "aria-label": "Format" },
        el("option", { value: "spamhaus_drop", text: "Spamhaus DROP" }),
        el("option", { value: "plain", text: "Plain IP/CIDR list" })
      );
      formatSelect.value = data.format === "plain" ? "plain" : "spamhaus_drop";
      const refreshInput = el("input", {
        type: "number",
        min: "1",
        max: "168",
        step: "1",
        placeholder: "6",
        "aria-label": "Refresh (hours)",
      });
      refreshInput.value = String(data.refresh_hours != null ? data.refresh_hours : 6);
      const enabledCheckbox = el("input", { type: "checkbox" });
      enabledCheckbox.checked = data.enabled !== false;
      const statusNode = el("div", { class: "feed-status muted" });
      const refreshBtn = el("button", {
        type: "button",
        class: "btn btn-small",
        text: "Refresh now",
      });
      const removeBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
      });
      const row = el(
        "div",
        { class: "feed-row" },
        el(
          "div",
          { class: "feed-row-grid" },
          field("Name", nameInput),
          field("Feed URL", urlInput),
          field("Format", formatSelect),
          field("Refresh (hours)", refreshInput)
        ),
        el(
          "div",
          { class: "feed-row-meta" },
          checkboxField("Enabled", enabledCheckbox),
          el("div", { class: "feed-row-actions" }, refreshBtn, removeBtn)
        ),
        statusNode
      );
      Object.assign(entry, {
        row,
        nameInput,
        urlInput,
        formatSelect,
        refreshInput,
        enabledCheckbox,
        statusNode,
        refreshBtn,
      });
      refreshBtn.addEventListener("click", async () => {
        if (!savedFeedIds.has(entry.id)) {
          toast("Save settings before refreshing this feed.", "error");
          return;
        }
        setPending(refreshBtn, true, "Refreshing…", "Refresh now");
        try {
          const result = await api("/api/ip-feeds/refresh", {
            method: "POST",
            body: { id: entry.id },
          });
          const statuses = result && Array.isArray(result.feeds) ? result.feeds : [];
          feedStatusById.clear();
          for (const status of statuses) {
            if (status && status.id) feedStatusById.set(status.id, status);
          }
          updateAllFeedStatuses();
          toast("IP feed refresh completed.", "ok");
        } catch (err) {
          if (err.status !== 401) toast(err.message || "Failed to refresh IP feed.", "error");
        } finally {
          setPending(refreshBtn, false, "Refreshing…", "Refresh now");
        }
      });
      removeBtn.addEventListener("click", () => {
        const idx = feedEntries.indexOf(entry);
        if (idx >= 0) feedEntries.splice(idx, 1);
        row.remove();
        refreshFeedEmpty();
      });
      feedEntries.push(entry);
      feedList.appendChild(row);
      refreshFeedEmpty();
      renderFeedStatus(statusNode, feedStatusById.get(entry.id));
    }

    const addFeedBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Add IP feed",
    });
    addFeedBtn.addEventListener("click", () => {
      addFeedRow({
        id: makeFeedId(),
        name: "",
        url: "",
        format: "spamhaus_drop",
        enabled: true,
        refresh_hours: 6,
      });
    });
    const ipFeedsSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-feeds-title" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { id: "set-feeds-title", text: "IP feeds" }),
        addFeedBtn
      ),
      el("p", {
        class: "hint",
        text: "Periodic IP/CIDR blocklists fetched in the background. The allowlist always overrides feed entries.",
      }),
      feedList
    );
    for (const feed of Array.isArray(settings && settings.ip_feeds) ? settings.ip_feeds : []) {
      addFeedRow(feed);
    }
    refreshFeedEmpty();
    body.appendChild(ipFeedsSection);

    const secHdr = settings && settings.security_headers ? settings.security_headers : {};
    const secEnabledCheckbox = el("input", { id: "set-sec-enabled", type: "checkbox" });
    secEnabledCheckbox.checked = secHdr.enabled !== false;
    const secStripCheckbox = el("input", { id: "set-sec-strip", type: "checkbox" });
    secStripCheckbox.checked = secHdr.strip_server_headers !== false;
    const secNosniffCheckbox = el("input", { id: "set-sec-nosniff", type: "checkbox" });
    secNosniffCheckbox.checked = secHdr.x_content_type_options_nosniff !== false;
    const secXfoInput = el("input", {
      id: "set-sec-xfo",
      type: "text",
      spellcheck: false,
      placeholder: "SAMEORIGIN",
    });
    secXfoInput.value =
      secHdr.x_frame_options !== undefined ? (secHdr.x_frame_options || "") : "SAMEORIGIN";
    const secReferrerInput = el("input", {
      id: "set-sec-referrer",
      type: "text",
      spellcheck: false,
      placeholder: "strict-origin-when-cross-origin",
    });
    secReferrerInput.value =
      secHdr.referrer_policy !== undefined
        ? (secHdr.referrer_policy || "")
        : "strict-origin-when-cross-origin";
    const secHstsInput = el("input", {
      id: "set-sec-hsts",
      type: "text",
      spellcheck: false,
      placeholder: "max-age=31536000; includeSubDomains",
    });
    secHstsInput.value =
      secHdr.hsts !== undefined ? (secHdr.hsts || "") : "max-age=31536000; includeSubDomains";
    const secCspInput = el("input", {
      id: "set-sec-csp",
      type: "text",
      spellcheck: false,
      placeholder: "default-src 'self'",
    });
    secCspInput.value = secHdr.content_security_policy || "";

    const securityHeadersSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-sec-headers-title" },
      el("h3", { id: "set-sec-headers-title", text: "Response security headers" }),
      checkboxField(
        "Enable security headers",
        secEnabledCheckbox,
        "Strip leaky server headers (Server, X-Powered-By, etc.) and inject security headers on proxied responses."
      ),
      el(
        "div",
        { class: "form-grid" },
        checkboxField(
          "Strip Server / X-Powered-By headers",
          secStripCheckbox,
          "Remove Server, X-Powered-By, X-AspNet-Version, and X-AspNetMvc-Version from upstream responses."
        ),
        checkboxField(
          "Send X-Content-Type-Options: nosniff",
          secNosniffCheckbox,
          "Prevent MIME-type sniffing by browsers."
        )
      ),
      el(
        "div",
        { class: "form-grid" },
        field("X-Frame-Options", secXfoInput, "e.g. SAMEORIGIN or DENY. Leave empty to omit."),
        field(
          "Referrer-Policy",
          secReferrerInput,
          "e.g. strict-origin-when-cross-origin. Leave empty to omit."
        )
      ),
      el(
        "div",
        { class: "form-grid" },
        field(
          "Strict-Transport-Security (HSTS)",
          secHstsInput,
          "Sent on HTTPS responses only. Leave empty to omit."
        ),
        field(
          "Content-Security-Policy",
          secCspInput,
          "Optional CSP header value. Leave empty to omit."
        )
      )
    );
    body.appendChild(securityHeadersSection);

    const geoCfg = settings && settings.geoip ? settings.geoip : {};
    const geoBlockedInput = el("textarea", {
      id: "set-geo-blocked",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "KP, IR",
    });
    geoBlockedInput.value = Array.isArray(geoCfg.blocked_countries)
      ? geoCfg.blocked_countries.join(", ")
      : "";
    const geoAllowedInput = el("textarea", {
      id: "set-geo-allowed",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "TR, DE",
    });
    geoAllowedInput.value = Array.isArray(geoCfg.allowed_countries)
      ? geoCfg.allowed_countries.join(", ")
      : "";
    const geoChallengeInput = el("textarea", {
      id: "set-geo-challenge",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "US, CN",
    });
    geoChallengeInput.value = Array.isArray(geoCfg.challenge_countries)
      ? geoCfg.challenge_countries.join(", ")
      : "";

    const geoipReloadBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Reload GeoIP database",
      onclick: async () => {
        setPending(geoipReloadBtn, true, "Loading…", "Reload GeoIP database");
        try {
          const res = await api("/api/geoip/reload", { method: "POST" });
          if (res && res.reloaded) {
            toast("GeoIP database reloaded.", "ok");
          } else {
            toast("No GeoIP database path configured.", "warn");
          }
        } catch (err) {
          if (err.status !== 401) {
            toast(err.message || "Failed to reload GeoIP database.", "error");
          }
        } finally {
          setPending(geoipReloadBtn, false, "Loading…", "Reload GeoIP database");
        }
      },
    });
    const geoipSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-geoip-title" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { id: "set-geoip-title", text: "GeoIP country filtering" }),
        geoipReloadBtn
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field(
          "Blocked countries (ISO-2)",
          geoBlockedInput,
          "Comma or newline separated 2-letter country codes to block with 403 (requires geoip.db_path in config.json)."
        ),
        field(
          "Allowed countries (ISO-2)",
          geoAllowedInput,
          "If set, ONLY these 2-letter country codes are allowed."
        ),
        field(
          "Challenge countries (ISO-2)",
          geoChallengeInput,
          "Serve JS Proof-of-Work challenge to these countries when JS Challenge is enabled."
        )
      )
    );
    body.appendChild(geoipSection);

    const chalCfg = settings && settings.challenge ? settings.challenge : {};
    const chalEnabledCheckbox = el("input", { id: "set-chal-enabled", type: "checkbox" });
    chalEnabledCheckbox.checked = Boolean(chalCfg.enabled);
    const chalProviderSelect = el(
      "select",
      { id: "set-chal-provider" },
      el("option", { value: "pow", text: "Built-in Proof-of-Work" }),
      el("option", { value: "turnstile", text: "Cloudflare Turnstile" }),
      el("option", { value: "hcaptcha", text: "hCaptcha" })
    );
    chalProviderSelect.value = ["turnstile", "hcaptcha"].includes(chalCfg.provider)
      ? chalCfg.provider
      : "pow";
    const chalSiteKeyInput = el("input", {
      id: "set-chal-site-key",
      type: "text",
      spellcheck: false,
      autocomplete: "off",
    });
    if (chalCfg.site_key) chalSiteKeyInput.value = String(chalCfg.site_key);
    const hasSavedChallengeSecret = Boolean(chalCfg.has_secret_key);
    const chalSecretKeyInput = el("input", {
      id: "set-chal-secret-key",
      type: "password",
      spellcheck: false,
      autocomplete: "new-password",
      placeholder: hasSavedChallengeSecret
        ? t("Saved secret key is hidden. Enter a new value to replace it.")
        : "",
    });
    const chalClearSecretCheckbox = el("input", {
      id: "set-chal-clear-secret",
      type: "checkbox",
    });
    const chalClearSecretWrap = checkboxField(
      "Clear saved secret key",
      chalClearSecretCheckbox
    );
    chalClearSecretWrap.hidden = !hasSavedChallengeSecret;
    const chalDiffInput = el("input", {
      id: "set-chal-diff",
      type: "number",
      min: "8",
      max: "24",
      step: "1",
    });
    chalDiffInput.value = String(chalCfg.difficulty_bits != null ? chalCfg.difficulty_bits : 16);
    const chalTtlInput = el("input", {
      id: "set-chal-ttl",
      type: "number",
      min: "60",
      max: "86400",
      step: "1",
    });
    chalTtlInput.value = String(chalCfg.cookie_ttl_secs != null ? chalCfg.cookie_ttl_secs : 1800);
    const chalScoreInput = el("input", {
      id: "set-chal-score",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "Disabled",
    });
    if (chalCfg.score_threshold != null) {
      chalScoreInput.value = String(chalCfg.score_threshold);
    }
    const chalCaptchaWrap = el(
      "div",
      { class: "form-grid" },
      field("Site key", chalSiteKeyInput),
      field("Secret key", chalSecretKeyInput),
      chalClearSecretWrap
    );
    const chalDiffWrap = field(
      "Difficulty (leading zero bits)",
      chalDiffInput,
      "8–24 bits (default 16). Higher values slow down bots more."
    );
    function syncChalProvider() {
      const isPow = chalProviderSelect.value === "pow";
      chalCaptchaWrap.hidden = isPow;
      chalDiffWrap.hidden = !isPow;
    }
    chalProviderSelect.addEventListener("change", syncChalProvider);
    syncChalProvider();

    const challengeSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-challenge-title" },
      el("h3", { id: "set-challenge-title", text: "JS Challenge (Proof-of-Work)" }),
      checkboxField(
        "Enable stateless JS Challenge",
        chalEnabledCheckbox,
        "Require browsers to solve a lightweight SHA-256 Proof-of-Work challenge and receive an HMAC-signed cookie."
      ),
      field("Challenge provider", chalProviderSelect),
      chalCaptchaWrap,
      el(
        "div",
        { class: "form-grid form-grid-3" },
        chalDiffWrap,
        field(
          "Pass cookie TTL (seconds)",
          chalTtlInput,
          "60–86400 seconds (default 1800 = 30 min)."
        ),
        field(
          "Challenge score threshold",
          chalScoreInput,
          "Optional WAF score that triggers JS Challenge before blocking. Leave empty to disable score trigger."
        )
      )
    );
    body.appendChild(challengeSection);

    const ruleModeSelect = el(
      "select",
      { id: "set-rule-mode" },
      el("option", { value: "auto", text: "Auto (built-in protections + custom rules)" }),
      el("option", { value: "custom_only", text: "Custom list only (ignore built-in rules)" })
    );
    ruleModeSelect.value = settings && settings.rule_mode === "custom_only" ? "custom_only" : "auto";
    const globalCats = createCategoryCheckboxes(
      settings ? settings.disabled_builtin_categories : [],
      "set-cat"
    );

    const biCfg = settings && settings.body_inspection ? settings.body_inspection : {};
    const biModeSelect = el(
      "select",
      { id: "set-bi-mode" },
      el("option", { value: "auto", text: "Auto (scan form/JSON/text, skip uploads)" }),
      el("option", { value: "custom", text: "Custom list (selected content types only)" }),
      el("option", { value: "off", text: "Off (do not inspect request bodies)" })
    );
    biModeSelect.value = ["auto", "custom", "off"].includes(biCfg.mode) ? biCfg.mode : "auto";
    const biMultipartCheckbox = el("input", { id: "set-bi-multipart", type: "checkbox" });
    biMultipartCheckbox.checked = Boolean(biCfg.inspect_multipart);
    const biExcludedInput = el("textarea", {
      id: "set-bi-excluded",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "/upload\n/media",
    });
    biExcludedInput.value = Array.isArray(biCfg.excluded_paths) ? biCfg.excluded_paths.join("\n") : "";
    const biTypesInput = el("textarea", {
      id: "set-bi-types",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "application/json\ntext/",
    });
    biTypesInput.value = Array.isArray(biCfg.content_types) ? biCfg.content_types.join("\n") : "";
    const biExcludedField = field(
      "Excluded paths (one prefix per line)",
      biExcludedInput,
      "Paths starting with these prefixes skip body inspection (e.g. /upload)."
    );
    const biTypesField = field(
      "Allowed content types (one per line)",
      biTypesInput,
      "Used only in Custom list mode (e.g. application/json, text/)."
    );
    const catsWrap = el(
      "div",
      { class: "field" },
      el("label", { text: "Built-in protection categories" }),
      globalCats.container
    );

    function syncGlobalWafModes() {
      catsWrap.hidden = ruleModeSelect.value === "custom_only";
      biExcludedField.hidden = biModeSelect.value === "off";
      biTypesField.hidden = biModeSelect.value !== "custom";
    }
    ruleModeSelect.addEventListener("change", syncGlobalWafModes);
    biModeSelect.addEventListener("change", syncGlobalWafModes);
    syncGlobalWafModes();

    const bodyModeSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-body-mode-title" },
      el("h3", { id: "set-body-mode-title", text: "Body inspection mode" }),
      field("Body inspection mode", biModeSelect),
      biExcludedField,
      biTypesField,
      checkboxField(
        "Inspect multipart/form-data fields & filenames (skips binary uploads)",
        biMultipartCheckbox,
        "Scans form field names, values, and filenames while skipping binary file payloads."
      )
    );
    body.appendChild(bodyModeSection);

    const reqHdrCfg = settings && settings.request_headers ? settings.request_headers : {};
    const rhEnabledCheckbox = el("input", { id: "set-rh-enabled", type: "checkbox" });
    rhEnabledCheckbox.checked = reqHdrCfg.enabled !== false;
    const rhSpoofCheckbox = el("input", { id: "set-rh-spoof", type: "checkbox" });
    rhSpoofCheckbox.checked = reqHdrCfg.strip_spoofing_headers !== false;
    const rhStripInput = el("textarea", {
      id: "set-rh-strip",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "X-Internal-Auth\nX-Debug-User",
    });
    rhStripInput.value = Array.isArray(reqHdrCfg.strip_headers)
      ? reqHdrCfg.strip_headers.join("\n")
      : "";
    const requestHeadersSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-req-headers-title" },
      el("h3", { id: "set-req-headers-title", text: "Request header cleanup" }),
      checkboxField(
        "Enable upstream request header cleanup",
        rhEnabledCheckbox,
        "Strip spoofable and internal headers before forwarding requests to upstreams."
      ),
      checkboxField(
        "Strip spoofing & proxy headers",
        rhSpoofCheckbox,
        "Removes X-Original-URL, X-Rewrite-URL, X-Forwarded-Prefix, Proxy, Via, and untrusted Forwarded / CF-Connecting-IP / True-Client-IP."
      ),
      field(
        "Extra headers to strip (one per line)",
        rhStripInput,
        "Custom internal headers to remove before reaching the backend (e.g. X-Internal-Auth)."
      )
    );
    body.appendChild(requestHeadersSection);

    const rpCfg = settings && settings.response_inspection ? settings.response_inspection : {};
    const rpEnabledCheckbox = el("input", { id: "set-rp-enabled", type: "checkbox" });
    rpEnabledCheckbox.checked = rpCfg.enabled !== false;
    const rpHideCheckbox = el("input", { id: "set-rp-hide", type: "checkbox" });
    rpHideCheckbox.checked = rpCfg.hide_upstream_errors !== false;
    const rpBodyCheckbox = el("input", { id: "set-rp-body", type: "checkbox" });
    rpBodyCheckbox.checked = rpCfg.inspect_body_leaks !== false;
    const rpModeSelect = el(
      "select",
      { id: "set-rp-mode" },
      el("option", { value: "mask", text: "Mask matches" }),
      el("option", { value: "monitor", text: "Monitor only (log)" })
    );
    rpModeSelect.value = rpCfg.mode === "monitor" ? "monitor" : "mask";
    const rpMaxInput = el("input", {
      id: "set-rp-max",
      type: "number",
      min: "1024",
      max: "5242880",
      step: "1",
      placeholder: "262144",
    });
    if (rpCfg.max_inspect_bytes != null) rpMaxInput.value = String(rpCfg.max_inspect_bytes);
    const DEFAULT_RESPONSE_TYPES = [
      "text/html",
      "application/json",
      "text/plain",
      "text/xml",
      "application/xml",
      "application/javascript",
      "text/javascript",
    ];
    const rpTypesInput = el("textarea", {
      id: "set-rp-types",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "text/html\napplication/json",
    });
    rpTypesInput.value = Array.isArray(rpCfg.content_types)
      ? rpCfg.content_types.join("\n")
      : DEFAULT_RESPONSE_TYPES.join("\n");
    const responseProtectionSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-response-title" },
      el("h3", { id: "set-response-title", text: "Response protection" }),
      checkboxField(
        "Enable response protection",
        rpEnabledCheckbox,
        "Hide upstream 5xx error pages and inspect response bodies for sensitive data leaks."
      ),
      checkboxField(
        "Hide upstream 5xx errors",
        rpHideCheckbox,
        "Show a sanitized rwaf error page instead of raw backend 5xx bodies."
      ),
      checkboxField(
        "Mask sensitive data in response bodies",
        rpBodyCheckbox,
        "Detect credit cards, API/private keys, stack traces and database errors; mask matches or only log them."
      ),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field("Response leak mode", rpModeSelect),
        field(
          "Response inspection limit (bytes)",
          rpMaxInput,
          "Inspect at most this many response body bytes (1024–5242880)."
        )
      ),
      field(
        "Inspected response content types (one per line)",
        rpTypesInput,
        "Response body inspection is skipped for compressed responses."
      )
    );
    const BUILTIN_LEAK_RULES = [
      { id: "resp-leak-card", label: "Credit card numbers (Luhn)" },
      { id: "resp-leak-api-key", label: "API keys & JWTs" },
      { id: "resp-leak-private-key", label: "Private keys (PEM)" },
      { id: "resp-leak-stack-trace", label: "Stack traces" },
      { id: "resp-leak-db-error", label: "Database errors" },
    ];
    const rpDisabledSet = new Set(
      Array.isArray(rpCfg.disabled_builtin_rules)
        ? rpCfg.disabled_builtin_rules.map((id) => String(id).toLowerCase())
        : []
    );
    const rpBuiltinBoxes = {};
    const rpBuiltinGrid = el("div", { class: "cat-grid" });
    for (const rule of BUILTIN_LEAK_RULES) {
      const box = el("input", { id: `set-rp-${rule.id}`, type: "checkbox" });
      box.checked = !rpDisabledSet.has(rule.id);
      rpBuiltinBoxes[rule.id] = box;
      rpBuiltinGrid.appendChild(checkboxField(rule.label, box));
    }
    const rpCustomInput = el("textarea", {
      id: "set-rp-custom-rules",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "leak-iban | IBAN | \\b[A-Z]{2}\\d{2}[A-Z0-9]{11,30}\\b",
    });
    rpCustomInput.value = Array.isArray(rpCfg.custom_rules)
      ? rpCfg.custom_rules.map((r) => `${r.id} | ${r.name} | ${r.pattern}`).join("\n")
      : "";
    responseProtectionSection.appendChild(
      el("div", { class: "field" }, el("label", { text: "Built-in response leak rules" }), rpBuiltinGrid)
    );
    responseProtectionSection.appendChild(
      field(
        "Custom leak patterns (id | name | regex, one per line)",
        rpCustomInput,
        "Each custom regex is masked in place (or logged in Monitor mode)."
      )
    );
    body.appendChild(responseProtectionSection);

    const compCfg = settings && settings.compression ? settings.compression : {};
    const compEnabledCheckbox = el("input", { id: "set-comp-enabled", type: "checkbox" });
    compEnabledCheckbox.checked = Boolean(compCfg.enabled);
    const compGzipCheckbox = el("input", { id: "set-comp-gzip", type: "checkbox" });
    compGzipCheckbox.checked = compCfg.gzip !== false;
    const compBrotliCheckbox = el("input", { id: "set-comp-brotli", type: "checkbox" });
    compBrotliCheckbox.checked = compCfg.brotli !== false;
    const compMinBytesInput = el("input", {
      id: "set-comp-min-bytes",
      type: "number",
      min: "0",
      step: "1",
      placeholder: "1024",
    });
    compMinBytesInput.value = String(compCfg.min_bytes != null ? compCfg.min_bytes : 1024);
    const DEFAULT_COMP_TYPES = [
      "text/",
      "application/json",
      "application/javascript",
      "text/javascript",
      "application/xml",
      "text/xml",
      "image/svg+xml",
    ];
    const compTypesInput = el("textarea", {
      id: "set-comp-types",
      rows: "3",
      spellcheck: false,
      class: "mono",
      placeholder: "text/\napplication/json",
    });
    compTypesInput.value = Array.isArray(compCfg.content_types)
      ? compCfg.content_types.join("\n")
      : DEFAULT_COMP_TYPES.join("\n");
    const compressionSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-comp-title" },
      el("h3", { id: "set-comp-title", text: "Response compression" }),
      checkboxField(
        "Enable on-the-fly response compression",
        compEnabledCheckbox,
        "Compress matching response bodies with Brotli or Gzip based on Accept-Encoding."
      ),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        checkboxField("Enable Gzip", compGzipCheckbox),
        checkboxField("Enable Brotli", compBrotliCheckbox),
        field(
          "Minimum response size (bytes)",
          compMinBytesInput,
          "Responses smaller than this threshold are sent uncompressed (default 1024)."
        )
      ),
      field(
        "Compressible content types (one per line)",
        compTypesInput,
        "Prefixes like text/ or exact media types like application/json."
      )
    );
    body.appendChild(compressionSection);

    const cacheCfg = settings && settings.cache ? settings.cache : {};
    const cacheEnabledCheckbox = el("input", { id: "set-cache-enabled", type: "checkbox" });
    cacheEnabledCheckbox.checked = Boolean(cacheCfg.enabled);
    const cacheRespectCcCheckbox = el("input", { id: "set-cache-respect-cc", type: "checkbox" });
    cacheRespectCcCheckbox.checked = cacheCfg.respect_cache_control !== false;
    const cacheBypassCookiesCheckbox = el("input", { id: "set-cache-bypass-cookies", type: "checkbox" });
    cacheBypassCookiesCheckbox.checked = cacheCfg.bypass_cookies !== false;
    const cacheMaxMbInput = el("input", {
      id: "set-cache-max-mb",
      type: "number",
      min: "1",
      max: "1024",
      value: String(Math.max(1, Math.round((cacheCfg.max_bytes ?? 67108864) / (1024 * 1024)))),
    });
    const cacheMaxObjKbInput = el("input", {
      id: "set-cache-max-obj-kb",
      type: "number",
      min: "1",
      max: "65536",
      value: String(Math.max(1, Math.round((cacheCfg.max_object_bytes ?? 2097152) / 1024))),
    });
    const cacheDefaultTtlInput = el("input", {
      id: "set-cache-default-ttl",
      type: "number",
      min: "1",
      max: "86400",
      value: String(cacheCfg.default_ttl_secs ?? 60),
    });
    const cacheMaxTtlInput = el("input", {
      id: "set-cache-max-ttl",
      type: "number",
      min: "1",
      max: "604800",
      value: String(cacheCfg.max_ttl_secs ?? 3600),
    });
    const cacheSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-cache-title", "data-settings-tab": "http" },
      el("h3", { id: "set-cache-title", text: "HTTP Response Cache" }),
      checkboxField(
        "Enable HTTP response cache",
        cacheEnabledCheckbox,
        "Cache eligible GET/HEAD responses in memory (overridable per host)."
      ),
      el(
        "div",
        { class: "form-grid" },
        field("Max cache size (MB)", cacheMaxMbInput, "1–1024 MB."),
        field("Max object size (KB)", cacheMaxObjKbInput, "1–65536 KB.")
      ),
      el(
        "div",
        { class: "form-grid" },
        field("Default TTL (s)", cacheDefaultTtlInput, "Used when no Cache-Control max-age is sent."),
        field("Max TTL (s)", cacheMaxTtlInput, "Upper cap on cached lifetime.")
      ),
      checkboxField(
        "Respect Cache-Control headers",
        cacheRespectCcCheckbox,
        "Honor s-maxage, max-age, private, no-store, and no-cache."
      ),
      checkboxField(
        "Bypass Cookie / Authorization",
        cacheBypassCookiesCheckbox,
        "Do not cache authenticated requests or Set-Cookie responses."
      )
    );
    body.appendChild(cacheSection);

    const fpCfg = settings && settings.fingerprint ? settings.fingerprint : {};
    const fpEnabledCheckbox = el("input", { id: "set-fp-enabled", type: "checkbox" });
    fpEnabledCheckbox.checked = Boolean(fpCfg.enabled);
    const fpBlockedJa4hInput = el("textarea", {
      id: "set-fp-blocked-ja4h",
      rows: "2",
      spellcheck: false,
      class: "mono",
    });
    fpBlockedJa4hInput.value = Array.isArray(fpCfg.blocked_ja4h)
      ? fpCfg.blocked_ja4h.join("\n")
      : "";
    const fpChallengeJa4hInput = el("textarea", {
      id: "set-fp-challenge-ja4h",
      rows: "2",
      spellcheck: false,
      class: "mono",
    });
    fpChallengeJa4hInput.value = Array.isArray(fpCfg.challenge_ja4h)
      ? fpCfg.challenge_ja4h.join("\n")
      : "";
    const fpBlockedTlsInput = el("textarea", {
      id: "set-fp-blocked-tls",
      rows: "2",
      spellcheck: false,
      class: "mono",
    });
    fpBlockedTlsInput.value = Array.isArray(fpCfg.blocked_tls_profiles)
      ? fpCfg.blocked_tls_profiles.join("\n")
      : "";
    const fingerprintSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-fp-title" },
      el("h3", { id: "set-fp-title", text: "Client fingerprinting (JA4H / TLS)" }),
      checkboxField(
        "Enable client fingerprint policy",
        fpEnabledCheckbox,
        "Block or challenge clients matching configured JA4H HTTP or TLS profiles."
      ),
      field("Blocked JA4H fingerprints (one per line)", fpBlockedJa4hInput),
      field("Challenged JA4H fingerprints (one per line)", fpChallengeJa4hInput),
      field("Blocked TLS profiles (one per line)", fpBlockedTlsInput)
    );
    body.appendChild(fingerprintSection);

    const acmeCfg = acme || {};
    const acmeEmailInput = el("input", {
      id: "set-acme-email",
      type: "email",
      placeholder: "admin@example.com",
      spellcheck: false,
      autocomplete: "off",
    });
    if (acmeCfg.email) acmeEmailInput.value = String(acmeCfg.email);
    const acmeDirectoryInput = el("input", {
      id: "set-acme-directory",
      type: "url",
      placeholder: "https://acme-v02.api.letsencrypt.org/directory",
      spellcheck: false,
      autocomplete: "off",
    });
    if (acmeCfg.directory_url) acmeDirectoryInput.value = String(acmeCfg.directory_url);
    const acmeDnsCfg = acmeCfg && acmeCfg.dns_provider ? acmeCfg.dns_provider : {};
    const hasSavedDnsToken = Boolean(acmeDnsCfg.has_api_token);
    const acmeChallengeSelect = el(
      "select",
      { id: "set-acme-challenge-type" },
      el("option", { value: "http01", text: "HTTP-01" }),
      el("option", { value: "dns01", text: "DNS-01 (wildcard)" })
    );
    acmeChallengeSelect.value = acmeCfg.challenge_type === "dns01" ? "dns01" : "http01";
    const acmeDnsProviderSelect = el(
      "select",
      { id: "set-acme-dns-provider" },
      el("option", { value: "none", text: "None" }),
      el("option", { value: "cloudflare", text: "Cloudflare" }),
      el("option", { value: "webhook", text: "Webhook" })
    );
    acmeDnsProviderSelect.value =
      acmeDnsCfg.provider === "cloudflare" || acmeDnsCfg.provider === "webhook"
        ? acmeDnsCfg.provider
        : "none";
    const acmeDnsTokenInput = el("input", {
      id: "set-acme-dns-token",
      type: "password",
      autocomplete: "off",
      spellcheck: false,
      placeholder: hasSavedDnsToken ? t("Saved (leave blank to keep)") : "",
    });
    const acmeClearDnsTokenCheckbox = el("input", {
      id: "set-acme-dns-clear-token",
      type: "checkbox",
    });
    const acmeZoneIdInput = el("input", {
      id: "set-acme-dns-zone-id",
      type: "text",
      spellcheck: false,
      placeholder: "Optional (auto-detected)",
      value: acmeDnsCfg.zone_id ? String(acmeDnsCfg.zone_id) : "",
    });
    const acmeDnsWebhookInput = el("input", {
      id: "set-acme-dns-webhook",
      type: "url",
      spellcheck: false,
      placeholder: "https://dns-hook.example.com/acme",
      value: acmeDnsCfg.webhook_url ? String(acmeDnsCfg.webhook_url) : "",
    });
    const acmePropagationInput = el("input", {
      id: "set-acme-dns-propagation",
      type: "number",
      min: "0",
      max: "300",
      value: String(acmeDnsCfg.propagation_secs ?? 30),
    });
    const acmeSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-acme-title" },
      el("h3", { id: "set-acme-title", text: "Let's Encrypt / ACME" }),
      el(
        "p",
        {
          class: "hint",
          text: "Configure ACME HTTP-01 or DNS-01 (wildcard) certificate issuance and renewal. Leave email empty to disable ACME.",
        }
      ),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field(
          "ACME account email",
          acmeEmailInput,
          "Required for Let's Encrypt issuance and renewal notifications."
        ),
        field(
          "ACME directory URL",
          acmeDirectoryInput,
          "Leave empty for Let's Encrypt production; use the staging directory for testing."
        )
      ),
      el(
        "div",
        { class: "form-grid" },
        field("Default challenge type", acmeChallengeSelect),
        field("DNS-01 provider", acmeDnsProviderSelect),
        field("Propagation wait (s)", acmePropagationInput, "0–300 seconds before notifying CA.")
      ),
      el(
        "div",
        { class: "form-grid" },
        field("DNS API token", acmeDnsTokenInput, "Used as Bearer token for Cloudflare or Webhook."),
        field("Cloudflare Zone ID", acmeZoneIdInput),
        field("DNS-01 Webhook URL", acmeDnsWebhookInput)
      ),
      hasSavedDnsToken
        ? checkboxField("Clear saved API token", acmeClearDnsTokenCheckbox)
        : null
    );
    body.appendChild(acmeSection);

    const alCfg = settings && settings.alerting ? settings.alerting : {};
    const hasSavedWebhook = Boolean(alCfg.has_webhook_url);
    const hasSavedTgToken = Boolean(alCfg.has_telegram_bot_token);
    const alEnabledCheckbox = el("input", { id: "set-al-enabled", type: "checkbox" });
    alEnabledCheckbox.checked = Boolean(alCfg.enabled);
    const alWebhookInput = el("input", {
      id: "set-al-webhook",
      type: "text",
      placeholder: hasSavedWebhook
        ? t("Leave empty to keep saved value.")
        : "https://example.com/webhook",
      spellcheck: false,
      autocomplete: "off",
    });
    const alClearWebhookCheckbox = el("input", { id: "set-al-clear-webhook", type: "checkbox" });
    const alTgTokenInput = el("input", {
      id: "set-al-tg-token",
      type: "password",
      placeholder: hasSavedTgToken
        ? t("Leave empty to keep saved value.")
        : "Telegram bot token",
      spellcheck: false,
      autocomplete: "off",
    });
    const alClearTgTokenCheckbox = el("input", { id: "set-al-clear-tg-token", type: "checkbox" });
    const alTgChatInput = el("input", {
      id: "set-al-tg-chat",
      type: "text",
      placeholder: "Chat ID or @channel",
      spellcheck: false,
      autocomplete: "off",
    });
    if (alCfg.telegram_chat_id) alTgChatInput.value = String(alCfg.telegram_chat_id);
    const alWindowInput = el("input", {
      id: "set-al-window",
      type: "number",
      min: "5",
      max: "3600",
      step: "1",
      placeholder: "60",
    });
    if (alCfg.window_secs != null) alWindowInput.value = String(alCfg.window_secs);
    const alThresholdInput = el("input", {
      id: "set-al-threshold",
      type: "number",
      min: "1",
      step: "1",
      placeholder: "20",
    });
    if (alCfg.block_threshold != null) alThresholdInput.value = String(alCfg.block_threshold);
    const alCooldownInput = el("input", {
      id: "set-al-cooldown",
      type: "number",
      min: "0",
      max: "3600",
      step: "1",
      placeholder: "60",
    });
    if (alCfg.cooldown_secs != null) alCooldownInput.value = String(alCfg.cooldown_secs);
    const alReasonsInput = el("textarea", {
      id: "set-al-reasons",
      rows: "2",
      spellcheck: false,
      class: "mono",
      placeholder: "waf\nblacklist\nresponse_leak",
    });
    alReasonsInput.value = Array.isArray(alCfg.watch_reasons)
      ? alCfg.watch_reasons.join("\n")
      : "";
    const alNewIpCheckbox = el("input", { id: "set-al-new-ip", type: "checkbox" });
    alNewIpCheckbox.checked = Boolean(alCfg.alert_new_ip);
    const alTestFeedback = el("p", {
      id: "set-al-test-result",
      class: "hint",
      role: "status",
      hidden: true,
    });
    const alTestBtn = el("button", {
      id: "set-al-test",
      type: "button",
      class: "btn btn-small",
      text: "Send test alert",
    });
    const alertHistoryList = el("div", { id: "set-al-history", class: "alert-history" });

    async function loadAlertHistory() {
      clear(alertHistoryList);
      alertHistoryList.appendChild(el("p", { class: "hint", text: "Loading alerts…" }));
      try {
        const data = await api("/api/alerts/history");
        const entries = Array.isArray(data && data.entries) ? data.entries : [];
        clear(alertHistoryList);
        if (!entries.length) {
          alertHistoryList.appendChild(el("p", { class: "hint", text: "No alerts sent yet." }));
          return;
        }
        const list = el("ul", { class: "analytics-list" });
        for (const item of entries) {
          const delivered = Array.isArray(item.delivered_channels) ? item.delivered_channels : [];
          const failed = Array.isArray(item.failed_channels) ? item.failed_channels : [];
          const meta = delivered.length
            ? tf("sent: {channels}", { channels: delivered.join(", ") })
            : failed.length
              ? tf("failed: {channels}", { channels: failed.join(", ") })
              : "recorded";
          list.appendChild(
            el(
              "li",
              null,
              el(
                "span",
                {
                  class: "analytics-name",
                  text: `${formatLogTime(item.timestamp_unix)} · ${String(item.event || "alert")}`,
                }
              ),
              el("span", { class: "analytics-count", text: meta }),
              el("span", { class: "alert-summary", text: String(item.summary || "") })
            )
          );
        }
        alertHistoryList.appendChild(list);
      } catch (err) {
        if (err.status === 401) return;
        clear(alertHistoryList);
        alertHistoryList.appendChild(
          el("p", { class: "hint", text: err.message || "Failed to load alert history." })
        );
      }
    }

    alTestBtn.addEventListener("click", async () => {
      setPending(alTestBtn, true, "Sending…", "Send test alert");
      alTestFeedback.hidden = true;
      try {
        const result = await api("/api/alerts/test", { method: "POST" });
        const delivered = Array.isArray(result && result.delivered_channels)
          ? result.delivered_channels
          : [];
        const errors = Array.isArray(result && result.errors) ? result.errors : [];
        if (delivered.length) {
          alTestFeedback.textContent = tf("Test alert sent via {channels}.", {
            channels: delivered.join(", "),
          });
          alTestFeedback.className = "hint alert-result-ok";
          toast("Test alert sent.", "ok");
        } else {
          alTestFeedback.textContent = errors.length
            ? tf("Test alert failed: {error}", { error: errors.join("; ") })
            : "Test alert failed.";
          alTestFeedback.className = "hint alert-result-error";
          toast("Test alert failed.", "error");
        }
        alTestFeedback.hidden = false;
        await loadAlertHistory();
      } catch (err) {
        if (err.status === 401) return;
        alTestFeedback.textContent = err.message || "Test alert failed.";
        alTestFeedback.className = "hint alert-result-error";
        alTestFeedback.hidden = false;
      } finally {
        setPending(alTestBtn, false, "Sending…", "Send test alert");
      }
    });

    const alertingSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-alerting-title" },
      el("h3", { id: "set-alerting-title", text: "Alerting" }),
      el(
        "p",
        {
          class: "hint",
          text: "Send webhook or Telegram notifications when blocks spike or watched reasons trigger.",
        }
      ),
      checkboxField(
        "Enable alerting",
        alEnabledCheckbox,
        "Requires a webhook URL or a Telegram bot token and chat ID."
      ),
      field(
        hasSavedWebhook ? `${t("Webhook URL")} (${t("Saved")})` : "Webhook URL",
        alWebhookInput,
        "Optional HTTP(S) endpoint that receives alert JSON payloads."
      ),
      hasSavedWebhook ? checkboxField("Clear saved webhook URL", alClearWebhookCheckbox) : null,
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field(
          hasSavedTgToken ? `${t("Telegram bot token")} (${t("Saved")})` : "Telegram bot token",
          alTgTokenInput,
          "Optional Telegram bot token from BotFather."
        ),
        field("Telegram chat ID", alTgChatInput, "Chat ID or @channel receiving Telegram alerts.")
      ),
      hasSavedTgToken ? checkboxField("Clear saved Telegram token", alClearTgTokenCheckbox) : null,
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Block alert window (s)", alWindowInput, "Observe blocked requests over this sliding window (5–3600s)."),
        field("Block alert threshold", alThresholdInput, "Alert when blocked requests reach this count in the window."),
        field("Alert cooldown (s)", alCooldownInput, "Minimum seconds between repeat alerts (0–3600).")
      ),
      field(
        "Watched reasons (one per line)",
        alReasonsInput,
        "Send an immediate alert when any listed log reason occurs (e.g. waf, blacklist, response_leak, upstream_5xx)."
      ),
      checkboxField(
        "Alert on new attacker IP",
        alNewIpCheckbox,
        "Send an alert the first time a blocked request is seen from an IP."
      ),
      el("div", { class: "form-actions-inline" }, alTestBtn),
      alTestFeedback,
      el("h4", { class: "sub-title", text: "Recent alerts" }),
      alertHistoryList
    );
    body.appendChild(alertingSection);
    void loadAlertHistory();

    const syCfg = settings && settings.syslog ? settings.syslog : {};
    const syEnabledCheckbox = el("input", { id: "set-syslog-enabled", type: "checkbox" });
    syEnabledCheckbox.checked = Boolean(syCfg.enabled);
    const syHostInput = el("input", {
      id: "set-syslog-host",
      type: "text",
      spellcheck: false,
      placeholder: "127.0.0.1",
    });
    syHostInput.value = syCfg.host ? String(syCfg.host) : "127.0.0.1";
    const syPortInput = el("input", {
      id: "set-syslog-port",
      type: "number",
      min: "1",
      max: "65535",
      step: "1",
      placeholder: "514",
    });
    syPortInput.value = String(syCfg.port != null ? syCfg.port : 514);
    const syProtocolSelect = el(
      "select",
      { id: "set-syslog-protocol" },
      el("option", { value: "udp", text: "UDP" }),
      el("option", { value: "tcp", text: "TCP" }),
      el("option", { value: "tls", text: "TLS" })
    );
    syProtocolSelect.value = syCfg.protocol === "tcp" || syCfg.protocol === "tls" ? syCfg.protocol : "udp";
    const syFormatSelect = el(
      "select",
      { id: "set-syslog-format" },
      el("option", { value: "rfc5424", text: "RFC5424 (JSON message)" }),
      el("option", { value: "json", text: "Raw JSON line" })
    );
    syFormatSelect.value = syCfg.format === "json" ? "json" : "rfc5424";
    const syFacilitySelect = el(
      "select",
      { id: "set-syslog-facility" },
      el("option", { value: "16", text: "local0 (16)" }),
      el("option", { value: "17", text: "local1 (17)" }),
      el("option", { value: "18", text: "local2 (18)" }),
      el("option", { value: "19", text: "local3 (19)" }),
      el("option", { value: "20", text: "local4 (20)" }),
      el("option", { value: "21", text: "local5 (21)" }),
      el("option", { value: "22", text: "local6 (22)" }),
      el("option", { value: "23", text: "local7 (23)" }),
      el("option", { value: "1", text: "user (1)" }),
      el("option", { value: "3", text: "daemon (3)" })
    );
    syFacilitySelect.value = String(syCfg.facility != null ? syCfg.facility : 16);
    if (!syFacilitySelect.value) syFacilitySelect.value = "16";
    const syAppNameInput = el("input", {
      id: "set-syslog-app",
      type: "text",
      spellcheck: false,
      placeholder: "rwaf",
    });
    syAppNameInput.value = syCfg.app_name ? String(syCfg.app_name) : "rwaf";
    const syAppLogsCheckbox = el("input", { id: "set-syslog-app-logs", type: "checkbox" });
    syAppLogsCheckbox.checked = syCfg.send_app_logs !== false;
    const syRequestLogsCheckbox = el("input", { id: "set-syslog-req-logs", type: "checkbox" });
    syRequestLogsCheckbox.checked = syCfg.send_request_logs !== false;
    const syInsecureCheckbox = el("input", { id: "set-syslog-insecure", type: "checkbox" });
    syInsecureCheckbox.checked = Boolean(syCfg.insecure_skip_verify);
    const syslogSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-syslog-title" },
      el("h3", { id: "set-syslog-title", text: "Syslog" }),
      el("p", {
        class: "hint",
        text: "Forward application and request logs to an external syslog server in addition to existing stdout/file logs, admin logs, and exports.",
      }),
      checkboxField(
        "Enable syslog",
        syEnabledCheckbox,
        "Syslog is optional; existing logging remains active."
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("Syslog host", syHostInput, "Hostname or IP of the syslog server."),
        field("Syslog port", syPortInput, "UDP/TCP port (514 is standard)."),
        field("Syslog protocol", syProtocolSelect, "UDP datagrams, TCP lines, or TLS over TCP.")
      ),
      el(
        "div",
        { class: "form-grid form-grid-upstream" },
        field("Syslog format", syFormatSelect, "RFC5424 header with JSON message, or raw JSON line."),
        field("Syslog facility", syFacilitySelect, "Syslog facility used in the PRI value."),
        field("Syslog app name", syAppNameInput, "APP-NAME value in the syslog header.")
      ),
      el(
        "div",
        { class: "form-grid" },
        checkboxField(
          "Send application logs",
          syAppLogsCheckbox,
          "Mirror structured tracing logs to syslog."
        ),
        checkboxField(
          "Send request logs",
          syRequestLogsCheckbox,
          "Send structured access/request log entries to syslog."
        )
      ),
      checkboxField(
        "Skip TLS certificate verification (insecure)",
        syInsecureCheckbox,
        "Only for self-signed syslog TLS endpoints. Prefer a trusted certificate."
      )
    );
    body.appendChild(syslogSection);

    const icapCfg = settings && settings.icap && settings.icap.client ? settings.icap.client : {};
    const icapEnabledCheckbox = el("input", { id: "set-icap-enabled", type: "checkbox" });
    icapEnabledCheckbox.checked = Boolean(icapCfg.enabled);
    const icapHostInput = el("input", {
      id: "set-icap-host",
      type: "text",
      spellcheck: false,
      placeholder: "127.0.0.1",
    });
    icapHostInput.value = icapCfg.host ? String(icapCfg.host) : "127.0.0.1";
    const icapPortInput = el("input", {
      id: "set-icap-port",
      type: "number",
      min: "1",
      max: "65535",
      step: "1",
      placeholder: "1344",
    });
    icapPortInput.value = String(icapCfg.port != null ? icapCfg.port : 1344);
    const icapReqmodInput = el("input", {
      id: "set-icap-reqmod",
      type: "text",
      spellcheck: false,
      placeholder: "/reqmod",
    });
    icapReqmodInput.value = icapCfg.reqmod_path ? String(icapCfg.reqmod_path) : "/reqmod";
    const icapRespmodInput = el("input", {
      id: "set-icap-respmod",
      type: "text",
      spellcheck: false,
      placeholder: "/respmod",
    });
    icapRespmodInput.value = icapCfg.respmod_path ? String(icapCfg.respmod_path) : "/respmod";
    const icapReqCheckbox = el("input", { id: "set-icap-req-enabled", type: "checkbox" });
    icapReqCheckbox.checked = icapCfg.request_modification !== false;
    const icapRespCheckbox = el("input", { id: "set-icap-resp-enabled", type: "checkbox" });
    icapRespCheckbox.checked = icapCfg.response_modification !== false;
    const icapFailOpenCheckbox = el("input", { id: "set-icap-fail-open", type: "checkbox" });
    icapFailOpenCheckbox.checked = icapCfg.fail_open !== false;
    const icapTimeoutInput = el("input", {
      id: "set-icap-timeout",
      type: "number",
      min: "100",
      max: "60000",
      step: "100",
      placeholder: "5000",
    });
    icapTimeoutInput.value = String(icapCfg.timeout_ms != null ? icapCfg.timeout_ms : 5000);
    const icapMaxBodyInput = el("input", {
      id: "set-icap-max-body",
      type: "number",
      min: "1024",
      max: "67108864",
      step: "1024",
      placeholder: "4194304",
    });
    icapMaxBodyInput.value = String(
      icapCfg.max_body_bytes != null ? icapCfg.max_body_bytes : 4194304
    );
    const icapSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-icap-title" },
      el("h3", { id: "set-icap-title", text: "ICAP" }),
      el("p", {
        class: "hint",
        text: "Send requests/responses to an external ICAP server (REQMOD/RESPMOD) for content inspection. The built-in ICAP server listener is enabled with the bootstrap config.json icap.listen option.",
      }),
      checkboxField(
        "Enable ICAP client",
        icapEnabledCheckbox,
        "Optional; existing local WAF and response inspection stay active."
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field("ICAP server host", icapHostInput, "Hostname or IP of the ICAP server."),
        field("ICAP server port", icapPortInput, "ICAP TCP port (1344 is standard)."),
        field("ICAP timeout (ms)", icapTimeoutInput, "Request timeout in milliseconds (100–60000).")
      ),
      el(
        "div",
        { class: "form-grid" },
        field("REQMOD service path", icapReqmodInput, "ICAP URI path used for request modification."),
        field("RESPMOD service path", icapRespmodInput, "ICAP URI path used for response modification.")
      ),
      el(
        "div",
        { class: "form-grid form-grid-3" },
        field(
          "Max ICAP body (bytes)",
          icapMaxBodyInput,
          "Bodies larger than this are not sent to ICAP (1024–67108864)."
        ),
        checkboxField(
          "REQMOD (request inspection)",
          icapReqCheckbox,
          "Inspect requests through the ICAP server before forwarding."
        ),
        checkboxField(
          "RESPMOD (response inspection)",
          icapRespCheckbox,
          "Inspect response bodies through the ICAP server."
        )
      ),
      checkboxField(
        "Fail open on ICAP errors",
        icapFailOpenCheckbox,
        "If ICAP is unreachable/errors, continue normally instead of returning 503."
      )
    );
    body.appendChild(icapSection);

    const rulesEditor = createRulesEditor(
      Array.isArray(settings && settings.rules) ? settings.rules : [],
      "No custom rules yet. Built-in protections stay active in Auto mode."
    );

    const crsInput = el("textarea", {
      id: "crs-import-content",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder:
        "SecRule ARGS \"@rx (?:union|select)\" \"id:1001,phase:2,deny,severity:'CRITICAL',t:lowercase\"",
    });
    const crsReport = el("p", { class: "hint", "aria-live": "polite" });
    const crsImportBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Import CRS rules",
      onclick: async () => {
        if (!crsInput.value.trim()) {
          crsReport.textContent = t("Paste CRS SecRule lines to import.");
          crsInput.focus();
          return;
        }
        setPending(crsImportBtn, true, "Importing…", "Import CRS rules");
        try {
          const report = await api("/api/crs/import", {
            method: "POST",
            body: { content: crsInput.value },
          });
          const result = rulesEditor.addRules(report && report.rules ? report.rules : []);
          const skipped = report && Array.isArray(report.skipped) ? report.skipped.length : 0;
          const dupes = result.duplicates ? `, ${result.duplicates} duplicate IDs` : "";
          crsReport.textContent = tf(
            "Imported {added} rules ({skipped} lines skipped{dupes}). Review and save settings to apply.",
            { added: result.added, skipped: skipped, dupes: dupes }
          );
          if (result.added > 0) crsInput.value = "";
        } catch (err) {
          crsReport.textContent = err.message || t("Failed to import CRS rules.");
        } finally {
          setPending(crsImportBtn, false, "Importing…", "Import CRS rules");
        }
      },
    });
    const crsImportBlock = el(
      "div",
      { class: "form-section" },
      el("h4", { text: "Import OWASP CRS rules" }),
      field(
        "CRS SecRule content",
        crsInput,
        "Paste ModSecurity/CRS SecRule lines to import. Chained rules, @detectSQLi/@detectXSS, and unsupported variables are reported as skipped."
      ),
      crsImportBtn,
      crsReport
    );

    const rulesSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-rules-title" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { id: "set-rules-title", text: "Custom WAF rules" }),
        rulesEditor.addButton
      ),
      field(
        "Rule mode",
        ruleModeSelect,
        "Keep all built-in protections on and add your own rules, or switch to a custom-only list."
      ),
      catsWrap,
      rulesEditor.node,
      crsImportBlock
    );
    body.appendChild(rulesSection);

    const sectionTabs = [
      [ipFeedsSection, "protection"],
      [securityHeadersSection, "http"],
      [geoipSection, "protection"],
      [challengeSection, "protection"],
      [bodyModeSection, "waf"],
      [requestHeadersSection, "http"],
      [responseProtectionSection, "http"],
      [compressionSection, "http"],
      [cacheSection, "http"],
      [fingerprintSection, "protection"],
      [acmeSection, "tls"],
      [alertingSection, "integrations"],
      [syslogSection, "integrations"],
      [icapSection, "integrations"],
      [rulesSection, "waf"],
    ];
    for (const [sec, tabId] of sectionTabs) {
      if (sec) sec.dataset.settingsTab = tabId;
    }

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const successNode = el("div", { class: "alert alert-ok", role: "status", hidden: true });
    const dirtyText = el("span", { text: "All changes saved" });
    const dirtyIndicator = el(
      "span",
      { class: "dirty-indicator", role: "status", "aria-live": "polite" },
      el("span", { class: "dirty-dot", "aria-hidden": "true" }),
      dirtyText
    );
    const saveBtn = el("button", { type: "submit", class: "btn btn-primary", text: "Save settings" });
    const revertBtn = el("button", {
      type: "button",
      class: "btn",
      text: "Revert changes",
      onclick: () => navigate("settings", { settingsTab: state.settingsTab }),
    });
    const saveBar = el(
      "div",
      { class: "settings-save-bar" },
      errorNode,
      successNode,
      el(
        "div",
        { class: "settings-save-row" },
        dirtyIndicator,
        el("div", { class: "settings-save-actions" }, revertBtn, saveBtn)
      )
    );
    form.appendChild(saveBar);

    function setDirty(dirty) {
      form.classList.toggle("is-dirty", Boolean(dirty));
      dirtyText.textContent = t(dirty ? "Unsaved changes" : "All changes saved");
    }

    function hideFeedback() {
      if (!successNode.hidden) {
        successNode.hidden = true;
        successNode.textContent = "";
      }
    }

    function failValidation(message, control) {
      if (control && typeof control.closest === "function") {
        const section = control.closest("[data-settings-tab]");
        if (section && section.dataset.settingsTab && typeof onTabRequest === "function") {
          onTabRequest(section.dataset.settingsTab);
        }
      }
      setFieldError(errorNode, message);
      if (control && typeof control.focus === "function") {
        control.focus();
      }
    }

    form.addEventListener("input", () => {
      hideFeedback();
      setDirty(true);
    });
    form.addEventListener("change", () => {
      hideFeedback();
      setDirty(true);
    });
    form.addEventListener("click", (event) => {
      if (event.target && event.target.closest("button") && event.target.closest(".form-section")) {
        const btn = event.target.closest("button");
        if (btn.type !== "submit" && (btn.textContent === t("Remove") || btn.textContent === t("Add rule") || btn.textContent === t("Add IP feed"))) {
          hideFeedback();
          setDirty(true);
        }
      }
    });

    function collectRules() {
      return rulesEditor.collect();
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setFieldError(errorNode, "");
      hideFeedback();

      const rps = Number(rpsInput.value.trim());
      if (!rpsInput.value.trim() || !Number.isInteger(rps) || rps < 1) {
        setFieldError(errorNode, "Requests per second must be a positive integer.");
        rpsInput.focus();
        return;
      }
      let burst = null;
      if (burstInput.value.trim() !== "") {
        burst = Number(burstInput.value.trim());
        if (!Number.isInteger(burst) || burst < 1) {
          setFieldError(errorNode, "Burst size must be a positive integer or left empty.");
          burstInput.focus();
          return;
        }
      }
      const threshold = Number(thresholdInput.value.trim());
      if (!thresholdInput.value.trim() || !Number.isInteger(threshold) || threshold < 1) {
        failValidation("Anomaly threshold must be a positive integer.", thresholdInput);
        return;
      }
      const paranoiaLevel = Number(paranoiaLevelInput.value.trim());
      if (!paranoiaLevelInput.value.trim() || !Number.isInteger(paranoiaLevel) || paranoiaLevel < 1 || paranoiaLevel > 4) {
        failValidation("Paranoia level must be an integer between 1 and 4.", paranoiaLevelInput);
        return;
      }
      let uriRps = null;
      if (uriRpsInput.value.trim() !== "") {
        uriRps = Number(uriRpsInput.value.trim());
        if (!Number.isInteger(uriRps) || uriRps < 1) {
          setFieldError(errorNode, "Per-URI requests per second must be a positive integer or left empty.");
          uriRpsInput.focus();
          return;
        }
      }
      let uriBurst = null;
      if (uriBurstInput.value.trim() !== "") {
        uriBurst = Number(uriBurstInput.value.trim());
        if (!Number.isInteger(uriBurst) || uriBurst < 1) {
          setFieldError(errorNode, "Per-URI burst size must be a positive integer or left empty.");
          uriBurstInput.focus();
          return;
        }
        if (uriRps === null) {
          setFieldError(errorNode, "Per-URI burst size requires per-URI requests per second.");
          uriRpsInput.focus();
          return;
        }
      }
      let maxBodyBytes = null;
      if (maxBodyInput.value.trim() !== "") {
        maxBodyBytes = Number(maxBodyInput.value.trim());
        if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1) {
          failValidation("Max request body must be a positive integer or left empty.", maxBodyInput);
          return;
        }
      }
      let bodyInspectBytes = null;
      if (bodyInspectInput.value.trim() !== "") {
        bodyInspectBytes = Number(bodyInspectInput.value.trim());
        if (!Number.isInteger(bodyInspectBytes) || bodyInspectBytes < 1 || bodyInspectBytes > 10485760) {
          failValidation("Body inspection limit must be between 1 and 10485760 bytes or left empty.", bodyInspectInput);
          return;
        }
      }
      const parseOptHeader = (input) => {
        const val = input.value.trim();
        if (val === "") return null;
        if (/[\r\n]/.test(val)) {
          failValidation("Header value must not contain CR or LF characters.", input);
          return undefined;
        }
        return val;
      };
      const secXfo = parseOptHeader(secXfoInput);
      if (secXfo === undefined) return;
      const secReferrer = parseOptHeader(secReferrerInput);
      if (secReferrer === undefined) return;
      const secHsts = parseOptHeader(secHstsInput);
      if (secHsts === undefined) return;
      const secCsp = parseOptHeader(secCspInput);
      if (secCsp === undefined) return;

      const parseCountryList = (input) => {
        const items = parseList(input.value).map((code) => code.toUpperCase());
        for (const code of items) {
          if (!/^[A-Z]{2}$/.test(code)) {
            failValidation(
              tf("Country code '{code}' must be 2 ASCII letters (e.g. TR, US, DE).", { code: code }),
              input
            );
            return null;
          }
        }
        return items;
      };
      const blockedCountries = parseCountryList(geoBlockedInput);
      if (blockedCountries === null) return;
      const allowedCountries = parseCountryList(geoAllowedInput);
      if (allowedCountries === null) return;
      const challengeCountries = parseCountryList(geoChallengeInput);
      if (challengeCountries === null) return;

      const chalDiff = Number(chalDiffInput.value.trim());
      if (!chalDiffInput.value.trim() || !Number.isInteger(chalDiff) || chalDiff < 8 || chalDiff > 24) {
        failValidation("Challenge difficulty must be an integer between 8 and 24.", chalDiffInput);
        return;
      }
      const chalTtl = Number(chalTtlInput.value.trim());
      if (!chalTtlInput.value.trim() || !Number.isInteger(chalTtl) || chalTtl < 60 || chalTtl > 86400) {
        failValidation("Challenge cookie TTL must be an integer between 60 and 86400.", chalTtlInput);
        return;
      }
      let chalScore = null;
      if (chalScoreInput.value.trim() !== "") {
        chalScore = Number(chalScoreInput.value.trim());
        if (!Number.isInteger(chalScore) || chalScore < 1) {
          failValidation("Challenge score threshold must be a positive integer or left empty.", chalScoreInput);
          return;
        }
      }
      const chalProvider = chalProviderSelect.value || "pow";
      const chalSiteKey = chalSiteKeyInput.value.trim();
      const chalSecretKey = chalSecretKeyInput.value.trim();
      const chalClearSecret = hasSavedChallengeSecret && chalClearSecretCheckbox.checked;
      const effectiveHasChalSecret =
        Boolean(chalSecretKey) || (hasSavedChallengeSecret && !chalClearSecret);
      if (chalEnabledCheckbox.checked && chalProvider !== "pow") {
        if (!chalSiteKey || /\s/.test(chalSiteKey)) {
          failValidation("Challenge site key is required for CAPTCHA providers.", chalSiteKeyInput);
          return;
        }
        if (!effectiveHasChalSecret || /\s/.test(chalSecretKey)) {
          failValidation("Challenge secret key is required for CAPTCHA providers.", chalSecretKeyInput);
          return;
        }
      }
      const parsedGlobalBi = validateBodyInspectionInputs(biExcludedInput, biTypesInput, errorNode);
      if (!parsedGlobalBi) {
        if (typeof onTabRequest === "function") onTabRequest("waf");
        return;
      }
      let rules;
      try {
        rules = collectRules();
      } catch (err) {
        if (typeof onTabRequest === "function") onTabRequest("waf");
        setFieldError(errorNode, err.message);
        return;
      }
      const stripHeaders = splitLines(rhStripInput.value);
      for (const h of stripHeaders) {
        if (!/^[A-Za-z0-9_-]+$/.test(h)) {
          failValidation("Invalid header name in request header cleanup list.", rhStripInput);
          return;
        }
      }
      let rpMaxBytes = 262144;
      if (rpMaxInput.value.trim() !== "") {
        rpMaxBytes = Number(rpMaxInput.value.trim());
        if (!Number.isInteger(rpMaxBytes) || rpMaxBytes < 1024 || rpMaxBytes > 5242880) {
          failValidation("Response inspection limit must be between 1024 and 5242880 bytes.", rpMaxInput);
          return;
        }
      }
      const rpTypes = splitLines(rpTypesInput.value);
      for (const ct of rpTypes) {
        if (!/^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+*-]*$/.test(ct)) {
          failValidation("Invalid content type in response inspection list.", rpTypesInput);
          return;
        }
      }
      const rpCustomRules = [];
      for (const line of splitLines(rpCustomInput.value)) {
        const parts = line.split("|").map((p) => p.trim());
        if (parts.length < 3 || !parts[0] || !parts[1] || !parts.slice(2).join("|").trim()) {
          failValidation("Custom leak rule must be in 'id | name | regex' format.", rpCustomInput);
          return;
        }
        rpCustomRules.push({
          id: parts[0],
          name: parts[1],
          pattern: parts.slice(2).join("|").trim(),
          enabled: true,
        });
      }
      const rpDisabledBuiltins = BUILTIN_LEAK_RULES.filter(
        (rule) => !rpBuiltinBoxes[rule.id].checked
      ).map((rule) => rule.id);
      const compMinRaw = compMinBytesInput.value.trim();
      const compMinBytes = compMinRaw === "" ? 1024 : Number(compMinRaw);
      if (!Number.isInteger(compMinBytes) || compMinBytes < 0) {
        failValidation("Compression minimum size must be a non-negative integer.", compMinBytesInput);
        return;
      }
      const compTypes = splitLines(compTypesInput.value);
      for (const ct of compTypes) {
        if (!/^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+*-]*$/.test(ct)) {
          failValidation("Invalid content type in compression list.", compTypesInput);
          return;
        }
      }
      const acmeEmail = acmeEmailInput.value.trim();
      const acmeDirectory = acmeDirectoryInput.value.trim();
      if (
        acmeEmail &&
        (acmeEmail.length > 254 ||
          !/^[^\s@]+@[^\s@]+$/.test(acmeEmail))
      ) {
        failValidation("ACME email must be a valid email address.", acmeEmailInput);
        return;
      }
      if (
        acmeDirectory &&
        (!/^https?:\/\/\S+$/.test(acmeDirectory) || /[\r\n]/.test(acmeDirectory))
      ) {
        failValidation(
          "ACME directory URL must start with http:// or https:// and contain no whitespace.",
          acmeDirectoryInput
        );
        return;
      }
      if (acmeDirectory && !acmeEmail) {
        failValidation("ACME email is required when a directory URL is set.", acmeEmailInput);
        return;
      }
      const alEnabled = alEnabledCheckbox.checked;
      const alWebhook = alWebhookInput.value.trim();
      const alToken = alTgTokenInput.value.trim();
      const alChat = alTgChatInput.value.trim();
      const alClearWebhook = hasSavedWebhook && alClearWebhookCheckbox.checked;
      const alClearToken = hasSavedTgToken && alClearTgTokenCheckbox.checked;
      const effectiveHasWebhook = Boolean(alWebhook) || (hasSavedWebhook && !alClearWebhook);
      const effectiveHasToken = Boolean(alToken) || (hasSavedTgToken && !alClearToken);
      if (alWebhook && (!/^https?:\/\/\S+$/.test(alWebhook) || /[\r\n]/.test(alWebhook))) {
        failValidation("Webhook URL must start with http:// or https:// and contain no whitespace.", alWebhookInput);
        return;
      }
      if (effectiveHasToken || alChat) {
        if (!effectiveHasToken || !alChat) {
          failValidation(
            "Both Telegram bot token and chat ID are required.",
            effectiveHasToken ? alTgChatInput : alTgTokenInput
          );
          return;
        }
        if (/\s/.test(alToken) || /\s/.test(alChat)) {
          failValidation(
            "Telegram bot token and chat ID must not contain whitespace.",
            alToken ? alTgTokenInput : alTgChatInput
          );
          return;
        }
      }
      if (alEnabled && !alWebhook && !(alToken && alChat)) {
        failValidation("Enable alerting requires a webhook URL or Telegram bot token and chat ID.", alWebhookInput);
        return;
      }
      const parseAlertInt = (input, min, max, fallback, label) => {
        const raw = input.value.trim();
        if (raw === "") return fallback;
        const num = Number(raw);
        if (!Number.isInteger(num) || num < min || num > max) {
          failValidation(tf("{label} must be an integer between {min} and {max}.", { label: label, min: min, max: max }), input);
          return undefined;
        }
        return num;
      };
      const alWindow = parseAlertInt(alWindowInput, 5, 3600, 60, "Block alert window");
      if (alWindow === undefined) return;
      const alThreshold = parseAlertInt(alThresholdInput, 1, 1000000, 20, "Block alert threshold");
      if (alThreshold === undefined) return;
      const alCooldown = parseAlertInt(alCooldownInput, 0, 3600, 60, "Alert cooldown");
      if (alCooldown === undefined) return;
      const alReasons = splitLines(alReasonsInput.value).map((reason) => reason.toLowerCase());
      for (const reason of alReasons) {
        if (!/^[a-z0-9_-]{1,64}$/.test(reason)) {
          failValidation("Invalid reason in watched reasons list.", alReasonsInput);
          return;
        }
      }
      const icapHost = icapHostInput.value.trim();
      const icapPortRaw = icapPortInput.value.trim();
      const icapPort = Number(icapPortRaw);
      const icapReqmod = icapReqmodInput.value.trim();
      const icapRespmod = icapRespmodInput.value.trim();
      const icapTimeout = Number(icapTimeoutInput.value.trim());
      const icapMaxBody = Number(icapMaxBodyInput.value.trim());
      if (!icapHost || icapHost.length > 255 || /\s/.test(icapHost)) {
        failValidation("ICAP host must be a non-empty hostname or IP without whitespace.", icapHostInput);
        return;
      }
      if (!icapPortRaw || !Number.isInteger(icapPort) || icapPort < 1 || icapPort > 65535) {
        failValidation("ICAP port must be an integer between 1 and 65535.", icapPortInput);
        return;
      }
      for (const [label, value, input] of [
        ["REQMOD service path", icapReqmod, icapReqmodInput],
        ["RESPMOD service path", icapRespmod, icapRespmodInput],
      ]) {
        if (!value.startsWith("/") || value.length > 256 || /\s/.test(value)) {
          failValidation(
            `${label} must start with '/' and contain no whitespace.`,
            input
          );
          return;
        }
      }
      if (!Number.isInteger(icapTimeout) || icapTimeout < 100 || icapTimeout > 60000) {
        failValidation("ICAP timeout must be an integer between 100 and 60000 ms.", icapTimeoutInput);
        return;
      }
      if (!Number.isInteger(icapMaxBody) || icapMaxBody < 1024 || icapMaxBody > 67108864) {
        failValidation("ICAP max body must be between 1024 and 67108864 bytes.", icapMaxBodyInput);
        return;
      }
      const syHost = syHostInput.value.trim();
      const syPortRaw = syPortInput.value.trim();
      const syPort = Number(syPortRaw);
      const syAppName = syAppNameInput.value.trim();
      if (!syHost || syHost.length > 255 || /\s/.test(syHost)) {
        failValidation("Syslog host must be a non-empty hostname or IP without whitespace.", syHostInput);
        return;
      }
      if (!syPortRaw || !Number.isInteger(syPort) || syPort < 1 || syPort > 65535) {
        failValidation("Syslog port must be an integer between 1 and 65535.", syPortInput);
        return;
      }
      if (!/^[A-Za-z0-9_.-]{1,48}$/.test(syAppName)) {
        failValidation("Syslog app name must be 1-48 ASCII letters, digits, '.', '_' or '-'.", syAppNameInput);
        return;
      }
      const ipFeeds = [];
      for (const entry of feedEntries) {
        const name = entry.nameInput.value.trim();
        const url = entry.urlInput.value.trim();
        const refreshRaw = entry.refreshInput.value.trim();
        const refreshHours = Number(refreshRaw === "" ? "6" : refreshRaw);
        if (!name) {
          failValidation("IP feed name is required.", entry.nameInput);
          return;
        }
        if (!/^https?:\/\/\S+$/.test(url) || /[\r\n]/.test(url)) {
          failValidation(
            "IP feed URL must start with http:// or https:// and contain no whitespace.",
            entry.urlInput
          );
          return;
        }
        if (!Number.isInteger(refreshHours) || refreshHours < 1 || refreshHours > 168) {
          failValidation(
            "IP feed refresh hours must be an integer between 1 and 168.",
            entry.refreshInput
          );
          return;
        }
        ipFeeds.push({
          id: entry.id,
          name: name,
          url: url,
          format: entry.formatSelect.value === "plain" ? "plain" : "spamhaus_drop",
          enabled: entry.enabledCheckbox.checked,
          refresh_hours: refreshHours,
        });
      }
      const payload = {
        rate_limit: {
          requests_per_second: rps,
          burst_size: burst,
          uri_requests_per_second: uriRps,
          uri_burst_size: uriBurst,
          rules: settings && settings.rate_limit && Array.isArray(settings.rate_limit.rules)
            ? settings.rate_limit.rules
            : [],
          brute_force:
            settings && settings.rate_limit && Array.isArray(settings.rate_limit.brute_force)
              ? settings.rate_limit.brute_force
              : [],
        },
        blacklist_ips: splitLines(blacklistInput.value),
        allowlist_ips: splitLines(allowlistInput.value),
        trusted_proxies: splitLines(trustedProxiesInput.value),
        ip_feeds: ipFeeds,
        threshold: threshold,
        paranoia_level: paranoiaLevel,
        rules: rules,
        mode: modeSelect.value === "monitor" ? "monitor" : "block",
        max_request_body_bytes: maxBodyBytes,
        body_inspection_limit_bytes: bodyInspectBytes,
        security_headers: {
          enabled: secEnabledCheckbox.checked,
          strip_server_headers: secStripCheckbox.checked,
          x_content_type_options_nosniff: secNosniffCheckbox.checked,
          x_frame_options: secXfo,
          referrer_policy: secReferrer,
          hsts: secHsts,
          content_security_policy: secCsp,
        },
        geoip: {
          blocked_countries: blockedCountries,
          allowed_countries: allowedCountries,
          challenge_countries: challengeCountries,
        },
        challenge: {
          enabled: chalEnabledCheckbox.checked,
          provider: chalProvider,
          site_key: chalSiteKey || null,
          secret_key: chalSecretKey || null,
          difficulty_bits: chalDiff,
          cookie_ttl_secs: chalTtl,
          score_threshold: chalScore,
        },
        rule_mode: ruleModeSelect.value === "custom_only" ? "custom_only" : "auto",
        disabled_builtin_categories: globalCats.getDisabled(),
        body_inspection: {
          mode: biModeSelect.value,
          content_types: parsedGlobalBi.contentTypes,
          excluded_paths: parsedGlobalBi.excludedPaths,
          inspect_multipart: biMultipartCheckbox.checked,
        },
        request_headers: {
          enabled: rhEnabledCheckbox.checked,
          strip_spoofing_headers: rhSpoofCheckbox.checked,
          strip_headers: stripHeaders,
        },
        honeypot: settings && settings.honeypot ? settings.honeypot : {},
        response_inspection: {
          enabled: rpEnabledCheckbox.checked,
          hide_upstream_errors: rpHideCheckbox.checked,
          inspect_body_leaks: rpBodyCheckbox.checked,
          mode: rpModeSelect.value === "monitor" ? "monitor" : "mask",
          max_inspect_bytes: rpMaxBytes,
          content_types: rpTypes,
          custom_rules: rpCustomRules,
          disabled_builtin_rules: rpDisabledBuiltins,
        },
        fingerprint: {
          enabled: fpEnabledCheckbox.checked,
          blocked_ja4h: splitLines(fpBlockedJa4hInput.value),
          challenge_ja4h: splitLines(fpChallengeJa4hInput.value),
          blocked_tls_profiles: splitLines(fpBlockedTlsInput.value),
        },
        compression: {
          enabled: compEnabledCheckbox.checked,
          gzip: compGzipCheckbox.checked,
          brotli: compBrotliCheckbox.checked,
          min_bytes: compMinBytes,
          content_types: compTypes,
        },
        cache: {
          enabled: cacheEnabledCheckbox.checked,
          max_bytes: Math.max(1, Number(cacheMaxMbInput.value) || 64) * 1024 * 1024,
          max_object_bytes: Math.max(1, Number(cacheMaxObjKbInput.value) || 2048) * 1024,
          default_ttl_secs: Math.max(1, Number(cacheDefaultTtlInput.value) || 60),
          max_ttl_secs: Math.max(1, Number(cacheMaxTtlInput.value) || 3600),
          respect_cache_control: cacheRespectCcCheckbox.checked,
          bypass_cookies: cacheBypassCookiesCheckbox.checked,
        },
        alerting: {
          enabled: alEnabled,
          webhook_url: alWebhook || null,
          telegram_bot_token: alToken || null,
          telegram_chat_id: alChat || null,
          window_secs: alWindow,
          block_threshold: alThreshold,
          cooldown_secs: alCooldown,
          watch_reasons: alReasons,
          alert_new_ip: alNewIpCheckbox.checked,
        },
        syslog: {
          enabled: syEnabledCheckbox.checked,
          host: syHost,
          port: syPort,
          protocol:
            syProtocolSelect.value === "tcp"
              ? "tcp"
              : syProtocolSelect.value === "tls"
                ? "tls"
                : "udp",
          format: syFormatSelect.value === "json" ? "json" : "rfc5424",
          facility: Number(syFacilitySelect.value) || 16,
          app_name: syAppName,
          send_app_logs: syAppLogsCheckbox.checked,
          send_request_logs: syRequestLogsCheckbox.checked,
          insecure_skip_verify: syInsecureCheckbox.checked,
        },
        icap: {
          client: {
            enabled: icapEnabledCheckbox.checked,
            host: icapHost,
            port: icapPort,
            reqmod_path: icapReqmod,
            respmod_path: icapRespmod,
            request_modification: icapReqCheckbox.checked,
            response_modification: icapRespCheckbox.checked,
            timeout_ms: icapTimeout,
            max_body_bytes: icapMaxBody,
            fail_open: icapFailOpenCheckbox.checked,
          },
        },
        connection_pool:
          settings && settings.connection_pool
            ? settings.connection_pool
            : {
                idle_timeout_secs: null,
                tcp_keepalive_idle_secs: null,
                tcp_keepalive_interval_secs: null,
                tcp_keepalive_count: null,
              },
        clear_webhook_url: alClearWebhook,
        clear_telegram_bot_token: alClearToken,
        clear_challenge_secret_key: chalClearSecret,
      };

      setPending(saveBtn, true, "Saving…", "Save settings");
      try {
        await api("/api/settings", { method: "PUT", body: payload });
        if (state.role === "admin") {
          await api("/api/acme/settings", {
            method: "PUT",
            body: {
              email: acmeEmail || null,
              directory_url: acmeDirectory || null,
              challenge_type: acmeChallengeSelect.value === "dns01" ? "dns01" : "http01",
              dns_provider: {
                provider: acmeDnsProviderSelect.value || "none",
                api_token: acmeDnsTokenInput.value.trim() || null,
                clear_api_token: Boolean(hasSavedDnsToken && acmeClearDnsTokenCheckbox.checked),
                zone_id: acmeZoneIdInput.value.trim() || null,
                webhook_url: acmeDnsWebhookInput.value.trim() || null,
                propagation_secs: Math.min(300, Math.max(0, Number(acmePropagationInput.value) || 0)),
              },
            },
          });
        }
        savedFeedIds.clear();
        for (const feed of ipFeeds) savedFeedIds.add(feed.id);
        setDirty(false);
        successNode.textContent = t("Settings saved and applied live.");
        successNode.hidden = false;
        toast("Settings saved and applied.", "ok");
      } catch (err) {
        if (err.status !== 401) setFieldError(errorNode, err.message || "Failed to save settings.");
      } finally {
        setPending(saveBtn, false, "Saving…", "Save settings");
      }
    });

    return form;
  }

  async function renderSettings(mount, seq, opts) {
    mount.appendChild(
      pageHeader(
        "Policy",
        "Settings",
        "WAF rule engine, IP access control, TLS, integrations and security settings. Changes apply live."
      )
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading settings…"));

    let settings;
    let acme;
    let feedStatus;
    try {
      const results = await Promise.all([
        api("/api/settings"),
        api("/api/acme/settings"),
        api("/api/ip-feeds/status"),
      ]);
      settings = results[0];
      acme = results[1];
      feedStatus = results[2];
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load settings.", () => navigate("settings")));
      return;
    }
    if (seq !== state.renderSeq) return;
    state.settings = settings;
    clear(body);

    const tabButtons = new Map();
    const tabBar = el("div", { class: "settings-tabs", role: "tablist", "aria-label": "Settings" });
    for (const tab of SETTINGS_TABS) {
      const btn = el("button", {
        type: "button",
        role: "tab",
        class: "settings-tab",
        "data-tab-id": tab.id,
        "aria-selected": "false",
        text: tab.label,
        onclick: () => setSettingsTab(tab.id),
      });
      tabButtons.set(tab.id, btn);
      tabBar.appendChild(btn);
    }
    body.appendChild(tabBar);

    const settingsForm = buildSettingsForm(
      settings,
      acme,
      feedStatus && Array.isArray(feedStatus.feeds) ? feedStatus.feeds : [],
      (tabId) => setSettingsTab(tabId)
    );
    body.appendChild(settingsForm);

    function setSettingsTab(tabId, tabOpts) {
      const active = SETTINGS_TAB_IDS.includes(tabId) ? tabId : "waf";
      state.settingsTab = active;
      for (const [id, btn] of tabButtons.entries()) {
        btn.setAttribute("aria-selected", id === active ? "true" : "false");
      }
      settingsForm.hidden = active === "system";
      settingsForm.querySelectorAll("[data-settings-tab]").forEach((node) => {
        node.hidden = node.dataset.settingsTab !== active;
      });
      body.querySelectorAll(":scope > [data-settings-tab]").forEach((node) => {
        node.hidden = node.dataset.settingsTab !== active;
      });
      const nextHash = `#settings/${active}`;
      if (!(tabOpts && tabOpts.silentHash) && window.location.hash !== nextHash) {
        window.location.hash = nextHash;
      }
    }

    // ---- Operations & Security tools (Faz 3) ----
    const opsPanel = el("section", {
      class: "panel",
      "aria-labelledby": "ops-tools-title",
      "data-settings-tab": "waf",
    });
    opsPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Operations & Security" }),
          el("h2", { id: "ops-tools-title", text: "WAF dry-run rule tester" })
        )
      )
    );
    const drMethod = el(
      "select",
      { id: "dr-method" },
      el("option", { value: "GET", text: "GET" }),
      el("option", { value: "POST", text: "POST" }),
      el("option", { value: "PUT", text: "PUT" }),
      el("option", { value: "DELETE", text: "DELETE" })
    );
    const drHost = el("input", { id: "dr-host", type: "text", placeholder: "app.example.com" });
    const drPath = el("input", { id: "dr-path", type: "text", value: "/", class: "mono" });
    const drQuery = el("input", { id: "dr-query", type: "text", placeholder: "q=1 OR 1=1", class: "mono" });
    const drContentType = el("input", { id: "dr-ct", type: "text", placeholder: "application/json", class: "mono" });
    const drHeaders = el("textarea", { id: "dr-headers", rows: "2", class: "mono", placeholder: "User-Agent: sqlmap/1.7" });
    const drBody = el("textarea", { id: "dr-body", rows: "2", class: "mono" });
    const drResult = el("div", { class: "hint", role: "status" });
    const drBtn = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Run WAF test",
      onclick: async () => {
        const hdrs = drHeaders.value
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line) => {
            const idx = line.indexOf(":");
            return idx > 0 ? [line.slice(0, idx).trim(), line.slice(idx + 1).trim()] : null;
          })
          .filter(Boolean);
        setPending(drBtn, true, "Loading…", "Run WAF test");
        try {
          const res = await api("/api/waf/test", {
            method: "POST",
            body: {
              method: drMethod.value,
              host: drHost.value.trim() || null,
              path: drPath.value.trim() || "/",
              query: drQuery.value.trim() || null,
              headers: hdrs,
              content_type: drContentType.value.trim() || null,
              body: drBody.value || null,
            },
          });
          clear(drResult);
          const rules = Array.isArray(res.matched_rules)
            ? res.matched_rules.map((r) => `${r.id} (+${r.score})`).join(", ")
            : "";
          drResult.appendChild(
            badge(res.blocked ? "block" : res.would_block ? "monitor" : "allow", res.blocked ? "danger" : res.would_block ? "warn" : "ok")
          );
          drResult.appendChild(
            el("span", {
              class: "mono",
              text: ` score=${res.score} mode=${res.mode} ja4h=${res.ja4h}${rules ? ` · ${rules}` : ""}`,
            })
          );
        } catch (err) {
          if (err.status !== 401) {
            clear(drResult);
            drResult.appendChild(el("span", { class: "error-text", text: err.message || t("Failed to run WAF test.") }));
          }
        } finally {
          setPending(drBtn, false, "Loading…", "Run WAF test");
        }
      },
    });
    opsPanel.appendChild(
      el(
        "div",
        { class: "form-body" },
        el("p", {
          class: "hint",
          text: "Test a synthetic HTTP request against the live WAF without logging, alerting, or banning.",
        }),
        el("div", { class: "form-grid form-grid-3" }, field("Method", drMethod), field("Host", drHost), field("Path", drPath)),
        el("div", { class: "form-grid" }, field("Query string", drQuery), field("Content-Type", drContentType)),
        field("Headers (Name: Value, one per line)", drHeaders),
        field("Request body", drBody),
        el("div", { class: "form-actions" }, drBtn, drResult)
      )
    );
    body.appendChild(opsPanel);

    // Change admin password
    const pwPanel = el("section", {
      class: "panel",
      "aria-labelledby": "pw-panel-title",
      "data-settings-tab": "system",
    });
    pwPanel.appendChild(
      el("div", { class: "panel-head" }, el("div", null, el("h2", { id: "pw-panel-title", text: "Change admin password" })))
    );
    const pwCur = el("input", { id: "pw-current", type: "password", autocomplete: "current-password" });
    const pwNew = el("input", { id: "pw-new", type: "password", autocomplete: "new-password" });
    const pwConf = el("input", { id: "pw-confirm", type: "password", autocomplete: "new-password" });
    const pwErr = el("p", { class: "field-error", role: "alert", hidden: true });
    const pwBtn = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Update password",
      onclick: async () => {
        setFieldError(pwErr, "");
        if (pwNew.value !== pwConf.value) {
          setFieldError(pwErr, "New passwords do not match.");
          return;
        }
        setPending(pwBtn, true, "Saving…", "Update password");
        try {
          await api("/api/account/password", {
            method: "POST",
            body: { current_password: pwCur.value, new_password: pwNew.value },
          });
          pwCur.value = "";
          pwNew.value = "";
          pwConf.value = "";
          toast("Password updated and other sessions revoked.", "ok");
        } catch (err) {
          if (err.status !== 401) setFieldError(pwErr, err.message || "Failed to update password.");
        } finally {
          setPending(pwBtn, false, "Saving…", "Update password");
        }
      },
    });
    pwPanel.appendChild(
      el(
        "div",
        { class: "form-body" },
        el("p", { class: "hint", text: "Revokes all other active sessions after saving." }),
        el("div", { class: "form-grid form-grid-3" }, field("Current password", pwCur), field("New password", pwNew), field("Confirm new password", pwConf)),
        pwErr,
        el("div", { class: "form-actions" }, pwBtn)
      )
    );
    body.appendChild(pwPanel);

    // Config backup & restore
    const brPanel = el("section", {
      class: "panel",
      "aria-labelledby": "br-panel-title",
      "data-settings-tab": "system",
    });
    brPanel.appendChild(
      el("div", { class: "panel-head" }, el("div", null, el("h2", { id: "br-panel-title", text: "Config backup & restore" })))
    );
    const brText = el("textarea", { id: "br-json", rows: "4", class: "mono", spellcheck: false });
    const brErr = el("p", { class: "field-error", role: "alert", hidden: true });
    const dlBtn = el("button", {
      type: "button",
      class: "btn",
      text: "Download backup (JSON)",
      onclick: async () => {
        try {
          const data = await api("/api/backup");
          const text = JSON.stringify(data, null, 2);
          brText.value = text;
          const blob = new Blob([text], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "rwaf-backup.json";
          a.click();
          URL.revokeObjectURL(url);
        } catch (err) {
          if (err.status !== 401) setFieldError(brErr, err.message || "Failed to export backup.");
        }
      },
    });
    const restoreBtn = el("button", {
      type: "button",
      class: "btn btn-danger-ghost",
      text: "Restore configuration",
      onclick: async () => {
        setFieldError(brErr, "");
        let parsed;
        try {
          parsed = JSON.parse(brText.value);
        } catch (err) {
          setFieldError(brErr, "Invalid JSON backup payload.");
          return;
        }
        const ok = await confirmDialog({
          title: "Restore configuration",
          message: t(
            "Replace current hosts and settings with the pasted backup? Admin account, certificates, and omitted secrets will be preserved."
          ),
          confirmLabel: "Restore configuration",
        });
        if (!ok) return;
        setPending(restoreBtn, true, "Saving…", "Restore configuration");
        try {
          await api("/api/restore", { method: "POST", body: parsed });
          toast("Configuration restored.", "ok");
          navigate("settings");
        } catch (err) {
          if (err.status !== 401) setFieldError(brErr, err.message || "Failed to restore configuration.");
        } finally {
          setPending(restoreBtn, false, "Saving…", "Restore configuration");
        }
      },
    });
    brPanel.appendChild(
      el(
        "div",
        { class: "form-body" },
        el("p", {
          class: "hint",
          text: "Download a sanitized JSON backup (secrets redacted) or restore hosts and settings while preserving existing secrets, admin account, and certificates.",
        }),
        field("Backup JSON payload", brText),
        brErr,
        el("div", { class: "form-actions" }, dlBtn, restoreBtn)
      )
    );
    body.appendChild(brPanel);

    // Admin audit log
    const auditPanel = el("section", {
      class: "panel",
      "aria-labelledby": "audit-panel-title",
      "data-settings-tab": "system",
    });
    const auditBody = el("div", { class: "panel-body-flush" });
    async function loadAudit() {
      clear(auditBody);
      try {
        const res = await api("/api/audit");
        const entries = res && Array.isArray(res.entries) ? res.entries : [];
        if (!entries.length) {
          auditBody.appendChild(el("div", { class: "empty-state" }, el("p", { class: "muted", text: "No audit entries yet." })));
          return;
        }
        const table = el("table", { class: "data-table" });
        table.appendChild(
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { scope: "col", text: "Time" }),
              el("th", { scope: "col", text: "User" }),
              el("th", { scope: "col", text: "Action" }),
              el("th", { scope: "col", text: "Target" }),
              el("th", { scope: "col", text: "Detail" })
            )
          )
        );
        const tbody = el("tbody");
        for (const item of entries.slice(0, 50)) {
          tbody.appendChild(
            el(
              "tr",
              null,
              el("td", { class: "mono", text: formatLogTime(item.timestamp_unix) }),
              el("td", { text: item.username || "—" }),
              el("td", { class: "mono", text: item.action || "—" }),
              el("td", { class: "mono", text: item.target || "—" }),
              el("td", { text: item.detail || "—" })
            )
          );
        }
        table.appendChild(tbody);
        auditBody.appendChild(el("div", { class: "table-wrap" }, table));
      } catch (err) {
        if (err.status !== 401) {
          auditBody.appendChild(el("p", { class: "field-error", text: err.message || t("Failed to load audit log.") }));
        }
      }
    }
    auditPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el("div", null, el("h2", { id: "audit-panel-title", text: "Admin audit log" })),
        el("button", { type: "button", class: "btn btn-small", text: "Refresh", onclick: () => void loadAudit() })
      )
    );
    auditPanel.appendChild(auditBody);
    body.appendChild(auditPanel);
    void loadAudit();

    // ---- Cache status & purge panel ----
    const cachePanel = el("section", {
      class: "panel",
      "aria-labelledby": "cache-panel-title",
      "data-settings-tab": "http",
    });
    const cacheStatsBody = el("div", { class: "panel-body panel-pad" });
    async function loadCacheStats() {
      clear(cacheStatsBody);
      try {
        const s = await api("/api/cache/stats");
        cacheStatsBody.appendChild(
          el(
            "div",
            { class: "stat-mini-grid" },
            el(
              "div",
              { class: "stat-mini" },
              el("span", { class: "stat-mini-label", text: "Entries" }),
              el("span", { class: "stat-mini-value", text: String(s.entries || 0) })
            ),
            el(
              "div",
              { class: "stat-mini" },
              el("span", { class: "stat-mini-label", text: "Memory" }),
              el("span", {
                class: "stat-mini-value",
                text: `${Math.round((s.used_bytes || 0) / 1024)} KB / ${Math.round((s.max_bytes || 0) / (1024 * 1024))} MB`,
              })
            ),
            el(
              "div",
              { class: "stat-mini" },
              el("span", { class: "stat-mini-label", text: "Hits / Misses" }),
              el("span", { class: "stat-mini-value", text: `${s.hits || 0} / ${s.misses || 0}` })
            ),
            el(
              "div",
              { class: "stat-mini" },
              el("span", { class: "stat-mini-label", text: "Bypasses / Evictions" }),
              el("span", { class: "stat-mini-value", text: `${s.bypasses || 0} / ${s.evictions || 0}` })
            )
          )
        );
      } catch (err) {
        if (err.status !== 401) {
          cacheStatsBody.appendChild(el("p", { class: "field-error", text: err.message || t("Failed to load cache stats.") }));
        }
      }
    }
    cachePanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el("div", null, el("h2", { id: "cache-panel-title", text: "Cache statistics" })),
        el(
          "div",
          { class: "row-actions" },
          el("button", { type: "button", class: "btn btn-small", text: "Refresh", onclick: () => void loadCacheStats() }),
          el("button", {
            type: "button",
            class: "btn btn-small btn-danger-ghost",
            text: "Purge cache",
            onclick: async () => {
              const ok = await confirmDialog({
                title: "Purge HTTP cache",
                message: "Remove all cached HTTP responses from memory?",
                confirmLabel: "Purge",
                danger: true,
              });
              if (!ok) return;
              try {
                const res = await api("/api/cache/purge", { method: "POST", body: {} });
                toast(tf("Purged {count} cache entries.", { count: res.purged || 0 }), "success");
                void loadCacheStats();
              } catch (err) {
                toast(err.message || t("Failed to purge cache."), "error");
              }
            },
          })
        )
      )
    );
    cachePanel.appendChild(cacheStatsBody);
    body.appendChild(cachePanel);
    void loadCacheStats();

    // ---- Access Lists panel ----
    const aclPanel = el("section", {
      class: "panel",
      "aria-labelledby": "acl-panel-title",
      "data-settings-tab": "protection",
    });
    const aclBody = el("div", { class: "panel-body" });
    function openAccessListModal(existing) {
      const isEdit = Boolean(existing);
      const nameInput = el("input", { type: "text", required: true, value: isEdit ? existing.name : "" });
      const satisfyAnyCb = el("input", { type: "checkbox" });
      satisfyAnyCb.checked = Boolean(isEdit && existing.satisfy_any);
      const passAuthCb = el("input", { type: "checkbox" });
      passAuthCb.checked = Boolean(isEdit && existing.pass_auth_header);
      const usersInput = el("textarea", {
        rows: "3",
        class: "mono",
        spellcheck: false,
        placeholder: "alice:secret\nbob",
      });
      if (isEdit && Array.isArray(existing.users)) {
        usersInput.value = existing.users.map((u) => u.username).join("\n");
      }
      const clientsInput = el("textarea", {
        rows: "3",
        class: "mono",
        spellcheck: false,
        placeholder: "allow 192.168.1.0/24\ndeny 10.0.0.5",
      });
      if (isEdit && Array.isArray(existing.clients)) {
        clientsInput.value = existing.clients.map((c) => `${c.directive} ${c.address}`).join("\n");
      }
      const errNode = el("p", { class: "field-error", role: "alert", hidden: true });
      const form = el(
        "form",
        { novalidate: true },
        field("Name", nameInput),
        checkboxField("Satisfy any (IP OR Basic Auth)", satisfyAnyCb, "When unchecked, both IP and Basic Auth must pass."),
        checkboxField("Pass Authorization header upstream", passAuthCb, "Forward the Basic Auth header to the backend."),
        field("Users (username:password, leave password blank to keep existing)", usersInput),
        field("IP rules (allow|deny IP/CIDR, one per line)", clientsInput),
        errNode
      );
      openModal({
        title: isEdit ? "Edit access list" : "Add access list",
        content: form,
        confirmText: isEdit ? "Save" : "Create",
        onConfirm: async () => {
          setFieldError(errNode, "");
          const name = nameInput.value.trim();
          if (!name) {
            setFieldError(errNode, "Access list name is required.");
            return false;
          }
          const users = [];
          for (const line of splitLines(usersInput.value)) {
            const idx = line.indexOf(":");
            if (idx >= 0) {
              users.push({ username: line.slice(0, idx).trim(), password: line.slice(idx + 1) });
            } else {
              users.push({ username: line.trim(), password: "" });
            }
          }
          const clients = [];
          for (const line of splitLines(clientsInput.value)) {
            const parts = line.split(/\s+/);
            if (parts.length !== 2 || (parts[0] !== "allow" && parts[0] !== "deny")) {
              setFieldError(errNode, "Each IP rule must be 'allow <ip/cidr>' or 'deny <ip/cidr>'.");
              return false;
            }
            clients.push({ directive: parts[0], address: parts[1] });
          }
          const payload = {
            name,
            satisfy_any: satisfyAnyCb.checked,
            pass_auth_header: passAuthCb.checked,
            users,
            clients,
          };
          try {
            if (isEdit) {
              await api(`/api/access-lists/${encodeURIComponent(existing.id)}`, { method: "PUT", body: payload });
            } else {
              await api("/api/access-lists", { method: "POST", body: payload });
            }
            toast(isEdit ? "Access list updated." : "Access list created.", "success");
            void loadAccessLists();
            return true;
          } catch (err) {
            setFieldError(errNode, err.message || "Failed to save access list.");
            return false;
          }
        },
      });
    }
    async function loadAccessLists() {
      clear(aclBody);
      try {
        const res = await api("/api/access-lists");
        const lists = res && Array.isArray(res.access_lists) ? res.access_lists : [];
        if (lists.length === 0) {
          aclBody.appendChild(
            el(
              "div",
              { class: "empty-state" },
              el("span", { class: "empty-mark", "aria-hidden": "true", text: "ACL" }),
              el("p", { class: "muted", text: "No access lists configured yet." })
            )
          );
          return;
        }
        const table = el(
          "table",
          { class: "data-table" },
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { text: "Name" }),
              el("th", { text: "Users" }),
              el("th", { text: "IP rules" }),
              el("th", { text: "Mode" }),
              el("th", { scope: "col", class: "col-actions", text: "Actions" })
            )
          )
        );
        const tbody = el("tbody");
        for (const item of lists) {
          tbody.appendChild(
            el(
              "tr",
              null,
              el("td", { text: item.name }),
              el("td", { text: String((item.users || []).length) }),
              el("td", { text: String((item.clients || []).length) }),
              el("td", { text: item.satisfy_any ? t("Any") : t("All") }),
              el(
                "td",
                { class: "col-actions" },
                el(
                  "div",
                  { class: "row-actions" },
                  el("button", { type: "button", class: "btn btn-small", text: "Edit", onclick: () => openAccessListModal(item) }),
                  el("button", {
                    type: "button",
                    class: "btn btn-small btn-danger-ghost",
                    text: "Delete",
                    onclick: async () => {
                      const ok = await confirmDialog({
                        title: "Delete access list",
                        message: tf("Delete access list '{name}'?", { name: item.name }),
                        confirmLabel: "Delete",
                        danger: true,
                      });
                      if (!ok) return;
                      try {
                        await api(`/api/access-lists/${encodeURIComponent(item.id)}`, { method: "DELETE" });
                        toast("Access list deleted.", "success");
                        void loadAccessLists();
                      } catch (err) {
                        toast(err.message || t("Failed to delete access list."), "error");
                      }
                    },
                  })
                )
              )
            )
          );
        }
        table.appendChild(tbody);
        aclBody.appendChild(el("div", { class: "table-wrap" }, table));
      } catch (err) {
        if (err.status !== 401) {
          aclBody.appendChild(el("p", { class: "field-error", text: err.message || t("Failed to load access lists.") }));
        }
      }
    }
    aclPanel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el("div", null, el("h2", { id: "acl-panel-title", text: "Access Lists" })),
        el("button", { type: "button", class: "btn btn-small btn-primary", text: "Add access list", onclick: () => openAccessListModal(null) })
      )
    );
    aclPanel.appendChild(aclBody);
    body.appendChild(aclPanel);
    void loadAccessLists();

    // ---- Admin Users (RBAC) panel (Admin only) ----
    if (state.role === "admin") {
      const usersPanel = el("section", {
        class: "panel",
        "aria-labelledby": "users-panel-title",
        "data-settings-tab": "system",
      });
      const usersBody = el("div", { class: "panel-body" });
      function openUserModal(existing) {
        const isEdit = Boolean(existing);
        const usernameInput = el("input", {
          type: "text",
          required: true,
          value: isEdit ? existing.username : "",
          disabled: isEdit,
          spellcheck: false,
        });
        const roleSelect = el(
          "select",
          null,
          el("option", { value: "viewer", text: "Viewer (read-only)" }),
          el("option", { value: "operator", text: "Operator" }),
          el("option", { value: "admin", text: "Admin" })
        );
        roleSelect.value = isEdit ? existing.role : "operator";
        const passwordInput = el("input", {
          type: "password",
          autocomplete: "new-password",
          placeholder: isEdit ? t("Leave blank to keep current password") : t("min. 8 characters"),
        });
        const errNode = el("p", { class: "field-error", role: "alert", hidden: true });
        const form = el(
          "form",
          { novalidate: true },
          field("Username", usernameInput),
          field("Role", roleSelect),
          field(isEdit ? "Reset password (optional)" : "Password", passwordInput),
          errNode
        );
        openModal({
          title: isEdit ? "Edit user" : "Add user",
          content: form,
          confirmText: isEdit ? "Save" : "Create",
          onConfirm: async () => {
            setFieldError(errNode, "");
            try {
              if (isEdit) {
                const payload = { role: roleSelect.value };
                if (passwordInput.value) payload.password = passwordInput.value;
                await api(`/api/users/${encodeURIComponent(existing.username)}`, {
                  method: "PUT",
                  body: payload,
                });
                toast("User updated.", "success");
              } else {
                await api("/api/users", {
                  method: "POST",
                  body: {
                    username: usernameInput.value.trim(),
                    password: passwordInput.value,
                    role: roleSelect.value,
                  },
                });
                toast("User created.", "success");
              }
              void loadUsers();
              return true;
            } catch (err) {
              setFieldError(errNode, err.message || "Failed to save user.");
              return false;
            }
          },
        });
      }
      async function loadUsers() {
        clear(usersBody);
        try {
          const res = await api("/api/users");
          const users = res && Array.isArray(res.users) ? res.users : [];
          const table = el(
            "table",
            { class: "data-table" },
            el(
              "thead",
              null,
              el(
                "tr",
                null,
                el("th", { text: "Username" }),
                el("th", { text: "Role" }),
                el("th", { scope: "col", class: "col-actions", text: "Actions" })
              )
            )
          );
          const tbody = el("tbody");
          for (const u of users) {
            const actionWrap = el(
              "div",
              { class: "row-actions" },
              el("button", { type: "button", class: "btn btn-small", text: "Edit", onclick: () => openUserModal(u) })
            );
            if (!u.is_primary && u.username !== state.username) {
              actionWrap.appendChild(
                el("button", {
                  type: "button",
                  class: "btn btn-small btn-danger-ghost",
                  text: "Delete",
                  onclick: async () => {
                    const ok = await confirmDialog({
                      title: "Delete user",
                      message: tf("Delete user '{name}'?", { name: u.username }),
                      confirmLabel: "Delete",
                      danger: true,
                    });
                    if (!ok) return;
                    try {
                      await api(`/api/users/${encodeURIComponent(u.username)}`, { method: "DELETE" });
                      toast("User deleted.", "success");
                      void loadUsers();
                    } catch (err) {
                      toast(err.message || t("Failed to delete user."), "error");
                    }
                  },
                })
              );
            }
            const actions = el("td", { class: "col-actions" }, actionWrap);
            tbody.appendChild(
              el(
                "tr",
                null,
                el("td", { class: "mono", text: u.is_primary ? `${u.username} (primary)` : u.username }),
                el("td", null, badge(u.role, u.role === "admin" ? "ok" : u.role === "operator" ? "info" : "neutral")),
                actions
              )
            );
          }
          table.appendChild(tbody);
          usersBody.appendChild(el("div", { class: "table-wrap" }, table));
        } catch (err) {
          if (err.status !== 401) {
            usersBody.appendChild(el("p", { class: "field-error", text: err.message || t("Failed to load users.") }));
          }
        }
      }
      usersPanel.appendChild(
        el(
          "div",
          { class: "panel-head" },
          el("div", null, el("h2", { id: "users-panel-title", text: "Admin Users (RBAC)" })),
          el("button", { type: "button", class: "btn btn-small btn-primary", text: "Add user", onclick: () => openUserModal(null) })
        )
      );
      usersPanel.appendChild(usersBody);
      body.appendChild(usersPanel);
      void loadUsers();
    }

    setSettingsTab(state.settingsTab || "waf", { silentHash: true });
    if (opts && opts.scrollTo) {
      window.setTimeout(() => {
        const target = document.getElementById(opts.scrollTo);
        if (target && typeof target.scrollIntoView === "function") {
          target.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }, 40);
    }
  }

  /* ---------- Boot ---------- */

  async function boot() {
    showBoot();
    let setupStatus;
    let session;
    try {
      const results = await Promise.all([
        api("/api/setup/status", { skipAuthRedirect: true }),
        api("/api/session", { skipAuthRedirect: true }),
      ]);
      setupStatus = results[0];
      session = results[1];
    } catch (err) {
      showBootError(err && err.message ? err.message : t("Could not reach the admin API."));
      return;
    }

    if (setupStatus && setupStatus.needs_setup) {
      showAuth("setup");
      return;
    }
    if (session && session.authenticated) {
      adoptSession(session);
      showShell();
      const initialView = window.location.hash.replace(/^#/, "");
      navigate(initialView || "dashboard", { fromHash: Boolean(initialView) });
      return;
    }
    showAuth("login");
  }

  function bindLanguageSelectors() {
    document.querySelectorAll("[data-lang-select]").forEach((select) => {
      select.addEventListener("change", () => setLanguage(select.value));
    });
    syncLanguageSelectors();
  }

  function init() {
    applyStaticI18n();
    bindLanguageSelectors();
    initSidebar();
    bindAuthForms();
    bindLogout();
    bindNav();

    const bootRetry = document.getElementById("boot-retry");
    if (bootRetry) {
      bootRetry.addEventListener("click", () => {
        boot().catch((err) => showBootError(err && err.message ? err.message : t("Retry failed.")));
      });
    }

    window.addEventListener("unhandledrejection", (event) => {
      const reason = event.reason;
      const message = reason && reason.message ? reason.message : t("Unexpected error.");
      toast(tf("Unexpected error: {message}", { message: message }), "error");
      event.preventDefault();
    });

    boot().catch((err) => {
      showBootError(err && err.message ? err.message : t("Unexpected startup error."));
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
