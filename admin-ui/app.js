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

  const state = {
    csrfToken: "",
    username: "",
    version: "",
    view: "dashboard",
    renderSeq: 0,
    hosts: [],
    certs: [],
    settings: null,
  };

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
    versionLabel: document.getElementById("version-label"),
    userLabel: document.getElementById("user-label"),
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
        node.appendChild(document.createTextNode(String(child)));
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
          node.textContent = value;
        } else if (key === "dataset") {
          Object.assign(node.dataset, value);
        } else if (key.startsWith("on") && typeof value === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (DOM_PROPS.has(key)) {
          continue;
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
    const wrapper = el("div", { class: "field" }, el("label", { for: id, text: labelText }), control);
    if (hint) wrapper.appendChild(el("p", { class: "hint", text: hint }));
    return wrapper;
  }

  function checkboxField(labelText, control, hint) {
    if (!control.id) control.id = `field-${++fieldSeq}`;
    const wrapper = el(
      "div",
      { class: "field field-check" },
      el("label", { for: control.id, class: "check-label" }, control, el("span", { text: labelText }))
    );
    if (hint) wrapper.appendChild(el("p", { class: "hint", text: hint }));
    return wrapper;
  }

  function setFieldError(node, message) {
    if (!message) {
      node.hidden = true;
      node.textContent = "";
      return;
    }
    node.textContent = message;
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
    node.textContent = message;
    node.hidden = false;
  }

  function setPending(button, pending, pendingText, idleText) {
    button.disabled = pending;
    button.textContent = pending ? pendingText : idleText;
    button.setAttribute("aria-busy", pending ? "true" : "false");
  }

  function parseList(value) {
    return String(value || "")
      .split(/[\n,]+/)
      .map((item) => item.trim())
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
    const tone = kind || "info";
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
          : `Request failed with status ${response.status}.`;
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
    const head = el("div", { class: "modal-head" }, el("h2", { id: titleId, class: "modal-title", text: options.title }));
    const bodyEl = el("div", { class: "modal-body" }, options.bodyNode);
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

    const footerNodes = typeof options.footer === "function" ? options.footer(close) : options.footer || [];
    appendChildren(footEl, footerNodes);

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
        bodyNode: el("p", { class: "confirm-text", text: options.message }),
        onClose: () => finish(false),
        footer: (close) => [
          el("button", { type: "button", class: "btn", text: "Cancel", onclick: () => { finish(false); close(); } }),
          el("button", {
            type: "button",
            class: options.danger === false ? "btn btn-primary" : "btn btn-danger",
            text: options.confirmLabel || "Confirm",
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
    dom.bootText.textContent = "Initializing console…";
    dom.bootError.hidden = true;
    dom.bootError.textContent = "";
    dom.bootActions.hidden = true;
  }

  function showBootError(message) {
    dom.bootText.textContent = "Console could not start.";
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
    dom.authHeading.textContent = setup ? "Set up admin account" : "Sign in";
    dom.authSub.textContent = setup
      ? "No admin account exists yet. Create the single administrator for this console."
      : "Enter admin credentials to manage proxy hosts, certificates and WAF policy.";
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
    dom.authError.textContent = message;
    dom.authError.hidden = false;
  }

  function showShell() {
    dom.boot.hidden = true;
    dom.auth.hidden = true;
    dom.shell.hidden = false;
    dom.userLabel.textContent = state.username || "admin";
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

  function updateNav(view) {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      if (btn.dataset.view === view) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
  }

  function navigate(view) {
    const allowed = ["dashboard", "hosts", "certificates", "settings"];
    const target = allowed.includes(view) ? view : "dashboard";
    state.view = target;
    updateNav(target);
    closeActiveModal();
    const seq = ++state.renderSeq;
    clear(dom.viewRoot);
    const mount = el("div", { class: "view" });
    dom.viewRoot.appendChild(mount);
    const main = document.getElementById("main");
    if (target === "dashboard") renderDashboard(mount, seq);
    else if (target === "hosts") renderHosts(mount, seq);
    else if (target === "certificates") renderCertificates(mount, seq);
    else renderSettings(mount, seq);
    if (main) main.focus({ preventScroll: true });
  }

  function bindNav() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.dataset.view) navigate(btn.dataset.view);
      });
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

  function statCard(label, value, note, tone) {
    return el(
      "div",
      { class: `stat-card${tone ? ` stat-${tone}` : ""}` },
      el("span", { class: "stat-label", text: label }),
      el("span", { class: "stat-value", text: value }),
      el("span", { class: "stat-note", text: note })
    );
  }

  function domainsCell(domains) {
    const list = Array.isArray(domains) ? domains : [];
    if (!list.length) return el("span", { class: "dash", text: "—" });
    return list.map((domain) => el("span", { class: "domain-chip", text: String(domain) }));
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
          el("td", null, badge(String(cert.status || "unknown"), expiryTone(cert.status))),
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
                  "aria-label": `Delete certificate for ${label}`,
                  onclick: () => onDelete(cert),
                })
              )
            : null
        )
      );
    }
    return el("div", { class: "table-wrap" }, table);
  }

  /* ---------- Dashboard ---------- */

  function updatePanel(currentVersion) {
    const panel = el("section", { class: "panel", "aria-labelledby": "update-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Maintenance" }),
          el("h2", { id: "update-title", text: "Software update" })
        )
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
    const feedback = el("div", {
      class: "alert",
      role: "status",
      "aria-live": "polite",
      hidden: true,
    });
    const resultArea = el("div", { class: "update-result", hidden: true });
    const resultText = el("p", { class: "update-text" });
    const updateBtn = el("button", {
      type: "button",
      class: "btn btn-primary",
      text: "Update",
      hidden: true,
    });
    resultArea.appendChild(el("div", { class: "update-result-row" }, resultText, updateBtn));
    const checkBtn = el("button", { type: "button", class: "btn", text: "Check for updates" });
    const actions = el("div", { class: "form-actions update-actions" }, checkBtn);
    panel.appendChild(
      el("div", { class: "form-body update-body" }, currentLine, actions, feedback, resultArea)
    );

    let updateIdleLabel = "Update";

    function showFeedback(message, tone) {
      if (!message) {
        feedback.hidden = true;
        feedback.textContent = "";
        feedback.className = "alert";
        return;
      }
      feedback.className = `alert alert-${tone || "info"}`;
      feedback.textContent = message;
      feedback.hidden = false;
    }

    checkBtn.addEventListener("click", async () => {
      showFeedback("", "info");
      resultArea.hidden = true;
      resultText.textContent = "";
      updateBtn.hidden = true;
      setPending(checkBtn, true, "Checking…", "Check for updates");
      try {
        const info = await api("/api/update/status");
        if (info && typeof info.current_version === "string" && info.current_version) {
          setVersion(info.current_version);
          currentValue.textContent = `v${info.current_version}`;
        }
        if (info && info.error) {
          showFeedback(`Could not check for updates: ${info.error}`, "warn");
          return;
        }
        if (info && info.update_available) {
          const latest = info.latest_version ? `v${info.latest_version}` : "a newer release";
          updateIdleLabel = `Update to ${info.latest_version || "latest"}`;
          resultText.textContent = `Latest version: ${latest}`;
          updateBtn.textContent = updateIdleLabel;
          updateBtn.hidden = false;
          resultArea.hidden = false;
        } else {
          resultText.textContent = "You are on the latest version.";
          resultArea.hidden = false;
        }
      } catch (err) {
        if (err.status === 401) return;
        showFeedback(`Could not check for updates: ${err.message || "request failed"}`, "warn");
      } finally {
        setPending(checkBtn, false, "Checking…", "Check for updates");
      }
    });

    updateBtn.addEventListener("click", async () => {
      const targetLabel = updateIdleLabel.replace(/^Update to /, "");
      const confirmed = await confirmDialog({
        title: "Install update",
        message: `Download and replace the running rwaf binary with ${targetLabel}? The rwaf service must be restarted manually to apply the update.`,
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
          const versionLabel = result.version ? `v${result.version}` : "the new version";
          let message = `Updated to ${versionLabel}.`;
          if (result.message) {
            const detail = String(result.message).trim();
            message += detail.endsWith(".") ? ` ${detail}` : ` ${detail}.`;
          }
          if (result.restart_required) {
            message +=
              " Restart rwaf (systemctl restart rwaf, rc-service rwaf restart, or Restart-ScheduledTask rwaf) to apply.";
          }
          showFeedback(message, "ok");
          toast("Update installed — restart rwaf to apply.", "ok");
        } else {
          showFeedback(result.message || "Already up to date.", "info");
          toast("Already up to date.", "ok");
        }
        updateBtn.hidden = true;
      } catch (err) {
        if (err.status === 401) return;
        showFeedback(`Update failed: ${err.message || "request failed"}`, "error");
      } finally {
        checkBtn.disabled = false;
        setPending(updateBtn, false, "Updating…", updateIdleLabel);
      }
    });

    return panel;
  }

  async function renderDashboard(mount, seq) {
    mount.appendChild(pageHeader("Overview", "Dashboard", "Live edge proxy and certificate status."));
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading overview…"));

    let status;
    let certs;
    try {
      const results = await Promise.all([api("/api/status"), api("/api/certificates")]);
      status = results[0];
      certs = results[1];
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
    state.certs = certList;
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
        statCard("Proxy hosts", String(status && status.hosts != null ? status.hosts : 0), "routes on the edge"),
        statCard(
          "Certificates",
          String(status && status.certificates != null ? status.certificates : 0),
          "stored TLS records"
        ),
        statCard(
          `Expiring ≤ ${EXPIRY_SOON_DAYS} days`,
          String(expiring.length),
          expiring.length ? "action recommended" : "all clear",
          expiring.length ? "warn" : "ok"
        )
      )
    );

    const panel = el("section", { class: "panel", "aria-labelledby": "expiring-title" });
    panel.appendChild(
      el(
        "div",
        { class: "panel-head" },
        el(
          "div",
          null,
          el("p", { class: "eyebrow", text: "Certificate watch" }),
          el("h2", { id: "expiring-title", text: `Certificates expiring within ${EXPIRY_SOON_DAYS} days` })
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
        const remaining = days < 0 ? `expired ${Math.abs(days)}d ago` : days === 0 ? "expires today" : `in ${days} days`;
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
    body.appendChild(updatePanel(currentVersion));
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
          el("th", { scope: "col", class: "col-actions", text: "Actions" })
        )
      )
    );
    const tbody = el("tbody");
    for (const host of hosts) {
      const domains = Array.isArray(host.domains) ? host.domains : [];
      const domainLabel = domains.join(", ") || host.id;
      const upstream = `${host.scheme || "http"}://${host.upstream_host}:${host.upstream_port}`;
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
          { class: "mono", title: `Certificate ID: ${cert.id}` },
          el("span", { text: certDomains || cert.id }),
          " ",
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
          el("td", { class: "cell-upstream", text: upstream }),
          el("td", null, certNode),
          el("td", null, badge(host.waf_enabled ? "on" : "off", host.waf_enabled ? "ok" : "neutral")),
          el(
            "td",
            { class: "col-actions" },
            el(
              "div",
              { class: "row-actions" },
              el("button", {
                type: "button",
                class: "btn btn-small",
                text: "Edit",
                "aria-label": `Edit proxy host ${domainLabel}`,
                onclick: () => handlers.onEdit(host),
              }),
              el("button", {
                type: "button",
                class: "btn btn-small btn-danger-ghost",
                text: "Delete",
                "aria-label": `Delete proxy host ${domainLabel}`,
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
    return `${domains || cert.id} — ${cert.source || "custom"} · ${cert.status || "unknown"}`;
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

    const schemeSelect = el(
      "select",
      { id: "host-scheme" },
      el("option", { value: "http", text: "http" }),
      el("option", { value: "https", text: "https" })
    );
    if (isEdit && host.scheme === "https") schemeSelect.value = "https";

    const hostInput = el("input", {
      id: "host-upstream-host",
      type: "text",
      required: true,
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
      required: true,
      placeholder: "8080",
    });
    if (isEdit) portInput.value = String(host.upstream_port != null ? host.upstream_port : "");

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
          text: `${host.certificate_id} (not found)`,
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
        text: "Saves the host and requests a Let's Encrypt (ACME HTTP-01) certificate for the domains above. Requires acme.email in config.json and port 80 reachable from the internet. An existing matching ACME certificate is reused.",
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

    const wafCheckbox = el("input", { id: "host-waf", type: "checkbox" });
    wafCheckbox.checked = isEdit ? Boolean(host.waf_enabled) : true;

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });

    const form = el(
      "form",
      { novalidate: true, class: "form-body host-form" },
      field("Domains", domainsInput, "Comma or newline separated hostnames routed to this upstream."),
      el(
        "div",
        { class: "form-grid" },
        field("Upstream scheme", schemeSelect, "Protocol used to contact the upstream service."),
        field("Upstream host", hostInput, "Hostname or IP address of the backend."),
        field("Upstream port", portInput, "1–65535.")
      ),
      checkboxField(
        "Enable SSL certificate",
        sslCheckbox,
        "Serve HTTPS for these domains using a certificate."
      ),
      sslDetails,
      checkboxField(
        "WAF protection enabled",
        wafCheckbox,
        "Apply WAF inspection and rate limiting to requests for this host."
      ),
      errorNode
    );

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
      const upstreamHost = hostInput.value.trim();
      if (!upstreamHost) {
        setFieldError(errorNode, "Enter the upstream host.");
        hostInput.focus();
        return;
      }
      const portRaw = portInput.value.trim();
      const port = Number(portRaw);
      if (!portRaw || !Number.isInteger(port) || port < 1 || port > 65535) {
        setFieldError(errorNode, "Upstream port must be an integer between 1 and 65535.");
        portInput.focus();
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

      const basePayload = (certificateId) => ({
        domains: domains,
        scheme: schemeSelect.value === "https" ? "https" : "http",
        upstream_host: upstreamHost,
        upstream_port: port,
        certificate_id: certificateId || null,
        waf_enabled: wafCheckbox.checked,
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
            `Existing certificate (${certOptionText(cert)}) is also used by another host. Change that host first or manage it on SSL Certificates.`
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
                  `A certificate already covers one of these domains (${certOptionText(conflict)}). Delete it on SSL Certificates or choose Manual SSL certificate.`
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
          onEdit: (host) => openHostModal(host, () => reload()),
          onDelete: async (host) => {
            const domains = Array.isArray(host.domains) ? host.domains.join(", ") : host.id;
            const confirmed = await confirmDialog({
              title: "Delete proxy host",
              message: `Remove the route for ${domains}? Requests for these domains will fall back to the default route.`,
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
      placeholder: "example.com, www.example.com",
    });
    const feedback = el("div", { class: "alert", role: "status", hidden: true });
    const submit = el("button", { type: "submit", class: "btn btn-primary", text: "Request certificate" });

    const form = el(
      "form",
      { class: "form-body", novalidate: true },
      field("Domains", domainsInput, "HTTP-01 validation requires a reachable HTTP listener on port 80."),
      el("p", { class: "hint", text: "Automated issuance is available when ACME is configured on the server. Custom upload works now." }),
      feedback,
      el("div", { class: "form-actions" }, submit)
    );

    function showAcmeFeedback(message, tone) {
      feedback.className = `alert alert-${tone}`;
      feedback.textContent = message;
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
        await api("/api/certificates/acme", {
          method: "POST",
          body: { domains: domains },
        });
        showAcmeFeedback("Certificate request accepted. Issuance is pending.", "ok");
        toast("Let's Encrypt request accepted.", "ok");
        if (typeof requestRefresh === "function") requestRefresh();
      } catch (err) {
        if (err.status === 401) return;
        if (err.status === 501) {
          showAcmeFeedback(
            `Automatic issuance is not available (${err.message}). Upload a custom certificate in the meantime.`,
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
            message: `Remove the certificate for ${domains}? Hosts referencing it must be updated first.`,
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

  /* ---------- Settings ---------- */

  function buildSettingsForm(settings) {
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
    const blacklistInput = el("textarea", {
      id: "set-blacklist",
      rows: "4",
      spellcheck: false,
      class: "mono",
      placeholder: "203.0.113.10\n198.51.100.7",
    });
    blacklistInput.value = Array.isArray(settings && settings.blacklist_ips)
      ? settings.blacklist_ips.join("\n")
      : "";

    const trafficSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-traffic-title" },
      el("h3", { id: "set-traffic-title", text: "Traffic controls" }),
      el(
        "div",
        { class: "form-grid" },
        field("Requests per second", rpsInput, "Sustained rate limit per client IP."),
        field("Burst size", burstInput, "Optional. Leave empty for automatic default."),
        field("Anomaly threshold", thresholdInput, "Requests reaching or exceeding this score are blocked.")
      ),
      field("Blacklisted IPs", blacklistInput, "One IP address per line.")
    );
    body.appendChild(trafficSection);

    const rulesTbody = el("tbody");
    const emptyRulesRow = el(
      "tr",
      { class: "empty-row" },
      el(
        "td",
        { colspan: "6" },
        el("span", { class: "muted", text: "No custom rules. Builtin rules apply until custom rules are added." })
      )
    );

    function refreshRulesEmpty() {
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
      const removeBtn = el("button", {
        type: "button",
        class: "btn btn-small btn-danger-ghost",
        text: "Remove",
        "aria-label": "Remove rule row",
        onclick: () => {
          row.remove();
          refreshRulesEmpty();
        },
      });

      const row = el(
        "tr",
        { class: "rule-row" },
        el("td", null, idInput),
        el("td", null, categoryInput),
        el("td", null, kindSelect),
        el("td", { class: "cell-pattern" }, patternInput),
        el("td", null, scoreInput),
        el("td", { class: "col-actions" }, removeBtn)
      );
      rulesTbody.appendChild(row);
      refreshRulesEmpty();
      if (focusId) idInput.focus();
    }

    const addRuleBtn = el("button", {
      type: "button",
      class: "btn btn-small",
      text: "Add rule",
      onclick: () => addRuleRow({ id: "", category: "", kind: "literal", pattern: "", score: 5 }, true),
    });

    const rulesTable = el(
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
          el("th", { scope: "col", text: "Pattern" }),
          el("th", { scope: "col", text: "Score" }),
          el("th", { scope: "col", class: "col-actions", text: "" })
        )
      ),
      rulesTbody
    );

    const initialRules = Array.isArray(settings && settings.rules) ? settings.rules : [];
    for (const rule of initialRules) addRuleRow(rule, false);
    refreshRulesEmpty();

    const rulesSection = el(
      "section",
      { class: "form-section", "aria-labelledby": "set-rules-title" },
      el(
        "div",
        { class: "section-head" },
        el("h3", { id: "set-rules-title", text: "Custom WAF rules" }),
        addRuleBtn
      ),
      el("div", { class: "table-wrap" }, rulesTable)
    );
    body.appendChild(rulesSection);

    const errorNode = el("p", { class: "field-error", role: "alert", hidden: true });
    const successNode = el("div", { class: "alert alert-ok", role: "status", hidden: true });
    const saveBtn = el("button", { type: "submit", class: "btn btn-primary", text: "Save settings" });
    const revertBtn = el("button", { type: "button", class: "btn", text: "Revert changes", onclick: () => navigate("settings") });
    body.appendChild(errorNode);
    body.appendChild(successNode);
    body.appendChild(el("div", { class: "form-actions" }, revertBtn, saveBtn));

    function hideFeedback() {
      if (!successNode.hidden) {
        successNode.hidden = true;
        successNode.textContent = "";
      }
    }

    form.addEventListener("input", () => {
      hideFeedback();
    });

    function collectRules() {
      const rules = [];
      const rows = rulesTbody.querySelectorAll("tr.rule-row");
      rows.forEach((row, index) => {
        const id = (row.querySelector('[data-field="id"]').value || "").trim();
        const category = (row.querySelector('[data-field="category"]').value || "").trim();
        const kind = row.querySelector('[data-field="kind"]').value === "regex" ? "regex" : "literal";
        const pattern = row.querySelector('[data-field="pattern"]').value || "";
        const scoreRaw = (row.querySelector('[data-field="score"]').value || "").trim();
        const score = Number(scoreRaw);
        if (!Number.isInteger(score) || score < 1) {
          throw new Error(`Rule row ${index + 1}: score must be a positive integer.`);
        }
        if (pattern === "") {
          throw new Error(`Rule row ${index + 1}: pattern must not be empty.`);
        }
        rules.push({ id: id, category: category, kind: kind, pattern: pattern, score: score });
      });
      return rules;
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
        setFieldError(errorNode, "Anomaly threshold must be a positive integer.");
        thresholdInput.focus();
        return;
      }
      let rules;
      try {
        rules = collectRules();
      } catch (err) {
        setFieldError(errorNode, err.message);
        return;
      }
      const blacklist = blacklistInput.value
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);
      const payload = {
        rate_limit: { requests_per_second: rps, burst_size: burst },
        blacklist_ips: blacklist,
        threshold: threshold,
        rules: rules,
      };

      setPending(saveBtn, true, "Saving…", "Save settings");
      try {
        await api("/api/settings", { method: "PUT", body: payload });
        successNode.textContent = "Settings saved and applied live.";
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

  async function renderSettings(mount, seq) {
    mount.appendChild(
      pageHeader("Policy", "Settings", "WAF rule engine, rate limiting and IP blacklist. Changes apply live.")
    );
    const body = el("div", { class: "view-body" });
    mount.appendChild(body);
    body.appendChild(loadingBlock("Loading settings…"));

    let settings;
    try {
      settings = await api("/api/settings");
    } catch (err) {
      if (seq !== state.renderSeq || err.status === 401) return;
      clear(body);
      body.appendChild(errorBlock(err.message || "Failed to load settings.", () => navigate("settings")));
      return;
    }
    if (seq !== state.renderSeq) return;
    state.settings = settings;
    clear(body);
    body.appendChild(buildSettingsForm(settings));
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
      showBootError(err && err.message ? err.message : "Could not reach the admin API.");
      return;
    }

    if (setupStatus && setupStatus.needs_setup) {
      showAuth("setup");
      return;
    }
    if (session && session.authenticated) {
      adoptSession(session);
      showShell();
      navigate("dashboard");
      return;
    }
    showAuth("login");
  }

  function init() {
    bindAuthForms();
    bindLogout();
    bindNav();

    const bootRetry = document.getElementById("boot-retry");
    if (bootRetry) {
      bootRetry.addEventListener("click", () => {
        boot().catch((err) => showBootError(err && err.message ? err.message : "Retry failed."));
      });
    }

    window.addEventListener("unhandledrejection", (event) => {
      const reason = event.reason;
      const message = reason && reason.message ? reason.message : "Unexpected error.";
      toast(`Unexpected error: ${message}`, "error");
      event.preventDefault();
    });

    boot().catch((err) => {
      showBootError(err && err.message ? err.message : "Unexpected startup error.");
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
