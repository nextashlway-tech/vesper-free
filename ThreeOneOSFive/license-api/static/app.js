(() => {
  "use strict";

  const TOKEN_KEY = "vesper_admin_token";
  const VIEW_META = {
    dashboard: { title: "Overview", eyebrow: "VESPER CLOUD" },
    packages: { title: "Packages", eyebrow: "CONTROL" },
    licenses: { title: "Licenses", eyebrow: "CONTROL" },
    keys: { title: "Signing Keys", eyebrow: "SECURITY" },
    sdk: { title: "SDK", eyebrow: "DEVELOPERS" },
    audit: { title: "Audit Log", eyebrow: "SECURITY" },
  };

  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || "",
    view: "dashboard",
    packages: [],
    licenses: [],
    overview: null,
    keys: [],
    sdkFiles: [],
    audit: [],
    selected: new Set(),
    filters: { package: "", status: "", search: "" },
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));

  // ------------------------------------------------------------------ utils

  function toast(message, type = "") {
    const node = document.createElement("div");
    node.className = `toast ${type}`.trim();
    node.textContent = message;
    $("#toasts").appendChild(node);
    setTimeout(() => {
      node.style.opacity = "0";
      node.style.transform = "translateX(14px)";
      node.style.transition = "all 0.2s ease";
      setTimeout(() => node.remove(), 220);
    }, 3200);
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        document.execCommand("copy");
        area.remove();
      }
      toast("Copied to clipboard", "ok");
    } catch (_) {
      toast("Copy failed", "error");
    }
  }

  function downloadKeysTxt(keys, filename = "vesper-keys.txt") {
    const blob = new Blob([`# VESPER license keys\n${keys.join("\n")}\n`], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  async function exportLicensesTxt() {
    try {
      const params = new URLSearchParams();
      const { package: packageName, status, search } = state.filters;
      if (packageName) params.set("package", packageName);
      if (status) params.set("status", status);
      if (search.trim()) params.set("q", search.trim());
      const query = params.toString();
      const response = await fetch(`/api/admin/licenses/export${query ? `?${query}` : ""}`, {
        headers: { "X-Admin-Token": state.token },
      });
      if (response.status === 401) {
        logout();
        return;
      }
      if (!response.ok) {
        let message = "Export failed";
        try {
          message = (await response.json()).message || message;
        } catch (_) {}
        throw new Error(message);
      }
      const blob = await response.blob();
      const disposition = response.headers.get("Content-Disposition") || "";
      const match = /filename="?([^";]+)"?/i.exec(disposition);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = match ? match[1] : "vesper-keys.txt";
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast("TXT exported", "ok");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function fmtDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return `${date.toLocaleDateString()} ${date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
  }

  function toLocalInputValue(iso) {
    if (!iso) return "";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "";
    const pad = (n) => String(n).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function statusBadge(status) {
    switch (status) {
      case "active": return "ok";
      case "expired": return "warn";
      case "banned":
      case "revoked": return "danger";
      default: return "muted";
    }
  }

  function auditBadge(action) {
    const value = String(action || "");
    if (value.includes("denied") || value.includes("delete")) return "danger";
    if (value.endsWith("_ok") || value.includes("created")) return "ok";
    if (value.includes("reset") || value.includes("updated") || value.includes("rotate")) return "warn";
    return "violet";
  }

  // -------------------------------------------------------------------- api

  async function api(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (state.token) headers["X-Admin-Token"] = state.token;
    const init = { method: options.method || "GET", headers };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }
    const response = await fetch(path, init);
    let data = null;
    try { data = await response.json(); } catch (_) { /* empty */ }
    if (response.status === 401) {
      logout("Session expired. Enter your admin token again.");
      throw new Error("Unauthorized");
    }
    if (!response.ok) {
      throw new Error((data && data.message) || `Request failed (${response.status})`);
    }
    return data;
  }

  // ------------------------------------------------------------ auth/views

  function showLogin(message = "") {
    $("#app-shell").hidden = true;
    $("#login-screen").hidden = false;
    const error = $("#login-error");
    if (message) {
      error.textContent = message;
      error.hidden = false;
    } else {
      error.hidden = true;
    }
    $("#admin-token").value = "";
    setTimeout(() => $("#admin-token").focus(), 60);
  }

  function showShell() {
    $("#login-screen").hidden = true;
    $("#app-shell").hidden = false;
  }

  function logout(message = "") {
    state.token = "";
    sessionStorage.removeItem(TOKEN_KEY);
    closeModal();
    showLogin(message);
  }

  async function navigate(view) {
    if (!VIEW_META[view]) view = "dashboard";
    state.view = view;
    const meta = VIEW_META[view];
    $("#view-title").textContent = meta.title;
    $("#view-eyebrow").textContent = meta.eyebrow;
    $$(".nav-item").forEach((btn) => btn.classList.toggle("active", btn.dataset.view === view));
    $$(".view").forEach((section) => section.classList.toggle("active", section.id === `view-${view}`));
    await loadView(view);
  }

  async function loadView(view) {
    if (view === "dashboard") await loadDashboard();
    else if (view === "packages") await loadPackages();
    else if (view === "licenses") await loadLicenses();
    else if (view === "keys") await loadKeys();
    else if (view === "sdk") await loadSdk();
    else if (view === "audit") await loadAudit();
  }

  async function ensurePackages(force = false) {
    if (!force && state.packages.length) return state.packages;
    const data = await api("/api/admin/packages");
    state.packages = data.packages || [];
    return state.packages;
  }

  // ---------------------------------------------------------------- modals

  function openModal(title, html, { wide = false } = {}) {
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = html;
    $(".modal").classList.toggle("modal-wide", wide);
    $("#modal-root").hidden = false;
  }

  function closeModal() {
    $("#modal-root").hidden = true;
    $("#modal-body").innerHTML = "";
  }

  function openConfirm(title, messageHtml, confirmLabel, action, { danger = true } = {}) {
    openModal(title, `
      <div class="notice">${messageHtml}</div>
      <div class="modal-actions">
        <button class="btn ghost" data-close-modal>Cancel</button>
        <button class="btn ${danger ? "danger" : "primary"}" id="confirm-action-btn">${esc(confirmLabel)}</button>
      </div>`);
    const button = $("#confirm-action-btn");
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await action();
        closeModal();
      } catch (err) {
        toast(err.message, "error");
        button.disabled = false;
      }
    });
  }

  // -------------------------------------------------------------- dashboard

  async function loadDashboard() {
    const data = await api("/api/admin/overview");
    state.overview = data;
    renderDashboard(data);
  }

  function renderAuditMini(rows) {
    if (!rows.length) return '<div class="empty">No activity yet.</div>';
    return `<div class="table-wrap"><table>
      <thead><tr><th>Time</th><th>Action</th><th>License</th><th>Detail</th></tr></thead>
      <tbody>${rows.map((row) => `<tr>
        <td class="mono">${esc(fmtDate(row.at))}</td>
        <td><span class="badge ${auditBadge(row.action)}">${esc(row.action)}</span></td>
        <td class="mono">${esc(row.license_key || "—")}</td>
        <td class="muted">${esc(row.detail || "—")}</td>
      </tr>`).join("")}</tbody>
    </table></div>`;
  }

  function renderKeysMini(keys) {
    if (!keys.length) return '<div class="empty">No signing keys yet.</div>';
    return `<div class="key-list">${keys.map((key) => `
      <div class="key-item">
        <div>
          <div class="kv-label">${esc(key.key_id)} ${key.active ? '<span class="badge ok">signing</span>' : '<span class="badge muted">retired</span>'}</div>
          <div class="mono" style="margin-top:5px;word-break:break-all;color:#e7ddff">${esc(key.public_key)}</div>
        </div>
        <button class="btn ghost small" data-copy="${esc(key.public_key)}">Copy</button>
      </div>`).join("")}</div>`;
  }

  function renderDashboard(data) {
    const packages = data.packages || { total: 0, active: 0 };
    const licenses = data.licenses || { total: 0, active: 0, expired: 0, banned: 0, revoked: 0 };
    const devices = data.devices || { total: 0 };
    $("#dashboard-content").innerHTML = `
      <div class="stat-grid">
        <div class="stat-card violet"><div class="stat-label">Packages</div><div class="stat-value">${packages.total}</div><div class="stat-foot"><strong>${packages.active}</strong> active</div></div>
        <div class="stat-card cyan"><div class="stat-label">Licenses</div><div class="stat-value">${licenses.total}</div><div class="stat-foot"><strong>${licenses.active}</strong> active</div></div>
        <div class="stat-card green"><div class="stat-label">Devices</div><div class="stat-value">${devices.total}</div><div class="stat-foot">Bound to licenses</div></div>
        <div class="stat-card amber"><div class="stat-label">Expired</div><div class="stat-value">${licenses.expired}</div><div class="stat-foot">Past expiry date</div></div>
        <div class="stat-card pink"><div class="stat-label">Blocked</div><div class="stat-value">${licenses.banned + licenses.revoked}</div><div class="stat-foot"><strong>${licenses.banned}</strong> banned · <strong>${licenses.revoked}</strong> revoked</div></div>
      </div>
      <div class="panel-grid">
        <div class="card">
          <div class="card-head"><div><h3>Recent activity</h3><div class="card-sub">Latest license and admin events</div></div></div>
          ${renderAuditMini(data.recent_audit || [])}
        </div>
        <div class="card">
          <div class="card-head"><div><h3>Signing keys</h3><div class="card-sub">Ed25519 response trust anchors</div></div></div>
          ${renderKeysMini(data.signing_keys || [])}
          <button class="btn ghost wide" data-goto="licenses">Manage licenses</button>
        </div>
      </div>`;
    $$("[data-goto]", $("#dashboard-content")).forEach((btn) => {
      btn.addEventListener("click", () => navigate(btn.dataset.goto).catch((err) => toast(err.message, "error")));
    });
  }

  // --------------------------------------------------------------- packages

  async function loadPackages() {
    const data = await api("/api/admin/packages");
    state.packages = data.packages || [];
    renderPackages();
  }

  function showSecrets(title, pkg) {
    openModal(title, `
      <div class="notice">Copy these values now and keep them private. The build injects them into the app as <span class="mono">VESPER_PACKAGE_TOKEN</span> and <span class="mono">VESPER_HMAC_SECRET</span>.</div>
      <div class="secret-label">Package token</div>
      <div class="secret-box"><div class="secret-value">${esc(pkg.token)}</div><button class="btn ghost small" data-copy="${esc(pkg.token)}">Copy</button></div>
      <div class="secret-label">HMAC secret</div>
      <div class="secret-box"><div class="secret-value">${esc(pkg.hmac_secret)}</div><button class="btn ghost small" data-copy="${esc(pkg.hmac_secret)}">Copy</button></div>
      <div class="modal-actions"><button class="btn primary" data-close-modal>Done</button></div>`);
  }

  function openNewPackageModal() {
    openModal("New package", `
      <form id="new-package-form">
        <div class="form-field">
          <label for="pkg-name">Package name</label>
          <input id="pkg-name" name="name" placeholder="vesper" pattern="[A-Za-z0-9._-]{1,64}" required>
        </div>
        <div class="form-field">
          <label class="switch"><input type="checkbox" id="pkg-legacy" checked><span class="track"></span>Allow legacy sig_v2 responses (VesperDash bridge)</label>
        </div>
        <div class="modal-actions">
          <button type="button" class="btn ghost" data-close-modal>Cancel</button>
          <button type="submit" class="btn primary">Create package</button>
        </div>
      </form>`);
    $("#new-package-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = event.submitter || $("#new-package-form button[type=submit]");
      submit.disabled = true;
      try {
        const data = await api("/api/admin/packages", {
          method: "POST",
          body: { name: $("#pkg-name").value.trim(), legacy_v2_enabled: $("#pkg-legacy").checked },
        });
        showSecrets("Package created", data.package);
        await loadPackages();
      } catch (err) {
        toast(err.message, "error");
        submit.disabled = false;
      }
    });
  }

  function renderPackages() {
    const rows = state.packages;
    if (!rows.length) {
      $("#packages-table").innerHTML = '<div class="empty">No packages yet. Create your first package.</div>';
      return;
    }
    $("#packages-table").innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>ID</th><th>Package</th><th>Token</th><th>Legacy V2</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead>
      <tbody>${rows.map((pkg) => `<tr>
        <td class="mono">#${pkg.id}</td>
        <td><strong>${esc(pkg.name)}</strong></td>
        <td class="mono">${esc(pkg.token_preview)}</td>
        <td><span class="badge ${pkg.legacy_v2_enabled ? "warn" : "muted"}">${pkg.legacy_v2_enabled ? "enabled" : "off"}</span></td>
        <td><span class="badge ${pkg.active ? "ok" : "danger"}">${pkg.active ? "active" : "disabled"}</span></td>
        <td>${esc(fmtDate(pkg.created_at))}</td>
        <td><div class="row-actions">
          <button class="btn ghost small" data-action="toggle-package" data-id="${pkg.id}" data-active="${pkg.active ? "1" : "0"}">${pkg.active ? "Disable" : "Enable"}</button>
          <button class="btn ghost small" data-action="toggle-legacy" data-id="${pkg.id}" data-legacy="${pkg.legacy_v2_enabled ? "1" : "0"}">${pkg.legacy_v2_enabled ? "Disable legacy" : "Enable legacy"}</button>
          <button class="btn ghost small" data-action="rotate-secret" data-id="${pkg.id}" data-name="${esc(pkg.name)}">Rotate secret</button>
        </div></td>
      </tr>`).join("")}</tbody>
    </table></div>`;
    $$("#packages-table [data-action]").forEach((button) => {
      button.addEventListener("click", () => handlePackageAction(button).catch((err) => toast(err.message, "error")));
    });
  }

  async function handlePackageAction(button) {
    const action = button.dataset.action;
    if (action === "toggle-package") {
      await api(`/api/admin/packages/${button.dataset.id}`, {
        method: "PATCH", body: { active: button.dataset.active !== "1" },
      });
      toast("Package updated", "ok");
      await loadPackages();
    } else if (action === "toggle-legacy") {
      await api(`/api/admin/packages/${button.dataset.id}`, {
        method: "PATCH", body: { legacy_v2_enabled: button.dataset.legacy !== "1" },
      });
      toast("Package updated", "ok");
      await loadPackages();
    } else if (action === "rotate-secret") {
      openConfirm(
        "Rotate HMAC secret",
        `Rotate the HMAC secret for <strong>${esc(button.dataset.name)}</strong>? Old secrets stop working immediately. You must rebuild the app with the new secret.`,
        "Rotate",
        async () => {
          const data = await api(`/api/admin/packages/${button.dataset.id}/rotate-secret`, { method: "POST" });
          showSecrets("New package credentials", data.package);
          await loadPackages();
        },
      );
    }
  }

  // --------------------------------------------------------------- licenses

  async function loadLicenses() {
    const [packagesData, licensesData] = await Promise.all([
      api("/api/admin/packages"),
      api("/api/admin/licenses?limit=500"),
    ]);
    state.packages = packagesData.packages || [];
    state.licenses = licensesData.licenses || [];
    state.selected.clear();
    renderLicenseFilters();
    renderLicenses();
  }

  function renderLicenseFilters() {
    const select = $("#filter-package");
    const current = state.filters.package;
    select.innerHTML = '<option value="">All packages</option>' +
      state.packages.map((pkg) => `<option value="${esc(pkg.name)}">${esc(pkg.name)}</option>`).join("");
    select.value = state.packages.some((pkg) => pkg.name === current) ? current : "";
    state.filters.package = select.value;
    $("#filter-status").value = state.filters.status;
    $("#filter-search").value = state.filters.search;
  }

  function filteredLicenses() {
    const { package: packageName, status, search } = state.filters;
    const query = search.trim().toLowerCase();
    return state.licenses.filter((license) => {
      if (packageName && license.package !== packageName) return false;
      if (status && license.effective_status !== status) return false;
      if (query) {
        const haystack = [license.key, license.package, license.note, license.effective_status]
          .join(" ").toLowerCase();
        if (!haystack.includes(query)) return false;
      }
      return true;
    });
  }

  function updateLicenseSelectionUi() {
    const rows = filteredLicenses();
    const visibleKeys = rows.map((license) => license.key);
    const selectedVisible = visibleKeys.filter((key) => state.selected.has(key));
    const allSelected = visibleKeys.length > 0 && selectedVisible.length === visibleKeys.length;
    const selectAllBtn = $("#select-all-btn");
    const deleteBtn = $("#delete-selected-btn");
    const headerBox = $("#select-all-licenses");
    if (selectAllBtn) selectAllBtn.textContent = allSelected ? "Clear selection" : "Select all";
    if (deleteBtn) {
      deleteBtn.disabled = selectedVisible.length === 0;
      deleteBtn.textContent = selectedVisible.length ? `Delete selected (${selectedVisible.length})` : "Delete selected";
    }
    if (headerBox) {
      headerBox.checked = allSelected;
      headerBox.indeterminate = selectedVisible.length > 0 && !allSelected;
    }
    $$("#licenses-table .license-check").forEach((box) => {
      box.checked = state.selected.has(box.dataset.key);
    });
  }

  function renderLicenses() {
    const rows = filteredLicenses();
    if (!rows.length) {
      $("#licenses-table").innerHTML = '<div class="empty">No licenses match.</div>';
      updateLicenseSelectionUi();
      return;
    }
    const visibleKeys = rows.map((license) => license.key);
    const allSelected = visibleKeys.every((key) => state.selected.has(key));
    $("#licenses-table").innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th><input type="checkbox" id="select-all-licenses" aria-label="Select all keys" ${allSelected ? "checked" : ""}></th><th>License key</th><th>Package</th><th>Status</th><th>Devices</th><th>Inject</th><th>Expires</th><th>Note</th><th>Actions</th></tr></thead>
      <tbody>${rows.map((license) => `<tr>
        <td><input type="checkbox" class="license-check" data-key="${esc(license.key)}" aria-label="Select ${esc(license.key)}" ${state.selected.has(license.key) ? "checked" : ""}></td>
        <td><div class="link-code"><span class="mono">${esc(license.key)}</span><button class="btn ghost small" data-copy="${esc(license.key)}">Copy</button></div></td>
        <td>${esc(license.package || "—")}</td>
        <td><span class="badge ${statusBadge(license.effective_status)}">${esc(license.effective_status)}</span></td>
        <td>${license.device_count ?? 0} / ${license.device_limit}</td>
        <td><span class="badge ${license.allow_inject ? "ok" : "muted"}">${license.allow_inject ? "allowed" : "blocked"}</span></td>
        <td>${esc(license.expires_at ? fmtDate(license.expires_at) : "Lifetime")}</td>
        <td class="muted">${esc(license.note || "—")}</td>
        <td><div class="row-actions">
          <button class="btn ghost small" data-license-action="details" data-key="${esc(license.key)}">Details</button>
          <button class="btn ghost small" data-license-action="edit" data-key="${esc(license.key)}">Edit</button>
          <button class="btn ghost small" data-license-action="reset" data-key="${esc(license.key)}">Reset devices</button>
          <button class="btn danger small" data-license-action="delete" data-key="${esc(license.key)}">Delete</button>
        </div></td>
      </tr>`).join("")}</tbody>
    </table></div>`;
    $$("#licenses-table .license-check").forEach((box) => {
      box.addEventListener("change", () => {
        if (box.checked) state.selected.add(box.dataset.key);
        else state.selected.delete(box.dataset.key);
        updateLicenseSelectionUi();
      });
    });
    const headerBox = $("#select-all-licenses");
    if (headerBox) {
      headerBox.addEventListener("change", () => {
        if (headerBox.checked) visibleKeys.forEach((key) => state.selected.add(key));
        else visibleKeys.forEach((key) => state.selected.delete(key));
        updateLicenseSelectionUi();
      });
    }
    $$("#licenses-table [data-license-action]").forEach((button) => {
      button.addEventListener("click", () => {
        handleLicenseAction(button.dataset.licenseAction, button.dataset.key)
          .catch((err) => toast(err.message, "error"));
      });
    });
    updateLicenseSelectionUi();
  }

  function openNewLicenseModal() {
    return (async () => {
      await ensurePackages();
      if (!state.packages.length) {
        toast("Create a package first.", "error");
        return;
      }
      openModal("New licenses", `
        <form id="new-license-form">
          <div class="form-field">
            <label for="lic-package">Package</label>
            <select id="lic-package" required>
              ${state.packages.map((pkg) => `<option value="${esc(pkg.name)}" ${pkg.active ? "" : "disabled"}>${esc(pkg.name)}${pkg.active ? "" : " (disabled)"}</option>`).join("")}
            </select>
          </div>
          <div class="form-row">
            <div class="form-field"><label for="lic-count">Number of keys</label><input id="lic-count" type="number" min="1" max="100000" value="1"></div>
            <div class="form-field"><label for="lic-devices">Device limit</label><input id="lic-devices" type="number" min="1" max="1000" value="1"></div>
          </div>
          <div class="form-row">
            <div class="form-field"><label for="lic-duration">Duration in days <span class="form-hint">(empty = lifetime)</span></label><input id="lic-duration" type="number" min="1" max="36500" placeholder="e.g. 30"></div>
            <div class="form-field"><label for="lic-expires">Fixed expiry <span class="form-hint">(optional)</span></label><input id="lic-expires" type="datetime-local"></div>
          </div>
          <div class="form-field">
            <label class="switch"><input type="checkbox" id="lic-inject" checked><span class="track"></span>Allow inject</label>
          </div>
          <div class="form-field"><label for="lic-note">Note</label><input id="lic-note" maxlength="200" placeholder="Optional label, customer, platform..."></div>
          <div class="modal-actions">
            <button type="button" class="btn ghost" data-close-modal>Cancel</button>
            <button type="submit" class="btn primary">Create</button>
          </div>
        </form>`);
      $("#new-license-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        const submit = event.submitter || $("#new-license-form button[type=submit]");
        submit.disabled = true;
        const body = {
          package: $("#lic-package").value,
          count: Number($("#lic-count").value || 1),
          device_limit: Number($("#lic-devices").value || 1),
          allow_inject: $("#lic-inject").checked,
          note: $("#lic-note").value.trim(),
        };
        const duration = $("#lic-duration").value.trim();
        if (duration) body.duration_days = Number(duration);
        const expiry = $("#lic-expires").value;
        if (expiry) body.expires_at = Math.floor(new Date(expiry).getTime() / 1000);
        try {
          const data = await api("/api/admin/licenses", { method: "POST", body });
          showCreatedKeys(data.keys || []);
          await loadLicenses();
        } catch (err) {
          toast(err.message, "error");
          submit.disabled = false;
        }
      });
    })();
  }

  function showCreatedKeys(keys) {
    openModal("Licenses created", `
      <div class="notice ok">${keys.length} license${keys.length === 1 ? "" : "s"} created. Copy and send them to your customers.</div>
      <div class="key-list">${keys.map((key) => `
        <div class="key-item"><span class="mono">${esc(key)}</span><button class="btn ghost small" data-copy="${esc(key)}">Copy</button></div>
      `).join("")}</div>
      <div class="modal-actions">
        <button class="btn ghost" id="copy-all-keys">Copy all</button>
        <button class="btn ghost" id="download-created-keys">Download TXT</button>
        <button class="btn primary" data-close-modal>Done</button>
      </div>`);
    $("#copy-all-keys").addEventListener("click", () => copyText(keys.join("\n")));
    $("#download-created-keys").addEventListener("click", () => downloadKeysTxt(keys, "vesper-keys.txt"));
  }

  async function handleLicenseAction(action, key) {
    if (action === "details") {
      await openLicenseDetails(key);
    } else if (action === "edit") {
      await openLicenseEdit(key);
    } else if (action === "reset") {
      openConfirm(
        "Reset devices",
        `Remove all activated devices from <strong class="mono">${esc(key)}</strong>? Customers will need to activate again.`,
        "Reset devices",
        async () => {
          await api(`/api/admin/licenses/${encodeURIComponent(key)}/reset-devices`, { method: "POST", body: {} });
          toast("Devices reset", "ok");
          await loadLicenses();
        },
      );
    } else if (action === "delete") {
      openConfirm(
        "Delete license",
        `Delete <strong class="mono">${esc(key)}</strong> and all its devices? This cannot be undone.`,
        "Delete",
        async () => {
          await api(`/api/admin/licenses/${encodeURIComponent(key)}`, { method: "DELETE" });
          toast("License deleted", "ok");
          await loadLicenses();
        },
      );
    }
  }

  async function openLicenseDetails(key) {
    const data = await api(`/api/admin/licenses/${encodeURIComponent(key)}`);
    const license = data.license;
    const devices = license.devices || [];
    const devicesHtml = devices.length
      ? `<div class="table-wrap"><table>
          <thead><tr><th>Device</th><th>Name</th><th>Model</th><th>OS</th><th>Checks</th><th>Last seen</th><th></th></tr></thead>
          <tbody>${devices.map((device) => `<tr>
            <td class="mono">${esc(device.device_id)}</td>
            <td>${esc(device.device_name || "—")}</td>
            <td>${esc(device.model || "—")}</td>
            <td>${esc(device.os_info || "—")}</td>
            <td>${device.checks}</td>
            <td>${esc(fmtDate(device.last_seen))}</td>
            <td><button class="btn danger small" data-remove-device="${esc(device.device_id)}">Remove</button></td>
          </tr>`).join("")}</tbody>
        </table></div>`
      : '<div class="empty">No devices activated on this license.</div>';
    openModal(`License ${license.key}`, `
      <div class="kv-grid">
        <div><div class="kv-label">Package</div><div class="kv-value">${esc(license.package || "—")}</div></div>
        <div><div class="kv-label">Status</div><div class="kv-value"><span class="badge ${statusBadge(license.effective_status)}">${esc(license.effective_status)}</span></div></div>
        <div><div class="kv-label">Devices</div><div class="kv-value">${license.device_count} / ${license.device_limit}</div></div>
        <div><div class="kv-label">Allow inject</div><div class="kv-value">${license.allow_inject ? "Yes" : "No"}</div></div>
        <div><div class="kv-label">Created</div><div class="kv-value">${esc(fmtDate(license.created_at))}</div></div>
        <div><div class="kv-label">Expires</div><div class="kv-value">${license.expires_at ? esc(fmtDate(license.expires_at)) : "Lifetime"}</div></div>
        <div><div class="kv-label">Duration</div><div class="kv-value">${license.duration_days ? `${license.duration_days} days` : "—"}</div></div>
        <div><div class="kv-label">Note</div><div class="kv-value">${esc(license.note || "—")}</div></div>
      </div>
      <div class="section-title">Devices</div>
      ${devicesHtml}
      <div class="modal-actions"><button class="btn primary" data-close-modal>Close</button></div>`, { wide: true });
    $$("[data-remove-device]", $("#modal-body")).forEach((button) => {
      button.addEventListener("click", async () => {
        try {
          await api(`/api/admin/licenses/${encodeURIComponent(key)}/reset-devices`, {
            method: "POST", body: { device_id: button.dataset.removeDevice },
          });
          toast("Device removed", "ok");
          await loadLicenses();
          await openLicenseDetails(key);
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  }

  async function openLicenseEdit(key) {
    const data = await api(`/api/admin/licenses/${encodeURIComponent(key)}`);
    const license = data.license;
    openModal(`Edit ${license.key}`, `
      <form id="edit-license-form">
        <div class="form-row">
          <div class="form-field">
            <label for="edit-status">Status</label>
            <select id="edit-status">
              ${["active", "banned", "revoked"].map((status) => `<option value="${status}" ${license.status === status ? "selected" : ""}>${status}</option>`).join("")}
            </select>
          </div>
          <div class="form-field"><label for="edit-device-limit">Device limit</label><input id="edit-device-limit" type="number" min="1" max="1000" value="${license.device_limit}"></div>
        </div>
        <div class="form-row">
          <div class="form-field"><label for="edit-expires">Expires at <span class="form-hint">(empty = no expiry)</span></label><input id="edit-expires" type="datetime-local" value="${esc(toLocalInputValue(license.expires_at))}"></div>
          <div class="form-field"><label for="edit-duration">Duration days <span class="form-hint">(empty = lifetime)</span></label><input id="edit-duration" type="number" min="1" max="36500" value="${license.duration_days ?? ""}"></div>
        </div>
        <div class="form-field">
          <label class="switch"><input type="checkbox" id="edit-inject" ${license.allow_inject ? "checked" : ""}><span class="track"></span>Allow inject</label>
        </div>
        <div class="form-field"><label for="edit-note">Note</label><input id="edit-note" maxlength="200" value="${esc(license.note || "")}"></div>
        <div class="modal-actions">
          <button type="button" class="btn ghost" data-close-modal>Cancel</button>
          <button type="submit" class="btn primary">Save changes</button>
        </div>
      </form>`);
    $("#edit-license-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = event.submitter || $("#edit-license-form button[type=submit]");
      submit.disabled = true;
      const expiry = $("#edit-expires").value;
      const duration = $("#edit-duration").value.trim();
      const body = {
        status: $("#edit-status").value,
        device_limit: Number($("#edit-device-limit").value || 1),
        allow_inject: $("#edit-inject").checked,
        note: $("#edit-note").value.trim(),
        expires_at: expiry ? Math.floor(new Date(expiry).getTime() / 1000) : null,
        duration_days: duration ? Number(duration) : null,
      };
      try {
        await api(`/api/admin/licenses/${encodeURIComponent(key)}`, { method: "PATCH", body });
        toast("License updated", "ok");
        closeModal();
        await loadLicenses();
      } catch (err) {
        toast(err.message, "error");
        submit.disabled = false;
      }
    });
  }

  // -------------------------------------------------------------------- sdk

  async function loadSdk() {
    const data = await api("/api/admin/sdk/files");
    state.sdkFiles = data.files || [];
    renderSdk();
  }

  function fmtBytes(bytes) {
    const value = Number(bytes) || 0;
    if (value < 1024) return `${value} B`;
    if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
    return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  }

  function renderSdk() {
    if (!state.sdkFiles.length) {
      $("#sdk-table").innerHTML = '<div class="empty">SDK files were not found on the server. Copy the sdk/ folder into the API folder or set LICENSE_API_SDK_DIR.</div>';
      return;
    }
    $("#sdk-table").innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>File</th><th>Size</th><th>Updated</th><th>Actions</th></tr></thead>
      <tbody>${state.sdkFiles.map((file) => `<tr>
        <td><strong class="mono">${esc(file.name)}</strong></td>
        <td>${esc(fmtBytes(file.size))}</td>
        <td>${esc(fmtDate(file.updated_at))}</td>
        <td><div class="row-actions"><button class="btn ghost small" data-sdk-download="${esc(file.name)}">Download</button></div></td>
      </tr>`).join("")}</tbody>
    </table></div>`;
    $$("#sdk-table [data-sdk-download]").forEach((button) => {
      button.addEventListener("click", () => {
        downloadSdkFile(button.dataset.sdkDownload).catch((err) => toast(err.message, "error"));
      });
    });
  }

  async function downloadSdkFile(name) {
    const response = await fetch(`/api/admin/sdk/files/${encodeURIComponent(name)}`, {
      headers: { "X-Admin-Token": state.token },
    });
    if (response.status === 401) {
      logout();
      return;
    }
    if (!response.ok) {
      let message = "Download failed";
      try { message = (await response.json()).message || message; } catch (_) { /* empty */ }
      throw new Error(message);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast(`${name} downloaded`, "ok");
  }

  // ------------------------------------------------------------- keys/audit

  async function loadKeys() {
    const data = await api("/api/admin/signing-keys");
    state.keys = data.keys || [];
    renderKeys();
  }

  function renderKeys() {
    if (!state.keys.length) {
      $("#keys-table").innerHTML = '<div class="empty">No signing keys yet.</div>';
      return;
    }
    $("#keys-table").innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Key ID</th><th>Public key</th><th>Status</th><th>Created</th></tr></thead>
      <tbody>${state.keys.map((key) => `<tr>
        <td><strong class="mono">${esc(key.key_id)}</strong></td>
        <td><div class="link-code"><span class="mono">${esc(key.public_key)}</span><button class="btn ghost small" data-copy="${esc(key.public_key)}">Copy</button></div></td>
        <td><span class="badge ${key.active ? "ok" : "muted"}">${key.active ? "signing" : "retired"}</span></td>
        <td>${esc(fmtDate(key.created_at))}</td>
      </tr>`).join("")}</tbody>
    </table></div>`;
  }

  function openNewKeyModal() {
    openModal("Generate signing key", `
      <form id="new-key-form">
        <div class="form-field">
          <label for="key-id">Key ID <span class="form-hint">(optional, e.g. rs2)</span></label>
          <input id="key-id" pattern="[A-Za-z0-9_-]{1,32}" placeholder="rs2">
        </div>
        <div class="notice">The new key signs all new responses. Copy its public key into the app and rebuild before rotating again.</div>
        <div class="modal-actions">
          <button type="button" class="btn ghost" data-close-modal>Cancel</button>
          <button type="submit" class="btn primary">Generate</button>
        </div>
      </form>`);
    $("#new-key-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const keyId = $("#key-id").value.trim();
      try {
        const data = await api("/api/admin/signing-keys", {
          method: "POST", body: keyId ? { key_id: keyId } : {},
        });
        openModal("Signing key generated", `
          <div class="notice ok">Pin this public key in <span class="mono">VesperSDKConfig.responsePublicKeys</span> under <span class="mono">${esc(data.key_id)}</span>, then rebuild the app.</div>
          <div class="secret-label">Public key</div>
          <div class="secret-box"><div class="secret-value">${esc(data.public_key)}</div><button class="btn ghost small" data-copy="${esc(data.public_key)}">Copy</button></div>
          <div class="modal-actions"><button class="btn primary" data-close-modal>Done</button></div>`);
        await loadKeys();
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }

  async function loadAudit() {
    const data = await api("/api/admin/audit?limit=200");
    state.audit = data.audit || [];
    renderAudit();
  }

  function renderAudit() {
    if (!state.audit.length) {
      $("#audit-table").innerHTML = '<div class="empty">No audit events yet.</div>';
      return;
    }
    $("#audit-table").innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Time</th><th>Action</th><th>Package</th><th>License</th><th>Device</th><th>IP</th><th>Detail</th></tr></thead>
      <tbody>${state.audit.map((row) => `<tr>
        <td class="mono">${esc(fmtDate(row.at))}</td>
        <td><span class="badge ${auditBadge(row.action)}">${esc(row.action)}</span></td>
        <td>${esc(row.package || "—")}</td>
        <td class="mono">${esc(row.license_key || "—")}</td>
        <td class="mono">${esc(row.device_id || "—")}</td>
        <td class="mono">${esc(row.ip || "—")}</td>
        <td class="muted">${esc(row.detail || "—")}</td>
      </tr>`).join("")}</tbody>
    </table></div>`;
  }

  // ----------------------------------------------------------------- events

  function bindEvents() {
    $("#login-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const token = $("#admin-token").value.trim();
      const errorEl = $("#login-error");
      errorEl.hidden = true;
      if (!token) return;
      const button = event.submitter || $('#login-form button[type="submit"]');
      button.disabled = true;
      try {
        state.token = token;
        await api("/api/admin/overview");
        sessionStorage.setItem(TOKEN_KEY, token);
        showShell();
        await navigate("dashboard");
      } catch (err) {
        state.token = "";
        sessionStorage.removeItem(TOKEN_KEY);
        errorEl.textContent = err.message || "Could not sign in.";
        errorEl.hidden = false;
      } finally {
        button.disabled = false;
      }
    });

    $$(".nav-item").forEach((button) => {
      button.addEventListener("click", () => {
        navigate(button.dataset.view).catch((err) => toast(err.message, "error"));
      });
    });

    $("#logout-btn").addEventListener("click", () => logout());
    $("#refresh-btn").addEventListener("click", () => {
      loadView(state.view).catch((err) => toast(err.message, "error"));
    });
    $("#quick-license-btn").addEventListener("click", () => {
      openNewLicenseModal().catch((err) => toast(err.message, "error"));
    });
    $("#new-license-btn").addEventListener("click", () => {
      openNewLicenseModal().catch((err) => toast(err.message, "error"));
    });
    $("#export-licenses-btn").addEventListener("click", () => {
      exportLicensesTxt().catch((err) => toast(err.message, "error"));
    });
    $("#select-all-btn").addEventListener("click", () => {
      const rows = filteredLicenses();
      const allSelected = rows.length > 0 && rows.every((license) => state.selected.has(license.key));
      rows.forEach((license) => {
        if (allSelected) state.selected.delete(license.key);
        else state.selected.add(license.key);
      });
      updateLicenseSelectionUi();
    });
    $("#delete-selected-btn").addEventListener("click", () => {
      const keys = filteredLicenses()
        .filter((license) => state.selected.has(license.key))
        .map((license) => license.key);
      if (!keys.length) return;
      openConfirm(
        "Delete selected keys",
        `Delete <strong>${keys.length}</strong> selected license${keys.length === 1 ? "" : "s"} and their devices? This cannot be undone.`,
        "Delete selected",
        async () => {
          const data = await api("/api/admin/licenses/bulk-delete", { method: "POST", body: { keys } });
          toast(`${data.deleted} license${data.deleted === 1 ? "" : "s"} deleted`, "ok");
          await loadLicenses();
        },
      );
    });
    $("#delete-expired-btn").addEventListener("click", async () => {
      try {
        const overview = await api("/api/admin/overview");
        const count = (overview.licenses && overview.licenses.expired) || 0;
        if (!count) {
          toast("No expired licenses to delete.", "");
          return;
        }
        openConfirm(
          "Delete expired keys",
          `Delete all <strong>${count}</strong> expired license${count === 1 ? "" : "s"} and their devices? This cannot be undone.`,
          "Delete expired",
          async () => {
            const data = await api("/api/admin/licenses/delete-expired", { method: "POST", body: {} });
            toast(`${data.deleted} expired license${data.deleted === 1 ? "" : "s"} deleted`, "ok");
            await loadLicenses();
          },
        );
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("#new-package-btn").addEventListener("click", openNewPackageModal);
    $("#new-key-btn").addEventListener("click", openNewKeyModal);
    $("#refresh-sdk-btn").addEventListener("click", () => {
      loadSdk().catch((err) => toast(err.message, "error"));
    });
    $("#refresh-audit-btn").addEventListener("click", () => {
      loadAudit().catch((err) => toast(err.message, "error"));
    });
    $("#filter-package").addEventListener("change", (event) => {
      state.filters.package = event.target.value;
      state.selected.clear();
      renderLicenses();
    });
    $("#filter-status").addEventListener("change", (event) => {
      state.filters.status = event.target.value;
      state.selected.clear();
      renderLicenses();
    });
    $("#filter-search").addEventListener("input", (event) => {
      state.filters.search = event.target.value;
      state.selected.clear();
      renderLicenses();
    });

    $("#modal-root").addEventListener("click", (event) => {
      if (event.target.closest("[data-close-modal]")) closeModal();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !$("#modal-root").hidden) closeModal();
    });
    document.addEventListener("click", (event) => {
      const copyBtn = event.target.closest("[data-copy]");
      if (copyBtn) copyText(copyBtn.dataset.copy || "");
    });
  }

  async function boot() {
    bindEvents();
    if (state.token) {
      showShell();
      try {
        await navigate("dashboard");
        return;
      } catch (_) {
        return;
      }
    }
    showLogin();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
