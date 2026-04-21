// Phase 5 — single source of truth for the *visible* role label. The
// stored role string ("admin", "super_admin", …) stays unchanged, but
// every UI surface should call `roleLabel(role)` so a per-tenant admin
// never reads as a platform operator. Keep in sync with `ROLE_LABELS`
// in sitewatch/server.py.
const ROLE_LABELS = {
  super_admin: "Platform Owner",
  admin: "Company Admin",
  analyst: "Analyst",
  developer: "Developer",
  viewer: "Viewer",
  client_viewer: "Client Viewer",
};
function roleLabel(role) {
  const key = String(role || "").toLowerCase();
  if (ROLE_LABELS[key]) return ROLE_LABELS[key];
  if (!key) return "User";
  return key.charAt(0).toUpperCase() + key.slice(1);
}
function isPlatformOwner() {
  return !!(state.currentUser && String(state.currentUser.role || "") === "super_admin");
}
function workspaceContextLabel() {
  return isPlatformOwner() ? "Platform Console" : "Client Workspace";
}

const state = {
  config: null,
  assets: [],
  assetDetail: null,
  findings: [],
  scans: [],
  scanners: [],
  scanDetail: null,
  authProfiles: [],
  selectedAssetId: null,
  selectedScanId: null,
  testTarget: null,
  loading: false,
  assetFilter: { q: "", verification: "" },
  scanFilter: { status: "", scanner: "", actionable: false, assetId: null },
  _filtersBound: false,
  currentUser: null,
  teamUsers: [],
};

const PAGE_SECTIONS = [
  "section-register", "section-zap", "section-assets", "section-auth",
  "section-findings", "section-tasks", "section-detail", "section-schedules", "section-alerts",
  "section-integrations", "section-team", "section-platform", "section-scan-access", "section-clients", "section-jobs", "section-protection",
  "section-trust",
];
const DASHBOARD_NODES = [
  "section-welcome", "summary-cards", "live-queue", "attention-panel",
  "activity-timeline", "attack-surface-card", "protection-tile", "first-scan-discovery",
  "workspace-summary", "first-run-card", "system-status", "next-action-panel",
  "security-summary-statement", "remediation-summary-bar", "remediation-widget",
  "first-run-dashboard", "onboarding-strip", "first-run-path",
  "demo-banner",
];
let _currentView = "section-welcome";

// Phase 13 — for super_admin, the Dashboard and Scans tabs in the
// main workspace nav must always land in the Admin Console (the
// `#/dashboard` and `#/scans` hash routes), never on the legacy
// `section-welcome` / `section-findings` cards. Intercept at the
// single navigateTo() chokepoint so every entry path is covered.
const _SUPER_ADMIN_ROUTE_REDIRECT = {
  "section-welcome": "#/dashboard",
  "section-findings": "#/scans",
};
function navigateTo(sectionId) {
  if (!sectionId) return;
  try {
    const u = (typeof state !== "undefined" && state && state.currentUser) || null;
    if (u && String(u.role || "") === "super_admin"
        && _SUPER_ADMIN_ROUTE_REDIRECT[sectionId]) {
      const target = _SUPER_ADMIN_ROUTE_REDIRECT[sectionId];
      if (window.location.hash !== target) window.location.hash = target;
      return;
    }
  } catch (_) { /* fall through to legacy nav */ }
  const isDashboard = sectionId === "section-welcome";
  PAGE_SECTIONS.forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.hidden = (id !== sectionId);
  });
  DASHBOARD_NODES.forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.hidden = !isDashboard;
  });
  document.querySelectorAll("[data-nav-target]").forEach((tab) => {
    tab.classList.toggle("is-active", tab.dataset.navTarget === sectionId);
  });
  _currentView = sectionId;
  if (sectionId === "section-protection") {
    loadProtectionSection();
  }
  if (sectionId === "section-trust") {
    loadTrustSection();
  }
  if (sectionId === "section-scan-access") {
    loadScanAccessSection();
  }
  if (sectionId === "section-platform") {
    loadPlatformSection();
  }
  const target = document.getElementById(sectionId);
  if (target && !isDashboard) {
    target.scrollIntoView({ behavior: "smooth", block: "start" });
  } else {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
}

function isDemoAsset(a) {
  if (!a) return false;
  const name = String(a.name || "");
  return name.startsWith("Demo · ") ||
    String(a.host || "") === "example.com" ||
    String(a.base_url || "") === "https://example.com";
}
function isDemoScan(s) {
  if (!s) return false;
  const a = (state.assets || []).find((x) => Number(x.id) === Number(s.asset_id));
  return isDemoAsset(a) || String(s.target || "").includes("example.com");
}
function demoBadgeHtml() {
  return `<span class="demo-badge" title="Sample data — not a real asset">DEMO</span>`;
}

function renderDemoBanner() {
  // Demo seeding has been retired — every scan in production must be a
  // real customer scan. The banner is suppressed; legacy demo rows are
  // wiped on server boot via Database.delete_demo_workspace().
  const el = document.getElementById("demo-banner");
  if (el) { el.style.display = "none"; el.innerHTML = ""; }
}

function applyAssetFilter(assets) {
  const { q, verification } = state.assetFilter;
  let result = assets;
  if (q) {
    const lower = q.toLowerCase();
    result = result.filter((a) =>
      a.name.toLowerCase().includes(lower) ||
      (a.host || "").toLowerCase().includes(lower) ||
      (a.asset_type || "").toLowerCase().includes(lower) ||
      (a.environment || "").toLowerCase().includes(lower)
    );
  }
  if (verification) {
    result = result.filter((a) => a.verification_status === verification);
  }
  return result;
}

function applyScanFilter(scans) {
  const { status, scanner, actionable, assetId } = state.scanFilter;
  let result = scans;
  if (status) result = result.filter((s) => s.status === status);
  if (scanner) result = result.filter((s) => s.scanner === scanner);
  if (actionable) result = result.filter((s) => (s.finding_count || 0) > 0 && s.status === "completed");
  if (assetId) result = result.filter((s) => Number(s.asset_id) === Number(assetId));
  return result;
}

function populateScanFilterScanners() {
  const select = document.getElementById("scan-filter-scanner");
  if (!select) return;
  const current = select.value;
  const unique = [...new Set(state.scans.map((s) => s.scanner).filter(Boolean))].sort();
  select.innerHTML = `<option value="">All scanners</option>${unique.map((s) => `<option value="${s}" ${s === current ? "selected" : ""}>${escapeHtml(s)}</option>`).join("")}`;
}

let _filtersBound = false;
function bindFilterBars() {
  if (_filtersBound) return;
  _filtersBound = true;

  const assetQ = document.getElementById("asset-filter-q");
  const assetVer = document.getElementById("asset-filter-verification");
  const assetClear = document.getElementById("asset-filter-clear");
  if (assetQ) {
    const applyAsset = () => {
      state.assetFilter.q = assetQ.value.trim();
      state.assetFilter.verification = assetVer?.value || "";
      renderAssets();
    };
    assetQ.addEventListener("input", applyAsset);
    assetVer?.addEventListener("change", applyAsset);
    assetClear?.addEventListener("click", () => {
      assetQ.value = "";
      if (assetVer) assetVer.value = "";
      state.assetFilter = { q: "", verification: "" };
      renderAssets();
    });
  }

  const scanStatus = document.getElementById("scan-filter-status");
  const scanScanner = document.getElementById("scan-filter-scanner");
  const scanActionable = document.getElementById("scan-filter-actionable");
  const scanClear = document.getElementById("scan-filter-clear");
  if (scanStatus) {
    const applyScan = () => {
      state.scanFilter.status = scanStatus.value;
      state.scanFilter.scanner = scanScanner?.value || "";
      state.scanFilter.actionable = scanActionable?.checked || false;
      renderScans();
    };
    scanStatus.addEventListener("change", applyScan);
    scanScanner?.addEventListener("change", applyScan);
    scanActionable?.addEventListener("change", applyScan);
    scanClear?.addEventListener("click", () => {
      if (scanStatus) scanStatus.value = "";
      if (scanScanner) scanScanner.value = "";
      if (scanActionable) scanActionable.checked = false;
      state.scanFilter = { status: "", scanner: "", actionable: false, assetId: null };
      updateScanFilterHint();
      renderScans();
    });
  }

  document.querySelectorAll(".card.metric[data-nav]").forEach((card) => {
    card.addEventListener("click", () => navigateTo(card.dataset.nav));
  });
}

function updateScanFilterHint() {
  const hint = document.getElementById("scan-filter-hint");
  if (!hint) return;
  if (state.scanFilter.assetId) {
    const asset = state.assets.find((a) => Number(a.id) === Number(state.scanFilter.assetId));
    const name = asset ? escapeHtml(asset.name) : `Asset #${state.scanFilter.assetId}`;
    hint.innerHTML = `Filtered to scans for <strong>${name}</strong> &nbsp;<button type="button" id="scan-asset-filter-clear" class="btn-sm secondary">Clear</button>`;
    document.getElementById("scan-asset-filter-clear")?.addEventListener("click", () => {
      state.scanFilter.assetId = null;
      renderScans();
    });
  } else {
    hint.textContent = "";
  }
}

const flashEl = document.getElementById("flash");
const assetForm = document.getElementById("asset-form");
const scanForm = document.getElementById("scan-form");
const zapForm = document.getElementById("zap-form");
const filterForm = document.getElementById("finding-filters");
const zapFileInput = document.getElementById("zap-file");
const zapJsonInput = document.getElementById("zap-json");

let _backgroundOps = 0;
function flash(message, isError = false) {
  // Narrow suppression: ONLY the specific connection-timeout message,
  // and ONLY while a background poll is in flight. User-initiated
  // errors (form validation, server 4xx/5xx with other messages, scan
  // failures, etc.) always surface normally. The next poll will
  // silently retry the timed-out background fetch.
  if (
    isError &&
    _backgroundOps > 0 &&
    /Request timed out/i.test(String(message || ""))
  ) {
    return;
  }
  flashEl.textContent = message;
  flashEl.classList.toggle("error", isError);
  window.clearTimeout(flashEl._timer);
  flashEl._timer = window.setTimeout(() => {
    flashEl.textContent = "";
    flashEl.classList.remove("error");
  }, 4000);
}

// ─── Scanner Access advisory modal ──────────────────────────────────────
// When the backend pre-flight detects a WAF/CDN blocking us, /api/scans
// returns a structured `scanner_access_required` error instead of running
// a doomed scan. We catch it here and show a calm, professional advisory
// with a one-click jump to the Scan Access setup panel and an opt-in
// "Continue anyway" path that re-submits with `acknowledge_waf_block`.
function isScannerAccessAdvisory(error) {
  return !!(error && error.structured
            && error.structured.code === "scanner_access_required");
}

function showScannerAccessAdvisory(error, retryFn) {
  const details = (error && error.structured && error.structured.details) || {};
  const evidence = details.evidence || {};
  const msg = (error && error.structured && error.structured.message)
    || "Your site appears to be protecting itself from automated scanners. Authorize ScanForgeX through your WAF, then try again.";
  const ev = [];
  if (evidence.status_code) ev.push("HTTP " + evidence.status_code);
  if (evidence.server) ev.push(evidence.server);
  if (evidence.cf_ray) ev.push("CF-RAY " + evidence.cf_ray);
  const evidenceLine = ev.length
    ? '<div class="scanner-access-modal__evidence">Detected: ' + escapeHtml(ev.join(" · ")) + '</div>'
    : "";
  // Tear down any prior advisory so re-submits don't stack.
  const existing = document.getElementById("scanner-access-advisory");
  if (existing) existing.remove();
  const wrap = document.createElement("div");
  wrap.id = "scanner-access-advisory";
  wrap.setAttribute("role", "dialog");
  wrap.setAttribute("aria-modal", "true");
  wrap.setAttribute("aria-labelledby", "scanner-access-advisory-title");
  wrap.style.cssText = "position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;background:rgba(15,23,42,0.55);padding:1rem";
  wrap.innerHTML =
    '<div class="card" style="max-width:560px;width:100%;padding:1.25rem 1.4rem;border-radius:10px;background:var(--bg);border:1px solid var(--border);box-shadow:0 12px 40px rgba(0,0,0,0.25)">' +
      '<h3 id="scanner-access-advisory-title" style="margin:0 0 0.5rem;font-size:1.05rem">Scanner access needed</h3>' +
      '<p style="margin:0 0 0.6rem;font-size:0.9rem;line-height:1.5">' + escapeHtml(msg) + '</p>' +
      evidenceLine +
      '<p style="margin:0.6rem 0 0;font-size:0.8rem;color:var(--muted);line-height:1.5">Add the <code>X-SiteWatch-Auth</code> header rule to your WAF — we have one-click instructions for Cloudflare, AWS WAF, Azure Front Door, Nginx, and HAProxy.</p>' +
      '<div style="display:flex;gap:0.5rem;flex-wrap:wrap;margin-top:1rem;justify-content:flex-end">' +
        '<button class="btn-sm" type="button" data-sa-cancel>Cancel</button>' +
        '<button class="btn-sm" type="button" data-sa-continue>Continue anyway</button>' +
        '<button class="btn-sm btn-primary" type="button" data-sa-open>Set up scanner access</button>' +
      '</div>' +
    '</div>';
  document.body.appendChild(wrap);
  const close = () => { wrap.remove(); };
  wrap.addEventListener("click", (e) => { if (e.target === wrap) close(); });
  wrap.querySelector("[data-sa-cancel]").addEventListener("click", close);
  wrap.querySelector("[data-sa-open]").addEventListener("click", () => {
    close();
    window.location.hash = "#section-scan-access";
  });
  const contBtn = wrap.querySelector("[data-sa-continue]");
  if (typeof retryFn === "function") {
    contBtn.addEventListener("click", () => {
      close();
      try { retryFn(); } catch (e) { flash(String(e && e.message || e), true); }
    });
  } else {
    contBtn.style.display = "none";
  }
}

function handleScanSubmitError(error, retryFn) {
  if (isScannerAccessAdvisory(error)) {
    showScannerAccessAdvisory(error, retryFn);
    return true;
  }
  return false;
}

async function api(path, options = {}) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 30000);
  let response;
  try {
    response = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      ...options,
    });
  } catch (fetchErr) {
    if (fetchErr.name === "AbortError") {
      throw new Error("Request timed out — please check your connection and try again.");
    }
    throw fetchErr;
  } finally {
    clearTimeout(timeoutId);
  }
  if (response.status === 401 && !path.startsWith("/api/auth/")) {
    state.currentUser = null;
    showAuthScreen();
    throw new Error("Session expired — please sign in again");
  }
  // Some failures (502 from a proxy, network appliance error pages, an empty
  // 204) won't return JSON. Don't crash the UI — surface a useful error.
  let payload = null;
  let parseError = null;
  try {
    const text = await response.text();
    payload = text ? JSON.parse(text) : null;
  } catch (err) {
    parseError = err;
  }
  if (!response.ok) {
    const err = payload && payload.error;
    if (err && typeof err === "object") {
      const parts = [err.message || "Request failed"];
      if (err.code) parts.push(`[${err.code}]`);
      if (err.category && err.phase) parts.push(`${err.category} · ${err.phase}`);
      if (err.retryable) parts.push("(retryable)");
      const e = Object.assign(new Error(parts.join(" ")), { structured: err });
      e.status = response.status;
      throw e;
    }
    const e = new Error(typeof err === "string" ? err : `Request failed (HTTP ${response.status})`);
    e.status = response.status;
    throw e;
  }
  if (parseError) {
    throw new Error("Server returned a malformed response. Please try again.");
  }
  return payload;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatDate(value) {
  if (!value) return "Never";
  return new Date(value).toLocaleString();
}

function formatDuration(durationMs) {
  if (durationMs == null) return "n/a";
  if (durationMs < 1000) return `${durationMs} ms`;
  const seconds = Math.round(durationMs / 100) / 10;
  return `${seconds}s`;
}

function timeAgo(value) {
  if (!value) return "";
  const diffMs = Date.now() - new Date(value).getTime();
  if (diffMs < 30000) return "just now";
  if (diffMs < 3600000) return `${Math.floor(diffMs / 60000)}m ago`;
  if (diffMs < 86400000) return `${Math.floor(diffMs / 3600000)}h ago`;
  return formatDate(value);
}

function severityBadge(severity) {
  const normalized = severity || "info";
  return `<span class="badge badge-${normalized}">${normalized}</span>`;
}

function scanTypeBadge(scanner) {
  if (scanner === "nuclei") return `<span class="badge badge-scan-active">Active</span>`;
  if (scanner === "zap" || scanner === "zap-import") return `<span class="badge badge-scan-active">Active</span>`;
  return `<span class="badge badge-scan-passive">Passive</span>`;
}

function verificationStatusLabel(status) {
  if (status === "verified") return "Verified";
  if (status === "failed") return "Verification failed";
  return "Unverified";
}

function verificationBadge(status, label = null) {
  let badgeClass = "badge-info";
  if (status === "verified") {
    badgeClass = "badge-completed";
  } else if (status === "failed") {
    badgeClass = "badge-failed";
  }
  return `<span class="badge ${badgeClass}">${escapeHtml(label || verificationStatusLabel(status))}</span>`;
}

function modeLabel(mode, scannerId = "") {
  if (scannerId === "builtin-passive") {
    return "Passive";
  }
  return mode === "full" ? "Full" : "Quick";
}

function scannerDisplayName(scannerId) {
  if (scannerId === "testssl") return "TestSSL";
  if (scannerId === "nuclei") return "Nuclei";
  if (scannerId === "builtin-passive") return "Passive scan";
  return scannerId || "Scanner";
}

// Pulls the structured `[code]` prefix out of an error/skip message that
// scan_manager writes into the `scans.error` column. Returns
// `{ code, message }`. If no code prefix is present, code is "".
function parseScanFailureCode(scan) {
  const raw = (scan && scan.error) ? String(scan.error) : "";
  const match = raw.match(/^\[([a-z0-9_]+)\]\s*([\s\S]*)$/i);
  if (match) {
    return { code: match[1], message: match[2] || "" };
  }
  return { code: "", message: raw };
}

// Maps a scan + structured error code to a short, human label like
// "TestSSL unavailable — missing dependency". Falls back to the raw
// error text when the code is unrecognized.
function scanFailureLabel(scan) {
  const { code, message } = parseScanFailureCode(scan);
  const tool = scannerDisplayName(scan && scan.scanner);
  const status = scan && scan.status;

  switch (code) {
    case "binary_missing":
      return `${tool} unavailable — not installed`;
    case "dependency_missing":
      return `${tool} unavailable — missing system dependency`;
    case "templates_unavailable":
      return "Nuclei templates not loaded";
    case "tool_timeout": {
      const cap = scan && scan.max_runtime_seconds;
      return cap ? `Scan timed out after ${cap}s` : "Scan timed out";
    }
    case "runtime_limit_exceeded": {
      const cap = scan && scan.max_runtime_seconds;
      return cap ? `Scan exceeded ${cap}s runtime cap` : "Scan exceeded runtime cap";
    }
    case "tool_execution_failed":
      return `${tool} execution failed`;
    case "non_zero_exit":
      return `${tool} reported a tool error`;
    case "parse_failure":
      return `${tool} produced output we could not parse`;
    case "host_not_allowlisted":
      return "Target host is no longer in the allowlist";
    case "asset_scope_rejected":
      return "Asset scope policy rejected this scan";
    case "unknown_scanner":
      return "Scanner is not registered";
    case "unsupported_mode":
      return `${tool} does not support this scan mode`;
    case "scanner_unhandled_exception":
      return `${tool} hit an unexpected error`;
    case "missing_terminal_status":
      return `${tool} stopped without reporting a result`;
    case "scan_cancelled":
      return "Cancelled by operator";
    default:
      if (status === "cancelled") return "Cancelled by operator";
      if (status === "skipped") return `${tool} skipped`;
      return message || `${tool} did not complete successfully.`;
  }
}

// What the operator should do to fix the failure. Empty string when there
// is no actionable hint we can offer.
function scanFailureHint(scan) {
  const { code } = parseScanFailureCode(scan);
  switch (code) {
    case "binary_missing":
      return "Install the scanner binary on the host or update its path in config.json.";
    case "dependency_missing":
      return "Install the missing system utilities (e.g. util-linux for hexdump, dnsutils/bind for dig), then re-run the scan.";
    case "templates_unavailable":
      return "Run `nuclei -update-templates` on the host. The next scan will retry the bootstrap automatically after a restart.";
    case "tool_timeout":
    case "runtime_limit_exceeded":
      return "Re-run on a quieter target window, or raise the per-scanner timeout in config.json if this happens repeatedly.";
    case "tool_execution_failed":
    case "non_zero_exit":
      return "Open the scan detail and review the captured stderr / tool error artifacts.";
    case "parse_failure":
      return "Open the scan detail to inspect the raw tool output captured as an artifact.";
    case "host_not_allowlisted":
      return "Re-add the host to the allowlist in config.json, then re-queue the scan.";
    case "asset_scope_rejected":
      return "Adjust the asset's scope policy or run a scanner that supports this mode.";
    case "unknown_scanner":
      return "Check that the scanner is registered in the scanner registry.";
    case "unsupported_mode":
      return "Pick a different scan mode for this scanner.";
    case "scanner_unhandled_exception":
      return "Check the application logs for a stack trace and re-run after addressing the cause.";
    default:
      return "Open the scan detail to review the captured tool errors.";
  }
}

function scanStatusLabel(status) {
  if (status === "skipped") return "skipped";
  if (status === "failed") return "failed";
  if (status === "completed") return "completed";
  if (status === "partial_complete") return "partial";
  if (status === "running") return "running";
  if (status === "queued") return "queued";
  if (status === "requested") return "waiting to resume";
  if (status === "cancelling") return "cancelling";
  if (status === "cancelled") return "cancelled";
  return status || "unknown";
}

function policyNameForScan(scannerId, mode) {
  if (scannerId === "builtin-passive") {
    return "passive";
  }
  if (mode === "full") {
    return "full";
  }
  return "quick";
}

function policyLabel(policyName) {
  if (policyName === "passive") return "Passive";
  if (policyName === "full") return "Full";
  return "Quick";
}

function getScanPolicy(scannerId, mode) {
  const policyName = policyNameForScan(scannerId, mode);
  return {
    name: policyName,
    ...(state.config?.scan_policies?.[policyName] || {}),
  };
}

function getScanner(scannerId) {
  return state.scanners.find((item) => item.id === scannerId) || null;
}

function getAssetById(assetId) {
  const numericId = Number(assetId);
  return state.assets.find((asset) => Number(asset.id) === numericId) || null;
}

function getCurrentScanReason() {
  return document.getElementById("scan-reason")?.value.trim() || "";
}

function scopeSummary(asset) {
  const scopeHost = asset.scope_hostname || asset.root_hostname || asset.host || "";
  return asset.allow_subdomains
    ? `${scopeHost} and verified subdomains`
    : `${scopeHost} only`;
}

function syncSelectedAssetControls() {
  const assetId = state.selectedAssetId ? String(state.selectedAssetId) : "";
  for (const elementId of ["scan-asset-id", "zap-asset-id"]) {
    const element = document.getElementById(elementId);
    if (assetId && [...element.options].some((option) => option.value === assetId)) {
      element.value = assetId;
    }
  }
}

function getSelectedAssetForScanForm() {
  return getAssetById(document.getElementById("scan-asset-id").value);
}

function evaluateScanEligibility(asset, scannerId, mode) {
  if (!asset) {
    return { allowed: false, reason: "Choose an asset first.", policy: null };
  }
  const scanner = getScanner(scannerId);
  if (!scanner) {
    return { allowed: false, reason: "Choose a scanner first.", policy: null };
  }
  if (!scanner.available) {
    return {
      allowed: false,
      reason: `Install ${scanner.name} before running this scan.`,
      policy: getScanPolicy(scannerId, mode),
    };
  }

  const supportedModes = scanner.supported_modes?.length ? scanner.supported_modes : ["quick"];
  if (!supportedModes.includes(mode)) {
    return {
      allowed: false,
      reason: `${scanner.name} does not support ${modeLabel(mode, scannerId)} mode.`,
      policy: getScanPolicy(scannerId, mode),
    };
  }

  const policy = getScanPolicy(scannerId, mode);
  if (policy.require_verified && asset.verification_status !== "verified") {
    return {
      allowed: false,
      reason: `${policyLabel(policy.name)} scans require ownership verification. Complete a DNS TXT or HTTP file check first.`,
      policy,
    };
  }

  return { allowed: true, reason: "", policy };
}

function refreshAssetSelects() {
  const selects = [
    document.getElementById("filter-asset"),
    document.getElementById("zap-asset-id"),
    document.getElementById("scan-asset-id"),
    document.getElementById("schedule-asset-id"),
  ].filter(Boolean);

  for (const select of selects) {
    const current = select.value;
    const firstOption = select.id === "filter-asset"
      ? `<option value="">All assets</option>`
      : `<option value="">Choose an asset</option>`;
    select.innerHTML = `${firstOption}${state.assets
      .map((asset) => {
        const label = `${asset.name} (${verificationStatusLabel(asset.verification_status)})`;
        return `<option value="${asset.id}">${escapeHtml(label)}</option>`;
      })
      .join("")}`;
    if ([...select.options].some((option) => option.value === current)) {
      select.value = current;
    }
  }

  syncSelectedAssetControls();
}

function refreshScannerSelect() {
  const select = document.getElementById("scan-scanner");
  const current = select.value;
  select.innerHTML = `<option value="">Choose a scanner</option>${state.scanners
    .filter((scanner) => scanner.id !== "zap-report")
    .map((scanner) => `
      <option value="${scanner.id}" ${scanner.available ? "" : "disabled"}>
        ${escapeHtml(scanner.name)}${scanner.available ? "" : " (not installed)"}
      </option>
    `)
    .join("")}`;
  if ([...select.options].some((option) => option.value === current)) {
    select.value = current;
  }
  syncModeSelect();
  updateScannerNote();
}

function syncModeSelect() {
  const modeSelect = document.getElementById("scan-mode");
  const scannerId = document.getElementById("scan-scanner").value;
  const scanner = getScanner(scannerId);
  const supportedModes = scanner?.supported_modes?.length ? scanner.supported_modes : ["quick"];
  const current = modeSelect.value;
  const asset = getSelectedAssetForScanForm();

  modeSelect.innerHTML = supportedModes
    .map((mode) => {
      const policy = getScanPolicy(scannerId, mode);
      const requiresVerification = policy?.require_verified;
      if (asset) {
        const eligibility = evaluateScanEligibility(asset, scannerId, mode);
        const suffix = !eligibility.allowed && requiresVerification ? " — verification required" : "";
        return `<option value="${mode}" ${eligibility.allowed ? "" : "disabled"}>${modeLabel(mode, scannerId)}${suffix}</option>`;
      }
      const suffix = requiresVerification ? " — verification required" : "";
      return `<option value="${mode}">${modeLabel(mode, scannerId)}${suffix}</option>`;
    })
    .join("");

  const nextValue = supportedModes.includes(current)
    ? current
    : (scanner?.default_mode || supportedModes[0] || "quick");
  modeSelect.value = nextValue;
}

function updateScannerNote() {
  const scannerId = document.getElementById("scan-scanner").value;
  const mode = document.getElementById("scan-mode").value || "quick";
  const noteEl = document.getElementById("scan-scanner-note");
  const submitButton = scanForm.querySelector('button[type="submit"]');
  const scanner = getScanner(scannerId);
  const asset = getSelectedAssetForScanForm();

  if (!scanner || !asset) {
    noteEl.innerHTML = `<span class="scan-summary-line">Select an asset and scanner to see eligibility.</span>`;
    submitButton.disabled = true;
    return;
  }

  const eligibility = evaluateScanEligibility(asset, scannerId, mode);
  const policy = eligibility.policy || getScanPolicy(scannerId, mode);
  const authProfile = state.authProfiles.find((p) => p.id === asset.auth_profile_id);

  const lines = [
    `<span class="scan-summary-line"><strong>Asset:</strong> ${escapeHtml(asset.name)} · ${verificationBadge(asset.verification_status)} · ${escapeHtml(scopeSummary(asset))}</span>`,
    `<span class="scan-summary-line"><strong>Scanner:</strong> ${escapeHtml(scanner.name)} · ${escapeHtml(modeLabel(mode, scannerId))} mode · ${scanner.available ? "installed" : "not installed"}</span>`,
    `<span class="scan-summary-line"><strong>Policy:</strong> ${escapeHtml(policyLabel(policy.name))} · ${policy.require_verified ? "requires verified asset" : "allows unverified"} · max ${policy.max_runtime_seconds || "?"}s</span>`,
    `<span class="scan-summary-line"><strong>Auth:</strong> ${authProfile ? escapeHtml(authProfile.name) + " (" + escapeHtml(authProfileTypeLabel(authProfile.profile_type)) + ")" : "none attached"}</span>`,
  ];

  if (eligibility.allowed) {
    lines.push(`<span class="scan-summary-line scan-eligible"><strong>Ready</strong> for authorized ${escapeHtml(modeLabel(mode, scannerId).toLowerCase())} scan.</span>`);
  } else {
    lines.push(`<span class="scan-summary-line scan-blocked"><strong>Blocked:</strong> ${escapeHtml(eligibility.reason)}</span>`);
  }

  noteEl.innerHTML = lines.join("");
  submitButton.disabled = !eligibility.allowed;

  // Phase 6 — Assessment Access advisory warning. Rendered above the
  // form (in the existing #tool-readiness slot) and refreshed
  // asynchronously when the asset selection changes. Never blocks the
  // submit button — passive scans don't need this signal at all, and
  // Quick / Full are warn-only by product policy.
  _renderAssessmentLaunchWarningFor(asset, mode);
}

function _renderAssessmentLaunchWarningFor(asset, mode) {
  const slot = document.getElementById("assessment-launch-warning")
            || (() => {
                 const host = document.getElementById("tool-readiness");
                 if (!host) return null;
                 const el = document.createElement("div");
                 el.id = "assessment-launch-warning";
                 host.appendChild(el);
                 return el;
               })();
  if (!slot) return;
  if (!asset || mode === "passive") { slot.innerHTML = ""; return; }
  // Render cached state immediately, then refresh async if missing.
  const cached = _assessmentTrustCache.get(asset.id);
  if (cached) {
    slot.innerHTML = renderScanLaunchAssessmentWarning(asset, cached, mode);
    return;
  }
  slot.innerHTML = "";
  _loadAssessmentTrustForAsset(asset.id).then((trust) => {
    if (!trust) return;
    // Re-check the active selection — the operator may have switched
    // assets while we were fetching.
    const current = getSelectedAssetForScanForm();
    if (!current || current.id !== asset.id) return;
    const liveMode = document.getElementById("scan-mode")?.value || "quick";
    slot.innerHTML = renderScanLaunchAssessmentWarning(asset, trust, liveMode);
  });
}

function renderScannerCatalog() {
  const catalog = document.getElementById("scanner-catalog");
  catalog.innerHTML = state.scanners
    .map((scanner) => {
      const modeSummary = (scanner.supported_modes || ["quick"])
        .map((mode) => `${modeLabel(mode, scanner.id)} (${scanner.max_runtime_seconds?.[mode] || "?"}s)`)
        .join(" · ");
      const installBlocks = Object.entries(scanner.install_guides || {})
        .map(([platform, commands]) => `
          <div>
            <p class="muted"><strong>${escapeHtml(platform)}</strong></p>
            <pre>${escapeHtml(commands.join("\n"))}</pre>
          </div>
        `)
        .join("");
      const sources = (scanner.source_links || [])
        .map((link) => `<a href="${link.url}" target="_blank" rel="noreferrer">${escapeHtml(link.label)}</a>`)
        .join(" · ");
      const notes = (scanner.notes || []).map((note) => `<p class="muted">${escapeHtml(note)}</p>`).join("");
      return `
        <article class="scanner-item">
          <div class="finding-head">
            <strong>${escapeHtml(scanner.name)}</strong>
            <span class="badge badge-${scanner.available ? "completed" : "failed"}">
              ${scanner.available ? "installed" : "not installed"}
            </span>
          </div>
          <p>${escapeHtml(scanner.description)}</p>
          <p class="muted">Safe default: ${scanner.safe_by_default ? "yes" : "no"} · Installed path: ${escapeHtml(scanner.installed_path || "not detected")}</p>
          <p class="muted">Modes: ${escapeHtml(modeSummary)}</p>
          ${scanner.version ? `<p class="muted">Version: ${escapeHtml(scanner.version)}</p>` : ""}
          ${installBlocks ? `<div class="detail-grid">${installBlocks}</div>` : ""}
          ${sources ? `<p class="muted">Sources: ${sources}</p>` : ""}
          ${notes}
        </article>
      `;
    })
    .join("");
}

function renderTestTarget() {
  const noteEl = document.getElementById("test-target-note");
  const actionsEl = document.getElementById("test-target-actions");
  if (!state.testTarget) {
    noteEl.textContent = "Test target information is unavailable.";
    actionsEl.innerHTML = "";
    return;
  }

  const selectedMode = document.getElementById("scan-mode").value || "quick";
  noteEl.textContent = `${state.testTarget.base_url} · allowlisted: ${state.testTarget.allowlisted ? "yes" : "no"} · mode: ${modeLabel(selectedMode)}`;
  const scanners = state.scanners.filter((scanner) => scanner.id !== "zap-report");
  actionsEl.innerHTML = scanners
    .map((scanner) => {
      const supportedModes = scanner.supported_modes || ["quick"];
      const enabled = scanner.available
        && state.testTarget.allowlisted
        && supportedModes.includes(selectedMode);
      return `
        <button
          class="${scanner.id === "builtin-passive" ? "secondary" : ""}"
          data-test-scan="${scanner.id}"
          ${enabled ? "" : "disabled"}
        >
          Run ${escapeHtml(scanner.name)} ${modeLabel(selectedMode, scanner.id)} Validation
        </button>
      `;
    })
    .join("");

  actionsEl.querySelectorAll("[data-test-scan]").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const payload = await api("/api/test-target", {
          method: "POST",
          body: JSON.stringify({
            scanner: button.dataset.testScan,
            mode: document.getElementById("scan-mode").value || "quick",
          }),
        });
        state.selectedScanId = payload.scan.id;
        flash(`Scan #${payload.scan.id} queued — validation assessment.`);
        await loadData();
        startScanPoll(payload.scan.id);
      } catch (error) {
        flash(error.message, true);
      } finally {
        button.disabled = false;
      }
    });
  });
}

async function renderFirstScanDiscovery() {
  const el = document.getElementById("first-scan-discovery");
  if (!el) return;

  const completedScans = state.scans.filter((s) => s.status === "completed");
  if (completedScans.length === 0) {
    el.style.display = "none";
    return;
  }

  const dismissed = localStorage.getItem("sw_fsd_dismissed");
  if (dismissed) {
    el.style.display = "none";
    return;
  }

  let d;
  try {
    d = await api("/api/first-scan-discovery");
  } catch (_) {
    el.style.display = "none";
    return;
  }

  if (!d || !d.has_first_scan) {
    el.style.display = "none";
    return;
  }

  const sev = d.severity_counts || {};
  const crit = sev.critical || 0;
  const high = sev.high || 0;
  const med  = sev.medium || 0;
  const low  = sev.low || 0;

  const sevHtml = [
    crit > 0 ? `<span class="fsd-sev sev-critical">${crit} critical</span>` : "",
    high > 0 ? `<span class="fsd-sev sev-high">${high} high</span>` : "",
    med  > 0 ? `<span class="fsd-sev sev-medium">${med} medium</span>` : "",
    low  > 0 ? `<span class="fsd-sev sev-low">${low} low</span>` : "",
  ].filter(Boolean).join("");

  const topFindings = (d.top_critical_high || []);
  let findingsHtml = "";
  if (topFindings.length === 0 && d.total_findings === 0) {
    findingsHtml = `<div class="fsd-no-findings">✓ No security issues detected</div>`;
  } else if (topFindings.length === 0 && d.total_findings > 0) {
    findingsHtml = `
      <div class="fsd-sev-row">${sevHtml || `<span class="fsd-sev sev-low">${d.total_findings} findings</span>`}</div>
      <div style="font-size:0.8rem;color:var(--muted)">No critical or high-severity issues found.</div>
    `;
  } else {
    const topRows = topFindings.map((f) => `
      <div class="fsd-finding">
        <span class="fsd-finding-badge fb-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
        <span class="fsd-finding-title">${escapeHtml(f.title)}</span>
      </div>
    `).join("");
    const remaining = d.total_findings - topFindings.length;
    const moreHint = remaining > 0
      ? `<div style="font-size:0.74rem;color:var(--muted);margin-top:0.3rem">+${remaining} more finding${remaining !== 1 ? "s" : ""}</div>`
      : "";
    findingsHtml = `
      <div class="fsd-sev-row">${sevHtml}</div>
      <div class="fsd-top-findings">${topRows}${moreHint}</div>
    `;
  }

  const frameworks = d.frameworks || [];
  let surfaceChipsHtml = "";
  if (d.endpoints_discovered > 0) {
    surfaceChipsHtml += `<span class="fsd-chip">${d.endpoints_discovered} endpoint${d.endpoints_discovered !== 1 ? "s" : ""}</span>`;
  }
  if (d.pages_crawled > 0) {
    surfaceChipsHtml += `<span class="fsd-chip">${d.pages_crawled} page${d.pages_crawled !== 1 ? "s" : ""} crawled</span>`;
  }
  if (d.js_api_routes > 0) {
    surfaceChipsHtml += `<span class="fsd-chip">${d.js_api_routes} API route${d.js_api_routes !== 1 ? "s" : ""}</span>`;
  }
  if (d.js_forms > 0) {
    surfaceChipsHtml += `<span class="fsd-chip">${d.js_forms} form${d.js_forms !== 1 ? "s" : ""}</span>`;
  }
  if (d.external_scripts > 0) {
    surfaceChipsHtml += `<span class="fsd-chip">${d.external_scripts} external script${d.external_scripts !== 1 ? "s" : ""}</span>`;
  }

  const frameworkChips = frameworks.length > 0
    ? frameworks.map((f) => `<span class="fsd-chip chip-framework">${escapeHtml(f)}</span>`).join("")
    : `<span style="font-size:0.78rem;color:var(--muted)">No frameworks identified</span>`;

  const hasSurface = surfaceChipsHtml.length > 0;

  const coverageNote = d.coverage_percent > 0
    ? `<span class="fsd-coverage-line">Coverage: ${d.coverage_percent}% of discovered pages</span>`
    : "";

  el.style.display = "";
  el.innerHTML = `
    <div class="fsd-card">
      <div class="fsd-header">
        <div class="fsd-headline">
          <div class="fsd-eyebrow">First scan complete</div>
          <h2>What we discovered about your system</h2>
          <div class="fsd-asset-line">${escapeHtml(d.asset_name)} · ${escapeHtml(d.scanner)} · ${formatDate(d.completed_at)}</div>
        </div>
        <button type="button" class="fsd-dismiss" id="fsd-dismiss-btn">Dismiss</button>
      </div>

      <div class="fsd-body">
        <div class="fsd-panel">
          <div class="fsd-panel-title">Attack surface</div>
          ${hasSurface ? `
            <div class="fsd-stat-row">
              <span class="fsd-stat-num">${d.endpoints_discovered || d.pages_crawled || "—"}</span>
              <span class="fsd-stat-label">endpoints mapped</span>
            </div>
            <div class="fsd-surface-chips">${surfaceChipsHtml}</div>
          ` : `<div style="font-size:0.82rem;color:var(--muted)">No endpoint data available for this scan type.</div>`}
          <div class="fsd-panel-title" style="margin-top:0.75rem">Detected technologies</div>
          <div class="fsd-surface-chips">${frameworkChips}</div>
        </div>

        <div class="fsd-panel">
          <div class="fsd-panel-title">Security findings · ${d.total_findings} total</div>
          ${findingsHtml}
        </div>
      </div>

      <div class="fsd-footer">
        <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap">
          <span class="fsd-next-label">Next steps</span>
          ${coverageNote}
        </div>
        <div class="fsd-actions">
          ${d.total_findings > 0 ? `<button type="button" id="fsd-fix-btn" class="secondary">Fix highest risk issues</button>` : ""}
          <button type="button" id="fsd-report-btn">Review your report</button>
        </div>
      </div>
    </div>
  `;

  el.querySelector("#fsd-dismiss-btn")?.addEventListener("click", () => {
    localStorage.setItem("sw_fsd_dismissed", "1");
    el.style.display = "none";
  });

  el.querySelector("#fsd-report-btn")?.addEventListener("click", () => {
    loadScanDetail(d.scan_id);
    navigateTo("section-report");
  });

  el.querySelector("#fsd-fix-btn")?.addEventListener("click", () => {
    navigateTo("section-findings");
  });
}

function renderSecuritySummaryStatement() {
  const el = document.getElementById("security-summary-statement");
  if (!el) return;

  const statement = state.summary?.security_summary_statement;
  if (!statement) {
    el.style.display = "none";
    el.dataset.hasAction = "0";
    return;
  }

  const sev = state.summary?.severity_counts || {};
  const crit = sev.critical || 0;
  const high = sev.high || 0;
  const level = crit > 0 ? "sss-critical"
    : high > 0 ? "sss-high"
    : (sev.medium || 0) > 0 ? "sss-medium"
    : "sss-clear";

  const action = computeNextBestAction();
  const actionHtml = action ? `
    <button type="button" class="sss-cta"
      data-nba-section="${escapeHtml(action.section || "")}"
      ${action.scanId ? `data-nba-scan="${action.scanId}"` : ""}
      ${action.assetId ? `data-nba-asset="${action.assetId}"` : ""}>
      ${escapeHtml(action.cta)}
    </button>` : "";

  el.style.display = "";
  el.dataset.hasAction = action ? "1" : "0";
  el.innerHTML = `
    <div class="security-summary-stmt ${level}">
      <span class="sss-icon">${crit > 0 ? "⚠" : high > 0 ? "⚠" : (sev.medium || 0) > 0 ? "●" : "✓"}</span>
      <div class="sss-body">
        <span class="sss-text">${escapeHtml(statement)}</span>
        ${actionHtml}
      </div>
    </div>
  `;

  const cta = el.querySelector(".sss-cta");
  if (cta) {
    cta.addEventListener("click", async () => {
      const scanId = cta.dataset.nbaScan;
      const assetId = cta.dataset.nbaAsset;
      if (scanId) {
        state.selectedScanId = Number(scanId);
        await loadScanDetail(Number(scanId));
      }
      if (assetId) {
        state.selectedAssetId = Number(assetId);
        syncSelectedAssetControls();
        renderAssets();
        await loadAssetDetail(Number(assetId));
        syncModeSelect();
        updateScannerNote();
      }
      if (cta.dataset.nbaSection) navigateTo(cta.dataset.nbaSection);
    });
  }
}

function computeNextBestAction() {
  const failedScans = state.scans.filter((s) => s.status === "failed");
  if (failedScans.length > 0) {
    const s = failedScans[0];
    return {
      label: failedScans.length === 1
        ? `A scan failed on "${s.asset_name}" and needs attention`
        : `${failedScans.length} scans failed and need attention`,
      cta: "Review failed scan →",
      section: "section-detail",
      scanId: s.id,
    };
  }
  if (state.assets.length === 0) {
    return { label: "Start by registering your first asset to unlock scanning",
             cta: "Register an asset →", section: "section-register" };
  }
  const unverified = state.assets.filter((a) => a.verification_status !== "verified");
  if (unverified.length > 0) {
    const name = unverified[0].name;
    return {
      label: unverified.length === 1
        ? `Verify "${name}" to unlock full and quick scans`
        : `${unverified.length} assets need verification to unlock deeper scans`,
      cta: "Verify now →",
      section: "section-assets",
      assetId: unverified[0].id,
    };
  }
  if (state.scans.length === 0) {
    const verified = state.assets.find((a) => a.verification_status === "verified");
    return {
      label: verified ? `Run your first scan on "${verified.name}"`
                      : "Queue a passive scan on a registered asset to begin assessment",
      cta: "Queue a scan →",
      section: "section-register",
    };
  }
  const unreviewed = state.scans
    .filter((s) => s.status === "completed" && s.finding_count > 0)
    .sort((a, b) => new Date(b.requested_at) - new Date(a.requested_at));
  if (unreviewed.length > 0) {
    const s = unreviewed[0];
    return {
      label: `Review ${s.finding_count} finding${s.finding_count !== 1 ? "s" : ""} from the latest scan on "${s.asset_name}"`,
      cta: "Open report →",
      section: "section-detail",
      scanId: s.id,
    };
  }
  return null;
}

function renderSystemStatus() {
  const el = document.getElementById("system-status");
  if (!el) return;

  const running = state.scans.filter((s) => s.status === "running").length;
  const queued = state.scans.filter((s) => s.status === "queued").length;
  const failed = state.scans.filter((s) => s.status === "failed").length;
  const active = running + queued;

  const parts = [];
  if (active > 0) {
    if (running > 0) parts.push(`${running} scan${running !== 1 ? "s" : ""} running`);
    if (queued > 0) parts.push(`${queued} in queue`);
  }
  if (failed > 0) parts.push(`${failed} failed scan${failed !== 1 ? "s" : ""} need attention`);

  const newFindings = state.scans.some((s) =>
    s.status === "completed" && s.finding_count > 0
  );
  if (newFindings && !active) parts.push("findings detected across completed scans");

  if (!parts.length && !state.scans.length) {
    el.style.display = "none";
    return;
  }

  const statusText = parts.length ? parts.join(" · ") : "All systems clear — no active scans";
  const statusClass = failed > 0 ? "status-warn" : active > 0 ? "status-active" : "status-clear";

  el.style.display = "";
  el.innerHTML = `
    <span class="status-indicator ${statusClass}"></span>
    <span class="status-text">${escapeHtml(statusText)}</span>
  `;
}

function renderAttentionPanel() {
  const el = document.getElementById("attention-panel");
  if (!el) return;

  const items = [];

  const failedScans = state.scans.filter((s) => s.status === "failed").slice(0, 3);
  for (const s of failedScans) {
    items.push({
      verb: "Fix failed scan",
      desc: `#${s.id} · ${s.scanner} on ${s.asset_name}`,
      section: "section-detail",
      scanId: s.id,
    });
  }

  const unverified = state.assets.filter((a) => a.verification_status !== "verified").slice(0, 2);
  for (const a of unverified) {
    if (items.length >= 5) break;
    items.push({
      verb: "Verify asset",
      desc: a.name,
      section: "section-assets",
      assetId: a.id,
    });
  }

  const withFindings = state.scans
    .filter((s) => s.status === "completed" && s.finding_count > 0)
    .slice(0, 2);
  for (const s of withFindings) {
    if (items.length >= 5) break;
    items.push({
      verb: "Review findings",
      desc: `${s.finding_count} finding${s.finding_count !== 1 ? "s" : ""} in scan #${s.id} · ${s.asset_name}`,
      section: "section-detail",
      scanId: s.id,
    });
  }

  // Phase 10 — dashboard prioritization. Extend the attention panel
  // beyond failed-scans/unverified/findings with two signals the UX
  // review called out explicitly:
  //   1. coverage-limited completed scans — the scanner finished but
  //      some steps didn't, so the client report shows the shared
  //      "coverage limited" banner. Highlight so the operator can
  //      decide whether to retry or accept the partial result.
  //   2. stale verified assets — verified but not scanned in the last
  //      30 days. Surfaces the "assets we claim to cover but haven't
  //      actually scanned recently" gap.
  if (items.length < 5) {
    const partial = state.scans
      .filter((s) => s.status === "partial_complete")
      .slice(0, 2);
    for (const s of partial) {
      if (items.length >= 5) break;
      items.push({
        verb: "Coverage limited",
        desc: `scan #${s.id} · ${s.asset_name} — ${s.partial_error_count || 0} step${s.partial_error_count === 1 ? "" : "s"} did not complete`,
        section: "section-detail",
        scanId: s.id,
      });
    }
  }
  if (items.length < 5) {
    const THIRTY_DAYS_MS = 30 * 24 * 3600 * 1000;
    const now = Date.now();
    const verifiedAssets = state.assets.filter((a) => a.verification_status === "verified");
    const latestByAsset = new Map();
    for (const s of state.scans) {
      if (s.status !== "completed" && s.status !== "partial_complete") continue;
      const t = s.completed_at ? new Date(s.completed_at).getTime() : 0;
      const prev = latestByAsset.get(s.asset_id) || 0;
      if (t > prev) latestByAsset.set(s.asset_id, t);
    }
    const stale = verifiedAssets
      .filter((a) => {
        const last = latestByAsset.get(a.id) || 0;
        return last === 0 || (now - last) > THIRTY_DAYS_MS;
      })
      .slice(0, 2);
    for (const a of stale) {
      if (items.length >= 5) break;
      const last = latestByAsset.get(a.id) || 0;
      const descTail = last ? `last scan ${Math.floor((now - last) / (24 * 3600 * 1000))}d ago` : "never scanned";
      items.push({
        verb: "Stale coverage",
        desc: `${a.name} — ${descTail}`,
        section: "section-assets",
        assetId: a.id,
      });
    }
  }

  if (!items.length) {
    el.style.display = "";
    el.innerHTML = `
      <div class="attention-bar attention-bar-clear">
        <span class="attention-clear-dot"></span>
        <span class="attention-clear-text">All systems clear</span>
      </div>
    `;
    return;
  }

  el.style.display = "";
  el.innerHTML = `
    <div class="attention-bar">
      <span class="attention-title">Action needed</span>
      <div class="attention-items">
        ${items.map((item) => `
          <button type="button" class="attention-item" data-attention-section="${item.section}"
            ${item.scanId ? `data-attention-scan="${item.scanId}"` : ""}
            ${item.assetId ? `data-attention-asset="${item.assetId}"` : ""}>
            <span class="attention-verb">${escapeHtml(item.verb)}</span>
            <span class="attention-desc">${escapeHtml(item.desc)}</span>
          </button>
        `).join("")}
      </div>
    </div>
  `;

  el.querySelectorAll(".attention-item").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scanId = btn.dataset.attentionScan;
      const assetId = btn.dataset.attentionAsset;
      if (scanId) {
        state.selectedScanId = Number(scanId);
        await loadScanDetail(Number(scanId));
      }
      if (assetId) {
        state.selectedAssetId = Number(assetId);
        syncSelectedAssetControls();
        renderAssets();
        await loadAssetDetail(Number(assetId));
        syncModeSelect();
        updateScannerNote();
      }
      navigateTo(btn.dataset.attentionSection);
    });
  });
}

function renderNextBestAction() {
  const el = document.getElementById("next-action-panel");
  if (!el) return;

  // If the security verdict card is already showing an action button,
  // suppress this panel to avoid two CTAs competing for attention.
  const verdictEl = document.getElementById("security-summary-statement");
  if (verdictEl && verdictEl.dataset.hasAction === "1") {
    el.style.display = "none";
    el.innerHTML = "";
    return;
  }

  let action = null;

  const failedScans = state.scans.filter((s) => s.status === "failed");
  if (failedScans.length > 0) {
    const s = failedScans[0];
    action = {
      label: failedScans.length === 1
        ? `A scan failed on "${s.asset_name}" and needs attention`
        : `${failedScans.length} scans failed and need attention`,
      cta: "Review failed scan →",
      section: "section-detail",
      scanId: s.id,
    };
  }

  if (!action && state.assets.length === 0) {
    action = {
      label: "Start by registering your first asset to unlock scanning",
      cta: "Register an asset →",
      section: "section-register",
    };
  }

  if (!action) {
    const unverified = state.assets.filter((a) => a.verification_status !== "verified");
    if (unverified.length > 0) {
      const name = unverified[0].name;
      action = {
        label: unverified.length === 1
          ? `Verify "${name}" to unlock full and quick scans`
          : `${unverified.length} assets need verification to unlock deeper scans`,
        cta: "Verify now →",
        section: "section-assets",
        assetId: unverified[0].id,
      };
    }
  }

  if (!action && state.assets.length > 0 && state.scans.length === 0) {
    const verified = state.assets.find((a) => a.verification_status === "verified");
    action = {
      label: verified
        ? `Run your first scan on "${verified.name}"`
        : "Queue a passive scan on a registered asset to begin assessment",
      cta: "Queue a scan →",
      section: "section-register",
    };
  }

  if (!action) {
    const unreviewed = state.scans
      .filter((s) => s.status === "completed" && s.finding_count > 0)
      .sort((a, b) => new Date(b.requested_at) - new Date(a.requested_at));
    if (unreviewed.length > 0) {
      const s = unreviewed[0];
      action = {
        label: `Review ${s.finding_count} finding${s.finding_count !== 1 ? "s" : ""} from the latest scan on "${s.asset_name}"`,
        cta: "Open report →",
        section: "section-detail",
        scanId: s.id,
      };
    }
  }

  if (!action) {
    el.style.display = "none";
    el.innerHTML = "";
    return;
  }

  el.style.display = "";
  el.innerHTML = `
    <div class="next-action-panel">
      <span class="next-action-eyebrow">Next best action</span>
      <div class="next-action-body">
        <p class="next-action-label">${escapeHtml(action.label)}</p>
        <button type="button" class="next-action-cta"
          data-nba-section="${escapeHtml(action.section || "")}"
          ${action.scanId ? `data-nba-scan="${action.scanId}"` : ""}
          ${action.assetId ? `data-nba-asset="${action.assetId}"` : ""}>
          ${escapeHtml(action.cta)}
        </button>
      </div>
    </div>
  `;

  el.querySelector(".next-action-cta").addEventListener("click", async () => {
    const btn = el.querySelector(".next-action-cta");
    const scanId = btn.dataset.nbaScan;
    const assetId = btn.dataset.nbaAsset;
    if (scanId) {
      state.selectedScanId = Number(scanId);
      await loadScanDetail(Number(scanId));
    }
    if (assetId) {
      state.selectedAssetId = Number(assetId);
      syncSelectedAssetControls();
      renderAssets();
      await loadAssetDetail(Number(assetId));
      syncModeSelect();
      updateScannerNote();
    }
    if (btn.dataset.nbaSection) navigateTo(btn.dataset.nbaSection);
  });
}

function renderActivityTimeline() {
  const el = document.getElementById("activity-timeline");
  if (!el) return;

  const events = [];
  for (const scan of state.scans) {
    if (scan.completed_at && scan.status === "completed") {
      events.push({
        time: new Date(scan.completed_at).getTime(),
        label: scan.finding_count > 0
          ? `Scan #${scan.id} completed — ${scan.finding_count} finding${scan.finding_count !== 1 ? "s" : ""} on ${scan.asset_name}`
          : `Scan #${scan.id} completed — no issues found on ${scan.asset_name}`,
        type: "completed",
        scanId: scan.id,
      });
    } else if (scan.completed_at && scan.status === "failed") {
      events.push({
        time: new Date(scan.completed_at).getTime(),
        label: `Scan #${scan.id} failed — ${scan.scanner} on ${scan.asset_name}`,
        type: "failed",
        scanId: scan.id,
      });
    } else if (scan.started_at) {
      events.push({
        time: new Date(scan.started_at).getTime(),
        label: `Scan #${scan.id} started — ${scan.scanner} on ${scan.asset_name}`,
        type: "running",
        scanId: scan.id,
      });
    } else if (scan.requested_at) {
      events.push({
        time: new Date(scan.requested_at).getTime(),
        label: `Scan #${scan.id} queued — ${scan.scanner} on ${scan.asset_name}`,
        type: "queued",
        scanId: scan.id,
      });
    }
  }

  if (!events.length) {
    el.style.display = "none";
    el.innerHTML = "";
    return;
  }

  events.sort((a, b) => b.time - a.time);
  const recent = events.slice(0, 8);

  el.style.display = "";
  el.innerHTML = `
    <div class="activity-timeline">
      <span class="activity-timeline-title">Recent activity</span>
      <ol class="activity-list">
        ${recent.map((ev) => `
          <li class="activity-item activity-type-${ev.type}"
            ${ev.scanId ? `data-activity-scan="${ev.scanId}" role="button" tabindex="0"` : ""}>
            <span class="activity-dot"></span>
            <span class="activity-label">${escapeHtml(ev.label)}</span>
            <span class="activity-time">${timeAgo(new Date(ev.time).toISOString())}</span>
          </li>
        `).join("")}
      </ol>
    </div>
  `;

  el.querySelectorAll("[data-activity-scan]").forEach((item) => {
    item.addEventListener("click", async () => {
      const scanId = Number(item.dataset.activityScan);
      state.selectedScanId = scanId;
      await loadScanDetail(scanId);
      navigateTo("section-detail");
    });
  });
}

function renderFirstRunCard() {
  const el = document.getElementById("first-run-card");
  if (!el) return;

  const isEmpty = state.assets.length === 0 && state.scans.length === 0;
  if (!isEmpty) {
    el.style.display = "none";
    return;
  }

  el.style.display = "";
  const steps = [
    { label: "Register", hint: "Add your asset", icon: "M4 7h16M4 12h16M4 17h10" },
    { label: "Verify", hint: "Prove ownership", icon: "M5 12l4 4L19 6" },
    { label: "Scan", hint: "Run passive checks", icon: "M11 4a7 7 0 105.2 11.7L21 20" },
    { label: "Report", hint: "Share with client", icon: "M6 3h9l5 5v13H6zM14 3v6h6" },
  ];
  el.innerHTML = `
    <div class="first-run-card first-run-card--solo">
      <div class="first-run-hero">
        <h2>Start your first assessment</h2>
        <p>Register an asset you are authorized to assess, verify ownership, then queue a scan. SiteWatch guides you through the whole workflow — registration to client-ready report.</p>
        <div class="first-run-actions">
          <button type="button" data-goto="section-register">Register first asset</button>
          <button type="button" class="secondary" data-goto="section-assets">Verify ownership</button>
          <button type="button" class="secondary" data-goto="section-register">Run a passive scan</button>
        </div>
      </div>
      <figure class="first-run-illustration" aria-hidden="true">
        <ol class="fri-steps">
          ${steps.map((s, i) => `
            <li class="fri-step">
              <span class="fri-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                  <path d="${s.icon}"></path>
                </svg>
              </span>
              <span class="fri-label">${s.label}</span>
              <span class="fri-hint">${s.hint}</span>
              ${i < steps.length - 1 ? `<span class="fri-arrow">→</span>` : ""}
            </li>
          `).join("")}
        </ol>
        <figcaption class="fri-caption">Example workflow — no real scans yet</figcaption>
      </figure>
    </div>
  `;

  el.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => navigateTo(btn.dataset.goto));
  });
}

function renderFirstRunPath() {
  const el = document.getElementById("first-run-path");
  if (!el) return;

  const completedScans = state.scans.filter((s) => s.status === "completed").length;
  const isEarlyState = state.assets.length === 0 || completedScans === 0;

  if (!isEarlyState) {
    el.style.display = "none";
    return;
  }

  const hasAsset = state.assets.length > 0;
  const hasVerified = state.assets.some((a) => a.verification_status === "verified");
  const hasScan = state.scans.length > 0;
  const hasCompleted = completedScans > 0;
  const hasClientReport = state.scans.some((s) => s.status === "completed" && s.finding_count > 0);

  const steps = [
    { label: "Register asset", done: hasAsset },
    { label: "Verify ownership", done: hasVerified },
    { label: "Run passive scan", done: hasScan },
    { label: "Review technical report", done: hasCompleted },
    { label: "Generate client report", done: hasClientReport },
  ];

  el.style.display = "";
  el.innerHTML = `
    <div class="first-run-path">
      <span class="frp-label">Recommended path</span>
      <div class="frp-steps">
        ${steps.map((step, i) => `
          <span class="frp-step${step.done ? " frp-done" : ""}">${step.label}</span>
          ${i < steps.length - 1 ? `<span class="frp-arrow">→</span>` : ""}
        `).join("")}
      </div>
    </div>
  `;
}

function renderOnboardingStrip() {
  // Retired in favour of the unified Quick Start checklist (#sw-quick-start
  // in the activation layer). Keeping the function as a no-op so existing
  // call-sites elsewhere in the file don't have to be touched, and so any
  // future regression is caught at one obvious spot rather than scattered.
  const el = document.getElementById("onboarding-strip");
  if (el) { el.innerHTML = ""; el.style.display = "none"; }
  return;
  // eslint-disable-next-line no-unreachable
  // ----- legacy renderer below kept for reference, never executed -----
  // (intentionally left intact below until the next cleanup pass)
  // ----------------------------------------------------------------------
  // The block below would otherwise run; the early return above suppresses it.
  /* legacy code retained intentionally: */
  const completedScans = state.scans.filter((s) => s.status === "completed");
  const dismissed = localStorage.getItem("sw_onboarding_dismissed") === "1";
  const hasDemo = (state.assets || []).some(isDemoAsset);

  if (!hasDemo && (dismissed || completedScans.length > 0)) {
    el.innerHTML = "";
    el.style.display = "none";
    return;
  }
  el.style.display = "";

  const hasAssets = state.assets.length > 0;
  const hasAnyScan = state.scans.length > 0;
  const firstScan = completedScans[0];
  const hasReport = !!firstScan;
  const hasShare = state.scans.some((s) => Number(s.share_count || 0) > 0);

  const steps = [
    { n: 1, label: "Add asset", help: "Register the website you own.",
      done: hasAssets, target: "section-register" },
    { n: 2, label: "Run scan", help: "Kick off a passive scan to start.",
      done: hasAnyScan, target: hasAssets ? "section-register" : "section-register" },
    { n: 3, label: "View report", help: "Open findings and severity breakdown.",
      done: hasReport, target: hasReport ? "section-detail" : "section-findings" },
    { n: 4, label: "Share report", help: "Send a sanitized link to your client.",
      done: hasShare, target: hasReport ? "section-detail" : "section-findings",
      action: hasReport ? `share:${firstScan.id}` : null },
  ];

  const doneCount = steps.filter((s) => s.done).length;
  const pct = Math.round((doneCount / steps.length) * 100);

  el.innerHTML = `
    <div class="onboarding-strip" role="region" aria-label="Getting started">
      <div class="onboarding-head">
        <div>
          <strong class="onboarding-title">Get to your first report in 2 minutes</strong>
          <span class="onboarding-progress-text">${doneCount} of ${steps.length} done</span>
        </div>
        <div class="onboarding-actions">
          ${hasDemo
            ? `<button type="button" class="btn-sm secondary" id="onboarding-demo-remove">Remove sample data</button>`
            : ``}
          <button type="button" class="onboarding-dismiss" id="onboarding-dismiss" title="Hide onboarding">&times;</button>
        </div>
      </div>
      <div class="onboarding-progress-bar"><div class="onboarding-progress-fill" style="width:${pct}%"></div></div>
      <div class="onboarding-steps">
        ${steps.map((step, i) => `
          <button type="button" class="onboarding-step${step.done ? " is-done" : ""}"
                  data-goto="${step.target}" ${step.action ? `data-action="${step.action}"` : ""}>
            <span class="onboarding-step-num">${step.done ? "✓" : step.n}</span>
            <span class="onboarding-step-body">
              <span class="onboarding-step-label">${step.label}</span>
              <span class="onboarding-step-help">${step.help}</span>
            </span>
          </button>
          ${i < steps.length - 1 ? `<span class="onboarding-sep" aria-hidden="true">›</span>` : ""}
        `).join("")}
      </div>
    </div>
  `;

  el.querySelectorAll(".onboarding-step").forEach((btn) => {
    btn.addEventListener("click", () => {
      const action = btn.dataset.action || "";
      if (action.startsWith("share:")) {
        const id = Number(action.slice(6));
        if (id) { openShareModal(id); return; }
      }
      const target = btn.dataset.goto;
      if (target) navigateTo(target);
    });
  });

  const dismissBtn = document.getElementById("onboarding-dismiss");
  if (dismissBtn) {
    dismissBtn.addEventListener("click", () => {
      localStorage.setItem("sw_onboarding_dismissed", "1");
      renderOnboardingStrip();
    });
  }
  const removeBtn = document.getElementById("onboarding-demo-remove");
  if (removeBtn) {
    removeBtn.addEventListener("click", async () => {
      if (!confirm("Delete the sample asset and all its scans/findings? This cannot be undone.")) return;
      removeBtn.disabled = true;
      removeBtn.textContent = "Removing…";
      try {
        await api("/api/demo/unseed", { method: "POST", body: "{}" });
        flash("Sample data removed.");
        await Promise.all([loadAssets(), loadData()]);
      } catch (err) {
        flash((err && err.message) || "Could not remove sample data.", true);
        removeBtn.disabled = false;
        removeBtn.textContent = "Remove sample data";
      }
    });
  }
  const demoBtn = document.getElementById("onboarding-demo");
  if (demoBtn) {
    demoBtn.addEventListener("click", async () => {
      demoBtn.disabled = true;
      demoBtn.textContent = "Seeding…";
      try {
        const r = await api("/api/demo/seed", { method: "POST", body: "{}" });
        flash(r && r.already_seeded
          ? "Sample workspace already exists — opening it."
          : "Sample asset and scan created.");
        await Promise.all([loadAssets(), loadData()]);
        renderOnboardingStrip();
        navigateTo("section-findings");
      } catch (err) {
        flash((err && err.message) || "Could not seed sample data.", true);
        demoBtn.disabled = false;
        demoBtn.textContent = "Try with sample data";
      }
    });
  }
}

function renderWorkspaceSummary() {
  const el = document.getElementById("workspace-summary");
  if (!el) return;

  const totalAssets = state.assets.length;
  const completedScans = state.scans.filter((s) => s.status === "completed").length;

  el.style.display = "";

  if (totalAssets === 0) {
    el.innerHTML = `
      <div class="workspace-summary ws-empty-state">
        <span class="ws-item ws-dim">No registered assets yet</span>
        <span class="ws-sep">·</span>
        <span class="ws-item ws-dim">No completed assessments yet</span>
        <span class="ws-sep">·</span>
        <span class="ws-item ws-dim">Run a first scan to unlock findings and reports</span>
      </div>
    `;
    return;
  }

  const verified = state.assets.filter((a) => a.verification_status === "verified").length;
  const failedScans = state.scans.filter((s) => s.status === "failed").length;
  const needReview = state.scans.filter((s) => s.status === "completed" && s.finding_count > 0).length;
  const hasBaseline = state.assets.filter((a) => a.latest_scan_status === "completed").length;

  el.innerHTML = `
    <div class="workspace-summary">
      <span class="ws-item" title="Total registered assets"><strong>${totalAssets}</strong> registered</span>
      <span class="ws-sep">·</span>
      <span class="ws-item${verified === 0 ? " ws-dim" : ""}" title="Verified assets"><strong>${verified}</strong> verified</span>
      <span class="ws-sep">·</span>
      <span class="ws-item" title="Completed scans"><strong>${completedScans}</strong> completed scans</span>
      ${hasBaseline > 0 ? `<span class="ws-sep">·</span><span class="ws-item ws-ok" title="Assets with a baseline scan"><strong>${hasBaseline}</strong> with baseline</span>` : ""}
      ${needReview > 0 ? `<span class="ws-sep">·</span><span class="ws-item ws-warn" title="Completed scans with findings to review"><strong>${needReview}</strong> need review</span>` : ""}
      ${failedScans > 0 ? `<span class="ws-sep">·</span><span class="ws-item ws-err" title="Scans that need attention"><strong>${failedScans}</strong> failed</span>` : ""}
    </div>
  `;
}

function renderToolReadiness() {
  const el = document.getElementById("tool-readiness");
  if (!el || !state.scanners.length) return;

  const tools = [
    { id: "builtin-passive", label: "Passive", mode: "builtin" },
    { id: "nuclei", label: "Nuclei", mode: "external" },
    { id: "testssl", label: "testssl.sh", mode: "external" },
    { id: "zap-import", label: "ZAP", mode: "import" },
  ];

  el.innerHTML = `
    <div class="tool-readiness">
      <span class="tool-readiness-label">Scanner checklist</span>
      <div class="tool-readiness-chips">
        ${tools.map((tool) => {
          let status, statusLabel;
          if (tool.mode === "import") {
            status = "import";
            statusLabel = "import only";
          } else {
            const scanner = state.scanners.find((s) => s.id === tool.id);
            if (!scanner) {
              status = "unavailable";
              statusLabel = "not found";
            } else if (scanner.available) {
              status = "ready";
              statusLabel = "ready";
            } else {
              status = "unavailable";
              statusLabel = "not installed";
            }
          }
          const icon = status === "ready" ? "✓" : status === "import" ? "◎" : "✗";
          return `<span class="tool-chip tool-chip-${status}" title="${tool.label}: ${statusLabel}"><span class="tool-chip-icon">${icon}</span> ${tool.label} <span class="tool-chip-status">${statusLabel}</span></span>`;
        }).join("")}
      </div>
    </div>
  `;
}

function renderNavDots() {
  const hasFailed = state.scans.some((s) => s.status === "failed");
  const hasFindings = state.scans.some((s) => s.status === "completed" && s.finding_count > 0);
  const hasUnverified = state.assets.some((a) => a.verification_status !== "verified");
  const hasSelectedFindings = state.scanDetail && (state.scanDetail.finding_count || 0) > 0;

  const dotMap = {
    "section-assets": hasUnverified,
    "section-findings": hasFailed || hasFindings,
    "section-detail": hasSelectedFindings,
  };

  document.querySelectorAll(".workspace-tab[data-nav-target]").forEach((tab) => {
    const target = tab.dataset.navTarget;
    tab.classList.toggle("has-dot", !!dotMap[target]);
  });
}

let _navObserverInit = false;
function setupNavObserver() {
  if (_navObserverInit) return;
  _navObserverInit = true;

  const sections = [
    "section-register",
    "section-assets",
    "section-findings",
    "section-auth",
    "section-detail",
    "section-schedules",
    "section-alerts",
  ];

  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          const id = entry.target.id;
          document.querySelectorAll(".workspace-tab[data-nav-target]").forEach((tab) => {
            tab.classList.toggle("is-active", tab.dataset.navTarget === id);
          });
          break;
        }
      }
    },
    { rootMargin: "-10% 0px -70% 0px", threshold: 0 }
  );

  sections.forEach((id) => {
    const el = document.getElementById(id);
    if (el) observer.observe(el);
  });
}

function renderDashboard(summary) {
  // Defensive: /api/dashboard may be the request that failed in loadData's
  // allSettled. Fall back to the last-good summary in state, then to zeros,
  // so a single endpoint failure does not crash the metric tiles.
  const s = (summary && typeof summary === "object")
    ? summary
    : (state.summary && typeof state.summary === "object" ? state.summary : {});
  const sev = (s.severity_counts && typeof s.severity_counts === "object") ? s.severity_counts : {};
  const num = (v) => Number.isFinite(Number(v)) ? Number(v) : 0;
  document.getElementById("metric-assets").textContent = num(s.asset_count);
  document.getElementById("metric-scans").textContent = num(s.scan_count);
  document.getElementById("metric-findings").textContent = num(s.finding_count);
  document.getElementById("metric-severity").textContent = `${num(sev.critical)} / ${num(sev.high)} / ${num(sev.medium)} / ${num(sev.low)}`;
  document.querySelectorAll(".card.metric[data-nav]").forEach((card) => {
    card.classList.add("metric-clickable");
  });
  renderDemoBanner();
  renderRemediationWidget(s.remediation_widget);
  renderSecuritySummaryStatement();
  renderFirstScanDiscovery();
  renderOnboardingStrip();
  renderFirstRunPath();
  renderWorkspaceSummary();
  renderFirstRunCard();
  renderNavDots();
  renderToolReadiness();
  renderSystemStatus();
  renderNextBestAction();
  renderLiveQueue();
  renderAttentionPanel();
  renderActivityTimeline();
  loadAndRenderAttackSurfaceCard();
  loadProtectionDashboardTile();
}

function renderLiveQueue() {
  const el = document.getElementById("live-queue");
  if (!el) return;

  const now = Date.now();
  const running = state.scans.filter((s) => s.status === "running");
  const queued = state.scans.filter((s) => s.status === "queued");
  const recentFailed = state.scans
    .filter((s) => s.status === "failed")
    .slice(0, 3);
  const recentCompleted = state.scans
    .filter((s) => s.status === "completed" && s.completed_at && (now - new Date(s.completed_at).getTime() < 3600000))
    .slice(0, 3);

  const chips = [...running, ...queued, ...recentFailed, ...recentCompleted];

  if (!chips.length) {
    el.innerHTML = "";
    el.style.display = "none";
    return;
  }

  el.style.display = "";
  el.innerHTML = `
    <span class="live-queue-label">Live queue</span>
    ${chips.map((scan) => {
      const pulse = scan.status === "running" ? `<span class="queue-pulse"></span>` : "";
      const timeRef = timeAgo(scan.completed_at || scan.started_at || scan.requested_at);
      return `
        <button type="button" class="queue-chip is-${scan.status}" data-queue-chip-scan="${scan.id}" title="${escapeHtml(scan.asset_name)} · ${escapeHtml(scan.scanner)} · ${escapeHtml(scan.status)}">
          ${pulse}
          <span class="chip-id">#${scan.id}</span>
          <span class="chip-sep">·</span>
          <span class="chip-scanner">${escapeHtml(scan.scanner)}</span>
          <span class="chip-sep">·</span>
          <span class="chip-asset">${escapeHtml(scan.asset_name)}</span>
          <span class="badge badge-${scan.status} chip-status-badge">${escapeHtml(scan.status)}</span>
          ${timeRef ? `<span class="chip-time">${escapeHtml(timeRef)}</span>` : ""}
        </button>
      `;
    }).join("")}
  `;

  el.querySelectorAll("[data-queue-chip-scan]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scanId = Number(btn.dataset.queueChipScan);
      state.selectedScanId = scanId;
      await loadScanDetail(scanId);
      navigateTo("section-detail");
    });
  });
}

function bindAssetDetailClicks(root) {
  root.querySelectorAll("[data-asset-id]").forEach((assetEl) => {
    assetEl.addEventListener("click", async (e) => {
      if (e.target.closest("[data-jump-to-scans]")) return;
      if (e.target.closest("[data-share-asset]")) return;
      const assetId = Number(assetEl.dataset.assetId);
      state.selectedAssetId = assetId;
      syncSelectedAssetControls();
      renderAssets();
      await loadAssetDetail(assetId);
      updateScannerNote();
    });
  });
  root.querySelectorAll("[data-share-asset]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const assetId = Number(btn.dataset.shareAsset);
      const name = btn.dataset.shareAssetName || `Asset #${assetId}`;
      openShareModalScoped({ scopeType: "asset", scopeId: assetId, label: name });
    });
  });
  root.querySelectorAll("[data-jump-to-scans]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const assetId = Number(btn.dataset.jumpToScans);
      state.scanFilter.assetId = assetId;
      renderScans();
      updateScanFilterHint();
      navigateTo("section-findings");
    });
  });
}

function renderAssets() {
  const tbody = document.getElementById("assets-table");
  const hint = document.getElementById("asset-filter-hint");
  const filtered = applyAssetFilter(state.assets);

  if (!state.assets.length) {
    tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state"><span class="empty-state-icon">&#9737;</span><p>Register your first asset above to begin tracking security posture. Add the hostname to your allowlist, then create the asset to unlock scanning.</p></div></td></tr>`;
    if (hint) hint.textContent = "";
    return;
  }

  const isFiltered = filtered.length !== state.assets.length;
  if (hint) {
    hint.textContent = isFiltered
      ? `Showing ${filtered.length} of ${state.assets.length} assets`
      : "";
  }

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="7"><p class="empty">No assets match the current filter.</p></td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((asset) => {
      const scanStatus = asset.latest_scan_status;
      const scanBadgeClass = scanStatus === "completed" ? "badge-completed"
        : scanStatus === "failed" ? "badge-failed"
        : (scanStatus === "running" || scanStatus === "queued") ? "badge-running"
        : "";
      const scanCount = state.scans.filter((s) => Number(s.asset_id) === Number(asset.id)).length;
      const isVerified = asset.verification_status === "verified";
      const hasBaseline = scanStatus === "completed";
      const hasAuth = !!asset.auth_profile_id;
      const completedForAsset = state.scans.filter((s) => Number(s.asset_id) === Number(asset.id) && s.status === "completed").length;

      const capPills = [
        isVerified
          ? `<span class="cap-pill cap-pill-ok" title="Quick and full scans unlocked">full access</span>`
          : `<span class="cap-pill cap-pill-dim" title="Passive only until verified">passive only</span>`,
        hasBaseline
          ? `<span class="cap-pill cap-pill-ok" title="${completedForAsset} completed scan${completedForAsset !== 1 ? "s" : ""} — change tracking active">baseline ✓</span>`
          : `<span class="cap-pill cap-pill-dim" title="No completed scan yet — comparison unavailable">no baseline</span>`,
        hasAuth
          ? `<span class="cap-pill cap-pill-ok" title="Auth profile attached">auth ✓</span>`
          : `<span class="cap-pill cap-pill-dim" title="No auth profile attached">no auth</span>`,
      ].join("");

      const demoTag = isDemoAsset(asset) ? ` ${demoBadgeHtml()}` : "";
      return `
      <tr
        class="asset-row ${Number(asset.id) === Number(state.selectedAssetId) ? "is-active" : ""}${isDemoAsset(asset) ? " is-demo-row" : ""}"
        data-asset-id="${asset.id}"
      >
        <td>
          <strong>${escapeHtml(asset.name)}</strong>${demoTag}
          <div class="muted">${escapeHtml(asset.host)}</div>
          <div class="asset-workflow-track">
            <span class="wf-step wf-done" title="Asset registered">Registered</span>
            <span class="wf-sep">›</span>
            <span class="wf-step ${isVerified ? "wf-done" : "wf-pending"}" title="${isVerified ? "Verified" : "Not yet verified"}">Verified</span>
            <span class="wf-sep">›</span>
            <span class="wf-step ${asset.latest_scan_status ? "wf-done" : "wf-pending"}" title="${asset.latest_scan_status ? "Has been scanned" : "No scans yet"}">Scanned</span>
            <span class="wf-sep">›</span>
            <span class="wf-step ${hasBaseline ? "wf-done" : "wf-pending"}" title="${hasBaseline ? "Scan report available" : "No completed scan"}">Reviewed</span>
          </div>
          <div class="asset-cap-row">${capPills}</div>
        </td>
        <td>
          <div>${escapeHtml(scopeSummary(asset))}</div>
          <div class="muted">${escapeHtml(asset.asset_type || "website")} · ${escapeHtml(asset.environment || "production")}</div>
        </td>
        <td>
          ${verificationBadge(asset.verification_status)}
          <div class="muted">${escapeHtml(asset.verification_method || "Not verified yet")}</div>
        </td>
        <td>
          ${scanBadgeClass
            ? `<span class="badge ${scanBadgeClass}">${escapeHtml(scanStatus)}</span>`
            : `<span class="muted">Never</span>`
          }
          <div class="muted">${formatDate(asset.latest_scan_requested_at)}</div>
        </td>
        <td>
          ${escapeHtml(asset.latest_scan_scanner || "—")}
          <div class="muted">${asset.latest_scan_mode ? escapeHtml(modeLabel(asset.latest_scan_mode, asset.latest_scan_scanner)) : ""}</div>
        </td>
        <td>${asset.finding_count}</td>
        <td>
          ${scanCount > 0 ? `<button type="button" class="btn-sm secondary" data-jump-to-scans="${asset.id}" title="Filter scans to this asset">Scans (${scanCount}) ↓</button>` : ""}
          ${scanCount > 0 ? `<button type="button" class="btn-sm secondary" data-share-asset="${asset.id}" data-share-asset-name="${escapeHtml(asset.name)}" title="Generate share link for this asset">Share asset</button>` : ""}
        </td>
      </tr>
    `})
    .join("");

  bindAssetDetailClicks(tbody);
  if (typeof applyAppMode === "function") applyAppMode();
}

function renderFindings() {
  const list = document.getElementById("findings-list");
  const filtered = applyClientSideFilters(state.findings);
  if (!filtered.length) {
    list.innerHTML = `<div class="empty-state"><span class="empty-state-icon">&#128270;</span><p>No issues match the current filters. Run a scan against a registered asset to begin assessment.</p></div>`;
    return;
  }

  list.innerHTML = filtered
    .map((finding) => `
      <article class="finding">
        <div class="finding-head">
          <div>
            <h3>${escapeHtml(finding.title)}</h3>
            <p class="muted">${escapeHtml(finding.asset_name)} · <a href="${finding.url}" target="_blank" rel="noreferrer">${escapeHtml(finding.url)}</a></p>
          </div>
          <div class="badge-stack">
            ${remediationStatusBadge(finding.remediation_status)}
            ${staleBadge(finding)}
            ${ownerBadge(finding)}
            ${ticketBadge(finding)}
            ${severityBadge(finding.severity)}
          </div>
        </div>
        <div class="finding-body">
          <p>${escapeHtml(finding.description)}</p>
          <p class="finding-evidence"><strong>Evidence:</strong> ${escapeHtml(finding.evidence || "No evidence supplied.")}</p>
          <p><strong>Recommendation:</strong> ${escapeHtml(finding.recommendation)}</p>
          <p class="muted">${scanTypeBadge(finding.scanner)} Source: ${escapeHtml(finding.source)} · Scanner: ${escapeHtml(finding.scanner || "unknown")}</p>
        </div>
      </article>
    `)
    .join("");
}

function renderScans() {
  const list = document.getElementById("scans-list");
  const hint = document.getElementById("scan-filter-hint");
  populateScanFilterScanners();
  updateScanFilterHint();

  if (!state.scans.length) {
    list.innerHTML = `
      <div class="empty-state">
        <span class="empty-state-icon">&#9881;</span>
        <p>No scans yet — queue your first assessment from the <strong>Queue Scan</strong> section above.</p>
        <div class="scan-history-guide">
          <div class="shg-row"><span class="badge badge-queued">queued</span> Scan is waiting to start</div>
          <div class="shg-row"><span class="badge badge-running">running</span> Scanner actively probing the target</div>
          <div class="shg-row"><span class="badge badge-completed">completed</span> Report ready — findings normalized and grouped</div>
          <div class="shg-row"><span class="badge badge-failed">failed</span> Tool error — check scanner configuration</div>
          <div class="shg-row"><span class="badge badge-skipped">skipped</span> Prerequisite missing (binary, dependency, or templates)</div>
          <p class="shg-tip">After two completed scans on the same asset, change tracking activates — new, recurring, and resolved findings are tracked across runs.</p>
        </div>
      </div>
    `;
    if (hint) hint.textContent = "";
    return;
  }

  const filtered = applyScanFilter(state.scans);
  const isFiltered = filtered.length !== state.scans.length;
  const hintEl = document.getElementById("scan-filter-hint");
  if (hintEl && !state.scanFilter.assetId) {
    hintEl.textContent = isFiltered
      ? `Showing ${filtered.length} of ${state.scans.length} scans`
      : "";
  }

  if (!filtered.length) {
    list.innerHTML = `<p class="empty">No scans match the current filter.</p>`;
    return;
  }

  const grouped = [];
  let i = 0;
  while (i < filtered.length) {
    const scan = filtered[i];
    if (scan.scan_group_id) {
      const groupId = scan.scan_group_id;
      const members = [scan];
      let j = i + 1;
      while (j < filtered.length && filtered[j].scan_group_id === groupId) {
        members.push(filtered[j]);
        j++;
      }
      if (members.length > 1) {
        grouped.push({ kind: "group", groupId, members });
      } else {
        grouped.push({ kind: "single", scan });
      }
      i = j;
    } else {
      grouped.push({ kind: "single", scan });
      i++;
    }
  }

  list.innerHTML = grouped
    .map((entry) => entry.kind === "group" ? renderGroupedScanCard(entry) : renderSingleScanCard(entry.scan))
    .join("");

  bindScanDetailClicks(list);
  if (typeof applyAppMode === "function") applyAppMode();
}

function renderGroupedScanCard(entry) {
  const { groupId, members } = entry;
  const first = members[0];
  const statuses = members.map((m) => m.status);
  const hasFail = statuses.includes("failed");
  const hasPartial = statuses.includes("partial_complete");
  const hasSkip = statuses.includes("skipped");
  // `cancelled` must count as a terminal state — otherwise an all-cancelled
  // group falls into the `!allDone -> "running"` branch and is mislabelled.
  const allDone = statuses.every((s) => ["completed", "partial_complete", "failed", "skipped", "cancelled"].includes(s));
  const hasCancelled = statuses.includes("cancelled");
  const totalFindings = members.reduce((sum, m) => sum + (m.finding_count || 0), 0);
  let aggLabel, aggClass;
  if (!allDone) { aggLabel = "running"; aggClass = "agg-running"; }
  else if (statuses.every((s) => s === "completed")) {
    // Only call it "all clean" when every scanner finished with zero findings.
    // Otherwise the badge implies safety even though there's review to do.
    aggLabel = totalFindings === 0 ? "all clean" : "all completed";
    aggClass = "agg-ok";
  }
  else if (hasCancelled && statuses.every((s) => s === "cancelled")) { aggLabel = "all cancelled"; aggClass = "agg-fail"; }
  else if (hasPartial || hasSkip) { aggLabel = "partial coverage"; aggClass = "agg-partial"; }
  else if (hasFail && statuses.every((s) => s === "failed")) { aggLabel = "all failed"; aggClass = "agg-fail"; }
  else { aggLabel = "mixed"; aggClass = "agg-partial"; }
  const showRetry = hasFail || hasPartial || hasSkip;

  const pills = members.map((m) => {
    const s = m.status;
    const label = s === "partial_complete" ? "partial" : s;
    return `<button type="button" class="scanner-status-row scanner-status-${s}" data-failed-open-scan="${m.id}" title="Open scan #${m.id}">
      <span class="ssr-name">${escapeHtml(scannerLabel(m.scanner))}</span>
      <span class="ssr-status badge badge-${s}">${escapeHtml(label)}</span>
      <span class="ssr-meta muted">${m.finding_count || 0} finding${m.finding_count === 1 ? "" : "s"}</span>
    </button>`;
  }).join("");

  return `
    <article class="scan scan-group scan-group-${aggClass}">
      <div class="finding-head">
        <div>
          <h3>Parallel scan · ${escapeHtml(first.asset_name)}</h3>
          <p class="muted">${members.length} scanners · <span title="${escapeHtml(formatDate(first.requested_at))}">${escapeHtml(timeAgo(first.requested_at) || formatDate(first.requested_at))}</span></p>
        </div>
        <div class="scan-item-badges">
          <span class="badge badge-group ${aggClass}">${escapeHtml(aggLabel)}</span>
          ${totalFindings ? `<span class="badge badge-high">${totalFindings} findings</span>` : ""}
          <button type="button" class="btn-sm secondary" data-asset-jump-id="${first.asset_id}" title="Go to asset detail">↑ Asset</button>
        </div>
      </div>
      <p class="muted scan-item-target">${escapeHtml(first.asset_base_url)}</p>
      <div class="scanner-status-list">${pills}</div>
      ${showRetry && allDone ? `<div class="failed-scan-actions"><button type="button" class="btn-sm primary" data-retry-group-id="${escapeHtml(groupId)}">Retry affected scanners</button></div>` : ""}
    </article>
  `;
}

function renderSingleScanCard(scan) {
      const isSelected = state.selectedScanId === scan.id;
      const isActive = scan.status === "queued" || scan.status === "running";
      const findingBadge = scan.finding_count > 0
        ? `<span class="badge badge-high" title="findings">${scan.finding_count} findings</span>`
        : "";

      let priorityClass = "";
      let priorityTag = "";
      if (scan.status === "completed" && scan.finding_count > 0) {
        priorityClass = "scan-priority-high";
        priorityTag = `<span class="scan-priority-tag priority-high">review</span>`;
      } else if (scan.status === "completed" && scan.finding_count === 0) {
        priorityClass = "scan-priority-low";
        priorityTag = `<span class="scan-priority-tag priority-low">clean</span>`;
      } else if (scan.status === "partial_complete") {
        priorityClass = "scan-priority-medium";
        priorityTag = `<span class="scan-priority-tag priority-medium">partial</span>`;
      } else if (scan.status === "failed") {
        priorityClass = "scan-priority-high";
        priorityTag = `<span class="scan-priority-tag priority-high">failed</span>`;
      } else if (scan.status === "skipped") {
        priorityClass = "scan-priority-medium";
        priorityTag = `<span class="scan-priority-tag priority-medium">skipped</span>`;
      }

      let storyLine = "";
      let storyClass = "";
      let nextAction = "";
      let failureHint = "";
      if (scan.status === "completed" && scan.finding_count === 0) {
        storyLine = "No issues found — target passed all checks.";
        storyClass = "story-clean";
        nextAction = "Re-run after changes or use as comparison baseline";
      } else if (scan.status === "completed" && scan.finding_count > 0) {
        storyLine = `${scan.finding_count} finding${scan.finding_count !== 1 ? "s" : ""} detected — review recommended.`;
        storyClass = "story-findings";
        nextAction = "Review report · generate client deliverable";
      } else if (scan.status === "partial_complete") {
        const errCount = scan.partial_error_count || 0;
        storyLine = `Partial coverage — ${scan.finding_count || 0} finding${scan.finding_count === 1 ? "" : "s"} salvaged, ${errCount} step${errCount === 1 ? "" : "s"} did not complete.`;
        storyClass = "story-partial";
        failureHint = scan.error_summary || "Some scanner steps did not finish — results below reflect what was successfully collected.";
        nextAction = "Review what was collected · retry the partial scan";
      } else if (scan.status === "failed") {
        storyLine = scanFailureLabel(scan);
        storyClass = "story-failed";
        failureHint = scanFailureHint(scan);
        nextAction = "Re-run after fixing · open scan for tool errors";
      } else if (scan.status === "skipped") {
        storyLine = scanFailureLabel(scan);
        storyClass = "story-skipped";
        failureHint = scanFailureHint(scan);
        nextAction = "Resolve the prerequisite, then re-queue this scan";
      } else if (scan.status === "queued" || scan.status === "running") {
        nextAction = "Waiting for scanner output…";
      }
      const nextHint = nextAction ? `<span class="scan-next-hint">→ ${nextAction}</span>` : "";
      const hintBlock = failureHint
        ? `<p class="scan-failure-hint"><strong>What to do:</strong> ${escapeHtml(failureHint)}</p>`
        : "";

      return `
      <article class="scan${isSelected ? " scan-selected" : ""}${isActive ? ` scan-active scan-status-${scan.status}` : ""} ${priorityClass}" data-scan-detail-id="${scan.id}">
        <div class="finding-head">
          <div>
            <h3>#${scan.id} · ${escapeHtml(scan.asset_name)}</h3>
            <p class="muted">${escapeHtml(scan.scanner)} · ${escapeHtml(modeLabel(scan.mode || "quick", scan.scanner))} · <span title="${escapeHtml(formatDate(scan.requested_at))}">${escapeHtml(timeAgo(scan.requested_at) || formatDate(scan.requested_at))}</span></p>
          </div>
          <div class="scan-item-badges">
            ${priorityTag}
            ${findingBadge}
            ${scan.status === "running" ? `<span class="scan-card-pulse" title="Running"></span>` : ""}
            <span class="badge badge-${scan.status}">${escapeHtml(scan.status)}</span>
            <button type="button" class="btn-sm secondary" data-asset-jump-id="${scan.asset_id}" title="Go to asset detail">↑ Asset</button>
          </div>
        </div>
        <p class="muted scan-item-target">${escapeHtml(scan.asset_base_url)}</p>
        <div class="scan-item-meta">
          <span>${escapeHtml(verificationStatusLabel(scan.asset_verification_status))}</span>
          ${scan.finding_count ? `<span>${scan.finding_count} findings</span>` : ""}
          ${scan.artifact_count ? `<span>${scan.artifact_count} artifacts</span>` : ""}
          ${(() => {
            // Phase 11 — scans page final pass. The row subtitle already
            // shows "requested {timeAgo}"; add completion time + duration
            // + partial-error count here so an operator can audit a scan
            // job without opening its detail page. All fields guard on
            // presence so queued/running scans render cleanly.
            const parts = [];
            if (scan.completed_at) {
              const completedRef = timeAgo(scan.completed_at) || formatDate(scan.completed_at);
              parts.push(`<span title="${escapeHtml(formatDate(scan.completed_at))}">completed ${escapeHtml(completedRef)}</span>`);
            }
            if (scan.started_at && scan.completed_at) {
              const ms = new Date(scan.completed_at).getTime() - new Date(scan.started_at).getTime();
              if (Number.isFinite(ms) && ms > 0) {
                const secs = Math.round(ms / 1000);
                const durLabel = secs < 60
                  ? `${secs}s`
                  : `${Math.floor(secs / 60)}m ${secs % 60}s`;
                parts.push(`<span>duration ${escapeHtml(durLabel)}</span>`);
              }
            }
            if (scan.partial_error_count && scan.partial_error_count > 0) {
              parts.push(`<span class="scan-partial-errors">${scan.partial_error_count} step${scan.partial_error_count === 1 ? "" : "s"} did not complete</span>`);
            }
            return parts.join("");
          })()}
          <span>cap ${scan.max_runtime_seconds || "?"}s</span>
        </div>
        ${storyLine ? `<p class="scan-item-story ${storyClass}">${escapeHtml(storyLine)}</p>` : ""}
        ${hintBlock}
        ${nextHint ? `<p class="scan-next-action">${nextHint}</p>` : ""}
        ${scan.status === "failed" || scan.status === "skipped" || scan.status === "partial_complete" ? `
          <div class="failed-scan-actions">
            <button type="button" class="btn-sm secondary" data-failed-open-scan="${scan.id}">Review details</button>
            <button type="button" class="btn-sm primary" data-retry-scan-id="${scan.id}" data-retry-scanner="${escapeHtml(scan.scanner)}">Retry ${escapeHtml(scan.scanner)}</button>
          </div>
        ` : ""}
        ${scan.status === "running" || scan.status === "queued" || scan.status === "requested" ? `
          <div class="failed-scan-actions">
            <button type="button" class="btn-sm btn-danger" data-cancel-scan-id="${scan.id}" title="Stop this scan and any subprocesses it is running">Cancel scan</button>
          </div>
        ` : ""}
        ${state.currentUser && state.currentUser.role === "super_admin" ? `
          <div class="failed-scan-actions">
            <button type="button" class="btn-sm btn-danger" data-delete-scan-id="${scan.id}" title="Permanently delete this scan and all its findings (super_admin only)">Delete scan</button>
          </div>
        ` : ""}
      </article>
    `;
}

function comparisonFindingList(items, emptyLabel) {
  if (!items?.length) return `<li class="empty-inline">${escapeHtml(emptyLabel)}</li>`;
  return items.map((f) => `
    <li>
      ${severityBadge(f.severity)}
      <span>${escapeHtml(f.title)}</span>
      ${f.url ? `<span class="muted"> · ${escapeHtml(f.url)}</span>` : ""}
    </li>
  `).join("");
}

// ─────────────────────────────────────────────────────────────────────────────
// Change Tracking Section
// Visible in both client and technical mode.
// Derives all data from scan.comparison (already built by the backend).
// ─────────────────────────────────────────────────────────────────────────────

function _ctSeverityBar(severity) {
  const colors = { critical: "#b71c1c", high: "#c62828", medium: "#ef6c00", low: "#f9a825", info: "#90a4ae" };
  return `<span class="ct-sev-dot" style="background:${colors[severity] || colors.info}"></span>`;
}

function _ctFindingRow(f, variant) {
  const url = f.url ? ` <span class="ct-finding-url">${escapeHtml(f.url)}</span>` : "";
  const pagesChip = (f.metadata?.page_count_affected || 0) > 1
    ? `<span class="ct-pages-chip">${f.metadata.page_count_affected} pages</span>`
    : "";
  return `
    <div class="ct-finding-row ct-finding-row-${escapeHtml(variant)}">
      ${_ctSeverityBar(f.severity)}
      <span class="ct-finding-sev ct-finding-sev-${escapeHtml(f.severity)}">${escapeHtml((f.severity || "info").toUpperCase())}</span>
      <span class="ct-finding-title">${escapeHtml(f.title)}</span>
      ${pagesChip}
      ${url}
    </div>
  `;
}

function _ctScoreDelta(scan, comparison) {
  if (!comparison || comparison.status !== "comparable") return null;
  const prev = comparison.previous_scan;
  if (!prev) return null;
  const previousFindings = [
    ...(comparison.recurring_findings || []),
    ...(comparison.resolved_findings || []),
  ];
  const currentFindings = [
    ...(comparison.recurring_findings || []),
    ...(comparison.new_findings || []),
  ];
  const dummySummary = { severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } };
  const prevScore = computeSecurityScore(previousFindings, dummySummary, { status: "completed", report: { tool_outputs: [] }, pages: [] });
  const currScore = computeSecurityScore(currentFindings, dummySummary, scan);
  const delta = currScore.overall.score - prevScore.overall.score;
  return { delta, prevScore: prevScore.overall.score, currScore: currScore.overall.score };
}

function renderChangeTrackingSection(scan, comparison) {
  // For non-terminal or non-completed scans, surface a clear placeholder
  // instead of silently hiding the section. Otherwise the user sees the rest
  // of the report and wonders where Change Tracking went.
  if (!scan) return "";
  if (scan.status !== "completed" && scan.status !== "partial_complete") {
    const reason = scan.status === "cancelled" ? "Scan was cancelled — change tracking is not generated for cancelled scans."
      : scan.status === "failed" ? "Scan failed — change tracking will be generated on the next successful run."
      : scan.status === "skipped" ? "Scan was skipped — change tracking will be generated on the next successful run."
      : (scan.status === "queued" || scan.status === "running" || scan.status === "requested" || scan.status === "cancelling")
        ? "Change tracking will be generated once the scan completes."
        : "Change tracking is not available for this scan.";
    return `<div class="ct-block ct-block-pending"><h3>Change Tracking</h3><p class="muted">${escapeHtml(reason)}</p></div>`;
  }
  if (!comparison) {
    return `<div class="ct-block ct-block-pending"><h3>Change Tracking</h3><p class="muted">Change tracking data is not available for this scan.</p></div>`;
  }

  const status = comparison.status;
  const prev = comparison.previous_scan;
  const prevLabel = prev
    ? `Scan #${prev.id} · ${formatDate(prev.completed_at)}`
    : "a previous scan";

  const newFindings       = comparison.new_findings       || [];
  const recurringFindings = comparison.recurring_findings || [];
  const resolvedFindings  = comparison.resolved_findings  || [];
  const notRechecked      = comparison.not_rechecked_findings || [];
  const newCount       = comparison.new_count       ?? newFindings.length;
  const recurringCount = comparison.recurring_count ?? recurringFindings.length;
  const resolvedCount  = comparison.resolved_count  ?? resolvedFindings.length;
  const notRecheckedCount = comparison.not_rechecked_count ?? notRechecked.length;

  // ── Baseline required ──────────────────────────────────────────────────────
  if (status === "baseline_required" || status === "legacy_scan") {
    const isLegacy = status === "legacy_scan";
    return `
      <div class="ct-block ct-block-baseline">
        <div class="ct-header">
          <div class="ct-eyebrow">Change Tracking</div>
          <div class="ct-title">${isLegacy ? "Legacy scan — comparison unavailable" : "First scan of this type"}</div>
          ${prev ? `<div class="ct-ref">compared to: ${escapeHtml(prevLabel)}</div>` : ""}
        </div>
        <div class="ct-baseline-note">
          <span class="ct-baseline-icon">📋</span>
          <div>
            <p class="ct-baseline-text">${escapeHtml(comparison.reason || (isLegacy
              ? "This assessment predates the comparison contract. Run a new scan to establish a baseline."
              : "This establishes the baseline for this scanner and mode. Future scans will compare against this result."))}</p>
            ${!isLegacy ? `<p class="ct-baseline-hint">Run another scan of the same type to start tracking changes over time.</p>` : ""}
          </div>
        </div>
      </div>
    `;
  }

  // ── Comparable ─────────────────────────────────────────────────────────────
  const hasChanges = newCount > 0 || resolvedCount > 0;
  const scoreDelta = _ctScoreDelta(scan, comparison);
  const sevChanges = comparison.severity_changes || [];
  const sevChangeCount = comparison.severity_change_count ?? sevChanges.length;
  const insights = comparison.change_insights || {};
  const riskTrend = insights.risk_trend || "stable";
  const riskLabel = insights.risk_trend_label || "";
  const bullets = insights.bullets || [];

  const scoreDeltaHtml = (() => {
    // Prefer the server-side authoritative score delta when present (Step 7);
    // fall back to the locally-computed _ctScoreDelta for older payloads.
    const hasServer = Number.isInteger(comparison.score_delta)
      && Number.isInteger(comparison.current_score)
      && Number.isInteger(comparison.previous_score);
    let delta, prev, curr;
    if (hasServer) {
      delta = comparison.score_delta;
      prev  = comparison.previous_score;
      curr  = comparison.current_score;
    } else if (scoreDelta) {
      delta = scoreDelta.delta;
      prev  = scoreDelta.prevScore;
      curr  = scoreDelta.currScore;
    } else {
      return "";
    }
    const cls = delta === 0 ? "ct-score-delta-flat"
      : delta > 0 ? "ct-score-delta-up"
      : "ct-score-delta-down";
    const arrow = delta === 0 ? "•" : delta > 0 ? "▲" : "▼";
    const sign = delta === 0 ? "unchanged" : `${arrow}${Math.abs(delta)} pts`;
    return `<span class="ct-score-delta ${cls}" title="Security score: ${prev} → ${curr}">score ${prev} → ${curr} (${sign})</span>`;
  })();

  // Step 7: identity-surface drift block (added/removed login/admin/control surfaces).
  const identityDrift = comparison.identity_drift || {};
  const addedSurfaces = identityDrift.added_surfaces || [];
  const removedSurfaces = identityDrift.removed_surfaces || [];
  const idDriftCount = (identityDrift.added_count ?? addedSurfaces.length) + (identityDrift.removed_count ?? removedSurfaces.length);
  const _bucketLabel = (b) => {
    const map = {
      login: "login", admin: "admin", control: "control panel",
      dashboard: "dashboard", password_reset: "password reset", sso_callback: "SSO callback",
    };
    return map[b] || (b || "other");
  };
  const _bucketCls = (b) =>
    (b === "admin" || b === "control" || b === "dashboard") ? "ct-id-bucket-elevated"
      : b === "login" ? "ct-id-bucket-login"
      : "ct-id-bucket-other";
  const _idSurfaceRow = (s, variant) => `
    <div class="ct-id-row ct-id-row-${variant}">
      <span class="ct-id-icon">${variant === "added" ? "+" : "−"}</span>
      <span class="ct-id-bucket ${_bucketCls(s.bucket)}">${escapeHtml(_bucketLabel(s.bucket))}</span>
      <span class="ct-id-url" title="${escapeHtml(s.url || "")}">${escapeHtml(s.url || "")}</span>
      ${s.discovery_source === "js_rendered" ? `<span class="ct-id-source">JS-rendered</span>` : ""}
    </div>
  `;
  const identityBlock = idDriftCount > 0 ? `
    <div class="ct-group ct-group-identity">
      <div class="ct-group-header">
        <span class="ct-group-icon">⚷</span>
        <span class="ct-group-label">Identity changes</span>
        <span class="ct-group-subtext">externally-reachable login/admin/control surfaces appeared or disappeared</span>
        <span class="ct-group-count ct-group-count-identity">${idDriftCount}</span>
      </div>
      <div class="ct-id-list">
        ${addedSurfaces.slice(0, 10).map((s) => _idSurfaceRow(s, "added")).join("")}
        ${addedSurfaces.length > 10 ? `<p class="ct-truncate">+ ${addedSurfaces.length - 10} more added</p>` : ""}
        ${removedSurfaces.slice(0, 10).map((s) => _idSurfaceRow(s, "removed")).join("")}
        ${removedSurfaces.length > 10 ? `<p class="ct-truncate">+ ${removedSurfaces.length - 10} more removed</p>` : ""}
      </div>
    </div>
  ` : "";

  const riskTrendHtml = (() => {
    const cls = riskTrend === "increased" ? "ct-trend-up"
      : riskTrend === "decreased" ? "ct-trend-down"
      : riskTrend === "mixed" ? "ct-trend-mixed"
      : "ct-trend-stable";
    const icon = riskTrend === "increased" ? "▲"
      : riskTrend === "decreased" ? "▼"
      : riskTrend === "mixed" ? "◆"
      : "●";
    return `<span class="ct-risk-trend ${cls}">${icon} ${escapeHtml(riskLabel)}</span>`;
  })();

  // Summary chips
  const summaryChips = [
    newCount > 0        ? `<span class="ct-chip ct-chip-new">▲ ${newCount} new</span>` : "",
    recurringCount > 0  ? `<span class="ct-chip ct-chip-recurring">${recurringCount} persistent</span>` : "",
    resolvedCount > 0   ? `<span class="ct-chip ct-chip-resolved">▼ ${resolvedCount} resolved</span>` : "",
    sevChangeCount > 0  ? `<span class="ct-chip ct-chip-sevchange">↕ ${sevChangeCount} severity changed</span>` : "",
    notRecheckedCount > 0 ? `<span class="ct-chip ct-chip-notchecked">${notRecheckedCount} not rechecked</span>` : "",
  ].filter(Boolean).join("");

  // Insight bullets
  const insightBulletsHtml = bullets.length > 0 ? `
    <div class="ct-insight-bullets">
      ${bullets.map((b) => `<div class="ct-insight-bullet">${escapeHtml(b)}</div>`).join("")}
    </div>
  ` : "";

  // Status banner
  let statusBanner = "";
  if (!hasChanges && recurringCount === 0 && notRecheckedCount === 0 && sevChangeCount === 0) {
    statusBanner = `<div class="ct-no-change-banner">No findings detected in this scan or the previous one.</div>`;
  } else if (!hasChanges && sevChangeCount === 0) {
    statusBanner = `<div class="ct-no-change-banner">No changes — same ${recurringCount} finding${recurringCount !== 1 ? "s" : ""} as last scan. Nothing new, nothing resolved.</div>`;
  } else if (newCount > 0 && resolvedCount === 0) {
    statusBanner = `<div class="ct-change-banner ct-change-banner-worse">${newCount} new issue${newCount !== 1 ? "s" : ""} appeared since the last scan.</div>`;
  } else if (newCount > 0 && resolvedCount > 0) {
    statusBanner = `<div class="ct-change-banner ct-change-banner-mixed">${newCount} new, ${resolvedCount} resolved — posture is shifting.</div>`;
  } else if (resolvedCount > 0 && newCount === 0) {
    statusBanner = `<div class="ct-change-banner ct-change-banner-better">${resolvedCount} issue${resolvedCount !== 1 ? "s" : ""} resolved. ${recurringCount > 0 ? `${recurringCount} still present.` : "All clear."}</div>`;
  }

  // New findings block
  const newFindingsBlock = newCount > 0 ? `
    <div class="ct-group ct-group-new">
      <div class="ct-group-header">
        <span class="ct-group-icon">⚠</span>
        <span class="ct-group-label">New issues</span>
        <span class="ct-group-subtext">require attention — not present in ${escapeHtml(prevLabel)}</span>
        <span class="ct-group-count ct-group-count-new">${newCount}</span>
      </div>
      <div class="ct-finding-list">
        ${newFindings.slice(0, 20).map((f) => _ctFindingRow(f, "new")).join("")}
        ${newFindings.length > 20 ? `<p class="ct-truncate">+ ${newFindings.length - 20} more new findings</p>` : ""}
      </div>
    </div>
  ` : "";

  // Resolved findings block
  const resolvedBlock = resolvedCount > 0 ? `
    <div class="ct-group ct-group-resolved">
      <div class="ct-group-header">
        <span class="ct-group-icon">✓</span>
        <span class="ct-group-label">Resolved</span>
        <span class="ct-group-subtext">no longer detected — confirmed fixed or out of scope</span>
        <span class="ct-group-count ct-group-count-resolved">${resolvedCount}</span>
      </div>
      <div class="ct-finding-list">
        ${resolvedFindings.slice(0, 10).map((f) => _ctFindingRow(f, "resolved")).join("")}
        ${resolvedFindings.length > 10 ? `<p class="ct-truncate">+ ${resolvedFindings.length - 10} more</p>` : ""}
      </div>
    </div>
  ` : "";

  // Severity changes block
  const sevChangeBlock = sevChangeCount > 0 ? `
    <div class="ct-group ct-group-sevchange">
      <div class="ct-group-header">
        <span class="ct-group-icon">↕</span>
        <span class="ct-group-label">Severity changes</span>
        <span class="ct-group-subtext">persistent issues that changed in assessed severity</span>
        <span class="ct-group-count ct-group-count-sevchange">${sevChangeCount}</span>
      </div>
      <div class="ct-finding-list">
        ${sevChanges.slice(0, 15).map((s) => `
          <div class="ct-finding-row ct-finding-row-sevchange">
            ${_ctSeverityBar(s.current_severity)}
            <span class="ct-sev-arrow ct-sev-arrow-${escapeHtml(s.direction)}">
              <span class="ct-sev-prev">${escapeHtml(s.previous_severity.toUpperCase())}</span>
              <span class="ct-sev-direction">${s.direction === "escalated" ? "▲" : "▼"}</span>
              <span class="ct-sev-curr">${escapeHtml(s.current_severity.toUpperCase())}</span>
            </span>
            <span class="ct-finding-title">${escapeHtml(s.title)}</span>
            <span class="ct-sevchange-badge ct-sevchange-badge-${escapeHtml(s.direction)}">${s.direction}</span>
          </div>
        `).join("")}
        ${sevChanges.length > 15 ? `<p class="ct-truncate">+ ${sevChanges.length - 15} more severity changes</p>` : ""}
      </div>
    </div>
  ` : "";

  // Persistent findings summary
  const persistentNote = recurringCount > 0 ? `
    <div class="ct-persistent-note">
      <span class="ct-persistent-icon">↺</span>
      <span><strong>${recurringCount}</strong> finding${recurringCount !== 1 ? "s" : ""} carried over from the previous scan${sevChangeCount > 0 ? ` (${sevChangeCount} with severity changes)` : " unchanged"}.</span>
    </div>
  ` : "";

  const notRecheckedNote = notRecheckedCount > 0 ? `
    <div class="ct-notchecked-note">
      <span class="ct-notchecked-icon">?</span>
      <span><strong>${notRecheckedCount}</strong> finding${notRecheckedCount !== 1 ? "s" : ""} from the previous scan were not rechecked in this run.</span>
    </div>
  ` : "";

  return `
    <div class="ct-block">
      <div class="ct-header">
        <div class="ct-header-left">
          <div class="ct-eyebrow">Change Tracking</div>
          <div class="ct-title">What changed since last scan</div>
          <div class="ct-ref">vs ${escapeHtml(prevLabel)}</div>
        </div>
        <div class="ct-header-right">
          ${summaryChips}
          ${scoreDeltaHtml}
        </div>
      </div>

      ${riskTrendHtml}
      ${insightBulletsHtml}
      ${statusBanner}
      ${newFindingsBlock}
      ${sevChangeBlock}
      ${identityBlock}
      ${resolvedBlock}
      ${persistentNote}
      ${notRecheckedNote}
    </div>
  `;
}

function renderComparison(scan) {
  const comparison = scan.comparison || {};
  const status = comparison.status;

  if (scan.status !== "completed") {
    return `<p class="empty">Diff becomes available after this scan reaches a final state.</p>`;
  }

  if (!status || status === "legacy_scan") {
    return `
      <article class="artifact artifact-warning">
        <div class="finding-head">
          <div><h3>Legacy Scan</h3><p class="muted">Contract version predates normalized diffing</p></div>
          <span class="badge badge-legacy">legacy</span>
        </div>
        <p>${escapeHtml(comparison.reason || "This scan was recorded before the current fingerprint contract and cannot be compared safely.")}</p>
      </article>
    `;
  }

  if (status === "baseline_required") {
    return `
      <article class="artifact artifact-warning">
        <div class="finding-head">
          <div><h3>Baseline Required</h3><p class="muted">No comparable previous scan for this asset + scanner + mode</p></div>
          <span class="badge badge-baseline">baseline</span>
        </div>
        <p>${escapeHtml(comparison.reason || "Run one more scan to establish a comparison baseline.")}</p>
        ${comparison.previous_scan ? `<p class="muted">Previous scan: #${comparison.previous_scan.id} · ${escapeHtml(comparison.previous_scan.status)} · ${formatDate(comparison.previous_scan.completed_at)}</p>` : ""}
      </article>
    `;
  }

  const prev = comparison.previous_scan;
  const prevLabel = prev ? `Scan #${prev.id} · ${formatDate(prev.completed_at)}` : "previous scan";
  const notRechecked = comparison.not_rechecked_findings || [];

  return `
    <div class="comparison-grid">
      <article class="artifact artifact-new">
        <div class="finding-head">
          <div>
            <h3>New</h3>
            <p class="muted">Not in ${escapeHtml(prevLabel)}</p>
          </div>
          <span class="badge badge-high">${comparison.new_count ?? 0}</span>
        </div>
        <ul class="comparison-list">${comparisonFindingList(comparison.new_findings, "No new findings.")}</ul>
      </article>
      <article class="artifact artifact-recurring">
        <div class="finding-head">
          <div>
            <h3>Recurring</h3>
            <p class="muted">Present in both scans</p>
          </div>
          <span class="badge badge-medium">${comparison.recurring_count ?? 0}</span>
        </div>
        <ul class="comparison-list">${comparisonFindingList(comparison.recurring_findings, "No recurring findings.")}</ul>
      </article>
      <article class="artifact artifact-resolved">
        <div class="finding-head">
          <div>
            <h3>Resolved</h3>
            <p class="muted">Was in ${escapeHtml(prevLabel)}</p>
          </div>
          <span class="badge badge-low">${comparison.resolved_count ?? 0}</span>
        </div>
        <ul class="comparison-list">${comparisonFindingList(comparison.resolved_findings, "No resolved findings.")}</ul>
      </article>
      <article class="artifact artifact-warning">
        <div class="finding-head">
          <div>
            <h3>Not Rechecked</h3>
            <p class="muted">Existed before this scan started</p>
          </div>
          <span class="badge badge-info">${comparison.not_rechecked_count ?? 0}</span>
        </div>
        <ul class="comparison-list">${comparisonFindingList(notRechecked, "None.")}</ul>
      </article>
    </div>
  `;
}

function renderSeveritySummary(summary) {
  // Defensive: summary or severity_counts may be null when a scan is still
  // running, was cancelled before it produced output, or when the API shape
  // changes. Coerce everything to numbers we can render.
  const s = summary || {};
  const sev = s.severity_counts || {};
  const n = (v) => Number.isFinite(Number(v)) ? Number(v) : 0;
  return `
    <div class="summary-grid">
      <article class="summary-tile">
        <span>Critical / High</span>
        <strong>${n(sev.critical)} / ${n(sev.high)}</strong>
      </article>
      <article class="summary-tile">
        <span>Medium / Low</span>
        <strong>${n(sev.medium)} / ${n(sev.low)}</strong>
      </article>
      <article class="summary-tile">
        <span>Confirmed / Info</span>
        <strong>${n(s.confirmed_count)} / ${n(s.informational_count)}</strong>
      </article>
      <article class="summary-tile">
        <span>Tool Errors / Runtime</span>
        <strong>${n(s.tool_error_count)} / ${formatDuration(s.duration_ms)}</strong>
      </article>
    </div>
  `;
}

function observationStateBadge(state) {
  if (!state) return "";
  const map = {
    new: "badge-new",
    recurring: "badge-recurring",
    resolved: "badge-low",
    baseline_required: "badge-baseline",
    legacy_scan: "badge-legacy",
    not_rechecked: "badge-info",
  };
  return `<span class="badge ${map[state] || "badge-info"}">${escapeHtml(state.replace(/_/g, " "))}</span>`;
}

function observationStateClass(state) {
  const map = {
    new: "finding-state-new",
    recurring: "finding-state-recurring",
    resolved: "finding-state-resolved",
    baseline_required: "finding-state-baseline",
    not_rechecked: "finding-state-not-rechecked",
  };
  return map[state] || "";
}

function renderPriorityBlock(findings, summary, comparisonStatus) {
  const sev = summary.severity_counts || {};
  const highestSeverity = ["critical", "high", "medium", "low", "info"].find((s) => sev[s] > 0) || null;
  const actionable = summary.confirmed_count || 0;
  if (actionable === 0 && !highestSeverity) return "";

  const newCount = findings.filter((f) => f.observation_state === "new").length;
  const recurringCount = findings.filter((f) => f.observation_state === "recurring").length;
  let riskFrame = "";
  if (comparisonStatus === "baseline_required") {
    riskFrame = "First scan for this configuration — no prior run to compare against.";
  } else if (comparisonStatus === "comparable") {
    if (newCount > 0 && recurringCount > 0)
      riskFrame = `${newCount} new finding${newCount !== 1 ? "s" : ""} alongside ${recurringCount} recurring.`;
    else if (newCount > 0)
      riskFrame = `${newCount} new finding${newCount !== 1 ? "s" : ""} not present in the previous scan.`;
    else if (recurringCount > 0)
      riskFrame = `All ${recurringCount} finding${recurringCount !== 1 ? "s" : ""} are recurring — no new risk introduced.`;
    else
      riskFrame = "No new or recurring findings detected.";
  }

  const sevLabel = highestSeverity
    ? highestSeverity.charAt(0).toUpperCase() + highestSeverity.slice(1)
    : null;

  return `<div class="priority-block">
    <div class="priority-block-title">What needs attention</div>
    <div class="priority-block-body">
      ${sevLabel ? `<div class="priority-item priority-sev-${highestSeverity}"><span class="priority-item-label">Highest severity</span><span class="priority-item-value">${escapeHtml(sevLabel)}</span></div>` : ""}
      <div class="priority-item"><span class="priority-item-label">Actionable findings</span><span class="priority-item-value">${actionable}</span></div>
      ${riskFrame ? `<div class="priority-item"><span class="priority-item-label">Risk framing</span><span class="priority-item-value">${escapeHtml(riskFrame)}</span></div>` : ""}
    </div>
  </div>`;
}

function _bizChip(label, value, variant) {
  return `<span class="biz-chip biz-chip-${escapeHtml(variant)}" title="${escapeHtml(label)}"><span class="biz-chip-label">${escapeHtml(label)}</span><span class="biz-chip-value">${escapeHtml(value)}</span></span>`;
}

function _bizInsightChips(insight) {
  const likeVariant = { High: "high", Medium: "medium", Low: "low" }[insight.exploitLikelihood] || "low";
  const priVariant  = { Immediate: "critical", High: "high", Normal: "medium", Low: "low" }[insight.fixPriority] || "low";
  const effortVariant = { Quick: "quick", Moderate: "moderate", Complex: "complex" }[insight.fixEffort] || "moderate";
  return [
    _bizChip("Exploit Likelihood", insight.exploitLikelihood, likeVariant),
    _bizChip("Fix Priority",       insight.fixPriority,       priVariant),
    _bizChip("Fix Effort",         insight.fixEffort,         effortVariant),
  ].join("");
}

// Determine whether a finding represents a deduplicated group of items
// (e.g. the passive scanner emits one "cookie.missing_secure" finding that
// covers N cookies). Returns the dedup-aware title, full item list, and the
// noun to use in the expandable summary. Falls back to {count: 1, items: []}
// for non-grouped findings.
function computeDedupInfo(finding) {
  const meta = finding?.metadata || {};
  let items = Array.isArray(meta.evidence_items) ? meta.evidence_items.filter(Boolean).map(String) : [];
  // Backstop for older scans that don't have evidence_items in metadata:
  // try to recover the list from the truncated evidence string.
  if (!items.length && typeof finding.evidence === "string") {
    const cleaned = finding.evidence.replace(/\s+…\s+\(\+\d+\s+more\)\s*$/i, "").trim();
    if (cleaned) {
      items = cleaned.split(",").map((s) => s.trim()).filter(Boolean);
    }
  }
  const count = Number(meta.evidence_count) || items.length || 1;
  const ruleId = String(finding.rule_id || "");
  const isCookie = ruleId.startsWith("cookie.");
  let dedupTitle = "";
  let noun = "items";
  if (isCookie && count >= 2) {
    noun = "cookies";
    if (ruleId === "cookie.missing_secure") dedupTitle = `${count} cookies missing Secure flag`;
    else if (ruleId === "cookie.missing_httponly") dedupTitle = `${count} cookies missing HttpOnly flag`;
    else if (ruleId === "cookie.missing_samesite") dedupTitle = `${count} cookies missing SameSite attribute`;
    else dedupTitle = `${count} cookies — ${finding.title}`;
  } else if (count >= 2) {
    noun = "items";
  }
  return { title: dedupTitle, count, items, noun };
}

// ─────────────────────────────────────────────────────────────────────────────
// Operator-grade Technical Finding Card
// Pure presentation: renders ONLY fields that exist on the finding. Reuses
// existing data (metadata, evidence, recommendation, ai_suggestion). The
// per-category templates for technical_impact / root_cause / validation are
// fixed translation strings — NOT new analysis. Sections are OMITTED cleanly
// when neither a source field nor a category template exists, rather than
// falling back to invented severity-based assertions.
// Visible only when body.audience-technical (data-audience-only="technical").
// ─────────────────────────────────────────────────────────────────────────────
const _TECH_BY_CATEGORY = {
  headers: {
    // Category-level fallback: used only when finding.rule_id is not in
    // byRule below (i.e. a future headers rule we have not yet templated).
    // Deliberately conservative — names only what the evidence "header
    // absent" supports, with no header-specific prescription.
    impact: "A security-relevant response header is absent on the affected response. The browser-side protection that header normally activates is not in effect for this response.",
    cause: "The response from the affected URL was served without the header by the responsible layer (application code, framework middleware, reverse proxy, or CDN).",
    remediation: "Emit the missing header on every response from the affected origin, set at whichever layer (edge, proxy, framework middleware, or application) owns response composition for this route.",
    validation: "Re-fetch the affected URL and confirm the response carries the header with a non-empty, spec-conformant value: curl -sI {url}",
    // Per-rule_id refinements grounded in:
    //   - the actual scanner evidence ("header absent")
    //   - the spec-defined behaviour of the specific named header
    //   - finding.url (substituted into validation as a copy-pasteable curl)
    // No claim made beyond what absence of that one header implies.
    byRule: {
      "header.missing_hsts": {
        impact: "HTTPS responses from the affected URL do not carry Strict-Transport-Security. The browser is not instructed to refuse future plaintext HTTP requests to this origin, so a user navigating via http:// — or a request rewritten by an on-path attacker on the first hop — can complete in plaintext (SSL-stripping). The exposure is bounded to clients that have not previously received and cached an HSTS policy from this origin.",
        cause: "The HTTPS response from the affected URL was served without a Strict-Transport-Security response header.",
        remediation: "On the HTTPS listener for this origin, add the response header: Strict-Transport-Security: max-age=31536000; includeSubDomains. Only enable includeSubDomains once every subdomain is reachable over HTTPS. Add the preload directive only after the origin is submitted to and accepted by the HSTS preload list.",
        validation: "curl -sI {url} | grep -i '^strict-transport-security:' returns a header line whose value contains a numeric max-age (and includeSubDomains if subdomains are in scope).",
      },
      "header.missing_csp": {
        impact: "The response from the affected URL carries no Content-Security-Policy. The browser applies no source restriction to script, style, frame, object, or connect, so any HTML-injection or stored-XSS sink reachable from this response renders attacker-controlled script under this origin's privileges.",
        cause: "The response from the affected URL was served without a Content-Security-Policy response header.",
        remediation: "Stage the policy in Report-Only first to surface real violations without breaking the page: Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; report-uri /csp-report. Review the reports, narrow or expand source lists per the report data, then switch the header name to Content-Security-Policy (enforcing) with the same directives.",
        validation: "curl -sI {url} | grep -i '^content-security-policy:' returns a header whose value (a) is non-empty, (b) contains no '*' source for script-src/default-src, and (c) contains neither 'unsafe-inline' nor 'unsafe-eval' in script-src.",
      },
      "header.missing_xfo": {
        impact: "The response from the affected URL can be embedded in a third-party <iframe>. An attacker can frame the page on a hostile origin and overlay UI to perform clickjacking against an authenticated user (e.g. trick the user into clicking a state-changing control while the framed page renders behind a decoy).",
        cause: "The response from the affected URL was served with neither X-Frame-Options nor an equivalent CSP frame-ancestors directive.",
        remediation: "Return X-Frame-Options: DENY for endpoints that must never be framed, or X-Frame-Options: SAMEORIGIN for same-origin embedding. The forward-compatible equivalent is the CSP directive frame-ancestors 'none' (or 'self'); when CSP enforces frame-ancestors, X-Frame-Options can be omitted.",
        validation: "curl -sI {url} | grep -iE '^(x-frame-options:|content-security-policy:)' shows either an X-Frame-Options header with DENY/SAMEORIGIN or a Content-Security-Policy whose value contains a frame-ancestors directive that excludes third-party origins.",
      },
      "header.missing_xcto": {
        impact: "The response from the affected URL is served without X-Content-Type-Options: nosniff. Browsers fall back to MIME sniffing on responses whose Content-Type is missing, generic, or contradicts the body, raising the chance that user-uploaded or stored content is interpreted as an executable type (script, HTML).",
        cause: "The response from the affected URL was served without an X-Content-Type-Options response header.",
        remediation: "Return X-Content-Type-Options: nosniff on every response. Emit it at the edge or in framework middleware so static and dynamic responses inherit it; do not add it per-route.",
        validation: "curl -sI {url} | grep -i '^x-content-type-options:' returns the value nosniff.",
      },
      "header.missing_referrer_policy": {
        impact: "The response from the affected URL is served without a Referrer-Policy. The browser falls back to its built-in default, which on older clients can attach the full referring URL — including path and query string — to outbound navigations and sub-resource requests reaching third-party origins linked from the page.",
        cause: "The response from the affected URL was served without a Referrer-Policy response header.",
        remediation: "Return Referrer-Policy: strict-origin-when-cross-origin for general pages. For endpoints whose URL itself encodes sensitive data (tokens, account identifiers in path or query), return Referrer-Policy: no-referrer instead.",
        validation: "curl -sI {url} | grep -i '^referrer-policy:' returns one of the spec-defined policy tokens (no-referrer, strict-origin, strict-origin-when-cross-origin, same-origin).",
      },
    },
  },
  cookies: {
    // Category-level fallback for any cookie.* rule_id without a byRule
    // override. Deliberately neutral: it does not assume the cookie
    // carries session authority, does not assume the user is
    // authenticated, and does not assert any specific attack outcome.
    impact: "A Set-Cookie attribute that the scanner expects on the affected cookie is absent. Reachable consequence depends on which attribute is missing and on what authority the cookie carries — neither is asserted here beyond the scanner's evidence.",
    cause: "The Set-Cookie response header for the affected cookie is issued without the attribute the scanner flagged in this finding.",
    remediation: "Add only the specific Set-Cookie attribute flagged in this finding to the affected cookie's response header. Do not bundle unrelated cookie or session changes.",
    validation: "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' — confirm each Set-Cookie line for the affected cookie carries the attribute the finding flagged. Browser dev tools (Network → Headers → Set-Cookie) show the same data.",
    byRule: {
      // Set-Cookie issued without the Secure attribute.
      "cookie.missing_secure": {
        impact: "Cookie on the affected response is issued without the Secure attribute. If a request to this origin is ever made over plaintext HTTP, the browser will attach the cookie to that request and an on-path observer of the request can read its value. Reachable consequence depends on what authority the cookie carries — not asserted here beyond the scanner's evidence.",
        cause: "The Set-Cookie response header for this cookie is issued without the Secure attribute on the affected issuance path.",
        remediation: "Append Secure to the Set-Cookie response header for this cookie. No other Set-Cookie attributes are implied by this finding.",
        validation: "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | grep -iE '(^|;[[:space:]]*)Secure([[:space:]]*;|[[:space:]]*$)' && echo PASS || echo FAIL — PASS only when every Set-Cookie line for the affected cookie carries the Secure attribute. Browser dev tools (Network → Headers → Set-Cookie) show the same data.",
      },
      // Set-Cookie issued without the HttpOnly attribute.
      "cookie.missing_httponly": {
        impact: "Cookie on the affected response is issued without the HttpOnly attribute. Same-origin JavaScript can therefore read the cookie value via document.cookie. Reachable consequence depends on what authority the cookie carries and on whether script-execution paths exist on the origin — neither is asserted here beyond the scanner's evidence.",
        cause: "The Set-Cookie response header for this cookie is issued without the HttpOnly attribute on the affected issuance path.",
        remediation: "Append HttpOnly to the Set-Cookie response header for this cookie. No other Set-Cookie attributes are implied by this finding.",
        validation: "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | grep -iE '(^|;[[:space:]]*)HttpOnly([[:space:]]*;|[[:space:]]*$)' && echo PASS || echo FAIL — PASS only when every Set-Cookie line for the affected cookie carries the HttpOnly attribute. Browser dev tools (Network → Headers → Set-Cookie) show the same data.",
      },
      // Set-Cookie issued without an explicit SameSite attribute.
      "cookie.missing_samesite": {
        impact: "Cookie on the affected response is issued without an explicit SameSite attribute. This removes one of the protections that limits cross-site request execution: the browser may attach the cookie to requests originating from other sites depending on the browser's default SameSite policy. Reachable consequence depends on what authority the cookie carries — not asserted here beyond the scanner's evidence.",
        cause: "The Set-Cookie response header for this cookie is issued without the SameSite attribute on the affected issuance path.",
        remediation: "Set the SameSite attribute explicitly on the Set-Cookie response header for this cookie (SameSite=Lax, SameSite=Strict, or SameSite=None; Secure — the value depends on the cookie's intended cross-site usage and is not asserted by this finding). No other Set-Cookie attributes are implied by this finding.",
        validation: "curl -s -D - {url} -o /dev/null | grep -i '^set-cookie:' | grep -iE '(^|;[[:space:]]*)SameSite=' && echo PASS || echo FAIL — PASS only when every Set-Cookie line for the affected cookie carries an explicit SameSite= attribute. Browser dev tools (Network → Headers → Set-Cookie) show the same data.",
      },
    },
  },
  session: {
    impact: "Session-handling defect on the affected boundary. Depending on the specific weakness, this enables session fixation (a pre-set session ID survives the privilege transition), session theft (the token is reachable from JavaScript, URL, or Referer), or session replay (no rotation across the privilege boundary).",
    cause: "Session ID is not regenerated at the privilege boundary, the session cookie is missing one of HttpOnly / Secure / SameSite, or the token is transported in a URL/query/Referer where it can be logged.",
    remediation: "Regenerate the session ID at every privilege transition (login, role change, MFA step-up). Issue the session cookie with HttpOnly; Secure; SameSite=Lax. Carry the token in the cookie only — never in URL, query string, or fragment.",
    validation: "Re-test: the session identifier value changes after login, the Set-Cookie carries the required attributes, and no session token appears in URL / query / Referer in any captured request.",
  },
  tls: {
    // Category-level fallback. Used only for TLS rule_ids that do not have
    // a byRule override (e.g. testssl.* generic findings). Deliberately
    // neutral: it does not list multiple failure modes in one sentence and
    // it does not assume which TLS property the finding flagged.
    impact: "TLS configuration on the affected endpoint deviates from the current baseline for the specific property flagged in this finding. Reachable consequence depends on which property is non-conformant and is not asserted here beyond the scanner's evidence.",
    cause: "Configuration on the TLS terminator (origin, load balancer, or CDN) does not match the current baseline for the property the scanner flagged in this finding.",
    remediation: "Apply the fix that corresponds to the specific TLS property flagged in this finding (protocol version, cipher suite, or certificate). Do not bundle unrelated TLS changes — address only what was reported.",
    validation: "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); PORT=$(printf %s {url} | sed -E 's#https?://[^:/]+:?([0-9]*).*#\\1#'); echo | openssl s_client -connect \"$HOST:${PORT:-443}\" -servername \"$HOST\" </dev/null 2>/dev/null | grep -E 'Protocol|Cipher|Verify return code' — read the printed Protocol / Cipher / Verify return code lines and confirm the line corresponding to the property flagged in this finding now satisfies the baseline (e.g. Protocol = TLSv1.2 / TLSv1.3, Cipher excludes the flagged suite, Verify return code = 0). Do not infer PASS for properties the finding did not flag.",
    byRule: {
      // No certificate presented during the TLS handshake on the listener.
      "tls.no_certificate": {
        impact: "Affected HTTPS listener does not present a server certificate during the TLS handshake. The handshake therefore cannot complete and conforming clients cannot establish a trusted channel to this endpoint.",
        cause: "The HTTPS listener on the affected origin is bound without a server certificate for the requested SNI hostname.",
        remediation: "Bind a server certificate that matches the requested hostname to the HTTPS listener on the affected origin. No protocol or cipher change is implied by this finding.",
        validation: "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); PORT=$(printf %s {url} | sed -E 's#https?://[^:/]+:?([0-9]*).*#\\1#'); echo | openssl s_client -connect \"$HOST:${PORT:-443}\" -servername \"$HOST\" </dev/null 2>/dev/null | openssl x509 -noout -subject && echo PASS || echo FAIL — PASS only when a certificate is presented.",
      },
      // Current leaf certificate's notAfter is in the past.
      "tls.certificate_expired": {
        impact: "Certificate presented on the affected endpoint is past its notAfter date. Conforming clients reject the handshake or display a hard trust error.",
        cause: "The current leaf certificate served by the affected listener has a notAfter date in the past; renewal did not complete before expiry.",
        remediation: "Re-issue the leaf certificate for the affected hostname and deploy it to the listener. Repair the renewal automation (ACME / cert-manager / vendor pipeline) so the gap does not recur. Protocol and cipher configuration are not in scope of this finding.",
        validation: "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); echo | openssl s_client -connect \"$HOST:443\" -servername \"$HOST\" </dev/null 2>/dev/null | openssl x509 -noout -checkend 0 && echo PASS || echo FAIL — PASS only when the served certificate is currently valid.",
      },
      // Renewal-warning window: cert still valid but expiring imminently.
      "tls.certificate_expiring_soon": {
        impact: "Certificate on the affected endpoint expires within the renewal-warning window. The listener still completes handshakes today; without renewal before notAfter it will start failing them for conforming clients.",
        cause: "Renewal of the leaf certificate served by the affected listener has not yet completed and the current certificate is approaching its notAfter date.",
        remediation: "Trigger a renewal cycle for the affected certificate now and verify the renewal automation succeeded end-to-end. No protocol or cipher change is implied by this finding.",
        validation: "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); echo | openssl s_client -connect \"$HOST:443\" -servername \"$HOST\" </dev/null 2>/dev/null | openssl x509 -noout -checkend 2592000 && echo PASS || echo FAIL — PASS only when the served certificate is valid for at least 30 more days.",
      },
      // Chain does not validate against the system trust store.
      "tls.certificate_invalid": {
        impact: "Certificate chain presented on the affected endpoint does not validate against the system trust store. Conforming clients reject the handshake or surface a trust warning to the user.",
        cause: "The certificate chain served by the affected listener fails standard trust-store validation for the requested hostname. The specific sub-case is not asserted here beyond the scanner's evidence — inspect the chain returned by the listener to determine which.",
        remediation: "Inspect the chain returned by the affected listener (for example with openssl s_client -showcerts) to determine which validation step fails, then apply only the fix that corresponds to the observed sub-case. No protocol or cipher change is implied by this finding.",
        validation: "HOST=$(printf %s {url} | sed -E 's#https?://([^/:]+).*#\\1#'); PORT=$(printf %s {url} | sed -E 's#https?://[^:/]+:?([0-9]*).*#\\1#'); echo | openssl s_client -connect \"$HOST:${PORT:-443}\" -servername \"$HOST\" -verify_return_error </dev/null 2>&1 | grep -E 'Verify return code: 0 \\(ok\\)' && echo PASS || echo FAIL — PASS only when the chain validates end-to-end.",
      },
    },
  },
  transport: {
    impact: "Endpoint is reachable over plaintext HTTP, or its TLS configuration permits a plaintext-fallback path. An on-path attacker on any hop the request crosses can observe and modify the request and response, including any credentials or session cookies in flight.",
    cause: "Affected origin serves the route on port 80 without redirecting to HTTPS, or its HTTPS configuration permits an insecure protocol/cipher that lets a downgrade succeed.",
    remediation: "301-redirect HTTP → HTTPS at the edge for every path on the affected origin. Set HSTS with includeSubDomains (and preload after verification). Disable TLS < 1.2 on the HTTPS listener.",
    validation: "Request the endpoint over http:// and confirm a 301/308 to https://. Confirm the HTTPS response carries the HSTS header.",
  },
  "content-exposure": {
    impact: "Sensitive artifact is reachable from the public origin without authentication on the path observed. Direct data exposure for that path (typical examples: backup files, .git, .env, source maps, debug consoles, internal API docs, raw stack traces).",
    cause: "Web server / framework serves the path without an access check, or the deployment artifact pipeline did not strip the file from the production bundle.",
    remediation: "Return 404 (or 403) for the affected path at the edge or framework layer. Remove the artifact from the deployed bundle. Add the path pattern to a deny-list in the build/deploy pipeline so the regression is caught at release time.",
    validation: "Re-fetch the affected URL and confirm a 404 (or 403) response with no leaked content in the body.",
  },
  "info-disclosure": {
    impact: "Response body or response headers expose runtime, dependency, or internal-state material that narrows attacker reconnaissance to the specific stack and surfaces hidden routes — typical leak categories: server / framework version banners, dependency version strings, stack traces, internal hostnames or file paths, debug output, accidental config or token values.",
    cause: "Response handler emits internal state in production (default error page, debug middleware enabled, banner header not stripped), or templates/headers were not redacted before deployment.",
    remediation: "Strip server-identifying response headers (Server, X-Powered-By, X-AspNet-Version, framework banners) at the edge or framework layer. Replace verbose error pages with generic responses in production. Gate any diagnostic / introspection surface behind authentication, or remove it from the production build.",
    validation: "Re-fetch the affected response and confirm the leaked headers / strings / stack frames are absent from both headers and body.",
  },
  forms: {
    impact: "Form-handling defect on the affected route. Specific exposed action depends on which control is missing: no CSRF token → cross-site state change executed with the victim's session; no Origin/Referer enforcement → same outcome via fetch; no server-side field validation → parameter tampering bypasses client-side rules; missing throttling on auth-adjacent forms → credential stuffing / enumeration.",
    cause: "Form handler does not enforce one of: per-session CSRF token validation, Origin/Referer match against an allow-list, server-side field allow-list, or per-account/per-IP throttling on the action.",
    remediation: "Issue and validate a per-session CSRF token on every state-changing submission. Reject submissions whose Origin/Referer is not on the allow-list. Validate every accepted field server-side against a typed schema (do not trust hidden inputs). Throttle credential / reset / signup endpoints per account and per IP.",
    validation: "Re-test the affected form: submission without a valid CSRF token returns 403; submission from a foreign Origin is rejected before any state change; tampered fields outside the schema are rejected; throttled endpoints return 429 after the configured threshold.",
  },
  fingerprinting: {
    impact: "Stack, framework, or dependency version is disclosed on the affected response — narrows the attacker's exploit search to known CVEs for the disclosed components and shortens the reconnaissance phase. Does not, on its own, grant access.",
    cause: "Server, framework, or library emits version information in response headers, default error pages, static asset paths, or generated comments.",
    remediation: "Strip version-bearing response headers (Server, X-Powered-By, X-AspNet-Version, X-Generator) at the edge or framework layer. Replace default error pages with generic templates. Remove version comments from generated HTML / JS bundles.",
    validation: "Re-fetch a representative response and confirm the version-disclosing headers and body strings are absent.",
  },
  metadata: {
    impact: "Standard discovery file at the affected well-known path is missing or stale. The defensive surface that file would normally provide is not in effect — for security.txt this is responsible-disclosure intake, for robots.txt this is crawl-control hinting, for other /.well-known/* paths it is the protocol the RFC defines.",
    cause: "The file is not deployed at the affected path, or its contents are out of date for the format the path's RFC requires.",
    remediation: "Publish (or refresh) the file at the affected path with values that conform to the format its RFC defines. For /.well-known/security.txt this means current Contact, future-dated Expires, and Canonical (RFC 9116). Review on the same cadence as the underlying contact / policy data.",
    validation: "Re-fetch the affected path and confirm a 200 response with content that parses against the format the relevant RFC defines (e.g. for security.txt: Contact present, Expires future-dated).",
  },
};

// Per-category template lookup. If the category entry exposes a `byRule`
// dict, a per-rule_id override wins over the category-level string. The
// {url} placeholder is substituted with the finding's affected URL,
// shell-quoted so the operator can paste the validation command as-is.
// Returns "" when neither a per-rule nor category-level template exists.
function _shellQuote(s) {
  return "'" + String(s == null ? "" : s).replace(/'/g, "'\\''") + "'";
}
// Categories whose findings are anchored to a filesystem / artifact path
// (not a route). Used by _operatorPinpointRows to render meta.path under
// "Affected file" instead of mis-labelling it as "Affected route".
const _PATH_BASED_CATEGORIES = new Set([
  "content-exposure",
  "info-disclosure",
  "metadata",
]);

// One-shot dev warning per unmapped category. Gated on
// window.SITEWATCH_DEBUG so it never fires for end users.
const _UNMAPPED_CAT_WARNED = new Set();
function _warnUnmappedCategory(cat) {
  if (typeof window === "undefined" || !window.SITEWATCH_DEBUG) return;
  if (!cat || _UNMAPPED_CAT_WARNED.has(cat)) return;
  _UNMAPPED_CAT_WARNED.add(cat);
  // eslint-disable-next-line no-console
  console.warn(`[SiteWatch] no _TECH_BY_CATEGORY entry for category="${cat}"`);
}

function _techField(finding, key) {
  const cat = String(finding.category || "").toLowerCase();
  const entry = _TECH_BY_CATEGORY[cat];
  if (!entry) {
    if (cat) _warnUnmappedCategory(cat);
    return "";
  }
  const rid = String(finding.rule_id || "");
  let raw = "";
  if (entry.byRule && entry.byRule[rid] && entry.byRule[rid][key]) {
    raw = entry.byRule[rid][key];
  } else if (entry[key]) {
    raw = entry[key];
  }
  if (!raw) return "";
  if (raw.indexOf("{url}") !== -1) {
    raw = raw.split("{url}").join(_shellQuote(finding.url));
  }
  return raw;
}

// Each helper PREFERS scanner-/finding-native fields when present and
// only falls back to the per-category translation template. Returns ""
// when neither source applies — the render path then omits that section
// cleanly. We never invent severity-based assertions that the underlying
// finding does not actually support. Buyer-facing fields (meta.impact,
// finding.recommendation) are NEVER consulted in the technical surface.
function _operatorImpact(finding) {
  const meta = finding.metadata || {};
  // Trust order: scanner-native technical impact, then category template.
  // meta.impact is buyer/executive copy elsewhere — deliberately excluded.
  const native = meta.technical_impact;
  if (native && String(native).trim()) return String(native).trim();
  return _techField(finding, "impact");
}

function _operatorRootCause(finding) {
  const meta = finding.metadata || {};
  if (meta.root_cause && String(meta.root_cause).trim()) {
    return String(meta.root_cause).trim();
  }
  return _techField(finding, "cause");
}

// Returns { text, source } where source is one of:
//   "scanner"  — metadata.remediation (scanner-native, highest trust)
//   "template" — _TECH_BY_CATEGORY entry (curated static text)
//   "ai"       — parseAiSuggestion(...).how_to_fix (last-resort, badged)
//   null       — nothing applicable; renderer omits the section
// finding.recommendation is buyer-facing and is intentionally NOT used.
function _operatorRemediation(finding) {
  const meta = finding.metadata || {};
  if (meta.remediation && String(meta.remediation).trim()) {
    return { text: String(meta.remediation).trim(), source: "scanner" };
  }
  const tpl = _techField(finding, "remediation");
  if (tpl) return { text: tpl, source: "template" };
  const sug = parseAiSuggestion(finding.ai_suggestion);
  if (sug && sug.how_to_fix && sug.how_to_fix.trim()) {
    return { text: sug.how_to_fix.trim(), source: "ai" };
  }
  return { text: "", source: null };
}

function _operatorValidation(finding) {
  const meta = finding.metadata || {};
  const native = meta.validation || meta.how_to_verify || meta.verification;
  if (native && String(native).trim()) return String(native).trim();
  return _techField(finding, "validation");
}

// Scanner-native references (CWE/OWASP/MDN URLs etc.). Returns
// { items, hiddenCount } where items is a deduplicated list (by
// label+href), capped at REF_CAP. hiddenCount tells the renderer how
// many additional unique references were trimmed.
const _OPERATOR_REF_CAP = 6;
function _operatorReferences(finding) {
  const meta = finding.metadata || {};
  const raw = meta.references;
  if (!raw) return { items: [], hiddenCount: 0 };
  const incoming = Array.isArray(raw) ? raw : [raw];
  const seen = new Set();
  const dedup = [];
  for (const it of incoming) {
    if (it == null) continue;
    let label = "", href = "";
    if (typeof it === "string") {
      label = it.trim();
    } else if (typeof it === "object") {
      label = String(it.title || it.label || it.name || it.url || it.href || "").trim();
      href = String(it.url || it.href || "").trim();
    }
    if (!label) continue;
    if (!href && /^https?:\/\//i.test(label)) href = label;
    if (href && !/^https?:\/\//i.test(href)) href = "";
    const key = label + "\u0000" + href;
    if (seen.has(key)) continue;
    seen.add(key);
    dedup.push({ label, href });
  }
  if (dedup.length <= _OPERATOR_REF_CAP) {
    return { items: dedup, hiddenCount: 0 };
  }
  return {
    items: dedup.slice(0, _OPERATOR_REF_CAP),
    hiddenCount: dedup.length - _OPERATOR_REF_CAP,
  };
}

function _operatorPinpointRows(finding) {
  const meta = finding.metadata || {};
  const fpc = meta.fingerprint_context || {};
  const cat = String(finding.category || "").toLowerCase();
  const isPathCat = _PATH_BASED_CATEGORIES.has(cat);
  const rows = [];
  const push = (label, value) => {
    if (value == null) return;
    const v = Array.isArray(value) ? value.join(", ") : String(value);
    const trimmed = v.trim();
    if (trimmed) rows.push({ label, value: trimmed });
  };
  push("Affected asset", finding.asset_name);
  push("Affected URL", finding.url);
  push("HTTP method", meta.method || meta.http_method);
  // meta.path is ambiguous: a route in some scanners, a filesystem /
  // artifact path in path-based categories. Route merge no longer
  // includes meta.path; the path-based file row picks it up below.
  push("Affected route", meta.endpoint || meta.route || fpc.location);
  if (isPathCat) {
    push("Affected file", meta.path || meta.file || meta.artifact_path);
  }
  push("Affected parameter", meta.parameter || fpc.parameter);
  push("Affected header", meta.header || meta.header_name || fpc.header);
  push("Affected cookie", meta.cookie || meta.cookie_name || fpc.cookie);
  push("Response status", meta.status_code);
  push("Content-Type", meta.response_type || meta.content_type);
  push("Scanner", finding.source_scanner || finding.scanner);
  push("Rule ID", finding.rule_id);
  push("CWE", meta.cwe);
  push("CVSS", meta.cvss);
  return rows;
}

// Pinpoint is suppressed when it would only show the asset name —
// that is decoration, not evidence. Requires at least one row beyond
// "Affected asset".
function _pinpointHasEvidence(rows) {
  if (!rows || rows.length === 0) return false;
  if (rows.length === 1 && rows[0].label === "Affected asset") return false;
  return true;
}

function _renderTechnicalCard(finding) {
  // D1: defense-in-depth — never emit operator-grade HTML when the
  // active audience is not "technical". CSS hiding alone is not
  // sufficient (CSS may fail to load, the audience class may be
  // missing on body, or DOM may be inspected/printed by a buyer).
  if (typeof _currentAudience === "function" && _currentAudience() !== "technical") {
    return "";
  }
  const rows = _operatorPinpointRows(finding);
  const pinpointHtml = _pinpointHasEvidence(rows)
    ? `<dl class="finding-tech-pinpoint">
         ${rows.map((r) => `<div><dt>${escapeHtml(r.label)}</dt><dd>${escapeHtml(r.value)}</dd></div>`).join("")}
       </dl>`
    : "";
  const refs = _operatorReferences(finding);
  const refsHtml = refs.items.length
    ? `<div class="finding-tech-section">
         <span class="finding-tech-label">References</span>
         <ul class="finding-tech-refs">
           ${refs.items.map((r) => r.href
             ? `<li><a href="${escapeHtml(r.href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.label)}</a></li>`
             : `<li>${escapeHtml(r.label)}</li>`).join("")}
           ${refs.hiddenCount > 0 ? `<li class="finding-tech-refs-more">+${refs.hiddenCount} more</li>` : ""}
         </ul>
       </div>`
    : "";
  const impact = _operatorImpact(finding);
  const cause = _operatorRootCause(finding);
  const remediation = _operatorRemediation(finding);
  const validation = _operatorValidation(finding);
  // Use <pre> only for genuinely multi-line / code-shaped content. Single-
  // sentence recommendations read better as a paragraph.
  const section = (label, body) => {
    if (!body) return "";
    const isMulti = body.indexOf("\n") !== -1;
    const inner = isMulti
      ? `<pre class="finding-tech-pre">${escapeHtml(body)}</pre>`
      : `<p>${escapeHtml(body)}</p>`;
    return `<div class="finding-tech-section"><span class="finding-tech-label">${escapeHtml(label)}</span>${inner}</div>`;
  };
  // Remediation has provenance: scanner | template | ai. AI text is the
  // last resort and is visibly badged so the operator can apply judgment.
  const renderRemediation = (rem) => {
    if (!rem || !rem.text) return "";
    const isMulti = rem.text.indexOf("\n") !== -1;
    const inner = isMulti
      ? `<pre class="finding-tech-pre">${escapeHtml(rem.text)}</pre>`
      : `<p>${escapeHtml(rem.text)}</p>`;
    const aiBadge = rem.source === "ai"
      ? ` <span class="tool-chip tool-chip-import finding-tech-ai-badge" title="Last-resort AI-generated remediation — verify before applying">AI-generated</span>`
      : "";
    return `<div class="finding-tech-section" data-source="${escapeHtml(rem.source || "")}">
      <span class="finding-tech-label">Remediation${aiBadge}</span>${inner}
    </div>`;
  };
  return `
    <div class="finding-tech-card" data-audience-only="technical" aria-label="Operator-grade technical detail">
      ${pinpointHtml ? `<div class="finding-tech-section"><span class="finding-tech-label">Pinpoint</span>${pinpointHtml}</div>` : ""}
      ${section("Technical impact", impact)}
      ${section("Root cause", cause)}
      ${renderRemediation(remediation)}
      ${section("Validation", validation)}
      ${refsHtml}
    </div>
  `;
}

function renderFindingCards(findings, emptyText) {
  if (!findings.length) {
    return `<p class="empty">${escapeHtml(emptyText)}</p>`;
  }
  return findings
    .map((finding) => {
      const stateClass = observationStateClass(finding.observation_state);
      const insight = findingBusinessInsight(finding);
      if (_reportCleanMode) {
        return `
        <article class="artifact ${stateClass} finding-card-clean" data-finding-row-id="${escapeHtml(String(finding.id || ""))}">
          <div class="finding-head">
            <div>
              <h3>${escapeHtml(finding.title)}</h3>
            </div>
            <div class="badge-stack">
              ${renderRiskPriorityBadge(insight.riskPriority)}
              ${scanTypeBadge(finding.scanner)}
              ${remediationStatusBadge(finding.remediation_status)}
              <span class="severity-impact-label severity-impact-${finding.severity || "info"}">${escapeHtml(severityImpactLabel(finding.severity))}</span>
              ${severityBadge(finding.severity)}
            </div>
          </div>
          <div class="finding-body">
            <div class="finding-biz-meta">
              ${_bizInsightChips(insight)}
            </div>
            ${renderComplianceChips(insight.compliance)}
            <div class="finding-field">
              <span class="finding-field-label">What this means</span>
              <p class="finding-field-text">${escapeHtml(finding.description)}</p>
            </div>
            <div class="finding-field">
              <span class="finding-field-label">Business impact</span>
              <p class="finding-field-text finding-biz-impact-text">${escapeHtml(insight.businessImpact)}</p>
            </div>
            <div class="finding-field">
              <span class="finding-field-label">What to do</span>
              <p class="finding-field-text">${escapeHtml(finding.recommendation || "No recommendation recorded.")}</p>
            </div>
            ${renderHowToFix(finding)}
          </div>
        </article>
      `;
      }
      const evidenceText = finding.evidence || "No evidence supplied.";
      const meta = finding.metadata || {};
      const pageCount = meta.page_count_affected || 1;
      const pagesChip = pageCount > 1
        ? `<span class="finding-pages-chip">${pageCount} pages</span>`
        : "";
      // Dedup grouping: if the backend collapsed multiple items (e.g. cookies)
      // into one finding, surface the count in the title and offer a
      // collapsible list of every affected item.
      const dedupInfo = computeDedupInfo(finding);
      const titleHtml = dedupInfo.title
        ? `<h3>${escapeHtml(dedupInfo.title)} <span class="finding-dedup-count">×${dedupInfo.count}</span></h3>`
        : `<h3>${escapeHtml(finding.title)}</h3>`;
      const affectedItemsHtml = dedupInfo.items.length > 1
        ? `<details class="finding-affected-items">
            <summary>Affected ${dedupInfo.noun} (${dedupInfo.count}) — show full list</summary>
            <ul class="finding-affected-list">
              ${dedupInfo.items.map((it) => `<li><code>${escapeHtml(it)}</code></li>`).join("")}
            </ul>
          </details>`
        : "";
      const evidenceCaptures = meta.evidence_captures || [];
      const evidenceCaptureHtml = evidenceCaptures.length > 0
        ? `<div class="finding-field">
            <span class="finding-field-label">Captured Evidence</span>
            <div class="evidence-captures">
              ${evidenceCaptures.map((cap) => {
                const hdrs = cap.response_headers || {};
                const hdrEntries = Object.entries(hdrs).slice(0, 8);
                const sourceLabel = cap.source === "both" ? "Static + JS" : (cap.source === "js_renderer" ? "JS Renderer" : "Static Fetch");
                const sourceClass = cap.source === "both" ? "js" : (cap.source === "js_renderer" ? "js" : "static");
                return `<div class="evidence-capture-item">
                  <div class="evidence-capture-header">
                    <span class="evidence-capture-url" title="${escapeHtml(cap.url || "")}">${escapeHtml((cap.url || "").substring(0, 80))}</span>
                    <span class="evidence-capture-source evidence-capture-source-${sourceClass}">${sourceLabel}</span>
                    ${cap.status_code ? `<span class="evidence-capture-status">${cap.status_code}</span>` : ""}
                  </div>
                  ${hdrEntries.length > 0 ? `<pre class="evidence-capture-headers">${hdrEntries.map(([k, v]) => escapeHtml(k + ": " + v)).join("\n")}</pre>` : ""}
                </div>`;
              }).join("")}
            </div>
          </div>`
        : "";
      return `
      <article class="artifact ${stateClass}" data-finding-row-id="${escapeHtml(String(finding.id || ""))}">
        <div class="finding-head">
          <div>
            ${titleHtml}
            <p class="muted finding-url">${escapeHtml(finding.url)}${pagesChip}</p>
          </div>
          <div class="badge-stack">
            ${renderRiskPriorityBadge(insight.riskPriority)}
            ${scanTypeBadge(finding.scanner)}
            ${finding.observation_state ? observationStateBadge(finding.observation_state) : ""}
            ${remediationStatusBadge(finding.remediation_status)}
            ${staleBadge(finding)}
            ${ownerBadge(finding)}
            ${ticketBadge(finding)}
            ${severityBadge(finding.severity)}
          </div>
        </div>
        <div class="finding-body">
          ${_renderTechnicalCard(finding)}
          <p class="finding-description" data-audience-hide="technical">${escapeHtml(finding.description)}</p>
          <div class="finding-biz-insight" data-audience-hide="technical">
            <div class="finding-biz-meta">
              ${_bizInsightChips(insight)}
            </div>
            ${renderComplianceChips(insight.compliance)}
            <p class="finding-biz-impact-text">${escapeHtml(insight.businessImpact)}</p>
          </div>
          <div class="finding-field">
            <span class="finding-field-label">Evidence</span>
            <pre class="finding-field-evidence">${escapeHtml(evidenceText)}</pre>
            ${affectedItemsHtml}
          </div>
          ${evidenceCaptureHtml}
          <div class="finding-field" data-audience-hide="technical">
            <span class="finding-field-label">Recommendation</span>
            <p class="finding-field-text">${escapeHtml(finding.recommendation || "No recommendation recorded.")}</p>
          </div>
          ${renderHowToFix(finding)}
          ${renderAiSuggestion(finding)}
          ${renderRemediationControls(finding)}
        </div>
      </article>
    `; })
    .join("");
}

function parseAiSuggestion(raw) {
  if (!raw) return null;
  try {
    const data = JSON.parse(raw);
    if (data && typeof data === "object") {
      return {
        what_this_means: String(data.what_this_means || ""),
        how_to_fix: String(data.how_to_fix || ""),
        example: String(data.example || ""),
      };
    }
  } catch (_) {
    return { what_this_means: "", how_to_fix: String(raw), example: "" };
  }
  return null;
}

function renderAiSuggestion(finding) {
  if (!hasPermission("finding.ai") && !finding.ai_suggestion) return "";
  const sug = parseAiSuggestion(finding.ai_suggestion);
  const editedBadge = finding.ai_edited
    ? `<span class="badge badge-ai-edited" title="Manually edited by ${escapeHtml(finding.ai_updated_by || "user")}">Edited</span>`
    : "";
  const generatedAt = finding.ai_generated_at
    ? `<span class="ai-meta">Updated ${escapeHtml(finding.ai_generated_at)}${finding.ai_model ? " · " + escapeHtml(finding.ai_model) : ""}</span>`
    : "";
  const canGenerate = hasPermission("finding.ai");
  const generateLabel = sug ? "Regenerate" : "AI Suggest Fix";
  const actions = canGenerate
    ? `<div class="ai-actions">
         <button type="button" class="btn-sm btn-ai-generate js-ai-generate" data-finding-id="${finding.id}">${generateLabel}</button>
         ${sug ? `<button type="button" class="btn-sm js-ai-edit" data-finding-id="${finding.id}">Edit</button>` : ""}
       </div>`
    : "";
  if (!sug) {
    return `
      <div class="finding-field finding-ai-block" data-ai-finding-id="${finding.id}">
        <div class="ai-header">
          <span class="finding-field-label">Recommended Fix (AI-assisted)</span>
          ${actions}
        </div>
        <p class="finding-field-text muted ai-empty">No AI suggestion yet${canGenerate ? ". Click \"AI Suggest Fix\" to generate one." : "."}</p>
      </div>`;
  }
  const exampleBlock = sug.example
    ? `<div class="ai-subfield">
         <span class="ai-sublabel">Example</span>
         <pre class="ai-example">${escapeHtml(sug.example)}</pre>
       </div>`
    : "";
  return `
    <div class="finding-field finding-ai-block" data-ai-finding-id="${finding.id}">
      <div class="ai-header">
        <span class="finding-field-label">Recommended Fix (AI-assisted)</span>
        ${editedBadge}
        ${generatedAt}
        ${actions}
      </div>
      <div class="ai-view">
        <div class="ai-subfield">
          <span class="ai-sublabel">What this means</span>
          <p class="ai-text">${escapeHtml(sug.what_this_means || "—")}</p>
        </div>
        <div class="ai-subfield">
          <span class="ai-sublabel">How to fix it</span>
          <p class="ai-text ai-text-pre">${escapeHtml(sug.how_to_fix || "—")}</p>
        </div>
        ${exampleBlock}
      </div>
    </div>`;
}

function remediationStatusBadge(status) {
  // Step 8 — labels for the full status enum, including the two automation
  // outcomes (`verified`/`regressed`) and the user-set `accepted_risk`. Any
  // unknown value falls back to the literal string so future statuses still
  // render legibly instead of being silently relabeled "Open".
  const labels = {
    open: "Open",
    in_progress: "In Progress",
    fixed: "Fixed",
    verified: "Verified",
    regressed: "Regressed",
    accepted_risk: "Accepted Risk",
    false_positive: "False Positive",
  };
  const key = status || "open";
  const label = labels[key] || key.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  return `<span class="badge badge-remediation badge-rs-${key}">${label}</span>`;
}

function staleBadge(finding) {
  if (!finding.is_stale) return "";
  const days = finding.stale_days || 0;
  const sev = (finding.severity || "info").toLowerCase();
  const urgentClass = (sev === "critical" || sev === "high") ? "stale-urgent" : "";
  return `<span class="badge badge-stale ${urgentClass}" title="Stale: ${days} days without resolution">${days}d stale</span>`;
}

function ownerBadge(finding) {
  const name = finding.assignee_name || finding.assignee || "";
  if (!name) return "";
  return `<span class="badge badge-owner" title="${escapeHtml(finding.assignee_email || "")}">${escapeHtml(name)}</span>`;
}

function ticketBadge(finding) {
  const key = finding.ticket_key || finding.ticket_id || "";
  if (!key) return "";
  const provider = escapeHtml((finding.ticket_provider || "").toUpperCase());
  const status = finding.ticket_status_cached ? ` (${escapeHtml(finding.ticket_status_cached)})` : "";
  const url = finding.ticket_url || "";
  if (url) return `<a href="${escapeHtml(url)}" target="_blank" rel="noopener" class="badge badge-ticket" title="Open ticket">${provider} ${escapeHtml(key)}${status}</a>`;
  return `<span class="badge badge-ticket">${provider} ${escapeHtml(key)}${status}</span>`;
}

// Step 8 — Executive remediation tile on the dashboard. Reads from the
// `/api/dashboard` payload's new `remediation_widget` block. Hidden when
// nothing is open so first-run dashboards stay clean.
function renderRemediationWidget(widget) {
  const el = document.getElementById("remediation-widget");
  if (!el) return;
  if (!widget || typeof widget !== "object" || !widget.open_count) {
    el.innerHTML = "";
    el.style.display = "none";
    return;
  }
  const trend = String(widget.trend || "flat");
  const trendArrow = trend === "improving" ? "↓" : trend === "worsening" ? "↑" : "→";
  const trendLabel = trend === "improving" ? "Improving" : trend === "worsening" ? "Worsening" : "Flat";
  const exposure = String(widget.identity_exposure_level || "low");
  const regressedHtml = widget.regressed_count
    ? `<span class="rem-widget-regressed" title="Previously-fixed findings have reappeared">${widget.regressed_count} regressed</span>` : "";
  el.style.display = "";
  el.innerHTML = `
    <div class="rem-widget" role="region" aria-label="Remediation status">
      <div class="rem-widget-tile">
        <span class="rem-widget-label">Open issues</span>
        <strong class="rem-widget-value">${Number(widget.open_count) || 0}</strong>
        ${regressedHtml}
      </div>
      <div class="rem-widget-tile">
        <span class="rem-widget-label">Critical &amp; High</span>
        <strong class="rem-widget-value rem-widget-critical">${Number(widget.critical_count) || 0}</strong>
      </div>
      <div class="rem-widget-tile">
        <span class="rem-widget-label">Identity exposure</span>
        <strong class="rem-widget-value rem-widget-exposure-${exposure}">${exposure.toUpperCase()}</strong>
      </div>
      <div class="rem-widget-tile">
        <span class="rem-widget-label">Trend</span>
        <strong class="rem-widget-value rem-widget-trend-${trend}">${trendArrow} ${trendLabel}</strong>
      </div>
      <button type="button" class="btn-sm rem-widget-cta" data-rem-widget-goto="section-tasks">Open tasks</button>
    </div>
  `;
  const cta = el.querySelector("[data-rem-widget-goto]");
  if (cta) cta.addEventListener("click", () => navigateTo("section-tasks"));
}

// Step 8 — On-screen "Recommended Actions" block, mirrored from the PDF.
// Renders the `top_actions` array from /api/scans/{id}.
// Part 4 — "Fix these in order". Ranks the top 3 actionable findings
// directly from the scan's findings list and renders them with an
// expandable "Show fix" panel and a one-click "Copy fix summary" button
// for sharing with a developer. Reuses impactExplanation() for the
// business-impact line and FINDING_HOW_TO_FIX for structured guidance.
const _SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
function _rankFinding(f) {
  const sev = _SEV_RANK[String(f.severity || "info").toLowerCase()] || 0;
  // Prefer new findings over recurring/resolved when severity ties.
  const stateBoost = f.observation_state === "new" ? 0.3
                   : f.observation_state === "recurring" ? 0.1
                   : 0;
  return sev + stateBoost;
}
// Persistent "Copied ✓" memory across re-renders within the session.
// Keyed by `${scan_id}:${rule_id|finding_id|title}` so it survives the report
// refresh that happens when the user navigates back to a scan they've already
// triaged. In-memory only — intentional, no localStorage noise.
const _ffCopied = (typeof window !== "undefined" && window._ffCopied) || new Set();
if (typeof window !== "undefined") window._ffCopied = _ffCopied;
function _ffCopyKey(report, f) {
  // Prefer the per-row finding id so duplicate rule_id rows don't share state.
  // Fall back to rule_id, then title, only when no id is present.
  const sid = (report && report.scan_id) || "";
  const fid = (f && (f.id || f.rule_id || f.title)) || "";
  return `${sid}:${fid}`;
}

function renderFixFirst(report) {
  const findings = (report && Array.isArray(report.findings)) ? report.findings : [];
  // Skip resolved findings and pure-info noise — the user wants action items.
  const actionable = findings.filter((f) => {
    const sev = String(f.severity || "info").toLowerCase();
    if (sev === "info") return false;
    if (f.observation_state === "resolved") return false;
    return true;
  });
  if (!actionable.length) return "";
  const ranked = actionable.slice().sort((a, b) => _rankFinding(b) - _rankFinding(a)).slice(0, 3);
  const cards = ranked.map((f, idx) => {
    const sev = String(f.severity || "info").toLowerCase();
    const sevLabel = sev.toUpperCase();
    const impact = (function () { try { return impactExplanation(f); } catch (_) { return ""; } })();
    const title = f.title || f.rule_id || "Untitled finding";
    const recommendation = (f.recommendation || f.remediation || "").trim();
    const fix = (typeof FINDING_HOW_TO_FIX !== "undefined" && f.rule_id) ? FINDING_HOW_TO_FIX[f.rule_id] : null;
    const curatedSummary = (fix && fix.summary) || recommendation || "";
    const hasFix = !!curatedSummary;
    const fixExample = (fix && fix.example) || "";
    const affected = f.url || (f.metadata && (f.metadata.affected_url || f.metadata.url)) || "";
    const copyKey = _ffCopyKey(report, f);
    const wasCopied = _ffCopied.has(copyKey);
    // Bundle for the developer-friendly clipboard copy.
    const copyPayload = [
      `Issue: ${title}`,
      `Severity: ${sevLabel}`,
      `Why it matters: ${impact}`,
      affected ? `Affected: ${affected}` : "",
      "",
      `Recommendation:`,
      curatedSummary || "(no curated remediation — see full finding)",
      fixExample ? "" : "",
      fixExample ? `Example:` : "",
      fixExample,
      "",
      `— Generated from SiteWatch scan #${report && report.scan_id ? report.scan_id : ""}`,
    ].filter((s) => s !== null && s !== undefined).join("\n");
    // Stash the payload on the button via data-attr (base64 to survive HTML).
    const encoded = (function () {
      try { return btoa(unescape(encodeURIComponent(copyPayload))); }
      catch (_) { return ""; }
    })();
    // Disclosure body differs based on whether we actually have remediation
    // guidance. Empty curated text used to render "No specific remediation
    // guidance recorded for this rule yet." which read as a dead end — now
    // the row simply offers a route to the full finding instead.
    const fixBody = hasFix ? `
            <div class="ff-fix-body">
              <p class="ff-fix-summary">${escapeHtml(curatedSummary)}</p>
              ${fixExample ? `<pre class="ff-fix-code"><code>${escapeHtml(fixExample)}</code></pre>` : ""}
              <div class="ff-fix-actions">
                <button type="button" class="ff-copy-btn primary" data-fix-payload="${encoded}">
                  Copy for developer
                </button>
                <span class="ff-copy-status" aria-live="polite"></span>
              </div>
            </div>` : `
            <div class="ff-fix-body ff-fix-body-empty">
              <div class="ff-fix-actions">
                <button type="button" class="ff-view-full" data-finding-id="${escapeHtml(String(f.id || ""))}">
                  Open full finding for details →
                </button>
              </div>
            </div>`;
    return `
      <li class="ff-item ff-sev-${escapeHtml(sev)} ${wasCopied ? "is-copied" : ""}" data-copy-key="${escapeHtml(copyKey)}">
        <div class="ff-rank" aria-hidden="true">${idx + 1}</div>
        <div class="ff-body">
          <div class="ff-head">
            <span class="ff-sev-badge ff-sev-badge-${escapeHtml(sev)}">${escapeHtml(sevLabel)}</span>
            <h4 class="ff-title">${escapeHtml(title)}</h4>
            <span class="ff-copied-pill" aria-hidden="${wasCopied ? "false" : "true"}">Copied ✓</span>
          </div>
          <p class="ff-impact">${escapeHtml(impact)}</p>
          ${affected ? `<p class="ff-affected"><span class="ff-label">Affected:</span> <code class="ff-affected-url" title="${escapeHtml(affected)}" tabindex="0">${escapeHtml(affected)}</code></p>` : ""}
          <details class="ff-details">
            <summary class="ff-show-fix">Show fix</summary>${fixBody}
          </details>
        </div>
      </li>`;
  }).join("");
  return `
    <section class="card fix-first-card no-print" data-fix-first="1">
      <header class="section-head">
        <div>
          <p class="eyebrow">Fix these in order</p>
          <h3>${(report && report._titleOverride) ? escapeHtml(report._titleOverride) : `Top ${ranked.length} ${ranked.length === 1 ? "issue" : "issues"} prioritized by business impact`}</h3>
          ${report && report._scopeLabel ? `<p class="ff-scope-meta">${escapeHtml(report._scopeLabel)}</p>` : ""}
        </div>
      </header>
      <ol class="ff-list">${cards}</ol>
    </section>
  `;
}

// Workspace state snapshot — replaces the static brochure hero. Reads only
// from existing in-memory state (state.assets, state.scans, state.findings)
// so no new API calls are needed. Hides itself cleanly when there's nothing
// useful to show, leaving the Quick Start checklist as the sole guidance.
function renderHeroState() {
  const host = document.getElementById("hero-state");
  if (!host) return;
  const assets = (window.state && Array.isArray(state.assets)) ? state.assets : [];
  const scans  = (window.state && Array.isArray(state.scans))  ? state.scans  : [];
  const findings = (window.state && Array.isArray(state.findings)) ? state.findings : [];
  // Don't draw anything until the user has at least one asset; the Quick
  // Start checklist owns the empty state.
  if (!assets.length) {
    host.style.display = "none";
    host.innerHTML = "";
    document.body.classList.remove("has-hero-state");
    return;
  }
  // Body-level toggle lets CSS suppress the legacy first-run / workspace
  // / next-action panels so the dashboard never stacks duplicate guidance
  // above the metric tiles.
  document.body.classList.add("has-hero-state");

  const completedScans = scans.filter((s) => s && (s.status === "completed" || s.status === "partial_complete"));
  const lastScan = completedScans.slice().sort((a, b) => {
    const ta = Date.parse(a.completed_at || a.created_at || 0) || 0;
    const tb = Date.parse(b.completed_at || b.created_at || 0) || 0;
    return tb - ta;
  })[0];

  // Rank unresolved findings by the EXACT same filter renderFixFirst uses,
  // so the severity chip in the hero header and the Top Risks card it
  // sits above can never disagree about how bad things are. (A finding
  // marked remediation_status="fixed" but not yet verified by a re-scan
  // is still a live risk and stays in both surfaces until resolved.)
  const openFindings = findings.filter((f) => {
    const sev = String(f.severity || "info").toLowerCase();
    return sev !== "info" && f.observation_state !== "resolved";
  });
  const topThree = openFindings.slice().sort((a, b) => _rankFinding(b) - _rankFinding(a)).slice(0, 3);

  // Highest-risk asset = asset with the most critical+high open findings.
  const riskByAsset = new Map();
  openFindings.forEach((f) => {
    const sev = String(f.severity || "info").toLowerCase();
    if (sev !== "critical" && sev !== "high") return;
    const aid = f.asset_id || (f.asset && f.asset.id);
    if (!aid) return;
    riskByAsset.set(aid, (riskByAsset.get(aid) || 0) + (sev === "critical" ? 5 : 3));
  });
  let riskiest = null;
  let riskiestScore = 0;
  riskByAsset.forEach((score, aid) => {
    if (score > riskiestScore) {
      riskiestScore = score;
      riskiest = assets.find((a) => a.id === aid) || null;
    }
  });
  // Fallback to the first asset if no critical/high signal yet.
  if (!riskiest) riskiest = assets[0];

  const fmtRelative = (iso) => {
    if (!iso) return "never";
    const d = Date.parse(iso); if (!d) return "never";
    const mins = Math.max(0, Math.round((Date.now() - d) / 60000));
    if (mins < 1) return "just now";
    if (mins < 60) return `${mins} min ago`;
    const hrs = Math.round(mins / 60);
    if (hrs < 24) return `${hrs} hr${hrs === 1 ? "" : "s"} ago`;
    const days = Math.round(hrs / 24);
    return `${days} day${days === 1 ? "" : "s"} ago`;
  };

  // Compact severity chip computed from the same openFindings dataset
  // that drives the Top Risks card below — guarantees the two surfaces
  // never disagree about how bad things are. Critical is rendered as a
  // dominant filled badge (red); High is a quieter outlined companion.
  let critCount = 0, highCount = 0;
  openFindings.forEach((f) => {
    const sev = String(f.severity || "info").toLowerCase();
    if (sev === "critical") critCount++;
    else if (sev === "high") highCount++;
  });
  const sevChipHtml = (critCount + highCount) > 0
    ? `<span class="hero-state-sev-chip" title="Critical and high severity open findings across all assets">
         ${critCount > 0 ? `<span class="hero-state-sev-crit"><span class="hero-state-sev-num">${critCount}</span><span class="hero-state-sev-lbl">CRIT</span></span>` : ""}
         ${highCount > 0 ? `<span class="hero-state-sev-high"><span class="hero-state-sev-num">${highCount}</span><span class="hero-state-sev-lbl">HIGH</span></span>` : ""}
       </span>`
    : "";

  const ctaScanId = lastScan && lastScan.id;
  // Action-led wording, matched to the workspace state:
  //   - real risk on the table  → "Fix top risks now →" (jumps to the
  //     top-risks card so the user lands on the work, not a report).
  //   - scan exists but nothing critical/high open → "Review latest
  //     findings →" (still action-leading; user is doing triage).
  //   - no scan yet → "Run a scan →".
  let ctaHtml;
  if ((critCount + highCount) > 0 && ctaScanId) {
    ctaHtml = `<button type="button" class="hero-state-cta primary" data-action="focus-top-risks">Show me what to fix →</button>`;
  } else if (ctaScanId) {
    ctaHtml = `<button type="button" class="hero-state-cta primary" data-action="open-report" data-scan-id="${ctaScanId}">Review latest findings →</button>`;
  } else {
    ctaHtml = `<button type="button" class="hero-state-cta primary" data-action="run-scan">Run a scan →</button>`;
  }

  const sevPill = (sev) => `<span class="hero-state-pill hero-state-pill-${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}</span>`;

  const assetName = riskiest ? (riskiest.label || riskiest.hostname || riskiest.url || "this asset") : "—";
  const totalOpen = openFindings.length;
  const lastScanLabel = lastScan ? fmtRelative(lastScan.completed_at || lastScan.created_at) : "no scans yet";
  // The full top-3 list with actions now lives in the dashboard
  // Fix-First card right below; here we keep the workspace state header
  // tight (asset · stats · CTA) so the user sees both blocks above the
  // metric tiles without scrolling. The empty-findings nudge stays here
  // because there's no Fix-First card to render in that case.
  const emptyHtml = totalOpen === 0
    ? `<p class="hero-state-empty muted">No unresolved findings — nice.</p>`
    : "";

  host.style.display = "";
  host.innerHTML = `
    <div class="hero-state-main">
      <p class="eyebrow">Workspace status</p>
      <h2 class="hero-state-title">${escapeHtml(assetName)} ${sevChipHtml}</h2>
      ${totalOpen > 0 ? `<p class="hero-state-meta">${
        critCount > 0
          ? `Critical issues need attention`
          : (highCount > 0 ? `High-severity issues to review` : `Open findings to triage`)
      }</p>` : ""}
      ${emptyHtml}
      <div class="hero-state-actions">${ctaHtml}</div>
    </div>`;
  // Suppress unused helpers in this branch — kept for future reuse if the
  // mini-list returns. (Lint-only no-op.)
  void topThree; void sevPill;

  host.querySelectorAll("[data-action]").forEach((btn) => btn.addEventListener("click", (e) => {
    const action = e.currentTarget.getAttribute("data-action");
    const sid = e.currentTarget.getAttribute("data-scan-id");
    if (action === "open-report" && sid) {
      const link = document.querySelector(`[data-nav-target="section-detail"]`);
      if (link) link.click();
      if (typeof loadScanDetail === "function") {
        try { loadScanDetail(Number(sid)); } catch (_) {}
      }
    } else if (action === "run-scan") {
      const link = document.querySelector(`[data-nav-target="section-findings"]`)
                || document.querySelector(`[data-nav-target="section-register"]`);
      if (link) link.click();
    } else if (action === "focus-top-risks") {
      // Stay on the dashboard, scroll the Top Risks card into view, and
      // briefly outline it so the user sees where their attention is
      // being directed instead of getting yanked to a new page.
      const target = document.getElementById("dashboard-fix-first");
      if (target) {
        try { target.scrollIntoView({ behavior: "smooth", block: "start" }); } catch (_) { target.scrollIntoView(); }
        // Cancel any in-flight flash so a rapid second click restarts
        // the animation cleanly instead of getting cut short by the
        // previous timeout firing mid-pulse.
        if (target._flashTimer) {
          clearTimeout(target._flashTimer);
          target._flashTimer = null;
        }
        target.classList.remove("fix-first-flash");
        // Force reflow so removing+adding the class actually restarts
        // the CSS animation on rapid re-trigger.
        // eslint-disable-next-line no-unused-expressions
        void target.offsetWidth;
        target.classList.add("fix-first-flash");
        target._flashTimer = setTimeout(() => {
          target.classList.remove("fix-first-flash");
          target._flashTimer = null;
        }, 1400);
      }
    }
  }));
}

// Compact "Top risks" card on the dashboard. Reuses renderFixFirst by
// synthesising a report payload from the already-loaded global state, so
// the most actionable findings are visible without navigating to a scan.
function renderDashboardTopRisks() {
  const host = document.getElementById("dashboard-fix-first");
  if (!host) return;
  const findings = (window.state && Array.isArray(state.findings)) ? state.findings : [];
  const scans    = (window.state && Array.isArray(state.scans))    ? state.scans    : [];
  // Pick the most recent completed scan id so the per-row copy key
  // (`scan_id:finding_id`) stays stable between dashboard renders.
  const completed = scans.filter((s) => s && (s.status === "completed" || s.status === "partial_complete"));
  const latest = completed.slice().sort((a, b) => {
    const ta = Date.parse(a.completed_at || a.created_at || 0) || 0;
    const tb = Date.parse(b.completed_at || b.created_at || 0) || 0;
    return tb - ta;
  })[0] || null;
  // renderFixFirst reads `report.scan_id` (not `report.scan.id`) for the
  // copy-payload footer and for the `scan_id:finding_id` copy-key, so we
  // pass it under that exact name. Both fields kept for forward-safety.
  // _scopeLabel is rendered as a small meta line under the title so the
  // user knows the card spans every asset and which scan it draws from —
  // matches the same `latest` scan used to build the payload above.
  const _fmtRel = (iso) => {
    if (!iso) return "no scans yet";
    const d = Date.parse(iso); if (!d) return "no scans yet";
    const mins = Math.max(0, Math.round((Date.now() - d) / 60000));
    if (mins < 1) return "just now";
    if (mins < 60) return `${mins} min ago`;
    const hrs = Math.round(mins / 60);
    if (hrs < 24) return `${hrs} hr${hrs === 1 ? "" : "s"} ago`;
    const days = Math.round(hrs / 24);
    return `${days} day${days === 1 ? "" : "s"} ago`;
  };
  const scopeLabel = latest
    ? `Across all assets · last scan ${_fmtRel(latest.completed_at || latest.created_at)}`
    : `Across all assets`;
  // Compose a count-aware title that honestly reconciles the CRIT
  // count in the hero header with the (capped at 3) rows below.
  // - When there are MORE critical findings than rows shown, say so
  //   explicitly: "Top 3 of {N} critical findings".
  // - When all critical findings fit, the heading reflects the real
  //   total instead of the (potentially misleading) "Top 3 …" phrasing.
  // - When there are no critical findings (only highs ranked in), fall
  //   back to renderFixFirst's default heading.
  const totalCrit = findings.filter((f) => {
    const sev = String(f.severity || "info").toLowerCase();
    return sev === "critical" && f.observation_state !== "resolved";
  }).length;
  const FF_ROW_CAP = 3;
  let titleOverride = null;
  if (totalCrit > FF_ROW_CAP) {
    titleOverride = `Top ${FF_ROW_CAP} of ${totalCrit} critical findings`;
  } else if (totalCrit > 0) {
    titleOverride = `All critical findings`;
  }
  const synthetic = {
    findings,
    scan_id: latest ? latest.id : null,
    scan: latest ? { id: latest.id } : null,
    _scopeLabel: scopeLabel,
    _titleOverride: titleOverride,
  };
  const html = (typeof renderFixFirst === "function") ? renderFixFirst(synthetic) : "";
  if (!html) {
    host.style.display = "none";
    host.innerHTML = "";
    return;
  }
  host.style.display = "";
  host.innerHTML = html;
}

function renderTopActions(report) {
  const actions = (report && report.top_actions) || [];
  if (!actions.length) return "";
  const rows = actions.slice(0, 5).map((a, i) => `
    <tr>
      <td class="ta-rank">${i + 1}</td>
      <td><span class="badge badge-${escapeHtml(a.severity || "info")}">${escapeHtml(String(a.severity || "").toUpperCase())}</span></td>
      <td>
        <div class="ta-title">${escapeHtml(a.title || "")}</div>
        <div class="ta-action">${escapeHtml(a.recommended_action || "")}</div>
      </td>
      <td class="ta-impact">${escapeHtml(a.business_impact || "")}</td>
    </tr>
  `).join("");
  return `
    <section class="card top-actions-card">
      <header class="section-head">
        <div>
          <p class="eyebrow">Recommended actions</p>
          <h3>Highest-impact items to address next</h3>
        </div>
      </header>
      <table class="top-actions-table">
        <thead><tr><th>#</th><th>Severity</th><th>Action</th><th>Why it matters</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </section>
  `;
}

// Step 8 — Global Tasks view. Reuses `POST /api/findings/<id>/status` for
// inline status changes. State is intentionally tiny — no caching, just a
// re-fetch on each filter change so it stays correct after scans complete.
const TASKS_STATE = { activeFilter: "" };

async function loadAndRenderTasks() {
  const summaryEl = document.getElementById("tasks-summary");
  const tableEl = document.getElementById("tasks-table");
  if (!tableEl) return;
  tableEl.innerHTML = `<p class="muted">Loading…</p>`;
  if (summaryEl) summaryEl.textContent = "";
  const qs = TASKS_STATE.activeFilter ? `?filter=${encodeURIComponent(TASKS_STATE.activeFilter)}` : "";
  try {
    const res = await fetch(`/api/remediation/tasks${qs}`, { credentials: "same-origin" });
    if (!res.ok) {
      tableEl.innerHTML = `<p class="error">Failed to load tasks (HTTP ${res.status}).</p>`;
      return;
    }
    const data = await res.json();
    renderTasksTable(data.tasks || [], data.count || 0);
  } catch (err) {
    tableEl.innerHTML = `<p class="error">${escapeHtml(String(err))}</p>`;
  }
}

function renderTasksTable(tasks, count) {
  const summaryEl = document.getElementById("tasks-summary");
  const tableEl = document.getElementById("tasks-table");
  if (summaryEl) {
    summaryEl.textContent = count
      ? `${count} open ${count === 1 ? "task" : "tasks"}`
      : "No open tasks for this filter — nice work.";
  }
  if (!tasks.length) {
    tableEl.innerHTML = `<p class="muted">Nothing to do here right now.</p>`;
    return;
  }
  const now = Date.now();
  const ageOf = (created) => {
    if (!created) return "";
    const t = new Date(created).getTime();
    if (!Number.isFinite(t)) return "";
    const days = Math.max(0, Math.floor((now - t) / 86400000));
    return days === 0 ? "today" : `${days}d`;
  };
  const statusOpts = ["open", "in_progress", "fixed", "accepted_risk", "false_positive"];
  const rows = tasks.map((t) => {
    const sev = String(t.severity || "info");
    const status = String(t.remediation_status || "open");
    const isAuto = status === "verified" || status === "regressed";
    const statusCell = isAuto
      ? `<span class="badge badge-${status === "regressed" ? "regressed" : "verified"}">${status}</span>`
      : `<select class="js-task-status" data-finding-id="${t.id}" data-previous-value="${status}">
           ${statusOpts.map((s) => `<option value="${s}" ${s === status ? "selected" : ""}>${s.replace(/_/g, " ")}</option>`).join("")}
         </select>`;
    return `
      <tr data-task-row="${t.id}">
        <td><span class="badge badge-${sev}">${escapeHtml(sev.toUpperCase())}</span></td>
        <td>
          <div class="task-title">${escapeHtml(t.title || "Untitled finding")}</div>
          <div class="task-asset muted">${escapeHtml(t.asset_name || "")}</div>
        </td>
        <td class="task-status">${statusCell}</td>
        <td class="task-age">${escapeHtml(ageOf(t.created_at))}</td>
        <td><button type="button" class="btn-sm js-task-open" data-finding-id="${t.id}" data-asset-id="${t.asset_id}">Open</button></td>
      </tr>
    `;
  }).join("");
  tableEl.innerHTML = `
    <table class="data-table">
      <thead><tr><th>Severity</th><th>Title / Asset</th><th>Status</th><th>Age</th><th></th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  `;
  tableEl.querySelectorAll(".js-task-status").forEach((sel) => {
    sel.addEventListener("change", async (ev) => {
      const target = ev.target;
      const fid = target.dataset.findingId;
      const next = target.value;
      // Snapshot the previous value at the start so any abort path (note
      // cancelled, network error, server rejection) can restore the dropdown
      // to what the server actually has, instead of leaving the user looking
      // at a status that was never persisted.
      const prev = target.dataset.previousValue || "open";
      let note = "";
      if (next === "fixed" || next === "false_positive" || next === "accepted_risk") {
        note = window.prompt(`Add a short note for status "${next.replace(/_/g, " ")}":`, "") || "";
        if (!note.trim()) {
          target.value = prev;
          return;
        }
      }
      try {
        const r = await fetch(`/api/findings/${fid}/status`, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: next, note }),
        });
        if (!r.ok) {
          const body = await r.json().catch(() => ({}));
          target.value = prev;
          alert(`Failed: ${(body.error && body.error.message) || body.message || r.status}`);
          return;
        }
        target.dataset.previousValue = next;
        loadAndRenderTasks();
        // Notify listeners (Quick Start checklist, etc.) so reactive UI
        // can update without waiting for the next dashboard render. Same
        // pattern as sw:report-downloaded.
        try {
          document.dispatchEvent(new CustomEvent("sw:remediation-changed", {
            detail: { findingId: fid, status: next },
          }));
        } catch (_) {}
      } catch (e) {
        target.value = prev;
        alert(String(e));
      }
    });
  });
  tableEl.querySelectorAll(".js-task-open").forEach((btn) => {
    btn.addEventListener("click", () => {
      // Cheapest deep-link: jump to the asset-scoped findings view.
      const assetId = btn.dataset.assetId;
      if (assetId) {
        const sel = document.getElementById("filter-asset");
        if (sel) sel.value = assetId;
      }
      navigateTo("section-findings");
    });
  });
}

function renderRemediationControls(finding) {
  const status = finding.remediation_status || "open";
  const assigneeName = finding.assignee_name || finding.assignee || "";
  const assigneeEmail = finding.assignee_email || "";
  const ticketUrl = finding.ticket_url || "";
  const ticketId = finding.ticket_id || "";
  const ticketProvider = finding.ticket_provider || "";
  const ticketStatusCached = finding.ticket_status_cached || "";

  // Step 8 — `verified` and `regressed` are automation outcomes set by the
  // server's fix-verification loop. They render as read-only badges; the
  // dropdown only exposes statuses the user can actually choose.
  if (status === "verified" || status === "regressed") {
    const badgeClass = status === "regressed" ? "badge-regressed" : "badge-verified";
    const label = status === "regressed" ? "Regressed (auto)" : "Verified (auto)";
    return `
      <div class="remediation-controls" data-finding-id="${finding.id}">
        <div class="remediation-row">
          <div class="remediation-field">
            <label class="remediation-label">Status</label>
            <span class="badge ${badgeClass}" title="Set automatically by the verification loop">${label}</span>
          </div>
          <div class="remediation-actions">
            <button type="button" class="btn-sm btn-history js-finding-history" data-finding-id="${finding.id}" title="Activity history">History</button>
          </div>
        </div>
      </div>
    `;
  }
  const statusOptions = ["open", "in_progress", "fixed", "accepted_risk", "false_positive"];
  const optionsHtml = statusOptions.map(
    (s) => `<option value="${s}" ${s === status ? "selected" : ""}>${s.replace(/_/g, " ")}</option>`
  ).join("");

  return `
    <div class="remediation-controls" data-finding-id="${finding.id}">
      <div class="remediation-row">
        <div class="remediation-field">
          <label class="remediation-label">Status</label>
          <select class="remediation-select js-finding-status" data-finding-id="${finding.id}" data-prev-value="${status}">
            ${optionsHtml}
          </select>
        </div>
        <div class="remediation-field">
          <label class="remediation-label">Owner</label>
          <input type="text" class="remediation-input js-finding-assignee-name" data-finding-id="${finding.id}"
                 value="${escapeHtml(assigneeName)}" placeholder="Name" />
        </div>
        <div class="remediation-field">
          <label class="remediation-label">Email</label>
          <input type="email" class="remediation-input js-finding-assignee-email" data-finding-id="${finding.id}"
                 value="${escapeHtml(assigneeEmail)}" placeholder="email@example.com" />
        </div>
        <div class="remediation-actions">
          ${status === "fixed" ? `<button type="button" class="btn-sm btn-verify js-verify-scan" data-finding-id="${finding.id}" title="Queue verification re-scan">Verify scan</button>` : ""}
          ${!ticketId ? `<button type="button" class="btn-sm btn-ticket js-create-ticket" data-finding-id="${finding.id}" title="Create ticket">Create ticket</button>` : ""}
          ${ticketUrl ? `<a href="${escapeHtml(ticketUrl)}" target="_blank" rel="noopener" class="btn-sm btn-ticket-link">${escapeHtml(ticketProvider.toUpperCase())} ${escapeHtml(finding.ticket_key || ticketId)}${ticketStatusCached ? ` (${escapeHtml(ticketStatusCached)})` : ""}</a>` : ""}
          ${ticketId ? `<button type="button" class="btn-sm js-refresh-ticket" data-finding-id="${finding.id}" title="Refresh ticket status">Refresh</button>` : ""}
          <button type="button" class="btn-sm btn-history js-finding-history" data-finding-id="${finding.id}" title="Activity history">History</button>
        </div>
      </div>
    </div>
  `;
}

const SEVERITY_LEVELS = ["critical", "high", "medium", "low", "info"];

const OBSERVATION_ORDER = ["new", "recurring", "not_rechecked", "resolved"];

function sortFindingsByObservation(findings) {
  return [...findings].sort((a, b) => {
    const ai = OBSERVATION_ORDER.indexOf(a.observation_state || "recurring");
    const bi = OBSERVATION_ORDER.indexOf(b.observation_state || "recurring");
    return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
  });
}

let _collapseIdCounter = 0;
// Phase 7 — 3-mode audience switcher for the operator scan-detail view.
// Drives _reportCleanMode underneath so the existing 200+ readers don't
// need to know about audiences. Same backend contract for all three modes;
// presentation emphasis only.
//   engineering → technical view (raw evidence, scanner detail, fix paths)
//   management  → clean layout + Management Overview & Remediation Progress
//   executive   → clean layout + cover hero, business framing, fewer numbers
let _reportAudience = "engineering";
let _reportCleanMode = false;
// Management Overview block — shown above the cover hero in management
// audience mode. Same data sources as engineering/executive views; just
// regrouped to emphasize remediation progress, ownership and trend.
// Phase 8 — shared coverage-limited callout used in all 3 audience modes.
// Engineering needs the technical cue; Management needs the trust framing;
// Executive needs the plain-language note so they do not over-trust the
// score. Same backend signal (scan.assessment_access.coverage_limited),
// same wording, slightly different intro per audience.
function renderAudienceCoverageNote(scan, audience) {
  try {
    const aa = scan && scan.assessment_access;
    if (!aa || !aa.coverage_limited) return "";
    const intros = {
      engineering: "Some automated checks were restricted by protective controls (WAF / rate limiting / bot management). Verify findings manually where signal is incomplete.",
      management:  "Some automated checks were restricted by protective controls. Interpret coverage and remediation status with that limitation in mind.",
      executive:   "Some automated checks were restricted by the site's protective controls, so this assessment reflects observable signal only and may understate exposure.",
    };
    const msg = intros[audience] || intros.management;
    return `<aside class="audience-coverage-note no-print" role="note" style="margin:0.5rem 0 0.75rem;padding:0.6rem 0.8rem;border:1px solid var(--border-strong, #d4b58a);background:var(--accent-soft, #fff7e6);border-radius:8px;font-size:0.85rem;line-height:1.45;color:var(--text-soft, #5b3d10)"><strong>Coverage Limited.</strong> ${escapeHtml(msg)} <a href="#scan-access" data-route-link="scan-access" style="color:inherit;text-decoration:underline">Open Assessment Access Setup</a> to expand coverage.</aside>`;
  } catch (_) { return ""; }
}

function renderManagementOverviewBlock(scan, findings, summary, comparison) {
  try {
    const total = (findings || []).length;
    const open = (findings || []).filter((f) => {
      const st = String(f.status || "open").toLowerCase();
      return st !== "resolved" && st !== "fixed" && st !== "closed";
    }).length;
    const resolved = total - open;
    const sev = { critical: 0, high: 0, medium: 0, low: 0 };
    (findings || []).forEach((f) => {
      const k = String(f.severity || "").toLowerCase();
      if (sev[k] !== undefined) sev[k] += 1;
    });
    const owners = {};
    (findings || []).forEach((f) => {
      const o = (f.assigned_to_name || f.assigned_to || "Unassigned").toString();
      owners[o] = (owners[o] || 0) + 1;
    });
    const ownerRows = Object.keys(owners).slice(0, 4)
      .map((o) => `<li>${escapeHtml(o)} &mdash; <strong>${owners[o]}</strong></li>`)
      .join("") || "<li class=\"muted\">No owners assigned</li>";
    const trendStr = (() => {
      try {
        const cmp = comparison || {};
        const newF = (cmp.new_findings || []).length || cmp.new_count || 0;
        const resF = (cmp.resolved_findings || []).length || cmp.resolved_count || 0;
        if (!newF && !resF) return "No change since last assessment";
        return `${newF} new &middot; ${resF} resolved since last assessment`;
      } catch (_) { return ""; }
    })();
    // Phase 8 — coverage note now rendered once by renderAudienceCoverageNote
    // above the audience header so all 3 modes get it; do not duplicate here.
    const coverageNote = "";
    return `
      <article class="artifact" style="margin:0.75rem 0;padding:1rem 1.1rem">
        <header style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.5rem">
          <div>
            <p class="eyebrow" style="margin:0 0 0.15rem">Management Overview</p>
            <h3 style="margin:0">Remediation Progress &amp; Responsible Teams</h3>
          </div>
          <span class="muted" style="font-size:0.78rem">${escapeHtml(trendStr)}</span>
        </header>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:0.6rem 0.9rem;margin-top:0.4rem">
          <div><div class="muted" style="font-size:0.72rem;text-transform:uppercase;letter-spacing:0.04em">Open</div><div style="font-size:1.4rem;font-weight:700">${open}</div></div>
          <div><div class="muted" style="font-size:0.72rem;text-transform:uppercase;letter-spacing:0.04em">Resolved</div><div style="font-size:1.4rem;font-weight:700">${resolved}</div></div>
          <div><div class="muted" style="font-size:0.72rem;text-transform:uppercase;letter-spacing:0.04em">Critical</div><div style="font-size:1.4rem;font-weight:700;color:var(--critical)">${sev.critical}</div></div>
          <div><div class="muted" style="font-size:0.72rem;text-transform:uppercase;letter-spacing:0.04em">High</div><div style="font-size:1.4rem;font-weight:700;color:var(--high)">${sev.high}</div></div>
        </div>
        <div style="margin-top:0.75rem">
          <div class="muted" style="font-size:0.72rem;text-transform:uppercase;letter-spacing:0.04em;margin-bottom:0.25rem">Responsible Teams &mdash; top owners</div>
          <ul style="margin:0;padding-left:1.1rem;font-size:0.88rem;line-height:1.5">${ownerRows}</ul>
        </div>
        ${coverageNote}
      </article>
    `;
  } catch (_) {
    return "";
  }
}

function _setReportAudience(mode) {
  if (mode !== "engineering" && mode !== "management" && mode !== "executive") {
    mode = "engineering";
  }
  _reportAudience = mode;
  _reportCleanMode = (mode !== "engineering");
}
function _isManagementAudience() { return _reportAudience === "management"; }
function _isExecutiveAudience()  { return _reportAudience === "executive"; }
function _isEngineeringAudience() { return _reportAudience === "engineering"; }
let _reportMeta = JSON.parse(localStorage.getItem("sw_report_meta") || "{}");
let _reportStatuses = JSON.parse(localStorage.getItem("sw_report_statuses") || "{}");

function saveReportMeta() {
  localStorage.setItem("sw_report_meta", JSON.stringify(_reportMeta));
}
function saveReportStatuses() {
  localStorage.setItem("sw_report_statuses", JSON.stringify(_reportStatuses));
}
function getReportStatus(scanId) {
  return _reportStatuses[String(scanId)] || "draft";
}
async function openShareModal(scanId) {
  return openShareModalScoped({ scopeType: "scan", scopeId: scanId, label: `Scan #${scanId}` });
}

async function openShareModalScoped(opts) {
  const scopeType = opts.scopeType;
  const scopeId = Number(opts.scopeId);
  const scopeLabel = opts.label || `${scopeType} #${scopeId}`;
  const titleByScope = {
    scan: "Share scan report with client",
    asset: "Share asset history with client",
    client: "Share entire client portal",
  };
  const introByScope = {
    scan: "Generate a public link your client can open without an account. The client view hides sensitive technical details.",
    asset: "Share every completed scan for this asset. Recipients can pick a scan from the list and view its sanitized report.",
    client: "Share the full client portal: every asset and every completed scan. Use sparingly — this is the broadest scope.",
  };
  let modal = document.getElementById("share-modal-overlay");
  if (modal) modal.remove();
  modal = document.createElement("div");
  modal.id = "share-modal-overlay";
  modal.className = "modal-overlay share-modal-overlay";
  modal.innerHTML = `
    <div class="modal-card share-modal-card" role="dialog" aria-modal="true" aria-labelledby="share-modal-title">
      <header class="share-modal-head">
        <h2 id="share-modal-title">${escapeHtmlSafe(titleByScope[scopeType] || "Share")}</h2>
        <button type="button" class="modal-close" id="share-modal-close" aria-label="Close">&times;</button>
      </header>
      <p class="share-modal-intro">
        ${escapeHtmlSafe(introByScope[scopeType] || "")}
        <span class="share-scope-tag">Scope: ${escapeHtmlSafe(scopeLabel)}</span>
      </p>
      <form id="share-create-form" class="share-create-form">
        <div class="share-form-row">
          <label>
            Label (optional)
            <input type="text" name="label" placeholder="e.g. Q2 board review" maxlength="80" />
          </label>
          <label>
            Expires in
            <select name="ttl_hours">
              <option value="24">24 hours</option>
              <option value="72" selected>3 days</option>
              <option value="168">7 days</option>
              <option value="720">30 days</option>
              <option value="">No expiration</option>
            </select>
          </label>
          <label>
            Password (optional)
            <input type="text" name="password" placeholder="Leave blank for no password" autocomplete="off" />
          </label>
        </div>
        <button type="submit" class="share-create-btn">Generate share link</button>
        <div class="share-form-error" id="share-form-error"></div>
      </form>
      <div class="share-list-wrap">
        <h3>Existing share links</h3>
        <div id="share-list" class="share-list">
          <p class="share-list-empty">Loading…</p>
        </div>
      </div>
    </div>
  `;
  document.body.appendChild(modal);
  const close = () => modal.remove();
  modal.addEventListener("click", (e) => { if (e.target === modal) close(); });
  document.getElementById("share-modal-close").addEventListener("click", close);
  document.addEventListener("keydown", function escHandler(ev) {
    if (ev.key === "Escape") { close(); document.removeEventListener("keydown", escHandler); }
  });

  const refreshList = async () => {
    const listEl = document.getElementById("share-list");
    try {
      const qs = `scope_type=${encodeURIComponent(scopeType)}&scope_id=${encodeURIComponent(scopeId)}`;
      const data = await api(`/api/shares?${qs}`);
      const shares = (data && data.shares) || [];
      if (!shares.length) {
        listEl.innerHTML = `<p class="share-list-empty">No share links yet.</p>`;
        return;
      }
      listEl.innerHTML = shares.map(renderShareRow).join("");
      listEl.querySelectorAll("[data-copy-share]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const url = btn.getAttribute("data-copy-share");
          try {
            await navigator.clipboard.writeText(url);
            btn.textContent = "Copied";
            setTimeout(() => { btn.textContent = "Copy link"; }, 1400);
          } catch (_) { flash("Could not copy link.", true); }
        });
      });
      listEl.querySelectorAll("[data-revoke-share]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!confirm("Revoke this share link? This cannot be undone.")) return;
          const shareId = btn.getAttribute("data-revoke-share");
          try {
            await api(`/api/shares/${shareId}/revoke`, { method: "POST" });
            await refreshList();
          } catch (err) {
            flash(err && err.message ? err.message : "Could not revoke share link.", true);
          }
        });
      });
    } catch (err) {
      listEl.innerHTML = `<p class="share-list-empty">Could not load share links.</p>`;
    }
  };

  document.getElementById("share-create-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const errEl = document.getElementById("share-form-error");
    errEl.textContent = "";
    const fd = new FormData(ev.target);
    const body = {};
    body.scope_type = scopeType;
    body.scope_id = scopeId;
    const ttl = fd.get("ttl_hours");
    if (ttl) body.ttl_hours = Number(ttl);
    const pwd = (fd.get("password") || "").toString().trim();
    if (pwd) body.password = pwd;
    const lbl = (fd.get("label") || "").toString().trim();
    if (lbl) body.label = lbl;
    try {
      const result = await api(`/api/shares`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      const url = _withAudienceParam((result && result.share_url) || "");
      try { await navigator.clipboard.writeText(url); } catch (_) {}
      if (scopeType === "scan") setReportStatus(scopeId, "sent");
      flash("Share link created and copied to clipboard.");
      ev.target.reset();
      await refreshList();
    } catch (err) {
      errEl.textContent = (err && err.message) || "Could not create share link.";
    }
  });

  await refreshList();
}

function renderShareRow(share) {
  const status = share.status || "active";
  const expires = share.expires_at ? new Date(share.expires_at).toLocaleString() : "Never";
  const created = share.created_at ? new Date(share.created_at).toLocaleString() : "—";
  const lockIcon = share.password_required ? '<span class="share-lock" title="Password protected">&#128274;</span>' : "";
  const accessLine = (share.access_count || 0) > 0
    ? `Opened ${share.access_count} time${share.access_count === 1 ? "" : "s"}`
    : "Not yet opened";
  const url = _withAudienceParam(share.share_url || `/share/${share.token}`);
  const escapedUrl = url.replace(/"/g, "&quot;");
  const actions = status === "active"
    ? `<button type="button" class="share-row-btn" data-copy-share="${escapedUrl}">Copy link</button>
       <button type="button" class="share-row-btn share-row-btn-danger" data-revoke-share="${share.id}">Revoke</button>`
    : "";
  return `
    <div class="share-row share-row-${status}">
      <div class="share-row-main">
        <div class="share-row-status">
          <span class="share-status-pill share-status-${status}">${status}</span>
          ${lockIcon}
        </div>
        <div class="share-row-url" title="${escapedUrl}">${escapedUrl}</div>
        <div class="share-row-meta">
          Created ${created} by ${escapeHtmlSafe(share.created_by_name || "—")}
          · Expires ${expires}
          · ${accessLine}
        </div>
      </div>
      <div class="share-row-actions">${actions}</div>
    </div>
  `;
}

function escapeHtmlSafe(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function setReportStatus(scanId, status) {
  _reportStatuses[String(scanId)] = status;
  saveReportStatuses();
}
function reportStatusLabel(status) {
  return { draft: "Draft", sent: "Sent", viewed: "Viewed" }[status] || "Draft";
}

function renderFindingsByGroup(findings, emptyText) {
  if (!findings.length) {
    return `<p class="empty">${escapeHtml(emptyText)}</p>`;
  }
  const grouped = {};
  for (const sev of SEVERITY_LEVELS) grouped[sev] = [];
  for (const f of findings) {
    const key = SEVERITY_LEVELS.includes(f.severity) ? f.severity : "info";
    grouped[key].push(f);
  }
  const totalFindings = findings.length;
  const highImpactCount = (grouped.critical?.length || 0) + (grouped.high?.length || 0);
  const shouldCollapseLow = totalFindings > 8 && highImpactCount > 0;

  return SEVERITY_LEVELS
    .filter((sev) => grouped[sev].length > 0)
    .map((sev) => {
      const sorted = sortFindingsByObservation(grouped[sev]);
      const stateCounts = {};
      for (const f of sorted) {
        const s = f.observation_state || "unknown";
        stateCounts[s] = (stateCounts[s] || 0) + 1;
      }
      const stateHints = Object.entries(stateCounts)
        .map(([s, c]) => `${c} ${s.replace(/_/g, " ")}`)
        .join(", ");

      const isLowPriority = (sev === "low" || sev === "info") && shouldCollapseLow;
      const collapseId = `severity-collapse-${++_collapseIdCounter}`;

      return `
      <div class="severity-group">
        <div class="severity-group-header ${isLowPriority ? "severity-collapsible" : ""}"
          ${isLowPriority ? `data-collapse-toggle="${collapseId}"` : ""}>
          ${severityBadge(sev)}
          <span>${sorted.length} finding${sorted.length !== 1 ? "s" : ""}</span>
          ${stateHints ? `<span class="muted severity-group-hint">${escapeHtml(stateHints)}</span>` : ""}
          ${isLowPriority ? `<span class="collapse-arrow" data-collapse-for="${collapseId}">&#9654;</span>` : ""}
        </div>
        <div class="severity-group-body${isLowPriority ? " is-collapsed" : ""}" ${isLowPriority ? `id="${collapseId}"` : ""}>
          ${renderFindingCards(sorted, "")}
        </div>
      </div>
    `; })
    .join("");
}

function renderMetadataTable(meta) {
  if (!meta || !Object.keys(meta).length) return "";
  const rows = Object.entries(meta)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => {
      const display = typeof v === "object" ? JSON.stringify(v) : String(v);
      return `<tr><td class="meta-table-key">${escapeHtml(k)}</td><td class="meta-table-val">${escapeHtml(display)}</td></tr>`;
    })
    .join("");
  return rows ? `<table class="meta-table"><tbody>${rows}</tbody></table>` : "";
}

function renderArtifacts(artifacts, emptyText) {
  const list = Array.isArray(artifacts) ? artifacts : [];
  if (!list.length) {
    return `<p class="empty">${escapeHtml(emptyText || "No artifacts captured for this scan.")}</p>`;
  }
  artifacts = list;
  return artifacts
    .map((artifact) => {
      const isText = !artifact.content_type || artifact.content_type.startsWith("text/");
      const bodyHtml = artifact.body
        ? (isText ? `<pre class="artifact-body">${escapeHtml(artifact.body)}</pre>` : `<p class="muted">[binary content · ${escapeHtml(artifact.content_type)}]</p>`)
        : "";
      return `
      <article class="artifact">
        <div class="finding-head">
          <div>
            <h3>${escapeHtml(artifact.label || artifact.artifact_type)}</h3>
            <p class="muted">${escapeHtml(artifact.content_type || "text/plain")}${artifact.scanner ? ` · ${escapeHtml(artifact.scanner)}` : ""}</p>
          </div>
          <span class="badge badge-info">${escapeHtml(artifact.artifact_type)}</span>
        </div>
        ${renderMetadataTable(artifact.metadata)}
        ${bodyHtml}
      </article>
    `; })
    .join("");
}

function renderToolErrors(errors) {
  const list = Array.isArray(errors) ? errors : [];
  if (!list.length) {
    return `<p class="empty">No tool errors were recorded for this scan.</p>`;
  }
  errors = list;
  return errors
    .map((error) => {
      const phaseTag = error.phase ? `<span class="badge badge-muted">${escapeHtml(error.phase)}</span>` : "";
      const categoryTag = error.category ? `<span class="badge badge-muted">${escapeHtml(error.category)}</span>` : "";
      const retryTag = error.retryable ? `<span class="badge badge-info">retryable</span>` : `<span class="badge badge-muted">non-retryable</span>`;
      return `
      <article class="artifact artifact-error">
        <div class="finding-head">
          <div>
            <h3>${escapeHtml(error.message || error.label || "Tool error")}</h3>
            <div class="badge-stack" style="margin-top:0.35rem">
              ${phaseTag}${categoryTag}${retryTag}
            </div>
          </div>
          <span class="badge badge-failed">error</span>
        </div>
        ${error.code ? `<p class="tool-error-code">Error code: <code>${escapeHtml(error.code)}</code></p>` : ""}
        ${error.body && error.body !== error.message ? `<pre class="artifact-body">${escapeHtml(error.body)}</pre>` : ""}
        ${renderMetadataTable(error.metadata)}
      </article>
    `; })
    .join("");
}

function renderTimeline(scans, currentScanId) {
  if (!scans?.length) {
    return `<p class="empty">No scan history for this target yet.</p>`;
  }
  return `
    <div class="timeline-list">
      ${scans.map((scan, idx) => {
        const statusClass = scan.status === "completed" ? "tl-completed"
          : scan.status === "failed" ? "tl-failed"
          : scan.status === "running" ? "tl-running" : "tl-queued";
        const findingCount = scan.finding_count ?? scan.findings_count ?? null;
        const prevScan = scans[idx + 1];
        const prevCount = prevScan ? (prevScan.finding_count ?? prevScan.findings_count ?? null) : null;
        let deltaChip = "";
        if (findingCount !== null && prevCount !== null && scan.status === "completed" && prevScan?.status === "completed") {
          const diff = findingCount - prevCount;
          if (diff > 0) deltaChip = `<span class="tl-delta tl-delta-up">+${diff}</span>`;
          else if (diff < 0) deltaChip = `<span class="tl-delta tl-delta-down">${diff}</span>`;
          else deltaChip = `<span class="tl-delta tl-delta-same">±0</span>`;
        }
        const countChip = findingCount !== null && scan.status === "completed"
          ? `<span class="tl-count">${findingCount} finding${findingCount !== 1 ? "s" : ""}</span>`
          : "";
        const reasonChip = scan.scan_reason && scan.scan_reason.startsWith("scheduled")
          ? `<span class="tl-scheduled">scheduled</span>`
          : "";
        return `
        <button
          class="timeline-item ${statusClass} ${scan.id === currentScanId ? "is-active" : ""}"
          type="button"
          data-scan-detail-id="${scan.id}"
        >
          <div class="tl-row-top">
            <strong>#${scan.id}</strong>
            <span>${escapeHtml(scan.scanner)} · ${escapeHtml(modeLabel(scan.mode || "quick", scan.scanner))}</span>
            <span class="badge badge-${scan.status}">${escapeHtml(scan.status)}</span>
            ${reasonChip}
          </div>
          <div class="tl-row-bottom">
            <span>${formatDate(scan.requested_at)}</span>
            ${countChip}${deltaChip}
          </div>
        </button>
      `; }).join("")}
    </div>
  `;
}

function bindScanDetailClicks(root) {
  root.querySelectorAll("[data-scan-detail-id]").forEach((scanEl) => {
    scanEl.addEventListener("click", async (e) => {
      if (e.target.closest("[data-asset-jump-id]")) return;
      if (e.target.closest("[data-failed-open-scan]")) return;
      const scanId = Number(scanEl.dataset.scanDetailId);
      state.selectedScanId = scanId;
      await loadScanDetail(scanId);
      navigateTo("section-detail");
    });
  });
  root.querySelectorAll("[data-failed-open-scan]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const scanId = Number(btn.dataset.failedOpenScan);
      state.selectedScanId = scanId;
      await loadScanDetail(scanId);
      navigateTo("section-detail");
    });
  });
  root.querySelectorAll("[data-retry-scan-id]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const scanId = Number(btn.dataset.retryScanId);
      const scannerName = btn.dataset.retryScanner || "scanner";
      btn.disabled = true;
      btn.textContent = "Retrying…";
      try {
        const resp = await fetch(`/api/scans/${scanId}/retry`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        const data = await resp.json();
        if (!resp.ok || data.ok === false) {
          alert(data?.error?.message || `Retry failed (HTTP ${resp.status})`);
          btn.disabled = false;
          btn.textContent = `Retry ${scannerName}`;
          return;
        }
        btn.textContent = `Queued #${data.scan?.id}`;
        try { await loadData(); } catch (_) {}
      } catch (err) {
        alert(`Retry failed: ${err.message || err}`);
        btn.disabled = false;
        btn.textContent = `Retry ${scannerName}`;
      }
    });
  });
  root.querySelectorAll("[data-cancel-scan-id]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const scanId = Number(btn.dataset.cancelScanId);
      if (!confirm(`Cancel scan #${scanId}? Any subprocesses it is running will be killed.`)) return;
      btn.disabled = true;
      const original = btn.textContent;
      btn.textContent = "Cancelling…";
      try {
        const resp = await fetch(`/api/scans/${scanId}/cancel`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        const data = await resp.json();
        if (!resp.ok || data.ok === false) {
          alert(data?.error?.message || data?.reason || `Cancel failed (HTTP ${resp.status})`);
          btn.disabled = false;
          btn.textContent = original;
          return;
        }
        btn.textContent = data.in_process ? "Cancelling…" : "Cancelled";
        try { await loadData(); } catch (_) {}
      } catch (err) {
        alert(`Cancel failed: ${err.message || err}`);
        btn.disabled = false;
        btn.textContent = original;
      }
    });
  });
  root.querySelectorAll("[data-delete-scan-id]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const scanId = Number(btn.dataset.deleteScanId);
      const typed = prompt(
        `Permanently delete scan #${scanId} and ALL of its findings?\n` +
        `This cannot be undone. Type DELETE to confirm.`);
      if (typed !== "DELETE") return;
      btn.disabled = true;
      const original = btn.textContent;
      btn.textContent = "Deleting…";
      try {
        const resp = await fetch(`/api/scans/${scanId}/delete`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ confirm: true }),
        });
        const data = await resp.json();
        if (!resp.ok || data.ok === false) {
          alert(data?.error?.message || `Delete failed (HTTP ${resp.status})`);
          btn.disabled = false;
          btn.textContent = original;
          return;
        }
        btn.textContent = "Deleted";
        try { await loadData(); } catch (_) {}
      } catch (err) {
        alert(`Delete failed: ${err.message || err}`);
        btn.disabled = false;
        btn.textContent = original;
      }
    });
  });
  root.querySelectorAll("[data-retry-group-id]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const groupId = btn.dataset.retryGroupId;
      btn.disabled = true;
      const original = btn.textContent;
      btn.textContent = "Retrying affected…";
      try {
        const resp = await fetch(`/api/scan-groups/${encodeURIComponent(groupId)}/retry-affected`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        const data = await resp.json();
        if (!resp.ok || data.ok === false) {
          alert(data?.error?.message || `Retry failed (HTTP ${resp.status})`);
          btn.disabled = false;
          btn.textContent = original;
          return;
        }
        const count = (data.scans || []).length;
        btn.textContent = count ? `Re-queued ${count}` : "Nothing to retry";
        try { await loadData(); } catch (_) {}
      } catch (err) {
        alert(`Retry failed: ${err.message || err}`);
        btn.disabled = false;
        btn.textContent = original;
      }
    });
  });
  root.querySelectorAll("[data-asset-jump-id]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const assetId = Number(btn.dataset.assetJumpId);
      state.selectedAssetId = assetId;
      syncSelectedAssetControls();
      renderAssets();
      await loadAssetDetail(assetId);
      updateScannerNote();
      navigateTo("section-assets");
    });
  });
}

function renderVerificationInstructionCards(verification) {
  const methods = verification.instructions?.methods || {};
  return `
    <div class="verification-grid">
      <article class="artifact verification-method">
        <div class="finding-head">
          <div>
            <h3>DNS TXT</h3>
            <p class="muted">Add a TXT record to the root scope</p>
          </div>
          <span class="badge badge-info">dns</span>
        </div>
        <p><strong>Record:</strong> ${escapeHtml(methods.dns_txt?.record_name || "")}</p>
        <pre>${escapeHtml(methods.dns_txt?.record_value || "")}</pre>
      </article>
      <article class="artifact verification-method">
        <div class="finding-head">
          <div>
            <h3>File</h3>
            <p class="muted">Expose the token over HTTPS</p>
          </div>
          <span class="badge badge-info">file</span>
        </div>
        <p><strong>URL:</strong> <a href="${methods.file?.url || "#"}" target="_blank" rel="noreferrer">${escapeHtml(methods.file?.url || "")}</a></p>
        <pre>${escapeHtml(methods.file?.body || "")}</pre>
      </article>
      <article class="artifact verification-method">
        <div class="finding-head">
          <div>
            <h3>Meta Tag</h3>
            <p class="muted">Place in the document head</p>
          </div>
          <span class="badge badge-info">meta</span>
        </div>
        <p><strong>Page:</strong> <a href="${methods.meta_tag?.url || "#"}" target="_blank" rel="noreferrer">${escapeHtml(methods.meta_tag?.url || "")}</a></p>
        <pre>${escapeHtml(methods.meta_tag?.tag || "")}</pre>
      </article>
    </div>
  `;
}

function renderVerificationChecks(lastCheck) {
  if (!lastCheck?.checks?.length) {
    return "";
  }
  return `
    <div class="stack">
      ${lastCheck.checks.map((check) => `
        <article class="artifact ${check.success ? "" : "artifact-error"}">
          <div class="finding-head">
            <div>
              <h3>${escapeHtml(check.method)}</h3>
              <p class="muted">${escapeHtml(check.message)}</p>
            </div>
            <span class="badge ${check.success ? "badge-completed" : "badge-failed"}">${check.success ? "passed" : "failed"}</span>
          </div>
        </article>
      `).join("")}
    </div>
  `;
}

function renderPolicySummary() {
  if (!state.config?.scan_policies) {
    return "";
  }
  return Object.entries(state.config.scan_policies)
    .map(([name, policy]) => `${policyLabel(name)}: ${policy.require_verified ? "verified asset required" : "unverified allowed"} · ${policy.max_runtime_seconds}s`)
    .join(" | ");
}

function assetAllowedModes(asset) {
  return ["passive", "quick", "full"]
    .filter((policyName) => {
      const policy = state.config?.scan_policies?.[policyName];
      if (!policy) return false;
      if (policy.require_verified) {
        return asset.verification_status === "verified";
      }
      return true;
    })
    .map((policyName) => policyLabel(policyName))
    .join(" · ");
}

function renderAssetScanActions(detail) {
  const asset = detail.asset;
  const scanners = state.scanners.filter((scanner) => scanner.id !== "zap-report");
  if (!scanners.length) {
    return `<p class="empty">No scanners are registered.</p>`;
  }

  // Show "Run all scanners (parallel)" only if 2+ scanners are available
  // and at least one non-passive mode is currently allowed for this asset.
  const availableScanners = scanners.filter((s) => s.available);
  const anyAllowed = availableScanners.some((scanner) => {
    const modes = scanner.supported_modes?.length ? scanner.supported_modes : ["quick"];
    return modes.some((mode) => evaluateScanEligibility(asset, scanner.id, mode).allowed);
  });
  const runAllBlock = (availableScanners.length >= 2 && anyAllowed)
    ? `
      <div class="scan-action-bulk">
        <button
          type="button"
          class="primary"
          data-run-all-scanners="${asset.id}"
          title="Queue every available scanner in parallel — results stream in as each finishes."
        >
          Run all scanners (parallel)
        </button>
        <span class="muted">Runs ${availableScanners.length} scanners concurrently · partial results appear as each completes</span>
      </div>
    `
    : "";

  return `
    ${runAllBlock}
    <div class="scan-action-grid">
      ${scanners.map((scanner) => {
        const supportedModes = scanner.supported_modes?.length ? scanner.supported_modes : ["quick"];
        const buttons = supportedModes.map((mode) => {
          const eligibility = evaluateScanEligibility(asset, scanner.id, mode);
          const policy = eligibility.policy || getScanPolicy(scanner.id, mode);
          const label = scanner.id === "builtin-passive"
            ? `Run Authorized Scan`
            : `Run ${modeLabel(mode, scanner.id)} Assessment`;
          return `
            <button
              type="button"
              data-run-asset-scan="${asset.id}"
              data-scanner-id="${scanner.id}"
              data-mode="${mode}"
              ${eligibility.allowed ? "" : "disabled"}
              title="${escapeHtml(eligibility.allowed ? `${policyLabel(policy.name)} policy allows this scan.` : eligibility.reason)}"
            >
              ${escapeHtml(label)}
            </button>
          `;
        }).join("");
        return `
          <article class="scanner-item">
            <div class="finding-head">
              <strong>${escapeHtml(scanner.name)}</strong>
              <span class="badge badge-${scanner.available ? "completed" : "failed"}">
                ${scanner.available ? "ready" : "install"}
              </span>
            </div>
            <p>${escapeHtml(scanner.description)}</p>
            <p class="muted">Supported assessments: ${(scanner.supported_modes || ["quick"]).map((mode) => escapeHtml(modeLabel(mode, scanner.id))).join(" · ")}</p>
            <div class="button-row">${buttons}</div>
          </article>
        `;
      }).join("")}
    </div>
  `;
}

let _lastRenderedAssetId = null;
function renderAssetDetail() {
  const detailEl = document.getElementById("asset-detail");
  const detail = state.assetDetail;
  if (!detail) {
    detailEl.innerHTML = `
      <div class="empty-state">
        <span class="empty-state-icon">&#128274;</span>
        <p><strong>Select an asset</strong> from the table to open its verification instructions and scan controls.</p>
        <div class="verification-explainer">
          <div class="ve-row"><span class="ve-dot ve-passive"></span><span>Passive scans may run before verification is complete</span></div>
          <div class="ve-row"><span class="ve-dot ve-locked"></span><span>Quick and full scans require verified ownership</span></div>
          <div class="ve-row"><span class="ve-dot ve-locked"></span><span>Verified assets enable stronger comparison and tracking confidence</span></div>
        </div>
      </div>
    `;
    return;
  }

  const asset = detail.asset;
  const verification = detail.verification;
  const scope = detail.scope || {
    label: scopeSummary(asset),
    allow_subdomains: !!asset.allow_subdomains,
  };
  detailEl.innerHTML = `
    <section id="decision-summary" class="decision-summary" data-asset-id="${asset.id}" aria-label="Decision Summary" hidden>
      <header class="decision-summary__head">
        <div class="decision-summary__eyebrow-wrap">
          <span class="decision-summary__eyebrow">Decision Summary</span>
          <span class="decision-summary__sub">10-second snapshot</span>
        </div>
        <span class="decision-summary__priority" data-role="priority"></span>
      </header>
      <dl class="decision-summary__grid">
        <div><dt>Risk level now</dt><dd data-role="risk"></dd></div>
        <div><dt>Business consequence</dt><dd data-role="consequence"></dd></div>
        <div><dt>Recommended Next Move</dt><dd data-role="action"></dd></div>
        <div><dt>First Team to Act</dt><dd data-role="team"></dd></div>
      </dl>
    </section>
    <div id="threat-summary-hero" class="threat-hero threat-hero--loading" data-asset-id="${asset.id}">
      <div class="threat-hero__placeholder">Loading security assessment&hellip;</div>
    </div>
    <div id="threat-next-steps" class="threat-next-steps threat-next-steps--loading" data-asset-id="${asset.id}" hidden>
      <span class="threat-next-steps__eyebrow">Next Steps</span>
      <ol class="threat-next-steps__list" data-role="list"></ol>
    </div>
    <section id="remediation-progress" class="remediation-progress" data-asset-id="${asset.id}" aria-label="Remediation Progress" hidden>
      <header class="remediation-progress__head">
        <span class="remediation-progress__eyebrow">Remediation Progress</span>
        <span class="remediation-progress__headline" data-role="headline"></span>
      </header>
      <div class="remediation-progress__bar" role="img" aria-label="Remediation completion bar">
        <span class="remediation-progress__bar-fill" data-role="bar" style="width:0%"></span>
      </div>
      <dl class="remediation-progress__stats" data-role="stats"></dl>
      <div class="remediation-progress__cols" data-role="cols"></div>
    </section>
    <section id="remediation-ownership" class="rem-ownership" data-asset-id="${asset.id}" aria-label="Remediation Ownership" hidden>
      <header class="rem-ownership__head">
        <span class="rem-ownership__eyebrow">Remediation Ownership</span>
        <span class="rem-ownership__sub" data-role="sub"></span>
      </header>
      <div class="rem-ownership__table" role="table" aria-label="Recommendation owners and status">
        <div class="rem-ownership__row rem-ownership__row--head" role="row">
          <span role="columnheader">Recommendation</span>
          <span role="columnheader">Recommended Owner</span>
          <span role="columnheader">Current Status</span>
          <span role="columnheader">Remaining Work</span>
        </div>
        <div data-role="rows"></div>
      </div>
      <p class="rem-ownership__note muted">Owners are suggested based on the type of fix. Where you have an explicit owner on record, route the work to them — otherwise use the responsible team shown above.</p>
    </section>
    <section id="action-status" class="action-status" data-asset-id="${asset.id}" aria-label="Action Tracking" hidden>
      <header class="action-status__head">
        <span class="action-status__eyebrow">Action Tracking</span>
        <span class="action-status__sub" data-role="sub"></span>
      </header>
      <dl class="action-status__stats">
        <div><dt>Assignment State</dt><dd data-role="assigned">&mdash;</dd></div>
        <div><dt>Linked Work</dt><dd data-role="linked">&mdash;</dd></div>
        <div><dt>Current Status</dt><dd data-role="status">&mdash;</dd></div>
      </dl>
      <div class="action-status__table" role="table" aria-label="Recommendation tracking">
        <div class="action-status__row action-status__row--head" role="row">
          <span role="columnheader">Recommendation</span>
          <span role="columnheader">Owner / Team</span>
          <span role="columnheader">Linked Work</span>
          <span role="columnheader">Current Status</span>
        </div>
        <div data-role="rows"></div>
      </div>
      <p class="action-status__summary" data-role="summary"></p>
      <p class="action-status__note muted">Tracking reflects real assignment and ticket data on each finding. Items show "Not Yet Tracked" when no ticket has been linked.</p>
    </section>
    <section id="trend-progress" class="trend-progress" data-asset-id="${asset.id}" aria-label="Progress Over Time" hidden>
      <header class="trend-progress__head">
        <span class="trend-progress__eyebrow">Progress Over Time</span>
        <span class="trend-progress__verdict" data-role="verdict"></span>
      </header>
      <p class="trend-progress__summary" data-role="summary"></p>
      <dl class="trend-progress__metrics" data-role="metrics"></dl>
      <p class="trend-progress__note muted" data-role="note" hidden></p>
    </section>
    <section id="closing-cta" class="closing-cta" data-asset-id="${asset.id}" aria-label="Closing summary" hidden>
      <header class="closing-cta__head">
        <span class="closing-cta__eyebrow">What Happens Next</span>
        <h3 class="closing-cta__title" data-role="title">Recommended path forward</h3>
      </header>
      <div class="closing-cta__grid">
        <article class="closing-cta__col">
          <h4>What should happen next</h4>
          <p data-role="next"></p>
        </article>
        <article class="closing-cta__col">
          <h4>First Team to Act</h4>
          <p data-role="first-team"></p>
        </article>
        <article class="closing-cta__col">
          <h4>Validation After Fixes</h4>
          <p data-role="validation"></p>
        </article>
      </div>
    </section>
    <article class="artifact">
      <div class="finding-head">
        <div>
          <h3>${escapeHtml(asset.name)}</h3>
          <p class="muted"><a href="${asset.base_url}" target="_blank" rel="noreferrer">${escapeHtml(asset.base_url)}</a></p>
        </div>
        ${verificationBadge(verification.status, verification.status_label)}
      </div>
      <div class="summary-grid asset-summary-grid">
        <article class="summary-tile">
          <span>Verified Scope</span>
          <strong>${escapeHtml(scope.label)}</strong>
        </article>
        <article class="summary-tile">
          <span>Verification Method</span>
          <strong>${escapeHtml(verification.method || "Pending")}</strong>
        </article>
        <article class="summary-tile">
          <span>Allowed Scan Modes</span>
          <strong>${escapeHtml(assetAllowedModes(asset) || "Passive only")}</strong>
        </article>
        <article class="summary-tile">
          <span>Verified At</span>
          <strong>${asset.verified_at ? formatDate(asset.verified_at) : "Pending"}</strong>
        </article>
      </div>
      <div class="summary-grid asset-summary-grid">
        <article class="summary-tile">
          <span>Type / Environment</span>
          <strong>${escapeHtml(asset.asset_type || "website")} / ${escapeHtml(asset.environment || "production")}</strong>
        </article>
        <article class="summary-tile">
          <span>Recent Scans / Findings</span>
          <strong>${asset.scan_count || 0} / ${asset.finding_count || 0}</strong>
        </article>
        <article class="summary-tile">
          <span>Hostname</span>
          <strong>${escapeHtml(asset.host || asset.root_hostname || "")}</strong>
        </article>
        <article class="summary-tile">
          <span>Security Assessment Status</span>
          <strong>${escapeHtml(verification.status_label)}</strong>
        </article>
      </div>
    </article>
    <article class="artifact">
      <div class="finding-head">
        <div>
          <h3>Verified Asset Checks</h3>
          <p class="muted">Run a verification check after placing the token in DNS, a file, or a meta tag.</p>
        </div>
      </div>
      <p><strong>Status:</strong> ${escapeHtml(verification.status_label)}</p>
      <p><strong>Last checked:</strong> ${formatDate(verification.checked_at)}</p>
      <p><strong>Method:</strong> ${escapeHtml(verification.method || "Not verified yet")}</p>
      ${verification.error && verification.status !== "verified" ? `
        <div class="verify-help">
          <p><strong>We couldn't confirm ownership yet.</strong> Add the verification record shown below to your DNS provider (GoDaddy, Cloudflare, Namecheap, Route 53, etc.), then wait <strong>1–5 minutes</strong> for the change to propagate before clicking <em>Check Again</em>. If you used the file or meta-tag method, make sure the page is reachable without a login.</p>
          <details class="verify-tech">
            <summary>Show technical details</summary>
            <p class="muted" style="margin-top:6px"><code>${escapeHtml(verification.error)}</code></p>
          </details>
        </div>` : ""}
      <div class="button-row">
        <button type="button" data-verify-asset="${asset.id}" data-method="auto">${verification.error && verification.status !== "verified" ? "Check Again" : "Check All Methods"}</button>
        <button type="button" class="secondary" data-verify-asset="${asset.id}" data-method="dns_txt">Check DNS TXT</button>
        <button type="button" class="secondary" data-verify-asset="${asset.id}" data-method="file">Check File</button>
        <button type="button" class="secondary" data-verify-asset="${asset.id}" data-method="meta_tag">Check Meta Tag</button>
      </div>
      ${renderVerificationChecks(verification.last_check)}
    </article>
    ${renderAssetProtectionCard(asset)}
    <article class="artifact" data-buyer-hide="operator">
      <div class="finding-head">
        <div>
          <h3>Verification Instructions</h3>
          <p class="muted">Verification token: ${escapeHtml(verification.instructions?.token || "")}</p>
        </div>
      </div>
      ${renderVerificationInstructionCards(verification)}
    </article>
    <article class="artifact" data-buyer-hide="operator">
      <div class="finding-head">
        <div>
          <h3>Authorized Scan Actions</h3>
          <p class="muted">Use passive assessments while ownership is still being proven. Quick and full assessments follow the verification policy.</p>
        </div>
      </div>
      <p class="muted">${escapeHtml(renderPolicySummary())}</p>
      ${renderAssetScanActions(detail)}
    </article>
    <article class="artifact" data-buyer-hide="operator">
      <div class="finding-head">
        <div>
          <h3>Auth Profile</h3>
          <p class="muted">Attached authentication credentials for authenticated scanning</p>
        </div>
        ${asset.auth_profile_id
          ? `<span class="badge badge-completed">attached</span>`
          : `<span class="badge badge-info">none</span>`
        }
      </div>
      ${renderAssetAuthProfileSection(asset)}
    </article>
    <article class="artifact">
      <div class="finding-head">
        <div>
          <h3>Asset Timeline</h3>
          <p class="muted">Recent scans for this asset</p>
        </div>
        <span class="badge badge-info">${(detail.recent_scans || []).length}</span>
      </div>
      ${renderTimeline(detail.recent_scans || [], state.selectedScanId)}
    </article>
  `;

  detailEl.querySelectorAll("[data-verify-asset]").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const result = await api(`/api/assets/${asset.id}/verify`, {
          method: "POST",
          body: JSON.stringify({ method: button.dataset.method }),
        });
        state.assetDetail = result;
        flash(
          result.verification.status === "verified"
            ? "Asset verified — you can now run quick and full scans from the scan form or asset detail."
            : "Verification check completed — try another method or review the instructions below.",
          result.verification.status !== "verified"
        );
        await loadData();
      } catch (error) {
        flash(error.message, true);
      } finally {
        button.disabled = false;
      }
    });
  });

  detailEl.querySelectorAll("[data-run-all-scanners]").forEach((button) => {
    button.addEventListener("click", async () => {
      const assetId = Number(button.dataset.runAllScanners);
      button.disabled = true;
      const originalText = button.textContent;
      button.textContent = "Queueing parallel scans…";
      try {
        const result = await api("/api/scans", {
          method: "POST",
          body: JSON.stringify({
            asset_id: assetId,
            scanner: "all",
            scan_reason: getCurrentScanReason() || "Parallel multi-scanner run from asset controls.",
          }),
        });
        const queued = Array.isArray(result?.scans) ? result.scans : [];
        const failed = Array.isArray(result?.errors) ? result.errors : [];
        if (queued.length) {
          state.selectedScanId = queued[0].id;
          const names = queued.map((s) => getScanner(s.scanner)?.name || s.scanner).join(", ");
          flash(`Queued ${queued.length} scanner${queued.length > 1 ? "s" : ""} in parallel: ${names}. Results will stream in as each completes.`);
        }
        if (failed.length) {
          const detail = failed.map((e) => `${e.scanner}: ${e.message || e.code || "error"}`).join(" · ");
          flash(`${failed.length} scanner${failed.length > 1 ? "s" : ""} could not be queued — ${detail}`, true);
        }
        await loadData();
        queued.forEach((s) => startScanPoll(s.id));
      } catch (error) {
        const retry = async () => {
          const result = await api("/api/scans", {
            method: "POST",
            body: JSON.stringify({
              asset_id: assetId,
              scanner: "all",
              scan_reason: getCurrentScanReason() || "Parallel multi-scanner run from asset controls.",
              acknowledge_waf_block: true,
            }),
          });
          const queued = Array.isArray(result?.scans) ? result.scans : [];
          if (queued.length) {
            state.selectedScanId = queued[0].id;
            const names = queued.map((s) => getScanner(s.scanner)?.name || s.scanner).join(", ");
            flash(`Queued ${queued.length} scanner${queued.length > 1 ? "s" : ""} in parallel: ${names}.`);
          }
          await loadData();
          queued.forEach((s) => startScanPoll(s.id));
        };
        if (!handleScanSubmitError(error, retry)) flash(error.message, true);
      } finally {
        button.disabled = false;
        button.textContent = originalText;
      }
    });
  });

  detailEl.querySelectorAll("[data-run-asset-scan]").forEach((button) => {
    button.addEventListener("click", async () => {
      const scannerId = button.dataset.scannerId;
      const mode = button.dataset.mode || "quick";
      button.disabled = true;
      try {
        const scan = await api("/api/scans", {
          method: "POST",
          body: JSON.stringify({
            asset_id: Number(asset.id),
            scanner: scannerId,
            mode,
            scan_reason: getCurrentScanReason() || "Requested from the Authorized Scan controls.",
          }),
        });
        state.selectedScanId = scan.id;
        flash(`Scan #${scan.id} queued — ${escapeHtml(getScanner(scannerId)?.name || scannerId)} ${modeLabel(mode, scannerId)} assessment.`);
        await loadData();
        startScanPoll(scan.id);
      } catch (error) {
        const retry = async () => {
          const scan = await api("/api/scans", {
            method: "POST",
            body: JSON.stringify({
              asset_id: Number(asset.id),
              scanner: scannerId,
              mode,
              scan_reason: getCurrentScanReason() || "Requested from the Authorized Scan controls.",
              acknowledge_waf_block: true,
            }),
          });
          state.selectedScanId = scan.id;
          flash(`Scan #${scan.id} queued — ${escapeHtml(getScanner(scannerId)?.name || scannerId)} ${modeLabel(mode, scannerId)} assessment.`);
          await loadData();
          startScanPoll(scan.id);
        };
        if (!handleScanSubmitError(error, retry)) flash(error.message, true);
      } finally {
        button.disabled = false;
      }
    });
  });

  detailEl.querySelectorAll("[data-attach-auth-profile]").forEach((button) => {
    button.addEventListener("click", async () => {
      const assetId = Number(button.dataset.attachAuthProfile);
      const selectEl = detailEl.querySelector(`#attach-auth-profile-select-${assetId}`);
      const profileId = selectEl ? Number(selectEl.value) : null;
      if (!profileId) {
        flash("Choose an auth profile to attach.", true);
        return;
      }
      button.disabled = true;
      try {
        await api(`/api/assets/${assetId}/auth-profile`, {
          method: "POST",
          body: JSON.stringify({ auth_profile_id: profileId }),
        });
        flash("Auth profile attached.");
        await loadData();
      } catch (error) {
        flash(error.message, true);
      } finally {
        button.disabled = false;
      }
    });
  });

  detailEl.querySelectorAll("[data-detach-auth-profile]").forEach((button) => {
    button.addEventListener("click", async () => {
      const assetId = Number(button.dataset.detachAuthProfile);
      button.disabled = true;
      try {
        await api(`/api/assets/${assetId}/auth-profile`, {
          method: "DELETE",
        });
        flash("Auth profile detached.");
        await loadData();
      } catch (error) {
        flash(error.message, true);
      } finally {
        button.disabled = false;
      }
    });
  });

  bindScanDetailClicks(detailEl);
  loadThreatSummary(asset.id);

  if (_lastRenderedAssetId !== asset.id) {
    _lastRenderedAssetId = asset.id;
    try {
      detailEl.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (_) {
      try { detailEl.scrollIntoView(); } catch (_) {}
    }
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Threat Summary Hero — purely presentational.
// Consumes only the existing /api/threat-summary contract (verdict,
// primary_metric, impact_line, business_impact, primary_action). Renders a
// 5-second-readable executive card above the technical detail sections.
// No backend changes, no new endpoints, no new analysis.
// ─────────────────────────────────────────────────────────────────────────────
function _threatTone(verdict) {
  const v = (verdict || "").toLowerCase();
  if (v.includes("no active attack paths") && !v.includes("hardening")) return "safe";
  if (v.includes("hardening gaps remain") || v.includes("immediate-action")) return "warn";
  if (v.includes("reopened") || v.includes("account takeover") ||
      v.includes("unauthenticated") || v.includes("exposed and exploitable") ||
      v.includes("attack paths are open")) return "critical";
  return "warn";
}

// Maps the existing threat_summary tone + primary_metric label to a
// plain-language urgency word for Simple mode. NO new analysis — this is
// just a label translation.
function _audienceUrgency(tone, metricLabel) {
  if (tone === "critical") return "High";
  if (tone === "elevated" || tone === "warning") return "Medium";
  if (tone === "safe") return "Low";
  // Fall back to inferring from the metric label.
  const ml = String(metricLabel || "").toUpperCase();
  if (ml.includes("IMMEDIATE") || ml.includes("CRITICAL")) return "High";
  if (ml.includes("HIGH")) return "High";
  if (ml.includes("MEDIUM")) return "Medium";
  return "Medium";
}

// Append the operator's currently-selected audience to a share URL so the
// recipient lands on the same view (Executive / Technical / Simple). Pure
// presentation: the share page reads ?view= and applies the audience class.
// No backend or contract change. Idempotent — replaces an existing
// view= param if one is already present.
function _withAudienceParam(url, audience) {
  const aud = _AUDIENCE_VALUES.includes(audience) ? audience : _currentAudience();
  if (!url) return url;
  try {
    const u = new URL(url, window.location.origin);
    u.searchParams.set("view", aud);
    return u.toString();
  } catch (_) {
    // Best-effort string fallback for non-absolute URLs.
    const sep = url.includes("?") ? "&" : "?";
    return url.replace(/([?&])view=[^&]*&?/, "$1").replace(/[?&]$/, "") + sep + "view=" + encodeURIComponent(aud);
  }
}

// Plain-language headline for Simple mode. The raw verdict string is
// often phrased for security operators ("Hardening gaps remain —
// immediate-action recommended"); a normal business owner needs a
// one-line takeaway in their own words. Pure label translation — no
// new scoring, no new analysis. Falls back to the verdict if tone
// is unknown so we never lose information.
function _simpleHeadline(tone, verdict) {
  if (tone === "safe") return "Your site looks safe right now.";
  if (tone === "critical") return "Your site needs urgent attention.";
  if (tone === "warn" || tone === "warning" || tone === "elevated") {
    return "Your site has fixes to make.";
  }
  return verdict || "We checked your site.";
}

function _threatHeroHtml(ts) {
  const tone = _threatTone(ts.verdict);
  const metric = ts.primary_metric || { value: 0, label: "" };
  const isSafe = tone === "safe";
  const icon = isSafe ? "&#10003;" : tone === "critical" ? "&#9888;" : "&#9679;";
  const audience = _currentAudience();
  const reportActive = document.body.classList.contains("report-mode");
  const urgency = _audienceUrgency(tone, metric.label);
  // Simple-mode card: same fields, plain-language framing. Mirrors the
  // "Simple / Client Report" structure (summary / what_this_means /
  // what_to_do / urgency). All values are existing threat_summary fields,
  // re-skinned — no new scoring or analysis.
  const simpleCardHtml = `
    <aside class="audience-simple-card" data-audience-only="simple" aria-label="Plain-language summary">
      <div class="audience-simple-card__urgency audience-simple-card__urgency--${urgency.toLowerCase()}">
        <span class="audience-simple-card__urgency-label">Urgency</span>
        <span class="audience-simple-card__urgency-value">${escapeHtml(urgency)}</span>
      </div>
      <h2 class="audience-simple-card__summary">${escapeHtml(_simpleHeadline(tone, ts.verdict))}</h2>
      <dl class="audience-simple-card__lines">
        <div>
          <dt>What this means</dt>
          <dd>${escapeHtml(ts.business_impact || ts.impact_line || "")}</dd>
        </div>
        <div>
          <dt>What to do first</dt>
          <dd>${escapeHtml(ts.primary_action || "")}</dd>
        </div>
      </dl>
    </aside>
  `;
  return `
    <section class="threat-hero threat-hero--${tone}" aria-label="Security Assessment" data-asset-id="${escapeHtml(String(ts.asset_id ?? ""))}" data-asset-name="${escapeHtml(ts.asset_name || "")}">
      <header class="threat-hero__top">
        <span class="threat-hero__eyebrow">Security Assessment</span>
        <span class="threat-hero__asset">${escapeHtml(ts.asset_name || "")}</span>
        <span class="threat-hero__toggles">
          <div class="audience-switcher" role="tablist" aria-label="Report audience">
            <button type="button" class="audience-switcher__btn" data-audience-set="executive" role="tab" aria-pressed="${audience === "executive" ? "true" : "false"}">Executive</button>
            <button type="button" class="audience-switcher__btn" data-audience-set="technical" role="tab" aria-pressed="${audience === "technical" ? "true" : "false"}">Technical</button>
            <button type="button" class="audience-switcher__btn" data-audience-set="simple" role="tab" aria-pressed="${audience === "simple" ? "true" : "false"}">Simple</button>
          </div>
          <button type="button" class="threat-hero__report-toggle" data-report-toggle aria-pressed="${reportActive ? "true" : "false"}">
            ${reportActive ? "Exit Report Mode" : "Report Mode"}
          </button>
        </span>
      </header>
      ${simpleCardHtml}
      <div class="threat-hero__verdict" data-audience-hide="simple">
        <span class="threat-hero__icon" aria-hidden="true">${icon}</span>
        <h2>${escapeHtml(ts.verdict || "")}</h2>
      </div>
      <div class="threat-hero__body" data-audience-hide="simple">
        <div class="threat-hero__metric" role="figure" aria-label="${escapeHtml(metric.label || "")}">
          <span class="threat-hero__metric-value">${escapeHtml(String(metric.value ?? 0))}</span>
          <span class="threat-hero__metric-label">${escapeHtml(metric.label || "")}</span>
        </div>
        <dl class="threat-hero__lines">
          <div>
            <dt>What's exposed</dt>
            <dd>${escapeHtml(ts.impact_line || "")}</dd>
          </div>
          <div>
            <dt>If ignored</dt>
            <dd>${escapeHtml(ts.business_impact || "")}</dd>
          </div>
        </dl>
      </div>
      <footer class="threat-hero__action" data-audience-hide="simple">
        <span class="threat-hero__action-label">Do this now</span>
        <p class="threat-hero__action-text">${escapeHtml(ts.primary_action || "")}</p>
      </footer>
    </section>
  `;
}

async function loadThreatSummary(assetId) {
  const host = document.getElementById("threat-summary-hero");
  if (!host || String(host.dataset.assetId) !== String(assetId)) return;
  try {
    const ts = await api(`/api/threat-summary?asset_id=${encodeURIComponent(assetId)}`);
    const current = document.getElementById("threat-summary-hero");
    if (!current || String(current.dataset.assetId) !== String(assetId)) return;
    current.outerHTML = _threatHeroHtml(ts);
    _bindAudienceSwitcher();
    _bindReportToggle();
    _renderReportCover();
    loadNextSteps(assetId, ts);
  } catch (err) {
    const current = document.getElementById("threat-summary-hero");
    if (!current || String(current.dataset.assetId) !== String(assetId)) return;
    current.classList.remove("threat-hero--loading");
    current.classList.add("threat-hero--error");
    current.innerHTML =
      `<div class="threat-hero__placeholder">Security assessment unavailable. ` +
      `Run a scan to generate one.</div>`;
  }
}

// Top 1–3 fix steps from the existing /api/fix-plan endpoint. Read-only
// pass-through: no scoring, no analysis, just a buyer-friendly CTA list.
async function loadNextSteps(assetId, ts) {
  const block = document.getElementById("threat-next-steps");
  if (!block || String(block.dataset.assetId) !== String(assetId)) return;
  try {
    const fp = await api(`/api/fix-plan?asset_id=${encodeURIComponent(assetId)}`);
    const cur = document.getElementById("threat-next-steps");
    if (!cur || String(cur.dataset.assetId) !== String(assetId)) return;
    const steps = (fp.fix_plan_steps || []).slice(0, 3);
    if (!steps.length) {
      cur.hidden = true;
      // Still surface remediation progress (e.g. all clear / completed counts)
      // even when no open recommendations exist for this asset.
      _renderRemediationProgress(assetId, fp, []);
      _renderRemediationOwnership(assetId, fp, []);
      _renderActionStatus(assetId, fp, []);
      _renderDecisionSummary(assetId, ts, fp, []);
      _renderClosingCta(assetId, ts, fp, []);
      loadTrendProgress(assetId);
      return;
    }
    cur.querySelector('[data-role="list"]').innerHTML = steps.map((s, i) => {
      const findings = Array.isArray(s.findings) ? s.findings : [];
      const hasFindings = findings.length > 0;
      const previewLimit = 8;
      const preview = findings.slice(0, previewLimit);
      const overflow = Math.max(0, findings.length - preview.length);
      const findingsList = hasFindings
        ? `
          <ul class="threat-next-steps__findings">
            ${preview.map((f) => {
              const sev = String(f.severity || "info").toLowerCase();
              const status = String(f.remediation_status || "open").toLowerCase();
              const isRegressed = status === "regressed";
              const fid = f.finding_id != null ? String(f.finding_id) : "";
              return `
                <li>
                  <span class="threat-next-steps__sev threat-next-steps__sev--${sev}">${escapeHtml(sev)}</span>
                  <button type="button" class="threat-next-steps__finding-title threat-next-steps__jump" data-jump-finding-id="${escapeHtml(fid)}" title="Open technical detail in Findings">
                    ${escapeHtml(f.title || f.rule_id || "Finding")}
                    <span class="threat-next-steps__jump-icon" aria-hidden="true">↗</span>
                  </button>
                  ${isRegressed ? `<span class="threat-next-steps__regressed">regressed</span>` : ""}
                </li>
              `;
            }).join("")}
            ${overflow > 0 ? `<li class="threat-next-steps__more"><button type="button" class="threat-next-steps__jump-all" data-jump-findings-tab="1">See all ${findings.length} findings in this group →</button></li>` : ""}
          </ul>
        `
        : "";
      const count = typeof s.finding_count === "number" ? s.finding_count : findings.length;
      const countLabel = `${count} finding${count === 1 ? "" : "s"}`;
      return `
        <li>
          <span class="threat-next-steps__num">${i + 1}</span>
          <div class="threat-next-steps__item">
            ${hasFindings ? `
              <details class="threat-next-steps__details">
                <summary>
                  <strong>${escapeHtml(s.title || "")}</strong>
                  ${s.rationale ? `<p>${escapeHtml(s.rationale)}</p>` : ""}
                  <span class="threat-next-steps__count">${countLabel}</span>
                  <span class="threat-next-steps__toggle" aria-hidden="true">Show findings</span>
                </summary>
                ${findingsList}
              </details>
            ` : `
              <strong>${escapeHtml(s.title || "")}</strong>
              ${s.rationale ? `<p>${escapeHtml(s.rationale)}</p>` : ""}
              ${typeof s.finding_count === "number" ? `<span class="threat-next-steps__count">${countLabel}</span>` : ""}
            `}
          </div>
        </li>
      `;
    }).join("");

    // Remediation Handoff was previously appended here. Removed in the
    // Workflow Hardening pass — the per-step ownership in Remediation
    // Ownership and the assignment/ticket data in Action Tracking now
    // cover the same ground with real, deterministic information.
    const staleHandoff = cur.querySelector('[data-role="handoff"]');
    if (staleHandoff) staleHandoff.remove();

    cur.classList.remove("threat-next-steps--loading");
    cur.hidden = false;

    // Render the Remediation Progress section using existing finding statuses
    // and the same fix-plan payload — no new endpoints, no invented workflow.
    _renderRemediationProgress(assetId, fp, steps);
    _renderRemediationOwnership(assetId, fp, steps);
    _renderActionStatus(assetId, fp, steps);
    _renderDecisionSummary(assetId, ts, fp, steps);
    _renderClosingCta(assetId, ts, fp, steps);
    loadTrendProgress(assetId);
  } catch (err) {
    // Silent — the hero still tells the buyer what to do next.
    const cur = document.getElementById("threat-next-steps");
    if (cur) cur.hidden = true;
    _renderRemediationProgress(assetId, null, []);
    _renderRemediationOwnership(assetId, null, []);
    _renderActionStatus(assetId, null, []);
    _renderDecisionSummary(assetId, ts, null, []);
    _renderClosingCta(assetId, ts, null, []);
    loadTrendProgress(assetId);
  }
}

// Delegated jump-to-finding handler for the Next Steps drill-in. Bound once
// at module load — works regardless of how many times loadNextSteps re-renders
// the inner HTML.
let _nextStepsJumpBound = false;
function _bindNextStepsJump() {
  if (_nextStepsJumpBound) return;
  _nextStepsJumpBound = true;
  document.addEventListener("click", (ev) => {
    const jumpAll = ev.target.closest && ev.target.closest("[data-jump-findings-tab]");
    const jumpOne = ev.target.closest && ev.target.closest("[data-jump-finding-id]");
    if (!jumpAll && !jumpOne) return;
    ev.preventDefault();
    const navLink = document.querySelector('[data-nav-target="section-findings"]');
    if (navLink) navLink.click();
    if (jumpOne) {
      const fid = jumpOne.getAttribute("data-jump-finding-id");
      if (!fid) return;
      // Wait one tick so the section becomes visible before we look for the row.
      setTimeout(() => {
        const row = document.querySelector(`[data-finding-row-id="${CSS.escape(fid)}"]`);
        if (!row) return;
        try { row.scrollIntoView({ behavior: "smooth", block: "center" }); } catch (_) { row.scrollIntoView(); }
        row.classList.remove("finding-jump-flash");
        // Force reflow so the animation restarts on rapid re-clicks.
        // eslint-disable-next-line no-unused-expressions
        void row.offsetWidth;
        row.classList.add("finding-jump-flash");
        if (row._flashTimer) clearTimeout(row._flashTimer);
        row._flashTimer = setTimeout(() => {
          row.classList.remove("finding-jump-flash");
          row._flashTimer = null;
        }, 1800);
      }, 60);
    }
  });
}
_bindNextStepsJump();

// ─────────────────────────────────────────────────────────────────────────────
// Remediation Tracking — buyer-friendly view of existing remediation_status
// fields on findings. NO new analysis, NO scoring, NO workflow invented.
// Statuses are real DB values: open / in_progress / regressed (= still open),
// fixed / verified (= completed), false_positive / accepted_risk (= reviewed).
// Pulls findings from the already-loaded global state.findings (same data
// source as the Findings tab); falls back gracefully if absent.
// ─────────────────────────────────────────────────────────────────────────────

const _REM_OPEN_SET = new Set(["open", "regressed"]);
const _REM_INPROG_SET = new Set(["in_progress"]);
const _REM_DONE_SET = new Set(["fixed", "verified"]);
const _REM_REVIEWED_SET = new Set(["false_positive", "accepted_risk"]);

function _findingsForAsset(assetId) {
  const all = (typeof state !== "undefined" && Array.isArray(state.findings))
    ? state.findings : [];
  const aid = Number(assetId);
  return all.filter((f) => Number(f.asset_id) === aid);
}

function _findingTs(f) {
  const raw = f && (f.last_seen || f.updated_at || f.fixed_at || f.verified_at || f.first_seen);
  if (!raw) return 0;
  if (typeof raw === "number") return raw < 1e12 ? raw * 1000 : raw;
  const parsed = Date.parse(String(raw));
  return Number.isFinite(parsed) ? parsed : 0;
}

function _remediationBuckets(findings) {
  const b = { open: [], in_progress: [], completed: [], reviewed: [] };
  for (const f of findings) {
    const s = String(f.remediation_status || "open").toLowerCase();
    if (_REM_OPEN_SET.has(s)) b.open.push(f);
    else if (_REM_INPROG_SET.has(s)) b.in_progress.push(f);
    else if (_REM_DONE_SET.has(s)) b.completed.push(f);
    else if (_REM_REVIEWED_SET.has(s)) b.reviewed.push(f);
    else b.open.push(f);
  }
  return b;
}

function _renderRemediationProgress(assetId, fp, topSteps) {
  const host = document.getElementById("remediation-progress");
  if (!host || String(host.dataset.assetId) !== String(assetId)) return;

  const findings = _findingsForAsset(assetId);
  if (!findings.length) { host.hidden = true; return; }

  const buckets = _remediationBuckets(findings);
  const tracked = buckets.open.length + buckets.in_progress.length + buckets.completed.length;
  if (tracked === 0 && buckets.reviewed.length === 0) { host.hidden = true; return; }
  const pct = tracked > 0 ? Math.round((buckets.completed.length / tracked) * 100) : 0;
  const remaining = buckets.open.length + buckets.in_progress.length;

  host.querySelector('[data-role="bar"]').style.width = `${pct}%`;
  host.dataset.pct = String(pct);

  const headline = remaining === 0
    ? "All recommended fixes completed"
    : `${remaining} of ${tracked} recommended ${tracked === 1 ? "fix" : "fixes"} still need attention`;
  host.querySelector('[data-role="headline"]').textContent = headline;

  const stat = (label, val) =>
    `<div><dt>${escapeHtml(label)}</dt><dd>${val}</dd></div>`;
  const stats = host.querySelector('[data-role="stats"]');
  stats.innerHTML = [
    stat("Total recommended fixes", tracked),
    stat("Resolved", `${buckets.completed.length} (${pct}%)`),
    stat("Remaining work", remaining),
  ].join("");

  // Top recommended fixes mapped to their finding count + status flag, so the
  // viewer sees which open work belongs to the top-3 plan items.
  const topMap = (Array.isArray(topSteps) ? topSteps : []).map((s, i) => {
    const count = Array.isArray(s.findings) ? s.findings.length : (s.finding_count || 0);
    return `<li><span class="remediation-progress__top-num">${i + 1}</span>
      <span class="remediation-progress__top-title">${escapeHtml(s.title || "")}</span>
      <span class="remediation-progress__top-count">Still open &middot; ${count} ${count === 1 ? "finding" : "findings"}</span>
    </li>`;
  }).join("");

  const recent = buckets.completed
    .slice()
    .sort((a, b) => _findingTs(b) - _findingTs(a))
    .slice(0, 3);
  const recentList = recent.length
    ? recent.map((f) => `<li>${escapeHtml(f.title || f.rule_id || "Resolved finding")}</li>`).join("")
    : `<li class="remediation-progress__empty">No completed fixes recorded yet.</li>`;

  const cols = host.querySelector('[data-role="cols"]');
  cols.innerHTML = `
    <div class="remediation-progress__col remediation-progress__col--open">
      <h4>Open Recommendations <span class="remediation-progress__pill">${remaining}</span></h4>
      ${topMap
        ? `<ol class="remediation-progress__top-list">${topMap}</ol>`
        : `<p class="remediation-progress__empty">No open recommendations &mdash; everything verified is currently clear.</p>`}
    </div>
    <div class="remediation-progress__col remediation-progress__col--done">
      <h4>Completed Actions <span class="remediation-progress__pill">${buckets.completed.length}</span></h4>
      <ul class="remediation-progress__recent-list">${recentList}</ul>
      ${buckets.reviewed.length
        ? `<p class="remediation-progress__note">Plus ${buckets.reviewed.length} item${buckets.reviewed.length === 1 ? "" : "s"} reviewed and accepted or marked not applicable.</p>`
        : ""}
    </div>
  `;

  host.classList.toggle("remediation-progress--complete", remaining === 0);
  host.hidden = false;
}

// ─────────────────────────────────────────────────────────────────────────────
// Remediation Ownership — recommendation -> responsible team + status.
// Owners are NOT invented. They are a deterministic mapping from the existing
// fix_plan_steps[].group_key (already produced by sitewatch/fix_plan.py).
// Status & remaining-work counts come from the same finding remediation_status
// values used by Remediation Tracking. NO scoring, NO new endpoints, NO data
// fabrication.
// ─────────────────────────────────────────────────────────────────────────────

const _OWNER_BY_GROUP = {
  regressed:        "Web application owner",
  identity_exposed: "Identity / authentication owner",
  sensitive_leak:   "Web application owner",
  chain_critical:   "Infrastructure / hosting owner",
  other_critical:   "Web application owner",
  medium:           "Web application owner",
  low:              "Web application owner",
};

function _ownerForStep(step) {
  const g = String(step && step.group_key || "").toLowerCase();
  return _OWNER_BY_GROUP[g] || "Web application owner";
}

function _stepStatus(step) {
  // Aggregate the per-finding remediation_status values inside this fix step.
  // Mirrors the open / in_progress / done / reviewed bucketing used elsewhere.
  const fs = Array.isArray(step && step.findings) ? step.findings : [];
  const total = fs.length;
  let open = 0, inProg = 0, done = 0, reviewed = 0;
  for (const f of fs) {
    const s = String(f.remediation_status || "open").toLowerCase();
    if (_REM_DONE_SET.has(s)) done++;
    else if (_REM_INPROG_SET.has(s)) inProg++;
    else if (_REM_REVIEWED_SET.has(s)) reviewed++;
    else open++; // open, regressed, unknown -> treat as open
  }
  const remaining = open + inProg;
  let label, tone;
  if (total === 0) { label = "Not started"; tone = "neutral"; }
  else if (remaining === 0 && done > 0) { label = "Resolved"; tone = "good"; }
  else if (inProg > 0 && open === 0) { label = "In progress"; tone = "warn"; }
  else if (done > 0 || inProg > 0) { label = "In progress"; tone = "warn"; }
  else { label = "Not started"; tone = "neutral"; }
  return { label, tone, total, open, in_progress: inProg, done, reviewed, remaining };
}

function _renderRemediationOwnership(assetId, fp, topSteps) {
  const host = document.getElementById("remediation-ownership");
  if (!host || String(host.dataset.assetId) !== String(assetId)) { return; }

  const steps = Array.isArray(topSteps) ? topSteps : [];
  if (!steps.length) { host.hidden = true; return; }

  const rows = steps.map((s, i) => {
    const owner = _ownerForStep(s);
    const st = _stepStatus(s);
    const remainingTxt = st.total === 0
      ? "&mdash;"
      : (st.remaining === 0
          ? "Nothing outstanding"
          : `${st.remaining} of ${st.total} ${st.total === 1 ? "finding" : "findings"} still open`);
    return `
      <div class="rem-ownership__row" role="row">
        <span role="cell" class="rem-ownership__rec">
          <span class="rem-ownership__num">${i + 1}</span>
          <span class="rem-ownership__title">${escapeHtml(s.title || "")}</span>
        </span>
        <span role="cell" class="rem-ownership__owner">${escapeHtml(owner)}</span>
        <span role="cell" class="rem-ownership__status rem-ownership__status--${st.tone}">${escapeHtml(st.label)}</span>
        <span role="cell" class="rem-ownership__remaining">${remainingTxt}</span>
      </div>
    `;
  }).join("");

  host.querySelector('[data-role="rows"]').innerHTML = rows;
  const sub = host.querySelector('[data-role="sub"]');
  if (sub) {
    sub.textContent = `${steps.length} recommendation${steps.length === 1 ? "" : "s"} ready to assign`;
  }
  host.hidden = false;
}

// ─────────────────────────────────────────────────────────────────────────────
// Demo Closing Mode — Decision Summary + Closing CTA.
// A buyer-facing decision layer that makes the report easy to act on during
// a live demo or client review. Reuses ONLY existing data:
//   risk:       ts.risk_rating (or executive summary risk rating)
//   counts:     ts.severity_counts
//   action:     fix_plan_steps[0].title
//   team:       _ownerForStep(fix_plan_steps[0])
//   open work:  derived from finding remediation_status (same buckets as
//               Remediation Tracking)
// NO new endpoints, NO new scoring, NO invented workflow.
// ─────────────────────────────────────────────────────────────────────────────

function _dsMetricLabel(ts) {
  // ts.primary_metric is { value: number, label: "IMMEDIATE ISSUE(S)" |
  // "HIGH-PRIORITY ISSUE(S)" | "OPEN FINDING(S)" } — produced by
  // sitewatch/threat_summary.py:primary_metric. We do not invent fields.
  const pm = (ts && ts.primary_metric) || {};
  const lbl = String(pm.label || "").toUpperCase();
  return { value: Number(pm.value || 0), label: lbl };
}

function _dsRiskInfo(ts) {
  // The verdict sentence IS the risk-level statement in the threat summary
  // contract. Tone is derived from the existing primary_metric label, which
  // already classifies severity (Immediate / High / Open).
  const verdict = String((ts && ts.verdict) || "").trim() || "Not yet rated";
  const { value, label } = _dsMetricLabel(ts);
  let tone = "neutral";
  if (value > 0 && label.startsWith("IMMEDIATE")) tone = "bad";
  else if (value > 0 && label.startsWith("HIGH"))  tone = "warn";
  else if (value === 0)                            tone = "good";
  return { label: verdict, tone };
}

function _dsConsequenceLine(ts) {
  // Reuse the existing buyer-facing business_impact sentence from the
  // threat summary payload — no new analysis.
  const bi = String((ts && ts.business_impact) || "").trim();
  if (bi) return bi;
  const il = String((ts && ts.impact_line) || "").trim();
  if (il) return il;
  return "No severe exposure detected — current posture is consistent with routine maintenance.";
}

function _dsPriorityLabel(ts, openRemaining) {
  const { value, label } = _dsMetricLabel(ts);
  if (value > 0 && label.startsWith("IMMEDIATE")) {
    return { text: "Immediate action recommended", tone: "bad" };
  }
  if (value > 0 && label.startsWith("HIGH")) {
    return { text: "Remediation should begin this sprint", tone: "warn" };
  }
  if (Number(openRemaining || 0) > 0) {
    return { text: "Schedule into normal maintenance", tone: "neutral" };
  }
  return { text: "Continue monitoring", tone: "good" };
}

function _dsOpenRemaining(assetId) {
  const findings = _findingsForAsset(assetId);
  if (!findings.length) return 0;
  const b = _remediationBuckets(findings);
  return b.open.length + b.in_progress.length;
}

function _renderDecisionSummary(assetId, ts, fp, topSteps) {
  const host = document.getElementById("decision-summary");
  if (!host || String(host.dataset.assetId) !== String(assetId)) return;

  // Need at least a threat summary to populate the decision row.
  if (!ts || typeof ts !== "object") { host.hidden = true; return; }

  const risk = _dsRiskInfo(ts);
  const consequence = _dsConsequenceLine(ts);
  const openRemaining = _dsOpenRemaining(assetId);
  const top = (Array.isArray(topSteps) && topSteps.length)
    ? topSteps[0]
    : (fp && Array.isArray(fp.fix_plan_steps) && fp.fix_plan_steps.length ? fp.fix_plan_steps[0] : null);
  // Prefer the canned, buyer-friendly primary_action sentence already produced
  // by the threat summary; fall back to the top fix step's title.
  const tsAction = String((ts && ts.primary_action) || "").trim();
  const action = tsAction || (top
    ? (top.title || "Address the highest-priority finding first")
    : (openRemaining > 0
        ? "Review the remaining open findings and assign owners"
        : "Maintain current controls; re-scan on the next cycle"));
  const team = top ? _ownerForStep(top) : "Web application owner";
  const priority = _dsPriorityLabel(ts, openRemaining);

  host.querySelector('[data-role="risk"]').innerHTML =
    `<span class="decision-summary__risk decision-summary__risk--${risk.tone}">${escapeHtml(risk.label)}</span>`;
  host.querySelector('[data-role="consequence"]').textContent = consequence;
  host.querySelector('[data-role="action"]').textContent = action;
  host.querySelector('[data-role="team"]').textContent = team;

  const pri = host.querySelector('[data-role="priority"]');
  pri.textContent = priority.text;
  pri.className = `decision-summary__priority decision-summary__priority--${priority.tone}`;

  host.hidden = false;
}

function _renderClosingCta(assetId, ts, fp, topSteps) {
  const host = document.getElementById("closing-cta");
  if (!host || String(host.dataset.assetId) !== String(assetId)) return;
  if (!ts || typeof ts !== "object") { host.hidden = true; return; }

  const openRemaining = _dsOpenRemaining(assetId);
  const top = (Array.isArray(topSteps) && topSteps.length)
    ? topSteps[0]
    : (fp && Array.isArray(fp.fix_plan_steps) && fp.fix_plan_steps.length ? fp.fix_plan_steps[0] : null);
  const team = top ? _ownerForStep(top) : "Web application owner";

  let nextLine;
  if (top) {
    const count = Array.isArray(top.findings) ? top.findings.length : (top.finding_count || 0);
    nextLine = `Begin work on "${top.title || "the top recommendation"}"${count ? ` (${count} finding${count === 1 ? "" : "s"})` : ""} and assign each item to its responsible team.`;
  } else if (openRemaining > 0) {
    nextLine = `Triage the ${openRemaining} open item${openRemaining === 1 ? "" : "s"} and route each to its responsible team.`;
  } else {
    nextLine = "No open recommendations — maintain current controls and continue monitoring.";
  }

  const validationLine = openRemaining > 0
    ? "Re-run an authorized assessment after each fix to confirm the finding is resolved and no regressions were introduced."
    : "Schedule a recurring assessment so future regressions are caught early.";

  host.querySelector('[data-role="next"]').textContent = nextLine;
  host.querySelector('[data-role="first-team"]').textContent = team;
  host.querySelector('[data-role="validation"]').textContent = validationLine;
  host.hidden = false;
}

// ─────────────────────────────────────────────────────────────────────────────
// Action Sync Mode — Action Status section
// Surfaces whether each top recommendation has been turned into tracked
// work, using ONLY existing per-finding fields:
//   findings[].assignee / assignee_user_id / assignee_name / assignee_email
//   findings[].ticket_id / ticket_provider / ticket_url / ticket_key
//                        / ticket_status_cached
//   findings[].remediation_status
// No new analysis layer, no scoring, no invented workflow. Step rows reuse
// _ownerForStep (same mapping as Remediation Ownership) and _stepStatus.
// ─────────────────────────────────────────────────────────────────────────────

function _findingByIdMap(assetId) {
  const list = _findingsForAsset(assetId);
  const m = new Map();
  for (const f of list) {
    if (f && f.id != null) m.set(Number(f.id), f);
  }
  return m;
}

function _isAssigned(f) {
  if (!f) return false;
  if (f.assignee_user_id != null && String(f.assignee_user_id).trim() !== "") return true;
  const a = String(f.assignee || "").trim();
  const an = String(f.assignee_name || "").trim();
  const ae = String(f.assignee_email || "").trim();
  return Boolean(a || an || ae);
}

function _isTracked(f) {
  if (!f) return false;
  const url = String(f.ticket_url || "").trim();
  const key = String(f.ticket_key || "").trim();
  const id  = String(f.ticket_id  || "").trim();
  return Boolean(url || key || id);
}

function _stepFindings(step, byId) {
  const out = [];
  const list = Array.isArray(step && step.findings) ? step.findings : [];
  for (const e of list) {
    const fid = e && e.finding_id;
    if (fid == null) continue;
    const full = byId.get(Number(fid));
    if (full) out.push(full);
  }
  return out;
}

function _trackedSummaryForStep(stepFindings) {
  // Pick the first finding in the step that has any ticket reference, so the
  // user sees a real link if one exists. If multiple are tracked, indicate
  // the additional count without inventing aggregate state.
  let primary = null;
  let trackedCount = 0;
  for (const f of stepFindings) {
    if (_isTracked(f)) {
      trackedCount++;
      if (!primary) primary = f;
    }
  }
  if (!primary) return { html: '<span class="action-status__not-tracked">Not Yet Tracked</span>', tracked: 0 };
  const provider = String(primary.ticket_provider || "").trim();
  const key = String(primary.ticket_key || primary.ticket_id || "").trim();
  const url = String(primary.ticket_url || "").trim();
  const cachedStatus = String(primary.ticket_status_cached || "").trim();
  const label = (provider ? provider + ": " : "") + (key || "tracked");
  const linkHtml = url
    ? `<a href="${escapeHtml(url)}" target="_blank" rel="noreferrer">${escapeHtml(label)}</a>`
    : escapeHtml(label);
  const extra = trackedCount > 1 ? ` <span class="muted">+${trackedCount - 1} more</span>` : "";
  const statusBadge = cachedStatus
    ? ` <span class="action-status__ticket-status">${escapeHtml(cachedStatus)}</span>`
    : "";
  return { html: linkHtml + statusBadge + extra, tracked: trackedCount };
}

function _accountabilityLine(totals) {
  // Plain-language summary chosen from a small fixed set — no scoring.
  const { remaining, assigned, tracked, completed } = totals;
  if (remaining === 0 && completed >= 0) return "No unresolved actions remain.";
  if (assigned === 0 && tracked === 0) return "Priority work is identified but not yet assigned.";
  const covered = Math.max(assigned, tracked);
  if (covered >= remaining) return "Most priority actions are now tracked and in progress.";
  if (covered >= Math.ceil(remaining / 2)) return "Some priority work is tracked — assign the remaining items to keep momentum.";
  return "Most priority work is not yet tracked — assign owners and link tickets to begin progress.";
}

function _renderActionStatus(assetId, fp, topSteps) {
  const host = document.getElementById("action-status");
  if (!host || String(host.dataset.assetId) !== String(assetId)) return;

  const findings = _findingsForAsset(assetId);
  if (!findings.length) { host.hidden = true; return; }

  const byId = _findingByIdMap(assetId);
  const buckets = _remediationBuckets(findings);
  const remainingFindings = buckets.open.concat(buckets.in_progress);
  const remaining = remainingFindings.length;
  const completed = buckets.completed.length;
  const total = findings.length;

  // Top stat row counts apply to remaining (open + in_progress) work — that
  // is what assignment / tracking actually concerns. If nothing is open, fall
  // back to the all-findings denominator so the row still makes sense.
  const denom = remaining > 0 ? remainingFindings : findings;
  let assigned = 0, tracked = 0;
  for (const f of denom) {
    if (_isAssigned(f)) assigned++;
    if (_isTracked(f))  tracked++;
  }
  const inProg = buckets.in_progress.length;
  const open   = buckets.open.length;

  host.querySelector('[data-role="sub"]').textContent =
    `${remaining} remaining · ${completed} completed (out of ${total})`;
  host.querySelector('[data-role="assigned"]').textContent =
    `${assigned} of ${denom.length} assigned`;
  host.querySelector('[data-role="linked"]').textContent =
    `${tracked} of ${denom.length} tracked`;
  host.querySelector('[data-role="status"]').textContent =
    `${inProg} in progress · ${completed} completed · ${open} unresolved`;

  // Per-recommendation rows. Use the same top-3 fix steps that the rest of
  // the report already shows, so the buyer sees identical priorities.
  const steps = (Array.isArray(topSteps) && topSteps.length)
    ? topSteps
    : (fp && Array.isArray(fp.fix_plan_steps) ? fp.fix_plan_steps.slice(0, 3) : []);

  const rowsHost = host.querySelector('[data-role="rows"]');
  if (steps.length) {
    rowsHost.innerHTML = steps.map((s) => {
      const sf = _stepFindings(s, byId);
      const owner = _ownerForStep(s);
      const trackedCell = _trackedSummaryForStep(sf);
      const status = _stepStatus(s);
      return `
        <div class="action-status__row" role="row">
          <span role="cell"><strong>${escapeHtml(s.title || "Recommendation")}</strong></span>
          <span role="cell">${escapeHtml(owner)}</span>
          <span role="cell">${trackedCell.html}</span>
          <span role="cell"><span class="action-status__pill action-status__pill--${status.tone}">${escapeHtml(status.label)}</span></span>
        </div>
      `;
    }).join("");
  } else {
    rowsHost.innerHTML = `<div class="action-status__row action-status__row--empty" role="row"><span role="cell" class="muted">No open recommendations to track.</span></div>`;
  }

  host.querySelector('[data-role="summary"]').textContent =
    _accountabilityLine({ remaining, assigned, tracked, completed });

  host.hidden = false;
}

// ─────────────────────────────────────────────────────────────────────────────
// Trend + Proof — Progress Over Time
// Pulls trend verdict + posture narrative from the existing
// /api/executive-summary endpoint (overall_posture.trend / .narrative,
// summary_counts.{regressed_count,open_findings}) and proof counts from the
// latest completed scan's existing comparison block (new_count / resolved_count
// / recurring_count). NO new endpoints, NO new scoring, NO invented workflow.
// ─────────────────────────────────────────────────────────────────────────────

function _latestCompletedScanIdForAsset(assetId) {
  const scans = (typeof state !== "undefined" && Array.isArray(state.scans))
    ? state.scans : [];
  const aid = Number(assetId);
  const mine = scans.filter((s) =>
    Number(s.asset_id) === aid && s.status === "completed");
  if (!mine.length) return null;
  mine.sort((a, b) => {
    const at = Date.parse(a.finished_at || a.completed_at || a.started_at || "") || 0;
    const bt = Date.parse(b.finished_at || b.completed_at || b.started_at || "") || 0;
    if (bt !== at) return bt - at;
    return Number(b.id) - Number(a.id);
  });
  return mine[0].id;
}

function _trendVerdict(trend) {
  const t = String(trend || "").toLowerCase();
  if (t === "improving") return { key: "improving", label: "Improving", tone: "good" };
  if (t === "worsening") return { key: "regressed", label: "Regressed", tone: "warn" };
  if (t === "stable")    return { key: "stable",    label: "No meaningful change", tone: "neutral" };
  return { key: "unknown", label: "No meaningful change", tone: "neutral" };
}

function _trendBuyerSummary(verdict, comparison, regressedCount, openCount) {
  // Prefer canned, buyer-readable copy that aligns with the user's examples.
  // Falls back gracefully when no comparison baseline exists.
  const cmp = (comparison && comparison.status === "comparable") ? comparison : null;
  const newC = cmp ? Number(cmp.new_count || 0) : 0;
  const resC = cmp ? Number(cmp.resolved_count || 0) : 0;
  const regC = Number(regressedCount || 0);

  if (verdict.key === "improving") {
    if (resC > 0 && newC === 0) {
      return "Risk is decreasing as issues are being resolved.";
    }
    if (resC > 0 && newC > 0) {
      return "Risk is decreasing overall — resolved items outpace new ones.";
    }
    return "Overall exposure is trending down since the last assessment.";
  }
  if (verdict.key === "regressed") {
    if (regC > 0) {
      return "Critical protections reopened after earlier fixes.";
    }
    if (newC > 0 && resC === 0) {
      return "New issues have appeared since the last assessment.";
    }
    return "Exposure has increased since the last assessment.";
  }
  if (verdict.key === "stable") {
    return "Exposure remains largely unchanged since the last assessment.";
  }
  // unknown
  if (Number(openCount || 0) > 0) {
    return "No prior assessment to compare against yet — current exposure shown below.";
  }
  return "No prior assessment to compare against yet.";
}

function _trendMetricTile(label, value, tone) {
  const t = tone ? ` trend-progress__metric--${tone}` : "";
  return `
    <div class="trend-progress__metric${t}">
      <dt>${escapeHtml(label)}</dt>
      <dd>${escapeHtml(String(value))}</dd>
    </div>
  `;
}

async function loadTrendProgress(assetId) {
  const host = document.getElementById("trend-progress");
  if (!host || String(host.dataset.assetId) !== String(assetId)) return;

  const scanId = _latestCompletedScanIdForAsset(assetId);
  let exec = null;
  let scan = null;
  try {
    const calls = [api(`/api/executive-summary?asset_id=${encodeURIComponent(assetId)}`)];
    if (scanId) calls.push(api(`/api/scans/${encodeURIComponent(scanId)}`));
    const results = await Promise.allSettled(calls);
    if (results[0] && results[0].status === "fulfilled") exec = results[0].value;
    if (results[1] && results[1].status === "fulfilled") scan = results[1].value;
  } catch (_) { /* tolerated — render below using whatever we have */ }

  const cur = document.getElementById("trend-progress");
  if (!cur || String(cur.dataset.assetId) !== String(assetId)) return;

  const execAvailable = !!exec;
  const posture = (exec && exec.overall_posture) || {};
  const counts  = (exec && exec.summary_counts)  || {};
  // Trend is only trustworthy when exec actually responded; otherwise "unknown".
  const trend   = execAvailable ? (posture.trend || "unknown") : "unknown";
  const verdict = _trendVerdict(trend);

  const comparison = (scan && scan.comparison) || null;
  const cmpComparable = !!(comparison && comparison.status === "comparable");
  const newCount = cmpComparable ? Number(comparison.new_count || 0) : null;
  const resolvedCount = cmpComparable ? Number(comparison.resolved_count || 0) : null;
  const recurringCount = cmpComparable ? Number(comparison.recurring_count || 0) : null;
  // Exec-derived counts are only meaningful when exec succeeded — never
  // synthesize zeros for them.
  const regressedCount = execAvailable ? Number(counts.regressed_count || 0) : null;
  const openCount = execAvailable ? Number(counts.open_findings || 0) : null;

  // If we have nothing meaningful at all (no exec, no comparison), hide.
  if (!execAvailable && !cmpComparable) { cur.hidden = true; return; }

  // Buyer-readable summary line. Special-case the partial-failure split:
  // comparison data is real but trend signal is missing — avoid the
  // "no prior assessment" line which would be factually wrong.
  let summary;
  if (!execAvailable && cmpComparable) {
    if ((resolvedCount || 0) > (newCount || 0)) {
      summary = "Resolved items outpace new ones since the last assessment.";
    } else if ((newCount || 0) > (resolvedCount || 0)) {
      summary = "New issues outpace resolved ones since the last assessment.";
    } else {
      summary = "Change tracking is available — see counts below.";
    }
  } else {
    summary = _trendBuyerSummary(verdict, comparison, regressedCount || 0, openCount || 0);
  }

  // Build proof tiles only from data we actually have. Order chosen to lead
  // with the most credible buyer signal first.
  const tiles = [];
  if (cmpComparable) {
    if (resolvedCount > 0) {
      tiles.push(_trendMetricTile("Improvement Since Last Assessment",
        `${resolvedCount} resolved`, "good"));
    }
    if (newCount > 0) {
      tiles.push(_trendMetricTile("New Issues", `${newCount} new`, "warn"));
    }
    if (recurringCount > 0) {
      tiles.push(_trendMetricTile("Recurring Issues",
        `${recurringCount} carried over`, "neutral"));
    }
  }
  // Exec-derived tiles — only when exec actually succeeded.
  if (execAvailable && regressedCount > 0) {
    tiles.push(_trendMetricTile("Reopened Issues",
      `${regressedCount} reopened`, "warn"));
  }
  if (execAvailable) {
    tiles.push(_trendMetricTile("Remaining Exposure",
      `${openCount} open finding${openCount === 1 ? "" : "s"}`,
      openCount === 0 ? "good" : (verdict.key === "improving" ? "neutral" : "warn")));
  }
  // If exec was unavailable and no comparison tiles were rendered, hide.
  if (tiles.length === 0) { cur.hidden = true; return; }

  // Note line — only shown when there is no comparable baseline so the buyer
  // understands why proof metrics are sparse. No fabricated baseline ever.
  let noteText = "";
  if (!cmpComparable) {
    if (comparison && comparison.status === "baseline_required") {
      noteText = "This is the first comparable assessment for this asset — future scans will show change over time.";
    } else if (comparison && comparison.status === "legacy_scan") {
      noteText = "Prior scan predates change tracking — comparison will resume from the next assessment.";
    } else if (!scanId) {
      noteText = "No completed scan yet for this asset.";
    }
  }

  cur.querySelector('[data-role="verdict"]').className =
    `trend-progress__verdict trend-progress__verdict--${verdict.tone}`;
  cur.querySelector('[data-role="verdict"]').textContent = verdict.label;
  cur.querySelector('[data-role="summary"]').textContent = summary;
  cur.querySelector('[data-role="metrics"]').innerHTML = tiles.join("");
  const noteEl = cur.querySelector('[data-role="note"]');
  if (noteText) { noteEl.textContent = noteText; noteEl.hidden = false; }
  else { noteEl.textContent = ""; noteEl.hidden = true; }

  cur.hidden = false;
}

// ─────────────────────────────────────────────────────────────────────────────
// Audience switcher (Executive / Technical / Simple) — pure presentation
// layer over existing threat_summary + fix_plan + findings data. NO new
// scoring, NO new analysis, NO contract changes. Each audience composes
// existing CSS classes + adds one new layer:
//   executive → adds body.audience-executive AND body.exec-mode (reuses
//               every existing exec-mode hiding rule for operator clutter)
//   technical → removes exec-mode entirely (full operator visibility)
//   simple    → adds body.audience-simple AND body.exec-mode (composes
//               with exec-mode then hides everything except a single
//               plain-language card)
// Report Mode stays orthogonal: it controls the print-clean visual wrapper
// for client share and is independent of audience.
// ─────────────────────────────────────────────────────────────────────────────

const _AUDIENCE_VALUES = ["executive", "technical", "simple"];
const _AUDIENCE_DEFAULT = "executive";

function _currentAudience() {
  for (const v of _AUDIENCE_VALUES) {
    if (document.body.classList.contains(`audience-${v}`)) return v;
  }
  return _AUDIENCE_DEFAULT;
}

function setAudience(mode, opts) {
  let next = _AUDIENCE_VALUES.includes(mode) ? mode : _AUDIENCE_DEFAULT;
  // Centralized precedence: report-mode hides operator clutter, so it is
  // structurally incompatible with the "technical" audience (which exposes
  // the operator surface). Whenever report-mode is active, coerce a
  // technical request to "executive" — this closes ALL entry points
  // (switcher click, _restoreModes, programmatic callers) consistently.
  if (next === "technical" && document.body.classList.contains("report-mode")) {
    next = "executive";
  }
  for (const v of _AUDIENCE_VALUES) {
    document.body.classList.toggle(`audience-${v}`, v === next);
  }
  // Compose with the existing exec-mode rules. Technical = full operator
  // view, so exec-mode is OFF. Executive and Simple both inherit the
  // exec-mode operator-clutter hiding.
  if (next === "technical") {
    document.body.classList.remove("exec-mode");
  } else {
    document.body.classList.add("exec-mode");
  }
  try {
    localStorage.setItem("sw_audience", next);
    // Keep legacy key in sync so any older code paths still see a
    // consistent exec-mode preference.
    localStorage.setItem("sw_exec_mode", next === "technical" ? "0" : "1");
  } catch (_) {}
  // Refresh aria-pressed on any rendered switcher buttons.
  document.querySelectorAll("[data-audience-set]").forEach((btn) => {
    const v = btn.getAttribute("data-audience-set");
    btn.setAttribute("aria-pressed", v === next ? "true" : "false");
  });
  if (!opts || opts.silent !== true) {
    // Fire a single event in case other layers want to react (e.g.
    // re-render simple-card if the cached threat_summary changed).
    try {
      document.dispatchEvent(new CustomEvent("sw:audience-changed", {
        detail: { audience: next },
      }));
    } catch (_) {}
  }
}

function _bindAudienceSwitcher() {
  document.querySelectorAll("[data-audience-set]").forEach((btn) => {
    if (btn.dataset.bound === "1") return;
    btn.dataset.bound = "1";
    btn.addEventListener("click", () => {
      const v = btn.getAttribute("data-audience-set");
      setAudience(v);
    });
  });
}

// Findings now gate the operator-grade technical card in JS (defense-in-
// depth against CSS failure / DOM inspection / printing). That means a
// runtime audience swap must trigger a re-render so the gated content
// actually appears or disappears in the DOM, not just visually.
//
// Two surfaces emit `_renderTechnicalCard(finding)`:
//   1) the live findings list (renderFindings → renderFindingCards)
//   2) the scan-detail report cards (renderScanDetail → renderFindingCards)
//
// Both must re-render on audience change, otherwise stale operator-grade
// HTML stays in the DOM after a buyer downshift (CSS hidden only — leaks
// on print, DOM inspect, or if styles fail to load). We bind once.
(function _bindAudienceReRender() {
  if (typeof document === "undefined") return;
  if (document.body && document.body.dataset.audienceRerenderBound === "1") return;
  document.addEventListener("sw:audience-changed", () => {
    try { if (typeof renderFindings === "function") renderFindings(); } catch (_) {}
    try { if (typeof renderScanDetail === "function") renderScanDetail(); } catch (_) {}
  });
  if (document.body) document.body.dataset.audienceRerenderBound = "1";
})();

// Legacy binder — the old single-button [data-exec-toggle] is no longer
// rendered, but keep the function as a safe no-op so callers don't break.
function _bindExecToggle() { /* superseded by _bindAudienceSwitcher */ }

// Restore audience / report-mode preference on load.
// Invariant: report-mode always implies exec-mode (operator clutter hidden).
// Backward compat: if no sw_audience is stored but sw_exec_mode=0 was
// previously set, treat that as "technical"; otherwise default to
// "executive" (the buyer-narrative direction the product is in).
(function _restoreModes() {
  try {
    const reportOn = localStorage.getItem("sw_report_mode") === "1";
    let stored = localStorage.getItem("sw_audience");
    if (!_AUDIENCE_VALUES.includes(stored)) {
      const legacyExec = localStorage.getItem("sw_exec_mode");
      if (legacyExec === "0") stored = "technical";
      else stored = _AUDIENCE_DEFAULT;
    }
    // Precedence: report-mode is for client share, which by definition
    // hides operator clutter — it cannot coexist with the technical
    // audience (which exposes the operator surface). If both are stored,
    // report-mode wins and we upgrade the audience to "executive". This
    // keeps body classes AND localStorage consistent (setAudience writes
    // both sw_audience and the legacy sw_exec_mode key).
    if (reportOn && stored === "technical") stored = "executive";
    setAudience(stored, { silent: true });
    if (reportOn) document.body.classList.add("report-mode");
  } catch (_) {
    setAudience(_AUDIENCE_DEFAULT, { silent: true });
  }
})();

// ─────────────────────────────────────────────────────────────────────────────
// Client-Ready Report Mode — presentation-only wrapper around existing data.
// Injects an "Authorized Security Assessment" cover header above the hero,
// applies a print-safe layout, and ensures File→Print produces a clean PDF.
// No backend, scoring, or contract changes.
// ─────────────────────────────────────────────────────────────────────────────

function _bindReportToggle() {
  const btn = document.querySelector("[data-report-toggle]");
  if (!btn || btn.dataset.bound === "1") return;
  btn.dataset.bound = "1";
  btn.addEventListener("click", () => {
    const on = !document.body.classList.contains("report-mode");
    document.body.classList.toggle("report-mode", on);
    // Report mode hides operator clutter, so it cannot coexist with the
    // technical audience. Upgrade to executive when turning report-mode
    // ON from technical — keeps body classes + localStorage consistent.
    if (on && _currentAudience() === "technical") {
      setAudience("executive", { silent: true });
    }
    try {
      localStorage.setItem("sw_report_mode", on ? "1" : "0");
    } catch (_) {}
    btn.setAttribute("aria-pressed", on ? "true" : "false");
    btn.textContent = on ? "Exit Report Mode" : "Report Mode";
    _renderReportCover();
  });
}

function _renderReportCover() {
  document.getElementById("report-cover")?.remove();
  document.getElementById("report-footer")?.remove();
  if (!document.body.classList.contains("report-mode")) return;
  const hero = document.querySelector("#asset-detail .threat-hero");
  if (!hero) return;
  const assetName = hero.getAttribute("data-asset-name") || "";
  const assetId = hero.getAttribute("data-asset-id") || "";
  const today = new Date().toLocaleDateString(undefined, {
    year: "numeric", month: "long", day: "numeric",
  });
  const cover = document.createElement("section");
  cover.id = "report-cover";
  cover.className = "report-cover";
  cover.setAttribute("aria-label", "Report cover");
  cover.innerHTML = `
    <p class="report-cover__eyebrow">Authorized Security Assessment</p>
    <h1 class="report-cover__title">${escapeHtml(assetName)}</h1>
    <dl class="report-cover__meta">
      <div><dt>Prepared for</dt><dd>${escapeHtml(assetName)}</dd></div>
      <div><dt>Assessment date</dt><dd>${escapeHtml(today)}</dd></div>
      <div><dt>Prepared by</dt><dd>SiteWatch &mdash; scanforgex.com</dd></div>
    </dl>
    <p class="report-cover__note">This assessment was conducted with explicit authorization from the asset owner. Findings reflect the most recent verified scan and are intended for the recipient&rsquo;s internal review.</p>
    <div class="report-actions" role="group" aria-label="Report actions" data-no-print="1">
      <button type="button" class="report-actions__btn" data-report-action="print">
        <span aria-hidden="true">&#128424;</span> Print / Save PDF
      </button>
      <button type="button" class="report-actions__btn" data-report-action="share" data-asset-id="${escapeHtml(assetId)}">
        <span aria-hidden="true">&#128279;</span> Copy Share Link
      </button>
      <span class="report-actions__status" data-role="status" aria-live="polite"></span>
    </div>
  `;
  hero.parentNode.insertBefore(cover, hero);
  _bindReportActions(cover);

  // Trust footer at bottom of asset detail.
  const detail = document.getElementById("asset-detail");
  if (detail) {
    const footer = document.createElement("footer");
    footer.id = "report-footer";
    footer.className = "report-footer";
    footer.innerHTML = `
      <span class="report-footer__brand">Authorized Security Assessment</span>
      <span class="report-footer__sep" aria-hidden="true">&middot;</span>
      <span>${escapeHtml(assetName)}</span>
      <span class="report-footer__sep" aria-hidden="true">&middot;</span>
      <span>Generated ${escapeHtml(today)}</span>
      <span class="report-footer__sep" aria-hidden="true">&middot;</span>
      <span>Prepared by SiteWatch</span>
    `;
    detail.appendChild(footer);
  }
}

function _bindReportActions(root) {
  const status = root.querySelector('[data-role="status"]');
  const flash = (msg, ok = true) => {
    if (!status) return;
    status.textContent = msg;
    status.dataset.ok = ok ? "1" : "0";
    setTimeout(() => { if (status.textContent === msg) status.textContent = ""; }, 4000);
  };
  root.querySelector('[data-report-action="print"]')?.addEventListener("click", () => {
    window.print();
  });
  root.querySelector('[data-report-action="share"]')?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    const assetId = Number(btn.getAttribute("data-asset-id"));
    if (!assetId) { flash("No asset selected", false); return; }
    btn.disabled = true;
    try {
      // Reuse existing list endpoint first; only mint a new share if none exists.
      let url = "";
      try {
        const list = await api(`/api/shares?scope_type=asset&scope_id=${assetId}`);
        const active = (list?.shares || []).find((s) => (s.status || "").toLowerCase() === "active");
        if (active) url = active.share_url || (active.token ? `${location.origin}/share/${active.token}` : "");
      } catch (_) { /* fall through to create */ }
      if (!url) {
        const res = await api(`/api/shares`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scope_type: "asset", scope_id: assetId, label: "Client Report" }),
        });
        url = res?.share_url || res?.share?.share_url || "";
      }
      if (!url) throw new Error("No share URL returned");
      // Pass operator's currently-selected audience so the recipient
      // lands in the same view (Executive / Technical / Simple).
      url = _withAudienceParam(url);
      try {
        await navigator.clipboard.writeText(url);
        flash("Share link copied to clipboard", true);
      } catch (_) {
        flash(url, true);
      }
    } catch (err) {
      const msg = (err && (err.error || err.message)) || "Could not create share link";
      flash(String(msg), false);
    } finally {
      btn.disabled = false;
    }
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// Business insight mapping — derived from rule_id + severity + category.
// No scan logic is touched; this is pure presentation data.
// ─────────────────────────────────────────────────────────────────────────────

const FINDING_INSIGHTS = {
  "transport.insecure_http": {
    businessImpact: "All data exchanged between your visitors and this site — including passwords, session tokens, and form submissions — travels in plaintext. Anyone on the same network can intercept it.",
    exploitLikelihood: "High",
    fixPriority: "Immediate",
    fixEffort: "Moderate",
  },
  "transport.no_https_redirect": {
    businessImpact: "Users who visit the site over an unencrypted connection are not automatically upgraded to the secure version. Visitors using public Wi-Fi or mobile networks are exposed to interception.",
    exploitLikelihood: "Medium",
    fixPriority: "Immediate",
    fixEffort: "Quick",
  },
  "tls.certificate_expired": {
    businessImpact: "All major browsers will refuse to load the site and display a security warning page. The site is effectively unavailable to users until the certificate is renewed.",
    exploitLikelihood: "High",
    fixPriority: "Immediate",
    fixEffort: "Quick",
  },
  "tls.certificate_expiring_soon": {
    businessImpact: "The site's TLS certificate will expire soon. Without renewal, browsers will block access and show trust warnings, causing service disruption.",
    exploitLikelihood: "Medium",
    fixPriority: "High",
    fixEffort: "Quick",
  },
  "tls.certificate_invalid": {
    businessImpact: "The site presents a TLS certificate that browsers cannot validate. Users will see security error pages and be unable to proceed, causing immediate loss of access.",
    exploitLikelihood: "High",
    fixPriority: "Immediate",
    fixEffort: "Moderate",
  },
  "tls.no_certificate": {
    businessImpact: "The server does not present a TLS certificate. The site cannot be served securely and browsers will block access entirely.",
    exploitLikelihood: "High",
    fixPriority: "Immediate",
    fixEffort: "Moderate",
  },
  "header.missing_hsts": {
    businessImpact: "Attackers can force users onto an unencrypted version of the site and intercept their sessions — a technique called SSL stripping — even when HTTPS is available.",
    exploitLikelihood: "Medium",
    fixPriority: "High",
    fixEffort: "Quick",
  },
  "header.missing_csp": {
    businessImpact: "If any page is compromised or a third-party script is manipulated, there is no browser-level barrier preventing injected code from stealing user data or redirecting customers to fraudulent pages.",
    exploitLikelihood: "Medium",
    fixPriority: "High",
    fixEffort: "Moderate",
  },
  "header.missing_xfo": {
    businessImpact: "The site can be embedded invisibly inside another page. Attackers use this technique — called clickjacking — to trick users into performing actions they did not intend.",
    exploitLikelihood: "Low",
    fixPriority: "Normal",
    fixEffort: "Quick",
  },
  "header.missing_xcto": {
    businessImpact: "Browsers may misinterpret uploaded or served files, potentially allowing malicious content to execute as a script when it should not.",
    exploitLikelihood: "Low",
    fixPriority: "Normal",
    fixEffort: "Quick",
  },
  "header.missing_referrer_policy": {
    businessImpact: "URLs visited by users — which may contain account IDs, session parameters, or search terms — can be disclosed to third-party analytics or advertising services.",
    exploitLikelihood: "Low",
    fixPriority: "Low",
    fixEffort: "Quick",
  },
  "cookie.missing_secure": {
    businessImpact: "Authentication cookies could be sent over an unencrypted connection, allowing an attacker to capture them and impersonate users without needing their passwords.",
    exploitLikelihood: "Medium",
    fixPriority: "Normal",
    fixEffort: "Quick",
  },
  "cookie.missing_httponly": {
    businessImpact: "If any page on the site has a cross-site scripting vulnerability, an attacker's injected script can read and steal session cookies, taking over logged-in accounts.",
    exploitLikelihood: "Medium",
    fixPriority: "Normal",
    fixEffort: "Quick",
  },
  "cookie.missing_samesite": {
    businessImpact: "Cookies may be sent automatically when users visit a malicious third-party page, potentially enabling forged requests performed on their behalf without their knowledge.",
    exploitLikelihood: "Low",
    fixPriority: "Low",
    fixEffort: "Quick",
  },
  "content.mixed_content_active": {
    businessImpact: "Scripts loaded over unencrypted HTTP can be intercepted and replaced. An attacker could substitute malicious code that runs in the context of your HTTPS site, compromising every user on that page.",
    exploitLikelihood: "High",
    fixPriority: "High",
    fixEffort: "Moderate",
  },
  "content.mixed_content_passive": {
    businessImpact: "Images and other media loaded over unencrypted HTTP can be substituted by an attacker — enabling content defacement or misleading visual information.",
    exploitLikelihood: "Low",
    fixPriority: "Normal",
    fixEffort: "Quick",
  },
  "content.directory_listing": {
    businessImpact: "An attacker can browse the file structure of the web server, identifying configuration files, backups, or source code that was not intended to be publicly accessible.",
    exploitLikelihood: "High",
    fixPriority: "High",
    fixEffort: "Quick",
  },
  "content.http_reference": {
    businessImpact: "The site contains references to unencrypted resources. These may indicate legacy integrations or configuration issues that reduce the effectiveness of the HTTPS deployment.",
    exploitLikelihood: "Low",
    fixPriority: "Low",
    fixEffort: "Moderate",
  },
  "form.password_over_http": {
    businessImpact: "User passwords are transmitted without encryption. Anyone monitoring network traffic can capture them in plain text and use them to access user accounts.",
    exploitLikelihood: "High",
    fixPriority: "Immediate",
    fixEffort: "Moderate",
  },
  "form.password_get_method": {
    businessImpact: "Passwords submitted this way appear in web server access logs, browser history, and referrer headers. Anyone with access to those logs can retrieve user credentials.",
    exploitLikelihood: "Medium",
    fixPriority: "Immediate",
    fixEffort: "Quick",
  },
  "metadata.missing_security_txt": {
    businessImpact: "There is no official channel for security researchers to report vulnerabilities. Issues may go unreported or be disclosed publicly before you have a chance to fix them.",
    exploitLikelihood: "Low",
    fixPriority: "Low",
    fixEffort: "Quick",
  },
  "info.server_banner": {
    businessImpact: "The server's software identity is publicly disclosed, making it easier for attackers to target known vulnerabilities in that specific version.",
    exploitLikelihood: "Low",
    fixPriority: "Low",
    fixEffort: "Quick",
  },
  "info.powered_by_banner": {
    businessImpact: "The technology stack used to build the site is publicly visible, helping attackers identify framework-specific attack patterns to try.",
    exploitLikelihood: "Low",
    fixPriority: "Low",
    fixEffort: "Quick",
  },
};

const INSIGHT_DEFAULTS_BY_SEVERITY = {
  critical: { exploitLikelihood: "High",   fixPriority: "Immediate", fixEffort: "Moderate" },
  high:     { exploitLikelihood: "Medium",  fixPriority: "High",      fixEffort: "Moderate" },
  medium:   { exploitLikelihood: "Low",     fixPriority: "Normal",    fixEffort: "Quick"    },
  low:      { exploitLikelihood: "Low",     fixPriority: "Low",       fixEffort: "Quick"    },
  info:     { exploitLikelihood: "Low",     fixPriority: "Low",       fixEffort: "Quick"    },
};

const FINDING_COMPLIANCE = {
  "transport.insecure_http": {
    owasp: ["A02:2021 Cryptographic Failures"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls", "CC6.7 — Data Transmission Protection"],
    hipaa: ["§164.312(e)(1) — Transmission Security"],
  },
  "transport.no_https_redirect": {
    owasp: ["A02:2021 Cryptographic Failures"],
    soc2:  ["CC6.7 — Data Transmission Protection"],
    hipaa: ["§164.312(e)(1) — Transmission Security"],
  },
  "tls.certificate_expired": {
    owasp: ["A02:2021 Cryptographic Failures"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls", "CC7.1 — Detection of Changes"],
    hipaa: ["§164.312(e)(1) — Transmission Security"],
  },
  "tls.certificate_expiring_soon": {
    owasp: ["A02:2021 Cryptographic Failures"],
    soc2:  ["CC7.1 — Detection of Changes"],
    hipaa: ["§164.312(e)(1) — Transmission Security"],
  },
  "tls.certificate_invalid": {
    owasp: ["A02:2021 Cryptographic Failures"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls"],
    hipaa: ["§164.312(e)(1) — Transmission Security"],
  },
  "tls.no_certificate": {
    owasp: ["A02:2021 Cryptographic Failures"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls", "CC6.7 — Data Transmission Protection"],
    hipaa: ["§164.312(e)(1) — Transmission Security"],
  },
  "header.missing_hsts": {
    owasp: ["A02:2021 Cryptographic Failures", "A05:2021 Security Misconfiguration"],
    soc2:  ["CC6.7 — Data Transmission Protection"],
    hipaa: ["§164.312(e)(1) — Transmission Security"],
  },
  "header.missing_csp": {
    owasp: ["A03:2021 Injection", "A05:2021 Security Misconfiguration"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls"],
    hipaa: [],
  },
  "header.missing_xfo": {
    owasp: ["A05:2021 Security Misconfiguration"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls"],
    hipaa: [],
  },
  "header.missing_xcto": {
    owasp: ["A05:2021 Security Misconfiguration"],
    soc2:  [],
    hipaa: [],
  },
  "header.missing_referrer_policy": {
    owasp: ["A05:2021 Security Misconfiguration"],
    soc2:  ["CC6.5 — Restriction of Information Access"],
    hipaa: ["§164.312(a)(1) — Access Control"],
  },
  "cookie.missing_secure": {
    owasp: ["A02:2021 Cryptographic Failures", "A07:2021 Identification and Authentication Failures"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls"],
    hipaa: ["§164.312(d) — Person or Entity Authentication"],
  },
  "cookie.missing_httponly": {
    owasp: ["A03:2021 Injection", "A07:2021 Identification and Authentication Failures"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls"],
    hipaa: ["§164.312(d) — Person or Entity Authentication"],
  },
  "cookie.missing_samesite": {
    owasp: ["A01:2021 Broken Access Control"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls"],
    hipaa: [],
  },
  "content.mixed_content_active": {
    owasp: ["A02:2021 Cryptographic Failures", "A08:2021 Software and Data Integrity Failures"],
    soc2:  ["CC6.7 — Data Transmission Protection"],
    hipaa: ["§164.312(e)(1) — Transmission Security"],
  },
  "content.mixed_content_passive": {
    owasp: ["A02:2021 Cryptographic Failures"],
    soc2:  [],
    hipaa: [],
  },
  "content.directory_listing": {
    owasp: ["A01:2021 Broken Access Control", "A05:2021 Security Misconfiguration"],
    soc2:  ["CC6.5 — Restriction of Information Access"],
    hipaa: ["§164.312(a)(1) — Access Control"],
  },
  "form.password_over_http": {
    owasp: ["A02:2021 Cryptographic Failures", "A07:2021 Identification and Authentication Failures"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls", "CC6.7 — Data Transmission Protection"],
    hipaa: ["§164.312(d) — Person or Entity Authentication", "§164.312(e)(1) — Transmission Security"],
  },
  "form.password_get_method": {
    owasp: ["A04:2021 Insecure Design", "A07:2021 Identification and Authentication Failures"],
    soc2:  ["CC6.1 — Logical and Physical Access Controls"],
    hipaa: ["§164.312(d) — Person or Entity Authentication"],
  },
  "metadata.missing_security_txt": {
    owasp: [],
    soc2:  ["CC2.3 — Internal and External Communication"],
    hipaa: [],
  },
};

const NUCLEI_OWASP_MAP = {
  "exposed-panels":  "A05:2021 Security Misconfiguration",
  "misconfigs":      "A05:2021 Security Misconfiguration",
  "cve":             "A06:2021 Vulnerable and Outdated Components",
  "cves":            "A06:2021 Vulnerable and Outdated Components",
  "default-logins":  "A07:2021 Identification and Authentication Failures",
  "default-login":   "A07:2021 Identification and Authentication Failures",
  "exposures":       "A01:2021 Broken Access Control",
  "exposure":        "A01:2021 Broken Access Control",
  "vulnerabilities": "A03:2021 Injection",
  "vulnerability":   "A03:2021 Injection",
  "takeovers":       "A05:2021 Security Misconfiguration",
  "takeover":        "A05:2021 Security Misconfiguration",
  "technologies":    "A05:2021 Security Misconfiguration",
};

const _SEVERITY_SCORE  = { critical: 10, high: 7, medium: 4, low: 2, info: 0 };
const _EXPLOIT_SCORE   = { High: 3, Medium: 2, Low: 1 };
const _EXPOSURE_SCORE  = {
  "transport.insecure_http": 3, "tls.certificate_expired": 3, "tls.no_certificate": 3,
  "tls.certificate_invalid": 3, "form.password_over_http": 3,
  "content.mixed_content_active": 2, "transport.no_https_redirect": 2,
  "header.missing_hsts": 2, "content.directory_listing": 2,
  "cookie.missing_secure": 2, "form.password_get_method": 2,
  "header.missing_csp": 1, "header.missing_xfo": 1,
  "cookie.missing_httponly": 1, "cookie.missing_samesite": 1,
};

function computeRiskPriority(finding, insight) {
  const sevScore = _SEVERITY_SCORE[finding.severity] || 0;
  const expScore = _EXPLOIT_SCORE[insight.exploitLikelihood] || 1;
  const exposure = _EXPOSURE_SCORE[finding.rule_id] ?? (finding.scanner === "nuclei" ? 2 : 1);
  const raw = sevScore * 0.5 + expScore * 0.25 + exposure * 0.25;
  if (raw >= 4.5) return { label: "Critical Priority", level: "critical", score: raw };
  if (raw >= 3.0) return { label: "High Priority",     level: "high",     score: raw };
  if (raw >= 1.5) return { label: "Moderate Priority",  level: "medium",   score: raw };
  if (raw >= 0.5) return { label: "Low Priority",       level: "low",      score: raw };
  return { label: "Informational", level: "info", score: raw };
}

function getComplianceTags(finding) {
  const known = FINDING_COMPLIANCE[finding.rule_id];
  if (known) return known;
  if (finding.scanner === "nuclei") {
    const templateId = (finding.rule_id || "").toLowerCase();
    const matched = [];
    for (const [key, owaspRef] of Object.entries(NUCLEI_OWASP_MAP)) {
      if (templateId.includes(key)) {
        matched.push(owaspRef);
        break;
      }
    }
    let rawTags = (finding.metadata || {}).tags || [];
    if (typeof rawTags === "string") rawTags = rawTags.split(",").map(s => s.trim()).filter(Boolean);
    if (!Array.isArray(rawTags)) rawTags = [];
    for (const tag of rawTags) {
      const t = String(tag).toLowerCase();
      for (const [key, owaspRef] of Object.entries(NUCLEI_OWASP_MAP)) {
        if (t.includes(key) && !matched.includes(owaspRef)) {
          matched.push(owaspRef);
          break;
        }
      }
    }
    if (matched.length === 0) return null;
    const soc2 = [];
    const hipaa = [];
    if (matched.some(m => m.includes("A07"))) {
      soc2.push("CC6.1 — Logical and Physical Access Controls");
      hipaa.push("§164.312(d) — Person or Entity Authentication");
    }
    if (matched.some(m => m.includes("A01"))) {
      soc2.push("CC6.5 — Restriction of Information Access");
    }
    return { owasp: matched, soc2, hipaa };
  }
  return null;
}

function renderComplianceChips(compliance) {
  if (!compliance) return "";
  const chips = [];
  for (const ref of (compliance.owasp || [])) {
    chips.push(`<span class="compliance-chip compliance-owasp" title="OWASP Top 10">OWASP ${escapeHtml(ref.split(" ")[0])}</span>`);
  }
  for (const ref of (compliance.soc2 || [])) {
    const short = ref.split(" — ")[0];
    chips.push(`<span class="compliance-chip compliance-soc2" title="${escapeHtml(ref)}">SOC2 ${escapeHtml(short)}</span>`);
  }
  for (const ref of (compliance.hipaa || [])) {
    const short = ref.split(" — ")[0];
    chips.push(`<span class="compliance-chip compliance-hipaa" title="${escapeHtml(ref)}">HIPAA ${escapeHtml(short)}</span>`);
  }
  if (chips.length === 0) return "";
  return `<div class="compliance-tags">${chips.join("")}</div>`;
}

function renderRiskPriorityBadge(priority) {
  return `<span class="risk-priority-badge risk-priority-${priority.level}">${escapeHtml(priority.label)}</span>`;
}

const FINDING_HOW_TO_FIX = {
  "header.missing_hsts": {
    summary: "Add the Strict-Transport-Security header to every HTTPS response. Set max-age to at least one year (31 536 000 seconds). Add includeSubDomains only after confirming all subdomains are also served over HTTPS.",
    example: `# nginx — inside the server {} block for your HTTPS vhost
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

# Apache — VirtualHost *:443 or .htaccess
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"`,
  },
  "header.missing_csp": {
    summary: "Define a Content-Security-Policy header that restricts which origins may supply scripts, styles, frames, and network connections. Start with a tight policy and expand only where your app requires it.",
    example: `# nginx — inside server {} block
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';" always;

# Apache — VirtualHost or .htaccess
Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none';"

# Tip: use report-only mode first to catch breakage before enforcing
# Content-Security-Policy-Report-Only: default-src 'self'; report-uri /csp-report`,
  },
  "header.missing_xfo": {
    summary: "Return X-Frame-Options: DENY on all responses to prevent the page from being embedded in iframes on other origins. If you need same-origin iframes use SAMEORIGIN. Modern stacks should also add frame-ancestors via CSP.",
    example: `# nginx
add_header X-Frame-Options "DENY" always;

# Apache
Header always set X-Frame-Options "DENY"

# Modern alternative — set via CSP (can coexist with X-Frame-Options)
# add_header Content-Security-Policy "frame-ancestors 'none';" always;`,
  },
  "header.missing_xcto": {
    summary: "Return X-Content-Type-Options: nosniff on all responses. This single directive prevents browsers from MIME-sniffing a response away from its declared Content-Type.",
    example: `# nginx
add_header X-Content-Type-Options "nosniff" always;

# Apache
Header always set X-Content-Type-Options "nosniff"

# Express / Node.js (helmet sets this automatically)
const helmet = require('helmet');
app.use(helmet.noSniff());`,
  },
  "header.missing_referrer_policy": {
    summary: "Set a Referrer-Policy header to control how much URL information is sent to other origins. strict-origin-when-cross-origin is the safe default — it sends the origin for same-origin requests and only the origin (no path) for cross-origin.",
    example: `# nginx
add_header Referrer-Policy "strict-origin-when-cross-origin" always;

# Apache
Header always set Referrer-Policy "strict-origin-when-cross-origin"

# As a meta tag (fallback for pages you cannot control at the server level)
<meta name="referrer" content="strict-origin-when-cross-origin">`,
  },
  "transport.insecure_http": {
    summary: "Enable TLS and serve all content over HTTPS. Install a certificate (Let's Encrypt is free and automated), then configure the server to redirect every HTTP request to the HTTPS equivalent.",
    example: `# nginx — redirect HTTP to HTTPS, then serve over TLS
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name example.com www.example.com;

    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
}

# Get a free certificate with Certbot
certbot --nginx -d example.com -d www.example.com`,
  },
  "transport.no_https_redirect": {
    summary: "Add a permanent redirect from HTTP (port 80) to HTTPS. Every unencrypted request should be upgraded immediately — before any content is served.",
    example: `# nginx — add a dedicated HTTP server block
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

# Apache — in VirtualHost *:80 or .htaccess
RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]

# Caddy — automatic; HTTPS is on by default for named domains`,
  },
  "tls.certificate_expired": {
    summary: "Renew the TLS certificate immediately. If using Let's Encrypt, force a renewal with certbot now. For paid certificates, request a new cert from your CA and install it, then reload the web server.",
    example: `# Let's Encrypt — force immediate renewal
certbot renew --force-renewal

# Reload nginx / Apache after renewal
systemctl reload nginx
# or
systemctl reload apache2

# Verify the new expiry
openssl s_client -connect example.com:443 -servername example.com 2>/dev/null \\
  | openssl x509 -noout -dates

# Confirm auto-renewal is scheduled (Certbot adds this automatically)
systemctl status certbot.timer`,
  },
  "tls.certificate_expiring_soon": {
    summary: "Renew before it expires and confirm auto-renewal is working so this does not recur. Let's Encrypt certificates renew automatically when certbot is installed as a cron job or systemd timer.",
    example: `# Test that auto-renewal will work (safe — does not modify anything)
certbot renew --dry-run

# Trigger renewal now
certbot renew --force-renewal

# Recommended cron entry — run twice daily as Let's Encrypt recommends
0 0,12 * * * /usr/bin/certbot renew --quiet

# Check current expiry
openssl s_client -connect example.com:443 -servername example.com 2>/dev/null \\
  | openssl x509 -noout -dates`,
  },
  "tls.certificate_invalid": {
    summary: "Check that the certificate covers the exact domain name being accessed, the intermediate chain is complete, and the issuing CA is trusted. Replace self-signed or mismatched certificates with a valid CA-signed one.",
    example: `# Diagnose what certificate the server is presenting
openssl s_client -connect example.com:443 -servername example.com 2>/dev/null \\
  | openssl x509 -noout -subject -issuer -dates

# Check for chain completeness (look for a complete chain of s:/i: pairs)
openssl s_client -connect example.com:443 -showcerts 2>/dev/null | grep -E "s:|i:"

# Common fixes:
# 1. Certificate does not match domain → obtain a cert for the correct domain
#    certbot --nginx -d example.com -d www.example.com
# 2. Missing intermediate chain → supply the fullchain.pem from Let's Encrypt
#    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;`,
  },
  "tls.no_certificate": {
    summary: "Install a TLS certificate. Let's Encrypt provides free, automated certificates. Certbot can configure both the certificate and the HTTPS server block automatically.",
    example: `# Ubuntu/Debian with nginx — one command installs and configures HTTPS
apt install certbot python3-certbot-nginx
certbot --nginx -d example.com -d www.example.com

# Standalone mode (when the web server is not nginx/Apache)
certbot certonly --standalone -d example.com

# Verify the certificate is live
openssl s_client -connect example.com:443 -servername example.com 2>/dev/null \\
  | openssl x509 -noout -subject -dates`,
  },
  "cookie.missing_secure": {
    summary: "Add the Secure attribute to every cookie that must only travel over HTTPS. In most frameworks this is a single flag in the cookie creation call — not a separate response header.",
    example: `# Correct Set-Cookie response header
Set-Cookie: session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax

# Python — Flask
response.set_cookie("session_id", value, secure=True, httponly=True, samesite="Lax")

# Node.js — Express
res.cookie("session_id", value, { secure: true, httpOnly: true, sameSite: "lax" });

# PHP
setcookie("session_id", $value, [
    "secure"   => true,
    "httponly" => true,
    "samesite" => "Lax",
    "path"     => "/",
]);`,
  },
  "cookie.missing_httponly": {
    summary: "Add the HttpOnly attribute to session and authentication cookies. This prevents JavaScript from accessing the cookie value, which is the primary vector for cookie theft via XSS.",
    example: `# Correct Set-Cookie response header
Set-Cookie: session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax

# Python — Flask
response.set_cookie("session_id", value, secure=True, httponly=True, samesite="Lax")

# Node.js — Express
res.cookie("session_id", value, { secure: true, httpOnly: true, sameSite: "lax" });

# PHP
setcookie("session_id", $value, [
    "secure"   => true,
    "httponly" => true,
    "samesite" => "Lax",
    "path"     => "/",
]);`,
  },
  "cookie.missing_samesite": {
    summary: "Add SameSite=Lax to cookies that should not be sent with cross-site requests. Use Strict for the highest protection. Only use SameSite=None (which requires Secure) for cookies that genuinely need to work cross-origin.",
    example: `# SameSite=Lax — recommended default (allows top-level navigations cross-site)
Set-Cookie: session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax

# SameSite=Strict — never sent cross-site (best for auth tokens)
Set-Cookie: auth_token=xyz; Path=/; Secure; HttpOnly; SameSite=Strict

# SameSite=None — only for explicitly cross-site cookies (must also be Secure)
Set-Cookie: widget_pref=1; Path=/; Secure; SameSite=None

# Node.js — Express
res.cookie("session", value, { secure: true, httpOnly: true, sameSite: "lax" });`,
  },
  "content.directory_listing": {
    summary: "Disable directory auto-indexing so the web server does not generate file listings for directories that lack an index file. This is a one-line change in the server configuration.",
    example: `# nginx — autoindex is off by default; add explicitly if you had it enabled
server {
    location / {
        autoindex off;
    }
}

# Apache — disable in the Directory block or .htaccess
Options -Indexes

# Apache httpd.conf globally
<Directory /var/www/html>
    Options -Indexes
</Directory>`,
  },
  "content.mixed_content_active": {
    summary: "Replace every http:// script and iframe src with the https:// equivalent. Search your templates, build output, and third-party includes. Add the upgrade-insecure-requests CSP directive as a safety net while you audit.",
    example: `<!-- Before (insecure) -->
<script src="http://cdn.example.com/lib.js"></script>

<!-- After (correct) -->
<script src="https://cdn.example.com/lib.js"></script>

<!-- Add as a short-term CSP safety net (header or meta tag) -->
<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">

# Find all http:// script references in your source
grep -rn 'src=.http://' ./src ./templates --include="*.html" --include="*.js"`,
  },
  "content.mixed_content_passive": {
    summary: "Update all image, stylesheet, and media URLs from http:// to https://. Add the upgrade-insecure-requests CSP directive to automatically upgrade any you miss at the browser level.",
    example: `<!-- Before -->
<img src="http://example.com/logo.png">
<link rel="stylesheet" href="http://cdn.example.com/styles.css">

<!-- After -->
<img src="https://example.com/logo.png">
<link rel="stylesheet" href="https://cdn.example.com/styles.css">

<!-- CSP safety net to upgrade remaining http:// references automatically -->
<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">

# Audit your templates
grep -rn 'href=.http://\|src=.http://' ./src ./templates`,
  },
  "content.http_reference": {
    summary: "Find all http:// references in page source and update them to https://. Check templates, static HTML files, and any dynamically generated markup.",
    example: `# Audit — find all http:// occurrences in your source
grep -rn "http://" ./src ./templates ./public \\
  --include="*.html" --include="*.js" --include="*.css"

# Bulk replace href and src attributes (preview before applying)
find ./src -name "*.html" | xargs grep -l "http://" | head -20

# Sed bulk replacement (test on one file first)
sed -i 's|href="http://|href="https://|g; s|src="http://|src="https://|g' ./src/index.html`,
  },
  "form.password_over_http": {
    summary: "Ensure the login page is served over HTTPS and the form action URL is also HTTPS. Never deliver password forms or submit credentials over cleartext HTTP.",
    example: `<!-- The page must be served via https:// and the action must be https:// -->
<form method="POST" action="https://example.com/login">
    <label>Email
        <input type="email" name="email" autocomplete="username">
    </label>
    <label>Password
        <input type="password" name="password" autocomplete="current-password">
    </label>
    <button type="submit">Sign in</button>
</form>

# nginx — redirect all HTTP to HTTPS (no plain-text login possible)
server {
    listen 80;
    return 301 https://$host$request_uri;
}`,
  },
  "form.password_get_method": {
    summary: "Change the form method from GET to POST. GET appends form values to the URL, which exposes passwords in server access logs, browser history, and Referer headers sent to third-party resources.",
    example: `<!-- Before (insecure — password appears in the URL) -->
<form method="GET" action="/login">

<!-- After (correct — credentials sent in the request body) -->
<form method="POST" action="/login">
    <input type="password" name="password" autocomplete="current-password">
    <button type="submit">Sign in</button>
</form>

<!-- Also update your server-side handler to read from POST body, not query string -->`,
  },
  "metadata.missing_security_txt": {
    summary: "Create a security.txt file at /.well-known/security.txt listing a contact address and your disclosure policy. This gives security researchers a clear, sanctioned channel to report vulnerabilities before going public.",
    example: `# File: /.well-known/security.txt
# Generator: https://securitytxt.org/

Contact: mailto:security@example.com
Expires: 2027-01-01T00:00:00.000Z
Preferred-Languages: en
Policy: https://example.com/responsible-disclosure
Acknowledgments: https://example.com/security/thanks

# nginx — serve as a static file
location /.well-known/security.txt {
    alias /var/www/.well-known/security.txt;
    default_type text/plain;
}`,
  },
  "info.server_banner": {
    summary: "Configure the web server to suppress or generalize the Server response header. Removing the version string reduces the targeting information available to scanners looking for known CVEs.",
    example: `# nginx — hide version number (in http {} block of nginx.conf)
server_tokens off;

# Apache — minimize banner (httpd.conf or apache2.conf)
ServerTokens Prod
ServerSignature Off

# Express / Node.js
app.disable('x-powered-by');
# To also suppress the Server header, use a custom middleware or reverse proxy

# Verify what the server returns after the change
curl -sI https://example.com | grep -i server`,
  },
  "info.powered_by_banner": {
    summary: "Remove or suppress the X-Powered-By response header. Most frameworks expose this by default; it should be disabled in the application or web server configuration.",
    example: `# PHP — disable in php.ini
expose_php = Off

# Express / Node.js — built-in method
app.disable('x-powered-by');

# Apache — remove the header
Header unset X-Powered-By

# nginx — clear the header (using headers_more module)
more_clear_headers "X-Powered-By";

# nginx — alternative without the module (set to empty string)
add_header X-Powered-By "" always;

# Verify after applying
curl -sI https://example.com | grep -i powered`,
  },
};

function findingBusinessInsight(finding) {
  const known = FINDING_INSIGHTS[finding.rule_id];
  const defaults = INSIGHT_DEFAULTS_BY_SEVERITY[finding.severity] || INSIGHT_DEFAULTS_BY_SEVERITY.medium;
  const businessImpact = known?.businessImpact || _defaultBusinessImpact(finding);
  const insight = {
    businessImpact,
    exploitLikelihood: known?.exploitLikelihood || defaults.exploitLikelihood,
    fixPriority:       known?.fixPriority       || defaults.fixPriority,
    fixEffort:         known?.fixEffort         || defaults.fixEffort,
  };
  insight.compliance = getComplianceTags(finding);
  insight.riskPriority = computeRiskPriority(finding, insight);
  return insight;
}

function renderRiskBreakdownChart(summary) {
  const sev = summary.severity_counts || {};
  const counts = {
    critical: sev.critical || 0,
    high:     sev.high     || 0,
    medium:   sev.medium   || 0,
    low:      sev.low      || 0,
    info:     sev.info     || 0,
  };
  const grandTotal = Object.values(counts).reduce((a, b) => a + b, 0);
  if (grandTotal === 0) {
    return `<div class="rbc-empty">No findings recorded — target passed all checks.</div>`;
  }
  const palette = {
    critical: { bg: "#dc2626", light: "rgba(220,38,38,0.10)", text: "#991b1b" },
    high:     { bg: "#d97706", light: "rgba(217,119,6,0.10)",  text: "#92400e" },
    medium:   { bg: "#ca8a04", light: "rgba(202,138,4,0.10)",  text: "#713f12" },
    low:      { bg: "#3b82f6", light: "rgba(59,130,246,0.10)", text: "#1e3a8a" },
    info:     { bg: "#9ca3af", light: "rgba(156,163,175,0.10)", text: "#4b5563" },
  };
  const tiers = ["critical","high","medium","low","info"];
  const barSegs = tiers.filter(k => counts[k] > 0).map(k => {
    const pct = (counts[k] / grandTotal * 100).toFixed(1);
    const lbl = k.charAt(0).toUpperCase() + k.slice(1);
    return `<div class="rbc-seg" style="width:${pct}%;background:${palette[k].bg}" title="${lbl}: ${counts[k]} (${pct}%)"></div>`;
  }).join("");
  const scoredTiers = ["critical","high","medium","low"];
  const tiles = scoredTiers.map(k => {
    const n = counts[k];
    const lbl = k.charAt(0).toUpperCase() + k.slice(1);
    const p = palette[k];
    return `<div class="rbc-tile" style="border-color:${p.bg};background:${p.light}">
      <span class="rbc-tile-count" style="color:${p.text}">${n}</span>
      <span class="rbc-tile-label" style="color:${p.text}">${lbl}</span>
    </div>`;
  }).join("");
  const infoNote = counts.info > 0
    ? `<p class="rbc-info-note">${counts.info} informational finding${counts.info === 1 ? "" : "s"} excluded from scored breakdown</p>`
    : "";
  return `
    <div class="rbc-chart">
      <div class="rbc-chart-header">
        <span class="rbc-chart-title">Risk Breakdown</span>
        <span class="rbc-chart-total">${grandTotal} finding${grandTotal === 1 ? "" : "s"} total</span>
      </div>
      <div class="rbc-bar-track"><div class="rbc-bar">${barSegs}</div></div>
      <div class="rbc-tiles">${tiles}</div>
      ${infoNote}
    </div>`;
}

function renderKeyFindings(findings) {
  const priority = findings.filter(f => f.severity === "critical" || f.severity === "high").slice(0, 6);
  if (priority.length === 0) return "";
  const palette = {
    critical: { bg: "#dc2626", text: "#fff" },
    high:     { bg: "#d97706", text: "#fff" },
  };
  const cards = priority.map(f => {
    const insight = findingBusinessInsight(f);
    const fix = FINDING_HOW_TO_FIX[f.rule_id];
    const p = palette[f.severity] || palette.high;
    const fixHint = fix ? fix.summary : (f.recommendation || "");
    return `
      <article class="kf-card">
        <div class="kf-head">
          <span class="kf-sev" style="background:${p.bg};color:${p.text}">${f.severity.toUpperCase()}</span>
          <h4 class="kf-title">${escapeHtml(f.title)}</h4>
        </div>
        <p class="kf-desc">${escapeHtml(f.description)}</p>
        <p class="kf-impact">${escapeHtml(insight.businessImpact)}</p>
        ${fixHint ? `<p class="kf-fix-hint"><strong>Fix:</strong> ${escapeHtml(fixHint)}</p>` : ""}
      </article>`;
  }).join("");
  return `
    <section class="kf-section">
      <div class="kf-section-header">
        <h3 class="kf-section-title">Key Findings</h3>
        <span class="kf-count-badge">${priority.length} priority issue${priority.length === 1 ? "" : "s"}</span>
      </div>
      <div class="kf-list">${cards}</div>
    </section>`;
}

function renderHowToFix(finding) {
  const fix = FINDING_HOW_TO_FIX[finding.rule_id];
  if (!fix) return "";
  return `
    <details class="htf-details">
      <summary class="htf-toggle">How to Fix</summary>
      <div class="htf-body">
        <p class="htf-summary-text">${escapeHtml(fix.summary)}</p>
        <pre class="htf-code-block"><code>${escapeHtml(fix.example)}</code></pre>
      </div>
    </details>
  `;
}

function _defaultBusinessImpact(finding) {
  const cat = (finding.category || "").toLowerCase();
  const sev = finding.severity || "medium";
  if (cat === "transport" || cat === "tls") {
    return "This issue affects how data is transmitted between users and the site, potentially exposing sensitive information.";
  }
  if (cat === "headers") {
    return "A missing browser security policy leaves users with reduced protection against common web attacks.";
  }
  if (cat === "cookies") {
    return "Session handling weaknesses could allow attackers to impersonate authenticated users.";
  }
  if (cat === "forms") {
    return "A form handling issue could expose user credentials or sensitive data submitted through the site.";
  }
  if (cat === "content-exposure") {
    return "Content exposure could reveal information about the site's structure or enable resource tampering.";
  }
  if (cat === "fingerprinting") {
    return "Technology disclosure aids attacker reconnaissance, making targeted attacks easier to prepare.";
  }
  if (sev === "critical" || sev === "high") {
    return "This is a high-severity security issue that could be exploited to compromise user data or site integrity.";
  }
  return "This issue represents a security gap that could contribute to a broader attack if combined with other vulnerabilities.";
}

function computeOverallRiskLevel(findings, summary) {
  const sev = summary.severity_counts || {};
  const critical = sev.critical || 0;
  const high = sev.high || 0;
  const medium = sev.medium || 0;
  const low = sev.low || 0;
  if (critical > 0) return { level: "Critical", colorClass: "risk-critical", icon: "⬛" };
  if (high > 0)     return { level: "High",     colorClass: "risk-high",     icon: "🔴" };
  if (medium > 0)   return { level: "Moderate", colorClass: "risk-moderate", icon: "🟠" };
  if (low > 0)      return { level: "Low",      colorClass: "risk-low",      icon: "🟡" };
  return               { level: "Clear",    colorClass: "risk-clear",    icon: "🟢" };
}

function buildTop3Risks(findings) {
  const ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const sorted = [...findings]
    .filter((f) => f.severity !== "info")
    .sort((a, b) => (ORDER[a.severity] ?? 9) - (ORDER[b.severity] ?? 9));
  const seen = new Set();
  const result = [];
  for (const f of sorted) {
    if (result.length >= 3) break;
    const insight = findingBusinessInsight(f);
    const shortImpact = insight.businessImpact.split(".")[0] + ".";
    if (!seen.has(shortImpact)) {
      seen.add(shortImpact);
      result.push({ title: f.title, severity: f.severity, shortImpact });
    }
  }
  return result;
}

function computeBusinessImpactCategories(findings) {
  const DATA_LOSS_RULES = new Set([
    "transport.insecure_http", "transport.no_https_redirect",
    "cookie.missing_secure", "cookie.missing_httponly",
    "content.mixed_content_active", "form.password_over_http", "form.password_get_method",
    "header.missing_csp",
  ]);
  const DOWNTIME_RULES = new Set([
    "tls.certificate_expired", "tls.certificate_expiring_soon",
    "tls.certificate_invalid", "tls.no_certificate",
    "transport.insecure_http",
  ]);
  const REPUTATION_RULES = new Set([
    "content.directory_listing", "content.mixed_content_active", "content.mixed_content_passive",
    "transport.insecure_http", "form.password_over_http",
    "tls.certificate_expired", "tls.certificate_invalid", "tls.no_certificate",
  ]);
  let dataLoss = false, downtime = false, reputation = false;
  for (const f of findings) {
    if (f.severity === "info") continue;
    if (DATA_LOSS_RULES.has(f.rule_id)) dataLoss = true;
    if (DOWNTIME_RULES.has(f.rule_id)) downtime = true;
    if (REPUTATION_RULES.has(f.rule_id)) reputation = true;
    // Also flag by severity
    if (f.severity === "critical" || f.severity === "high") reputation = true;
  }
  return { dataLoss, downtime, reputation };
}

function renderExecutiveRiskBlock(scan, findings, summary, comparison, confidence, overallRisk) {
  if (scan.status !== "completed") return "";
  const top3 = buildTop3Risks(findings);
  const exposure = computeBusinessImpactCategories(findings);
  const hasFindings = findings.filter((f) => f.severity !== "info").length > 0;

  const exposureChips = [
    { key: "dataLoss",  label: "Data Loss Risk",        active: exposure.dataLoss  },
    { key: "downtime",  label: "Service Disruption",    active: exposure.downtime  },
    { key: "reputation",label: "Reputational Exposure", active: exposure.reputation },
  ].map(({ label, active }) => `
    <span class="exposure-chip ${active ? "exposure-chip-active" : "exposure-chip-inactive"}">
      ${active ? "&#9888;" : "&#10003;"}&nbsp;${escapeHtml(label)}
    </span>
  `).join("");

  const top3Html = top3.length ? `
    <div class="exec-risk-top3">
      <div class="exec-risk-section-label">Top risks identified</div>
      <ol class="exec-risk-top3-list">
        ${top3.map((r) => `
          <li class="exec-risk-top3-item">
            <span class="exec-risk-top3-sev sev-dot-${escapeHtml(r.severity)}"></span>
            <span class="exec-risk-top3-text">${escapeHtml(r.shortImpact)}</span>
          </li>
        `).join("")}
      </ol>
    </div>
  ` : `<p class="exec-risk-clear-note">No significant risks were identified. All security checks passed.</p>`;

  const comparisonLine = (() => {
    const comp = comparison || {};
    if (comp.status !== "comparable") return "";
    const newC = comp.new_count || 0;
    if (newC > 0) return `<span class="exec-risk-delta exec-risk-delta-warn">&#9650; ${newC} new since last assessment</span>`;
    return `<span class="exec-risk-delta exec-risk-delta-clear">&#10003; No new risks since last assessment</span>`;
  })();

  return `
    <div class="exec-risk-block">
      <div class="exec-risk-header">
        <div class="exec-risk-header-left">
          <div class="exec-risk-eyebrow">Executive Risk Assessment</div>
          <div class="exec-risk-level-row">
            <div class="exec-risk-level exec-risk-level-${escapeHtml(overallRisk.colorClass)}">
              <span class="exec-risk-level-label">Overall Risk</span>
              <span class="exec-risk-level-value">${escapeHtml(overallRisk.level)}</span>
            </div>
            <div class="exec-risk-confidence">
              <span class="exec-risk-confidence-label">Assessment Confidence</span>
              <span class="exec-risk-confidence-score">${confidence.score}%</span>
              <span class="exec-risk-confidence-note">${escapeHtml(confidence.label)}</span>
            </div>
            ${comparisonLine}
          </div>
        </div>
        <div class="exec-risk-exposure-col">
          <div class="exec-risk-section-label">Business exposure</div>
          <div class="exec-risk-exposure-chips">${exposureChips}</div>
        </div>
      </div>
      ${top3Html}
    </div>
  `;
}

// ─────────────────────────────────────────────────────────────────────────────
// Structured Security Scoring System
// Five categories derived entirely from existing findings + scan metadata.
// No fabricated metrics.
// ─────────────────────────────────────────────────────────────────────────────

const _SCORE_RULES = {
  "transport.insecure_http":       { cat: "tls",         deduct: 40, impact: "Site served over HTTP — all traffic is unencrypted" },
  "transport.no_https_redirect":   { cat: "tls",         deduct: 25, impact: "No HTTPS redirect — users can browse over HTTP" },
  "tls.no_certificate":            { cat: "tls",         deduct: 50, impact: "No TLS certificate found on this host" },
  "tls.certificate_expired":       { cat: "tls",         deduct: 45, impact: "TLS certificate has expired" },
  "tls.certificate_invalid":       { cat: "tls",         deduct: 40, impact: "TLS certificate is invalid or not trusted" },
  "tls.certificate_expiring_soon": { cat: "tls",         deduct: 15, impact: "TLS certificate is expiring within 30 days" },

  "header.missing_hsts":              { cat: "headers", deduct: 20, impact: "Missing Strict-Transport-Security (HSTS) header" },
  "header.missing_csp":               { cat: "headers", deduct: 20, impact: "Missing Content-Security-Policy (CSP) header" },
  "header.missing_xfo":               { cat: "headers", deduct: 12, impact: "Missing X-Frame-Options — clickjacking risk" },
  "header.missing_xcto":              { cat: "headers", deduct: 10, impact: "Missing X-Content-Type-Options header" },
  "header.missing_referrer_policy":   { cat: "headers", deduct:  5, impact: "Missing Referrer-Policy header" },
  "header.missing_permissions_policy":{ cat: "headers", deduct:  4, impact: "Missing Permissions-Policy header" },
  "info.server_banner":               { cat: "headers", deduct:  5, impact: "Server software version disclosed in response headers" },
  "info.powered_by_banner":           { cat: "headers", deduct:  4, impact: "Technology stack disclosed via X-Powered-By header" },

  "form.password_over_http": { cat: "auth", deduct: 40, impact: "Password form submits over unencrypted HTTP" },
  "form.password_get_method":{ cat: "auth", deduct: 15, impact: "Password sent in URL via GET — visible in logs" },
  "cookie.missing_secure":   { cat: "auth", deduct: 25, impact: "Session cookies lack the Secure flag" },
  "cookie.missing_httponly": { cat: "auth", deduct: 15, impact: "Session cookies lack the HttpOnly flag" },
  "cookie.missing_samesite": { cat: "auth", deduct: 10, impact: "Cookies lack SameSite attribute — CSRF risk" },

  "content.directory_listing":    { cat: "application", deduct: 25, impact: "Directory listing enabled — site structure exposed" },
  "content.mixed_content_active": { cat: "application", deduct: 20, impact: "Active mixed content — scripts or CSS loaded over HTTP" },
  "content.mixed_content_passive":{ cat: "application", deduct: 10, impact: "Passive mixed content — images loaded over HTTP" },
  "content.http_reference":       { cat: "application", deduct:  4, impact: "HTTP references found in page markup" },
  "metadata.missing_security_txt":{ cat: "application", deduct:  3, impact: "No security.txt file — no responsible disclosure path" },
};

const _SCORE_CATEGORY_META = {
  tls:         { label: "TLS Security",         icon: "🔒", weight: 0.22,
    positiveChecks: [
      { rule: "transport.insecure_http",    absent: "HTTPS enforced — traffic is encrypted" },
      { rule: "transport.no_https_redirect",absent: "HTTP-to-HTTPS redirect is active" },
      { rules: ["tls.no_certificate","tls.certificate_expired","tls.certificate_invalid"], absent: "SSL certificate is valid and trusted" },
      { rule: "tls.certificate_expiring_soon", absent: "Certificate is current — not expiring soon" },
    ]
  },
  headers:     { label: "HTTP Headers",         icon: "🛡", weight: 0.18,
    positiveChecks: [
      { rule: "header.missing_hsts",             absent: "Strict-Transport-Security (HSTS) present" },
      { rule: "header.missing_csp",              absent: "Content-Security-Policy present" },
      { rule: "header.missing_xfo",              absent: "X-Frame-Options present" },
      { rule: "header.missing_xcto",             absent: "X-Content-Type-Options present" },
      { rule: "info.server_banner",              absent: "Server software version not disclosed" },
      { rule: "info.powered_by_banner",          absent: "Technology stack not disclosed" },
    ]
  },
  auth:        { label: "Authentication Surface",icon: "🔑", weight: 0.13,
    positiveChecks: [
      { rule: "cookie.missing_secure",   absent: "Session cookies carry the Secure flag" },
      { rule: "cookie.missing_httponly", absent: "Session cookies carry the HttpOnly flag" },
      { rule: "cookie.missing_samesite", absent: "Cookies have a SameSite policy" },
      { rule: "form.password_over_http", absent: "Password forms submit over HTTPS" },
    ]
  },
  application: { label: "Application Findings", icon: "⚙", weight: 0.22,
    positiveChecks: [
      { rule: "content.directory_listing",     absent: "Directory listing is disabled" },
      { rule: "content.mixed_content_active",  absent: "No active mixed content detected" },
      { rule: "content.mixed_content_passive", absent: "No passive mixed content detected" },
      { rule: "form.password_get_method",      absent: "No passwords exposed in GET parameters" },
    ]
  },
  identity:    { label: "Identity Risk",         icon: "👤", weight: 0.12,
    positiveChecks: [
      { rules: ["identity.public_admin_surface","identity.exposed_staging_or_control_panel"], absent: "No publicly exposed admin or control surfaces" },
      { rule: "identity.multiple_auth_surfaces", absent: "Single authentication entry point" },
    ]
  },
  scanHealth:  { label: "Scan Health",           icon: "📋", weight: 0.13,
    positiveChecks: []
  },
};

const _SCORE_SEVERITY_FALLBACK = { critical: 28, high: 15, medium: 8, low: 3, info: 2 };
const _SCORE_SEVERITY_CAP      = { critical: 50, high: 32, medium: 20, low: 8, info: 6 };

function _catScoreLabel(score) {
  if (score >= 90) return "Excellent";
  if (score >= 75) return "Good";
  if (score >= 55) return "Fair";
  if (score >= 35) return "Weak";
  return "Critical";
}

function _catScoreColor(score) {
  if (score >= 80) return "green";
  if (score >= 60) return "amber";
  if (score >= 40) return "orange";
  return "red";
}

function computeSecurityScore(findings, summary, scan) {
  const confirmedFindings = (findings || []).filter((f) => f.severity !== "info" || true);
  const ruleIds = new Set(confirmedFindings.map((f) => f.rule_id || ""));
  const artifacts = scan?.report?.tool_outputs || [];

  // ── Collect per-finding deductions ──────────────────────────────────────────
  const allDeductions = [];
  const catDeductTotals = { tls: 0, headers: 0, auth: 0, application: 0, identity: 0 };
  const catExternalCaps = {
    tls: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    application: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    identity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  };

  for (const f of confirmedFindings) {
    const ruleId = f.rule_id || "";
    const sev = f.severity || "info";

    if (_SCORE_RULES[ruleId]) {
      const rule = _SCORE_RULES[ruleId];
      catDeductTotals[rule.cat] = (catDeductTotals[rule.cat] || 0) + rule.deduct;
      allDeductions.push({ cat: rule.cat, impact: rule.impact, deduct: rule.deduct, severity: sev, ruleId });

    } else if (ruleId.startsWith("testssl.")) {
      const deduct = _SCORE_SEVERITY_FALLBACK[sev] || 5;
      const cap = _SCORE_SEVERITY_CAP[sev] || 15;
      if ((catExternalCaps.tls[sev] || 0) < cap) {
        const actual = Math.min(deduct, cap - (catExternalCaps.tls[sev] || 0));
        catExternalCaps.tls[sev] = (catExternalCaps.tls[sev] || 0) + actual;
        catDeductTotals.tls = (catDeductTotals.tls || 0) + actual;
        allDeductions.push({ cat: "tls", impact: f.title || ruleId, deduct: actual, severity: sev, ruleId });
      }

    } else if (ruleId.startsWith("nuclei.") || ruleId.startsWith("zap.")) {
      const deduct = _SCORE_SEVERITY_FALLBACK[sev] || 5;
      const cap = _SCORE_SEVERITY_CAP[sev] || 15;
      if ((catExternalCaps.application[sev] || 0) < cap) {
        const actual = Math.min(deduct, cap - (catExternalCaps.application[sev] || 0));
        catExternalCaps.application[sev] = (catExternalCaps.application[sev] || 0) + actual;
        catDeductTotals.application = (catDeductTotals.application || 0) + actual;
        allDeductions.push({ cat: "application", impact: f.title || ruleId, deduct: actual, severity: sev, ruleId });
      }

    } else if (ruleId.startsWith("identity.") || f.category === "identity") {
      const deduct = _SCORE_SEVERITY_FALLBACK[sev] || 5;
      const cap = _SCORE_SEVERITY_CAP[sev] || 15;
      if ((catExternalCaps.identity[sev] || 0) < cap) {
        const actual = Math.min(deduct, cap - (catExternalCaps.identity[sev] || 0));
        catExternalCaps.identity[sev] = (catExternalCaps.identity[sev] || 0) + actual;
        catDeductTotals.identity = (catDeductTotals.identity || 0) + actual;
        allDeductions.push({ cat: "identity", impact: f.title || ruleId, deduct: actual, severity: sev, ruleId });
      }
    }
  }

  // ── Category scores ─────────────────────────────────────────────────────────
  function catScore(cat) {
    return Math.max(0, Math.round(100 - (catDeductTotals[cat] || 0)));
  }

  // ── Scan Health score ────────────────────────────────────────────────────────
  let shScore = 100;
  const shDeductions = [];
  if (scan.status === "failed") {
    shScore -= 40;
    shDeductions.push({ impact: "Scan did not complete successfully", deduct: 40, severity: "high" });
  }
  const toolErrors = artifacts.filter((a) => a.artifact_type === "scan-log");
  const errorCount = toolErrors.reduce((n, a) => {
    try { const meta = typeof a.metadata === "object" ? a.metadata : {}; return n + (meta.error_count || 0); } catch { return n; }
  }, 0);
  if (errorCount > 0) {
    const d = Math.min(20, errorCount * 8);
    shScore -= d;
    shDeductions.push({ impact: `${errorCount} scanner error${errorCount !== 1 ? "s" : ""} during assessment`, deduct: d, severity: "medium" });
  }
  const coverageArt = artifacts.find((a) => a.artifact_type === "coverage");
  const coverageMeta = typeof coverageArt?.metadata === "object" ? coverageArt.metadata : {};
  const pagesScanned = coverageMeta.pages_scanned || (scan.pages || []).length || 0;
  const coveragePct = coverageMeta.coverage_percent || 0;
  if (pagesScanned === 0) {
    shScore -= 20;
    shDeductions.push({ impact: "No pages were successfully crawled", deduct: 20, severity: "high" });
  } else if (pagesScanned === 1) {
    shScore -= 8;
    shDeductions.push({ impact: "Only one page was crawled — surface may be incomplete", deduct: 8, severity: "low" });
  }
  if (coveragePct > 0 && coveragePct < 30) {
    shScore -= 15;
    shDeductions.push({ impact: `Low crawl coverage (${coveragePct}%)`, deduct: 15, severity: "medium" });
  } else if (coveragePct > 0 && coveragePct < 60) {
    shScore -= 8;
    shDeductions.push({ impact: `Moderate crawl coverage (${coveragePct}%)`, deduct: 8, severity: "low" });
  }
  shScore = Math.max(0, Math.round(shScore));
  for (const d of shDeductions) allDeductions.push({ cat: "scanHealth", ...d });

  // ── Positives per category ───────────────────────────────────────────────────
  function buildPositives(catKey) {
    const meta = _SCORE_CATEGORY_META[catKey];
    if (!meta || !meta.positiveChecks) return [];
    const positives = [];
    for (const chk of meta.positiveChecks) {
      const absent = chk.rules
        ? chk.rules.every((r) => !ruleIds.has(r))
        : !ruleIds.has(chk.rule);
      if (absent) positives.push(chk.absent);
    }
    return positives;
  }

  const shPositives = [];
  if (scan.status === "completed") shPositives.push("Assessment completed without errors");
  if (pagesScanned > 1) shPositives.push(`${pagesScanned} pages crawled`);
  if (coveragePct >= 80) shPositives.push(`High coverage — ${coveragePct}% of discovered pages scanned`);
  else if (coveragePct >= 60) shPositives.push(`Reasonable coverage — ${coveragePct}% of discovered pages scanned`);

  // ── Category objects ─────────────────────────────────────────────────────────
  const categories = {
    tls:         { score: catScore("tls"),         label: _catScoreLabel(catScore("tls")),         color: _catScoreColor(catScore("tls")),         positives: buildPositives("tls"),         negatives: allDeductions.filter((d) => d.cat === "tls")         },
    headers:     { score: catScore("headers"),     label: _catScoreLabel(catScore("headers")),     color: _catScoreColor(catScore("headers")),     positives: buildPositives("headers"),     negatives: allDeductions.filter((d) => d.cat === "headers")     },
    auth:        { score: catScore("auth"),        label: _catScoreLabel(catScore("auth")),        color: _catScoreColor(catScore("auth")),        positives: buildPositives("auth"),        negatives: allDeductions.filter((d) => d.cat === "auth")        },
    application: { score: catScore("application"), label: _catScoreLabel(catScore("application")), color: _catScoreColor(catScore("application")), positives: buildPositives("application"), negatives: allDeductions.filter((d) => d.cat === "application") },
    identity:    { score: catScore("identity"),    label: _catScoreLabel(catScore("identity")),    color: _catScoreColor(catScore("identity")),    positives: buildPositives("identity"),    negatives: allDeductions.filter((d) => d.cat === "identity")    },
    scanHealth:  { score: shScore,                 label: _catScoreLabel(shScore),                 color: _catScoreColor(shScore),                 positives: shPositives,                   negatives: shDeductions.map((d) => ({ ...d, cat: "scanHealth" })) },
  };

  // ── Overall weighted score ────────────────────────────────────────────────────
  const overallRaw =
    categories.tls.score         * _SCORE_CATEGORY_META.tls.weight +
    categories.headers.score     * _SCORE_CATEGORY_META.headers.weight +
    categories.auth.score        * _SCORE_CATEGORY_META.auth.weight +
    categories.application.score * _SCORE_CATEGORY_META.application.weight +
    categories.identity.score    * _SCORE_CATEGORY_META.identity.weight +
    categories.scanHealth.score  * _SCORE_CATEGORY_META.scanHealth.weight;

  const overallScore = Math.max(0, Math.min(100, Math.round(overallRaw)));
  let overallLabel;
  if (overallScore >= 90)      overallLabel = "Strong Security Posture";
  else if (overallScore >= 75) overallLabel = "Minor Concerns";
  else if (overallScore >= 55) overallLabel = "Needs Attention";
  else if (overallScore >= 35) overallLabel = "Significant Risk";
  else                         overallLabel = "High Risk";

  const overallColor = _catScoreColor(overallScore);

  // ── Top items hurting the score ───────────────────────────────────────────────
  const hurtingScore = [...allDeductions]
    .sort((a, b) => b.deduct - a.deduct)
    .slice(0, 8);

  return {
    overall: { score: overallScore, label: overallLabel, color: overallColor },
    categories,
    hurtingScore,
    isEmpty: allDeductions.length === 0 && shScore >= 90,
  };
}

function computeConfidenceScore(findings, summary, scan) {
  const sec = computeSecurityScore(findings, summary, scan);
  return { score: sec.overall.score, label: sec.overall.label };
}

// ─────────────────────────────────────────────────────────────────────────────
// Security Score Block — visual breakdown rendered in scan reports
// ─────────────────────────────────────────────────────────────────────────────

function renderSecurityScoreBlock(secScore, scan) {
  if (!secScore || scan.status !== "completed") return "";

  const { overall, categories, hurtingScore, isEmpty } = secScore;

  const CAT_ORDER = ["tls", "headers", "auth", "application", "identity", "scanHealth"];
  const CAT_META = _SCORE_CATEGORY_META;

  const overallColorClass = `sss-overall-${overall.color}`;

  // ── Overall ring ─────────────────────────────────────────────────────────────
  const overallHtml = `
    <div class="sss-overall-col">
      <div class="sss-overall-ring ${overallColorClass}">
        <span class="sss-overall-score">${overall.score}</span>
        <span class="sss-overall-max">/100</span>
      </div>
      <div class="sss-overall-label">${escapeHtml(overall.label)}</div>
    </div>
  `;

  // ── Category bars ─────────────────────────────────────────────────────────────
  const catBarsHtml = CAT_ORDER.map((key) => {
    const cat = categories[key];
    const meta = CAT_META[key];
    const barWidth = Math.max(2, cat.score);
    const colorClass = `sss-bar-${cat.color}`;

    const negRows = cat.negatives.slice(0, 4).map((n) => `
      <div class="sss-neg-row">
        <span class="sss-neg-sev sss-neg-sev-${escapeHtml(n.severity || "info")}"></span>
        <span class="sss-neg-text">${escapeHtml(n.impact)}</span>
        <span class="sss-neg-pts">−${n.deduct}</span>
      </div>
    `).join("");

    const posRows = cat.positives.slice(0, 3).map((p) => `
      <div class="sss-pos-row"><span class="sss-pos-check">✓</span><span class="sss-pos-text">${escapeHtml(p)}</span></div>
    `).join("");

    const hasDetails = cat.negatives.length > 0 || cat.positives.length > 0;
    const innerContent = hasDetails ? `
      ${negRows}
      ${posRows}
    ` : `<p class="sss-detail-empty">No data collected for this category.</p>`;

    return `
      <div class="sss-cat-row">
        <div class="sss-cat-top">
          <div class="sss-cat-name-col">
            <span class="sss-cat-icon">${escapeHtml(meta.icon)}</span>
            <span class="sss-cat-name">${escapeHtml(meta.label)}</span>
          </div>
          <div class="sss-cat-bar-col">
            <div class="sss-bar-track">
              <div class="sss-bar-fill ${colorClass}" style="width:${barWidth}%"></div>
            </div>
          </div>
          <div class="sss-cat-score-col">
            <span class="sss-cat-score ${colorClass}-text">${cat.score}</span>
            <span class="sss-cat-label">${escapeHtml(cat.label)}</span>
          </div>
        </div>
        ${hasDetails ? `<div class="sss-cat-details">${innerContent}</div>` : ""}
      </div>
    `;
  }).join("");

  // ── Hurting score list ───────────────────────────────────────────────────────
  const hurtingHtml = hurtingScore.length > 0 ? `
    <div class="sss-hurting-section">
      <div class="sss-hurting-title">What's hurting your score</div>
      <div class="sss-hurting-list">
        ${hurtingScore.map((h) => {
          const catMeta = CAT_META[h.cat] || { label: h.cat, icon: "" };
          return `
            <div class="sss-hurting-row">
              <span class="sss-hurting-cat-badge sss-hurting-cat-${escapeHtml(h.cat)}">${escapeHtml(catMeta.icon)} ${escapeHtml(catMeta.label)}</span>
              <span class="sss-hurting-impact">${escapeHtml(h.impact)}</span>
              <span class="sss-hurting-deduct">−${h.deduct} pts</span>
            </div>
          `;
        }).join("")}
      </div>
    </div>
  ` : `
    <div class="sss-hurting-section">
      <div class="sss-hurting-clear">✓ No significant issues detected — all scored categories are clear.</div>
    </div>
  `;

  const weightNote = CAT_ORDER.map((k) => `${CAT_META[k].label} ${Math.round(CAT_META[k].weight * 100)}%`).join(" · ");

  return `
    <div class="sss-block">
      <div class="sss-header">
        <div class="sss-eyebrow">Security Score</div>
        <div class="sss-headline">Structured posture breakdown across five categories</div>
      </div>

      <div class="sss-body">
        ${overallHtml}
        <div class="sss-cats-col">
          ${catBarsHtml}
        </div>
      </div>

      ${hurtingHtml}

      <div class="sss-weight-note">Weighted score: ${weightNote}</div>
    </div>
  `;
}

function generateNextSteps(findings, summary, comparison, scan) {
  const sev = summary.severity_counts || {};
  const critHigh = (sev.critical || 0) + (sev.high || 0);
  const newCount = findings.filter((f) => f.observation_state === "new").length;
  const steps = [];
  if (scan.status === "failed") {
    steps.push("Retry the assessment once the underlying issue is resolved.");
    steps.push("Share any error details with your security team for investigation.");
    return steps;
  }
  if (critHigh > 0) steps.push(`Address the ${critHigh} high-priority issue${critHigh !== 1 ? "s" : ""} within 7 days to reduce immediate risk.`);
  if (newCount > 0) steps.push(`Review the ${newCount} new issue${newCount !== 1 ? "s" : ""} not present in the previous assessment.`);
  if (findings.length > 0) steps.push("Schedule a follow-up assessment after fixes are applied to confirm resolution.");
  if (critHigh === 0 && findings.length > 0) steps.push("Continue monitoring with regular assessments to track remediation progress.");
  if (findings.length === 0) steps.push("Maintain current security practices and continue regular assessments.");
  steps.push("Share this report with your development team to coordinate remediation efforts.");
  return steps.slice(0, 5);
}

function severityImpactLabel(severity) {
  return { critical: "Immediate risk", high: "High priority", medium: "Moderate risk", low: "Low impact", info: "Informational" }[severity] || severity;
}

function severityImpactNote(severity) {
  return {
    critical: "This issue poses an immediate security risk and requires urgent remediation.",
    high: "This is a high-priority concern that should be addressed promptly.",
    medium: "This issue could be exploited under certain conditions and warrants attention.",
    low: "This issue has limited direct impact but should be tracked and addressed.",
    info: "This is an informational finding with no direct security impact.",
  }[severity] || "";
}

function buildExecSummaryText(scan, findings, summary, comparison) {
  const sev = summary.severity_counts || {};
  const totalFindings = findings.length;
  const compStatus = comparison.status;

  if (scan.status === "failed") {
    return "This assessment did not complete successfully. The results shown may be incomplete — please review the scan configuration and retry.";
  }
  if (totalFindings === 0) {
    return "No security issues were detected during this assessment. All checks passed successfully.";
  }

  const critHigh = (sev.critical || 0) + (sev.high || 0);
  const newCount = findings.filter((f) => f.observation_state === "new").length;
  const recurringCount = findings.filter((f) => f.observation_state === "recurring").length;
  let s1 = `${totalFindings} security issue${totalFindings !== 1 ? "s were" : " was"} identified during this assessment.`;
  let s2 = "";

  if (compStatus === "comparable") {
    if (newCount > 0 && critHigh > 0) {
      s2 = ` ${newCount} new issue${newCount !== 1 ? "s were" : " was"} introduced since the last scan, including high-priority items that require immediate attention.`;
    } else if (newCount > 0) {
      s2 = ` ${newCount} new issue${newCount !== 1 ? "s were" : " was"} not present in the previous assessment.`;
    } else if (recurringCount > 0 && newCount === 0) {
      s2 = " All findings were also present in the previous scan — no new risks have been introduced.";
    }
  } else if (compStatus === "baseline_required") {
    s2 = " This is the first assessment of this type; results establish a baseline for future comparison.";
  }

  if (critHigh > 0 && s2 === "") {
    s2 = ` ${critHigh} issue${critHigh !== 1 ? "s are" : " is"} rated high priority or above and should be addressed promptly.`;
  }
  return s1 + s2;
}

function buildRecommendedActions(scan, findings, summary, comparison) {
  const sev = summary.severity_counts || {};
  const critHigh = (sev.critical || 0) + (sev.high || 0);
  const medium = sev.medium || 0;
  const newCount = findings.filter((f) => f.observation_state === "new").length;
  const recurringCount = findings.filter((f) => f.observation_state === "recurring").length;
  const actions = [];

  if (scan.status === "failed") {
    actions.push("Review the assessment configuration and retry the scan.");
    actions.push("Check that the target system is accessible and responding correctly.");
    return actions;
  }
  if (critHigh > 0) {
    actions.push(`Address ${critHigh} high-priority issue${critHigh !== 1 ? "s" : ""} as soon as possible.`);
  }
  if (newCount > 0) {
    actions.push(`Investigate ${newCount} new issue${newCount !== 1 ? "s" : ""} that ${newCount !== 1 ? "were" : "was"} not present in the previous assessment.`);
  }
  if (medium > 0) {
    actions.push(`Schedule remediation for ${medium} moderate-risk item${medium !== 1 ? "s" : ""} within your standard maintenance window.`);
  }
  if (recurringCount > 0 && newCount === 0) {
    actions.push(`Review ${recurringCount} recurring issue${recurringCount !== 1 ? "s" : ""} to confirm remediation is progressing.`);
  }
  if (findings.length > 0) {
    actions.push("Re-run this assessment after making changes to confirm issues have been resolved.");
  }
  if (!actions.length) {
    actions.push("Continue monitoring with regular assessments to maintain your security posture.");
    actions.push("Consider expanding assessment scope to cover additional vectors.");
  }
  return actions.slice(0, 5);
}

function renderCoverageBlock(artifact) {
  if (!artifact) return "";
  const m = artifact.metadata || {};
  const scanned = m.pages_scanned ?? "?";
  const discovered = m.pages_discovered ?? "?";
  const skipped = m.pages_skipped ?? 0;
  const endpoints = m.endpoints_found ?? 0;
  const pct = m.coverage_percent ?? "?";
  const depth = m.scan_depth ?? "?";
  return `
    <div class="coverage-block">
      <div class="coverage-label">SCAN COVERAGE</div>
      <div class="coverage-stats">
        <div class="coverage-stat">
          <span class="coverage-stat-value">${escapeHtml(String(scanned))}</span>
          <span class="coverage-stat-key">pages scanned</span>
        </div>
        <div class="coverage-stat">
          <span class="coverage-stat-value">${escapeHtml(String(skipped))}</span>
          <span class="coverage-stat-key">pages skipped</span>
        </div>
        <div class="coverage-stat">
          <span class="coverage-stat-value">${escapeHtml(String(endpoints))}</span>
          <span class="coverage-stat-key">endpoints found</span>
        </div>
        <div class="coverage-stat">
          <span class="coverage-stat-value">${escapeHtml(String(pct))}%</span>
          <span class="coverage-stat-key">coverage</span>
        </div>
        <div class="coverage-stat">
          <span class="coverage-stat-value">${escapeHtml(String(depth))}</span>
          <span class="coverage-stat-key">depth limit</span>
        </div>
      </div>
    </div>
  `;
}

function renderLimitationsSection(artifact) {
  if (!artifact) return "";
  const items = (artifact.metadata || {}).limitations || [];
  if (!items.length) return "";
  return `
    <details class="limitations-block no-print">
      <summary class="limitations-summary">What this scan did not test</summary>
      <ul class="limitations-list">
        ${items.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}
      </ul>
    </details>
  `;
}

function renderRawDataToggle(rawDataArtifact, scanLogArtifact) {
  const hasData = rawDataArtifact || scanLogArtifact;
  if (!hasData) return "";
  return `
    <details class="raw-data-block no-print">
      <summary class="raw-data-summary">Show technical details</summary>
      <div class="raw-data-inner">
        ${scanLogArtifact ? `
          <div class="raw-data-section-label">Scan Log</div>
          <pre class="raw-data-pre">${escapeHtml(scanLogArtifact.body || "")}</pre>
        ` : ""}
        ${rawDataArtifact ? `
          <div class="raw-data-section-label">Raw Headers &amp; Endpoints</div>
          <pre class="raw-data-pre">${escapeHtml((rawDataArtifact.body || "").substring(0, 12000))}${(rawDataArtifact.body || "").length > 12000 ? "\n\n… [truncated]" : ""}</pre>
        ` : ""}
      </div>
    </details>
  `;
}

// ─────────────────────────────────────────────────────────────────────────────
// Attack Surface
// Derives entirely from already-collected passive scan data.
// No new network requests or scanning.
// ─────────────────────────────────────────────────────────────────────────────

const _RISKY_PATHS = [
  "/admin", "/login", "/signin", "/api", "/backup", "/config",
  "/wp-admin", "/.env", "/debug", "/test", "/dev", "/staging",
  "/phpmyadmin", "/console", "/shell", "/db", "/manage",
  "/management", "/setup", "/install", "/upload", "/uploads",
];

function _classifyEndpoint(url) {
  try {
    const parsed = new URL(url);
    const flags = [];
    if (parsed.protocol === "http:") flags.push("unencrypted");
    if (parsed.port && !["", "80", "443"].includes(parsed.port)) flags.push(`port ${parsed.port}`);
    const path = parsed.pathname.toLowerCase().replace(/\/$/, "") || "/";
    if (_RISKY_PATHS.some((r) => path === r || path.startsWith(r + "/"))) flags.push("sensitive path");
    if (parsed.search) flags.push("query params");
    return { url, flags, isRisky: flags.length > 0 };
  } catch {
    return { url, flags: [], isRisky: false };
  }
}

function _parseAttackSurfaceFromScan(scan) {
  const pages = scan.pages || [];
  const allFindings = [...(scan.findings || []), ...(scan.report?.informational_results || [])];
  const artifacts = scan.report?.tool_outputs || [];
  const coverageArt = artifacts.find((a) => a.artifact_type === "coverage");
  const rawDataArt = artifacts.find((a) => a.artifact_type === "raw-data");
  const endpointInvArt = artifacts.find((a) => a.artifact_type === "endpoint-inventory");

  // Collect all URLs
  const urlMap = new Map();
  for (const page of pages) {
    if (page.url) {
      urlMap.set(page.url, {
        statusCode: page.status_code,
        contentType: page.content_type,
        title: page.title,
      });
    }
  }
  // Add endpoints from coverage artifact
  const coverageMeta = coverageArt?.metadata || {};
  for (const ep of coverageMeta.endpoints || []) {
    if (ep && !urlMap.has(ep)) urlMap.set(ep, { statusCode: null, contentType: null, title: null });
  }
  // Add endpoints from raw-data artifact
  const rawMeta = rawDataArt?.metadata || {};
  for (const ep of rawMeta.endpoints || []) {
    if (ep && !urlMap.has(ep)) urlMap.set(ep, { statusCode: null, contentType: null, title: null });
  }

  // Build endpoint list with risk classification
  const endpoints = [];
  for (const [url, meta] of [...urlMap.entries()].sort()) {
    endpoints.push({ ...meta, ..._classifyEndpoint(url) });
  }

  // Unique domains
  const domains = new Set();
  for (const ep of endpoints) {
    try { domains.add(new URL(ep.url).hostname); } catch {}
  }

  // Open ports
  const openPorts = new Map();
  for (const ep of endpoints) {
    try {
      const p = new URL(ep.url);
      if (p.port && !["", "80", "443"].includes(p.port) && !openPorts.has(p.port)) {
        openPorts.set(p.port, { port: p.port, service: p.protocol.replace(":", "").toUpperCase(), exampleUrl: ep.url });
      }
    } catch {}
  }

  // External services from fingerprinting findings
  const servicesSeen = new Set();
  const externalServices = [];
  for (const f of allFindings) {
    if (f.category !== "fingerprinting") continue;
    const name = (f.evidence || f.title || "").trim();
    const key = `${f.rule_id}:${name}`;
    if (!name || servicesSeen.has(key)) continue;
    servicesSeen.add(key);
    externalServices.push({
      rule_id: f.rule_id,
      name,
      title: f.title || "",
      category: _serviceCategory(f.rule_id || ""),
    });
  }

  const riskyCount = endpoints.filter((e) => e.isRisky).length;

  const invMeta = endpointInvArt?.metadata || {};
  const jsApiRoutes = invMeta.js_api_routes || [];
  const jsForms = invMeta.js_forms || [];
  const jsFrameworks = invMeta.js_frameworks_detected || [];
  const jsRendererUsed = invMeta.js_renderer_used || false;
  const jsNetworkRequests = invMeta.js_total_network_requests || 0;
  const jsPagesRendered = invMeta.js_pages_rendered || 0;

  return {
    summary: {
      total_endpoints: endpoints.length,
      total_domains: domains.size,
      external_services_count: externalServices.length,
      open_ports_count: openPorts.size,
      risky_count: riskyCount,
      has_data: endpoints.length > 0 || externalServices.length > 0,
      js_renderer_used: jsRendererUsed,
      js_api_route_count: jsApiRoutes.length,
      js_form_count: jsForms.length,
      js_framework_count: jsFrameworks.length,
    },
    endpoints,
    domains: [...domains].sort(),
    external_services: externalServices,
    open_ports: [...openPorts.values()],
    js_api_routes: jsApiRoutes,
    js_forms: jsForms,
    js_frameworks: jsFrameworks,
    js_network_requests: jsNetworkRequests,
    js_pages_rendered: jsPagesRendered,
  };
}

function _serviceCategory(ruleId) {
  const r = (ruleId || "").toLowerCase();
  if (["cdn", "cloudflare", "cloudfront", "fastly", "akamai"].some((x) => r.includes(x))) return "CDN / WAF";
  if (["hosting", "vercel", "netlify", "fly", "heroku"].some((x) => r.includes(x))) return "Hosting";
  if (["server", "banner"].some((x) => r.includes(x))) return "Web Server";
  if (["powered_by", "framework", "php", "express", "next"].some((x) => r.includes(x))) return "Framework";
  return "Technology";
}

function _attackSurfaceStatChip(value, label, variant) {
  return `<div class="as-stat-chip as-stat-${escapeHtml(variant)}">
    <span class="as-stat-value">${escapeHtml(String(value))}</span>
    <span class="as-stat-label">${escapeHtml(label)}</span>
  </div>`;
}

function _attackSurfaceServiceIcon(category) {
  return { "CDN / WAF": "&#9636;", "Hosting": "&#9737;", "Web Server": "&#9670;", "Framework": "&#9670;", "Technology": "&#9670;" }[category] || "&#9670;";
}

// ─────────────────────────────────────────────────────────────────────────────
// Identity Risk section — surfaces externally reachable login/admin/control
// paths and the auth posture observed for each. Honours "not externally
// confirmed" sentinel — never invents certainty.
// ─────────────────────────────────────────────────────────────────────────────

const _IDENTITY_NOT_CONFIRMED = "not_externally_confirmed";

const _IDENTITY_SIGNAL_LABEL = {
  password_field: "Password input",
  mfa_marker: "MFA prompt visible",
  sso_marker: "SSO provider visible",
  password_reset_marker: "Password-reset surface",
};

function _identitySignalChip(key, value) {
  const label = _IDENTITY_SIGNAL_LABEL[key] || key;
  let chipClass = "id-chip-unknown";
  let valueText = "Not externally confirmed";
  if (value === true) { chipClass = "id-chip-true"; valueText = "Observed"; }
  else if (value === false) { chipClass = "id-chip-false"; valueText = "Not observed"; }
  return `<span class="id-chip ${chipClass}" title="${escapeHtml(label)}: ${escapeHtml(valueText)}">
    <span class="id-chip-label">${escapeHtml(label)}</span>
    <span class="id-chip-value">${escapeHtml(valueText)}</span>
  </span>`;
}

function _identityBucketIcon(bucket) {
  switch (bucket) {
    case "admin": return "🛠";
    case "control": return "⚙";
    case "login": return "🔑";
    case "dashboard": return "📊";
    case "password_reset": return "🔄";
    case "sso_callback": return "🔗";
    default: return "•";
  }
}

function _identitySeverityBadge(sev) {
  const s = String(sev || "info").toLowerCase();
  return `<span class="badge badge-${s}">${escapeHtml(s)}</span>`;
}

function renderIdentityRiskSection(scan) {
  if (!scan || scan.status !== "completed") return "";

  const artifacts = (scan && scan.report && Array.isArray(scan.report.tool_outputs))
    ? scan.report.tool_outputs : [];
  const idArtifact = artifacts.find((a) => a && a.artifact_type === "identity-summary");
  if (!idArtifact) return "";

  let summary = (idArtifact.metadata && typeof idArtifact.metadata === "object")
    ? idArtifact.metadata : null;
  if (!summary && idArtifact.body) {
    try { summary = JSON.parse(idArtifact.body); } catch { summary = null; }
  }
  if (!summary || typeof summary !== "object") return "";

  const findings = (scan.report && Array.isArray(scan.report.findings))
    ? scan.report.findings.filter((f) => f && (
        f.category === "identity" || String(f.rule_id || "").startsWith("identity.")
      ))
    : [];

  const loginCount   = Number(summary.login_surface_count) || 0;
  const adminCount   = Number(summary.admin_surface_count) || 0;
  const controlCount = Number(summary.control_surface_count) || 0;
  const resetCount   = Number(summary.password_reset_surface_count) || 0;
  const ssoCount     = Number(summary.sso_callback_count) || 0;
  const jsAuthCount  = Number(summary.js_discovered_auth_count) || 0;

  const totalSurfaces = loginCount + adminCount + controlCount + resetCount + ssoCount;
  if (totalSurfaces === 0 && findings.length === 0) {
    return `
      <article class="artifact id-section">
        <div class="finding-head">
          <div>
            <h3>Identity Risk</h3>
            <p class="muted">Externally reachable authentication and admin surfaces</p>
          </div>
          <span class="badge badge-info">No surfaces</span>
        </div>
        <p class="id-empty">No login or admin surface discovered externally.</p>
      </article>
    `;
  }

  const observed = (summary.observed_signals && typeof summary.observed_signals === "object")
    ? summary.observed_signals : {};
  const signalChips = Object.keys(_IDENTITY_SIGNAL_LABEL)
    .map((k) => _identitySignalChip(k, observed[k]))
    .join("");

  const statRow = `
    <div class="id-stats-row">
      <div class="id-stat"><span class="id-stat-num">${loginCount}</span><span class="id-stat-label">Login surfaces</span></div>
      <div class="id-stat${adminCount > 0 ? " id-stat-warn" : ""}"><span class="id-stat-num">${adminCount}</span><span class="id-stat-label">Admin surfaces</span></div>
      <div class="id-stat${controlCount > 0 ? " id-stat-warn" : ""}"><span class="id-stat-num">${controlCount}</span><span class="id-stat-label">Control panels</span></div>
      <div class="id-stat"><span class="id-stat-num">${resetCount}</span><span class="id-stat-label">Password-reset</span></div>
      <div class="id-stat"><span class="id-stat-num">${ssoCount}</span><span class="id-stat-label">SSO callbacks</span></div>
      ${jsAuthCount > 0 ? `<div class="id-stat id-stat-warn"><span class="id-stat-num">${jsAuthCount}</span><span class="id-stat-label">JS-only auth</span></div>` : ""}
    </div>
  `;

  const sortedFindings = [...findings].sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return (order[a.severity] || 5) - (order[b.severity] || 5);
  });
  const topFindings = sortedFindings.slice(0, 3);
  const findingRows = topFindings.map((f) => `
    <div class="id-finding-row">
      ${_identitySeverityBadge(f.severity)}
      <div class="id-finding-body">
        <div class="id-finding-title">${escapeHtml(f.title || f.rule_id || "Identity finding")}</div>
        ${f.url ? `<div class="id-finding-url" title="${escapeHtml(f.url)}">${escapeHtml(f.url)}</div>` : ""}
      </div>
    </div>
  `).join("");

  const surfaces = Array.isArray(summary.surfaces) ? summary.surfaces : [];
  const surfaceRows = surfaces.slice(0, 25).map((s) => {
    const url = String(s.url || "");
    const bucket = String(s.bucket || "");
    const source = String(s.discovery_source || "");
    return `
      <div class="id-surface-row">
        <span class="id-surface-icon">${_identityBucketIcon(bucket)}</span>
        <span class="id-surface-bucket">${escapeHtml(bucket)}</span>
        <span class="id-surface-url" title="${escapeHtml(url)}">${escapeHtml(url)}</span>
        <span class="id-surface-source id-source-${source === "js_rendered" ? "js" : "static"}">${escapeHtml(source === "js_rendered" ? "JS rendered" : "Static")}</span>
      </div>
    `;
  }).join("");

  return `
    <article class="artifact id-section">
      <div class="finding-head">
        <div>
          <h3>Identity Risk</h3>
          <p class="muted">Externally reachable authentication and admin surfaces</p>
        </div>
        <span class="badge ${(adminCount + controlCount) > 0 ? "badge-high" : (loginCount > 0 ? "badge-info" : "badge-info")}">
          ${totalSurfaces} surface${totalSurfaces === 1 ? "" : "s"}
        </span>
      </div>

      ${statRow}

      <div class="id-signals-row">
        <span class="id-signals-label">Observed auth signals</span>
        <div class="id-signals-chips">${signalChips}</div>
      </div>

      ${topFindings.length > 0 ? `
        <div class="id-findings-block">
          <div class="id-block-title">Top identity findings</div>
          ${findingRows}
          ${findings.length > topFindings.length ? `<p class="id-truncate-note">${findings.length - topFindings.length} more identity finding${(findings.length - topFindings.length) === 1 ? "" : "s"} in the findings list below.</p>` : ""}
        </div>
      ` : ""}

      ${surfaces.length > 0 ? `
        <details class="id-details">
          <summary class="id-details-summary">All discovered identity surfaces <span class="id-detail-count">${surfaces.length}</span></summary>
          <div class="id-details-body">
            ${surfaceRows}
            ${surfaces.length > 25 ? `<p class="id-truncate-note">Showing first 25 of ${surfaces.length}</p>` : ""}
          </div>
        </details>
      ` : ""}
    </article>
  `;
}

function renderAttackSurfaceSection(scan) {
  if (!scan || scan.status !== "completed") return "";

  const surface = _parseAttackSurfaceFromScan(scan);
  if (!surface.summary.has_data) return "";

  const { summary, endpoints, domains, external_services, open_ports, js_api_routes, js_forms, js_frameworks, js_network_requests, js_pages_rendered } = surface;

  const riskChip = summary.risky_count > 0
    ? `<span class="as-risk-chip as-risk-chip-warn">&#9888; ${summary.risky_count} risky</span>`
    : `<span class="as-risk-chip as-risk-chip-clear">&#10003; No risky endpoints</span>`;

  const endpointRows = endpoints.slice(0, 100).map((ep) => {
    const statusClass = ep.statusCode >= 400 ? "as-ep-status-err" : "as-ep-status-ok";
    const statusBadge = ep.statusCode ? `<span class="as-ep-status ${statusClass}">${ep.statusCode}</span>` : "";
    const riskBadges = ep.flags.map((f) => `<span class="as-ep-flag">${escapeHtml(f)}</span>`).join("");
    return `<div class="as-ep-row ${ep.isRisky ? "as-ep-risky" : ""}">
      <span class="as-ep-url" title="${escapeHtml(ep.url)}">${escapeHtml(ep.url)}</span>
      ${statusBadge}
      ${riskBadges}
    </div>`;
  }).join("");

  const serviceRows = external_services.map((svc) => `
    <div class="as-service-row">
      <span class="as-service-icon">${_attackSurfaceServiceIcon(svc.category)}</span>
      <span class="as-service-name">${escapeHtml(svc.name)}</span>
      <span class="as-service-cat">${escapeHtml(svc.category)}</span>
    </div>
  `).join("") || `<p class="as-empty">No external services detected.</p>`;

  const domainRows = domains.map((d) => `<span class="as-domain-chip">${escapeHtml(d)}</span>`).join("");

  const portRows = open_ports.length ? `
    <div class="as-ports">
      ${open_ports.map((p) => `<span class="as-port-chip" title="${escapeHtml(p.exampleUrl || "")}">${escapeHtml(String(p.port))} <span class="as-port-svc">${escapeHtml(p.service)}</span></span>`).join("")}
    </div>
  ` : "";

  return `
    <div class="as-section">
      <div class="as-section-header">
        <div class="as-section-title-col">
          <div class="as-section-eyebrow">Attack Surface</div>
          <p class="as-section-sub">Everything publicly reachable from this assessment</p>
        </div>
        ${riskChip}
      </div>

      <div class="as-stats-row">
        ${_attackSurfaceStatChip(summary.total_endpoints, "endpoints", "neutral")}
        ${_attackSurfaceStatChip(summary.total_domains, "domains", "neutral")}
        ${_attackSurfaceStatChip(summary.external_services_count, "ext. services", "neutral")}
        ${summary.open_ports_count > 0 ? _attackSurfaceStatChip(summary.open_ports_count, "open ports", "warn") : ""}
        ${summary.risky_count > 0 ? _attackSurfaceStatChip(summary.risky_count, "risky", "warn") : ""}
      </div>

      ${domains.length > 0 ? `
        <div class="as-domains-row">
          <span class="as-row-label">Domains</span>
          ${domainRows}
        </div>
      ` : ""}

      ${portRows}

      ${external_services.length > 0 ? `
        <details class="as-details">
          <summary class="as-details-summary">External services detected <span class="as-detail-count">${external_services.length}</span></summary>
          <div class="as-details-body">${serviceRows}</div>
        </details>
      ` : ""}

      ${endpoints.length > 0 ? `
        <details class="as-details">
          <summary class="as-details-summary">Discovered endpoints <span class="as-detail-count">${endpoints.length}</span></summary>
          <div class="as-details-body as-ep-list">${endpointRows}${endpoints.length > 100 ? `<p class="as-truncate-note">Showing first 100 of ${endpoints.length}</p>` : ""}</div>
        </details>
      ` : ""}

      ${js_api_routes && js_api_routes.length > 0 ? `
        <details class="as-details">
          <summary class="as-details-summary">JS API routes intercepted <span class="as-detail-count">${js_api_routes.length}</span></summary>
          <div class="as-details-body as-ep-list">
            ${js_api_routes.slice(0, 50).map((route) => `<div class="as-ep-row"><span class="as-ep-url" title="${escapeHtml(route)}">${escapeHtml(route)}</span><span class="evidence-capture-source evidence-capture-source-js">JS Renderer</span></div>`).join("")}
            ${js_api_routes.length > 50 ? `<p class="as-truncate-note">Showing first 50 of ${js_api_routes.length}</p>` : ""}
          </div>
        </details>
      ` : ""}

      ${js_forms && js_forms.length > 0 ? `
        <details class="as-details">
          <summary class="as-details-summary">Forms detected <span class="as-detail-count">${js_forms.length}</span></summary>
          <div class="as-details-body">
            ${js_forms.slice(0, 20).map((form) => {
              const method = (form.method || "get").toUpperCase();
              const action = form.action || "(no action)";
              const loginTag = form.has_password ? `<span class="as-ep-flag">login form</span>` : "";
              return `<div class="as-ep-row"><span class="as-ep-url">${escapeHtml(method)} ${escapeHtml(action)}</span>${loginTag}<span class="finding-pages-chip">${form.input_count || 0} inputs</span></div>`;
            }).join("")}
          </div>
        </details>
      ` : ""}

      ${js_frameworks && js_frameworks.length > 0 ? `
        <div class="as-domains-row">
          <span class="as-row-label">JS Frameworks</span>
          ${js_frameworks.map((fw) => `<span class="as-domain-chip">${escapeHtml(fw)}</span>`).join("")}
        </div>
      ` : ""}

      ${summary.js_renderer_used ? `
        <div class="as-js-status">
          <span class="as-js-badge">JS Renderer Active</span>
          <span class="muted">${js_pages_rendered} pages rendered · ${js_network_requests} network requests intercepted</span>
        </div>
      ` : ""}
    </div>
  `;
}

function renderAttackSurfaceDashboardCard(data) {
  const el = document.getElementById("attack-surface-card");
  if (!el) return;

  if (!data || !data.summary.has_data) {
    el.style.display = "none";
    return;
  }

  const { summary, domains, external_services, open_ports } = data;

  const riskyNote = summary.risky_count > 0
    ? `<span class="as-dash-risk as-dash-risk-warn">&#9888; ${summary.risky_count} risky endpoint${summary.risky_count !== 1 ? "s" : ""}</span>`
    : `<span class="as-dash-risk as-dash-risk-clear">&#10003; No risky endpoints flagged</span>`;

  const topServices = (external_services || []).slice(0, 4);
  const svcChips = topServices.map((s) =>
    `<span class="as-dash-svc-chip">${escapeHtml(s.name)}</span>`
  ).join("");

  const portNote = open_ports && open_ports.length > 0
    ? `<span class="as-dash-port-note">&#9670; ${open_ports.map((p) => `port ${p.port}`).join(", ")} detected</span>`
    : "";

  el.style.display = "";
  el.innerHTML = `
    <div class="as-dashboard-card">
      <div class="as-dash-header">
        <div>
          <div class="as-dash-eyebrow">Attack Surface</div>
          <div class="as-dash-headline">Everything publicly reachable from your systems</div>
        </div>
        <div class="as-dash-source">passive scan data only</div>
      </div>

      <div class="as-dash-stats">
        <div class="as-dash-stat">
          <span class="as-dash-stat-val">${summary.total_endpoints}</span>
          <span class="as-dash-stat-key">exposed endpoints</span>
        </div>
        <div class="as-dash-stat">
          <span class="as-dash-stat-val">${summary.total_domains}</span>
          <span class="as-dash-stat-key">domain${summary.total_domains !== 1 ? "s" : ""}</span>
        </div>
        <div class="as-dash-stat">
          <span class="as-dash-stat-val">${summary.external_services_count}</span>
          <span class="as-dash-stat-key">ext. services</span>
        </div>
      </div>

      <div class="as-dash-footer">
        ${riskyNote}
        ${portNote}
        ${svcChips}
      </div>
    </div>
  `;
}

let _attackSurfaceLoaded = false;

async function loadAndRenderAttackSurfaceCard() {
  const el = document.getElementById("attack-surface-card");
  if (!el) return;
  try {
    const resp = await api("/api/attack-surface");
    _attackSurfaceLoaded = true;
    renderAttackSurfaceDashboardCard(resp.data);
  } catch {
    el.style.display = "none";
  }
}

// ---- Step 9: Active Defense / Protection UI ----

function renderAssetProtectionCard(asset) {
  if (!asset) return "";
  const enabled = !!asset.protection_enabled;
  const blocking = !!asset.threat_blocking_active;
  const provider = escapeHtml(asset.protection_provider || "");
  const canEdit = state.currentUser && (state.currentUser.role === "admin" || state.currentUser.role === "analyst");
  return `
    <article class="artifact" id="asset-protection-card" data-asset-id="${asset.id}">
      <div class="finding-head">
        <div>
          <h3>Protection on this asset</h3>
          <p class="muted">
            SiteWatch can't directly block traffic to this site (we're not a reverse proxy).
            Toggle these flags once you have CrowdSec / Cloudflare / a WAF in place — they
            tell SiteWatch the asset is protected, and unlock recommendation tracking.
          </p>
        </div>
        <div>
          ${enabled
            ? `<span class="badge badge-success">Protection enabled${provider ? ` · ${provider}` : ""}</span>`
            : `<span class="badge">Unprotected</span>`}
        </div>
      </div>
      <form class="asset-protection-form" data-asset-protection-form="${asset.id}">
        <label class="checkbox-row">
          <input type="checkbox" name="protection_enabled" ${enabled ? "checked" : ""} ${canEdit ? "" : "disabled"} />
          <span>Protection installed on this asset</span>
        </label>
        <label class="checkbox-row">
          <input type="checkbox" name="threat_blocking_active" ${blocking ? "checked" : ""} ${canEdit ? "" : "disabled"} />
          <span>Threat blocking is actively rejecting bad requests</span>
        </label>
        <label class="text-row">
          <span>Provider</span>
          <input type="text" name="protection_provider" value="${provider}" placeholder="Cloudflare, CrowdSec, WAF…" ${canEdit ? "" : "disabled"} />
        </label>
        ${canEdit ? `<div class="button-row"><button type="submit">Save protection</button></div>` : ""}
      </form>
    </article>
  `;
}

document.addEventListener("submit", async (ev) => {
  const form = ev.target.closest("[data-asset-protection-form]");
  if (!form) return;
  ev.preventDefault();
  const assetId = form.getAttribute("data-asset-protection-form");
  const data = new FormData(form);
  try {
    await api(`/api/assets/${encodeURIComponent(assetId)}/protection`, {
      method: "POST",
      body: JSON.stringify({
        protection_enabled: form.querySelector('[name="protection_enabled"]').checked,
        threat_blocking_active: form.querySelector('[name="threat_blocking_active"]').checked,
        protection_provider: (data.get("protection_provider") || "").toString(),
      }),
    });
    flash("Protection settings saved.");
    if (typeof loadAssetDetail === "function") {
      await loadAssetDetail(parseInt(assetId, 10));
    }
    loadProtectionDashboardTile();
  } catch (err) {
    flash("Failed to save: " + (err && err.message || err), true);
  }
});



let _protectionStatusCache = null;
let _protectionBlocksCache = [];

function fmtDuration(seconds) {
  if (seconds <= 0) return "expired";
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`;
  return `${Math.round(seconds / 3600)}h`;
}

function expiresInSeconds(iso) {
  if (!iso) return -1;
  const ms = new Date(iso).getTime() - Date.now();
  return Math.max(-1, Math.floor(ms / 1000));
}

async function loadProtectionDashboardTile() {
  const tile = document.getElementById("protection-tile");
  if (!tile) return;
  try {
    const resp = await api("/api/protection/status");
    _protectionStatusCache = resp;
    const blockedClass = resp.blocked_window > 0 ? "pt-warn" : "pt-ok";
    const protected_ratio = resp.asset_total
      ? `${resp.protected_assets}/${resp.asset_total}`
      : "—";
    tile.innerHTML = `
      <div class="protection-tile-inner" data-nav="section-protection" title="Open Protection">
        <div class="pt-head">
          <div>
            <div class="pt-eyebrow">Active Defense</div>
            <div class="pt-headline">In-process protection on this control plane</div>
          </div>
          <div class="pt-state ${resp.engine_enabled ? "pt-on" : "pt-off"}">
            ${resp.engine_enabled ? "Engine ON" : "Engine OFF"}
          </div>
        </div>
        <div class="pt-stats">
          <div class="pt-stat"><span class="pt-stat-val">${resp.active_blocks}</span><span class="pt-stat-key">active blocks</span></div>
          <div class="pt-stat ${blockedClass}"><span class="pt-stat-val">${resp.blocked_window}</span><span class="pt-stat-key">blocked / 24h</span></div>
          <div class="pt-stat"><span class="pt-stat-val">${resp.events_window}</span><span class="pt-stat-key">events / 24h</span></div>
          <div class="pt-stat"><span class="pt-stat-val">${protected_ratio}</span><span class="pt-stat-key">assets w/ protection</span></div>
        </div>
        <div class="pt-foot muted">
          Click for full Protection view, recommendations, and per-asset toggles.
        </div>
      </div>
    `;
    tile.style.display = "";
    const inner = tile.querySelector("[data-nav]");
    if (inner) inner.addEventListener("click", () => navigateTo("section-protection"));
    const badge = document.getElementById("protection-badge");
    if (badge) {
      if (resp.active_blocks > 0) {
        badge.textContent = String(resp.active_blocks);
        badge.style.display = "";
      } else {
        badge.style.display = "none";
      }
    }
  } catch {
    tile.style.display = "none";
  }
}

function renderProtectionMiniBar(items, key, label) {
  if (!items || items.length === 0) {
    return `<p class="muted">No data yet.</p>`;
  }
  const max = Math.max(...items.map((i) => i.count));
  return `<div class="protection-bars">${items.slice(0, 5).map((i) => {
    const pct = Math.round((i.count / max) * 100);
    return `<div class="protection-bar-row">
      <span class="protection-bar-label">${escapeHtml(String(i[key] || "—"))}</span>
      <span class="protection-bar"><span class="protection-bar-fill" style="width:${pct}%"></span></span>
      <span class="protection-bar-count">${i.count}</span>
    </div>`;
  }).join("")}</div>`;
}

function renderProtectionStatus(resp) {
  const el = document.getElementById("protection-status");
  if (!el) return;
  const protected_ratio = resp.asset_total
    ? `${resp.protected_assets}/${resp.asset_total}`
    : "0/0";
  el.innerHTML = `
    <div class="protection-summary">
      <div class="protection-summary-tile ${resp.engine_enabled ? "ps-on" : "ps-off"}">
        <span>Engine</span><strong>${resp.engine_enabled ? "Active" : "Disabled"}</strong>
      </div>
      <div class="protection-summary-tile"><span>Active blocks</span><strong>${resp.active_blocks}</strong></div>
      <div class="protection-summary-tile"><span>Events (24h)</span><strong>${resp.events_window}</strong></div>
      <div class="protection-summary-tile"><span>Blocked (24h)</span><strong>${resp.blocked_window}</strong></div>
      <div class="protection-summary-tile"><span>Assets w/ protection</span><strong>${protected_ratio}</strong></div>
    </div>
  `;
}

function renderProtectionEventsTable(events) {
  const el = document.getElementById("protection-events-table");
  if (!el) return;
  if (!events || events.length === 0) {
    el.innerHTML = `<p class="muted">No detection events yet — the engine is quietly listening.</p>`;
    return;
  }
  el.innerHTML = `
    <table class="data-table compact">
      <thead><tr><th>When</th><th>IP</th><th>Method</th><th>Path</th><th>Reason</th><th>Blocked</th></tr></thead>
      <tbody>${events.map((e) => `
        <tr>
          <td>${formatDate(e.created_at)}</td>
          <td><code>${escapeHtml(e.ip)}</code></td>
          <td>${escapeHtml(e.method || "")}</td>
          <td class="ev-path">${escapeHtml((e.path || "").slice(0, 80))}</td>
          <td>${escapeHtml(e.reason || "")}</td>
          <td>${e.blocked ? `<span class="badge badge-danger">blocked</span>` : `<span class="badge">flagged</span>`}</td>
        </tr>`).join("")}</tbody>
    </table>
  `;
}

function renderProtectionBlocksTable(blocks) {
  const el = document.getElementById("protection-blocks-table");
  if (!el) return;
  _protectionBlocksCache = blocks || [];
  const isAdmin = (state.currentUser && state.currentUser.role === "admin");
  if (!blocks || blocks.length === 0) {
    el.innerHTML = `<p class="muted">No active blocks. The blocklist is clean.</p>`;
    return;
  }
  el.innerHTML = `
    <table class="data-table compact">
      <thead><tr><th>IP</th><th>Reason</th><th>Source</th><th>Created</th><th>Expires in</th>${isAdmin ? "<th></th>" : ""}</tr></thead>
      <tbody>${blocks.map((b) => {
        const ttl = expiresInSeconds(b.expires_at);
        return `<tr>
          <td><code>${escapeHtml(b.ip)}</code></td>
          <td>${escapeHtml(b.reason || "")}</td>
          <td>${escapeHtml(b.source || "")}</td>
          <td>${formatDate(b.created_at)}</td>
          <td>${b.expires_at ? fmtDuration(ttl) : "permanent"}</td>
          ${isAdmin ? `<td><button type="button" class="btn-sm secondary" data-protection-unblock="${b.id}">Unblock</button></td>` : ""}
        </tr>`;
      }).join("")}</tbody>
    </table>
  `;
}

function renderProtectionRecommendations(recos) {
  const el = document.getElementById("protection-recommendations");
  if (!el) return;
  if (!recos || recos.length === 0) {
    el.innerHTML = `<p class="muted">No recommendations — no open findings map to a protection action right now.</p>`;
    return;
  }
  const prio_class = (p) => p === "high" ? "badge-danger" : (p === "medium" ? "badge-warn" : "");
  el.innerHTML = `<div class="reco-list">${recos.map((r) => `
    <article class="reco-item">
      <div class="reco-head">
        <strong>${escapeHtml(r.title)}</strong>
        <span class="badge ${prio_class(r.priority)}">${escapeHtml(r.priority)}</span>
      </div>
      <p class="reco-why">${escapeHtml(r.why)}</p>
      <p class="reco-action"><em>Action:</em> ${escapeHtml(r.action)}</p>
      <p class="muted">Linked to ${r.finding_ids.length} finding${r.finding_ids.length !== 1 ? "s" : ""}.</p>
    </article>`).join("")}</div>`;
}

async function loadProtectionSection() {
  try {
    const [statusResp, blocksResp, recosResp] = await Promise.all([
      api("/api/protection/status"),
      api("/api/protection/blocks"),
      api("/api/protection/recommendations"),
    ]);
    _protectionStatusCache = statusResp;
    renderProtectionStatus(statusResp);
    renderProtectionEventsTable(statusResp.recent_events || []);
    renderProtectionBlocksTable(blocksResp.blocks || []);
    renderProtectionRecommendations(recosResp.recommendations || []);
    document.getElementById("protection-top-ips").innerHTML =
      renderProtectionMiniBar(statusResp.top_ips || [], "ip", "IP");
    document.getElementById("protection-top-reasons").innerHTML =
      renderProtectionMiniBar(statusResp.top_reasons || [], "reason", "Reason");
  } catch (err) {
    const el = document.getElementById("protection-status");
    if (el) el.innerHTML = `<p class="muted">Could not load protection data: ${escapeHtml(String(err && err.message || err))}</p>`;
  }
}

document.addEventListener("click", async (ev) => {
  const unblockBtn = ev.target.closest("[data-protection-unblock]");
  if (unblockBtn) {
    const id = unblockBtn.getAttribute("data-protection-unblock");
    if (!confirm(`Unblock this IP?`)) return;
    try {
      await api(`/api/protection/blocks/${encodeURIComponent(id)}/unblock`, { method: "POST" });
      await loadProtectionSection();
      await loadProtectionDashboardTile();
    } catch (err) {
      alert("Failed to unblock: " + (err && err.message || err));
    }
    return;
  }
  if (ev.target && ev.target.id === "protection-refresh") {
    loadProtectionSection();
    loadProtectionDashboardTile();
  }
});

document.addEventListener("submit", async (ev) => {
  if (ev.target && ev.target.id === "protection-manual-form") {
    ev.preventDefault();
    const form = ev.target;
    const data = Object.fromEntries(new FormData(form).entries());
    try {
      await api("/api/protection/blocks", {
        method: "POST",
        body: JSON.stringify({
          ip: data.ip,
          reason: data.reason || "manual",
          ttl_seconds: parseInt(data.ttl_seconds || "3600", 10),
        }),
      });
      form.reset();
      await loadProtectionSection();
      await loadProtectionDashboardTile();
    } catch (err) {
      alert("Failed to create block: " + (err && err.message || err));
    }
  }
});

function renderScanDetail() {
  const detailEl = document.getElementById("scan-detail");
  const scan = state.scanDetail;
  if (!scan) {
    detailEl.innerHTML = `
      <div class="report-empty-state">
        <div class="report-cols">
          <div class="report-col">
            <h3>Technical report</h3>
            <ul>
              <li>Raw findings with evidence and URLs</li>
              <li>Tool outputs and artifacts</li>
              <li>Comparison diff — new / recurring / resolved</li>
              <li>Full audit event timeline</li>
            </ul>
            <p class="muted">Available for any completed scan.</p>
          </div>
          <div class="report-col">
            <h3>Client report</h3>
            <ul>
              <li>Executive summary (auto-generated)</li>
              <li>Business-framed severity labels</li>
              <li>Confidence score + before / after indicator</li>
              <li>Printable, shareable deliverable</li>
            </ul>
            <p class="muted">Activate with "Generate Client Report" after selecting a scan.</p>
          </div>
        </div>
        <p class="report-empty-cta">Select a completed scan from <strong>Findings &amp; Scans</strong> to load either view — or run your first scan to get started.</p>
      </div>
    `;
    return;
  }

  const internal = (html) => _reportCleanMode ? "" : html;
  const clientOnly = (html) => _reportCleanMode ? html : "";

  const report = scan.report || {};
  const summary = report.summary || scan.summary || {
    severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    confirmed_count: 0,
    informational_count: 0,
    tool_error_count: 0,
    duration_ms: null,
  };
  const metadata = report.metadata || {};
  const asset = metadata.asset || scan.asset || {};
  const verificationStatus = asset.verification_status || scan.asset_verification_status || "unverified";
  const scanPolicy = metadata.scan_policy || scan.scan_policy || getScanPolicy(scan.scanner, scan.mode || "quick");
  const findings = report.findings || [];
  const informationalResults = report.informational_results || [];
  const toolOutputs = report.tool_outputs || [];
  const toolErrors = report.tool_errors || [];
  const rawArtifacts = report.raw_artifacts || [];
  const coverageArtifact = toolOutputs.find((a) => a.artifact_type === "coverage") || null;
  const limitationsArtifact = toolOutputs.find((a) => a.artifact_type === "limitations") || null;
  const scanLogArtifact = toolOutputs.find((a) => a.artifact_type === "scan-log") || null;
  const rawDataArtifact = toolOutputs.find((a) => a.artifact_type === "raw-data") || null;
  const filteredToolOutputs = toolOutputs.filter(
    (a) => !["coverage", "limitations", "scan-log", "raw-data", "summary", "endpoint-inventory"].includes(a.artifact_type)
  );
  const remediation = report.remediation || { text: "No remediation guidance generated yet.", items: [] };
  const events = report.events || scan.events || [];

  const isInProgress = scan.status === "queued" || scan.status === "running";
  const comparison = scan.comparison || {};
  const comparisonStatus = comparison.status;

  const newCount = findings.filter((f) => f.observation_state === "new").length;
  const recurringCount = findings.filter((f) => f.observation_state === "recurring").length;

  const scanStatement = summary.security_summary_statement || "";
  let riskSummaryLine = "";
  if (scan.status === "completed" && !scanStatement) {
    const totalFindings = findings.length;
    if (totalFindings === 0) {
      riskSummaryLine = `<div class="security-summary-stmt sss-clear sss-scan"><span class="sss-icon">✓</span><span class="sss-text">This scan completed with no security findings.</span></div>`;
    } else {
      riskSummaryLine = `<div class="security-summary-stmt sss-medium sss-scan"><span class="sss-icon">●</span><span class="sss-text">${totalFindings} finding${totalFindings !== 1 ? "s" : ""} detected.</span></div>`;
    }
  } else if (scan.status === "completed" && scanStatement) {
    const sev = summary.severity_counts || {};
    const stmtLevel = (sev.critical || 0) > 0 ? "sss-critical"
      : (sev.high || 0) > 0 ? "sss-high"
      : (sev.medium || 0) > 0 ? "sss-medium"
      : "sss-clear";
    riskSummaryLine = `
      <div class="security-summary-stmt ${stmtLevel} sss-scan">
        <span class="sss-icon">${(sev.critical || 0) > 0 ? "⚠" : (sev.high || 0) > 0 ? "⚠" : (sev.medium || 0) > 0 ? "●" : "✓"}</span>
        <span class="sss-text">${escapeHtml(scanStatement)}</span>
      </div>
    `;
  } else if (scan.status === "partial_complete") {
    const errCount = scan.partial_error_count || 0;
    riskSummaryLine = `
      <div class="security-summary-stmt sss-medium sss-scan sss-partial">
        <span class="sss-icon">◐</span>
        <span class="sss-text">Partial coverage — results below reflect what was successfully collected. ${errCount} step${errCount === 1 ? "" : "s"} did not complete.</span>
      </div>
    `;
  } else if (scan.status === "failed") {
    riskSummaryLine = `<div class="risk-summary risk-failed">Scan did not complete — results may be incomplete.</div>`;
  }
  const partialBanner = scan.status === "partial_complete"
    ? `<div class="partial-coverage-banner">
        <strong>Partial coverage notice.</strong>
        <p>${escapeHtml(scan.error_summary || "One or more scanner steps did not complete. Findings shown below are accurate but coverage was reduced.")}</p>
        <button type="button" class="btn-sm primary" data-retry-scan-id="${scan.id}" data-retry-scanner="${escapeHtml(scan.scanner)}">Retry ${escapeHtml(scan.scanner)}</button>
      </div>`
    : "";
  const groupCoveragePlaceholder = scan.scan_group_id
    ? `<div class="coverage-note" data-coverage-group-id="${escapeHtml(scan.scan_group_id)}" data-coverage-current-scan="${scan.id}">
        <p class="muted" style="margin:0">Loading coverage note for parallel scan group…</p>
      </div>`
    : "";

  const secScore = computeSecurityScore(findings, summary, scan);
  const confidence = { score: secScore.overall.score, label: secScore.overall.label };
  const overallRisk = computeOverallRiskLevel(findings, summary);
  const reportStatus = getReportStatus(scan.id);
  const generatedDate = formatDate(metadata.completed_at || scan.completed_at || new Date().toISOString());
  const nextSteps = generateNextSteps(findings, summary, comparison, scan);

  const isQueued = scan.status === "queued";
  const isRunning = scan.status === "running";
  const progressBanner = isInProgress
    ? `<div class="scan-progress-banner scan-progress-banner--${scan.status}">
        <span class="scan-progress-pulse"></span>
        <div class="scan-progress-content">
          <strong>${isQueued ? "Accepted — waiting in queue" : "Scan is executing"}</strong>
          <p class="scan-progress-detail">
            ${isQueued
              ? "The scanner will start shortly. This view refreshes automatically every 3 seconds."
              : "The scanner is active. Any findings shown here may be incomplete until the scan finishes."
            }
          </p>
          <div class="scan-progress-times">
            ${scan.requested_at ? `<span>Requested ${timeAgo(scan.requested_at)}</span>` : ""}
            ${scan.started_at ? `<span>Started ${timeAgo(scan.started_at)}</span>` : isRunning ? "" : ""}
          </div>
        </div>
      </div>`
    : "";

  let comparisonSummaryHtml = "";
  if (scan.status === "completed" && comparisonStatus === "comparable") {
    const prev = comparison.previous_scan;
    const parts = [];
    if (comparison.new_count) parts.push(`<strong>${comparison.new_count} new</strong>`);
    if (comparison.recurring_count) parts.push(`${comparison.recurring_count} recurring`);
    if (comparison.resolved_count) parts.push(`<span class="comparison-resolved-text">${comparison.resolved_count} resolved</span>`);
    if (comparison.not_rechecked_count) parts.push(`${comparison.not_rechecked_count} not rechecked`);
    const prevRef = prev ? ` since <a href="javascript:void(0)" data-scan-detail-id="${prev.id}">scan #${prev.id}</a> (${formatDate(prev.completed_at)})` : "";
    comparisonSummaryHtml = parts.length
      ? `<div class="comparison-summary">${parts.join(", ")}${prevRef}</div>`
      : `<div class="comparison-summary">No changes detected${prevRef}</div>`;
  } else if (scan.status === "completed" && comparisonStatus === "baseline_required") {
    comparisonSummaryHtml = `<div class="comparison-summary comparison-summary-baseline">First scan for this asset / scanner / mode — all findings are treated as baseline. Run a second scan to unlock change tracking.</div>`;
  } else if (scan.status === "completed" && comparisonStatus === "legacy_scan") {
    comparisonSummaryHtml = `<div class="comparison-summary comparison-summary-baseline">The previous scan used an older format and cannot be directly compared. Comparison will be available after the next completed scan.</div>`;
  }

  const target = metadata.target || scan.asset_base_url || "";
  const assetType = asset.asset_type || scan.asset_type || "website";
  const environment = asset.environment || scan.asset_environment || "production";
  const verifiedAt = asset.verification_checked_at || scan.asset_verification_checked_at;
  const policyName = policyLabel(scanPolicy.name || policyNameForScan(scan.scanner, scan.mode || "quick"));
  const maxRuntime = scan.max_runtime_seconds || scanPolicy.max_runtime_seconds || "?";
  const operator = metadata.requester?.user_id || scan.user_id || "local-operator";
  const note = metadata.scan_reason || scan.scan_reason || "";
  const duration = formatDuration(summary.duration_ms);
  const hasToolErrors = toolErrors.length > 0;

  const failedBanner = scan.status === "failed"
    ? `<div class="scan-failed-banner">
        <strong>Scan failed.</strong>
        ${scan.error ? ` ${escapeHtml(scan.error)}` : ""}
        ${hasToolErrors ? ` <span class="muted">See Tool Errors section below for diagnostics.</span>` : ""}
      </div>`
    : "";

  const noFindingsEmpty = _reportCleanMode
    ? "No security issues were detected. This system passed all checks."
    : (scan.status === "failed"
      ? "Scan did not complete — confirmed findings may be missing. Review Tool Errors for diagnostics."
      : "No confirmed findings — this target passed all checks run by this scanner and mode.");

  const trustIndicators = [];
  if (scan.status === "completed") trustIndicators.push("Assessment completed");
  if (verificationStatus === "verified") trustIndicators.push("Asset ownership verified");
  if (comparisonStatus === "comparable") trustIndicators.push("Comparison baseline established");
  const trustHtml = trustIndicators.length
    ? `<div class="trust-indicators">${trustIndicators.map((t) => `<span class="trust-chip">&#10003; ${escapeHtml(t)}</span>`).join("")}</div>`
    : "";

  const execSummaryText = buildExecSummaryText(scan, findings, summary, comparison);
  const execSummaryHtml = `
    <div class="exec-summary">
      <div class="exec-summary-label">Executive Summary</div>
      <p class="exec-summary-text">${escapeHtml(execSummaryText)}</p>
    </div>
  `;

  const recommendedActions = buildRecommendedActions(scan, findings, summary, comparison);
  const recommendedActionsHtml = recommendedActions.length ? `
    <div class="recommended-actions">
      <div class="recommended-actions-label">Recommended Actions</div>
      <ol class="recommended-action-list">
        ${recommendedActions.map((a) => `<li class="recommended-action-item">${escapeHtml(a)}</li>`).join("")}
      </ol>
    </div>
  ` : "";

  const execRiskBlockHtml = renderExecutiveRiskBlock(scan, findings, summary, comparison, confidence, overallRisk);
  const secScoreBlockHtml = renderSecurityScoreBlock(secScore, scan);
  const changeTrackingHtml = renderChangeTrackingSection(scan, comparison);
  // Step 8 — Recommended Actions block (mirrors the PDF section). Above
  // change-tracking so the operator sees "what to do next" before "what
  // changed since last scan".
  // Part 4 — render the new "Fix these in order" card. When it produces
  // content (i.e. the scan has actionable findings), suppress the older
  // flat `top_actions` table so we don't show two stacked CTAs that say
  // the same thing.
  const fixFirstHtml = renderFixFirst(report);
  const topActionsHtml = fixFirstHtml ? "" : renderTopActions(report);

  detailEl.innerHTML = `
    ${internal(progressBanner)}
    ${internal(failedBanner)}

    ${execRiskBlockHtml}
    ${secScoreBlockHtml}
    ${fixFirstHtml}
    ${topActionsHtml}
    ${changeTrackingHtml}

    <div class="report-mode-toggle-row no-print" style="display:flex;gap:0.6rem;align-items:center;flex-wrap:wrap">
      <div class="audience-switcher" role="tablist" aria-label="Report audience">
        <button type="button" role="tab" data-audience="engineering"
          class="${_isEngineeringAudience() ? "is-active" : ""}"
          aria-selected="${_isEngineeringAudience() ? "true" : "false"}"
          title="Engineering Guidance — full technical detail">Engineering</button>
        <button type="button" role="tab" data-audience="management"
          class="${_isManagementAudience() ? "is-active" : ""}"
          aria-selected="${_isManagementAudience() ? "true" : "false"}"
          title="Management Overview — progress &amp; ownership">Management</button>
        <button type="button" role="tab" data-audience="executive"
          class="${_isExecutiveAudience() ? "is-active" : ""}"
          aria-selected="${_isExecutiveAudience() ? "true" : "false"}"
          title="Executive Summary — business framing">Executive</button>
      </div>
      ${_reportCleanMode ? `
        <span class="report-status-badge report-status-${reportStatus}">${escapeHtml(reportStatusLabel(reportStatus))}</span>
        <button type="button" id="share-report-btn" class="report-share-btn">&#128279; Share Report</button>
        <span class="report-mode-label">${_isExecutiveAudience() ? "Executive Summary &mdash; suitable for sharing" : "Management Overview &mdash; progress &amp; ownership"}</span>
      ` : `
        <span class="report-mode-label muted" style="font-size:0.78rem">Engineering Guidance &mdash; full technical detail</span>
      `}
    </div>
    ${renderAudienceCoverageNote(scan, _reportAudience)}
    ${_isManagementAudience() ? renderManagementOverviewBlock(scan, findings, summary, comparison) : ""}

    <article class="artifact report-header-card${_reportCleanMode ? " report-header-card-clean" : ""}">

      ${_reportCleanMode ? `
        <div class="rc-branding-bar">
          <div class="rc-branding-left">
            <input class="report-branding-input rc-company-input" id="rm-company" type="text" placeholder="Your company / firm name" value="${escapeHtml(_reportMeta.companyName || "")}" />
          </div>
          <span class="rc-branding-tag">CONFIDENTIAL</span>
        </div>

        <div class="rc-cover-hero">
          <div class="rc-cover-eyebrow">SECURITY ASSESSMENT REPORT</div>
          <input class="report-title-input rc-title-input" id="rm-title" type="text" placeholder="Report Title" value="${escapeHtml(_reportMeta.reportTitle || "Website Security Assessment")}" />
          <p class="rc-cover-asset">${escapeHtml(scan.asset_name)}</p>
          ${target ? `<p class="rc-cover-target"><a href="${escapeHtml(target)}" target="_blank" rel="noreferrer">${escapeHtml(target)}</a></p>` : ""}
        </div>

        <div class="rc-cover-risk-row">
          <div class="rc-risk-pill rc-risk-pill-${overallRisk.colorClass}">${overallRisk.level}&nbsp;Risk</div>
          <div class="rc-score-block">
            <span class="rc-score-num">${secScore.overall.score}</span>
            <span class="rc-score-label">/ 100&nbsp;·&nbsp;${secScore.overall.label}</span>
          </div>
        </div>

        <div class="rc-prepared-row">
          <span class="rc-prepared-label">Prepared for</span>
          <input class="report-client-input rc-client-input" id="rm-client" type="text" placeholder="Client / organization name" value="${escapeHtml(_reportMeta.clientName || "")}" />
        </div>

        <div class="rc-cover-meta-strip">
          <span>Assessment #${scan.id}</span>
          <span class="rc-sep">·</span>
          <span>${generatedDate}</span>
          <span class="rc-sep">·</span>
          <span>${escapeHtml(assetType)} · ${escapeHtml(environment)}</span>
          <span class="rc-sep">·</span>
          <span>${escapeHtml(verificationStatusLabel(verificationStatus))}</span>
          ${comparisonStatus === "comparable" && comparison.previous_scan ? `<span class="rc-sep">·</span><span>Compared to scan #${comparison.previous_scan.id}</span>` : ""}
        </div>

        ${trustHtml}

        <div class="rc-divider"></div>

        ${execSummaryHtml}
        ${recommendedActionsHtml}

        <div class="report-meta-grid rc-meta-grid">
          <div class="report-meta-cell"><span class="report-meta-label">Assessment date</span><span>${formatDate(metadata.completed_at || scan.completed_at)}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Asset type</span><span>${escapeHtml(assetType)} · ${escapeHtml(environment)}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Scope</span><span>${escapeHtml(scopeSummary(asset))}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Ownership verification</span><span>${escapeHtml(verificationStatusLabel(verificationStatus))}</span></div>
        </div>

        ${renderRiskBreakdownChart(summary)}

        ${note ? `<p class="report-assessment-note"><strong>Context:</strong> ${escapeHtml(note)}</p>` : ""}
      ` : `
        <div class="report-header-top">
          <div>
            <div class="report-header-eyebrow">Security Assessment #${scan.id}</div>
            <h3 class="report-header-title">${escapeHtml(scan.asset_name)}</h3>
            ${target ? `<p class="report-header-target"><a href="${escapeHtml(target)}" target="_blank" rel="noreferrer">${escapeHtml(target)}</a></p>` : ""}
            ${riskSummaryLine}
            ${trustHtml}
          </div>
          <div class="report-header-badges">
            <span class="badge badge-${scan.status}">${escapeHtml(scan.status === "partial_complete" ? "partial" : scan.status)}</span>
            ${verificationBadge(verificationStatus)}
          </div>
        </div>
        ${partialBanner}
        ${groupCoveragePlaceholder}
        ${renderAssessmentCoverageNote(assessmentTrustState(scan.assessment_access), {mode: "client"})}

        ${comparisonSummaryHtml}
        ${renderPriorityBlock(findings, summary, comparisonStatus)}
        ${renderSeveritySummary(summary)}

        <div class="report-meta-grid">
          <div class="report-meta-cell"><span class="report-meta-label">Scanner</span><span>${escapeHtml(scan.scanner)} · ${escapeHtml(modeLabel(scan.mode || "quick", scan.scanner))}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Policy</span><span>${escapeHtml(policyName)} · cap ${maxRuntime}s</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Asset type</span><span>${escapeHtml(assetType)} · ${escapeHtml(environment)}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Scope</span><span>${escapeHtml(scopeSummary(asset))}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Requested</span><span>${formatDate(metadata.requested_at || scan.requested_at)}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Started</span><span>${formatDate(metadata.started_at || scan.started_at)}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Completed</span><span>${formatDate(metadata.completed_at || scan.completed_at)}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Duration</span><span>${escapeHtml(duration)}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Ownership verified</span><span>${escapeHtml(verificationStatusLabel(verificationStatus))}${verifiedAt ? ` · ${formatDate(verifiedAt)}` : ""}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Operator</span><span>${escapeHtml(operator)}</span></div>
          <div class="report-meta-cell"><span class="report-meta-label">Assessment Access</span><span>${renderAssessmentAccessBadge(assessmentTrustState(scan.assessment_access)) || "—"}</span></div>
        </div>

        ${renderAssessmentCoverageNote(assessmentTrustState(scan.assessment_access), {mode: "technical"})}

        ${note ? `<p class="report-assessment-note"><strong>Assessment note:</strong> ${escapeHtml(note)}</p>` : ""}
      `}

      <div class="export-panel no-print">
        <div class="export-panel-title">${_reportCleanMode ? "Export this report" : "Export this assessment"}</div>
        <div class="export-panel-actions">
          ${_reportCleanMode ? `
            <button type="button" class="export-btn" id="copy-summary-btn">
              <span class="export-btn-label">Copy Executive Summary</span>
              <span class="export-btn-desc">Copy the summary text to your clipboard</span>
            </button>
            <a class="button-link export-btn secondary" href="/api/scans/${scan.id}/report.pdf" target="_blank" rel="noreferrer" id="download-pdf-btn">
              <span class="export-btn-label">Download PDF Report</span>
              <span class="export-btn-desc">Professional client-ready PDF with cover page, score, and findings</span>
            </a>
          ` : `
            <a class="button-link export-btn" href="/api/scans/${scan.id}/export.json" target="_blank" rel="noreferrer">
              <span class="export-btn-label">Machine-readable JSON</span>
              <span class="export-btn-desc">Full scan payload including findings, metadata, and comparison data</span>
            </a>
            <a class="button-link secondary export-btn" href="/api/scans/${scan.id}/report.txt" target="_blank" rel="noreferrer">
              <span class="export-btn-label">Remediation report (.txt)</span>
              <span class="export-btn-desc">Human-readable prioritised guidance for remediation teams</span>
            </a>
            <a class="button-link secondary export-btn" href="/api/scans/${scan.id}/report.pdf" target="_blank" rel="noreferrer">
              <span class="export-btn-label">Download PDF Report</span>
              <span class="export-btn-desc">Professional client-ready PDF with cover page, score, and findings</span>
            </a>
          `}
        </div>
      </div>
    </article>

    ${internal(renderCoverageBlock(coverageArtifact))}

    ${renderAttackSurfaceSection(scan)}

    ${renderIdentityRiskSection(scan)}

    ${internal(`
      <article class="artifact">
        <div class="finding-head">
          <div><h3>Target Scan History</h3><p class="muted">All scans for this asset</p></div>
          <span class="badge badge-info">${(scan.timeline || []).length}</span>
        </div>
        ${renderTimeline(scan.timeline || [], scan.id)}
      </article>
    `)}

    ${internal(`
      <article class="artifact">
        <div class="finding-head">
          <div><h3>Comparison Diff</h3><p class="muted">New, recurring, and resolved findings vs the previous scan</p></div>
        </div>
        ${renderComparison(scan)}
      </article>
    `)}

    ${clientOnly(renderKeyFindings(findings))}

    ${(() => {
      const passiveFindings = findings.filter(f => f.scanner !== "nuclei" && f.scanner !== "zap" && f.scanner !== "zap-import");
      const activeFindings = findings.filter(f => f.scanner === "nuclei" || f.scanner === "zap" || f.scanner === "zap-import");
      if (activeFindings.length > 0 && passiveFindings.length > 0) {
        return `
          <section class="stack${_reportCleanMode ? " rc-findings-section" : ""}">
            <h3>Passive Scan Results <span class="badge badge-scan-passive">Passive</span></h3>
            ${renderFindingsByGroup(passiveFindings, "No passive findings.")}
          </section>
          <section class="stack${_reportCleanMode ? " rc-findings-section" : ""}">
            <h3>Active Scan Results <span class="badge badge-scan-active">Active</span></h3>
            ${renderFindingsByGroup(activeFindings, "No active findings.")}
          </section>
        `;
      }
      return `
        <section class="stack${_reportCleanMode ? " rc-findings-section" : ""}">
          <h3>${_reportCleanMode ? "All Security Findings" : "Confirmed Findings"}</h3>
          ${renderFindingsByGroup(findings, noFindingsEmpty)}
        </section>
      `;
    })()}

    ${internal(`
      <section class="stack">
        <h3>Informational Output</h3>
        ${renderFindingCards(informationalResults, "No informational results were recorded for this scan.")}
      </section>
    `)}

    ${internal(renderLimitationsSection(limitationsArtifact))}
    ${internal(renderRawDataToggle(rawDataArtifact, scanLogArtifact))}

    ${internal((toolErrors.length > 0 || filteredToolOutputs.length > 0) ? `
      <section class="stack">
        <h3>Tool Diagnostics</h3>
        ${toolErrors.length > 0 ? `<div class="section-subheading">Tool Errors <span class="badge badge-failed">${toolErrors.length}</span></div>${renderToolErrors(toolErrors)}` : ""}
        ${filteredToolOutputs.length > 0 ? `<div class="section-subheading">Tool Output</div>${renderArtifacts(filteredToolOutputs, "")}` : ""}
      </section>
    ` : "")}

    ${internal(rawArtifacts.length > 0 ? `
      <section class="stack">
        <h3>Raw Artifacts</h3>
        ${renderArtifacts(rawArtifacts, "No raw artifacts stored.")}
      </section>
    ` : "")}

    ${internal(`
      <section class="stack">
        <h3>Remediation Report</h3>
        <article class="artifact">
          <pre class="artifact-body">${escapeHtml(remediation.text || "No remediation guidance generated.")}</pre>
        </article>
      </section>
    `)}

    ${internal(`
      <section class="stack">
        <h3>Audit Trail</h3>
        ${renderArtifacts(
          events.map((event) => ({
            label: event.event_type,
            scanner: "audit",
            artifact_type: "audit-event",
            content_type: "text/plain",
            body: event.message,
            metadata: event.metadata || {},
          })),
          "No audit events were recorded for this scan."
        )}
      </section>
    `)}

    ${clientOnly(`
      <section class="stack next-steps-section">
        <h3>Next Steps</h3>
        <article class="artifact next-steps-card">
          <ul class="next-steps-list">
            ${nextSteps.map((s) => `<li class="next-steps-item">${escapeHtml(s)}</li>`).join("")}
          </ul>
        </article>
      </section>
    `)}
  `;

  document.querySelectorAll(".audience-switcher [data-audience]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.getAttribute("data-audience");
      if (!next || next === _reportAudience) return;
      _setReportAudience(next);
      renderScanDetail();
    });
  });

  document.getElementById("share-report-btn")?.addEventListener("click", () => {
    openShareModal(scan.id);
  });

  document.getElementById("copy-summary-btn")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(execSummaryText);
      flash("Executive summary copied to clipboard.");
    } catch (_) {
      flash("Could not copy — select the text and copy manually.", true);
    }
  });

  let _brandingSaveTimer = null;
  const saveBrandingToServer = () => {
    clearTimeout(_brandingSaveTimer);
    _brandingSaveTimer = setTimeout(async () => {
      const scanId = state.scanDetail?.id;
      if (!scanId) return;
      try {
        await api(`/api/scans/${scanId}/branding`, {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            company_name: _reportMeta.companyName || "",
            report_title: _reportMeta.reportTitle || "",
            client_name: _reportMeta.clientName || "",
          }),
        });
        window.__brandingSaveErrorShown = false;
      } catch (err) {
        console.warn("Could not save report branding:", err);
        if (!window.__brandingSaveErrorShown) {
          window.__brandingSaveErrorShown = true;
          flash("Could not save report branding — your changes will be retried on the next edit.", true);
        }
      }
    }, 800);
  };
  const bindMetaInput = (id, key) => {
    document.getElementById(id)?.addEventListener("input", (e) => {
      _reportMeta[key] = e.target.value;
      saveReportMeta();
      saveBrandingToServer();
    });
  };
  bindMetaInput("rm-company", "companyName");
  bindMetaInput("rm-title", "reportTitle");
  bindMetaInput("rm-client", "clientName");

  bindScanDetailClicks(detailEl);
  bindCollapseToggles(detailEl);
  loadCoverageNoteForDetail(detailEl);
}

const SCANNER_LABEL = {
  "builtin-passive": "Passive checks",
  "nuclei": "Nuclei active scanner",
  "testssl": "TLS/SSL scanner",
  "zap-report": "ZAP report import",
};

function scannerLabel(id) {
  return SCANNER_LABEL[id] || id || "scanner";
}

function coverageOutcomeLabel(status) {
  switch (status) {
    case "completed": return { label: "Completed", className: "cov-ok" };
    case "partial_complete": return { label: "Partial", className: "cov-partial" };
    case "skipped": return { label: "Skipped", className: "cov-skipped" };
    case "failed": return { label: "Failed", className: "cov-failed" };
    case "running": return { label: "Running", className: "cov-running" };
    case "queued": return { label: "Queued", className: "cov-queued" };
    default: return { label: status || "unknown", className: "cov-unknown" };
  }
}

function coverageNoteHtml(group) {
  const outcomes = group.scanner_outcomes || [];
  const aggregate = group.aggregate_state || "completed";
  const aggregateMap = {
    "completed": { tone: "ok", title: "All scanners completed.", desc: "All scanners in this parallel run finished without issues." },
    "completed_with_skips": { tone: "warn", title: "Completed with one or more skipped scanners.", desc: "Findings shown reflect only the scanners that were able to run. Skipped scanners had unmet prerequisites." },
    "completed_with_partial_artifacts": { tone: "warn", title: "Completed with partial coverage in one or more scanners.", desc: "Findings shown are accurate, but at least one scanner produced partial output (e.g. a batch timed out and was salvaged)." },
    "partial_complete": { tone: "warn", title: "Partial coverage — at least one scanner did not complete.", desc: "Some scanners failed entirely while others succeeded. The findings below reflect what was successfully collected." },
    "failed": { tone: "fail", title: "All scanners failed.", desc: "No scanner in this run produced usable output. Re-run after addressing the underlying issue." },
    "running": { tone: "info", title: "Parallel run still in progress.", desc: "Coverage will be finalized once all scanners complete." },
  };
  const meta = aggregateMap[aggregate] || aggregateMap["completed"];
  const rows = outcomes.map((o) => {
    const outcome = coverageOutcomeLabel(o.status);
    const detail = (o.error_summary || o.error || "").trim();
    return `
      <li class="cov-row cov-row-${outcome.className}">
        <span class="cov-scanner">${escapeHtml(scannerLabel(o.scanner))}</span>
        <span class="cov-outcome ${outcome.className}">${outcome.label}</span>
        ${detail ? `<span class="cov-detail">${escapeHtml(detail)}</span>` : ""}
      </li>
    `;
  }).join("");
  const showRetry = ["partial_complete", "completed_with_skips", "completed_with_partial_artifacts", "failed"].includes(aggregate);
  return `
    <div class="coverage-note coverage-tone-${meta.tone}">
      <div class="coverage-note-head">
        <strong>Coverage note</strong>
        <span class="coverage-aggregate">${escapeHtml(meta.title)}</span>
      </div>
      <p class="coverage-desc">${escapeHtml(meta.desc)}</p>
      <ul class="coverage-list">${rows || `<li class="muted">No member scanners recorded.</li>`}</ul>
      ${showRetry ? `<button type="button" class="btn-sm primary" data-retry-group-id="${escapeHtml(group.scan_group_id)}">Retry affected scanners</button>` : ""}
    </div>
  `;
}

async function loadCoverageNoteForDetail(root) {
  const placeholder = root.querySelector("[data-coverage-group-id]");
  if (!placeholder) return;
  const groupId = placeholder.dataset.coverageGroupId;
  if (!groupId) return;
  try {
    const group = await api(`/api/scan-groups/${encodeURIComponent(groupId)}`);
    if (!group || (group.members || []).length <= 1) {
      // A "group of one" isn't a parallel run — hide the placeholder.
      placeholder.remove();
      return;
    }
    placeholder.outerHTML = coverageNoteHtml(group);
    // Re-bind in case retry-group button was inserted.
    bindScanDetailClicks(root);
  } catch (err) {
    placeholder.innerHTML = `<p class="muted">Could not load coverage note (${escapeHtml(err.message || String(err))}).</p>`;
  }
}

function bindCollapseToggles(root) {
  root.querySelectorAll("[data-collapse-toggle]").forEach((header) => {
    header.addEventListener("click", () => {
      const targetId = header.dataset.collapseToggle;
      const body = document.getElementById(targetId);
      if (!body) return;
      body.classList.toggle("is-collapsed");
      const arrow = header.querySelector(".collapse-arrow");
      if (arrow) {
        arrow.innerHTML = body.classList.contains("is-collapsed") ? "&#9654;" : "&#9660;";
      }
    });
  });
}

let _scanPollTimer = null;
let _scanPollId = null;
let _scanPollEpoch = 0;        // monotonically increases; identifies "the live session"
let _scanPollErrorShown = false;

function stopScanPoll() {
  if (_scanPollTimer) {
    clearTimeout(_scanPollTimer);
    _scanPollTimer = null;
  }
  _scanPollId = null;
  _scanPollErrorShown = false;
  // Bump epoch so any in-flight stale tick will see ownership has moved on
  // and will short-circuit without touching shared state.
  _scanPollEpoch += 1;
}

// Single-flight poller with session-epoch isolation:
// - Only one in-flight request per session (setTimeout chain, not setInterval).
// - Each tick captures the epoch it was scheduled under. If the epoch has
//   changed (because the user navigated to another scan, or the poller was
//   stopped), the stale tick returns immediately without touching shared
//   state — it must NOT call stopScanPoll() or it would clobber the new
//   session's timer.
function startScanPoll(scanId) {
  stopScanPoll();
  _scanPollEpoch += 1;
  const myEpoch = _scanPollEpoch;
  _scanPollId = scanId;
  _scanPollErrorShown = false;

  const isOwner = () => _scanPollEpoch === myEpoch && _scanPollId === scanId && state.selectedScanId === scanId;

  const tick = async () => {
    if (!isOwner()) return; // stale tick fired before we cleared the timer
    let stopped = false;
    try {
      const scan = await api(`/api/scans/${scanId}`);
      if (!isOwner()) return; // navigated away while request was in flight
      _scanPollErrorShown = false;
      state.scanDetail = scan;
      state.scans = state.scans.map((s) =>
        s.id === scanId
          ? { ...s, status: scan.status, finding_count: scan.finding_count, started_at: scan.started_at, completed_at: scan.completed_at, error: scan.error }
          : s
      );
      renderScanDetail();
      renderScans();
      renderLiveQueue();
      const TERMINAL = ["completed", "failed", "partial_complete", "skipped", "cancelled"];
      if (TERMINAL.includes(scan.status)) {
        stopScanPoll();
        stopped = true;
        const statusLabel = scan.status === "partial_complete" ? "completed with partial coverage"
          : scan.status === "completed" ? "completed"
          : scan.status === "skipped" ? "skipped"
          : scan.status === "cancelled" ? "cancelled"
          : "failed";
        const findingNote = scan.finding_count ? `${scan.finding_count} finding(s) found.` : "No new findings.";
        const showFindings = scan.status === "completed" || scan.status === "partial_complete";
        flash(`Scan #${scanId} ${statusLabel}. ${showFindings ? findingNote : ""}`.trim());
        await loadData();
      }
    } catch (err) {
      if (!isOwner()) return; // ownership changed during the await; ignore
      if (err && err.status === 404) {
        stopScanPoll();
        stopped = true;
      } else if (!_scanPollErrorShown) {
        _scanPollErrorShown = true;
        const msg = (err && err.message) ? err.message : "unknown error";
        flash(`Lost connection while watching scan #${scanId}: ${msg}`, true);
      }
    }
    if (stopped) return;
    if (!isOwner()) return;
    const delay = _scanPollErrorShown ? 8000 : 3000;
    _scanPollTimer = setTimeout(tick, delay);
  };
  _scanPollTimer = setTimeout(tick, 3000);
}

async function loadScanDetail(scanId) {
  stopScanPoll();
  try {
    const detail = await api(`/api/scans/${scanId}`);
    if (!detail || typeof detail !== "object") {
      throw new Error(`Scan #${scanId} returned no data.`);
    }
    state.scanDetail = detail;
    state.selectedScanId = scanId;
    const branding = detail.branding;
    if (branding && typeof branding === "object") {
      _reportMeta.companyName = branding.company_name ?? "";
      _reportMeta.reportTitle = branding.report_title ?? "";
      _reportMeta.clientName = branding.client_name ?? "";
      saveReportMeta();
    }
    renderScanDetail();
    renderNavDots();
    // Poll every non-terminal status the backend can produce.
    const NON_TERMINAL = ["queued", "requested", "running", "cancelling"];
    if (NON_TERMINAL.includes(detail.status)) {
      startScanPoll(scanId);
    }
  } catch (error) {
    state.scanDetail = null;
    renderScanDetail();
    if (error && error.status === 404) {
      flash(`Scan #${scanId} no longer exists.`, true);
    } else {
      flash(error && error.message ? error.message : "Could not load scan.", true);
    }
  }
}

async function loadAssetDetail(assetId) {
  if (!assetId) {
    state.assetDetail = null;
    renderAssetDetail();
    return;
  }

  try {
    state.assetDetail = await api(`/api/assets/${assetId}`);
    state.selectedAssetId = assetId;
    syncSelectedAssetControls();
    renderAssetDetail();
  } catch (error) {
    state.assetDetail = null;
    renderAssetDetail();
    flash(error.message, true);
  }
}

async function loadData() {
  if (state.loading) return;
  state.loading = true;
  try {
    // Use allSettled so one failing endpoint (e.g. auth-profiles 500) does
    // not blank the entire dashboard. Each section falls back to its last
    // known good state, and we surface a concise notice of what failed.
    const requests = [
      ["config",        "/api/config"],
      ["dashboard",     "/api/dashboard"],
      ["assets",        "/api/assets"],
      ["findings",      buildFindingsPath()],
      ["scans",         "/api/scans"],
      ["scanners",      "/api/scanners"],
      ["test-target",   "/api/test-target"],
      ["auth-profiles", "/api/auth-profiles"],
    ];
    const results = await Promise.allSettled(requests.map(([, path]) => api(path)));
    const get = (i) => results[i].status === "fulfilled" ? results[i].value : null;

    const failed = results
      .map((r, i) => r.status === "rejected" ? requests[i][0] : null)
      .filter(Boolean);

    const configPayload      = get(0);
    const summary            = get(1);
    const assetsPayload      = get(2);
    const findingsPayload    = get(3);
    const scansPayload       = get(4);
    const scannersPayload    = get(5);
    const testTargetPayload  = get(6);
    const authProfilesPayload = get(7);

    if (configPayload) state.config = configPayload;
    if (summary) state.summary = summary;
    if (assetsPayload && Array.isArray(assetsPayload.assets)) state.assets = assetsPayload.assets;
    if (findingsPayload && Array.isArray(findingsPayload.findings)) state.findings = findingsPayload.findings;
    if (scansPayload && Array.isArray(scansPayload.scans)) state.scans = scansPayload.scans;
    if (scannersPayload && Array.isArray(scannersPayload.scanners)) state.scanners = scannersPayload.scanners;
    if (testTargetPayload) state.testTarget = testTargetPayload;
    if (authProfilesPayload) {
      state.authProfiles = Array.isArray(authProfilesPayload.auth_profiles)
        ? authProfilesPayload.auth_profiles
        : [];
    }

    // Belt and braces: state.* fields must always be arrays, even if every
    // request failed and nothing was previously loaded.
    state.assets   = Array.isArray(state.assets)   ? state.assets   : [];
    state.findings = Array.isArray(state.findings) ? state.findings : [];
    state.scans    = Array.isArray(state.scans)    ? state.scans    : [];
    state.scanners = Array.isArray(state.scanners) ? state.scanners : [];

    if (failed.length) {
      flash(`Some data could not be refreshed: ${failed.join(", ")}.`, true);
    }

    if (!state.selectedAssetId || !state.assets.some((asset) => Number(asset.id) === Number(state.selectedAssetId))) {
      state.selectedAssetId = state.assets[0]?.id || null;
    }

    renderDashboard(summary);
    bindFilterBars();
    refreshAssetSelects();
    refreshScannerSelect();
    renderScannerCatalog();
    renderTestTarget();
    renderAssets();
    renderFindings();
    renderScans();
    renderAuthProfiles();

    if (state.selectedAssetId) {
      await loadAssetDetail(state.selectedAssetId);
    } else {
      state.assetDetail = null;
      renderAssetDetail();
    }

    const desiredScanId = state.selectedScanId || state.scans[0]?.id || null;
    if (desiredScanId) {
      await loadScanDetail(desiredScanId);
    } else {
      state.scanDetail = null;
      renderScanDetail();
    }
  } finally {
    state.loading = false;
  }
}

function authProfileTypeLabel(profileType) {
  const labels = {
    bearer_token: "Bearer Token",
    cookie_session: "Cookie Session",
    custom_headers: "Custom Headers",
    login_profile: "Login Profile",
  };
  return labels[profileType] || profileType;
}

function authStorageBadge(storage) {
  if (!storage) return "";
  if (!storage.ready && storage.needs_migration) return `<span class="badge badge-warning">needs migration</span>`;
  if (!storage.ready) return `<span class="badge badge-failed">not ready</span>`;
  if (storage.encrypted_at_rest) return `<span class="badge badge-completed">encrypted</span>`;
  return `<span class="badge badge-info">plain</span>`;
}

function renderAuthProfileCard(profile) {
  const summary = profile.summary || {};
  let summaryText = "";
  if (profile.profile_type === "bearer_token") {
    summaryText = `${escapeHtml(summary.scheme || "Bearer")} / header: ${escapeHtml(summary.header_name || "Authorization")} / secret: ${summary.has_secret ? "present" : "missing"}`;
  } else if (profile.profile_type === "cookie_session") {
    summaryText = `Cookies: ${escapeHtml((summary.cookie_names || []).join(", ") || "none")} / secret: ${summary.has_secret ? "present" : "missing"}`;
  } else if (profile.profile_type === "custom_headers") {
    summaryText = `Headers: ${escapeHtml((summary.header_names || []).join(", ") || "none")} / secret: ${summary.has_secret ? "present" : "missing"}`;
  } else {
    summaryText = `Login URL: ${escapeHtml(summary.login_url || "not set")}`;
  }
  return `
    <article class="artifact auth-profile-card" data-auth-profile-id="${profile.id}">
      <div class="finding-head">
        <div>
          <h3>${escapeHtml(profile.name)}</h3>
          <p class="muted">${escapeHtml(authProfileTypeLabel(profile.profile_type))} · ${escapeHtml(summaryText)}</p>
        </div>
        <div class="badge-stack">
          ${authStorageBadge(profile.storage)}
          <span class="badge badge-info">#${profile.id}</span>
        </div>
      </div>
      <p class="muted">Created: ${formatDate(profile.created_at)}</p>
    </article>
  `;
}

function renderAuthProfiles() {
  const container = document.getElementById("auth-profiles-list");
  if (!container) return;
  if (!state.authProfiles.length) {
    container.innerHTML = `
      <div class="empty-state">
        <span class="empty-state-icon">&#128273;</span>
        <p>No auth profiles yet. Attach one to scan surfaces that require login.</p>
        <div class="auth-empty-guide">
          <p class="aeg-label">Useful for:</p>
          <ul>
            <li>Admin panels and internal dashboards</li>
            <li>API surfaces behind bearer tokens or cookies</li>
            <li>Authenticated user paths requiring session state</li>
          </ul>
          <p class="muted aeg-note">Secrets are stored server-side and masked in the UI. Auth profiles can only be attached to verified assets.</p>
        </div>
      </div>
    `;
    return;
  }
  container.innerHTML = state.authProfiles.map(renderAuthProfileCard).join("");
}

function renderAssetAuthProfileSection(asset) {
  const attached = state.authProfiles.find((p) => p.id === asset.auth_profile_id);
  const isVerified = asset.verification_status === "verified";
  const options = state.authProfiles.map((p) => `<option value="${p.id}" ${p.id === asset.auth_profile_id ? "selected" : ""}>${escapeHtml(p.name)} (${escapeHtml(authProfileTypeLabel(p.profile_type))})</option>`).join("");

  return `
    ${attached ? `
      <p><strong>Attached:</strong> ${escapeHtml(attached.name)} · ${escapeHtml(authProfileTypeLabel(attached.profile_type))}</p>
      <p class="muted">${authStorageBadge(attached.storage)} ${escapeHtml(Object.values(attached.summary || {}).map(String).join(" · "))}</p>
    ` : `<p class="muted">No auth profile attached.</p>`}
    ${!isVerified ? `
      <p class="muted">Auth profile attachment requires a verified asset. Complete ownership verification first.</p>
    ` : state.authProfiles.length ? `
      <div class="button-row">
        <select id="attach-auth-profile-select-${asset.id}">
          <option value="">Select auth profile…</option>
          ${options}
        </select>
        <button type="button" data-attach-auth-profile="${asset.id}">Attach Profile</button>
        ${attached ? `<button type="button" class="secondary" data-detach-auth-profile="${asset.id}">Detach</button>` : ""}
      </div>
    ` : `<p class="muted">Create an auth profile in the Auth Profiles section first.</p>`}
  `;
}

function buildFindingsPath() {
  const params = new URLSearchParams();
  const assetId = document.getElementById("filter-asset")?.value;
  const severity = document.getElementById("filter-severity")?.value;
  const query = document.getElementById("filter-query")?.value.trim();
  const remStatus = document.getElementById("filter-rem-status")?.value;
  if (assetId) params.set("asset_id", assetId);
  if (severity) params.set("severity", severity);
  if (query) params.set("q", query);
  if (remStatus) params.set("remediation_status", remStatus);
  const suffix = params.toString();
  return suffix ? `/api/findings?${suffix}` : "/api/findings";
}

function applyClientSideFilters(findings) {
  let filtered = findings;
  const unassignedCheck = document.getElementById("filter-unassigned");
  if (unassignedCheck?.checked) {
    filtered = filtered.filter((f) => !(f.assignee_name || f.assignee));
  }
  const staleCheck = document.getElementById("filter-stale");
  if (staleCheck?.checked) {
    filtered = filtered.filter((f) => f.is_stale);
  }
  return filtered;
}

assetForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const formData = new FormData(assetForm);
  const payload = {
    name: formData.get("name"),
    root_hostname: formData.get("root_hostname"),
    allow_subdomains: formData.get("allow_subdomains") === "on",
    asset_type: formData.get("asset_type"),
    environment: formData.get("environment"),
    authorized: formData.get("authorized") === "on",
  };

  try {
    const result = await api("/api/assets", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    assetForm.reset();
    state.selectedAssetId = result.asset.id;
    flash("Asset created — verify ownership next. Complete a DNS TXT or file check in the Asset Detail panel to unlock quick and full scans.");
    await loadData();
    navigateTo("section-assets");
  } catch (error) {
    flash(error.message, true);
  }
});

scanForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const assetId = document.getElementById("scan-asset-id").value;
  const scannerId = document.getElementById("scan-scanner").value;
  const mode = document.getElementById("scan-mode").value;
  const scanReason = getCurrentScanReason();
  if (!assetId || !scannerId) {
    flash("Choose an asset and scanner.", true);
    return;
  }

  const submitButton = scanForm.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  try {
    const scan = await api("/api/scans", {
      method: "POST",
      body: JSON.stringify({
        asset_id: Number(assetId),
        scanner: scannerId,
        mode,
        scan_reason: scanReason || "Requested from the SiteWatch interface.",
      }),
    });
    state.selectedAssetId = Number(assetId);
    state.selectedScanId = scan.id;
    const scannerName = getScanner(scannerId)?.name || scannerId;
    flash(`Scan #${scan.id} queued — ${escapeHtml(scannerName)} ${modeLabel(mode, scannerId)} on ${escapeHtml(getAssetById(assetId)?.name || "asset")}.`);
    await loadData();
    navigateTo("section-findings");
    startScanPoll(scan.id);
  } catch (error) {
    const retry = async () => {
      const scan = await api("/api/scans", {
        method: "POST",
        body: JSON.stringify({
          asset_id: Number(assetId),
          scanner: scannerId,
          mode,
          scan_reason: scanReason || "Requested from the SiteWatch interface.",
          acknowledge_waf_block: true,
        }),
      });
      state.selectedAssetId = Number(assetId);
      state.selectedScanId = scan.id;
      const scannerName = getScanner(scannerId)?.name || scannerId;
      flash(`Scan #${scan.id} queued — ${escapeHtml(scannerName)} ${modeLabel(mode, scannerId)} on ${escapeHtml(getAssetById(assetId)?.name || "asset")}.`);
      await loadData();
      navigateTo("section-findings");
      startScanPoll(scan.id);
    };
    if (!handleScanSubmitError(error, retry)) flash(error.message, true);
  } finally {
    updateScannerNote();
  }
});

filterForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const findingsPayload = await api(buildFindingsPath());
    state.findings = findingsPayload.findings;
    renderFindings();
  } catch (error) {
    flash(error.message, true);
  }
});

document.getElementById("scan-scanner").addEventListener("change", () => {
  syncModeSelect();
  updateScannerNote();
  renderTestTarget();
});

document.getElementById("scan-mode").addEventListener("change", () => {
  updateScannerNote();
  renderTestTarget();
});

document.getElementById("scan-asset-id").addEventListener("change", async () => {
  state.selectedAssetId = Number(document.getElementById("scan-asset-id").value || 0) || null;
  syncSelectedAssetControls();
  renderAssets();
  syncModeSelect();
  updateScannerNote();
  if (state.selectedAssetId) {
    await loadAssetDetail(state.selectedAssetId);
  } else {
    state.assetDetail = null;
    renderAssetDetail();
  }
});

zapFileInput.addEventListener("change", async (event) => {
  const [file] = event.target.files;
  if (!file) return;
  zapJsonInput.value = await file.text();
});

zapForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const assetId = document.getElementById("zap-asset-id").value;
  const reportJson = zapJsonInput.value.trim();
  if (!assetId || !reportJson) {
    flash("Choose an asset and provide a ZAP JSON report.", true);
    return;
  }

  try {
    const detail = await api("/api/zap-import", {
      method: "POST",
      body: JSON.stringify({ asset_id: Number(assetId), report_json: reportJson }),
    });
    state.selectedAssetId = Number(assetId);
    state.selectedScanId = detail.id;
    zapForm.reset();
    flash("ZAP security assessment imported.");
    await loadData();
  } catch (error) {
    flash(error.message, true);
  }
});

const authProfileForm = document.getElementById("auth-profile-form");
const authProfileTypeSelect = document.getElementById("auth-profile-type");
const authProfileFieldsEl = document.getElementById("auth-profile-dynamic-fields");

function renderAuthProfileDynamicFields(profileType) {
  if (!authProfileFieldsEl) return;
  if (profileType === "bearer_token") {
    authProfileFieldsEl.innerHTML = `
      <label>Token (secret) <input type="password" name="token" required autocomplete="off" /></label>
      <label>Header Name <input type="text" name="header_name" value="Authorization" /></label>
      <label>Scheme <input type="text" name="scheme" value="Bearer" /></label>
    `;
  } else if (profileType === "cookie_session") {
    authProfileFieldsEl.innerHTML = `
      <label>Cookie Name <input type="text" name="cookie_name" required placeholder="session_id" /></label>
      <label>Cookie Value (secret) <input type="password" name="cookie_value" required autocomplete="off" /></label>
      <p class="muted">One cookie pair supported. Add more after creation if needed.</p>
    `;
  } else if (profileType === "custom_headers") {
    authProfileFieldsEl.innerHTML = `
      <label>Header Name <input type="text" name="header_name" required placeholder="X-API-Key" /></label>
      <label>Header Value (secret) <input type="password" name="header_value" required autocomplete="off" /></label>
      <p class="muted">One header pair supported.</p>
    `;
  } else {
    authProfileFieldsEl.innerHTML = `
      <label>Login URL <input type="url" name="login_url" placeholder="https://example.com/login" /></label>
      <label>Username Field <input type="text" name="username_field" placeholder="username" /></label>
      <label>Password Field <input type="text" name="password_field" placeholder="password" /></label>
      <label>Notes <textarea name="notes" rows="2" placeholder="Placeholder for future authenticated scan automation."></textarea></label>
    `;
  }
}

if (authProfileTypeSelect) {
  authProfileTypeSelect.addEventListener("change", () => {
    renderAuthProfileDynamicFields(authProfileTypeSelect.value);
  });
  renderAuthProfileDynamicFields(authProfileTypeSelect.value);
}

if (authProfileForm) {
  authProfileForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const formData = new FormData(authProfileForm);
    const profileType = formData.get("profile_type");
    let settings = {};
    if (profileType === "bearer_token") {
      settings = {
        token: formData.get("token"),
        header_name: formData.get("header_name") || "Authorization",
        scheme: formData.get("scheme") || "Bearer",
      };
    } else if (profileType === "cookie_session") {
      const cookieName = formData.get("cookie_name");
      const cookieValue = formData.get("cookie_value");
      settings = { cookies: { [cookieName]: cookieValue } };
    } else if (profileType === "custom_headers") {
      const headerName = formData.get("header_name");
      const headerValue = formData.get("header_value");
      settings = { headers: { [headerName]: headerValue } };
    } else {
      settings = {
        login_url: formData.get("login_url") || "",
        username_field: formData.get("username_field") || "",
        password_field: formData.get("password_field") || "",
        notes: formData.get("notes") || "",
      };
    }
    try {
      await api("/api/auth-profiles", {
        method: "POST",
        body: JSON.stringify({
          name: formData.get("name"),
          profile_type: profileType,
          settings,
        }),
      });
      authProfileForm.reset();
      renderAuthProfileDynamicFields(authProfileTypeSelect?.value || "bearer_token");
      flash("Auth profile created.");
      await loadData();
    } catch (error) {
      flash(error.message, true);
    }
  });
}

async function handleShareLink() {
  const hash = location.hash;
  if (!hash.startsWith("#report:")) return;
  const scanId = parseInt(hash.slice(8), 10);
  if (isNaN(scanId)) return;
  history.replaceState(null, "", location.pathname);
  _setReportAudience("executive");
  if (getReportStatus(scanId) !== "viewed") {
    setReportStatus(scanId, "viewed");
  }
  navigateTo("section-findings");
  await loadScanDetail(scanId);
}

async function loadSchedules() {
  try {
    const data = await api("/api/schedules");
    state.schedules = Array.isArray(data && data.schedules) ? data.schedules : [];
    renderSchedules();
  } catch (err) {
    state.schedules = [];
    renderSchedules();
    flash(`Could not load schedules: ${err && err.message ? err.message : "unknown error"}`, true);
  }
}

function renderSchedules() {
  const container = document.getElementById("schedules-list");
  if (!container) return;
  const schedules = state.schedules || [];
  if (schedules.length === 0) {
    container.innerHTML = `<div class="empty-state"><span class="empty-state-icon">&#128197;</span><p>No schedules configured yet. Create one above to automate recurring scans.</p></div>`;
    return;
  }
  container.innerHTML = schedules.map((s) => {
    const asset = state.assets.find((a) => Number(a.id) === Number(s.asset_id));
    const assetName = asset ? escapeHtml(asset.name) : `Asset #${s.asset_id}`;
    const freqLabel = {daily:"Daily",weekly:"Weekly",biweekly:"Every 2 weeks",monthly:"Monthly"}[s.frequency] || (s.frequency ? String(s.frequency) : "—");
    const statusBadge = s.enabled ? `<span class="badge badge-completed">Active</span>` : `<span class="badge badge-failed">Paused</span>`;
    const nextRun = s.next_run_at ? formatDate(s.next_run_at) : "—";
    return `<article class="artifact">
      <div class="finding-head">
        <div>
          <h3>${assetName}</h3>
          <p class="muted">${escapeHtml(s.scanner)} · ${escapeHtml(s.mode)} · ${freqLabel} · Next: ${nextRun}</p>
        </div>
        <div class="badge-stack">
          ${statusBadge}
          <button class="btn-sm" data-schedule-toggle="${s.id}">${s.enabled ? "Pause" : "Resume"}</button>
          <button class="btn-sm btn-danger" data-schedule-delete="${s.id}">Delete</button>
        </div>
      </div>
    </article>`;
  }).join("");

  container.querySelectorAll("[data-schedule-toggle]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api(`/api/schedules/${btn.dataset.scheduleToggle}/toggle`, {method:"POST"});
        await loadSchedules();
      } catch (e) { flash(e.message, true); }
    });
  });
  container.querySelectorAll("[data-schedule-delete]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api(`/api/schedules/${btn.dataset.scheduleDelete}/delete`, {method:"POST"});
        flash("Schedule deleted.");
        await loadSchedules();
      } catch (e) { flash(e.message, true); }
    });
  });
}

function setupScheduleForm() {
  const form = document.getElementById("schedule-form");
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const assetId = document.getElementById("schedule-asset-id").value;
    const scanner = document.getElementById("schedule-scanner").value;
    const mode = document.getElementById("schedule-mode").value;
    const frequency = document.getElementById("schedule-frequency").value;
    if (!assetId) { flash("Please select an asset.", true); return; }
    try {
      await api("/api/schedules", {
        method: "POST",
        headers: {"Content-Type":"application/json"},
        body: JSON.stringify({asset_id: Number(assetId), scanner, mode, frequency}),
      });
      flash("Schedule created.");
      form.reset();
      await loadSchedules();
    } catch (e) { flash(e.message, true); }
  });
}

// Alerts are a non-critical dashboard widget. Failures here used to throw a
// global red banner via flash() AND fired every 5s with no in-flight guard,
// which produced overlapping requests + a constantly-reappearing banner in
// slow environments (Replit preview, mobile emulation). The new behaviour:
//   - dedupe (one in-flight request at a time)
//   - exponential backoff after consecutive failures so we stop hammering
//   - render a small muted inline notice INSIDE the alerts container only
//   - never touch the global flash banner
let _alertsInFlight = false;
let _alertsConsecFailures = 0;
let _alertsBackoffUntil = 0;
let _alertsLastSuccessAt = 0;

function _renderAlertsUnavailable(reason) {
  const container = document.getElementById("alerts-list");
  if (!container) return;
  // Only show the inline notice if we don't already have alert content to
  // display — never wipe a previously-good list because of a transient blip.
  const stale = Array.isArray(state.alerts) && state.alerts.length > 0;
  if (stale) return;
  container.innerHTML =
    '<div class="empty-state alerts-unavailable" role="status" aria-live="polite">' +
    '<span class="empty-state-icon" aria-hidden="true">&#9888;</span>' +
    '<p class="muted">Alerts temporarily unavailable. Will retry automatically.</p>' +
    (reason ? `<p class="muted small">${escapeHtml(String(reason)).slice(0, 140)}</p>` : "") +
    "</div>";
}

async function loadAlerts() {
  // Dedupe: if a previous request is still in flight, skip this tick.
  if (_alertsInFlight) return;
  // Backoff: if we recently failed, honour the cooldown window.
  if (_alertsBackoffUntil && Date.now() < _alertsBackoffUntil) return;
  _alertsInFlight = true;
  try {
    const data = await api("/api/alerts");
    state.alerts = Array.isArray(data && data.alerts) ? data.alerts : [];
    renderAlerts();
    renderAlertBadge();
    _alertsConsecFailures = 0;
    _alertsBackoffUntil = 0;
    _alertsLastSuccessAt = Date.now();
  } catch (err) {
    _alertsConsecFailures += 1;
    // Backoff schedule: 15s, 30s, 60s, 120s, capped at 5min.
    const ladder = [15000, 30000, 60000, 120000, 300000];
    const wait = ladder[Math.min(_alertsConsecFailures - 1, ladder.length - 1)];
    _alertsBackoffUntil = Date.now() + wait;
    renderAlertBadge();
    _renderAlertsUnavailable(err && err.message);
    // No flash() — alerts are non-critical and must not throw a global red
    // banner over the rest of the dashboard.
  } finally {
    _alertsInFlight = false;
  }
}

function renderAlerts() {
  const container = document.getElementById("alerts-list");
  if (!container) return;
  const alerts = state.alerts || [];
  if (alerts.length === 0) {
    container.innerHTML = `<div class="empty-state"><span class="empty-state-icon">&#128276;</span><p>No alerts yet. Alerts are generated automatically when scans detect new or resolved findings.</p></div>`;
    return;
  }
  container.innerHTML = alerts.map((a) => {
    const icon = a.alert_type === "new_findings" ? "&#128680;" : "&#9989;";
    const typeBadge = a.alert_type === "new_findings"
      ? `<span class="badge badge-failed">New Findings</span>`
      : `<span class="badge badge-completed">Resolved</span>`;
    const readClass = a.read ? "" : "alert-unread";
    return `<article class="artifact ${readClass}">
      <div class="finding-head">
        <div>
          <h3>${icon} ${escapeHtml(a.title)}</h3>
          <p class="muted">${escapeHtml(a.message)} · ${formatDate(a.created_at)}</p>
        </div>
        <div class="badge-stack">
          ${typeBadge}
          ${!a.read ? `<button class="btn-sm" data-alert-read="${a.id}">Mark Read</button>` : ""}
          <button class="btn-sm btn-danger" data-alert-dismiss="${a.id}">Dismiss</button>
        </div>
      </div>
    </article>`;
  }).join("");

  container.querySelectorAll("[data-alert-read]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api(`/api/alerts/${btn.dataset.alertRead}/read`, {method:"POST"});
        await loadAlerts();
      } catch (e) { flash(e.message, true); }
    });
  });
  container.querySelectorAll("[data-alert-dismiss]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api(`/api/alerts/${btn.dataset.alertDismiss}/dismiss`, {method:"POST"});
        flash("Alert dismissed.");
        await loadAlerts();
      } catch (e) { flash(e.message, true); }
    });
  });
}

function renderAlertBadge() {
  const badge = document.getElementById("alert-badge");
  if (!badge) return;
  const unread = (state.alerts || []).filter((a) => !a.read && !a.dismissed).length;
  badge.textContent = unread > 0 ? unread : "";
  badge.style.display = unread > 0 ? "inline-flex" : "none";
}

async function showFindingHistoryDrawer(findingId) {
  let existing = document.getElementById("finding-history-drawer");
  if (existing) existing.remove();

  const drawer = document.createElement("div");
  drawer.id = "finding-history-drawer";
  drawer.className = "history-drawer";
  drawer.innerHTML = `
    <div class="history-drawer-backdrop"></div>
    <div class="history-drawer-panel">
      <div class="history-drawer-header">
        <h3>Finding #${findingId} — Activity</h3>
        <button type="button" class="history-drawer-close">&times;</button>
      </div>
      <div class="history-drawer-body">
        <p class="muted">Loading...</p>
      </div>
      <div class="history-drawer-footer">
        <input type="text" class="history-comment-input" placeholder="Add a note..." />
        <button type="button" class="btn-sm history-comment-submit">Add note</button>
      </div>
    </div>
  `;
  document.body.appendChild(drawer);

  const closeDrawer = () => drawer.remove();
  drawer.querySelector(".history-drawer-backdrop").addEventListener("click", closeDrawer);
  drawer.querySelector(".history-drawer-close").addEventListener("click", closeDrawer);

  const bodyEl = drawer.querySelector(".history-drawer-body");
  try {
    const data = await api(`/api/findings/${findingId}/history`);
    const timeline = data.timeline || [];
    if (timeline.length === 0) {
      bodyEl.innerHTML = `<p class="muted">No activity recorded yet.</p>`;
    } else {
      bodyEl.innerHTML = timeline.map((item) => {
        if (item.type === "status_change") {
          return `<div class="history-item history-status-change">
            <div class="history-item-header">
              <span class="history-item-type">Status changed</span>
              <span class="history-item-time">${formatDate(item.timestamp)}</span>
            </div>
            <div class="history-item-detail">
              ${remediationStatusBadge(item.old_status)} → ${remediationStatusBadge(item.new_status)}
              ${item.changed_by ? `<span class="muted"> by ${escapeHtml(item.changed_by)}</span>` : ""}
            </div>
            ${item.note ? `<p class="history-item-note">${escapeHtml(item.note)}</p>` : ""}
          </div>`;
        }
        return `<div class="history-item history-comment">
          <div class="history-item-header">
            <span class="history-item-type">Note by ${escapeHtml(item.author || "operator")}</span>
            <span class="history-item-time">${formatDate(item.timestamp)}</span>
          </div>
          <p class="history-item-note">${escapeHtml(item.text)}</p>
        </div>`;
      }).join("");
    }
  } catch (err) {
    bodyEl.innerHTML = `<p class="muted">Failed to load history.</p>`;
  }

  drawer.querySelector(".history-comment-submit").addEventListener("click", async () => {
    const input = drawer.querySelector(".history-comment-input");
    const text = input.value.trim();
    if (!text) return;
    try {
      await api(`/api/findings/${findingId}/comments`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({text}),
      });
      input.value = "";
      flash("Note added.");
      showFindingHistoryDrawer(findingId);
    } catch (err) { flash(err.message, true); }
  });
}

async function loadIntegrations() {
  const container = document.getElementById("integrations-list");
  if (!container) return;
  let integrations = [];
  try {
    const data = await api("/api/integrations");
    integrations = data.integrations || [];
  } catch {}

  const providers = ["github", "jira"];
  const cards = providers.map((p) => {
    const cfg = integrations.find((i) => i.provider === p) || {};
    const configured = cfg.configured || false;
    const enabled = cfg.enabled !== false;
    const icon = p === "github" ? "&#128025;" : "&#128196;";
    const label = p === "github" ? "GitHub Issues" : "Jira";

    if (configured) {
      return `<article class="artifact integration-card">
        <div class="finding-head">
          <div>
            <h3>${icon} ${label}</h3>
            <p class="muted">${enabled ? "Connected and active" : "Connected but disabled"}</p>
          </div>
          <div class="badge-stack">
            <span class="badge badge-completed">${enabled ? "Active" : "Disabled"}</span>
            <button class="btn-sm js-edit-integration" data-provider="${p}">Edit</button>
          </div>
        </div>
      </article>`;
    }
    return `<article class="artifact integration-card integration-not-configured">
      <div class="finding-head">
        <div>
          <h3>${icon} ${label}</h3>
          <p class="muted">Not configured</p>
        </div>
        <div class="badge-stack">
          <button class="btn-sm js-edit-integration" data-provider="${p}">Configure</button>
        </div>
      </div>
    </article>`;
  }).join("");

  container.innerHTML = cards;

  container.querySelectorAll(".js-edit-integration").forEach((btn) => {
    btn.addEventListener("click", () => showIntegrationForm(btn.dataset.provider));
  });
}

function showIntegrationForm(provider) {
  let existing = document.getElementById("integration-form-drawer");
  if (existing) existing.remove();

  const isGithub = provider === "github";
  const title = isGithub ? "GitHub Issues" : "Jira";
  const fieldsHtml = isGithub
    ? `
      <div class="remediation-field" style="width:100%">
        <label class="remediation-label">Personal Access Token</label>
        <input type="password" class="remediation-input" id="int-token" placeholder="ghp_..." />
      </div>
      <div class="remediation-field" style="width:100%">
        <label class="remediation-label">Repository (owner/repo)</label>
        <input type="text" class="remediation-input" id="int-repo" placeholder="acme/webapp" />
      </div>
    `
    : `
      <div class="remediation-field" style="width:100%">
        <label class="remediation-label">API Token</label>
        <input type="password" class="remediation-input" id="int-token" placeholder="Jira API token" />
      </div>
      <div class="remediation-field" style="width:100%">
        <label class="remediation-label">Base URL</label>
        <input type="text" class="remediation-input" id="int-base-url" placeholder="https://yourorg.atlassian.net" />
      </div>
      <div class="remediation-field" style="width:100%">
        <label class="remediation-label">Project Key</label>
        <input type="text" class="remediation-input" id="int-project-key" placeholder="SEC" />
      </div>
      <div class="remediation-field" style="width:100%">
        <label class="remediation-label">Email</label>
        <input type="email" class="remediation-input" id="int-email" placeholder="you@org.com" />
      </div>
    `;

  const drawer = document.createElement("div");
  drawer.id = "integration-form-drawer";
  drawer.className = "history-drawer";
  drawer.innerHTML = `
    <div class="history-drawer-backdrop"></div>
    <div class="history-drawer-panel">
      <div class="history-drawer-header">
        <h3>Configure ${title}</h3>
        <button type="button" class="history-drawer-close">&times;</button>
      </div>
      <div class="history-drawer-body" style="display:flex;flex-direction:column;gap:0.75rem">
        ${fieldsHtml}
      </div>
      <div class="history-drawer-footer">
        <button type="button" class="btn-sm history-comment-submit" id="int-save-btn">Save Integration</button>
      </div>
    </div>
  `;
  document.body.appendChild(drawer);

  const closeDrawer = () => drawer.remove();
  drawer.querySelector(".history-drawer-backdrop").addEventListener("click", closeDrawer);
  drawer.querySelector(".history-drawer-close").addEventListener("click", closeDrawer);

  drawer.querySelector("#int-save-btn").addEventListener("click", async () => {
    const payload = {provider};
    if (isGithub) {
      payload.token = drawer.querySelector("#int-token").value.trim();
      payload.repo = drawer.querySelector("#int-repo").value.trim();
      if (!payload.token) { flash("Token is required.", true); return; }
    } else {
      payload.api_token = drawer.querySelector("#int-token").value.trim();
      payload.base_url = drawer.querySelector("#int-base-url").value.trim();
      payload.project_key = drawer.querySelector("#int-project-key").value.trim();
      payload.email = drawer.querySelector("#int-email").value.trim();
      if (!payload.api_token) { flash("API token is required.", true); return; }
    }
    try {
      await api("/api/integrations", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(payload),
      });
      flash(`${title} integration saved.`);
      closeDrawer();
      loadIntegrations();
    } catch (err) { flash(err.message, true); }
  });
}

async function loadRemediationSummary() {
  const el = document.getElementById("remediation-summary-bar");
  if (!el) return;
  try {
    const data = await api("/api/remediation-summary");
    if (data.total === 0) {
      el.style.display = "none";
      return;
    }
    el.style.display = "";
    const agingRisk = (data.stale_critical > 0 || data.stale_high > 0)
      ? `<div class="aging-risk-warning">Aging risk: ${data.stale_critical} critical and ${data.stale_high} high-severity findings are overdue for remediation</div>`
      : "";
    el.innerHTML = `
      ${agingRisk}
      <div class="remediation-summary">
        <span class="rs-chip rs-open">${data.open} open</span>
        <span class="rs-chip rs-inprogress">${data.in_progress} in progress</span>
        <span class="rs-chip rs-fixed">${data.fixed} awaiting verification</span>
        <span class="rs-chip rs-verified">${data.verified} verified</span>
        <span class="rs-chip rs-fp">${data.false_positive} false positive</span>
        ${data.stale_total > 0 ? `<span class="rs-chip rs-stale">${data.stale_total} stale</span>` : ""}
      </div>
      <div class="remediation-queues">
        ${data.unassigned > 0 ? `<button class="btn-sm rs-queue-btn js-filter-unassigned">${data.unassigned} needs owner</button>` : ""}
        ${data.needs_verification > 0 ? `<button class="btn-sm rs-queue-btn js-filter-verification">${data.needs_verification} needs verification</button>` : ""}
      </div>
    `;
    el.querySelector(".js-filter-unassigned")?.addEventListener("click", () => {
      navigateTo("section-findings");
      const statusFilter = document.getElementById("filter-rem-status");
      if (statusFilter) statusFilter.value = "open";
      const unassignedFilter = document.getElementById("filter-unassigned");
      if (unassignedFilter) unassignedFilter.checked = true;
      filterForm.dispatchEvent(new Event("submit"));
    });
    el.querySelector(".js-filter-verification")?.addEventListener("click", () => {
      navigateTo("section-findings");
      const statusFilter = document.getElementById("filter-rem-status");
      if (statusFilter) statusFilter.value = "fixed";
      filterForm.dispatchEvent(new Event("submit"));
    });
  } catch {
    el.style.display = "none";
  }
}

async function loadNotificationChannels() {
  const container = document.getElementById("notification-channels-list");
  if (!container) return;
  let channels = [];
  try {
    const data = await api("/api/notification-channels");
    channels = data.channels || [];
  } catch { }

  if (channels.length === 0) {
    container.innerHTML = `<div class="empty-state"><span class="empty-state-icon">&#128276;</span><p>No notification channels configured. Add one to receive alerts via Slack, Teams, or webhook.</p></div>`;
    return;
  }

  container.innerHTML = channels.map((ch) => {
    const icon = ch.channel_type === "slack" ? "&#128172;" : ch.channel_type === "teams" ? "&#128101;" : "&#128279;";
    const typeLabel = ch.channel_type === "slack" ? "Slack" : ch.channel_type === "teams" ? "Microsoft Teams" : "Webhook";
    const statusBadge = ch.enabled
      ? `<span class="badge badge-completed">Active</span>`
      : `<span class="badge badge-queued">Disabled</span>`;

    const rules = ch.alert_rules || {};
    const ruleChips = [];
    if (rules.alert_types && rules.alert_types.length) {
      ruleChips.push(rules.alert_types.map((t) => t.replace(/_/g, " ")).join(", "));
    }
    if (rules.min_severity) {
      ruleChips.push(`≥ ${rules.min_severity}`);
    }
    const rulesText = ruleChips.length ? ruleChips.join(" · ") : "All alerts";

    return `<article class="artifact channel-card">
      <div class="finding-head">
        <div>
          <h3>${icon} ${escapeHtml(ch.name)}</h3>
          <p class="muted">${typeLabel} · ${rulesText}</p>
        </div>
        <div class="badge-stack">
          ${statusBadge}
          <button class="btn-sm js-test-channel" data-channel-id="${ch.id}">Test</button>
          <button class="btn-sm js-edit-channel" data-channel-id="${ch.id}">Edit</button>
          <button class="btn-sm js-logs-channel" data-channel-id="${ch.id}">Logs</button>
          <button class="btn-sm btn-danger js-delete-channel" data-channel-id="${ch.id}">Delete</button>
        </div>
      </div>
    </article>`;
  }).join("");

  container.querySelectorAll(".js-test-channel").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Sending...";
      try {
        const res = await api(`/api/notification-channels/${btn.dataset.channelId}/test`, {method: "POST"});
        flash(res.ok ? "Test message sent successfully." : `Test failed: ${res.message}`);
      } catch (e) { flash(e.message, true); }
      btn.disabled = false;
      btn.textContent = "Test";
    });
  });

  container.querySelectorAll(".js-edit-channel").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ch = channels.find((c) => c.id === Number(btn.dataset.channelId));
      if (ch) showChannelForm(ch);
    });
  });

  container.querySelectorAll(".js-logs-channel").forEach((btn) => {
    btn.addEventListener("click", () => showChannelLogs(Number(btn.dataset.channelId)));
  });

  container.querySelectorAll(".js-delete-channel").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!confirm("Delete this notification channel?")) return;
      try {
        await api(`/api/notification-channels/${btn.dataset.channelId}/delete`, {method: "POST"});
        flash("Channel deleted.");
        loadNotificationChannels();
      } catch (e) { flash(e.message, true); }
    });
  });
}

function showChannelForm(existing) {
  let old = document.getElementById("channel-form-drawer");
  if (old) old.remove();

  const isEdit = !!existing;
  const title = isEdit ? `Edit ${existing.name}` : "Add notification channel";
  const chType = existing ? existing.channel_type : "";
  const rules = (existing && existing.alert_rules) || {};

  const alertTypeOptions = [
    {value: "critical_findings", label: "Critical/High findings"},
    {value: "new_findings", label: "New findings"},
    {value: "resolved_findings", label: "Resolved findings"},
    {value: "score_drop", label: "Score drops"},
    {value: "scan_failure", label: "Scan failures"},
  ];
  const sevOptions = ["critical", "high", "medium", "low", "info"];
  const selectedTypes = rules.alert_types || [];
  const selectedSev = rules.min_severity || "info";

  const typeSelectHtml = isEdit ? `<input type="hidden" id="ch-type" value="${chType}" /><p style="margin:0"><b>${chType === "slack" ? "Slack" : chType === "teams" ? "Teams" : "Webhook"}</b></p>` :
    `<select id="ch-type" class="remediation-select">
      <option value="">Select type...</option>
      <option value="slack">Slack</option>
      <option value="teams">Microsoft Teams</option>
      <option value="webhook">Generic Webhook</option>
    </select>`;

  const drawer = document.createElement("div");
  drawer.id = "channel-form-drawer";
  drawer.className = "history-drawer";
  drawer.innerHTML = `
    <div class="history-drawer-backdrop"></div>
    <div class="history-drawer-panel">
      <div class="history-drawer-header">
        <h3>${title}</h3>
        <button type="button" class="history-drawer-close">&times;</button>
      </div>
      <div class="history-drawer-body" style="display:flex;flex-direction:column;gap:0.75rem;overflow-y:auto">
        <div class="remediation-field" style="width:100%">
          <label class="remediation-label">Channel Type</label>
          ${typeSelectHtml}
        </div>
        <div class="remediation-field" style="width:100%">
          <label class="remediation-label">Name</label>
          <input type="text" class="remediation-input" id="ch-name" placeholder="e.g. Security Team Slack" value="${isEdit ? escapeHtml(existing.name) : ""}" />
        </div>
        <div id="ch-url-field" class="remediation-field" style="width:100%">
          <label class="remediation-label">Webhook URL</label>
          <input type="url" class="remediation-input" id="ch-url" placeholder="https://hooks.slack.com/..." value="" />
        </div>
        <div id="ch-webhook-extras" style="display:none">
          <div class="remediation-field" style="width:100%">
            <label class="remediation-label">Custom Headers (JSON, optional)</label>
            <input type="text" class="remediation-input" id="ch-headers" placeholder='{"Authorization":"Bearer ..."}' />
          </div>
          <div class="remediation-field" style="width:100%;margin-top:0.5rem">
            <label class="remediation-label">Signing Secret (optional)</label>
            <input type="password" class="remediation-input" id="ch-secret" placeholder="Shared secret for HMAC" />
          </div>
        </div>
        <hr style="border:none;border-top:1px solid var(--border);margin:0.5rem 0"/>
        <div class="remediation-field" style="width:100%">
          <label class="remediation-label">Alert types to receive</label>
          <div id="ch-alert-types" style="display:flex;flex-direction:column;gap:0.3rem">
            ${alertTypeOptions.map((o) =>
              `<label style="font-size:0.82rem;display:flex;align-items:center;gap:0.4rem">
                <input type="checkbox" value="${o.value}" ${selectedTypes.includes(o.value) ? "checked" : ""} />
                ${o.label}
              </label>`
            ).join("")}
          </div>
          <p class="muted" style="font-size:0.72rem;margin-top:0.2rem">Leave all unchecked to receive all alert types.</p>
        </div>
        <div class="remediation-field" style="width:100%">
          <label class="remediation-label">Minimum severity</label>
          <select id="ch-min-sev" class="remediation-select">
            ${sevOptions.map((s) => `<option value="${s}" ${s === selectedSev ? "selected" : ""}>${s.charAt(0).toUpperCase() + s.slice(1)}</option>`).join("")}
          </select>
        </div>
        <div class="remediation-field" style="width:100%">
          <label style="font-size:0.82rem;display:flex;align-items:center;gap:0.4rem">
            <input type="checkbox" id="ch-enabled" ${!isEdit || existing.enabled ? "checked" : ""} />
            Enabled
          </label>
        </div>
      </div>
      <div class="history-drawer-footer">
        <button type="button" class="btn-sm history-comment-submit" id="ch-save-btn">Save Channel</button>
      </div>
    </div>
  `;
  document.body.appendChild(drawer);

  const typeSelect = drawer.querySelector("#ch-type");
  const webhookExtras = drawer.querySelector("#ch-webhook-extras");
  function updateExtras() {
    const val = typeSelect.value || typeSelect.getAttribute("value");
    webhookExtras.style.display = val === "webhook" ? "" : "none";
  }
  if (typeSelect.tagName === "SELECT") {
    typeSelect.addEventListener("change", updateExtras);
  }
  updateExtras();

  const closeDrawer = () => drawer.remove();
  drawer.querySelector(".history-drawer-backdrop").addEventListener("click", closeDrawer);
  drawer.querySelector(".history-drawer-close").addEventListener("click", closeDrawer);

  drawer.querySelector("#ch-save-btn").addEventListener("click", async () => {
    const ct = (drawer.querySelector("#ch-type").value || drawer.querySelector("#ch-type").getAttribute("value") || "").trim();
    const name = drawer.querySelector("#ch-name").value.trim();
    if (!ct) { flash("Select a channel type.", true); return; }
    if (!name) { flash("Name is required.", true); return; }

    const payload = {channel_type: ct, name, enabled: drawer.querySelector("#ch-enabled").checked};

    if (ct === "slack" || ct === "teams") {
      payload.webhook_url = drawer.querySelector("#ch-url").value.trim();
    } else if (ct === "webhook") {
      payload.url = drawer.querySelector("#ch-url").value.trim();
      const hdrs = drawer.querySelector("#ch-headers").value.trim();
      if (hdrs) {
        try { payload.headers = JSON.parse(hdrs); } catch { flash("Invalid JSON in headers.", true); return; }
      }
      const secret = drawer.querySelector("#ch-secret").value.trim();
      if (secret) payload.secret = secret;
    }

    const checkedTypes = [...drawer.querySelectorAll("#ch-alert-types input:checked")].map((i) => i.value);
    if (checkedTypes.length) payload.alert_types = checkedTypes;
    payload.min_severity = drawer.querySelector("#ch-min-sev").value;

    if (isEdit) payload.channel_id = existing.id;

    try {
      await api("/api/notification-channels", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(payload),
      });
      flash(isEdit ? "Channel updated." : "Channel created.");
      closeDrawer();
      loadNotificationChannels();
    } catch (e) { flash(e.message, true); }
  });
}

async function showChannelLogs(channelId) {
  let old = document.getElementById("channel-logs-drawer");
  if (old) old.remove();

  const drawer = document.createElement("div");
  drawer.id = "channel-logs-drawer";
  drawer.className = "history-drawer";
  drawer.innerHTML = `
    <div class="history-drawer-backdrop"></div>
    <div class="history-drawer-panel">
      <div class="history-drawer-header">
        <h3>Delivery Logs</h3>
        <button type="button" class="history-drawer-close">&times;</button>
      </div>
      <div class="history-drawer-body">
        <p class="muted">Loading...</p>
      </div>
    </div>
  `;
  document.body.appendChild(drawer);

  drawer.querySelector(".history-drawer-backdrop").addEventListener("click", () => drawer.remove());
  drawer.querySelector(".history-drawer-close").addEventListener("click", () => drawer.remove());

  const bodyEl = drawer.querySelector(".history-drawer-body");
  try {
    const data = await api(`/api/notification-channels/${channelId}/logs`);
    const logs = data.logs || [];
    if (logs.length === 0) {
      bodyEl.innerHTML = `<p class="muted">No delivery attempts yet.</p>`;
    } else {
      bodyEl.innerHTML = logs.map((log) => {
        const statusClass = log.status === "sent" ? "badge-completed" : log.status === "failed" ? "badge-failed" : "badge-queued";
        return `<div class="history-item">
          <div class="history-item-header">
            <span class="history-item-type">${escapeHtml(log.alert_title || `Alert #${log.alert_id}`)}</span>
            <span class="history-item-time">${formatDate(log.created_at)}</span>
          </div>
          <div style="display:flex;gap:0.4rem;align-items:center;flex-wrap:wrap;margin-top:0.2rem">
            <span class="badge ${statusClass}">${log.status}</span>
            ${log.response_code ? `<span class="muted" style="font-size:0.72rem">HTTP ${log.response_code}</span>` : ""}
            <span class="muted" style="font-size:0.72rem">Attempt ${log.attempt_number}</span>
          </div>
          ${log.response_body ? `<p class="muted" style="font-size:0.72rem;margin-top:0.2rem;word-break:break-all">${escapeHtml(log.response_body.substring(0, 200))}</p>` : ""}
        </div>`;
      }).join("");
    }
  } catch {
    bodyEl.innerHTML = `<p class="muted">Failed to load logs.</p>`;
  }
}

document.getElementById("add-channel-btn")?.addEventListener("click", () => showChannelForm());

function setupRemediationDelegation() {
  const targets = ["scan-detail", "findings-list"];
  targets.forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("change", (e) => {
      const sel = e.target.closest(".js-finding-status");
      if (sel) {
        e.stopPropagation();
        const fid = sel.dataset.findingId;
        const newStatus = sel.value;
        (async () => {
          // Snapshot the previous value so every abort path (cancelled
          // prompt, network error, server rejection) restores the dropdown
          // to whatever the server actually has.
          const prev = sel.dataset.prevValue || "open";
          let note = "";
          if (newStatus === "fixed") {
            note = prompt("Describe what was fixed (required):");
            if (!note || !note.trim()) { sel.value = prev; flash("A note is required when marking as Fixed.", true); return; }
          }
          if (newStatus === "false_positive") {
            note = prompt("Provide a justification for false positive (required):");
            if (!note || !note.trim()) { sel.value = prev; flash("A justification note is required when marking as False Positive.", true); return; }
          }
          // Step 8 — backend requires a note for accepted_risk too. Without
          // this prompt the API call would fail and the dropdown would sit
          // on the unsaved value, confusing the user.
          if (newStatus === "accepted_risk") {
            note = prompt("Why are you accepting this risk? (required):");
            if (!note || !note.trim()) { sel.value = prev; flash("A justification note is required when accepting risk.", true); return; }
          }
          try {
            await api(`/api/findings/${fid}/status`, {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: JSON.stringify({status: newStatus, note}),
            });
            sel.dataset.prevValue = newStatus;
            flash(`Finding status updated to ${newStatus.replace(/_/g, " ")}.`);
            if (state.scanDetail) loadScanDetail(state.scanDetail.id);
            loadRemediationSummary();
            try {
              document.dispatchEvent(new CustomEvent("sw:remediation-changed", {
                detail: { findingId: fid, status: newStatus },
              }));
            } catch (_) {}
          } catch (err) {
            sel.value = prev;
            flash(err.message, true);
          }
        })();
        return;
      }
      const nameInp = e.target.closest(".js-finding-assignee-name");
      const emailInp = e.target.closest(".js-finding-assignee-email");
      if (nameInp || emailInp) {
        e.stopPropagation();
        const ctrl = nameInp || emailInp;
        const fid = ctrl.dataset.findingId;
        const container = ctrl.closest(".remediation-controls");
        const name = container?.querySelector(".js-finding-assignee-name")?.value || "";
        const email = container?.querySelector(".js-finding-assignee-email")?.value || "";
        (async () => {
          try {
            await api(`/api/findings/${fid}/assignee`, {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: JSON.stringify({assignee_name: name, assignee_email: email}),
            });
            flash("Owner updated.");
          } catch (err) { flash(err.message, true); }
        })();
      }
    });
    el.addEventListener("click", (e) => {
      const verifyBtn = e.target.closest(".js-verify-scan");
      if (verifyBtn) {
        e.stopPropagation();
        const fid = verifyBtn.dataset.findingId;
        (async () => {
          try {
            await api(`/api/findings/${fid}/verify-scan`, {method: "POST"});
            flash("Verification scan queued.");
          } catch (err) { flash(err.message, true); }
        })();
        return;
      }
      const ticketBtn = e.target.closest(".js-create-ticket");
      if (ticketBtn) {
        e.stopPropagation();
        const fid = ticketBtn.dataset.findingId;
        (async () => {
          let integrations = [];
          try {
            const data = await api("/api/integrations");
            integrations = (data.integrations || []).filter((i) => i.configured && i.enabled);
          } catch {}
          if (integrations.length === 0) {
            flash("No ticketing integrations configured. Set up GitHub, Jira, or Linear in the Integrations section first.", true);
            return;
          }
          let provider = integrations[0].provider;
          if (integrations.length > 1) {
            const choice = prompt(`Choose provider: ${integrations.map((i) => i.provider).join(", ")}`);
            if (choice && integrations.some((i) => i.provider === choice.trim().toLowerCase())) {
              provider = choice.trim().toLowerCase();
            }
          }
          try {
            const result = await api(`/api/findings/${fid}/ticket`, {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: JSON.stringify({provider}),
            });
            flash(`Ticket created: ${result.ticket_key || result.ticket_id}`);
            if (state.scanDetail) loadScanDetail(state.scanDetail.id);
          } catch (err) {
            if (err.message && err.message.includes("ticket_exists")) {
              if (confirm("A ticket already exists. Create another?")) {
                try {
                  const result = await api(`/api/findings/${fid}/ticket`, {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({provider, force_new: true}),
                  });
                  flash(`Ticket created: ${result.ticket_key || result.ticket_id}`);
                  if (state.scanDetail) loadScanDetail(state.scanDetail.id);
                } catch (err2) { flash(err2.message, true); }
              }
            } else {
              flash(err.message, true);
            }
          }
        })();
        return;
      }
      const refreshBtn = e.target.closest(".js-refresh-ticket");
      if (refreshBtn) {
        e.stopPropagation();
        const fid = refreshBtn.dataset.findingId;
        refreshBtn.disabled = true;
        refreshBtn.textContent = "...";
        (async () => {
          try {
            const result = await api(`/api/findings/${fid}/ticket-refresh`, {method: "POST"});
            flash(`Ticket status: ${result.ticket_status}`);
            if (state.scanDetail) loadScanDetail(state.scanDetail.id);
          } catch (err) { flash(err.message, true); }
          refreshBtn.disabled = false;
          refreshBtn.textContent = "Refresh";
        })();
        return;
      }
      const histBtn = e.target.closest(".js-finding-history");
      if (histBtn) {
        e.stopPropagation();
        showFindingHistoryDrawer(histBtn.dataset.findingId);
        return;
      }
      const aiGen = e.target.closest(".js-ai-generate");
      if (aiGen) {
        e.stopPropagation();
        handleAiGenerate(aiGen);
        return;
      }
      const aiEdit = e.target.closest(".js-ai-edit");
      if (aiEdit) {
        e.stopPropagation();
        openAiEditor(aiEdit.dataset.findingId);
        return;
      }
      const aiSave = e.target.closest(".js-ai-save");
      if (aiSave) {
        e.stopPropagation();
        handleAiSave(aiSave.dataset.findingId);
        return;
      }
      const aiCancel = e.target.closest(".js-ai-cancel");
      if (aiCancel) {
        e.stopPropagation();
        if (state.scanDetail) loadScanDetail(state.scanDetail.id);
      }
    });
  });
}

async function handleAiGenerate(btn) {
  const fid = btn.dataset.findingId;
  const block = btn.closest(".finding-ai-block");
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Generating…";
  if (block) {
    const empty = block.querySelector(".ai-empty");
    if (empty) empty.textContent = "Generating with AI… this can take a few seconds.";
  }
  try {
    let result;
    try {
      result = await api(`/api/findings/${fid}/ai-suggest`, {method: "POST"});
    } catch (err) {
      if (err.message && err.message.toLowerCase().includes("manual_lock")) {
        if (!confirm("This finding has manually edited AI guidance. Overwrite with a fresh AI suggestion?")) {
          throw new Error("Cancelled.");
        }
        result = await api(`/api/findings/${fid}/ai-suggest`, {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({force: true}),
        });
      } else {
        throw err;
      }
    }
    flash("AI suggestion generated.");
    if (state.scanDetail) loadScanDetail(state.scanDetail.id);
    return result;
  } catch (err) {
    flash(err.message || "AI generation failed.", true);
    btn.disabled = false;
    btn.textContent = original;
  }
}

function openAiEditor(fid) {
  const block = document.querySelector(`.finding-ai-block[data-ai-finding-id="${fid}"]`);
  if (!block) return;
  const view = block.querySelector(".ai-view");
  if (!view) return;
  const sug = {
    what_this_means: view.querySelector(".ai-subfield:nth-child(1) .ai-text")?.textContent || "",
    how_to_fix: view.querySelector(".ai-subfield:nth-child(2) .ai-text")?.textContent || "",
    example: view.querySelector(".ai-example")?.textContent || "",
  };
  view.innerHTML = `
    <div class="ai-edit-form">
      <label class="ai-sublabel">What this means</label>
      <textarea class="ai-textarea js-ai-field" data-field="what_this_means" rows="3">${escapeHtml(sug.what_this_means)}</textarea>
      <label class="ai-sublabel">How to fix it</label>
      <textarea class="ai-textarea js-ai-field" data-field="how_to_fix" rows="6">${escapeHtml(sug.how_to_fix)}</textarea>
      <label class="ai-sublabel">Example (optional)</label>
      <textarea class="ai-textarea js-ai-field ai-textarea-mono" data-field="example" rows="4">${escapeHtml(sug.example)}</textarea>
      <div class="ai-edit-actions">
        <button type="button" class="btn-sm btn-primary js-ai-save" data-finding-id="${fid}">Save</button>
        <button type="button" class="btn-sm js-ai-cancel" data-finding-id="${fid}">Cancel</button>
      </div>
    </div>`;
}

async function handleAiSave(fid) {
  const block = document.querySelector(`.finding-ai-block[data-ai-finding-id="${fid}"]`);
  if (!block) return;
  const fields = {};
  block.querySelectorAll(".js-ai-field").forEach((t) => { fields[t.dataset.field] = t.value; });
  if (!fields.what_this_means.trim() && !fields.how_to_fix.trim() && !fields.example.trim()) {
    flash("Suggestion cannot be empty.", true);
    return;
  }
  try {
    await api(`/api/findings/${fid}/ai-suggest`, {
      method: "PUT",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({suggestion: fields}),
    });
    flash("AI suggestion saved.");
    if (state.scanDetail) loadScanDetail(state.scanDetail.id);
  } catch (err) {
    flash(err.message || "Save failed.", true);
  }
}

setupNavObserver();
setupScheduleForm();
setupRemediationDelegation();

function hasPermission(perm) {
  if (!state.currentUser) return false;
  const perms = {
    admin: ["scan.create","scan.view","finding.view","finding.status","finding.assign","finding.comment","finding.ticket","finding.verify","finding.ai","integration.manage","schedule.manage","channel.manage","user.manage","audit.view","report.view","asset.manage","alert.manage","client.manage","job.manage"],
    analyst: ["scan.create","scan.view","finding.view","finding.status","finding.assign","finding.comment","finding.ticket","finding.verify","finding.ai","schedule.manage","channel.manage","report.view","asset.manage","alert.manage","audit.view","client.manage"],
    developer: ["scan.view","finding.view","finding.status","finding.comment","finding.ai","report.view","alert.manage","audit.view"],
    viewer: ["scan.view","finding.view","report.view"],
  };
  const role = state.currentUser.role || "viewer";
  return (perms[role] || []).includes(perm);
}

function applyRoleRestrictions() {
  document.querySelectorAll("[data-perm]").forEach((el) => {
    const perm = el.getAttribute("data-perm");
    if (!hasPermission(perm)) {
      el.classList.add("role-restricted");
    } else {
      el.classList.remove("role-restricted");
    }
  });
  const teamUsersSection = document.getElementById("team-users-section");
  if (teamUsersSection) {
    teamUsersSection.style.display = hasPermission("user.manage") ? "" : "none";
  }
  const diagSection = document.getElementById("scanner-diagnostics-section");
  if (diagSection) {
    const isAdminUser = String(state.currentUser?.role || "").toLowerCase() === "admin";
    diagSection.style.display = isAdminUser ? "" : "none";
    if (isAdminUser && !window._scannerDiagInit) {
      window._scannerDiagInit = true;
      const btn = document.getElementById("refresh-scanner-diag-btn");
      if (btn) btn.addEventListener("click", () => loadScannerDiagnostics());
      loadScannerDiagnostics();
    }
  }
  const clientsTab = document.querySelector('[data-nav-target="section-clients"]');
  const clientsSection = document.getElementById("section-clients");
  const canManageClients = hasPermission("client.manage");
  if (clientsTab) clientsTab.style.display = canManageClients ? "" : "none";
  if (clientsSection) clientsSection.style.display = canManageClients ? "" : "none";
  if (canManageClients && !window._clientsTabInit) {
    window._clientsTabInit = true;
    initClientsTab();
  }
  const jobsTab = document.querySelector('[data-nav-target="section-jobs"]');
  const jobsSection = document.getElementById("section-jobs");
  const canViewJobs = hasPermission("audit.view") || hasPermission("job.manage");
  if (jobsTab) jobsTab.style.display = canViewJobs ? "" : "none";
  if (jobsSection) jobsSection.style.display = canViewJobs ? "" : "none";
  if (canViewJobs && !window._jobsTabInit) {
    window._jobsTabInit = true;
    initJobsTab();
  }
}

function initJobsTab() {
  const refreshBtn = document.getElementById("jobs-refresh-btn");
  const statusSel = document.getElementById("jobs-filter-status");
  const typeSel = document.getElementById("jobs-filter-type");
  const tbody = document.getElementById("jobs-list");
  const summaryEl = document.getElementById("jobs-summary");
  const badge = document.getElementById("jobs-badge");

  async function load() {
    const params = new URLSearchParams();
    if (statusSel.value) params.set("status", statusSel.value);
    if (typeSel.value) params.set("type", typeSel.value);
    params.set("limit", "200");
    let data;
    try {
      const r = await fetch(`/api/jobs?${params.toString()}`, { credentials: "same-origin" });
      data = await r.json();
      if (!r.ok) throw new Error(data?.error?.message || "Failed to load jobs");
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted">${escapeHtml(e.message)}</td></tr>`;
      return;
    }
    const s = data.summary || {};
    summaryEl.textContent =
      `queued ${s.queued||0} · running ${s.running||0} · completed ${s.completed||0} · failed ${s.failed||0} · cancelled ${s.cancelled||0}`;
    const inflight = (s.queued||0) + (s.running||0);
    if (badge) {
      if (inflight > 0) { badge.textContent = String(inflight); badge.style.display = ""; }
      else badge.style.display = "none";
    }
    const canManage = hasPermission("job.manage");
    const rows = (data.jobs || []).map((j) => {
      const canCancel = canManage && j.status === "queued";
      const canRetry = canManage && (j.status === "failed" || j.status === "cancelled");
      const actions = [];
      if (canCancel) actions.push(`<button class="btn-sm" data-job-cancel="${j.id}">Cancel</button>`);
      if (canRetry) actions.push(`<button class="btn-sm" data-job-retry="${j.id}">Retry</button>`);
      const created = (j.created_at || "").replace("T", " ").slice(0, 19);
      const runAfter = (j.run_after || "").replace("T", " ").slice(0, 19);
      const err = j.last_error ? escapeHtml(j.last_error).slice(0, 120) : "";
      return `<tr>
        <td>${j.id}</td>
        <td>${escapeHtml(j.type)}</td>
        <td><span class="badge badge-${escapeHtml(j.status)}">${escapeHtml(j.status)}</span></td>
        <td>${j.attempt_count}/${j.max_attempts}</td>
        <td class="muted" style="font-size:12px">${escapeHtml(created)}</td>
        <td class="muted" style="font-size:12px">${escapeHtml(runAfter)}</td>
        <td class="muted" style="font-size:12px;max-width:280px;overflow:hidden;text-overflow:ellipsis" title="${err}">${err}</td>
        <td>${actions.join(" ")}</td>
      </tr>`;
    });
    tbody.innerHTML = rows.length
      ? rows.join("")
      : '<tr><td colspan="8" class="muted">No jobs.</td></tr>';
  }

  tbody.addEventListener("click", async (ev) => {
    const cancelId = ev.target?.dataset?.jobCancel;
    const retryId = ev.target?.dataset?.jobRetry;
    const id = cancelId || retryId;
    if (!id) return;
    const action = cancelId ? "cancel" : "retry";
    try {
      const r = await fetch(`/api/jobs/${encodeURIComponent(id)}/${action}`, {
        method: "POST", credentials: "same-origin",
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data?.error?.message || `${action} failed`);
    } catch (e) {
      alert(e.message);
    }
    load();
  });

  refreshBtn?.addEventListener("click", load);
  statusSel?.addEventListener("change", load);
  typeSel?.addEventListener("change", load);
  load();
  // Light polling so the badge stays current while admin is in the workspace.
  if (!window._jobsPoll) {
    window._jobsPoll = setInterval(load, 8000);
  }
}

function showAuthScreen() {
  document.body.classList.add("signed-out");
  document.body.classList.remove("is-authed", "is-first-run", "has-asset", "has-verified-asset", "has-completed-scan", "is-admin");
  document.getElementById("auth-screen").style.display = "";
  document.getElementById("workspace-nav").style.display = "none";
  document.querySelector(".shell").style.display = "none";
  closeAuthModal();
}

function showApp() {
  document.body.classList.remove("signed-out");
  document.body.classList.add("is-authed");
  document.getElementById("auth-screen").style.display = "none";
  document.getElementById("workspace-nav").style.display = "";
  document.querySelector(".shell").style.display = "";
  closeAuthModal();
  updateUserNav();
  applyRoleRestrictions();
  applyAppMode();
  // Default to the Dashboard view so the workspace doesn't render every
  // section on one giant scroll.  navigateTo handles section visibility.
  navigateTo("section-welcome");
}

// =====================================================================
// Two-mode UX: app-mode classes + first-run dashboard
// =====================================================================
function _completedScanCount() {
  const list = Array.isArray(state.scans) ? state.scans : [];
  return list.filter((s) => String(s.status || "").toLowerCase() === "completed").length;
}
function _verifiedAssetCount() {
  const list = Array.isArray(state.assets) ? state.assets : [];
  return list.filter((a) => String(a.verification_status || "").toLowerCase() === "verified").length;
}

function applyAppMode() {
  // Recomputes body classes that drive progressive-unlock CSS rules.
  // Safe to call repeatedly from any render path.
  if (!state.currentUser) return;
  const body = document.body;
  const assetCount = Array.isArray(state.assets) ? state.assets.length : 0;
  const verifiedCount = _verifiedAssetCount();
  const completed = _completedScanCount();
  const isAdmin = String(state.currentUser.role || "").toLowerCase() === "admin";
  const onbDone = !!state.currentUser.onboarding_complete;

  body.classList.toggle("has-asset", assetCount > 0);
  body.classList.toggle("has-verified-asset", verifiedCount > 0);
  body.classList.toggle("has-completed-scan", completed > 0);
  body.classList.toggle("is-admin", isAdmin);
  // First-run = signed in but never completed a scan. Once onboarding is
  // marked done by the user, we still keep first-run mode until the
  // first completed scan exists, so the checklist stays useful.
  body.classList.toggle("is-first-run", completed === 0);

  renderFirstRunDashboard({ assetCount, verifiedCount, completed, onbDone });
}

function renderFirstRunDashboard(ctx) {
  const root = document.getElementById("first-run-dashboard");
  if (!root) return;
  if (!document.body.classList.contains("is-first-run")) {
    root.innerHTML = "";
    return;
  }
  const { assetCount, verifiedCount, completed } = ctx;
  // Step status: done if prerequisite met, active if it's the next thing,
  // locked if a prior step isn't done.
  const steps = [
    { key: "add",    title: "Add a site",         desc: "Tell SiteWatch which hostname you own.", target: "section-register", done: assetCount > 0 },
    { key: "verify", title: "Verify ownership",   desc: "Prove control via DNS, file, or meta-tag.", target: "section-assets",   done: verifiedCount > 0, requires: assetCount > 0 },
    { key: "scan",   title: "Run your first scan", desc: "Quick or full scan against a verified asset.", target: "section-register", done: completed > 0,    requires: verifiedCount > 0 },
    { key: "review", title: "Review findings",     desc: "See what's exposed and how to fix it.", target: "section-findings", done: completed > 0,    requires: completed > 0 },
    { key: "share",  title: "Share the report",    desc: "Send a scoped link or export PDF.", target: "section-detail",   done: false,            requires: completed > 0 },
  ];
  // Find the first non-done step → that's "active". Earlier completed
  // steps stay green; later steps without prereqs stay locked.
  const activeIdx = steps.findIndex((s) => !s.done && (s.requires === undefined || s.requires));
  const ctaLabels = {
    add:    "Connect site",
    verify: "Verify now",
    scan:   "Run first scan",
    review: "View findings",
    share:  "Generate report",
  };
  const stepsHtml = steps.map((s, i) => {
    const locked = !s.done && s.requires === false;
    const active = i === activeIdx && !s.done;
    const cls = ["fr-step"];
    if (s.done) cls.push("fr-done");
    else if (active) cls.push("fr-active");
    else if (locked) cls.push("fr-locked");
    const ctaLabel = s.done ? "Done" : ctaLabels[s.key];
    const disabled = locked ? "disabled" : "";
    return `
      <div class="${cls.join(" ")}">
        <div class="fr-step-num">${s.done ? "✓" : (i + 1)}</div>
        <div class="fr-step-body">
          <div class="fr-step-title">${escapeHtml(s.title)}</div>
          <div class="fr-step-desc">${escapeHtml(s.desc)}</div>
        </div>
        <button class="fr-step-cta" data-fr-target="${s.target}" ${disabled}>${escapeHtml(ctaLabel)}</button>
      </div>
    `;
  }).join("");
  root.innerHTML = `
    <article class="fr-hero">
      <h2>Secure your first site</h2>
      <p>Connect a site, verify ownership, run a scan, and generate your first report.</p>
      <div class="fr-hero-actions">
        <button class="btn-primary" data-fr-target="section-register">Connect site</button>
      </div>
    </article>
    <div class="fr-checklist">${stepsHtml}</div>
  `;
  root.querySelectorAll("[data-fr-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.disabled) return;
      navigateTo(btn.dataset.frTarget);
    });
  });
}

// ---------- Auth modal open/close ----------
function openAuthModal(mode) {
  const modal = document.getElementById("auth-modal");
  if (!modal) return;
  modal.style.display = "";
  const loginForm = document.getElementById("login-form");
  const registerForm = document.getElementById("register-form");
  const showRegLink = document.getElementById("auth-show-register");
  const showLoginWrap = document.getElementById("auth-show-login-wrap");
  const title = document.getElementById("auth-modal-title");
  const authError = document.getElementById("auth-error");
  if (authError) authError.style.display = "none";
  if (mode === "register") {
    loginForm.style.display = "none";
    if (showRegLink && showRegLink.parentElement) showRegLink.parentElement.style.display = "none";
    registerForm.style.display = "";
    showLoginWrap.style.display = "";
    if (title) title.textContent = "Create your account";
  } else {
    loginForm.style.display = "";
    if (showRegLink && showRegLink.parentElement) showRegLink.parentElement.style.display = "";
    registerForm.style.display = "none";
    showLoginWrap.style.display = "none";
    if (title) title.textContent = "Sign in";
  }
}
function closeAuthModal() {
  const modal = document.getElementById("auth-modal");
  if (modal) modal.style.display = "none";
}

function updateUserNav() {
  const el = document.getElementById("user-nav-info");
  if (!el || !state.currentUser) return;
  const isSuper = state.currentUser.role === "super_admin";
  const platformBtn = isSuper
    ? `<button class="btn-logout" id="btn-platform" type="button" style="margin-right:0.4rem" title="Tenant management">Platform</button>`
    : "";
  const label = roleLabel(state.currentUser.role);
  const ctx = workspaceContextLabel();
  el.innerHTML = `<span class="user-nav-name">${escapeHtml(state.currentUser.name)}</span><span class="user-nav-context" style="font-size:0.68rem;color:var(--muted);margin-right:0.5rem;text-transform:uppercase;letter-spacing:0.04em">${escapeHtml(ctx)}</span><span class="user-role-badge role-${escapeHtml(String(state.currentUser.role || "").toLowerCase())}">${escapeHtml(label)}</span>${platformBtn}<button class="btn-logout" id="btn-scan-access" type="button" style="margin-right:0.4rem" title="Authorized Scanner Access — secrets + per-asset access tests">Assessment Access</button><button class="btn-logout" id="btn-change-password" type="button" style="margin-right:0.4rem">Change password</button><button class="btn-logout" id="btn-logout">Sign out</button>`;
  document.getElementById("btn-logout")?.addEventListener("click", doLogout);
  document.getElementById("btn-change-password")?.addEventListener("click", openChangePasswordDialog);
  document.getElementById("btn-scan-access")?.addEventListener("click", () => navigateTo("section-scan-access"));
  document.getElementById("btn-platform")?.addEventListener("click", () => navigateTo("section-platform"));
  // Reveal both Platform entry points (top-level tab + More menu link)
  // only for super_admin. We expose two so the link is impossible to
  // miss on desktop AND inside the mobile hamburger drawer.
  const navLink = document.getElementById("nav-platform-link");
  if (navLink) navLink.style.display = isSuper ? "" : "none";
  const navTab = document.getElementById("nav-platform-tab");
  if (navTab) navTab.style.display = isSuper ? "" : "none";
}

async function checkAuth() {
  try {
    const res = await api("/api/auth/me");
    if (res.authenticated && res.user) {
      state.currentUser = res.user;
      return true;
    }
  } catch (e) {}
  return false;
}

async function doLogin(email, password) {
  const res = await api("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
  state.currentUser = res.user;
  return res;
}

async function doRegister(name, email, password) {
  const res = await api("/api/auth/register", {
    method: "POST",
    body: JSON.stringify({ name, email, password }),
  });
  state.currentUser = res.user;
  return res;
}

function openChangePasswordDialog() {
  // Lightweight dialog using the native <dialog> element, no extra CSS
  // dependency. Cleaned up after submit/cancel so multiple clicks don't
  // pile up duplicate DOM nodes.
  document.getElementById("change-password-dialog")?.remove();
  const dlg = document.createElement("dialog");
  dlg.id = "change-password-dialog";
  dlg.style.cssText = "border:1px solid #444;border-radius:8px;padding:1.25rem;background:#1c1c1f;color:#eaeaea;max-width:360px;width:90%";
  dlg.innerHTML = `
    <form method="dialog" id="change-password-form" class="stack" style="gap:0.75rem">
      <h3 style="margin:0 0 0.25rem 0;font-size:1rem">Change your password</h3>
      <label style="font-size:0.78rem">Current password
        <input type="password" name="current_password" required autocomplete="current-password"
               style="width:100%;padding:0.4rem;margin-top:0.2rem;background:#111;color:#eee;border:1px solid #333;border-radius:4px">
      </label>
      <label style="font-size:0.78rem">New password (min 8 chars)
        <input type="password" name="new_password" required minlength="8" autocomplete="new-password"
               style="width:100%;padding:0.4rem;margin-top:0.2rem;background:#111;color:#eee;border:1px solid #333;border-radius:4px">
      </label>
      <div id="change-password-msg" style="font-size:0.75rem;color:#f88;min-height:1em"></div>
      <div style="display:flex;justify-content:flex-end;gap:0.5rem">
        <button type="button" id="change-password-cancel" class="btn-sm">Cancel</button>
        <button type="submit" class="btn-sm" style="background:#2a6;color:#fff">Update</button>
      </div>
    </form>`;
  document.body.appendChild(dlg);
  const cleanup = () => dlg.remove();
  dlg.addEventListener("close", cleanup);
  dlg.querySelector("#change-password-cancel").addEventListener("click", () => dlg.close());
  dlg.querySelector("#change-password-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const msg = dlg.querySelector("#change-password-msg");
    msg.style.color = "#f88";
    msg.textContent = "";
    try {
      await api("/api/auth/password", {
        method: "POST",
        body: JSON.stringify({
          current_password: fd.get("current_password"),
          new_password: fd.get("new_password"),
        }),
      });
      msg.style.color = "#7d7";
      msg.textContent = "Password updated.";
      setTimeout(() => dlg.close(), 700);
    } catch (e) {
      msg.textContent = (e && e.message) ? e.message : "Could not update password.";
    }
  });
  if (typeof dlg.showModal === "function") dlg.showModal(); else dlg.setAttribute("open", "");
}

async function doLogout() {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } catch (e) {}
  state.currentUser = null;
  // Clear any onboarding timers + state so the next user doesn't inherit them.
  if (_onboardingState && _onboardingState.pollTimer) {
    clearInterval(_onboardingState.pollTimer);
  }
  _onboardingState = null;
  hideOnboardingOverlay();
  showAuthScreen();
}

// =====================================================================
// Forced 6-step onboarding overlay (gates dashboard for first-time users)
// =====================================================================
const ONBOARDING_TOTAL = 6;
let _onboardingState = null;

async function routeAfterAuth() {
  // Decide whether to show the dashboard or the onboarding overlay.
  // Always tear down the auth modal first so it can't sit on top of either.
  closeAuthModal();
  if (!state.currentUser) { showAuthScreen(); return; }
  if (state.currentUser.onboarding_complete) {
    hideOnboardingOverlay();
    showApp();
    bootApp();
    startPolling();
    return;
  }
  // First-time user — gate the dashboard behind the onboarding overlay.
  document.getElementById("auth-screen").style.display = "none";
  document.getElementById("workspace-nav").style.display = "none";
  const shell = document.querySelector(".shell"); if (shell) shell.style.display = "none";
  const startStep = Number(state.currentUser.onboarding_step || 0);
  // If the user is mid-flow (>= step 2) and we have no in-memory context
  // (page refresh), rehydrate from the existing assets/scans endpoints so
  // the user isn't stuck on "We lost track of your asset".
  if (startStep >= 2) {
    try { await rehydrateOnboardingContext(); } catch (_) {}
  }
  mountOnboarding(startStep);
}

async function rehydrateOnboardingContext() {
  _onboardingState = _onboardingState || { asset: null, scan: null, findings: [], pollTimer: null };
  if (_onboardingState.asset && _onboardingState.scan) return;
  try {
    const assets = await api("/api/assets");
    const list = Array.isArray(assets) ? assets : (assets.assets || assets.items || []);
    if (list.length && !_onboardingState.asset) {
      // Pick the most recently created asset as the onboarding subject.
      _onboardingState.asset = list.slice().sort((a, b) =>
        String(b.created_at || "").localeCompare(String(a.created_at || ""))
      )[0];
    }
  } catch (_) {}
  try {
    const scans = await api("/api/scans");
    const list = Array.isArray(scans) ? scans : (scans.scans || scans.items || []);
    if (list.length && !_onboardingState.scan) {
      const ourAsset = _onboardingState.asset?.id;
      const match = ourAsset ? list.find((s) => Number(s.asset_id) === Number(ourAsset)) : list[0];
      if (match) {
        _onboardingState.scan = match;
        _onboardingState.findings = Array.isArray(match.findings) ? match.findings : [];
      }
    }
  } catch (_) {}
}

function hideOnboardingOverlay() {
  const root = document.getElementById("onboarding-root");
  if (root) { root.hidden = true; root.innerHTML = ""; }
  document.body.style.overflow = "";
}

function mountOnboarding(startStep) {
  const root = document.getElementById("onboarding-root");
  if (!root) return;
  _onboardingState = _onboardingState || { asset: null, scan: null, findings: [], pollTimer: null };
  root.hidden = false;
  document.body.style.overflow = "hidden";
  try { window.scrollTo({ top: 0, behavior: "instant" }); } catch (_) { window.scrollTo(0, 0); }
  root.innerHTML = `
    <div class="onb-backdrop">
      <div class="onb-card" role="dialog" aria-modal="true" aria-labelledby="onb-title">
        <header class="onb-head">
          <div class="onb-progress">
            <div class="onb-progress-bar"><div class="onb-progress-fill" id="onb-progress-fill"></div></div>
            <div class="onb-progress-text" id="onb-progress-text">Step 1 of ${ONBOARDING_TOTAL}</div>
          </div>
          <a href="#" class="onb-skip" id="onb-skip" title="You can skip and come back later">Skip</a>
        </header>
        <div class="onb-body" id="onb-body"></div>
      </div>
    </div>
  `;
  document.getElementById("onb-skip").addEventListener("click", async (e) => {
    e.preventDefault();
    if (!confirm("Skip the guided tour? You can always come back later from settings.")) return;
    // Cancel any pending poll/advance timers so they can't fire after we close.
    if (_onboardingState?.pollTimer) { clearInterval(_onboardingState.pollTimer); _onboardingState.pollTimer = null; }
    if (_onboardingState?.advanceTimer) { clearTimeout(_onboardingState.advanceTimer); _onboardingState.advanceTimer = null; }
    try {
      await api("/api/onboarding/skip", { method: "POST" });
      if (state.currentUser) state.currentUser.onboarding_complete = true;
    } catch (_) {}
    hideOnboardingOverlay();
    showApp(); bootApp(); startPolling();
  });
  renderOnboardingStep(Math.max(0, Math.min(ONBOARDING_TOTAL, startStep || 0)));
}

function renderOnboardingStep(step) {
  const body = document.getElementById("onb-body");
  const fill = document.getElementById("onb-progress-fill");
  const text = document.getElementById("onb-progress-text");
  if (!body) return;
  const human = Math.min(step + 1, ONBOARDING_TOTAL);
  if (fill) fill.style.width = `${Math.round((human / ONBOARDING_TOTAL) * 100)}%`;
  if (text) text.textContent = `Step ${human} of ${ONBOARDING_TOTAL}`;

  switch (step) {
    case 0: return renderOnbWelcome(body);
    case 1: return renderOnbConnect(body);
    case 2: return renderOnbScan(body);
    case 3: return renderOnbFindings(body);
    case 4: return renderOnbRemediation(body);
    case 5: return renderOnbShare(body);
    case 6:
    default: return renderOnbDone(body);
  }
}

async function advanceOnboarding(step) {
  // Re-entrancy guard: if a transition is already in flight (API call,
  // flash animation, or a queued timeout), ignore further calls. Also
  // ignore no-op transitions to a step we've already rendered.
  if (!_onboardingState) {
    _onboardingState = { asset: null, scan: null, findings: [], pollTimer: null };
  }
  if (_onboardingState.advancing) return;
  if (Number(_onboardingState.currentStep) === Number(step)) return;
  _onboardingState.advancing = true;
  try {
    try {
      const res = await api("/api/onboarding/advance", {
        method: "POST",
        body: JSON.stringify({ step }),
      });
      if (state.currentUser) {
        state.currentUser.onboarding_step = res.step;
        state.currentUser.onboarding_complete = !!res.complete;
      }
    } catch (_) {}
    // Brief success flash then render the next step. Skip the flash for
    // step 0 (no prior step to celebrate) and the final done screen.
    await new Promise((resolve) => {
      const finish = () => {
        _onboardingState.currentStep = step;
        renderOnboardingStep(step);
        resolve();
      };
      if (step > 0 && step < ONBOARDING_TOTAL) {
        showStepCompletionFlash(step, finish);
      } else {
        finish();
      }
    });
  } finally {
    _onboardingState.advancing = false;
  }
}

function showStepCompletionFlash(nextStep, after) {
  const body = document.getElementById("onb-body");
  if (!body) { if (after) after(); return; }
  // Step labels for the flash. nextStep is the step we're advancing TO,
  // so the step we just completed is nextStep - 1 (1-indexed: nextStep).
  const labels = ["Welcome", "Site connected", "Scan complete", "Findings reviewed", "Report ready", "Share set up"];
  const justFinished = labels[nextStep - 1] || "Step complete";
  body.innerHTML = `
    <div class="onb-flash" role="status" aria-live="polite">
      <div class="onb-flash-check">✓</div>
      <div class="onb-flash-text">${escapeHtml(justFinished)}</div>
    </div>`;
  setTimeout(() => { if (after) after(); }, 850);
}

function renderOnbWelcome(body) {
  body.innerHTML = `
    <div class="onb-step onb-welcome onb-fade-in">
      <h2 id="onb-title">Welcome to SiteWatch</h2>
      <p class="onb-lead">5 minutes. One site. Your first security report.</p>
      <div class="onb-actions"><button type="button" class="primary-cta" id="onb-welcome-next">Get started</button></div>
    </div>`;
  document.getElementById("onb-welcome-next").addEventListener("click", () => advanceOnboarding(1));
}

function renderOnbConnect(body) {
  body.innerHTML = `
    <div class="onb-step onb-fade-in">
      <h2 id="onb-title">Connect a site</h2>
      <p class="onb-lead">Enter your site URL in the form below. We'll verify ownership in the next step.</p>
      <div class="onb-actions">
        <button type="button" class="primary-cta" id="onb-connect-open">Open connect form</button>
      </div>
      <p class="onb-hint" id="onb-connect-hint"></p>
    </div>`;
  const launch = () => {
    openConnectSiteWizard({
      onComplete: async (asset, info) => {
        if (asset) _onboardingState.asset = asset;
        // Only graduate to step 2 once the asset is verified — otherwise
        // the passive scan launcher has nothing trustworthy to hit.
        if (info && info.verified) {
          await advanceOnboarding(2);
        } else {
          const hint = document.querySelector("#onb-body .onb-hint");
          if (hint) hint.textContent = "Asset saved but not yet verified — finish ownership verification, then reopen the form to continue.";
        }
      },
    });
  };
  document.getElementById("onb-connect-open").addEventListener("click", launch);
  // Auto-open the wizard so the user lands directly on the URL input
  // instead of staring at a single button with no obvious next step.
  // Slight delay lets the onboarding step finish its fade-in animation.
  setTimeout(launch, 150);
}

function renderOnbScan(body) {
  const asset = _onboardingState.asset;
  body.innerHTML = `
    <div class="onb-step onb-fade-in">
      <h2 id="onb-title">Run your first scan</h2>
      <p class="onb-lead">Safe passive scan against <strong>${escapeHtml(asset?.name || asset?.root_hostname || "your site")}</strong>.</p>
      <div id="onb-scan-status" class="onb-scan-status">Ready when you are.</div>
      <div class="onb-actions">
        <button type="button" class="primary-cta" id="onb-scan-launch">Run scan</button>
      </div>
    </div>`;
  const btn = document.getElementById("onb-scan-launch");
  const status = document.getElementById("onb-scan-status");
  btn.addEventListener("click", async () => {
    if (!asset?.id) { status.textContent = "We lost track of your asset. Please go back and reconnect."; return; }
    btn.disabled = true; status.textContent = "Queueing scan…";
    try {
      const scan = await api("/api/scans", {
        method: "POST",
        body: JSON.stringify({
          asset_id: Number(asset.id),
          scanner: "builtin-passive",
          mode: "quick",
          scan_reason: "First scan from onboarding wizard.",
        }),
      });
      _onboardingState.scan = scan;
      status.textContent = `Scan #${scan.id} queued — waiting for results…`;
      pollOnbScan(scan.id, status);
    } catch (err) {
      const retry = async () => {
        const scan = await api("/api/scans", {
          method: "POST",
          body: JSON.stringify({
            asset_id: Number(asset.id),
            scanner: "builtin-passive",
            mode: "quick",
            scan_reason: "First scan from onboarding wizard.",
            acknowledge_waf_block: true,
          }),
        });
        _onboardingState.scan = scan;
        status.textContent = `Scan #${scan.id} queued — waiting for results…`;
        pollOnbScan(scan.id, status);
      };
      if (handleScanSubmitError(err, retry)) {
        status.textContent = "Scanner access needs to be authorized — see the dialog for next steps.";
      } else {
        status.textContent = `Couldn't start the scan: ${err.message}`;
      }
      btn.disabled = false;
    }
  });
}

function pollOnbScan(scanId, statusEl) {
  if (_onboardingState.pollTimer) clearInterval(_onboardingState.pollTimer);
  let ticks = 0;
  _onboardingState.pollTimer = setInterval(async () => {
    ticks += 1;
    try {
      const detail = await api(`/api/scans/${scanId}`);
      const s = (detail.status || "").toLowerCase();
      if (statusEl && !["completed", "failed", "errored", "cancelled"].includes(s)) {
        statusEl.textContent = `Scanning ${escapeHtml(_onboardingState.asset?.root_hostname || "your site")}…`;
      }
      if (["completed", "failed", "errored", "cancelled"].includes(s)) {
        clearInterval(_onboardingState.pollTimer);
        _onboardingState.pollTimer = null;
        _onboardingState.scan = detail;
        _onboardingState.findings = Array.isArray(detail.findings) ? detail.findings : [];
        // Momentum messaging — show the user that something happened and
        // hint at what's actionable before we transition to results reveal.
        if (statusEl) {
          const n = _onboardingState.findings.length;
          const noun = n === 1 ? "issue" : "issues";
          statusEl.innerHTML = `<span class="onb-momentum">✓ Scan complete — <strong>${n}</strong> ${noun} found${n ? ", all actionable" : ""}.</span>`;
        }
        // Pause briefly so the user sees the completion line, then advance.
        // Track the timeout so it can be cancelled if the user navigates away
        // (skip onboarding, manual transition, etc.).
        if (_onboardingState.advanceTimer) clearTimeout(_onboardingState.advanceTimer);
        _onboardingState.advanceTimer = setTimeout(() => {
          _onboardingState.advanceTimer = null;
          advanceOnboarding(3);
        }, 900);
      }
    } catch (_) {}
    if (ticks > 60) { // ~2 min hard cap
      clearInterval(_onboardingState.pollTimer);
      _onboardingState.pollTimer = null;
      if (statusEl) statusEl.innerHTML = `Scan is taking longer than expected. <a href="#" id="onb-scan-skip">Continue anyway →</a>`;
      document.getElementById("onb-scan-skip")?.addEventListener("click", (e) => { e.preventDefault(); advanceOnboarding(3); });
    }
  }, 2000);
}

// Compute aggregate risk profile from findings — used across results,
// report preview, and share screens to give a consistent business framing.
function computeRiskProfile(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  (findings || []).forEach((f) => {
    const s = (f.severity || "info").toLowerCase();
    if (counts[s] != null) counts[s] += 1;
  });
  let level = "Low", tone = "low", headline = "Low risk";
  if (counts.critical > 0) { level = "Critical"; tone = "critical"; headline = "Critical exposure"; }
  else if (counts.high > 0) { level = "High"; tone = "high"; headline = "High risk"; }
  else if (counts.medium > 0) { level = "Medium"; tone = "medium"; headline = "Moderate risk"; }
  else if (counts.low > 0) { level = "Low"; tone = "low"; headline = "Low risk"; }
  else { level = "Clean"; tone = "clean"; headline = "Clean baseline"; }
  const total = counts.critical + counts.high + counts.medium + counts.low + counts.info;
  const actionable = counts.critical + counts.high + counts.medium + counts.low;
  return { counts, level, tone, headline, total, actionable };
}

// Executive-summary copy: short, business-focused, varies by risk tone.
function executiveSummary(profile, hostname) {
  const site = hostname || "your site";
  if (profile.tone === "critical") {
    return `${site} has critical exposures that put data, customers, and uptime at immediate risk. Prioritize the items below before any release.`;
  }
  if (profile.tone === "high") {
    return `${site} shows high-impact weaknesses that an attacker could realistically exploit. Address these in the next sprint to reduce business risk.`;
  }
  if (profile.tone === "medium") {
    return `${site} has moderate gaps that weaken your security posture. Closing them improves customer trust and reduces compliance friction.`;
  }
  if (profile.tone === "low") {
    return `${site} looks healthy with only low-impact hardening opportunities. Quick wins below will tighten an already solid baseline.`;
  }
  return `${site} passed all checks in this scan. Maintain monitoring and re-scan after each release to keep this clean baseline.`;
}

function renderOnbFindings(body) {
  // "Results Reveal" — impact-based headline, business framing,
  // top 2-3 issues with risk explanations, single CTA.
  const findings = (_onboardingState.findings || []).slice().sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return (order[(a.severity || "").toLowerCase()] ?? 9) - (order[(b.severity || "").toLowerCase()] ?? 9);
  });
  const profile = computeRiskProfile(findings);
  const top = findings.slice(0, 3);
  const rows = top.length
    ? top.map((f) => `
        <li class="onb-finding sev-${escapeHtml((f.severity || "info").toLowerCase())}">
          <span class="onb-sev">${escapeHtml((f.severity || "info").toUpperCase())}</span>
          <div class="onb-finding-body">
            <div class="onb-finding-title">${escapeHtml(f.title || f.rule_id || "Untitled finding")}</div>
            <div class="onb-finding-label">Why it matters</div>
            <div class="onb-finding-why">${escapeHtml(impactExplanation(f))}</div>
          </div>
        </li>`).join("")
    : `<li class="onb-finding sev-info"><span class="onb-sev">CLEAN</span><div class="onb-finding-body"><div class="onb-finding-title">No exposures detected</div><div class="onb-finding-label">Why it matters</div><div class="onb-finding-why">Your site passed every check in this scan — a strong baseline to defend.</div></div></li>`;
  // Impact-based headline, not generic counts.
  const headline = profile.tone === "clean"
    ? "Your site looks clean"
    : profile.tone === "critical"
      ? "Critical exposures found"
      : profile.tone === "high"
        ? "Significant risks identified"
        : profile.tone === "medium"
          ? "Moderate risks identified"
          : "Hardening opportunities found";
  const subline = profile.actionable
    ? `${profile.actionable} actionable ${profile.actionable === 1 ? "finding" : "findings"} ranked by business impact.`
    : `Re-scan after every release to keep this baseline.`;
  body.innerHTML = `
    <div class="onb-step onb-fade-in">
      <div class="onb-eyebrow">Risk Level · <span class="onb-risk-pill onb-risk-${escapeHtml(profile.tone)}">${escapeHtml(profile.level)}</span></div>
      <h2 id="onb-title">${escapeHtml(headline)}</h2>
      <p class="onb-lead">${escapeHtml(subline)}</p>
      <ul class="onb-findings-list">${rows}</ul>
      <div class="onb-actions">
        <button type="button" class="primary-cta" id="onb-findings-next">See client-ready report</button>
      </div>
    </div>`;
  document.getElementById("onb-findings-next").addEventListener("click", () => advanceOnboarding(4));
}

// Business-impact one-liner per finding — emphasizes risk, exposure,
// and consequence rather than the technical defect.
function impactExplanation(f) {
  if (f.business_impact) return String(f.business_impact);
  if (f.short_description) return String(f.short_description);
  const s = (f.severity || "info").toLowerCase();
  const map = {
    critical: "Direct path to data loss, account takeover, or downtime — attackers can exploit this with little effort.",
    high: "Meaningfully expands your attack surface; commonly chained into account or data compromise.",
    medium: "Weakens defenses and erodes customer trust; often flagged in audits and security reviews.",
    low: "Minor gap with limited blast radius — quick win to tighten posture and pass compliance checks.",
    info: "No immediate risk, but worth knowing for future hardening.",
  };
  if (f.description) return String(f.description).slice(0, 160);
  return map[s] || "Detected weakness that warrants review.";
}

function renderOnbRemediation(body) {
  const scan = _onboardingState.scan || {};
  const findings = _onboardingState.findings || [];
  const profile = computeRiskProfile(findings);
  const hostname = _onboardingState.asset?.root_hostname || _onboardingState.asset?.name || "your site";
  const pdfHref = scan.id ? `/api/scans/${scan.id}/report.pdf` : null;
  // Find a representative top finding for the "Recommended Fix" preview.
  const sorted = findings.slice().sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return (order[(a.severity || "").toLowerCase()] ?? 9) - (order[(b.severity || "").toLowerCase()] ?? 9);
  });
  const lead = sorted[0];
  const recTitle = lead ? (lead.title || lead.rule_id || "Top finding") : "All clear";
  const recFix = lead
    ? (lead.recommendation || lead.remediation || "AI-generated remediation steps included in the full report.")
    : "No remediation needed for this scan. Maintain monitoring and re-scan after each release.";
  const dateStr = new Date().toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  body.innerHTML = `
    <div class="onb-step onb-fade-in">
      <div class="onb-eyebrow">Client-Ready Report Preview</div>
      <h2 id="onb-title">Your report is ready</h2>
      <p class="onb-lead">This is what consultants deliver in paid engagements — generated for you in one click.</p>
      <div class="onb-report-card">
        <div class="onb-report-head">
          <div>
            <div class="onb-report-title">Security Assessment</div>
            <div class="onb-report-sub">${escapeHtml(hostname)} · ${escapeHtml(dateStr)}</div>
          </div>
          <div class="onb-risk-badge onb-risk-${escapeHtml(profile.tone)}">
            <div class="onb-risk-badge-label">Risk Level</div>
            <div class="onb-risk-badge-value">${escapeHtml(profile.level)}</div>
          </div>
        </div>
        <div class="onb-report-stats">
          <div class="onb-stat sev-critical"><div class="onb-stat-num">${profile.counts.critical}</div><div class="onb-stat-lab">Critical</div></div>
          <div class="onb-stat sev-high"><div class="onb-stat-num">${profile.counts.high}</div><div class="onb-stat-lab">High</div></div>
          <div class="onb-stat sev-medium"><div class="onb-stat-num">${profile.counts.medium}</div><div class="onb-stat-lab">Medium</div></div>
          <div class="onb-stat sev-low"><div class="onb-stat-num">${profile.counts.low}</div><div class="onb-stat-lab">Low</div></div>
        </div>
        <div class="onb-report-section">
          <div class="onb-section-label">Executive Summary</div>
          <p class="onb-section-body">${escapeHtml(executiveSummary(profile, hostname))}</p>
        </div>
        <div class="onb-report-section">
          <div class="onb-section-label">Recommended Fix · ${escapeHtml(recTitle)}</div>
          <p class="onb-section-body">${escapeHtml(String(recFix).slice(0, 220))}</p>
        </div>
        <div class="onb-report-foot">Branded PDF · AI remediation per finding · Evidence included</div>
      </div>
      <div class="onb-actions">
        <button type="button" class="primary-cta" id="onb-rem-next">Continue</button>
      </div>
      ${pdfHref ? `<p class="onb-hint"><a href="${pdfHref}" target="_blank" rel="noreferrer">Download branded PDF</a></p>` : ""}
    </div>`;
  document.getElementById("onb-rem-next").addEventListener("click", () => advanceOnboarding(5));
}

function renderOnbShare(body) {
  const scan = _onboardingState.scan || {};
  // Single-handler state machine: 'init' opens the share modal once,
  // then transitions to 'shared' so the same button advances onboarding.
  // If we have no scan id, we're already in the 'shared' state.
  let shareState = scan.id ? "init" : "shared";
  const primaryLabel = scan.id ? "Create client share link" : "Continue";
  body.innerHTML = `
    <div class="onb-step onb-fade-in">
      <div class="onb-eyebrow">Deliver to your client</div>
      <h2 id="onb-title">Share like a consultant</h2>
      <p class="onb-lead" id="onb-share-lead">Send a scope-limited link — no login, expires on your terms.</p>
      <div class="onb-actions">
        <button type="button" class="primary-cta" id="onb-share-primary">${primaryLabel}</button>
      </div>
      <div class="onb-value-card" id="onb-share-value" hidden>
        <div class="onb-value-title">You can now send this report to a client or team member.</div>
        <div class="onb-value-sub">This is what consultants deliver in paid engagements — branded, scoped, and ready to hand off.</div>
      </div>
    </div>`;
  const btn = document.getElementById("onb-share-primary");
  const valueCard = document.getElementById("onb-share-value");
  btn.addEventListener("click", async () => {
    if (shareState === "init") {
      shareState = "shared";
      btn.textContent = "Continue";
      try { await openShareModal(scan.id); } catch (_) {}
      // Reveal business-value messaging after the share link exists.
      if (valueCard) valueCard.hidden = false;
      return;
    }
    advanceOnboarding(6);
  });
}

function renderOnbDone(body) {
  body.innerHTML = `
    <div class="onb-step onb-done onb-fade-in">
      <div class="onb-done-icon">✓</div>
      <h2 id="onb-title">You're set up like a pro</h2>
      <p class="onb-lead">You just produced a client-ready security report — the same deliverable consultants charge for.</p>
      <div class="onb-actions"><button type="button" class="primary-cta" id="onb-done-finish">Open dashboard</button></div>
    </div>`;
  document.getElementById("onb-done-finish").addEventListener("click", async () => {
    try {
      await api("/api/onboarding/skip", { method: "POST" });
    } catch (_) {}
    if (state.currentUser) state.currentUser.onboarding_complete = true;
    hideOnboardingOverlay();
    showApp(); bootApp(); startPolling();
  });
}

function setupAuthForms() {
  const loginForm = document.getElementById("login-form");
  const registerForm = document.getElementById("register-form");
  const authError = document.getElementById("auth-error");
  const showRegLink = document.getElementById("auth-show-register");
  const showLoginLink = document.getElementById("auth-show-login");
  const showLoginWrap = document.getElementById("auth-show-login-wrap");

  // Marketing CTAs → open the auth modal in the right mode.
  document.getElementById("mkt-signin-link")?.addEventListener("click", () => openAuthModal("login"));
  document.getElementById("mkt-cta-signin")?.addEventListener("click", () => openAuthModal("login"));
  document.getElementById("mkt-cta-signin-2")?.addEventListener("click", () => openAuthModal("login"));
  document.getElementById("mkt-signup-link")?.addEventListener("click", () => openAuthModal("register"));
  document.getElementById("mkt-cta-signup")?.addEventListener("click", () => openAuthModal("register"));
  // "Book a demo" CTAs route to the existing register flow — that's how
  // prospects start a guided walkthrough today. Keeping this consistent
  // avoids inventing a new contact channel.
  document.getElementById("mkt-cta-demo")?.addEventListener("click", () => openAuthModal("register"));
  document.getElementById("mkt-cta-demo-2")?.addEventListener("click", () => openAuthModal("register"));
  document.getElementById("auth-modal-close")?.addEventListener("click", closeAuthModal);
  document.getElementById("auth-modal")?.addEventListener("click", (e) => {
    if (e.target.id === "auth-modal") closeAuthModal();
  });

  // "More" dropdown items navigate via the same scroll behavior as tabs.
  document.querySelectorAll(".workspace-more-item[data-nav-target]").forEach((item) => {
    item.addEventListener("click", (e) => {
      e.preventDefault();
      navigateTo(item.dataset.navTarget);
      const more = document.getElementById("workspace-more");
      if (more) more.removeAttribute("open");
    });
  });

  // Step 8 — Tasks tab. Hooks the top-nav click so visiting the tab
  // triggers a fresh fetch (state can change due to background scans
  // completing the verification loop).
  const tasksTab = document.querySelector('.workspace-tab[data-nav-target="section-tasks"]');
  if (tasksTab) {
    tasksTab.addEventListener("click", (e) => {
      e.preventDefault();
      navigateTo("section-tasks");
      loadAndRenderTasks();
    });
  }
  // Quick-filter chips inside the Tasks section.
  document.querySelectorAll('#tasks-filters [data-task-filter]').forEach((chip) => {
    chip.addEventListener("click", () => {
      TASKS_STATE.activeFilter = chip.dataset.taskFilter || "";
      document.querySelectorAll('#tasks-filters [data-task-filter]').forEach((c) => {
        c.setAttribute("aria-pressed", c === chip ? "true" : "false");
      });
      loadAndRenderTasks();
    });
  });

  showRegLink?.addEventListener("click", (e) => {
    e.preventDefault();
    loginForm.style.display = "none";
    showRegLink.parentElement.style.display = "none";
    registerForm.style.display = "";
    showLoginWrap.style.display = "";
    authError.style.display = "none";
    const t = document.getElementById("auth-modal-title"); if (t) t.textContent = "Create your account";
  });

  // Forgot-password flow ────────────────────────────────────────────
  // Three sub-views inside the same modal: login (default), forgot
  // (request a reset link), reset (consume a token from the URL).
  // We swap visibility instead of building a new modal so the existing
  // open/close machinery and styles keep working unchanged.
  const forgotForm = document.getElementById("forgot-form");
  const resetForm = document.getElementById("reset-form");
  const showForgotLink = document.getElementById("auth-show-forgot");
  const forgotBackLink = document.getElementById("forgot-back");
  const forgotBackWrap = document.getElementById("forgot-back-wrap");
  const showRegisterWrap = document.getElementById("auth-show-register-wrap");

  function _hideAllAuthForms() {
    if (loginForm) loginForm.style.display = "none";
    if (registerForm) registerForm.style.display = "none";
    if (forgotForm) forgotForm.style.display = "none";
    if (resetForm) resetForm.style.display = "none";
    if (showRegisterWrap) showRegisterWrap.style.display = "none";
    if (showLoginWrap) showLoginWrap.style.display = "none";
    if (forgotBackWrap) forgotBackWrap.style.display = "none";
    if (authError) authError.style.display = "none";
  }
  function _showLoginView() {
    _hideAllAuthForms();
    if (loginForm) loginForm.style.display = "";
    if (showRegisterWrap) showRegisterWrap.style.display = "";
    const t = document.getElementById("auth-modal-title");
    if (t) t.textContent = "Sign in";
  }
  function _showForgotView() {
    _hideAllAuthForms();
    if (forgotForm) forgotForm.style.display = "";
    if (forgotBackWrap) forgotBackWrap.style.display = "";
    const t = document.getElementById("auth-modal-title");
    if (t) t.textContent = "Reset your password";
  }
  function _showResetView(token) {
    _hideAllAuthForms();
    if (resetForm) resetForm.style.display = "";
    const tokenField = document.getElementById("reset-token");
    if (tokenField) tokenField.value = token || "";
    const t = document.getElementById("auth-modal-title");
    if (t) t.textContent = "Choose a new password";
  }

  showForgotLink?.addEventListener("click", (e) => {
    e.preventDefault();
    _showForgotView();
  });
  forgotBackLink?.addEventListener("click", (e) => {
    e.preventDefault();
    _showLoginView();
  });

  forgotForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (authError) authError.style.display = "none";
    const emailField = document.getElementById("forgot-email");
    const email = (emailField?.value || "").trim();
    const submitBtn = forgotForm.querySelector("[type=submit]");
    const originalLabel = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "Sending…"; }
    try {
      const res = await fetch("/api/auth/forgot-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ email }),
      });
      const payload = await res.json().catch(() => ({}));
      // Always show the generic confirmation — the API never reveals
      // whether the email matched, and neither do we.
      if (authError) {
        authError.style.color = "var(--ok, #16a34a)";
        authError.textContent = payload.message || "If an account exists for that email, a reset link has been sent.";
        authError.style.display = "";
      }
      if (emailField) emailField.value = "";
    } catch (err) {
      if (authError) {
        authError.style.color = "";
        authError.textContent = "Could not contact the server. Please try again.";
        authError.style.display = "";
      }
    } finally {
      if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = originalLabel; }
    }
  });

  resetForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (authError) { authError.style.color = ""; authError.style.display = "none"; }
    const token = (document.getElementById("reset-token")?.value || "").trim();
    const pw1 = (document.getElementById("reset-new-password")?.value || "");
    const pw2 = (document.getElementById("reset-confirm-password")?.value || "");
    if (pw1.length < 8) {
      if (authError) { authError.textContent = "Password must be at least 8 characters."; authError.style.display = ""; }
      return;
    }
    if (pw1 !== pw2) {
      if (authError) { authError.textContent = "Passwords don't match."; authError.style.display = ""; }
      return;
    }
    const submitBtn = resetForm.querySelector("[type=submit]");
    const originalLabel = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "Updating…"; }
    try {
      const res = await fetch("/api/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ token, new_password: pw1 }),
      });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok || !payload.ok) {
        const msg = (payload.error && payload.error.message)
          || payload.message
          || "Could not reset password. The link may have expired.";
        if (authError) { authError.textContent = msg; authError.style.display = ""; }
        if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = originalLabel; }
        return;
      }
      // Success: scrub the reset token from the URL (both ?reset_token=
      // query and #reset_token= fragment) so a refresh doesn't try to
      // reset again, then drop into the login view with a friendly
      // success message.
      try {
        const url = new URL(window.location.href);
        url.searchParams.delete("reset_token");
        url.hash = "";
        window.history.replaceState({}, "", url.toString());
      } catch (_) {}
      _showLoginView();
      if (authError) {
        authError.style.color = "var(--ok, #16a34a)";
        authError.textContent = payload.message || "Password updated. Sign in with your new password.";
        authError.style.display = "";
      }
    } catch (err) {
      if (authError) { authError.textContent = "Could not contact the server. Please try again."; authError.style.display = ""; }
      if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = originalLabel; }
    }
  });

  // If the page was opened via a reset link, open the auth modal
  // directly into the reset view. Tokens are issued in the URL
  // *fragment* (#reset_token=…) so they never reach the server and
  // never land in HTTP/proxy access logs. Legacy ?reset_token= query
  // tokens are still honored in case an older email link is clicked.
  // Done last so the listeners above are wired before the modal is shown.
  try {
    let resetToken = null;
    const hash = window.location.hash || "";
    if (hash.length > 1) {
      const hashParams = new URLSearchParams(
        hash.charAt(0) === "#" ? hash.slice(1) : hash,
      );
      resetToken = hashParams.get("reset_token");
    }
    if (!resetToken) {
      const params = new URLSearchParams(window.location.search);
      resetToken = params.get("reset_token");
    }
    if (resetToken) {
      // Strip the token from the visible URL immediately so it
      // doesn't sit in the address bar / get bookmarked / leak via
      // Referer if the user clicks an outbound link.
      try {
        const cleanUrl = new URL(window.location.href);
        cleanUrl.searchParams.delete("reset_token");
        cleanUrl.hash = "";
        window.history.replaceState({}, "", cleanUrl.toString());
      } catch (_) {}
      openAuthModal("login");
      _showResetView(resetToken);
    }
  } catch (_) {}

  showLoginLink?.addEventListener("click", (e) => {
    e.preventDefault();
    registerForm.style.display = "none";
    showLoginWrap.style.display = "none";
    loginForm.style.display = "";
    showRegLink.parentElement.style.display = "";
    authError.style.display = "none";
    const t = document.getElementById("auth-modal-title"); if (t) t.textContent = "Sign in";
  });

  loginForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    authError.style.display = "none";
    const email = document.getElementById("auth-email").value;
    const password = document.getElementById("auth-password").value;
    const submitBtn = loginForm.querySelector("[type=submit]");
    const originalLabel = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "Signing in…"; }
    try {
      await doLogin(email, password);
      await routeAfterAuth();
    } catch (err) {
      authError.textContent = err.message;
      authError.style.display = "";
      if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = originalLabel; }
    }
  });

  registerForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    authError.style.display = "none";
    const name = document.getElementById("reg-name").value;
    const email = document.getElementById("reg-email").value;
    const password = document.getElementById("reg-password").value;
    const submitBtn = registerForm.querySelector("[type=submit]");
    const originalLabel = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = "Creating account…"; }
    try {
      await doRegister(name, email, password);
      await routeAfterAuth();
    } catch (err) {
      authError.textContent = err.message;
      authError.style.display = "";
      if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = originalLabel; }
    }
  });
}

async function loadTeamDashboard() {
  try {
    const data = await api("/api/team-dashboard");
    const container = document.getElementById("team-dashboard-cards");
    if (!container) return;
    container.innerHTML = [
      { label: "My findings", value: data.my_findings ?? 0 },
      { label: "Unassigned", value: data.unassigned ?? 0 },
      { label: "Team backlog", value: data.team_backlog ?? 0 },
      { label: "Needs verification", value: data.needs_verification ?? 0 },
    ].map((s) => `<div class="team-stat-card"><div class="stat-value">${s.value}</div><div class="stat-label">${escapeHtml(s.label)}</div></div>`).join("");
  } catch (e) {}
}

async function loadAuditLog(actionType) {
  try {
    let url = "/api/audit-log?limit=100";
    if (actionType) url += `&action_type=${encodeURIComponent(actionType)}`;
    const data = await api(url);
    const container = document.getElementById("audit-log-list");
    if (!container) return;
    const entries = data.items || data.entries || data.audit_log || [];
    if (!entries.length) {
      container.innerHTML = '<p style="color:var(--muted);font-size:0.8rem">No audit entries yet.</p>';
      return;
    }
    container.innerHTML = entries.map((e) => {
      const dt = new Date(e.created_at).toLocaleString();
      const rawMeta = e.metadata || e.metadata_json || {};
      const meta = typeof rawMeta === "string" ? (() => { try { return JSON.parse(rawMeta); } catch { return {}; } })() : rawMeta;
      const details = Object.entries(meta).filter(([k]) => !["actor_name"].includes(k)).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join(", ");
      return `<div class="audit-entry"><span class="audit-time">${escapeHtml(dt)}</span><span class="audit-actor">${escapeHtml(e.actor_name || "system")}</span><span class="audit-action">${escapeHtml(e.action_type)} on ${escapeHtml(e.entity_type)} #${e.entity_id}${details ? " — " + escapeHtml(details) : ""}</span></div>`;
    }).join("");
  } catch (e) {}
}

async function loadTeamUsers() {
  if (!hasPermission("user.manage")) return;
  try {
    const data = await api("/api/users");
    state.teamUsers = data.users || [];
    renderTeamUsers();
  } catch (e) {}
}

let _systemHealthCache = null;

async function loadSystemHealthSummary() {
  const summary = document.getElementById("system-health-summary");
  if (!summary) return null;
  try {
    const data = await api("/api/admin/system-health");
    _systemHealthCache = data;
    const q = data.job_queue || {};
    const deps = data.binary_dependencies || [];
    const tpl = data.nuclei_templates || null;
    const fmtTime = (s) => s ? new Date(s).toLocaleString() : "—";
    const queueCard = `
      <article class="diag-card">
        <div class="diag-head"><strong>Job queue</strong>
          <span class="diag-pill ${q.failed > 0 ? "diag-fail" : "diag-ok"}">${q.failed || 0} failed</span>
        </div>
        <div class="diag-grid">
          <div class="diag-row"><span>Queued</span><strong>${q.queued || 0}</strong></div>
          <div class="diag-row"><span>Running</span><strong>${q.running || 0}</strong></div>
          <div class="diag-row"><span>Completed</span><strong>${q.completed || 0}</strong></div>
          <div class="diag-row"><span>Cancelled</span><strong>${q.cancelled || 0}</strong></div>
          <div class="diag-row"><span>Oldest queued</span><span class="muted">${fmtTime(q.oldest_queued_at)}</span></div>
        </div>
        ${(q.recent_failures || []).length ? `
          <div style="margin-top:0.5rem">
            <div class="muted" style="font-size:0.72rem;margin-bottom:0.2rem">Recent failures</div>
            ${q.recent_failures.map((f) => `
              <div class="diag-row"><span>#${f.job_id} ${escapeHtml(f.type || "")}</span>
                <code style="font-size:0.7rem">${escapeHtml((f.error || "").slice(0,140))}</code>
                <span class="muted" style="font-size:0.7rem">${escapeHtml(f.at || "")}</span>
              </div>`).join("")}
          </div>` : ""}
      </article>`;
    const depsCard = `
      <article class="diag-card">
        <div class="diag-head"><strong>System dependencies</strong>
          <span class="diag-pill ${deps.some((d) => !d.available) ? "diag-fail" : "diag-ok"}">
            ${deps.filter((d) => d.available).length}/${deps.length} present
          </span>
        </div>
        <div class="diag-grid">
          ${deps.map((d) => `
            <div class="diag-row">
              <span>${escapeHtml(d.name)}</span>
              ${d.available
                ? `<code style="font-size:0.7rem">${escapeHtml(d.path)}</code>`
                : `<span class="diag-pill diag-fail">missing</span>`}
            </div>`).join("")}
          ${tpl ? `
            <div class="diag-row"><span>Nuclei templates</span><strong>${tpl.templates_loaded ?? 0}</strong></div>
            <div class="diag-row"><span>Last bootstrap</span><span class="muted" style="font-size:0.72rem">${escapeHtml(tpl.last_bootstrap_attempt || "—")} · ${escapeHtml(tpl.last_bootstrap_result || "—")}</span></div>
          ` : ""}
        </div>
      </article>`;
    summary.innerHTML = queueCard + depsCard;
    return data;
  } catch (err) {
    summary.innerHTML = `<p class="muted" style="font-size:0.78rem">Could not load system health: ${escapeHtml(err.message || String(err))}</p>`;
    return null;
  }
}

async function loadScannerDiagnostics() {
  const data = (await loadSystemHealthSummary()) || _systemHealthCache;
  const list = document.getElementById("scanner-diagnostics-list");
  if (!list) return;
  list.innerHTML = '<p class="muted" style="font-size:0.78rem">Loading scanner diagnostics…</p>';
  try {
    if (!data) throw new Error("system health unavailable");
    const tpl = data.nuclei_templates || null;
    const scanners = (data.scanners || []).map((s) => ({
      ...s,
      missing_deps: s.missing_dependencies || s.missing_deps || [],
      partial_rate: (s.total_runs && s.total_runs > 0)
        ? ((s.partial || 0) / s.total_runs)
        : null,
      nuclei: s.id === "nuclei" ? tpl : null,
    }));
    if (!scanners.length) {
      list.innerHTML = '<p class="muted" style="font-size:0.78rem">No scanner data available yet.</p>';
      return;
    }
    list.innerHTML = scanners.map((s) => {
      const avail = s.available
        ? `<span class="diag-pill diag-ok">available</span>`
        : `<span class="diag-pill diag-fail">unavailable</span>`;
      const partialPct = (s.partial_rate != null) ? `${(s.partial_rate * 100).toFixed(1)}%` : "—";
      const avg = s.avg_duration_ms != null ? `${Math.round(s.avg_duration_ms)} ms` : "—";
      const fail = s.last_failure
        ? `<div class="diag-row"><span>Last failure</span><code>${escapeHtml(s.last_failure.message || "")}</code><span class="muted" style="font-size:0.7rem">${escapeHtml(s.last_failure.timestamp || s.last_failure.at || "")}</span></div>`
        : `<div class="diag-row"><span>Last failure</span><span class="muted">none recorded</span></div>`;
      const success = s.last_success
        ? `<div class="diag-row"><span>Last success</span><span class="muted" style="font-size:0.72rem">scan #${s.last_success.scan_id} · ${escapeHtml(s.last_success.at || "")}</span></div>`
        : `<div class="diag-row"><span>Last success</span><span class="muted">none recorded</span></div>`;
      const nucleiExtra = s.nuclei
        ? `<div class="diag-row"><span>Templates loaded</span><strong>${s.nuclei.templates_loaded ?? 0}</strong></div>
           <div class="diag-row"><span>Last bootstrap</span><span>${escapeHtml(s.nuclei.last_bootstrap_attempt || "—")} · ${escapeHtml(s.nuclei.last_bootstrap_result || "—")}</span></div>
           ${(s.nuclei.excluded_patterns || []).length ? `<div class="diag-row"><span>Excluded</span><span class="muted">${escapeHtml((s.nuclei.excluded_patterns || []).join(", "))}</span></div>` : ""}
           ${s.nuclei.batch_size ? `<div class="diag-row"><span>Batch size</span><span>${s.nuclei.batch_size}</span></div>` : ""}`
        : "";
      const missing = (s.missing_deps || []).length
        ? `<div class="diag-row"><span>Missing deps</span><span class="diag-pill diag-fail">${escapeHtml((s.missing_deps || []).join(", "))}</span></div>`
        : "";
      return `
        <article class="diag-card">
          <div class="diag-head">
            <strong>${escapeHtml(scannerLabel(s.id))}</strong>
            ${avail}
          </div>
          <div class="diag-grid">
            <div class="diag-row"><span>Installed path</span><code>${escapeHtml(s.installed_path || "—")}</code></div>
            <div class="diag-row"><span>Avg duration (last 50)</span><strong>${avg}</strong></div>
            <div class="diag-row"><span>Partial rate</span><strong>${partialPct}</strong></div>
            ${success}
            ${missing}
            ${nucleiExtra}
            ${fail}
          </div>
        </article>
      `;
    }).join("");
  } catch (err) {
    list.innerHTML = `<p class="muted" style="font-size:0.78rem">Could not load diagnostics: ${escapeHtml(err.message || String(err))}</p>`;
  }
}

function renderTeamUsers() {
  const container = document.getElementById("users-list");
  if (!container) return;
  if (!state.teamUsers.length) {
    container.innerHTML = '<p style="color:var(--muted);font-size:0.8rem">No users.</p>';
    return;
  }
  container.innerHTML = state.teamUsers.map((u) => {
    const opts = ["super_admin","admin","analyst","developer","viewer"]
      .map((r) => `<option value="${r}"${r === u.role ? " selected" : ""}>${escapeHtml(roleLabel(r))}</option>`).join("");
    const company = u.client_name || u.company || u.tenant || "";
    const status = (u.is_active === false || String(u.is_active) === "0") ? "Suspended" : "Active";
    return `<div class="user-card"><div><div class="user-name">${escapeHtml(u.name)}</div><div class="user-email">${escapeHtml(u.email)}</div>${company ? `<div class="user-company" style="font-size:0.7rem;color:var(--muted)">${escapeHtml(company)}</div>` : ""}</div><span class="user-role-badge role-${escapeHtml(String(u.role || "").toLowerCase())}">${escapeHtml(roleLabel(u.role))}</span><span class="user-status" style="font-size:0.7rem;color:var(--muted);margin-right:0.5rem">${escapeHtml(status)}</span><div class="user-actions"><select class="scan-select" data-uid="${u.id}" style="font-size:0.72rem;padding:0.1rem 0.3rem">${opts}</select><button class="btn-sm js-delete-user" data-uid="${u.id}" style="font-size:0.68rem">Delete</button></div></div>`;
  }).join("");
  container.querySelectorAll("select[data-uid]").forEach((sel) => {
    sel.addEventListener("change", async () => {
      try {
        await api(`/api/users/${sel.dataset.uid}/update`, { method: "POST", body: JSON.stringify({ role: sel.value }) });
        flash("Role updated");
        loadTeamUsers();
      } catch (err) { flash(err.message, true); }
    });
  });
  container.querySelectorAll(".js-delete-user").forEach((btn) => {
    btn.addEventListener("click", async () => {
      // Phase 10 — dangerous-action audit. Plain confirm("Delete this
      // user?") was too casual for an action that removes a teammate's
      // access and audit attribution. Show the specific user being
      // deleted and require typed-email confirmation to match the
      // pattern used for company/user purge elsewhere in this file.
      const card = btn.closest(".user-card");
      const email = card?.querySelector(".user-email")?.textContent?.trim() || "";
      const name = card?.querySelector(".user-name")?.textContent?.trim() || "this user";
      const typed = prompt(
        `Delete ${name} (${email})?\n\nThis removes the user and their sessions; audit log entries are preserved.\n\nType the email exactly to confirm:`
      );
      if (typed === null) return;
      if (typed.trim().toLowerCase() !== email.trim().toLowerCase()) {
        flash("Email did not match — user not deleted.", true);
        return;
      }
      try {
        await api(`/api/users/${btn.dataset.uid}/delete`, { method: "POST" });
        flash("User deleted");
        loadTeamUsers();
      } catch (err) { flash(err.message, true); }
    });
  });
}

function setupTeamSection() {
  document.getElementById("audit-action-filter")?.addEventListener("change", (e) => {
    loadAuditLog(e.target.value);
  });
  document.getElementById("audit-refresh-btn")?.addEventListener("click", () => {
    const filter = document.getElementById("audit-action-filter")?.value || "";
    loadAuditLog(filter);
  });
  document.getElementById("add-user-btn")?.addEventListener("click", () => {
    const name = prompt("Full name:");
    if (!name) return;
    const email = prompt("Email:");
    if (!email) return;
    const password = prompt("Password:");
    if (!password) return;
    const role = prompt("Role (admin/analyst/developer/viewer):", "viewer");
    if (!role) return;
    api("/api/users", { method: "POST", body: JSON.stringify({ name, email, password, role }) })
      .then(() => { flash("User created"); loadTeamUsers(); })
      .catch((err) => flash(err.message, true));
  });
}

function populateUserSelectors() {
  document.querySelectorAll("select.js-user-select").forEach((sel) => {
    const current = sel.value;
    sel.innerHTML = '<option value="">Unassigned</option>' +
      state.teamUsers.map((u) => `<option value="${u.id}"${String(u.id) === current ? " selected" : ""}>${escapeHtml(u.name)}</option>`).join("");
  });
}

function bootApp() {
  loadData()
    .then(() => Promise.all([handleShareLink(), loadSchedules(), loadAlerts(), loadIntegrations(), loadRemediationSummary(), loadNotificationChannels(), loadTeamDashboard(), loadAuditLog(""), loadTeamUsers()]))
    .catch((error) => flash(error.message, true));
}

let _pollInterval = null;
let _visibilityHooked = false;
function _backgroundRefresh() {
  _backgroundOps++;
  Promise.allSettled([loadData(), loadAlerts()]).finally(() => {
    _backgroundOps = Math.max(0, _backgroundOps - 1);
  });
}
function startPolling() {
  if (_pollInterval) return;
  _pollInterval = window.setInterval(() => {
    if (!state.currentUser) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    _backgroundRefresh();
  }, 30000);
  if (!_visibilityHooked && typeof document !== "undefined") {
    _visibilityHooked = true;
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState !== "visible") return;
      if (!state.currentUser) return;
      _backgroundRefresh();
    });
  }
}

setupAuthForms();
setupTeamSection();

// ---------------- Clients tab (multi-tenant admin) ----------------

let _clientsState = { clients: [], selectedId: null, members: [], assignedAssets: [] };

async function _clientsApi(path, opts) {
  opts = opts || {};
  opts.headers = Object.assign({"Content-Type": "application/json"}, opts.headers || {});
  opts.credentials = "same-origin";
  const r = await fetch(path, opts);
  let body = null; try { body = await r.json(); } catch (e) {}
  return { ok: r.ok, status: r.status, body };
}

async function loadClients() {
  const r = await _clientsApi("/api/clients");
  if (r.ok) {
    _clientsState.clients = r.body.clients || [];
    renderClientsList();
  }
}

function renderClientsList() {
  const el = document.getElementById("clients-list");
  if (!el) return;
  if (!_clientsState.clients.length) {
    el.innerHTML = '<div class="empty-state">No clients yet. Create one above to start onboarding tenants.</div>';
    return;
  }
  el.innerHTML = _clientsState.clients.map((c) => {
    const sel = c.id === _clientsState.selectedId ? " style=\"outline:1px solid #2563eb\"" : "";
    return `<div class="user-card"${sel}><div><div class="user-name">${escapeHtml(c.name)}</div><div class="user-email">id #${c.id} · created ${escapeHtml(c.created_at || "")}</div></div><div class="user-actions"><button class="btn-sm js-client-open" data-cid="${c.id}">Manage</button> <button class="btn-sm js-client-share" data-cid="${c.id}" data-cname="${escapeHtml(c.name)}">Share portal</button></div></div>`;
  }).join("");
  el.querySelectorAll(".js-client-open").forEach((b) => {
    b.addEventListener("click", () => openClientDetail(parseInt(b.dataset.cid, 10)));
  });
  el.querySelectorAll(".js-client-share").forEach((b) => {
    b.addEventListener("click", () => openShareModalScoped({
      scopeType: "client",
      scopeId: parseInt(b.dataset.cid, 10),
      label: b.dataset.cname || `Client #${b.dataset.cid}`,
    }));
  });
}

async function openClientDetail(cid) {
  _clientsState.selectedId = cid;
  renderClientsList();
  const panel = document.getElementById("client-detail-panel");
  panel.style.display = "block";
  const c = _clientsState.clients.find((x) => x.id === cid);
  document.getElementById("client-detail-title").textContent = "Client: " + (c ? c.name : "#" + cid);
  document.getElementById("client-invite-result").style.display = "none";
  await Promise.all([loadClientMembers(cid), loadClientAssets(cid), loadClientBranding(cid)]);
}

async function loadClientBranding(cid) {
  const r = await _clientsApi(`/api/clients/${cid}/branding`);
  if (!r.ok) return;
  const b = (r.body && r.body.branding) || {};
  document.getElementById("cb-company").value = b.company_name || "";
  document.getElementById("cb-footer").value = b.footer_text || "";
  // Empty stored color = inherit from workspace; checkbox state mirrors that.
  document.getElementById("cb-primary").value = b.primary_color || "#2563eb";
  document.getElementById("cb-accent").value = b.accent_color || "#60a5fa";
  document.getElementById("cb-primary-inherit").checked = !b.primary_color;
  document.getElementById("cb-accent-inherit").checked = !b.accent_color;
  _clientsState.brandingLogo = b.logo_data_url || "";
  const prev = document.getElementById("cb-logo-preview");
  const img = document.getElementById("cb-logo-img");
  if (b.logo_data_url) { img.src = b.logo_data_url; prev.style.display = "block"; }
  else { prev.style.display = "none"; img.removeAttribute("src"); }
  document.getElementById("cb-status").textContent = "";
}

async function loadClientMembers(cid) {
  const r = await _clientsApi(`/api/clients/${cid}/members`);
  const list = document.getElementById("client-members-list");
  if (!r.ok) { list.innerHTML = '<div class="empty-state">Failed to load members.</div>'; return; }
  _clientsState.members = r.body.members || [];
  if (!_clientsState.members.length) {
    list.innerHTML = '<div class="empty-state">No members invited yet.</div>';
    return;
  }
  list.innerHTML = _clientsState.members.map((m) => {
    const status = m.revoked ? '<span class="user-role-badge" style="background:#7f1d1d;color:#fecaca">revoked</span>' : (m.accepted_at ? '<span class="user-role-badge" style="background:#064e3b;color:#a7f3d0">active</span>' : '<span class="user-role-badge" style="background:#1e3a8a;color:#bfdbfe">pending</span>');
    const actions = m.revoked ? '' : `<button class="btn-sm js-revoke-member" data-mid="${m.id}">Revoke</button>`;
    return `<div class="user-card"><div><div class="user-name">${escapeHtml(m.email)}</div><div class="user-email">${escapeHtml(m.role || "client_viewer")} · invited ${escapeHtml(m.invited_at || "")}</div></div><div class="user-actions">${status}${actions}</div></div>`;
  }).join("");
  list.querySelectorAll(".js-revoke-member").forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm("Revoke this client member's access?")) return;
      const mid = parseInt(b.dataset.mid, 10);
      const rr = await _clientsApi(`/api/clients/${cid}/members/${mid}/revoke`, { method: "POST", body: "{}" });
      if (rr.ok) loadClientMembers(cid);
      else alert((rr.body && rr.body.error && rr.body.error.message) || "Revoke failed");
    });
  });
}

async function loadClientAssets(cid) {
  // Use the existing all-assets endpoint and partition by client_id locally.
  const r = await _clientsApi("/api/assets");
  const allAssets = (r.ok && r.body.assets) ? r.body.assets : [];
  const assigned = allAssets.filter((a) => Number(a.client_id) === cid);
  const unassigned = allAssets.filter((a) => !a.client_id);
  _clientsState.assignedAssets = assigned;
  const aEl = document.getElementById("client-assigned-assets");
  if (!assigned.length) {
    aEl.innerHTML = '<div class="empty-state">No assets assigned to this client.</div>';
  } else {
    aEl.innerHTML = assigned.map((a) => `<div class="user-card"><div><div class="user-name">${escapeHtml(a.name)}</div><div class="user-email">${escapeHtml(a.base_url || "")}</div></div><div class="user-actions"><button class="btn-sm js-unassign-asset" data-aid="${a.id}">Unassign</button></div></div>`).join("");
    aEl.querySelectorAll(".js-unassign-asset").forEach((b) => {
      b.addEventListener("click", async () => {
        const aid = parseInt(b.dataset.aid, 10);
        const rr = await _clientsApi(`/api/assets/${aid}/assign-client`, { method: "POST", body: JSON.stringify({ client_id: null }) });
        if (rr.ok) loadClientAssets(cid);
        else alert((rr.body && rr.body.error && rr.body.error.message) || "Unassign failed");
      });
    });
  }
  const sel = document.getElementById("client-assign-asset-select");
  if (!unassigned.length) {
    sel.innerHTML = '<option value="">— No unassigned assets —</option>';
  } else {
    sel.innerHTML = '<option value="">Select an asset…</option>' + unassigned.map((a) => `<option value="${a.id}">${escapeHtml(a.name)} (${escapeHtml(a.base_url || "")})</option>`).join("");
  }
}

function initClientsTab() {
  const createBtn = document.getElementById("client-create-btn");
  if (createBtn) {
    createBtn.addEventListener("click", async () => {
      const name = document.getElementById("client-new-name").value.trim();
      if (!name) return;
      const r = await _clientsApi("/api/clients", { method: "POST", body: JSON.stringify({ name }) });
      if (r.ok) {
        document.getElementById("client-new-name").value = "";
        await loadClients();
      } else {
        alert((r.body && r.body.error && r.body.error.message) || "Failed to create client");
      }
    });
  }
  const refreshBtn = document.getElementById("clients-refresh-btn");
  if (refreshBtn) refreshBtn.addEventListener("click", () => loadClients());
  const inviteBtn = document.getElementById("client-invite-btn");
  if (inviteBtn) {
    inviteBtn.addEventListener("click", async () => {
      const cid = _clientsState.selectedId;
      if (!cid) return;
      const email = document.getElementById("client-invite-email").value.trim();
      if (!email) return;
      const r = await _clientsApi(`/api/clients/${cid}/invite`, { method: "POST", body: JSON.stringify({ email }) });
      if (r.ok) {
        document.getElementById("client-invite-email").value = "";
        const box = document.getElementById("client-invite-result");
        box.style.display = "block";
        const link = r.body.invite_link || "";
        box.innerHTML = `Invite link (copy & send to client):<br><a href="${escapeHtml(link)}" style="color:#7dd3fc">${escapeHtml(link)}</a>`;
        loadClientMembers(cid);
      } else {
        alert((r.body && r.body.error && r.body.error.message) || "Invite failed");
      }
    });
  }
  const assignBtn = document.getElementById("client-assign-asset-btn");
  if (assignBtn) {
    assignBtn.addEventListener("click", async () => {
      const cid = _clientsState.selectedId;
      if (!cid) return;
      const aid = parseInt(document.getElementById("client-assign-asset-select").value, 10);
      if (!aid) return;
      const r = await _clientsApi(`/api/assets/${aid}/assign-client`, { method: "POST", body: JSON.stringify({ client_id: cid }) });
      if (r.ok) loadClientAssets(cid);
      else alert((r.body && r.body.error && r.body.error.message) || "Assign failed");
    });
  }
  initClientBrandingControls();
  loadClients();
}

const _MAX_LOGO_BYTES = 512 * 1024;

function initClientBrandingControls() {
  const fileInput = document.getElementById("cb-logo");
  const clearBtn = document.getElementById("cb-logo-clear");
  const saveBtn = document.getElementById("cb-save");
  if (fileInput) {
    fileInput.addEventListener("change", () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      if (file.size > _MAX_LOGO_BYTES) {
        alert("Logo file is too large. Max 512 KB.");
        fileInput.value = "";
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        const dataUrl = String(reader.result || "");
        if (!dataUrl.startsWith("data:image/")) {
          alert("Please choose an image file.");
          return;
        }
        if (dataUrl.length > _MAX_LOGO_BYTES) {
          alert("Encoded logo exceeds the 512 KB limit. Try a smaller image.");
          return;
        }
        _clientsState.brandingLogo = dataUrl;
        const img = document.getElementById("cb-logo-img");
        img.src = dataUrl;
        document.getElementById("cb-logo-preview").style.display = "block";
      };
      reader.readAsDataURL(file);
    });
  }
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      _clientsState.brandingLogo = "";
      document.getElementById("cb-logo").value = "";
      document.getElementById("cb-logo-preview").style.display = "none";
      document.getElementById("cb-logo-img").removeAttribute("src");
    });
  }
  if (saveBtn) {
    saveBtn.addEventListener("click", async () => {
      const cid = _clientsState.selectedId;
      if (!cid) return;
      const status = document.getElementById("cb-status");
      status.textContent = "Saving…";
      const primaryInherit = document.getElementById("cb-primary-inherit").checked;
      const accentInherit = document.getElementById("cb-accent-inherit").checked;
      const payload = {
        company_name: document.getElementById("cb-company").value.trim(),
        footer_text: document.getElementById("cb-footer").value.trim(),
        primary_color: primaryInherit ? "" : document.getElementById("cb-primary").value,
        accent_color: accentInherit ? "" : document.getElementById("cb-accent").value,
        logo_data_url: _clientsState.brandingLogo || "",
      };
      const r = await _clientsApi(`/api/clients/${cid}/branding`, {
        method: "POST", body: JSON.stringify(payload),
      });
      if (r.ok) {
        status.textContent = "Saved.";
        setTimeout(() => { status.textContent = ""; }, 2500);
      } else {
        status.textContent = "";
        alert((r.body && r.body.error && r.body.error.message) || "Save failed");
      }
    });
  }
}

// =====================================================================
// Connect-a-site wizard (guided multi-step asset onboarding)
// =====================================================================
function openConnectSiteWizard(opts) {
  opts = opts || {};
  const onComplete = typeof opts.onComplete === "function" ? opts.onComplete : null;
  const existing = document.getElementById("connect-wizard-overlay");
  if (existing) existing.remove();

  const wiz = {
    step: 1,
    asset: null,        // asset returned by POST /api/assets
    detail: null,       // asset detail with verification instructions
    verifyResult: null, // last /verify response
  };

  const overlay = document.createElement("div");
  overlay.id = "connect-wizard-overlay";
  overlay.className = "modal-overlay connect-wizard-overlay";
  overlay.innerHTML = `
    <div class="modal-card connect-wizard-card" role="dialog" aria-modal="true" aria-labelledby="connect-wizard-title">
      <header class="connect-wizard-head">
        <h2 id="connect-wizard-title">Connect your site</h2>
        <button type="button" class="modal-close" id="connect-wizard-close" aria-label="Close">&times;</button>
      </header>
      <ol class="connect-wizard-steps" id="connect-wizard-steps">
        <li data-step="1" class="active"><span>1</span> Site basics</li>
        <li data-step="2"><span>2</span> Authorization</li>
        <li data-step="3"><span>3</span> Prove ownership</li>
        <li data-step="4"><span>4</span> Done</li>
      </ol>
      <div id="connect-wizard-body" class="connect-wizard-body"></div>
    </div>
  `;
  document.body.appendChild(overlay);
  // Snap the wizard to the top of the viewport — on mobile, users shouldn't
  // have to scroll past the navigation to reach it.
  try { overlay.scrollTop = 0; window.scrollTo({ top: 0, behavior: "instant" }); } catch (_) { window.scrollTo(0, 0); }
  document.body.style.overflow = "hidden";
  const close = () => { overlay.remove(); document.body.style.overflow = ""; };
  overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
  document.getElementById("connect-wizard-close").addEventListener("click", close);
  document.addEventListener("keydown", function escHandler(ev) {
    if (ev.key === "Escape" && document.body.contains(overlay)) {
      close();
      document.removeEventListener("keydown", escHandler);
    }
  });

  function setActiveStep(n) {
    wiz.step = n;
    overlay.querySelectorAll("#connect-wizard-steps li").forEach((li) => {
      const s = Number(li.dataset.step);
      li.classList.toggle("active", s === n);
      li.classList.toggle("done", s < n);
    });
    // Auto-focus the first interactive control on each step for keyboard users.
    setTimeout(() => {
      const body = document.getElementById("connect-wizard-body");
      if (!body) return;
      const target = body.querySelector("input:not([type=hidden]), button.primary-cta, [type=checkbox]");
      if (target) target.focus();
    }, 30);
  }

  function renderStep1(prefill = {}) {
    setActiveStep(1);
    const body = document.getElementById("connect-wizard-body");
    body.innerHTML = `
      <p class="connect-wizard-intro">Tell us where your site lives. Paste the full URL — we'll figure out the hostname for you.</p>
      <form id="connect-step1-form" class="stack">
        <label>
          <span>Site URL</span>
          <input type="url" name="site_url" placeholder="https://yourcompany.com" required
                 value="${escapeHtml(prefill.site_url || "")}" autocomplete="off" />
          <small class="muted">Example: <code>https://shop.acme.com</code></small>
        </label>
        <label>
          <span>Friendly name</span>
          <input type="text" name="name" placeholder="e.g. Marketing site" required
                 value="${escapeHtml(prefill.name || "")}" />
          <small class="muted">Just a label so you can recognize it in your dashboard.</small>
        </label>
        <div class="connect-wizard-row">
          <label>
            <span>Type</span>
            <select name="asset_type">
              <option value="website" selected>Website</option>
              <option value="api">API</option>
              <option value="admin">Admin</option>
              <option value="marketing">Marketing</option>
            </select>
          </label>
          <label>
            <span>Environment</span>
            <select name="environment">
              <option value="production" selected>Production</option>
              <option value="staging">Staging</option>
              <option value="development">Development</option>
              <option value="validation">Validation</option>
            </select>
          </label>
        </div>
        <div class="connect-wizard-error" id="connect-step1-error"></div>
        <div class="connect-wizard-actions">
          <span></span>
          <button type="submit" class="primary-cta">Continue →</button>
        </div>
      </form>
    `;
    const form = document.getElementById("connect-step1-form");
    const urlInput = form.querySelector('[name="site_url"]');
    const nameInput = form.querySelector('[name="name"]');
    // Auto-suggest a friendly name from the URL hostname when name is empty
    urlInput.addEventListener("input", () => {
      if (nameInput.value.trim()) return;
      try {
        const u = new URL(urlInput.value.trim());
        const host = u.hostname.replace(/^www\./, "");
        if (host) nameInput.placeholder = host;
      } catch (_) { /* ignore */ }
    });
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errEl = document.getElementById("connect-step1-error");
      errEl.textContent = "";
      let parsedHost = "";
      try {
        const u = new URL(urlInput.value.trim());
        if (!/^https?:$/.test(u.protocol)) throw new Error("URL must start with http:// or https://");
        parsedHost = u.hostname;
      } catch (e) {
        errEl.textContent = "That doesn't look like a valid URL — include https:// at the start.";
        return;
      }
      const name = nameInput.value.trim() || parsedHost.replace(/^www\./, "");
      wiz.draft = {
        name,
        root_hostname: parsedHost,
        site_url: urlInput.value.trim(),
        asset_type: form.querySelector('[name="asset_type"]').value,
        environment: form.querySelector('[name="environment"]').value,
      };
      renderStep2();
    });
  }

  function renderStep2() {
    setActiveStep(2);
    const body = document.getElementById("connect-wizard-body");
    const host = escapeHtml(wiz.draft?.root_hostname || "this site");
    body.innerHTML = `
      <p class="connect-wizard-intro">
        SiteWatch only scans sites you're allowed to assess. Please confirm you own
        <strong>${host}</strong> or have written permission from the owner before we continue.
      </p>
      <article class="connect-wizard-callout">
        <h3>Why we ask</h3>
        <p>Running security scans against systems you don't own can violate computer-misuse laws.
           This confirmation is recorded with the asset's audit trail.</p>
      </article>
      <label class="connect-wizard-confirm">
        <input type="checkbox" id="connect-step2-auth" />
        <span>I own <strong>${host}</strong>, or I have explicit written authorization from its owner to assess it.</span>
      </label>
      <div class="connect-wizard-error" id="connect-step2-error"></div>
      <div class="connect-wizard-actions">
        <button type="button" class="link-button" id="connect-step2-back">← Back</button>
        <button type="button" class="primary-cta" id="connect-step2-next" disabled>Create asset →</button>
      </div>
    `;
    const cb = document.getElementById("connect-step2-auth");
    const nextBtn = document.getElementById("connect-step2-next");
    cb.addEventListener("change", () => { nextBtn.disabled = !cb.checked; });
    document.getElementById("connect-step2-back").addEventListener("click", () => renderStep1(wiz.draft));
    nextBtn.addEventListener("click", async () => {
      nextBtn.disabled = true;
      nextBtn.textContent = "Creating…";
      const errEl = document.getElementById("connect-step2-error");
      errEl.textContent = "";
      try {
        const res = await api("/api/assets", {
          method: "POST",
          body: JSON.stringify({
            name: wiz.draft.name,
            root_hostname: wiz.draft.root_hostname,
            asset_type: wiz.draft.asset_type,
            environment: wiz.draft.environment,
            authorized: true,
          }),
        });
        wiz.asset = res.asset || res;
        // Fetch full detail so we can render verification instructions.
        const detail = await api(`/api/assets/${wiz.asset.id}`);
        wiz.detail = detail;
        await renderStep3();
      } catch (e) {
        nextBtn.disabled = false;
        nextBtn.textContent = "Create asset →";
        if (e.structured?.code === "host_not_allowlisted") {
          errEl.innerHTML = `<strong>${escapeHtml(wiz.draft.root_hostname)}</strong> isn't in the platform allowlist yet. ` +
            `Ask an admin to add it to <code>config.json</code>, then try again.`;
        } else {
          errEl.textContent = e.message || "Could not create the asset.";
        }
      }
    });
  }

  async function renderStep3() {
    setActiveStep(3);
    const body = document.getElementById("connect-wizard-body");
    const v = wiz.detail?.verification || {};
    const methods = v.instructions?.methods || {};
    const dnsName = methods.dns_txt?.record_name || "";
    const dnsValue = methods.dns_txt?.record_value || "";
    const fileUrl = methods.file?.url || "";
    const fileBody = methods.file?.body || "";
    const isVerified = (v.status || wiz.asset?.verification_status) === "verified";

    body.innerHTML = `
      <p class="connect-wizard-intro">
        Pick <strong>one</strong> of these to prove you control <strong>${escapeHtml(wiz.draft.root_hostname)}</strong>.
        DNS is most common; the file option is great if you can't change DNS quickly.
      </p>

      <details class="connect-wizard-method" open>
        <summary><strong>Option A — Add a DNS TXT record</strong> <span class="muted">(recommended)</span></summary>
        <ol class="connect-wizard-howto">
          <li>Open your DNS provider (Cloudflare, GoDaddy, Route 53, etc.).</li>
          <li>Create a new <strong>TXT</strong> record on this name:
            <div class="copy-row"><code id="dns-name">${escapeHtml(dnsName)}</code><button type="button" class="copy-btn" data-copy="dns-name">Copy</button></div>
          </li>
          <li>Set the value to:
            <div class="copy-row"><code id="dns-value">${escapeHtml(dnsValue)}</code><button type="button" class="copy-btn" data-copy="dns-value">Copy</button></div>
          </li>
          <li>Save. DNS usually propagates within a few minutes.</li>
        </ol>
      </details>

      <details class="connect-wizard-method">
        <summary><strong>Option B — Host a small file</strong></summary>
        <ol class="connect-wizard-howto">
          <li>Create a file at this URL on your site:
            <div class="copy-row"><code id="file-url">${escapeHtml(fileUrl)}</code><button type="button" class="copy-btn" data-copy="file-url">Copy</button></div>
          </li>
          <li>The file's contents must be exactly:
            <div class="copy-row"><code id="file-body">${escapeHtml(fileBody)}</code><button type="button" class="copy-btn" data-copy="file-body">Copy</button></div>
          </li>
          <li>The file must be reachable over HTTPS without authentication.</li>
        </ol>
      </details>

      <div id="connect-step3-result" class="connect-wizard-result" ${isVerified ? "" : "hidden"}>
        ${isVerified ? "<strong>✓ Verified.</strong> Your site is connected." : ""}
      </div>

      <div class="connect-wizard-actions">
        <button type="button" class="link-button" id="connect-step3-skip">Skip for now</button>
        <button type="button" class="primary-cta" id="connect-step3-verify">Verify now</button>
      </div>
    `;

    body.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const target = document.getElementById(btn.dataset.copy);
        if (!target) return;
        try {
          await navigator.clipboard.writeText(target.textContent);
          const orig = btn.textContent;
          btn.textContent = "Copied!";
          setTimeout(() => { btn.textContent = orig; }, 1500);
        } catch (_) {
          // Fallback: select text
          const range = document.createRange();
          range.selectNodeContents(target);
          window.getSelection().removeAllRanges();
          window.getSelection().addRange(range);
        }
      });
    });

    document.getElementById("connect-step3-skip").addEventListener("click", () => {
      renderStep4(false);
    });

    document.getElementById("connect-step3-verify").addEventListener("click", async () => {
      const btn = document.getElementById("connect-step3-verify");
      const resultEl = document.getElementById("connect-step3-result");
      btn.disabled = true;
      btn.textContent = "Checking…";
      resultEl.hidden = false;
      resultEl.className = "connect-wizard-result pending";
      resultEl.innerHTML = "Checking your DNS record and file URL…";
      try {
        const r = await api(`/api/assets/${wiz.asset.id}/verify`, {
          method: "POST",
          body: JSON.stringify({ method: "auto" }),
        });
        wiz.verifyResult = r;
        wiz.detail = r;
        const status = r.verification?.status;
        if (status === "verified") {
          resultEl.className = "connect-wizard-result success";
          resultEl.innerHTML = "<strong>✓ Verified.</strong> Your site is connected and ready to scan.";
          setTimeout(() => renderStep4(true), 800);
        } else {
          resultEl.className = "connect-wizard-result fail";
          const checks = r.verification?.last_check?.checks || [];
          const reasons = checks.filter((c) => !c.success).map((c) => `<li><strong>${escapeHtml(c.method)}:</strong> ${escapeHtml(c.message)}</li>`).join("");
          resultEl.innerHTML = `
            <strong>Not verified yet.</strong> Make sure the DNS record has propagated, or that the file is reachable over HTTPS, then try again.
            ${reasons ? `<ul class="connect-wizard-failreasons">${reasons}</ul>` : ""}
          `;
          btn.disabled = false;
          btn.textContent = "Verify now";
        }
      } catch (e) {
        resultEl.className = "connect-wizard-result fail";
        resultEl.textContent = e.message || "Verification request failed.";
        btn.disabled = false;
        btn.textContent = "Verify now";
      }
    });
  }

  function renderStep4(verified) {
    setActiveStep(4);
    const body = document.getElementById("connect-wizard-body");
    const assetId = wiz.asset?.id;
    body.innerHTML = `
      <div class="connect-wizard-done ${verified ? "ok" : "pending"}">
        <div class="connect-wizard-done-icon">${verified ? "✓" : "•"}</div>
        <h3>${verified ? "You're all set!" : "Asset added — verification pending"}</h3>
        <p>${verified
          ? `<strong>${escapeHtml(wiz.draft.root_hostname)}</strong> is verified. You can now run quick and full security scans against it.`
          : `<strong>${escapeHtml(wiz.draft.root_hostname)}</strong> was added to your dashboard but isn't verified yet. You can finish verification any time from the asset's detail page.`}
        </p>
      </div>
      <div class="connect-wizard-actions">
        <button type="button" class="link-button" id="connect-step4-close">Close</button>
        ${verified
          ? `<button type="button" class="primary-cta" id="connect-step4-scan">Run first scan →</button>`
          : `<button type="button" class="primary-cta" id="connect-step4-view">Open asset</button>`}
      </div>
    `;
    document.getElementById("connect-step4-close").addEventListener("click", async () => {
      close();
      if (onComplete) { try { await onComplete(wiz.asset, { verified }); } catch (_) {} return; }
      try { await loadData(); } catch (_) {}
    });
    if (verified) {
      document.getElementById("connect-step4-scan").addEventListener("click", async () => {
        close();
        if (onComplete) { try { await onComplete(wiz.asset, { verified, scanRequested: true }); } catch (_) {} return; }
        try {
          await loadData();
          state.selectedAssetId = assetId;
          const select = document.getElementById("scan-asset-id");
          if (select) {
            select.value = String(assetId);
            select.dispatchEvent(new Event("change"));
          }
          navigateTo("section-register");
          flash("Asset verified — choose a scanner and queue your first scan.");
        } catch (_) {}
      });
    } else {
      document.getElementById("connect-step4-view").addEventListener("click", async () => {
        close();
        try {
          await loadData();
          state.selectedAssetId = assetId;
          renderAssets();
          renderAssetDetail();
          navigateTo("section-assets");
        } catch (_) {}
      });
    }
  }

  renderStep1();
}

// Wire up the "Connect a site" CTA + advanced-form toggle (added to dashboard).
(function wireConnectSiteCta() {
  document.addEventListener("click", (e) => {
    const target = e.target;
    if (target && target.id === "connect-site-btn") {
      openConnectSiteWizard();
    } else if (target && target.id === "connect-site-toggle-advanced") {
      const card = document.getElementById("register-advanced-card");
      if (!card) return;
      const willShow = card.hasAttribute("hidden");
      if (willShow) card.removeAttribute("hidden"); else card.setAttribute("hidden", "");
      target.setAttribute("aria-expanded", willShow ? "true" : "false");
      target.textContent = willShow ? "Hide advanced form" : "Show advanced form";
    }
  });
})();

(async () => {
  const authed = await checkAuth();
  if (authed) {
    await routeAfterAuth();
  } else {
    showAuthScreen();
  }
})();

// =====================================================================
// Step 10 — Security Proof & Trust Layer (dashboard SPA section)
// =====================================================================

const trustState = {
  selectedAssetId: "",  // "" = workspace
  scorecard: null,
  compliance: null,
  weekly: null,
  shareTargetAssetId: null,
};

function trustGradeClass(grade) {
  return "tg-" + String(grade || "F").toUpperCase();
}
function trustTrendIcon(trend) {
  if (trend === "improving") return '<span class="trust-trend up" title="Improving">▲</span>';
  if (trend === "worsening") return '<span class="trust-trend down" title="Worsening">▼</span>';
  if (trend === "stable") return '<span class="trust-trend flat" title="Stable">●</span>';
  return '<span class="trust-trend new" title="No prior snapshot">·</span>';
}

function renderTrustScorecard(sc) {
  const el = document.getElementById("trust-scorecard");
  if (!el) return;
  if (!sc) { el.innerHTML = '<p class="muted">No data.</p>'; return; }
  const overall = sc.overall || {};
  const conf = sc.confidence || {};
  const grade = String(overall.grade || "F").toUpperCase();
  const components = (sc.components || []).map((c) => {
    const g = String(c.grade || "F").toUpperCase();
    const detail = c.detail || {};
    let detailLine = "";
    if (c.key === "vulnerabilities") {
      detailLine = `${detail.critical || 0} critical · ${detail.high || 0} high · ${detail.medium || 0} medium`;
    } else if (c.key === "identity_exposure") {
      detailLine = `${detail.identity_findings || 0} identity-related issue(s)`;
    } else if (c.key === "protection") {
      detailLine = `${detail.blocked_24h || 0} blocked in last 24h · ${escapeHtml(detail.status_text || "")}`;
    }
    return `
      <article class="trust-comp ${trustGradeClass(g)}">
        <div class="trust-comp-head">
          <span class="trust-comp-label">${escapeHtml(c.label)}</span>
          ${trustTrendIcon(c.trend)}
        </div>
        <div class="trust-comp-score">${c.score}<span class="trust-comp-grade">${escapeHtml(g)}</span></div>
        <div class="trust-comp-detail">${detailLine}</div>
      </article>`;
  }).join("");

  el.innerHTML = `
    <div class="trust-overall ${trustGradeClass(grade)}">
      <div class="trust-overall-grade">${escapeHtml(grade)}</div>
      <div class="trust-overall-meta">
        <div class="trust-overall-score">${overall.score || 0} / 100 ${trustTrendIcon(overall.trend)}</div>
        <div class="trust-overall-target">${escapeHtml(sc.asset_name || "Workspace")}</div>
        <div class="trust-confidence trust-conf-${escapeHtml(conf.label || "limited")}">
          <strong>${escapeHtml((conf.label || "limited").toUpperCase())}</strong> ·
          ${escapeHtml(conf.text || "")}
          ${conf.scan_count != null ? ` (${conf.scan_count} scan(s)` : ""}
          ${conf.days_since_last_scan != null ? `, last ${conf.days_since_last_scan}d ago)` : (conf.scan_count != null ? ")" : "")}
        </div>
      </div>
    </div>
    <div class="trust-components">${components}</div>`;
}

function renderTrustCompliance(resp) {
  const el = document.getElementById("trust-compliance");
  if (!el) return;
  const rows = (resp && resp.categories) || [];
  if (!rows.length) { el.innerHTML = '<p class="muted">No data.</p>'; return; }
  el.innerHTML = rows.map((c) => `
    <div class="trust-compliance-row">
      <div>
        <div class="trust-comp-name">${escapeHtml(c.label)}</div>
        <div class="muted">${escapeHtml(c.reason || "")}</div>
      </div>
      <span class="trust-status trust-${escapeHtml(c.status)}">${escapeHtml(c.status)}</span>
    </div>`).join("");
}

function renderTrustWeekly(w) {
  const el = document.getElementById("trust-weekly");
  if (!el) return;
  if (!w) { el.innerHTML = '<p class="muted">No data.</p>'; return; }
  const score = (w.score_changes || [])[0];
  el.innerHTML = `
    <div class="trust-weekly-grid">
      <div class="trust-stat"><div class="trust-stat-num">${w.fixes || 0}</div><div class="trust-stat-lbl">Fixes</div></div>
      <div class="trust-stat"><div class="trust-stat-num">${w.regressions || 0}</div><div class="trust-stat-lbl">Regressions</div></div>
      <div class="trust-stat"><div class="trust-stat-num">${w.new_findings || 0}</div><div class="trust-stat-lbl">New findings</div></div>
      <div class="trust-stat"><div class="trust-stat-num">${w.in_progress || 0}</div><div class="trust-stat-lbl">In progress</div></div>
      <div class="trust-stat"><div class="trust-stat-num">${w.blocked_threats || 0}</div><div class="trust-stat-lbl">Blocked threats</div></div>
    </div>
    ${score ? `<p class="muted" style="margin-top:8px">Score moved from <strong>${score.from}</strong> to <strong>${score.to}</strong> over the week.</p>` : ""}
    ${w.snapshot_count === 0 ? '<p class="muted">No snapshots in this window — capture one to start tracking trends.</p>' : ""}`;
}

function renderTrustAssetsTable() {
  const el = document.getElementById("trust-assets-table");
  if (!el) return;
  const assets = (state.assets || []);
  if (!assets.length) {
    el.innerHTML = '<p class="muted">No assets yet. Register an asset and run a scan to start tracking trust.</p>';
    return;
  }
  const rows = assets.map((a) => `
    <tr>
      <td>${escapeHtml(a.name || "")}</td>
      <td class="muted">${escapeHtml(a.hostname || a.base_url || "")}</td>
      <td>
        <button type="button" class="secondary btn-sm" data-trust-view-asset="${a.id}">View report</button>
        <button type="button" class="secondary btn-sm" data-trust-share-asset="${a.id}" data-name="${escapeHtml(a.name || "")}">Share with client</button>
      </td>
    </tr>`).join("");
  el.innerHTML = `
    <table class="data-table">
      <thead><tr><th>Asset</th><th>Hostname</th><th>Actions</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  el.querySelectorAll("[data-trust-view-asset]").forEach((b) => {
    b.addEventListener("click", () => {
      const sel = document.getElementById("trust-asset-select");
      if (sel) sel.value = String(b.dataset.trustViewAsset);
      trustState.selectedAssetId = String(b.dataset.trustViewAsset);
      loadTrustSection({ skipAssetTable: true });
    });
  });
  el.querySelectorAll("[data-trust-share-asset]").forEach((b) => {
    b.addEventListener("click", () => {
      openTrustShareModal(Number(b.dataset.trustShareAsset), b.dataset.name || "");
    });
  });
}

function populateTrustAssetSelect() {
  const sel = document.getElementById("trust-asset-select");
  if (!sel) return;
  const current = sel.value;
  const opts = ['<option value="">Workspace (all assets)</option>']
    .concat((state.assets || []).map((a) =>
      `<option value="${a.id}">${escapeHtml(a.name || "")}</option>`));
  sel.innerHTML = opts.join("");
  sel.value = current || trustState.selectedAssetId || "";
}

async function loadTrustSection(opts) {
  opts = opts || {};
  populateTrustAssetSelect();
  const sel = document.getElementById("trust-asset-select");
  if (sel) trustState.selectedAssetId = sel.value || "";
  const aid = trustState.selectedAssetId;
  const qs = aid ? `?asset_id=${encodeURIComponent(aid)}` : "";
  try {
    const [sc, comp, weekly] = await Promise.all([
      api(`/api/trust/scorecard${qs}`),
      api(`/api/trust/compliance${qs}`),
      api(`/api/trust/weekly${qs}`),
    ]);
    trustState.scorecard = sc;
    trustState.compliance = comp;
    trustState.weekly = weekly;
    renderTrustScorecard(sc);
    renderTrustCompliance(comp);
    renderTrustWeekly(weekly);
    if (!opts.skipAssetTable) renderTrustAssetsTable();
  } catch (err) {
    const sce = document.getElementById("trust-scorecard");
    if (sce) sce.innerHTML = `<p class="error">Could not load trust data: ${escapeHtml(err.message || err)}</p>`;
  }
}

function openTrustShareModal(assetId, assetName) {
  trustState.shareTargetAssetId = assetId;
  const m = document.getElementById("trust-share-modal");
  if (!m) return;
  document.getElementById("trust-share-asset-name").textContent = `For: ${assetName || ("asset " + assetId)}`;
  document.getElementById("trust-share-password").value = "";
  document.getElementById("trust-share-days").value = "";
  document.getElementById("trust-share-result").hidden = true;
  document.getElementById("trust-share-url").value = "";
  m.hidden = false;
}
function closeTrustShareModal() {
  const m = document.getElementById("trust-share-modal");
  if (m) m.hidden = true;
}

async function createTrustShare() {
  const aid = trustState.shareTargetAssetId;
  if (!aid) return;
  const pwd = document.getElementById("trust-share-password").value;
  const daysRaw = document.getElementById("trust-share-days").value;
  const body = { asset_id: aid };
  if (pwd) body.password = pwd;
  if (daysRaw) {
    const days = Math.max(1, Math.min(365, Number(daysRaw)));
    body.expires_in_days = days;
  }
  try {
    const res = await api("/api/trust/share", { method: "POST", body: JSON.stringify(body) });
    document.getElementById("trust-share-url").value = res.share_url || "";
    document.getElementById("trust-share-result").hidden = false;
  } catch (err) {
    alert("Could not create share link: " + (err.message || err));
  }
}

async function captureTrustSnapshot() {
  const aid = trustState.selectedAssetId;
  const body = aid ? { asset_id: Number(aid) } : { asset_id: "all" };
  try {
    await api("/api/trust/snapshot/capture", { method: "POST", body: JSON.stringify(body) });
    await loadTrustSection();
  } catch (err) {
    alert("Could not capture snapshot: " + (err.message || err));
  }
}

(function wireTrustSectionControls() {
  // ----- PDF download interceptor -----
  // The PDF endpoint can take several seconds to generate the report and
  // occasionally fails (missing branding asset, transient DB error, etc).
  // A bare <a href> link gives the user no loading feedback and dumps a
  // raw JSON error blob in a new tab on failure — both are trust killers
  // for a "client-ready report" feature. Intercept all PDF anchors here,
  // show a loading state, and surface a friendly error if it breaks.
  function _showPdfError(anchor, message) {
    let box = document.getElementById("pdf-download-error");
    if (!box) {
      box = document.createElement("div");
      box.id = "pdf-download-error";
      box.setAttribute("role", "alert");
      box.style.cssText = "margin-top:12px;padding:12px 14px;border-radius:8px;background:#fef2f2;border:1px solid #fecaca;color:#7f1d1d;font-size:14px;line-height:1.45;";
      const panel = anchor.closest(".export-panel") || anchor.parentElement;
      if (panel) panel.appendChild(box);
    }
    box.innerHTML = `<strong>Couldn't generate the PDF.</strong> ${message ? String(message).replace(/[<>]/g, "") : "Please try again in a moment."} <button type="button" id="pdf-error-dismiss" style="margin-left:8px;background:none;border:none;color:#7f1d1d;text-decoration:underline;cursor:pointer;font-size:13px;">Dismiss</button>`;
    const dismiss = document.getElementById("pdf-error-dismiss");
    if (dismiss) dismiss.addEventListener("click", () => box.remove());
  }
  // Part 4 — "Copy fix summary" handler. Reads the base64-encoded payload
  // off the button (set by renderFixFirst) and copies a developer-ready
  // multi-line summary to the clipboard. Falls back to legacy execCommand
  // when the async clipboard API is unavailable (older Safari, http://).
  document.addEventListener("click", async (event) => {
    const btn = event.target.closest && event.target.closest(".ff-copy-btn");
    if (!btn) return;
    event.preventDefault();
    const encoded = btn.getAttribute("data-fix-payload") || "";
    let text = "";
    try { text = decodeURIComponent(escape(atob(encoded))); } catch (_) { text = ""; }
    if (!text) return;
    const status = btn.parentElement && btn.parentElement.querySelector(".ff-copy-status");
    let ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "absolute";
        ta.style.left = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand("copy");
        document.body.removeChild(ta);
      }
    } catch (_) { ok = false; }
    if (status) {
      // The persistent green "Copied ✓" pill on the row title now signals
      // success, so we only surface text for the failure path here.
      status.textContent = ok ? "" : "Copy failed — select the text manually.";
      status.style.color = ok ? "#15803d" : "#b91c1c";
      setTimeout(() => { if (status) status.textContent = ""; }, 4000);
    }
    // Persist the "Copied ✓" state on the row so it survives the next
    // re-render and gives the user a visual breadcrumb across multiple findings.
    if (ok) {
      const li = btn.closest && btn.closest(".ff-item");
      if (li) {
        li.classList.add("is-copied");
        const pill = li.querySelector(".ff-copied-pill");
        if (pill) pill.setAttribute("aria-hidden", "false");
        const key = li.getAttribute("data-copy-key");
        if (key && typeof window !== "undefined" && window._ffCopied) {
          window._ffCopied.add(key);
        }
      }
    }
  }, true);

  // "View full finding" fallback link inside Fix These In Order — scrolls to
  // the matching finding row when remediation guidance is missing.
  document.addEventListener("click", (event) => {
    const btn = event.target.closest && event.target.closest(".ff-view-full");
    if (!btn) return;
    event.preventDefault();
    const fid = btn.getAttribute("data-finding-id") || "";
    if (!fid) return;
    // Prefer the dedicated row anchor (the finding card <article>); fall back
    // to any element carrying data-finding-id only if no row anchor exists.
    const target = document.querySelector(`[data-finding-row-id="${fid}"]`)
                || document.querySelector(`[data-finding-id="${fid}"]`);
    if (target && target.scrollIntoView) {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      target.classList.add("ff-flash");
      setTimeout(() => target.classList.remove("ff-flash"), 1600);
    }
  }, true);

  document.addEventListener("click", async (event) => {
    const anchor = event.target.closest && event.target.closest('a[href*="/report.pdf"]');
    if (!anchor) return;
    if (anchor.dataset.pdfDownloading === "1") {
      event.preventDefault();
      return;
    }
    event.preventDefault();
    const url = anchor.getAttribute("href");
    if (!url) return;
    const existing = document.getElementById("pdf-download-error");
    if (existing) existing.remove();
    const labelEl = anchor.querySelector(".export-btn-label") || anchor;
    const originalLabel = labelEl.textContent;
    anchor.dataset.pdfDownloading = "1";
    anchor.style.opacity = "0.7";
    anchor.style.pointerEvents = "none";
    labelEl.textContent = "Generating PDF…";
    try {
      const resp = await fetch(url, { credentials: "same-origin", headers: { Accept: "application/pdf" } });
      if (!resp.ok) {
        let detail = "";
        try {
          const data = await resp.json();
          detail = (data && data.error && data.error.message) ? data.error.message : "";
        } catch (_) { /* not JSON */ }
        if (resp.status === 401 || resp.status === 403) {
          detail = detail || "You don't have permission to download this report.";
        } else if (resp.status === 404) {
          detail = detail || "Report not found — it may have been deleted.";
        } else if (!detail) {
          detail = "The report service returned an unexpected error.";
        }
        _showPdfError(anchor, detail);
        return;
      }
      const blob = await resp.blob();
      const objectUrl = URL.createObjectURL(blob);
      const tmp = document.createElement("a");
      tmp.href = objectUrl;
      const fname = (url.split("/").slice(-2, -1)[0] || "scan");
      tmp.download = `sitewatch-report-${fname}.pdf`;
      document.body.appendChild(tmp);
      tmp.click();
      document.body.removeChild(tmp);
      setTimeout(() => URL.revokeObjectURL(objectUrl), 30000);
      // Notify the Quick Start checklist (and anyone else) that a report
      // download actually succeeded — the click-capture in the activation
      // layer would tick the box even on failed downloads, this wins.
      try {
        document.dispatchEvent(new CustomEvent("sw:report-downloaded", { detail: { url } }));
      } catch (_) {}
    } catch (err) {
      _showPdfError(anchor, "Network error — check your connection and try again.");
    } finally {
      delete anchor.dataset.pdfDownloading;
      anchor.style.opacity = "";
      anchor.style.pointerEvents = "";
      labelEl.textContent = originalLabel;
    }
  }, true);

  document.addEventListener("DOMContentLoaded", () => {
    const sel = document.getElementById("trust-asset-select");
    if (sel) sel.addEventListener("change", () => loadTrustSection());
    const refresh = document.getElementById("trust-refresh");
    if (refresh) refresh.addEventListener("click", () => loadTrustSection());
    const cap = document.getElementById("trust-capture");
    if (cap) cap.addEventListener("click", captureTrustSnapshot);
    const create = document.getElementById("trust-share-create");
    if (create) create.addEventListener("click", createTrustShare);
    const copy = document.getElementById("trust-share-copy");
    if (copy) copy.addEventListener("click", () => {
      const u = document.getElementById("trust-share-url");
      if (u) { u.select(); document.execCommand("copy"); }
    });
    document.querySelectorAll("[data-trust-close]").forEach((b) =>
      b.addEventListener("click", closeTrustShareModal));
    const modal = document.getElementById("trust-share-modal");
    if (modal) modal.addEventListener("click", (e) => {
      if (e.target === modal) closeTrustShareModal();
    });
  });
})();

// =============================================================================
// Parts 2 + 3 — Activation Tour (post-onboarding) and Quick Start checklist
// -----------------------------------------------------------------------------
// Self-contained module. Wraps existing renderDashboard / updateUserNav rather
// than editing them inline so it can be removed in one block if needed.
// All persistence is in localStorage (per-browser) — no schema/API changes.
// =============================================================================
(function activationLayer() {
  const TOUR_KEY = "sw.tour_v1";
  const QS_DISMISSED_KEY = "sw.quickstart_v1.dismissed";
  const QS_DOWNLOAD_KEY = "sw.quickstart_v1.report_downloaded";
  const QS_SHARE_KEY = "sw.quickstart_v1.share_created";

  // Action-led copy. Each step describes what the user does here, not what
  // the section is. Mirrors the verb-first rhythm used in the Quick Start.
  const TOUR_STEPS = [
    { sel: '[data-nav-target="section-welcome"]',  title: "Start here",          body: "See your current posture and the next action to take." },
    { sel: '[data-nav-target="section-assets"]',   title: "Add a site",          body: "Add the site you want to assess and verify ownership." },
    { sel: '[data-nav-target="section-findings"]', title: "Run your first scan", body: "Run a passive, quick, or full scan to capture a baseline." },
    { sel: '[data-nav-target="section-tasks"]',    title: "Assign the fixes",    body: "Track remediation work and assign owners for each finding." },
    { sel: '[data-nav-target="section-detail"]',   title: "Generate a report",   body: "Produce a client-ready PDF straight from any completed scan." },
    { sel: '[data-nav-target="section-clients"]',  title: "Share with a client", body: "Send a branded snapshot — no login required on their end." },
    { sel: '#workspace-more',                       title: "Power features",      body: "Schedules, alerts, integrations, team access and more — when you need them." },
  ];

  let tourState = { idx: 0, active: false };

  function startTour(opts) {
    const force = !!(opts && opts.force);
    if (!force && localStorage.getItem(TOUR_KEY) === "done") return;
    closeTour(false);
    tourState = { idx: 0, active: true };
    const wrap = document.createElement("div");
    wrap.id = "sw-tour-overlay";
    wrap.innerHTML = `
      <div id="sw-tour-spotlight"></div>
      <div id="sw-tour-card" role="dialog" aria-modal="true" aria-labelledby="sw-tour-title">
        <div id="sw-tour-step"></div>
        <h3 id="sw-tour-title"></h3>
        <p id="sw-tour-body"></p>
        <div id="sw-tour-controls">
          <button type="button" id="sw-tour-skip">Skip tour</button>
          <div class="sw-tour-nav">
            <button type="button" id="sw-tour-back">Back</button>
            <button type="button" id="sw-tour-next" class="primary">Next</button>
          </div>
        </div>
      </div>`;
    document.body.appendChild(wrap);
    showTourStep(0);
  }

  function showTourStep(i) {
    const step = TOUR_STEPS[i];
    if (!step) { closeTour(true); return; }
    tourState.idx = i;
    const target = document.querySelector(step.sel);
    const spot = document.getElementById("sw-tour-spotlight");
    const card = document.getElementById("sw-tour-card");
    if (!spot || !card) return;
    document.getElementById("sw-tour-step").textContent = `Step ${i + 1} of ${TOUR_STEPS.length}`;
    document.getElementById("sw-tour-title").textContent = step.title;
    document.getElementById("sw-tour-body").textContent = step.body;
    document.getElementById("sw-tour-back").style.visibility = i === 0 ? "hidden" : "visible";
    document.getElementById("sw-tour-next").textContent = (i === TOUR_STEPS.length - 1) ? "Finish" : "Next";
    if (target && target.getBoundingClientRect) {
      const r = target.getBoundingClientRect();
      const pad = 8;
      spot.style.cssText = `position:fixed;top:${r.top - pad}px;left:${r.left - pad}px;width:${r.width + pad * 2}px;height:${r.height + pad * 2}px;border-radius:8px;box-shadow:0 0 0 9999px rgba(8,12,24,0.72);transition:all .2s ease;pointer-events:none;z-index:10001;`;
      const cardW = 320, gap = 12;
      let top = r.bottom + gap, left = r.left;
      if (top + 220 > window.innerHeight) top = Math.max(20, r.top - 220);
      if (left + cardW > window.innerWidth - 16) left = window.innerWidth - cardW - 16;
      if (left < 16) left = 16;
      card.style.cssText = `position:fixed;top:${top}px;left:${left}px;width:${cardW}px;`;
    } else {
      // No target visible — fallback to centered card with full backdrop.
      spot.style.cssText = `position:fixed;top:50%;left:50%;width:1px;height:1px;box-shadow:0 0 0 9999px rgba(8,12,24,0.72);pointer-events:none;z-index:10001;`;
      card.style.cssText = `position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);width:340px;`;
    }
  }

  function closeTour(completed) {
    const overlay = document.getElementById("sw-tour-overlay");
    if (overlay) overlay.remove();
    tourState.active = false;
    if (completed) {
      try { localStorage.setItem(TOUR_KEY, "done"); } catch (_) {}
    }
  }

  document.addEventListener("click", (e) => {
    const t = e.target;
    if (!t || !t.id) return;
    if (t.id === "sw-tour-skip") closeTour(true);
    else if (t.id === "sw-tour-next") {
      if (tourState.idx >= TOUR_STEPS.length - 1) closeTour(true);
      else showTourStep(tourState.idx + 1);
    } else if (t.id === "sw-tour-back") {
      showTourStep(Math.max(0, tourState.idx - 1));
    }
  });
  window.addEventListener("resize", () => { if (tourState.active) showTourStep(tourState.idx); });

  // ---------- Quick Start checklist ----------
  function _esc(s) { try { return escapeHtml(String(s)); } catch (_) { return String(s); } }

  function quickStartItems() {
    const assets = (window.state && Array.isArray(state.assets)) ? state.assets : [];
    const scans  = (window.state && Array.isArray(state.scans))  ? state.scans  : [];
    const findings = (window.state && Array.isArray(state.findings)) ? state.findings : [];
    const completedScans = scans.filter((s) => s && (s.status === "completed" || s.status === "partial_complete"));
    const verified = assets.some((a) => a && a.verification_status === "verified");
    const downloaded = localStorage.getItem(QS_DOWNLOAD_KEY) === "1";
    const shared = localStorage.getItem(QS_SHARE_KEY) === "1";
    // "Update remediation tasks" — auto-tick when the user has touched at
    // least one finding's remediation status (anything other than the
    // default "open"). Reads from already-loaded state.findings.
    const remediationTouched = findings.some((f) => {
      const s = String(f && f.remediation_status || "").toLowerCase();
      return s && s !== "open";
    });
    return [
      { id: "site",   done: assets.length > 0,          title: "Connect a site",             desc: "Add a domain you own or are authorised to assess.",                cta: "Add site",      action: "nav:section-assets" },
      { id: "verify", done: verified,                   title: "Verify ownership",           desc: "Confirm DNS or upload the verification file to unlock active scans.", cta: "Verify",        action: "nav:section-assets" },
      { id: "scan",   done: completedScans.length >= 1, title: "Run your first scan",        desc: "Start with a passive or quick scan to capture a baseline.",         cta: "Open scans",    action: "nav:section-findings" },
      { id: "report", done: downloaded,                 title: "Download your first report", desc: "Generate a client-ready PDF deliverable from a completed scan.",    cta: "Open reports",  action: "nav:section-detail" },
      { id: "share",  done: shared,                     title: "Create a share link",        desc: "Send a clean snapshot to a client, developer, or stakeholder.",     cta: "Open reports",  action: "nav:section-detail" },
      { id: "rescan", done: completedScans.length >= 2, title: "Run a second scan",          desc: "Compare results over time and surface regressions.",                cta: "Open scans",    action: "nav:section-findings" },
      { id: "tasks",  done: remediationTouched,         title: "Update remediation tasks",   desc: "Mark fixes, accept risks, or note false positives as you work through findings.", cta: "Open tasks",    action: "nav:section-tasks" },
    ];
  }

  function isReady() {
    return !!(window.state && state.currentUser && state.currentUser.onboarding_complete);
  }

  function renderQuickStart() {
    if (!isReady()) return;
    const host = document.getElementById("section-welcome");
    if (!host) return;
    if (localStorage.getItem(QS_DISMISSED_KEY) === "1") {
      const prior = document.getElementById("sw-quick-start"); if (prior) prior.remove();
      return;
    }
    const items = quickStartItems();
    const total = items.length;
    const done = items.filter((it) => it.done).length;
    // Auto-shrink when the user is essentially active. Manual reopen still works.
    if (done >= total - 1) {
      const prior = document.getElementById("sw-quick-start"); if (prior) prior.remove();
      return;
    }
    let panel = document.getElementById("sw-quick-start");
    if (!panel) {
      panel = document.createElement("section");
      panel.id = "sw-quick-start";
      panel.className = "card sw-quick-start-card";
      host.insertBefore(panel, host.firstChild);
    }
    panel.innerHTML = `
      <header class="sw-qs-head">
        <div>
          <p class="eyebrow">Quick Start</p>
          <h3>Get to your first client-ready report <span class="sw-qs-progress">${done} of ${total} done</span></h3>
        </div>
        <button type="button" class="sw-qs-dismiss" id="sw-qs-dismiss" title="Hide checklist" aria-label="Hide checklist">×</button>
      </header>
      <ol class="sw-qs-list">
        ${items.map((it) => `
          <li class="sw-qs-item ${it.done ? "is-done" : ""}">
            <span class="sw-qs-check" aria-hidden="true">${it.done ? "✓" : ""}</span>
            <div class="sw-qs-body">
              <div class="sw-qs-title">${_esc(it.title)}</div>
              <div class="sw-qs-desc">${_esc(it.desc)}</div>
            </div>
            ${it.done
              ? `<span class="sw-qs-done-label">Done</span>`
              : `<button type="button" class="sw-qs-cta" data-action="${_esc(it.action)}">${_esc(it.cta)}</button>`}
          </li>`).join("")}
      </ol>`;
    document.getElementById("sw-qs-dismiss").addEventListener("click", () => {
      try { localStorage.setItem(QS_DISMISSED_KEY, "1"); } catch (_) {}
      panel.remove();
    });
    panel.querySelectorAll("[data-action]").forEach((b) => b.addEventListener("click", (e) => {
      const a = e.currentTarget.getAttribute("data-action") || "";
      if (a.indexOf("nav:") === 0) {
        const target = a.slice(4);
        const link = document.querySelector(`[data-nav-target="${target}"]`);
        if (link) link.click();
      }
    }));
  }

  // ---------- Hooks into existing app ----------
  if (typeof window.renderDashboard === "function") {
    const original = window.renderDashboard;
    window.renderDashboard = function () {
      const out = original.apply(this, arguments);
      try { renderHeroState(); } catch (_) {}
      try { renderDashboardTopRisks(); } catch (_) {}
      try { renderQuickStart(); } catch (_) {}
      return out;
    };
  }
  if (typeof window.updateUserNav === "function") {
    const original = window.updateUserNav;
    window.updateUserNav = function () {
      const out = original.apply(this, arguments);
      const el = document.getElementById("user-nav-info");
      if (el && !el.querySelector(".sw-help-menu")) {
        const menu = document.createElement("span");
        menu.className = "sw-help-menu";
        menu.innerHTML = `
          <button type="button" class="sw-help-link" id="sw-replay-tour" title="Replay product tour">Tour</button>
          <button type="button" class="sw-help-link" id="sw-show-qs" title="Show quick-start checklist">Checklist</button>`;
        const logout = el.querySelector("#btn-logout");
        if (logout) el.insertBefore(menu, logout); else el.appendChild(menu);
        const r = document.getElementById("sw-replay-tour");
        if (r) r.addEventListener("click", () => { try { localStorage.removeItem(TOUR_KEY); } catch (_) {} startTour({ force: true }); });
        const q = document.getElementById("sw-show-qs");
        if (q) q.addEventListener("click", () => {
          try { localStorage.removeItem(QS_DISMISSED_KEY); } catch (_) {}
          const dash = document.querySelector('[data-nav-target="section-welcome"]');
          if (dash) dash.click();
          renderQuickStart();
        });
      }
      return out;
    };
  }

  // Auto-fire tour on first ready state. Polls briefly because state.currentUser
  // is populated async after auth + dashboard load.
  let tries = 0;
  const tick = setInterval(() => {
    tries++;
    if (isReady()) {
      clearInterval(tick);
      // Wait a beat so the nav is rendered/positioned.
      setTimeout(() => startTour(), 600);
    } else if (tries > 60) {
      clearInterval(tick);
    }
  }, 500);

  // Mark report download / share-link creation so the checklist updates without
  // any backend state changes.
  // Share-link creation is fire-and-forget on click — fine.
  document.addEventListener("click", (e) => {
    const sharebtn = e.target.closest && e.target.closest("#share-report-btn, #trust-share-create");
    if (sharebtn) { try { localStorage.setItem(QS_SHARE_KEY, "1"); } catch (_) {} }
  }, true);
  // Report download is now ticked only when the PDF interceptor confirms a
  // successful blob download (sw:report-downloaded). The earlier href-based
  // click capture would mark it done even when the download silently failed.
  document.addEventListener("sw:report-downloaded", () => {
    try { localStorage.setItem(QS_DOWNLOAD_KEY, "1"); } catch (_) {}
    try { renderQuickStart(); } catch (_) {}
  });
  // Reactive Quick Start: when any finding's remediation status changes
  // anywhere in the SPA, mirror the new value into the in-memory
  // state.findings cache (so quickStartItems()'s read sees fresh data) and
  // re-render only the checklist — no full dashboard refresh required.
  document.addEventListener("sw:remediation-changed", (ev) => {
    try {
      const detail = (ev && ev.detail) || {};
      const fid = detail.findingId != null ? Number(detail.findingId) : null;
      const next = detail.status || "";
      if (fid && Array.isArray(window.state && state.findings)) {
        const row = state.findings.find((f) => Number(f && f.id) === fid);
        if (row) row.remediation_status = next;
      }
    } catch (_) {}
    try { renderQuickStart(); } catch (_) {}
  });
})();

// ─── Authorized Scanner Access (per-tenant secret) ───────────────────────
let _scanAccessState = { loaded: false, data: null, activeTab: "cloudflare" };

async function loadScanAccessSection(force) {
  const msg = document.getElementById("scan-access-msg");
  if (!_scanAccessState.loaded || force) {
    try {
      const resp = await fetch("/api/scan-access", { credentials: "same-origin" });
      if (!resp.ok) {
        if (msg) msg.textContent = "Could not load scan-access secret (HTTP " + resp.status + ").";
        return;
      }
      _scanAccessState.data = await resp.json();
      _scanAccessState.loaded = true;
    } catch (err) {
      if (msg) msg.textContent = "Could not load scan-access secret: " + (err && err.message || err);
      return;
    }
  }
  renderScanAccess();
  wireScanAccessButtons();
  // Phase 5: surface the per-asset Assessment Access workflow on the
  // same page so operators can pick a verified asset, see protection
  // signals from recent passive scans, and run an authorized-access
  // probe without leaving the screen.
  try { wireAssessmentAccessPanel(); } catch (e) { /* non-fatal */ }
}

function renderScanAccess() {
  const data = _scanAccessState.data || {};
  const secretEl = document.getElementById("scan-access-secret");
  const headerEl = document.getElementById("scan-access-header-name");
  if (secretEl) secretEl.value = data.secret || "";
  if (headerEl) headerEl.textContent = data.header_name || "X-SiteWatch-Auth";
  const tabs = document.getElementById("scan-access-tabs");
  const body = document.getElementById("scan-access-snippet");
  const snippets = data.snippets || {};
  const keys = Object.keys(snippets);
  if (!keys.length) {
    if (tabs) tabs.innerHTML = "";
    if (body) body.innerHTML = "";
    return;
  }
  if (!keys.includes(_scanAccessState.activeTab)) _scanAccessState.activeTab = keys[0];
  if (tabs) {
    tabs.innerHTML = keys.map((k) => {
      const cls = (k === _scanAccessState.activeTab) ? "btn-sm is-active" : "btn-sm";
      const label = (snippets[k] && snippets[k].title) || k;
      return '<button type="button" class="' + cls + '" data-scan-access-tab="' + k + '">' + escapeHtml(label) + '</button>';
    }).join("");
    tabs.querySelectorAll("[data-scan-access-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        _scanAccessState.activeTab = btn.dataset.scanAccessTab;
        renderScanAccess();
      });
    });
  }
  const snip = snippets[_scanAccessState.activeTab] || {};
  if (body) {
    body.innerHTML =
      '<div style="font-size:0.78rem;color:var(--muted);margin-bottom:0.4rem">' + escapeHtml(snip.where || "") + '</div>' +
      '<pre style="background:var(--bg-soft);border:1px solid var(--border);border-radius:6px;padding:0.6rem;overflow:auto;font-size:0.8rem;white-space:pre-wrap;word-break:break-all"><code id="scan-access-snippet-code">' + escapeHtml(snip.expression || "") + '</code></pre>' +
      '<div style="display:flex;gap:0.5rem;align-items:center;flex-wrap:wrap;margin-top:0.4rem">' +
        '<button class="btn-sm" type="button" id="scan-access-snippet-copy">Copy snippet</button>' +
        '<span style="font-size:0.75rem;color:var(--muted)">Action: ' + escapeHtml(snip.action || "") + '</span>' +
      '</div>';
    const copyBtn = document.getElementById("scan-access-snippet-copy");
    if (copyBtn) copyBtn.addEventListener("click", () => {
      const txt = snip.expression || "";
      navigator.clipboard.writeText(txt).then(() => {
        copyBtn.textContent = "Copied!";
        setTimeout(() => { copyBtn.textContent = "Copy snippet"; }, 1500);
      }).catch(() => { copyBtn.textContent = "Copy failed"; });
    });
  }
}

// ─────────────────────────────────────────────────────────────────
// Phase 5 — Assessment Access (per-asset authorized-access workflow)
// ─────────────────────────────────────────────────────────────────
// Augments the existing per-user scan-access page with an asset-
// scoped panel: pick a verified asset, see whether passive-scan
// signals look like the asset is behind a CDN/WAF, and run a single
// "Test Authorized Access" probe to confirm the rule the customer
// pasted on their side actually lets scanner traffic through. The
// per-user secret and vendor snippets are unchanged — only the
// status / probe surface is new.
const _ASSESSMENT_STATUS_META = {
  passed: { label: "Passed", tone: "ok",
    note: "Scanner traffic appears to be allowlisted." },
  likely_blocked_by_waf: { label: "Likely blocked", tone: "warn",
    note: "Authorized scanner traffic appears to still be filtered. Coverage may be limited." },
  likely_rate_limited: { label: "Likely rate limited", tone: "warn",
    note: "Asset returned 429. Rate-limit controls may still apply to scanner traffic." },
  challenge_detected: { label: "Challenge detected", tone: "warn",
    note: "JavaScript challenge / interstitial in the response body." },
  access_not_configured: { label: "Setup not confirmed", tone: "info",
    note: "Probe URL responded but did not yield a definitive verdict." },
  timed_out: { label: "Timed out", tone: "warn",
    note: "No response from the asset within the test window." },
  unknown_response: { label: "Unknown response", tone: "info",
    note: "Could not classify the response automatically." },
};
let _assessmentState = { assetId: null, loaded: false, data: null, history: [] };

function _assessmentVerifiedAssets() {
  const all = (state && Array.isArray(state.assets)) ? state.assets : [];
  return all.filter((a) => (a.verification_status || "") === "verified");
}

function _renderAssessmentStatusBadge(status) {
  if (!status) return '<span style="font-size:0.75rem;color:var(--muted)">No test on record</span>';
  const meta = _ASSESSMENT_STATUS_META[status] || _ASSESSMENT_STATUS_META.unknown_response;
  const color = meta.tone === "ok" ? "#1f8b4c" : (meta.tone === "warn" ? "#b35b00" : "#446");
  return `<span style="display:inline-block;padding:0.15rem 0.5rem;border-radius:999px;font-size:0.72rem;font-weight:600;background:${color}22;color:${color};border:1px solid ${color}55">${escapeHtml(meta.label)}</span>`;
}

function coverageLimitedCallout(reason) {
  // Reusable Coverage Limited block — surfaces operational context
  // (separate from findings) when scanner output suggests a CDN/WAF
  // got in the way. Callers pass any extra context string they want
  // to show.
  const msg = escapeHtml(reason || "Some checks may be incomplete because scanner traffic appears to be restricted.");
  return `<div class="coverage-limited" style="border:1px solid #b35b0055;background:#b35b0011;border-radius:6px;padding:0.6rem 0.75rem;margin:0.5rem 0;font-size:0.82rem;color:#7a3d00"><strong>Coverage Limited.</strong> ${msg} <a href="#scan-access" data-route-link="scan-access" style="color:#7a3d00;text-decoration:underline">Open Assessment Access Setup</a> to authorize scanner traffic for fuller results.</div>`;
}

// ── Phase 6: Assessment Access trust signals ────────────────────────
// Pure helpers (no DOM side-effects). These are used in three places:
//   1. The scan launch form, to warn before queueing.
//   2. The scan detail view, as a Coverage Limited callout.
//   3. The share viewer, via static/share.html.
// Trust state is derived from the server-side summary embedded in the
// scan detail / share payloads (see _assessment_access_summary_for_asset
// in sitewatch/server.py). The state vocabulary is intentionally small
// and never uses offensive wording.
const ASSESSMENT_TRUST_TONES = {
  verified:   { label: "Assessment Access: Verified",  tone: "ok" },
  warning:    { label: "Assessment Access: Warning",   tone: "warn" },
  restricted: { label: "Assessment Access: Restricted",tone: "warn" },
  not_tested: { label: "Assessment Access: Not tested",tone: "neutral" },
  unknown:    { label: "Assessment Access: Not tested",tone: "neutral" },
};

function assessmentTrustState(summary) {
  // Normalize a server-side assessment_access summary (or null) into a
  // shape the UI can render directly. Tolerates missing fields.
  const raw = summary || {};
  const state = String(raw.state || "unknown");
  const meta = ASSESSMENT_TRUST_TONES[state] || ASSESSMENT_TRUST_TONES.unknown;
  return {
    state,
    label: String(raw.label || meta.label),
    tone: meta.tone,
    coverageLimited: !!raw.coverage_limited,
    provider: String(raw.provider || ""),
    protected: !!raw.protected,
    lastPassedAt: raw.last_passed_at || null,
    lastFailedAt: raw.last_failed_at || null,
    latestStatus: raw.latest_status || null,
  };
}

function renderAssessmentAccessBadge(trust) {
  if (!trust) return "";
  const colorMap = { ok: "#1f8b4c", warn: "#b35b00", neutral: "#446" };
  const color = colorMap[trust.tone] || colorMap.neutral;
  const tip = trust.provider ? ` (${escapeHtml(trust.provider)})` : "";
  return `<span class="assessment-access-badge" style="display:inline-block;padding:0.15rem 0.5rem;border-radius:999px;font-size:0.72rem;font-weight:600;background:${color}22;color:${color};border:1px solid ${color}55">${escapeHtml(trust.label)}${tip}</span>`;
}

function renderScanLaunchAssessmentWarning(asset, trust, mode) {
  // The scan launch warning is *advisory only* — it never blocks a
  // queued scan. Passive-only modes are not warned about because they
  // do not authenticate against allowlists. Quick/Full warn-only.
  if (!asset || !trust) return "";
  if (mode === "passive") return "";
  if (trust.state === "verified") return "";
  if (trust.state === "not_tested") {
    return `<div class="scan-launch-warn" style="border:1px solid #b35b0055;background:#b35b0011;border-radius:6px;padding:0.55rem 0.7rem;margin-bottom:0.6rem;font-size:0.8rem;color:#7a3d00"><strong>Assessment Coverage Note.</strong> Authorized scanner access for <em>${escapeHtml(asset.name || "this asset")}</em> hasn't been tested yet. The scan will run, but coverage may be limited if protective controls reject scanner traffic. <a href="#scan-access" data-route-link="scan-access" style="color:#7a3d00;text-decoration:underline">Run Authorized Access Test</a> · <a href="#scan-access" data-route-link="scan-access" style="color:#7a3d00;text-decoration:underline">Open Setup</a></div>`;
  }
  // restricted or warning
  const provider = trust.provider ? ` Detected: <strong>${escapeHtml(trust.provider)}</strong>.` : "";
  const lastFail = trust.lastFailedAt ? ` Last failed test: ${escapeHtml(String(trust.lastFailedAt))}.` : "";
  return `<div class="scan-launch-warn" style="border:1px solid #b35b0055;background:#b35b0011;border-radius:6px;padding:0.55rem 0.7rem;margin-bottom:0.6rem;font-size:0.8rem;color:#7a3d00"><strong>Coverage Limited.</strong> Authorized scanner access for <em>${escapeHtml(asset.name || "this asset")}</em> is currently <strong>${escapeHtml(trust.label)}</strong>.${provider}${lastFail} Quick / Full scans will still run, but some checks may be incomplete. <a href="#scan-access" data-route-link="scan-access" style="color:#7a3d00;text-decoration:underline">Run Authorized Access Test</a> · <a href="#scan-access" data-route-link="scan-access" style="color:#7a3d00;text-decoration:underline">Open Setup</a></div>`;
}

function renderAssessmentCoverageNote(trust, opts) {
  // The Coverage Limited block surfaced inside scan detail / reports.
  // Always rendered as its own section, never mingled with findings.
  if (!trust || !trust.coverageLimited) return "";
  const reportMode = (opts && opts.mode) || "technical";
  const provider = trust.provider ? ` Detected: <strong>${escapeHtml(trust.provider)}</strong>.` : "";
  const last = trust.lastPassedAt
    ? ` Last successful authorized-access test: ${escapeHtml(String(trust.lastPassedAt))}.`
    : "";
  const lead = reportMode === "client"
    ? "Some automated checks may be incomplete because assessment traffic appears restricted by protective controls."
    : "Scanner traffic appears to be filtered by protective controls. Some checks may be incomplete; run a fresh Authorized Access Test before relying on a clean report.";
  return `<section class="coverage-limited-section" style="border:1px solid #b35b0055;background:#b35b0011;border-radius:6px;padding:0.7rem 0.85rem;margin:0.75rem 0;color:#7a3d00"><div style="font-weight:700;font-size:0.85rem;margin-bottom:0.2rem">Assessment Coverage Note</div><div style="font-size:0.82rem;line-height:1.45">${lead}${provider}${last}</div></section>`;
}

// In-memory cache for the latest GET /api/assessment-access response,
// keyed by asset id. Refreshed when the user changes the selected
// asset on the scan launch form. Failures are silent — the launch UI
// degrades gracefully to a "Not tested" warning.
const _assessmentTrustCache = new Map();
let _assessmentTrustInflight = null;
async function _loadAssessmentTrustForAsset(assetId) {
  if (!assetId) return null;
  if (_assessmentTrustCache.has(assetId)) return _assessmentTrustCache.get(assetId);
  if (_assessmentTrustInflight && _assessmentTrustInflight.id === assetId) {
    return _assessmentTrustInflight.promise;
  }
  const promise = (async () => {
    try {
      const res = await fetch(`/api/assessment-access?asset_id=${encodeURIComponent(assetId)}`, {
        credentials: "same-origin",
      });
      if (!res.ok) return null;
      const body = await res.json().catch(() => null);
      if (!body || !body.ok) return null;
      // The endpoint returns {ok, latest, history, protection}; massage
      // it into the same shape the scan-detail payload uses so the same
      // helpers can render it.
      const summary = {
        state: body.summary_state || (body.latest && body.latest.status === "passed" ? "verified"
              : (body.protection && body.protection.protected ? "warning" : "not_tested")),
        label: "",
        coverage_limited: !!(body.protection && body.protection.protected) ||
                          (body.latest && ["likely_blocked_by_waf","challenge_detected","likely_rate_limited"].includes(body.latest.status)),
        provider: (body.protection && body.protection.provider) || "",
        protected: !!(body.protection && body.protection.protected),
        last_passed_at: (body.history || []).find((r) => r.status === "passed")?.checked_at || null,
        last_failed_at: (body.history || []).find((r) => ["likely_blocked_by_waf","challenge_detected","likely_rate_limited"].includes(r.status))?.checked_at || null,
        latest_status: body.latest && body.latest.status,
      };
      const trust = assessmentTrustState(summary);
      _assessmentTrustCache.set(assetId, trust);
      return trust;
    } catch (_e) {
      return null;
    } finally {
      _assessmentTrustInflight = null;
    }
  })();
  _assessmentTrustInflight = { id: assetId, promise };
  return promise;
}

function _injectAssessmentAccessPanel() {
  const section = document.getElementById("section-scan-access");
  if (!section) return;
  if (document.getElementById("assessment-access-panel")) return;
  const panel = document.createElement("div");
  panel.id = "assessment-access-panel";
  panel.style.cssText = "margin:0.75rem 0 1rem;padding:0.75rem;border:1px solid var(--border);border-radius:6px;background:var(--bg-soft)";
  panel.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;flex-wrap:wrap">
      <div>
        <div style="font-size:0.78rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.04em">Assessment Access Setup</div>
        <div style="font-size:0.85rem">Pick a verified asset to see whether scanner traffic is allowlisted.</div>
      </div>
      <span id="assessment-access-status-pill"></span>
    </div>
    <div style="display:flex;gap:0.5rem;align-items:center;flex-wrap:wrap;margin-top:0.5rem">
      <select id="assessment-access-asset" style="flex:1;min-width:18rem;padding:0.4rem"></select>
      <button class="btn-sm" id="assessment-access-test-btn" type="button" disabled>Test Authorized Access</button>
    </div>
    <div id="assessment-access-detail" style="margin-top:0.5rem;font-size:0.82rem;color:var(--muted);line-height:1.45"></div>
    <details style="margin-top:0.5rem">
      <summary style="cursor:pointer;font-size:0.78rem;color:var(--muted)">Recent test history</summary>
      <div id="assessment-access-history" style="margin-top:0.4rem;font-size:0.78rem"></div>
    </details>`;
  section.insertBefore(panel, section.firstChild.nextSibling);
}

function _renderAssessmentAccessAssetOptions() {
  const sel = document.getElementById("assessment-access-asset");
  if (!sel) return;
  const assets = _assessmentVerifiedAssets();
  if (!assets.length) {
    sel.innerHTML = '<option value="">No verified assets — verify ownership first</option>';
    sel.disabled = true;
    return;
  }
  sel.disabled = false;
  const current = String(_assessmentState.assetId || "");
  sel.innerHTML = '<option value="">— pick a verified asset —</option>' + assets.map((a) =>
    `<option value="${a.id}"${String(a.id) === current ? " selected" : ""}>${escapeHtml(a.name || a.base_url)}</option>`
  ).join("");
}

async function _loadAssessmentAccessForAsset(assetId) {
  const detail = document.getElementById("assessment-access-detail");
  const pill = document.getElementById("assessment-access-status-pill");
  const btn = document.getElementById("assessment-access-test-btn");
  if (detail) detail.textContent = "Loading…";
  if (pill) pill.innerHTML = "";
  if (btn) btn.disabled = true;
  try {
    const resp = await fetch(`/api/assessment-access?asset_id=${encodeURIComponent(assetId)}`, { credentials: "same-origin" });
    if (!resp.ok) {
      if (detail) detail.textContent = "Could not load access status (HTTP " + resp.status + ").";
      return;
    }
    const data = await resp.json();
    _assessmentState.data = data;
    _assessmentState.assetId = assetId;
    if (btn) btn.disabled = false;
    const prot = data.protection || {};
    const latest = data.latest_test || null;
    if (pill) pill.innerHTML = _renderAssessmentStatusBadge(latest && latest.status);
    const protBits = [];
    if (prot.protected) {
      const provider = prot.provider ? `Likely ${escapeHtml(prot.provider)}` : "Protection signals detected";
      protBits.push(`<strong>${provider}</strong> — assessment traffic may be restricted; the rule below should be in place on the customer side.`);
    } else {
      protBits.push("No CDN/WAF signature observed in recent passive scans (may still be present).");
    }
    if (latest) {
      const meta = _ASSESSMENT_STATUS_META[latest.status] || _ASSESSMENT_STATUS_META.unknown_response;
      protBits.push(`Last test: <em>${escapeHtml(meta.label)}</em> — ${escapeHtml(latest.message || meta.note)}`);
    } else {
      protBits.push("No Authorized Access test on record yet.");
    }
    if (detail) detail.innerHTML = protBits.join("<br>");
    // Refresh history list (separate call so it stays cheap on the
    // first paint — no auto-load, but the details element triggers it
    // when opened).
    _loadAssessmentAccessHistory(assetId);
  } catch (err) {
    if (detail) detail.textContent = "Could not load access status: " + ((err && err.message) || err);
  }
}

async function _loadAssessmentAccessHistory(assetId) {
  const root = document.getElementById("assessment-access-history");
  if (!root) return;
  root.textContent = "Loading…";
  try {
    const resp = await fetch(`/api/assessment-access/list?asset_id=${encodeURIComponent(assetId)}&limit=10`, { credentials: "same-origin" });
    if (!resp.ok) { root.textContent = "Could not load history."; return; }
    const data = await resp.json();
    const tests = data.tests || [];
    if (!tests.length) { root.innerHTML = '<span style="color:var(--muted)">No tests yet.</span>'; return; }
    root.innerHTML = tests.map((t) => {
      const meta = _ASSESSMENT_STATUS_META[t.status] || _ASSESSMENT_STATUS_META.unknown_response;
      return `<div style="padding:0.25rem 0;border-bottom:1px solid var(--border)">${_renderAssessmentStatusBadge(t.status)} <span style="margin-left:0.4rem;color:var(--muted);font-size:0.72rem">${escapeHtml(t.checked_at || "")}</span><div style="color:var(--muted);font-size:0.72rem;margin-top:0.15rem">${escapeHtml(t.message || meta.note)}</div></div>`;
    }).join("");
  } catch (err) {
    root.textContent = "Could not load history.";
  }
}

async function _runAssessmentAccessTest() {
  const assetId = _assessmentState.assetId;
  if (!assetId) return;
  const btn = document.getElementById("assessment-access-test-btn");
  const detail = document.getElementById("assessment-access-detail");
  if (btn) { btn.disabled = true; btn.textContent = "Testing…"; }
  try {
    const resp = await fetch("/api/assessment-access/test", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ asset_id: Number(assetId) }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      if (detail) detail.textContent = "Test failed: " + (data && data.message ? data.message : "HTTP " + resp.status);
    } else {
      // Re-fetch the asset summary so the pill + history update.
      await _loadAssessmentAccessForAsset(assetId);
    }
  } catch (err) {
    if (detail) detail.textContent = "Test failed: " + ((err && err.message) || err);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Test Authorized Access"; }
  }
}

function wireAssessmentAccessPanel() {
  _injectAssessmentAccessPanel();
  _renderAssessmentAccessAssetOptions();
  const sel = document.getElementById("assessment-access-asset");
  const btn = document.getElementById("assessment-access-test-btn");
  if (sel && !sel.dataset.bound) {
    sel.dataset.bound = "1";
    sel.addEventListener("change", () => {
      const id = sel.value ? Number(sel.value) : null;
      _assessmentState.assetId = id;
      if (id) _loadAssessmentAccessForAsset(id);
      else {
        const d = document.getElementById("assessment-access-detail");
        if (d) d.textContent = "";
        const p = document.getElementById("assessment-access-status-pill");
        if (p) p.innerHTML = "";
        if (btn) btn.disabled = true;
      }
    });
  }
  if (btn && !btn.dataset.bound) {
    btn.dataset.bound = "1";
    btn.addEventListener("click", _runAssessmentAccessTest);
  }
}

function wireScanAccessButtons() {
  const toggle = document.getElementById("scan-access-toggle-btn");
  const copy = document.getElementById("scan-access-copy-btn");
  const regen = document.getElementById("scan-access-regen-btn");
  const secretEl = document.getElementById("scan-access-secret");
  const msg = document.getElementById("scan-access-msg");
  if (toggle && !toggle.dataset.bound) {
    toggle.dataset.bound = "1";
    toggle.addEventListener("click", () => {
      if (!secretEl) return;
      const showing = secretEl.type === "text";
      secretEl.type = showing ? "password" : "text";
      toggle.textContent = showing ? "Show" : "Hide";
    });
  }
  if (copy && !copy.dataset.bound) {
    copy.dataset.bound = "1";
    copy.addEventListener("click", () => {
      if (!secretEl || !secretEl.value) return;
      navigator.clipboard.writeText(secretEl.value).then(() => {
        if (msg) { msg.textContent = "Secret copied to clipboard."; setTimeout(() => { msg.textContent = ""; }, 2000); }
      }).catch(() => { if (msg) msg.textContent = "Copy failed."; });
    });
  }
  if (regen && !regen.dataset.bound) {
    regen.dataset.bound = "1";
    regen.addEventListener("click", async () => {
      if (!confirm("Regenerate the scan-access secret? You'll need to update the rule on every site that uses it.")) return;
      regen.disabled = true;
      try {
        const resp = await fetch("/api/scan-access/regenerate", {
          method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json" }, body: "{}",
        });
        if (!resp.ok) {
          if (msg) msg.textContent = "Regenerate failed (HTTP " + resp.status + ").";
          return;
        }
        _scanAccessState.data = await resp.json();
        renderScanAccess();
        if (msg) { msg.textContent = "New secret generated. Update your WAF rule."; setTimeout(() => { msg.textContent = ""; }, 3500); }
      } catch (err) {
        if (msg) msg.textContent = "Regenerate failed: " + (err && err.message || err);
      } finally {
        regen.disabled = false;
      }
    });
  }
}

// ─── Mobile nav hamburger toggle ─────────────────────────────────────────
(function () {
  function bindHamburger() {
    const btn = document.getElementById("nav-hamburger");
    if (!btn || btn.dataset.bound) return;
    btn.dataset.bound = "1";
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      const open = document.body.classList.toggle("nav-open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    // Close drawer when a nav item is clicked (mobile UX)
    document.querySelectorAll("#workspace-nav [data-nav-target]").forEach((a) => {
      a.addEventListener("click", () => {
        if (window.matchMedia("(max-width: 760px)").matches) {
          document.body.classList.remove("nav-open");
          btn.setAttribute("aria-expanded", "false");
        }
      });
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindHamburger);
  } else {
    bindHamburger();
  }
})();

// ── Platform admin (super_admin only) ──────────────────────────────────
// Tenant management UI: list every customer, suspend/reactivate sign-in,
// purge their data, and onboard new companies with a one-time temp
// password. All endpoints under /api/platform/* are gated server-side.

// Muted palette: avoid the saturated reds/greens/oranges that were
// "blinding" in the previous build. These are dark-theme friendly.
const PLATFORM_COLORS = {
  ok: "#9ec79e",      // soft sage
  warn: "#d6b97a",    // soft amber
  bad: "#d68a8a",     // soft rose (replaces #f88)
  badBorder: "#7a4444",
  muted: "#9aa0a6",
  info: "#9ab8d6",
};

async function loadPlatformSection() {
  const msg = document.getElementById("platform-msg");
  const wrap = document.getElementById("platform-tenants-table");
  if (!wrap) return;
  if (msg) msg.textContent = "";
  wrap.innerHTML = `<p class="muted" style="font-size:0.8rem">Loading companies…</p>`;
  document.getElementById("platform-refresh-btn").onclick = loadPlatformSection;
  document.getElementById("platform-onboard-btn").onclick = openOnboardDialog;
  document.getElementById("platform-bulk-suspend-btn").onclick = () => platformBulkAct("suspend");
  document.getElementById("platform-bulk-purge-btn").onclick = () => platformBulkAct("purge");
  const refreshScansBtn = document.getElementById("platform-scans-refresh-btn");
  if (refreshScansBtn) refreshScansBtn.onclick = loadPlatformScans;
  const bulkDelScansBtn = document.getElementById("platform-bulk-delete-scans-btn");
  if (bulkDelScansBtn) bulkDelScansBtn.onclick = platformBulkDeleteScans;
  const filterEl = document.getElementById("platform-scan-filter");
  if (filterEl) filterEl.oninput = () => renderPlatformScans(window._platformScansCache || []);
  // Wire sub-tab switcher (Companies | Scans)
  document.querySelectorAll(".platform-tab").forEach((btn) => {
    btn.onclick = () => switchPlatformTab(btn.dataset.platformTab);
  });
  try {
    const res = await api("/api/platform/tenants");
    renderPlatformTenants(res.tenants || []);
  } catch (e) {
    wrap.innerHTML = `<p style="color:${PLATFORM_COLORS.bad};font-size:0.85rem">Failed to load companies: ${escapeHtml(String(e?.message || e))}</p>`;
  }
  // Pre-fetch scans so switching tabs feels instant.
  loadPlatformScans();
}

function switchPlatformTab(tab) {
  const panes = {
    companies: document.getElementById("platform-pane-companies"),
    scans: document.getElementById("platform-pane-scans"),
    monitoring: document.getElementById("platform-pane-monitoring"),
  };
  const titles = { companies: "Companies", scans: "Scans", monitoring: "Platform Monitoring" };
  const active = panes[tab] ? tab : "companies";
  Object.keys(panes).forEach((k) => {
    if (panes[k]) panes[k].style.display = (k === active) ? "" : "none";
  });
  const title = document.getElementById("platform-page-title");
  if (title) title.textContent = titles[active] || "Platform";
  document.querySelectorAll(".platform-tab").forEach((btn) => {
    const isActive = btn.dataset.platformTab === active;
    btn.classList.toggle("is-active", isActive);
    btn.setAttribute("aria-selected", isActive ? "true" : "false");
    btn.style.background = isActive ? "#2a2a2a" : "transparent";
    btn.style.color = isActive ? "#eee" : "#bbb";
  });
  if (active === "monitoring") {
    loadPlatformMonitoring();
  }
}

// ===== Phase 7: Platform Monitoring (super_admin) ===========================
//
// Cross-tenant security-posture surface. Renders the payload returned by
// /api/platform/monitoring (see _platform_monitoring in sitewatch/server.py).
// Filters are applied client-side over the in-memory snapshot — the data
// volume is small (one row per asset), so a server round-trip per filter
// would be wasteful. Reflects the same Assessment Access state we wired
// in Phase 6 — coverage_limited rows are visually flagged the same way as
// the per-scan badge so the operator sees the same vocabulary everywhere.
let _platformMonitoringData = null;
let _platformMonitoringFilters = { risk: "", coverage: "", attention: "", text: "" };

async function loadPlatformMonitoring() {
  const wrap = document.getElementById("pm-table-wrap");
  const msg = document.getElementById("pm-msg");
  const sumEl = document.getElementById("pm-summary");
  if (!wrap) return;
  if (msg) msg.textContent = "";
  wrap.innerHTML = `<p class="muted" style="font-size:0.85rem;padding:1rem">Loading monitoring data…</p>`;
  try {
    const res = await api("/api/platform/monitoring");
    _platformMonitoringData = res || {};
    renderPlatformMonitoringSummary(sumEl, _platformMonitoringData.summary || {});
    renderPlatformMonitoringTable();
  } catch (e) {
    const status = e && e.status;
    if (status === 403) {
      wrap.innerHTML = `<div class="pm-empty">Platform Monitoring is restricted to platform operators (super_admin).</div>`;
    } else {
      wrap.innerHTML = `<div class="pm-empty" style="color:#c9534b">Failed to load monitoring data: ${escapeHtml(String(e?.message || e))}</div>`;
    }
  }
  // Bind the filters (idempotent — same elements every load).
  ["pm-filter-risk", "pm-filter-coverage", "pm-filter-attention"].forEach((id) => {
    const el = document.getElementById(id);
    if (el && !el._pmBound) {
      el.addEventListener("change", () => {
        _platformMonitoringFilters[id.replace("pm-filter-", "")] = el.value;
        renderPlatformMonitoringTable();
      });
      el._pmBound = true;
    }
  });
  const tx = document.getElementById("pm-filter-text");
  if (tx && !tx._pmBound) {
    tx.addEventListener("input", () => {
      _platformMonitoringFilters.text = tx.value.toLowerCase();
      renderPlatformMonitoringTable();
    });
    tx._pmBound = true;
  }
  const refresh = document.getElementById("pm-refresh-btn");
  if (refresh && !refresh._pmBound) {
    refresh.addEventListener("click", loadPlatformMonitoring);
    refresh._pmBound = true;
  }
}

function renderPlatformMonitoringSummary(host, summary) {
  if (!host) return;
  const rb = summary.risk_breakdown || {};
  const cb = summary.coverage_breakdown || {};
  host.innerHTML = `
    <div class="calm-card">
      <div class="calm-card-title">Assets monitored</div>
      <div class="calm-metric">${summary.assets_total || 0}</div>
    </div>
    <div class="calm-card">
      <div class="calm-card-title">Websites Requiring Attention</div>
      <div class="calm-metric">${summary.needs_attention || 0}</div>
    </div>
    <div class="calm-card">
      <div class="calm-card-title">Coverage Limited</div>
      <div class="calm-metric">${summary.coverage_limited || 0}</div>
      <div class="muted" style="font-size:0.72rem;margin-top:0.2rem">Restricted by protective controls</div>
    </div>
    <div class="calm-card">
      <div class="calm-card-title">No recent scan</div>
      <div class="calm-metric">${summary.stale || 0}</div>
      <div class="muted" style="font-size:0.72rem;margin-top:0.2rem">> ${summary.stale_threshold_days || 14} days</div>
    </div>
    <div class="calm-card">
      <div class="calm-card-title">Risk breakdown</div>
      <div style="display:flex;gap:0.3rem;flex-wrap:wrap;margin-top:0.3rem">
        <span class="calm-pill calm-pill--critical">Crit ${rb.critical || 0}</span>
        <span class="calm-pill calm-pill--high">High ${rb.high || 0}</span>
        <span class="calm-pill calm-pill--medium">Med ${rb.medium || 0}</span>
        <span class="calm-pill calm-pill--low">Low ${rb.low || 0}</span>
        <span class="calm-pill calm-pill--none">Clean ${rb.none || 0}</span>
      </div>
    </div>
    <div class="calm-card">
      <div class="calm-card-title">Coverage breakdown</div>
      <div style="display:flex;gap:0.3rem;flex-wrap:wrap;margin-top:0.3rem">
        <span class="calm-pill calm-pill--verified">Verified ${cb.verified || 0}</span>
        <span class="calm-pill calm-pill--warning">Warning ${cb.warning || 0}</span>
        <span class="calm-pill calm-pill--restricted">Limited ${cb.restricted || 0}</span>
        <span class="calm-pill calm-pill--not_tested">Untested ${cb.not_tested || 0}</span>
      </div>
    </div>
  `;
}

function renderPlatformMonitoringTable() {
  const wrap = document.getElementById("pm-table-wrap");
  if (!wrap || !_platformMonitoringData) return;
  const f = _platformMonitoringFilters;
  let rows = (_platformMonitoringData.assets || []).slice();
  if (f.risk) rows = rows.filter((r) => r.risk === f.risk);
  if (f.coverage) rows = rows.filter((r) => r.assessment_access && r.assessment_access.state === f.coverage);
  if (f.attention === "needs_attention") rows = rows.filter((r) => (r.attention_reasons || []).length > 0);
  if (f.attention === "coverage_limited") rows = rows.filter((r) => r.assessment_access && r.assessment_access.coverage_limited);
  if (f.attention === "stale") rows = rows.filter((r) => r.stale);
  if (f.text) {
    rows = rows.filter((r) =>
      String(r.asset_name || "").toLowerCase().includes(f.text) ||
      String(r.base_url || "").toLowerCase().includes(f.text)
    );
  }
  if (!rows.length) {
    wrap.innerHTML = `<div class="pm-empty">No assets match the current filters.</div>`;
    return;
  }
  const fmtTs = (ts) => {
    if (!ts) return "—";
    try {
      const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
      if (isNaN(d.getTime())) return "—";
      return d.toLocaleString();
    } catch (_) { return "—"; }
  };
  const sevPill = (sev) => {
    const map = { critical: "Crit", high: "High", medium: "Med", low: "Low", none: "Clean" };
    return `<span class="calm-pill calm-pill--${sev}">${map[sev] || sev}</span>`;
  };
  const covPill = (acc) => {
    if (!acc) return "—";
    const lbl = acc.coverage_limited ? "Coverage Limited" :
      (acc.state === "verified" ? "Verified" :
       acc.state === "warning" ? "Warning" :
       acc.state === "not_tested" ? "Not tested" : (acc.label || acc.state));
    return `<span class="calm-pill calm-pill--${acc.state}">${escapeHtml(lbl)}</span>`;
  };
  wrap.innerHTML = `
    <table class="pm-table">
      <thead>
        <tr>
          <th>Asset</th>
          <th>Risk</th>
          <th>Findings (C/H/M/L)</th>
          <th>Coverage</th>
          <th>Last scan</th>
          <th>Status</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        ${rows.map((r) => {
          const sc = r.severity_counts || {};
          const attention = (r.attention_reasons || []);
          const reasons = attention.map((x) => {
            if (x === "elevated_risk") return "Elevated risk";
            if (x === "coverage_limited") return "Coverage limited";
            if (x === "no_recent_scan") return "No recent scan";
            return x;
          }).join(", ");
          const reportLink = r.latest_scan_id ?
            `<a href="#report:${r.latest_scan_id}" title="Open report">Open report</a>` :
            `<span class="muted">No scan yet</span>`;
          return `
            <tr class="${attention.length ? 'pm-row-attention' : ''}">
              <td>
                <div style="font-weight:600">${escapeHtml(r.asset_name || '(unnamed)')}</div>
                <div class="muted" style="font-size:0.74rem">${escapeHtml(r.base_url || '')}</div>
              </td>
              <td>${sevPill(r.risk || 'none')}</td>
              <td style="font-variant-numeric:tabular-nums">
                <span style="color:var(--critical)">${sc.critical || 0}</span> /
                <span style="color:var(--high)">${sc.high || 0}</span> /
                <span style="color:var(--medium)">${sc.medium || 0}</span> /
                <span style="color:var(--low)">${sc.low || 0}</span>
              </td>
              <td>${covPill(r.assessment_access)}</td>
              <td>${fmtTs(r.latest_scan_requested_at)} ${r.stale ? '<span class="calm-pill calm-pill--stale">Stale</span>' : ''}</td>
              <td>${reasons ? `<span class="muted" style="font-size:0.78rem">${escapeHtml(reasons)}</span>` : `<span class="muted">OK</span>`}</td>
              <td style="text-align:right">${reportLink}</td>
            </tr>
          `;
        }).join("")}
      </tbody>
    </table>
  `;
}

async function loadPlatformScans() {
  const wrap = document.getElementById("platform-scans-table");
  const msg = document.getElementById("platform-scans-msg");
  if (!wrap) return;
  if (msg) msg.textContent = "";
  wrap.innerHTML = `<p class="muted" style="font-size:0.8rem">Loading scans…</p>`;
  try {
    const res = await api("/api/platform/scans");
    window._platformScansCache = res.scans || [];
    renderPlatformScans(window._platformScansCache);
  } catch (e) {
    wrap.innerHTML = `<p style="color:#f88;font-size:0.85rem">Failed to load scans: ${escapeHtml(String(e?.message || e))}</p>`;
  }
}

function renderPlatformScans(scans) {
  const wrap = document.getElementById("platform-scans-table");
  if (!wrap) return;
  const filterEl = document.getElementById("platform-scan-filter");
  const q = (filterEl?.value || "").trim().toLowerCase();
  const filtered = q
    ? scans.filter((s) =>
        (s.owner_email || "").toLowerCase().includes(q) ||
        (s.asset_name || "").toLowerCase().includes(q) ||
        (s.scanner || "").toLowerCase().includes(q) ||
        (s.status || "").toLowerCase().includes(q))
    : scans;
  if (!filtered.length) {
    wrap.innerHTML = `<p class="muted" style="font-size:0.85rem">${scans.length ? "No scans match that filter." : "No scans on the platform yet."}</p>`;
    updatePlatformBulkScansBtn();
    return;
  }
  const fmt = (ts) => ts ? new Date(ts * 1000).toLocaleString() : "—";
  // Muted status palette — no eye-searing greens or oranges.
  const statusColor = (st) => ({
    completed: PLATFORM_COLORS.ok,
    failed: PLATFORM_COLORS.bad,
    running: PLATFORM_COLORS.warn,
    queued: PLATFORM_COLORS.info,
    requested: PLATFORM_COLORS.info,
    cancelled: PLATFORM_COLORS.muted,
    partial_complete: PLATFORM_COLORS.warn,
    skipped: PLATFORM_COLORS.muted,
  })[String(st || "").toLowerCase()] || "#ccc";
  const inFlight = (st) => ["running", "queued", "requested", "cancelling"].includes(String(st || "").toLowerCase());
  const rows = filtered.map((s) => {
    const busy = inFlight(s.status);
    return `
    <tr style="border-bottom:1px solid #222">
      <td style="padding:0.5rem;text-align:center">
        <input type="checkbox" class="js-platform-scan-check" data-id="${s.id}" data-status="${escapeHtml(s.status || "")}"${busy ? " disabled title=\"Cancel this scan first\"" : ""} />
      </td>
      <td style="padding:0.5rem;font-size:0.78rem;color:#aaa">#${s.id}</td>
      <td style="padding:0.5rem">
        <div style="font-weight:600;font-size:0.82rem">${escapeHtml(s.owner_email || "—")}</div>
        <div class="muted" style="font-size:0.72rem">${escapeHtml(s.asset_name || "—")}</div>
      </td>
      <td style="padding:0.5rem;font-size:0.78rem;color:#bbb">${escapeHtml(s.scanner || "—")}</td>
      <td style="padding:0.5rem;font-size:0.78rem;color:${statusColor(s.status)}">${escapeHtml(s.status || "—")}</td>
      <td style="padding:0.5rem;font-size:0.78rem;text-align:right;color:#ccc">${s.finding_count ?? 0}</td>
      <td style="padding:0.5rem;font-size:0.72rem;color:#aaa">${fmt(s.completed_at || s.created_at)}</td>
      <td style="padding:0.5rem;text-align:right;white-space:nowrap">
        <button class="btn-sm js-platform-open-scan" data-id="${s.id}" data-asset="${s.asset_id}">Open</button>
        <button class="btn-sm js-platform-delete-scan" data-id="${s.id}" data-status="${escapeHtml(s.status || "")}" style="color:${PLATFORM_COLORS.bad};border-color:${PLATFORM_COLORS.badBorder}"${busy ? ' title="Cancel this scan first, then delete"' : ""}>Delete</button>
      </td>
    </tr>`;
  }).join("");
  wrap.innerHTML = `
    <p class="muted" style="font-size:0.75rem;margin:0 0 0.4rem;color:#888">Showing ${filtered.length} of ${scans.length} scan(s).</p>
    <div style="overflow-x:auto">
      <table style="width:100%;border-collapse:collapse;font-size:0.85rem">
        <thead><tr style="text-align:left;border-bottom:1px solid #2a2a2a;color:#999">
          <th style="padding:0.4rem 0.5rem;text-align:center;width:32px"><input type="checkbox" id="platform-scans-check-all" /></th>
          <th style="padding:0.4rem 0.5rem">Scan</th>
          <th style="padding:0.4rem 0.5rem">Tenant / Asset</th>
          <th style="padding:0.4rem 0.5rem">Scanner</th>
          <th style="padding:0.4rem 0.5rem">Status</th>
          <th style="padding:0.4rem 0.5rem;text-align:right">Findings</th>
          <th style="padding:0.4rem 0.5rem">When</th>
          <th></th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
  wrap.querySelectorAll(".js-platform-open-scan").forEach((b) => {
    b.onclick = () => {
      const sid = b.dataset.id;
      const aid = b.dataset.asset;
      try { localStorage.setItem("sw_active_asset", String(aid)); } catch (_) {}
      window.location.hash = `#section-findings?scan=${encodeURIComponent(sid)}`;
      window.location.reload();
    };
  });
  wrap.querySelectorAll(".js-platform-delete-scan").forEach((b) => {
    b.onclick = () => platformDeleteScan(b.dataset.id, b.dataset.status);
  });
  wrap.querySelectorAll(".js-platform-scan-check").forEach((cb) => {
    cb.onchange = updatePlatformBulkScansBtn;
  });
  const allCb = document.getElementById("platform-scans-check-all");
  if (allCb) allCb.onchange = () => {
    wrap.querySelectorAll(".js-platform-scan-check:not(:disabled)").forEach((cb) => { cb.checked = allCb.checked; });
    updatePlatformBulkScansBtn();
  };
  updatePlatformBulkScansBtn();
}

function updatePlatformBulkScansBtn() {
  const btn = document.getElementById("platform-bulk-delete-scans-btn");
  if (!btn) return;
  const n = document.querySelectorAll(".js-platform-scan-check:checked").length;
  btn.disabled = n === 0;
  btn.textContent = n ? `Delete selected (${n})` : "Delete selected";
}

async function platformDeleteScan(scanId, status) {
  const msg = document.getElementById("platform-scans-msg");
  const inFlight = ["running", "queued", "requested", "cancelling"].includes(String(status || "").toLowerCase());
  if (inFlight) {
    if (msg) { msg.style.color = PLATFORM_COLORS.warn; msg.textContent = `Scan #${scanId} is ${status} — cancel it first, then delete.`; }
    return;
  }
  const typed = window.prompt(
    `Permanently delete scan #${scanId} and ALL of its findings? This cannot be undone.\n\nType DELETE to confirm:`);
  if (typed !== "DELETE") return;
  try {
    await api(`/api/scans/${scanId}/delete`, {
      method: "POST",
      body: JSON.stringify({ confirm: true }),
    });
    if (msg) { msg.style.color = PLATFORM_COLORS.ok; msg.textContent = `Scan #${scanId} deleted.`; }
    loadPlatformScans();
  } catch (e) {
    if (msg) { msg.style.color = PLATFORM_COLORS.bad; msg.textContent = String(e?.message || e); }
  }
}

async function platformBulkDeleteScans() {
  const msg = document.getElementById("platform-scans-msg");
  const ids = Array.from(document.querySelectorAll(".js-platform-scan-check:checked"))
    .map((cb) => cb.dataset.id);
  if (!ids.length) return;
  const typed = window.prompt(
    `Permanently delete ${ids.length} scan(s) and ALL of their findings? This cannot be undone.\n\nType DELETE to confirm:`);
  if (typed !== "DELETE") return;
  let okCount = 0, failCount = 0;
  const failures = [];
  for (const id of ids) {
    try {
      await api(`/api/scans/${id}/delete`, { method: "POST", body: JSON.stringify({ confirm: true }) });
      okCount++;
    } catch (e) {
      failCount++;
      failures.push(`#${id}: ${e?.message || e}`);
    }
  }
  if (msg) {
    if (failCount) {
      msg.style.color = PLATFORM_COLORS.warn;
      msg.textContent = `Deleted ${okCount}, failed ${failCount}. ${failures.slice(0, 2).join(" · ")}`;
    } else {
      msg.style.color = PLATFORM_COLORS.ok;
      msg.textContent = `Deleted ${okCount} scan(s).`;
    }
  }
  loadPlatformScans();
}

function renderPlatformTenants(tenants) {
  const wrap = document.getElementById("platform-tenants-table");
  if (!wrap) return;
  // Cache for bulk actions to look up email by id when prompting.
  window._platformTenantsCache = tenants;
  if (!tenants.length) {
    wrap.innerHTML = `<p class="muted" style="font-size:0.85rem">No companies yet. Click "Onboard company" to create the first one.</p>`;
    updatePlatformBulkTenantsBtns();
    return;
  }
  const fmt = (ts) => ts ? new Date(ts * 1000).toLocaleDateString() : "—";
  const rows = tenants.map((t) => {
    const status = t.is_active
      ? `<span style="color:${PLATFORM_COLORS.ok}">active</span>`
      : `<span style="color:${PLATFORM_COLORS.warn}">suspended</span>`;
    const toggle = t.is_active
      ? `<button class="btn-sm js-platform-suspend" data-id="${t.id}" data-email="${escapeHtml(t.email || "")}">Suspend</button>`
      : `<button class="btn-sm js-platform-reactivate" data-id="${t.id}">Reactivate</button>`;
    return `
      <tr style="border-bottom:1px solid #222">
        <td style="padding:0.5rem;text-align:center">
          <input type="checkbox" class="js-platform-tenant-check" data-id="${t.id}" data-email="${escapeHtml(t.email || "")}" data-active="${t.is_active ? 1 : 0}" />
        </td>
        <td style="padding:0.5rem"><div style="font-weight:600">${escapeHtml(t.name || "—")}</div>
            <div class="muted" style="font-size:0.72rem;color:#888">${escapeHtml(t.email || "")}</div></td>
        <td style="padding:0.5rem;font-size:0.78rem;color:#bbb">${escapeHtml(t.role || "")}</td>
        <td style="padding:0.5rem;font-size:0.78rem">${status}</td>
        <td style="padding:0.5rem;font-size:0.78rem;text-align:right;color:#ccc">${t.asset_count ?? 0}</td>
        <td style="padding:0.5rem;font-size:0.78rem;text-align:right;color:#ccc">${t.scan_count ?? 0}</td>
        <td style="padding:0.5rem;font-size:0.72rem;color:#aaa">${fmt(t.created_at)}</td>
        <td style="padding:0.5rem;font-size:0.72rem;color:#aaa">${fmt(t.last_session_at)}</td>
        <td style="padding:0.5rem;text-align:right;white-space:nowrap">
          ${toggle}
          <button class="btn-sm js-platform-purge" data-id="${t.id}" data-email="${escapeHtml(t.email || "")}" style="color:${PLATFORM_COLORS.bad};border-color:${PLATFORM_COLORS.badBorder}">Purge</button>
        </td>
      </tr>`;
  }).join("");
  wrap.innerHTML = `
    <div style="overflow-x:auto">
      <table style="width:100%;border-collapse:collapse;font-size:0.85rem">
        <thead><tr style="text-align:left;border-bottom:1px solid #2a2a2a;color:#999">
          <th style="padding:0.4rem 0.5rem;text-align:center;width:32px"><input type="checkbox" id="platform-tenants-check-all" /></th>
          <th style="padding:0.4rem 0.5rem">Company</th>
          <th style="padding:0.4rem 0.5rem">Role</th>
          <th style="padding:0.4rem 0.5rem">Status</th>
          <th style="padding:0.4rem 0.5rem;text-align:right">Assets</th>
          <th style="padding:0.4rem 0.5rem;text-align:right">Scans</th>
          <th style="padding:0.4rem 0.5rem">Created</th>
          <th style="padding:0.4rem 0.5rem">Last seen</th>
          <th></th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
  wrap.querySelectorAll(".js-platform-suspend").forEach((b) => b.onclick = () => platformAct(b.dataset.id, "suspend", b.dataset.email));
  wrap.querySelectorAll(".js-platform-reactivate").forEach((b) => b.onclick = () => platformAct(b.dataset.id, "reactivate"));
  wrap.querySelectorAll(".js-platform-purge").forEach((b) => b.onclick = () => platformPurge(b.dataset.id, b.dataset.email));
  wrap.querySelectorAll(".js-platform-tenant-check").forEach((cb) => {
    cb.onchange = updatePlatformBulkTenantsBtns;
  });
  const allCb = document.getElementById("platform-tenants-check-all");
  if (allCb) allCb.onchange = () => {
    wrap.querySelectorAll(".js-platform-tenant-check").forEach((cb) => { cb.checked = allCb.checked; });
    updatePlatformBulkTenantsBtns();
  };
  updatePlatformBulkTenantsBtns();
}

function updatePlatformBulkTenantsBtns() {
  const checks = Array.from(document.querySelectorAll(".js-platform-tenant-check:checked"));
  const susBtn = document.getElementById("platform-bulk-suspend-btn");
  const purBtn = document.getElementById("platform-bulk-purge-btn");
  // Suspend only makes sense for currently-active rows; gate by that.
  const activeCount = checks.filter((cb) => cb.dataset.active === "1").length;
  if (susBtn) {
    susBtn.disabled = activeCount === 0;
    susBtn.textContent = activeCount ? `Suspend selected (${activeCount})` : "Suspend selected";
  }
  if (purBtn) {
    purBtn.disabled = checks.length === 0;
    purBtn.textContent = checks.length ? `Purge selected (${checks.length})` : "Purge selected";
  }
}

async function platformBulkAct(action) {
  const msg = document.getElementById("platform-msg");
  const checks = Array.from(document.querySelectorAll(".js-platform-tenant-check:checked"));
  const targets = action === "suspend"
    ? checks.filter((cb) => cb.dataset.active === "1")
    : checks;
  if (!targets.length) return;
  if (action === "purge") {
    const emails = targets.map((cb) => cb.dataset.email).filter(Boolean);
    const typed = window.prompt(
      `PURGE deletes ALL data for ${targets.length} compan${targets.length === 1 ? "y" : "ies"} — assets, scans, findings, schedules, alerts, sessions — and removes the user(s).\n\n${emails.join("\n")}\n\nThis cannot be undone. Type PURGE to confirm:`);
    if (typed !== "PURGE") return;
    let okCount = 0, failCount = 0;
    const failures = [];
    for (const cb of targets) {
      try {
        await api(`/api/platform/tenants/${cb.dataset.id}/purge`, {
          method: "POST",
          body: JSON.stringify({ confirm_email: cb.dataset.email }),
        });
        okCount++;
      } catch (e) { failCount++; failures.push(`${cb.dataset.email}: ${e?.message || e}`); }
    }
    if (msg) {
      msg.style.color = failCount ? PLATFORM_COLORS.warn : PLATFORM_COLORS.ok;
      msg.textContent = failCount
        ? `Purged ${okCount}, failed ${failCount}. ${failures.slice(0, 2).join(" · ")}`
        : `Purged ${okCount} compan${okCount === 1 ? "y" : "ies"}.`;
    }
  } else {
    if (!confirm(`Suspend ${targets.length} compan${targets.length === 1 ? "y" : "ies"}? They won't be able to sign in until reactivated.`)) return;
    let okCount = 0, failCount = 0;
    for (const cb of targets) {
      try {
        await api(`/api/platform/tenants/${cb.dataset.id}/suspend`, { method: "POST", body: JSON.stringify({}) });
        okCount++;
      } catch (e) { failCount++; }
    }
    if (msg) {
      msg.style.color = failCount ? PLATFORM_COLORS.warn : PLATFORM_COLORS.ok;
      msg.textContent = failCount ? `Suspended ${okCount}, failed ${failCount}.` : `Suspended ${okCount} compan${okCount === 1 ? "y" : "ies"}.`;
    }
  }
  loadPlatformSection();
}

async function platformAct(id, action, email) {
  const msg = document.getElementById("platform-msg");
  if (action === "suspend" && !confirm(`Suspend ${email}? They won't be able to sign in until reactivated.`)) return;
  try {
    await api(`/api/platform/tenants/${id}/${action}`, { method: "POST", body: JSON.stringify({}) });
    if (msg) { msg.style.color = PLATFORM_COLORS.ok; msg.textContent = `Tenant ${action}d.`; }
    loadPlatformSection();
  } catch (e) {
    if (msg) { msg.style.color = PLATFORM_COLORS.bad; msg.textContent = String(e?.message || e); }
  }
}

async function platformPurge(id, email) {
  const confirm_email = window.prompt(
    `PURGE deletes ALL data for ${email} — assets, scans, findings, schedules, alerts, sessions — and removes the user. This cannot be undone.\n\nType the email exactly to confirm:`
  );
  if (!confirm_email) return;
  const msg = document.getElementById("platform-msg");
  try {
    const res = await api(`/api/platform/tenants/${id}/purge`, {
      method: "POST",
      body: JSON.stringify({ confirm_email }),
    });
    if (msg) {
      msg.style.color = PLATFORM_COLORS.ok;
      const counts = res.deleted ? ` (${Object.entries(res.deleted).map(([k, v]) => `${k}:${v}`).join(", ")})` : "";
      msg.textContent = `Tenant purged${counts}.`;
    }
    loadPlatformSection();
  } catch (e) {
    if (msg) { msg.style.color = PLATFORM_COLORS.bad; msg.textContent = String(e?.message || e); }
  }
}

function openOnboardDialog() {
  document.getElementById("platform-onboard-dialog")?.remove();
  const dlg = document.createElement("dialog");
  dlg.id = "platform-onboard-dialog";
  dlg.style.cssText = "border:1px solid #444;border-radius:8px;padding:1.25rem;background:#1c1c1f;color:#eaeaea;max-width:420px;width:92%";
  dlg.innerHTML = `
    <form method="dialog" id="platform-onboard-form" class="stack" style="gap:0.75rem">
      <h3 style="margin:0;font-size:1rem">Onboard new tenant</h3>
      <p class="muted" style="font-size:0.78rem;margin:0">Creates an admin account for the company. A one-time temporary password is shown after creation — copy it before closing.</p>
      <label style="font-size:0.78rem">Contact name
        <input type="text" name="name" required style="width:100%;padding:0.4rem;margin-top:0.2rem;background:#111;color:#eee;border:1px solid #333;border-radius:4px">
      </label>
      <label style="font-size:0.78rem">Contact email
        <input type="email" name="email" required style="width:100%;padding:0.4rem;margin-top:0.2rem;background:#111;color:#eee;border:1px solid #333;border-radius:4px">
      </label>
      <label style="font-size:0.78rem">Role
        <select name="role" style="width:100%;padding:0.4rem;margin-top:0.2rem;background:#111;color:#eee;border:1px solid #333;border-radius:4px">
          <option value="admin" selected>admin</option>
          <option value="analyst">analyst</option>
          <option value="developer">developer</option>
          <option value="viewer">viewer</option>
        </select>
      </label>
      <div id="platform-onboard-msg" style="font-size:0.78rem;min-height:1em"></div>
      <div style="display:flex;justify-content:flex-end;gap:0.5rem">
        <button type="button" id="platform-onboard-cancel" class="btn-sm">Cancel</button>
        <button type="submit" class="btn-primary">Create tenant</button>
      </div>
    </form>`;
  document.body.appendChild(dlg);
  dlg.showModal();
  dlg.querySelector("#platform-onboard-cancel").onclick = () => { dlg.close(); dlg.remove(); };
  dlg.querySelector("#platform-onboard-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const body = { name: fd.get("name"), email: fd.get("email"), role: fd.get("role") };
    const m = dlg.querySelector("#platform-onboard-msg");
    m.style.color = "#aaa"; m.textContent = "Creating…";
    try {
      const res = await api("/api/platform/onboard", { method: "POST", body: JSON.stringify(body) });
      showOnboardResult(res);
      dlg.close(); dlg.remove();
      loadPlatformSection();
    } catch (e) {
      m.style.color = "#f88"; m.textContent = String(e?.message || e);
    }
  };
}

function showOnboardResult(res) {
  const dlg = document.createElement("dialog");
  dlg.style.cssText = "border:1px solid #444;border-radius:8px;padding:1.25rem;background:#1c1c1f;color:#eaeaea;max-width:480px;width:92%";
  const pwd = res.temp_password || "";
  const u = res.user || {};
  dlg.innerHTML = `
    <div class="stack" style="gap:0.75rem">
      <h3 style="margin:0;font-size:1rem;color:#7ec97e">Tenant created</h3>
      <div style="font-size:0.85rem">${escapeHtml(u.name || "")} &lt;${escapeHtml(u.email || "")}&gt;</div>
      <div style="font-size:0.78rem;color:#f0a060">Copy this password now — it will not be shown again.</div>
      <div style="display:flex;gap:0.4rem;align-items:center">
        <input id="onb-pwd" type="text" readonly value="${escapeHtml(pwd)}" style="flex:1;padding:0.4rem;background:#111;color:#eee;border:1px solid #333;border-radius:4px;font-family:monospace">
        <button class="btn-sm" id="onb-copy" type="button">Copy</button>
      </div>
      <p class="muted" style="font-size:0.75rem;margin:0">${escapeHtml(res.instructions || "")}</p>
      <div style="text-align:right"><button class="btn-primary" id="onb-close" type="button">Done</button></div>
    </div>`;
  document.body.appendChild(dlg);
  dlg.showModal();
  dlg.querySelector("#onb-copy").onclick = () => {
    const inp = dlg.querySelector("#onb-pwd");
    inp.select();
    try { navigator.clipboard?.writeText(pwd); } catch (e) {}
  };
  dlg.querySelector("#onb-close").onclick = () => { dlg.close(); dlg.remove(); };
}

/* ============================================================ */
/* Admin Console shell (Phase 1)                                 */
/* Hash router that mounts isolated views into #admin-shell.     */
/* Owned views: dashboard, scans. Other routes bridge to the     */
/* legacy section UI via existing navigateTo().                  */
/* ============================================================ */
(function () {
  const SHELL_ROUTES = new Set([
    "dashboard", "assets", "scans", "findings", "reports", "tasks",
    "auth-profiles", "schedules", "alerts", "integrations", "protection", "trust",
    "team", "clients", "platform", "scan-access", "zap-import",
  ]);
  // Routes the shell renders itself. Everything else falls back to legacy.
  const OWNED_ROUTES = new Set([
    "dashboard", "scans", "assets", "findings", "reports",
    "platform", "clients", "team", "alerts", "integrations",
    "tasks", "auth-profiles", "schedules", "protection", "trust",
    "scan-access", "zap-import",
  ]);
  // Phase 4: shell now owns every top-level admin route. The legacy
  // section ids are still available as detail/edit fallbacks via
  // LEGACY_DETAIL_MAP, but the primary list view is shell-rendered.
  const LEGACY_MAP = {};
  // For owned routes that still benefit from a legacy detail screen
  // (e.g. open a tenant's scan history), this map is consulted by the
  // "Open" buttons rendered inside each owned view.
  const LEGACY_DETAIL_MAP = {
    "platform": "section-platform",
    "clients": "section-clients",
    "team": "section-team",
    "alerts": "section-alerts",
    "integrations": "section-integrations",
  };
  const TITLES = {
    "dashboard": "Dashboard", "assets": "Assets", "scans": "Scans",
    "findings": "Findings", "reports": "Reports", "tasks": "Tasks",
    "auth-profiles": "Auth Profiles", "schedules": "Schedules",
    "alerts": "Alerts", "integrations": "Integrations",
    "protection": "Protection", "trust": "Trust",
    "team": "Team", "clients": "Clients", "platform": "Platform",
    "scan-access": "Scan Access", "zap-import": "ZAP Import",
  };

  function parseRoute() {
    const h = window.location.hash || "";
    if (!h.startsWith("#/")) return null;
    const route = h.slice(2).split("?")[0].toLowerCase();
    return SHELL_ROUTES.has(route) ? route : null;
  }

  function setShellMode(on) {
    const shell = document.getElementById("admin-shell");
    if (!shell) return;
    shell.hidden = !on;
    // Hide legacy chrome and cards while shell is active so we mount
    // exactly one main view at a time (perf rule from Phase 1 brief).
    const nav = document.getElementById("workspace-nav");
    if (nav) nav.style.display = on ? "none" : "";
    document.body.classList.toggle("admin-shell-active", on);
    if (on) {
      // Hide all legacy sections to avoid double-render under the shell.
      document.querySelectorAll("section.card").forEach((el) => {
        el.dataset._adminPrevDisplay = el.dataset._adminPrevDisplay || el.style.display || "";
        el.style.display = "none";
      });
    } else {
      document.querySelectorAll("section.card").forEach((el) => {
        if ("_adminPrevDisplay" in el.dataset) {
          el.style.display = el.dataset._adminPrevDisplay;
          delete el.dataset._adminPrevDisplay;
        }
      });
    }
  }

  function highlightActive(route) {
    document.querySelectorAll(".admin-nav-link").forEach((a) => {
      a.classList.toggle("is-active", a.dataset.adminRoute === route);
    });
    const t = document.getElementById("admin-topbar-title");
    if (t) t.textContent = TITLES[route] || "Admin";
  }

  function showOnlyView(viewId) {
    document.querySelectorAll(".admin-view").forEach((v) => {
      v.hidden = v.id !== viewId;
    });
  }

  // Phase 13 — Admin Console environment banner. Reads the
  // `<meta name="sw-build">` tag the server populates in index.html
  // and surfaces the build identity only when a real short hash is
  // available; otherwise the Build chip is hidden so we never show a
  // misleading "/ unknown" string to an operator. The banner also
  // prints "Admin Console" + the current hash route so this surface
  // cannot be visually confused with the legacy section shell.
  function _swBuildInfo() {
    try {
      const m = document.querySelector('meta[name="sw-build"]');
      const raw = m ? (m.getAttribute("content") || "").trim() : "";
      if (!raw || raw === "__SW_BUILD__") return { hasHash: false, label: "" };
      // Expected format: "<phase> / <short-hash>". Treat "unknown"
      // (git unavailable in the deployment image) as no-hash.
      const parts = raw.split("/").map((s) => s.trim());
      const hash = parts.length >= 2 ? parts[parts.length - 1] : "";
      const looksLikeHash = /^[0-9a-f]{6,40}$/i.test(hash);
      return looksLikeHash ? { hasHash: true, label: raw } : { hasHash: false, label: "" };
    } catch (_) { return { hasHash: false, label: "" }; }
  }
  function _bannerEsc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }
  function _adminConsoleBanner(routeHash) {
    const info = _swBuildInfo();
    const buildChip = info.hasHash
      ? `<span style="color:#9aa0a6">Build <code style="color:#d8dde3;background:rgba(255,255,255,0.04);padding:0 0.3rem;border-radius:3px">${_bannerEsc(info.label)}</code></span>`
      : "";
    return `
      <div id="admin-console-banner" class="admin-console-banner"
           style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;padding:0.4rem 0.7rem;margin:0 0 0.75rem;border:1px solid rgba(255,255,255,0.08);border-radius:5px;background:rgba(255,255,255,0.025);font-size:0.78rem">
        <div style="display:flex;align-items:center;gap:0.7rem;flex-wrap:wrap">
          <strong style="color:#d8dde3;letter-spacing:0.04em;text-transform:uppercase;font-size:0.72rem">Admin Console</strong>
          ${buildChip}
          <span style="color:#9aa0a6">Route <code style="color:#d8dde3;background:rgba(255,255,255,0.04);padding:0 0.3rem;border-radius:3px">${_bannerEsc(routeHash)}</code></span>
        </div>
        <a class="admin-topbar-btn" href="#section-welcome" id="admin-console-exit-banner"
           title="Return to the standard tenant view">Exit Admin Console</a>
      </div>`;
  }

  async function mountDashboard() {
    showOnlyView("admin-view-dashboard");
    const root = document.getElementById("admin-view-dashboard");
    if (!root) return;
    root.innerHTML = `<p class="admin-view-loading">Loading dashboard…</p>`;
    // KPIs are composed from existing endpoints — no new backend.
    const [scansRes, assetsRes] = await Promise.allSettled([
      api("/api/scans/list?page=1&page_size=1"),
      api("/api/assets"),
    ]);
    const totalScans = (scansRes.status === "fulfilled" && scansRes.value?.total) || 0;
    const assets = (assetsRes.status === "fulfilled" && Array.isArray(assetsRes.value?.assets))
      ? assetsRes.value.assets : [];
    // Pull queue / running counts cheaply. Date filter uses ISO 8601 to
    // match the backend's TEXT timestamp comparison.
    const since24h = new Date(Date.now() - 86400 * 1000).toISOString();
    const [running, failed24, completed24] = await Promise.all([
      api("/api/scans/list?page=1&page_size=1&status=running").catch(() => ({ total: 0 })),
      api(`/api/scans/list?page=1&page_size=1&status=failed&date_from=${encodeURIComponent(since24h)}`).catch(() => ({ total: 0 })),
      api(`/api/scans/list?page=1&page_size=1&status=completed&date_from=${encodeURIComponent(since24h)}`).catch(() => ({ total: 0 })),
    ]);

    // Phase 12 — Top Priorities on the Admin dashboard. The previous
    // version rendered five flat KPIs and four "Quick actions" links;
    // an operator landing here still had to click into Scans or
    // Findings to see what actually needed attention. Fetch the most
    // recent failed + partial scans and the top open critical/high
    // findings and surface them above the KPIs so the dashboard
    // answers "what needs attention now?" first.
    const [recentFailed, recentPartial, topCritical, topHigh, unverifiedAssetsRes] = await Promise.all([
      api("/api/scans/list?page=1&page_size=3&status=failed&sort=newest").catch(() => ({ scans: [] })),
      api("/api/scans/list?page=1&page_size=3&status=partial_complete&sort=newest").catch(() => ({ scans: [] })),
      api("/api/findings/list?page=1&page_size=3&severity=critical&remediation_status=open").catch(() => ({ findings: [] })),
      api("/api/findings/list?page=1&page_size=3&severity=high&remediation_status=open").catch(() => ({ findings: [] })),
      api("/api/assets").catch(() => ({ assets: [] })),
    ]);
    const priorityItems = [];
    for (const f of (topCritical.findings || [])) {
      if (priorityItems.length >= 6) break;
      priorityItems.push({
        tag: "Critical",
        tagClass: "priority-critical",
        label: f.title || "Critical finding",
        sub: `${f.asset_name || f.scanner || ""}`.trim() || `finding #${f.id}`,
        href: `#/findings?q=${encodeURIComponent(f.title || "")}`,
      });
    }
    for (const s of (recentFailed.scans || [])) {
      if (priorityItems.length >= 6) break;
      priorityItems.push({
        tag: "Failed scan",
        tagClass: "priority-failed",
        label: `Scan #${s.id} on ${s.asset_name || s.target || ""}`,
        sub: `${s.scanner || ""} · ${fmtTime(s.completed_at || s.requested_at)}`,
        href: `#/scans?status=failed`,
      });
    }
    for (const f of (topHigh.findings || [])) {
      if (priorityItems.length >= 6) break;
      priorityItems.push({
        tag: "High",
        tagClass: "priority-high",
        label: f.title || "High finding",
        sub: `${f.asset_name || f.scanner || ""}`.trim() || `finding #${f.id}`,
        href: `#/findings?q=${encodeURIComponent(f.title || "")}`,
      });
    }
    for (const s of (recentPartial.scans || [])) {
      if (priorityItems.length >= 6) break;
      priorityItems.push({
        tag: "Coverage limited",
        tagClass: "priority-partial",
        label: `Scan #${s.id} on ${s.asset_name || s.target || ""}`,
        sub: `${s.scanner || ""} · some steps did not complete`,
        href: `#/scans?status=partial_complete`,
      });
    }
    const unverified = (Array.isArray(unverifiedAssetsRes.assets) ? unverifiedAssetsRes.assets : [])
      .filter((a) => a.verification_status !== "verified")
      .slice(0, 2);
    for (const a of unverified) {
      if (priorityItems.length >= 6) break;
      priorityItems.push({
        tag: "Verify asset",
        tagClass: "priority-verify",
        label: a.name || a.base_url || `Asset #${a.id}`,
        sub: `verification: ${a.verification_status || "unverified"}`,
        href: `#/assets?verification_status=${encodeURIComponent(a.verification_status || "unverified")}`,
      });
    }

    const priorityHtml = priorityItems.length
      ? `<div class="admin-card" id="admin-top-priorities" style="border-left:4px solid #b42318">
          <h3 style="margin-top:0">Top Priorities <span style="font-size:0.72rem;color:#9aa0a6;font-weight:normal">— what needs attention now</span></h3>
          <ul style="list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:0.5rem">
            ${priorityItems.map((p) => `
              <li style="display:flex;align-items:center;gap:0.75rem;padding:0.55rem 0.7rem;border:1px solid var(--border,#2a2f36);border-radius:6px;background:var(--bg-soft,#111418)">
                <span class="admin-pill ${_esc(p.tagClass)}" style="min-width:110px;text-align:center">${_esc(p.tag)}</span>
                <div style="flex:1;min-width:0">
                  <div style="font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${_esc(p.label)}</div>
                  <div style="font-size:0.75rem;color:#9aa0a6;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${_esc(p.sub)}</div>
                </div>
                <a class="admin-topbar-btn" href="${_esc(p.href)}">Open</a>
              </li>`).join("")}
          </ul>
        </div>`
      : `<div class="admin-card" id="admin-top-priorities" style="border-left:4px solid #1a7f37">
          <h3 style="margin-top:0">Top Priorities</h3>
          <p style="font-size:0.9rem;color:#9aa0a6;margin:0">All systems clear — no open critical/high findings, no failed or coverage-limited scans in view.</p>
        </div>`;

    root.innerHTML = `
      ${_adminConsoleBanner("#/dashboard")}
      <h1 style="margin:0 0 0.25rem;font-size:1.4rem">Admin Console Dashboard</h1>
      <p style="margin:0 0 1rem;color:#9aa0a6;font-size:0.85rem">Operator view across all tenants. The "Top Priorities" panel below lists what needs attention right now.</p>
      ${priorityHtml}
      <div class="admin-kpi-grid">
        <div class="admin-kpi"><div class="admin-kpi-label">Total scans</div>
          <div class="admin-kpi-value">${totalScans.toLocaleString()}</div>
          <div class="admin-kpi-sub">All time, all tenants</div></div>
        <div class="admin-kpi"><div class="admin-kpi-label">Running now</div>
          <div class="admin-kpi-value">${(running.total || 0).toLocaleString()}</div>
          <div class="admin-kpi-sub">In-flight scans</div></div>
        <div class="admin-kpi"><div class="admin-kpi-label">Completed (24h)</div>
          <div class="admin-kpi-value">${(completed24.total || 0).toLocaleString()}</div></div>
        <div class="admin-kpi"><div class="admin-kpi-label">Failed (24h)</div>
          <div class="admin-kpi-value">${(failed24.total || 0).toLocaleString()}</div></div>
        <div class="admin-kpi"><div class="admin-kpi-label">Assets</div>
          <div class="admin-kpi-value">${assets.length.toLocaleString()}</div>
          <div class="admin-kpi-sub">Registered</div></div>
      </div>
      <div class="admin-card">
        <h3>Quick actions</h3>
        <p style="font-size:0.85rem;color:#9aa0a6;margin:0 0 0.5rem">Jump to a focused workspace.</p>
        <div style="display:flex;gap:0.5rem;flex-wrap:wrap">
          <a class="admin-topbar-btn" href="#/scans">Open Scans</a>
          <a class="admin-topbar-btn" href="#/assets">Open Assets</a>
          <a class="admin-topbar-btn" href="#/findings">Open Findings</a>
          <a class="admin-topbar-btn" href="#/platform">Open Platform</a>
        </div>
      </div>`;
  }

  // ── Scans view (paginated, filterable) ──────────────────────
  const SCANS_STATE = {
    page: 1, page_size: 50,
    filters: { status: "", scanner: "", mode: "", asset_id: "", client_id: "", owner_email: "", date_from: "", date_to: "", q: "" },
    sort: "newest",
    cache: null,
    loading: false,
  };

  function buildScansQuery() {
    const p = new URLSearchParams();
    p.set("page", SCANS_STATE.page);
    p.set("page_size", SCANS_STATE.page_size);
    p.set("sort", SCANS_STATE.sort);
    Object.entries(SCANS_STATE.filters).forEach(([k, v]) => {
      if (v === "" || v == null) return;
      // Backend stores requested_at/completed_at as ISO 8601 TEXT — send
      // ISO strings so SQLite's lexicographic comparison matches correctly.
      if ((k === "date_from" || k === "date_to") && /^\d{4}-\d{2}-\d{2}$/.test(v)) {
        p.set(k, v + (k === "date_to" ? "T23:59:59" : "T00:00:00"));
      } else {
        p.set(k, v);
      }
    });
    return p.toString();
  }

  function statusPill(st) {
    const s = String(st || "").toLowerCase();
    let cls = "admin-pill";
    if (s === "completed") cls += " is-ok";
    else if (s === "failed") cls += " is-bad";
    else if (["running", "queued", "requested", "cancelling", "partial_complete"].includes(s)) cls += " is-warn";
    else if (s) cls += " is-info";
    return `<span class="${cls}">${escapeHtml(st || "—")}</span>`;
  }

  function fmtTime(ts) {
    // /api/scans/list returns ISO 8601 strings (requested_at / completed_at).
    if (!ts) return "—";
    try {
      const d = new Date(ts);
      if (isNaN(d.getTime())) return "—";
      return d.toLocaleString();
    } catch (_) { return "—"; }
  }

  function renderScansToolbar() {
    const f = SCANS_STATE.filters;
    return `
      <div class="admin-scans-toolbar">
        <!-- Phase 12 — freetext search input. SCANS_STATE.filters.q
             and the /api/scans/list q parameter already existed; the
             toolbar just never exposed a UI control for it, so an
             operator had no way to text-search scans from the admin
             scans page. Placed first so the search entry point is the
             most visible control in the toolbar. -->
        <input id="scans-f-q" type="search" placeholder="Search scans (asset, URL, scanner)" value="${escapeHtml(f.q || "")}" style="min-width:240px" aria-label="Search scans" />
        <select id="scans-f-status" aria-label="Filter by scan status">
          <option value="">All statuses</option>
          ${["completed","running","queued","requested","failed","cancelled","partial_complete"]
            .map(s => `<option value="${s}"${f.status===s?" selected":""}>${s}</option>`).join("")}
        </select>
        <select id="scans-f-scanner" aria-label="Filter by scanner">
          <option value="">All scanners</option>
          ${["builtin-passive","nuclei","testssl","js_renderer"]
            .map(s => `<option value="${s}"${f.scanner===s?" selected":""}>${s}</option>`).join("")}
        </select>
        <select id="scans-f-mode" aria-label="Filter by scan mode">
          <option value="">All modes</option>
          ${["passive","quick","full","baseline"]
            .map(s => `<option value="${s}"${f.mode===s?" selected":""}>${s}</option>`).join("")}
        </select>
        <input id="scans-f-owner" type="text" placeholder="Tenant email" value="${escapeHtml(f.owner_email || "")}" style="min-width:180px" aria-label="Filter by tenant email" />
        <input id="scans-f-asset" type="number" min="1" placeholder="Asset ID" value="${escapeHtml(f.asset_id || "")}" style="width:110px" aria-label="Filter by asset ID" />
        <input id="scans-f-client" type="number" min="1" placeholder="Client ID" value="${escapeHtml(f.client_id || "")}" style="width:110px" aria-label="Filter by client ID" />
        <input id="scans-f-from" type="date" value="${escapeHtml(f.date_from || "")}" title="From" />
        <input id="scans-f-to" type="date" value="${escapeHtml(f.date_to || "")}" title="To" />
        <select id="scans-f-sort">
          <option value="newest"${SCANS_STATE.sort==="newest"?" selected":""}>Newest first</option>
          <option value="oldest"${SCANS_STATE.sort==="oldest"?" selected":""}>Oldest first</option>
        </select>
        <select id="scans-f-pagesize">
          ${[25,50,100,200].map(n => `<option value="${n}"${SCANS_STATE.page_size===n?" selected":""}>${n}/page</option>`).join("")}
        </select>
        <button class="admin-topbar-btn" id="scans-apply">Apply</button>
        <button class="admin-topbar-btn" id="scans-reset">Reset</button>
      </div>`;
  }

  async function loadScans() {
    if (SCANS_STATE.loading) return;
    SCANS_STATE.loading = true;
    const tbody = document.getElementById("scans-tbody");
    if (tbody) tbody.innerHTML = `<tr><td colspan="9" style="color:#9aa0a6;padding:0.8rem">Loading…</td></tr>`;
    try {
      const res = await api(`/api/scans/list?${buildScansQuery()}`);
      SCANS_STATE.cache = res;
      renderScansBody(res);
    } catch (e) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="9" style="color:#d68a8a;padding:0.8rem">${escapeHtml(String(e?.message || e))}</td></tr>`;
    } finally {
      SCANS_STATE.loading = false;
    }
  }

  function renderScansBody(res) {
    const scans = res.scans || [];
    const tbody = document.getElementById("scans-tbody");
    if (!tbody) return;
    if (!scans.length) {
      tbody.innerHTML = `<tr><td colspan="11" style="padding:0">${_renderEmpty("No scans match", "Try clearing filters or widening the date range.", "")}</td></tr>`;
    } else {
      tbody.innerHTML = scans.map((s) => `
        <tr>
          <td><input type="checkbox" class="js-bulk-row" data-id="${s.id}" /></td>
          <td style="color:#9aa0a6">#${s.id}</td>
          <td>${escapeHtml(s.target || s.asset_base_url || "—")}<div style="font-size:0.72rem;color:#6b7280">${escapeHtml(s.asset_name || "")}</div></td>
          <td>${escapeHtml(s.owner_email || "—")}</td>
          <td>${escapeHtml(s.scanner || "—")}</td>
          <td>${escapeHtml(s.mode || "—")}</td>
          <td>${statusPill(s.status)}</td>
          <td style="font-size:0.78rem;color:#9aa0a6">${fmtTime(s.requested_at)}</td>
          <td style="font-size:0.78rem;color:#9aa0a6">${fmtTime(s.completed_at)}</td>
          <td style="text-align:right;color:#d8dde3">${s.finding_count ?? 0}</td>
          <td style="text-align:right">
            <button class="admin-topbar-btn js-scan-open" data-id="${s.id}" data-asset="${s.asset_id}">Open</button>
          </td>
        </tr>`).join("");
      _wireBulkBar("scans", "scans-tbody");
      tbody.querySelectorAll(".js-scan-open").forEach((b) => {
        b.onclick = () => {
          try { localStorage.setItem("sw_active_asset", String(b.dataset.asset)); } catch (_) {}
          window.location.hash = `#section-findings?scan=${encodeURIComponent(b.dataset.id)}`;
          window.location.reload();
        };
      });
    }
    const pager = document.getElementById("scans-pager");
    if (pager) {
      const start = (res.page - 1) * res.page_size + (scans.length ? 1 : 0);
      const end = (res.page - 1) * res.page_size + scans.length;
      const totalPages = Math.max(1, Math.ceil((res.total || 0) / res.page_size));
      pager.innerHTML = `
        Showing ${start.toLocaleString()}–${end.toLocaleString()} of ${(res.total || 0).toLocaleString()} ·
        page ${res.page} / ${totalPages}
        <button class="admin-topbar-btn" id="scans-prev" ${res.page <= 1 ? "disabled" : ""}>Prev</button>
        <button class="admin-topbar-btn" id="scans-next" ${!res.has_more ? "disabled" : ""}>Next</button>`;
      const prev = document.getElementById("scans-prev");
      const next = document.getElementById("scans-next");
      if (prev) prev.onclick = () => { SCANS_STATE.page = Math.max(1, SCANS_STATE.page - 1); loadScans(); };
      if (next) next.onclick = () => { SCANS_STATE.page += 1; loadScans(); };
    }
  }

  const SCANS_FILTER_KEYS = ["status","scanner","mode","owner_email","asset_id","client_id","date_from","date_to","q"];
  function _syncScansUrl() {
    _writeRouteQuery("scans", { ...SCANS_STATE.filters, sort: SCANS_STATE.sort, page: SCANS_STATE.page, page_size: SCANS_STATE.page_size });
  }
  function mountScans() {
    showOnlyView("admin-view-scans");
    const root = document.getElementById("admin-view-scans");
    if (!root) return;
    if ("q" in (_parseRouteQuery())) SCANS_STATE.filters.q = SCANS_STATE.filters.q || "";
    _hydrateFiltersFromUrl(SCANS_STATE, SCANS_FILTER_KEYS);
    root.innerHTML = `
      ${_adminConsoleBanner("#/scans")}
      <h1 style="margin:0 0 0.25rem;font-size:1.4rem">Admin Console Scans</h1>
      ${_renderHeader("Scans", "Browse, filter, and inspect every scan across tenants.", "")}
      <label for="scans-f-q" style="display:block;font-size:0.78rem;color:#9aa0a6;margin:0 0 0.25rem">Search scans</label>
      ${renderScansToolbar()}
      ${_renderBulkBar("scans")}
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr>
            <th style="width:24px"></th>
            <th>ID</th><th>Target / Asset</th><th>Tenant</th><th>Scanner</th><th>Mode</th>
            <th>Status</th><th>Requested</th><th>Completed</th><th style="text-align:right">Findings</th><th></th>
          </tr></thead>
          <tbody id="scans-tbody"></tbody>
        </table>
      </div>
      <div class="admin-scans-pager" id="scans-pager"></div>`;
    const applyScansFilters = () => {
      SCANS_STATE.filters.q = document.getElementById("scans-f-q").value.trim();
      SCANS_STATE.filters.status = document.getElementById("scans-f-status").value;
      SCANS_STATE.filters.scanner = document.getElementById("scans-f-scanner").value;
      SCANS_STATE.filters.mode = document.getElementById("scans-f-mode").value;
      SCANS_STATE.filters.owner_email = document.getElementById("scans-f-owner").value.trim();
      SCANS_STATE.filters.asset_id = document.getElementById("scans-f-asset").value.trim();
      SCANS_STATE.filters.client_id = document.getElementById("scans-f-client").value.trim();
      SCANS_STATE.filters.date_from = document.getElementById("scans-f-from").value;
      SCANS_STATE.filters.date_to = document.getElementById("scans-f-to").value;
      SCANS_STATE.sort = document.getElementById("scans-f-sort").value;
      SCANS_STATE.page_size = parseInt(document.getElementById("scans-f-pagesize").value, 10) || 50;
      SCANS_STATE.page = 1;
      _syncScansUrl();
      loadScans();
    };
    document.getElementById("scans-apply").onclick = applyScansFilters;
    // Phase 12 — pressing Enter inside the search input applies the
    // filter without forcing the operator to mouse over to Apply.
    const qInput = document.getElementById("scans-f-q");
    if (qInput) {
      // Use .onkeydown (not addEventListener) so re-mounts do not
      // stack listeners on recycled DOM references.
      qInput.onkeydown = (ev) => {
        if (ev.key === "Enter") { ev.preventDefault(); applyScansFilters(); }
      };
    }
    document.getElementById("scans-reset").onclick = () => {
      SCANS_STATE.filters = { status: "", scanner: "", mode: "", asset_id: "", client_id: "", owner_email: "", date_from: "", date_to: "", q: "" };
      SCANS_STATE.sort = "newest"; SCANS_STATE.page = 1; SCANS_STATE.page_size = 50;
      _syncScansUrl();
      mountScans();
    };
    loadScans();
  }

  // ── Assets ─────────────────────────────────────────────────────────
  const ASSETS_STATE = {
    page: 1, page_size: 50,
    filters: { q: "", verification_status: "", client_id: "", environment: "" },
    loading: false,
  };

  function buildAssetsQuery() {
    const p = new URLSearchParams();
    p.set("page", ASSETS_STATE.page);
    p.set("page_size", ASSETS_STATE.page_size);
    Object.entries(ASSETS_STATE.filters).forEach(([k, v]) => {
      if (v === "" || v == null) return;
      p.set(k, v);
    });
    return p.toString();
  }

  function verificationPill(st) {
    const s = String(st || "").toLowerCase();
    let cls = "admin-pill";
    if (s === "verified") cls += " is-ok";
    else if (s === "failed" || s === "expired") cls += " is-bad";
    else if (s === "pending" || s === "checking") cls += " is-warn";
    else cls += " is-info";
    return `<span class="${cls}">${escapeHtml(st || "—")}</span>`;
  }

  function renderAssetsToolbar() {
    const f = ASSETS_STATE.filters;
    return `
      <div class="admin-scans-toolbar">
        <input id="assets-f-q" type="text" placeholder="Search name / URL / host" value="${escapeHtml(f.q || "")}" style="min-width:220px" />
        <select id="assets-f-vstatus">
          <option value="">All verification</option>
          ${["unverified","pending","checking","verified","failed","expired"]
            .map(s => `<option value="${s}"${f.verification_status===s?" selected":""}>${s}</option>`).join("")}
        </select>
        <select id="assets-f-env">
          <option value="">All environments</option>
          ${["production","staging","development","test"]
            .map(s => `<option value="${s}"${f.environment===s?" selected":""}>${s}</option>`).join("")}
        </select>
        <input id="assets-f-client" type="number" min="1" placeholder="Client ID" value="${escapeHtml(f.client_id || "")}" style="width:110px" />
        <select id="assets-f-pagesize">
          ${[25,50,100,200].map(n => `<option value="${n}"${ASSETS_STATE.page_size===n?" selected":""}>${n}/page</option>`).join("")}
        </select>
        <button class="admin-topbar-btn" id="assets-apply">Apply</button>
        <button class="admin-topbar-btn" id="assets-reset">Reset</button>
      </div>`;
  }

  async function loadAssets() {
    if (ASSETS_STATE.loading) return;
    ASSETS_STATE.loading = true;
    const tbody = document.getElementById("assets-tbody");
    if (tbody) tbody.innerHTML = `<tr><td colspan="8" style="color:#9aa0a6;padding:0.8rem">Loading…</td></tr>`;
    try {
      const res = await api(`/api/assets/list?${buildAssetsQuery()}`);
      renderAssetsBody(res);
    } catch (e) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="8" style="color:#d68a8a;padding:0.8rem">${escapeHtml(String(e?.message || e))}</td></tr>`;
    } finally {
      ASSETS_STATE.loading = false;
    }
  }

  function renderAssetsBody(res) {
    const assets = res.assets || [];
    const tbody = document.getElementById("assets-tbody");
    if (!tbody) return;
    if (!assets.length) {
      tbody.innerHTML = `<tr><td colspan="8" style="color:#9aa0a6;padding:0.8rem">No assets match these filters.</td></tr>`;
    } else {
      tbody.innerHTML = assets.map((a) => `
        <tr>
          <td style="color:#9aa0a6">#${a.id}</td>
          <td>${escapeHtml(a.name || "—")}<div style="font-size:0.72rem;color:#6b7280">${escapeHtml(a.base_url || "")}</div></td>
          <td>${escapeHtml(a.client_name || "—")}</td>
          <td>${escapeHtml(a.environment || "—")}</td>
          <td>${verificationPill(a.verification_status)}</td>
          <td>${statusPill(a.latest_scan_status)}<div style="font-size:0.72rem;color:#6b7280">${fmtTime(a.latest_scan_requested_at)}</div></td>
          <td style="text-align:right;color:#d8dde3">${a.finding_count ?? 0}<div style="font-size:0.72rem;color:#d68a8a">${a.open_high_count ? a.open_high_count + " high+ open" : ""}</div></td>
          <td style="text-align:right">
            <button class="admin-topbar-btn js-asset-open" data-id="${a.id}">Open</button>
          </td>
        </tr>`).join("");
      tbody.querySelectorAll(".js-asset-open").forEach((b) => {
        b.onclick = () => {
          try { localStorage.setItem("sw_active_asset", String(b.dataset.id)); } catch (_) {}
          window.location.hash = "#section-assets";
          window.location.reload();
        };
      });
    }
    const pager = document.getElementById("assets-pager");
    if (pager) {
      const start = (res.page - 1) * res.page_size + (assets.length ? 1 : 0);
      const end = (res.page - 1) * res.page_size + assets.length;
      const totalPages = Math.max(1, Math.ceil((res.total || 0) / res.page_size));
      pager.innerHTML = `
        Showing ${start.toLocaleString()}–${end.toLocaleString()} of ${(res.total || 0).toLocaleString()} ·
        page ${res.page} / ${totalPages}
        <button class="admin-topbar-btn" id="assets-prev" ${res.page <= 1 ? "disabled" : ""}>Prev</button>
        <button class="admin-topbar-btn" id="assets-next" ${!res.has_more ? "disabled" : ""}>Next</button>`;
      const prev = document.getElementById("assets-prev");
      const next = document.getElementById("assets-next");
      if (prev) prev.onclick = () => { ASSETS_STATE.page = Math.max(1, ASSETS_STATE.page - 1); loadAssets(); };
      if (next) next.onclick = () => { ASSETS_STATE.page += 1; loadAssets(); };
    }
  }

  const ASSETS_FILTER_KEYS = ["q","verification_status","client_id","environment"];
  function _syncAssetsUrl() {
    _writeRouteQuery("assets", { ...ASSETS_STATE.filters, page: ASSETS_STATE.page, page_size: ASSETS_STATE.page_size });
  }
  function mountAssets() {
    showOnlyView("admin-view-assets");
    const root = document.getElementById("admin-view-assets");
    if (!root) return;
    _hydrateFiltersFromUrl(ASSETS_STATE, ASSETS_FILTER_KEYS);
    root.innerHTML = `
      ${_renderHeader("Assets", "All assets registered for scanning, grouped by tenant.", "")}
      ${renderAssetsToolbar()}
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr>
            <th>ID</th><th>Asset</th><th>Client</th><th>Env</th>
            <th>Verification</th><th>Latest scan</th>
            <th style="text-align:right">Findings</th><th></th>
          </tr></thead>
          <tbody id="assets-tbody"></tbody>
        </table>
      </div>
      <div class="admin-scans-pager" id="assets-pager"></div>`;
    document.getElementById("assets-apply").onclick = () => {
      ASSETS_STATE.filters.q = document.getElementById("assets-f-q").value.trim();
      ASSETS_STATE.filters.verification_status = document.getElementById("assets-f-vstatus").value;
      ASSETS_STATE.filters.environment = document.getElementById("assets-f-env").value;
      ASSETS_STATE.filters.client_id = document.getElementById("assets-f-client").value.trim();
      ASSETS_STATE.page_size = parseInt(document.getElementById("assets-f-pagesize").value, 10) || 50;
      ASSETS_STATE.page = 1;
      _syncAssetsUrl();
      loadAssets();
    };
    document.getElementById("assets-reset").onclick = () => {
      ASSETS_STATE.filters = { q: "", verification_status: "", client_id: "", environment: "" };
      ASSETS_STATE.page = 1; ASSETS_STATE.page_size = 50;
      _syncAssetsUrl();
      mountAssets();
    };
    loadAssets();
  }

  // ── Findings ───────────────────────────────────────────────────────
  const FINDINGS_STATE = {
    page: 1, page_size: 50,
    filters: { q: "", severity: "", remediation_status: "", client_id: "", asset_id: "", scanner: "" },
    loading: false,
  };

  function buildFindingsQuery() {
    const p = new URLSearchParams();
    p.set("page", FINDINGS_STATE.page);
    p.set("page_size", FINDINGS_STATE.page_size);
    Object.entries(FINDINGS_STATE.filters).forEach(([k, v]) => {
      if (v === "" || v == null) return;
      p.set(k, v);
    });
    return p.toString();
  }

  function severityPill(sev) {
    const s = String(sev || "").toLowerCase();
    let cls = "admin-pill";
    if (s === "critical" || s === "high") cls += " is-bad";
    else if (s === "medium") cls += " is-warn";
    else if (s === "low") cls += " is-info";
    else cls += " is-ok";
    return `<span class="${cls}">${escapeHtml(sev || "—")}</span>`;
  }

  function renderFindingsToolbar() {
    const f = FINDINGS_STATE.filters;
    return `
      <div class="admin-scans-toolbar">
        <input id="findings-f-q" type="text" placeholder="Search title / URL / asset" value="${escapeHtml(f.q || "")}" style="min-width:220px" />
        <select id="findings-f-sev">
          <option value="">All severities</option>
          ${["critical","high","medium","low","info"]
            .map(s => `<option value="${s}"${f.severity===s?" selected":""}>${s}</option>`).join("")}
        </select>
        <select id="findings-f-status">
          <option value="">All states</option>
          ${["open","triaged","in_progress","fixed","verified","false_positive","accepted_risk"]
            .map(s => `<option value="${s}"${f.remediation_status===s?" selected":""}>${s}</option>`).join("")}
        </select>
        <input id="findings-f-client" type="number" min="1" placeholder="Client ID" value="${escapeHtml(f.client_id || "")}" style="width:110px" />
        <input id="findings-f-asset" type="number" min="1" placeholder="Asset ID" value="${escapeHtml(f.asset_id || "")}" style="width:110px" />
        <select id="findings-f-scanner">
          <option value="">All scanners</option>
          ${["builtin-passive","nuclei","testssl","js_renderer"]
            .map(s => `<option value="${s}"${f.scanner===s?" selected":""}>${s}</option>`).join("")}
        </select>
        <select id="findings-f-pagesize">
          ${[25,50,100,200].map(n => `<option value="${n}"${FINDINGS_STATE.page_size===n?" selected":""}>${n}/page</option>`).join("")}
        </select>
        <button class="admin-topbar-btn" id="findings-apply">Apply</button>
        <button class="admin-topbar-btn" id="findings-reset">Reset</button>
      </div>`;
  }

  async function loadFindings() {
    if (FINDINGS_STATE.loading) return;
    FINDINGS_STATE.loading = true;
    const tbody = document.getElementById("findings-tbody");
    if (tbody) tbody.innerHTML = `<tr><td colspan="9" style="color:#9aa0a6;padding:0.8rem">Loading…</td></tr>`;
    try {
      const res = await api(`/api/findings/list?${buildFindingsQuery()}`);
      renderFindingsBody(res);
    } catch (e) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="9" style="color:#d68a8a;padding:0.8rem">${escapeHtml(String(e?.message || e))}</td></tr>`;
    } finally {
      FINDINGS_STATE.loading = false;
    }
  }

  function renderFindingsBody(res) {
    const items = res.findings || [];
    const tbody = document.getElementById("findings-tbody");
    if (!tbody) return;
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="10" style="padding:0">${_renderEmpty("No findings match", "Try clearing the search box or relaxing severity/state filters.", "")}</td></tr>`;
    } else {
      tbody.innerHTML = items.map((f) => `
        <tr>
          <td><input type="checkbox" class="js-bulk-row" data-id="${f.id}" /></td>
          <td style="color:#9aa0a6">#${f.id}</td>
          <td>${severityPill(f.severity)}</td>
          <td>${escapeHtml(f.title || "—")}<div style="font-size:0.72rem;color:#6b7280">${escapeHtml(f.url || "")}</div></td>
          <td>${escapeHtml(f.asset_name || "—")}</td>
          <td>${escapeHtml(f.client_name || "—")}</td>
          <td>${escapeHtml(f.remediation_status || "open")}</td>
          <td>${escapeHtml(f.assignee_email || "—")}</td>
          <td>${escapeHtml(f.ticket_state || (f.ticket_provider ? f.ticket_provider : "—"))}</td>
          <td style="text-align:right">
            <button class="admin-topbar-btn js-finding-open" data-id="${f.id}" data-asset="${f.asset_id}" data-scan="${f.scan_id}">Open</button>
          </td>
        </tr>`).join("");
      _wireBulkBar("findings", "findings-tbody");
      tbody.querySelectorAll(".js-finding-open").forEach((b) => {
        b.onclick = () => {
          try { localStorage.setItem("sw_active_asset", String(b.dataset.asset)); } catch (_) {}
          window.location.hash = `#section-findings?scan=${encodeURIComponent(b.dataset.scan)}`;
          window.location.reload();
        };
      });
    }
    const pager = document.getElementById("findings-pager");
    if (pager) {
      const start = (res.page - 1) * res.page_size + (items.length ? 1 : 0);
      const end = (res.page - 1) * res.page_size + items.length;
      const totalPages = Math.max(1, Math.ceil((res.total || 0) / res.page_size));
      pager.innerHTML = `
        Showing ${start.toLocaleString()}–${end.toLocaleString()} of ${(res.total || 0).toLocaleString()} ·
        page ${res.page} / ${totalPages}
        <button class="admin-topbar-btn" id="findings-prev" ${res.page <= 1 ? "disabled" : ""}>Prev</button>
        <button class="admin-topbar-btn" id="findings-next" ${!res.has_more ? "disabled" : ""}>Next</button>`;
      const prev = document.getElementById("findings-prev");
      const next = document.getElementById("findings-next");
      if (prev) prev.onclick = () => { FINDINGS_STATE.page = Math.max(1, FINDINGS_STATE.page - 1); loadFindings(); };
      if (next) next.onclick = () => { FINDINGS_STATE.page += 1; loadFindings(); };
    }
  }

  const FINDINGS_FILTER_KEYS = ["q","severity","remediation_status","client_id","asset_id","scanner"];
  function _syncFindingsUrl() {
    _writeRouteQuery("findings", { ...FINDINGS_STATE.filters, page: FINDINGS_STATE.page, page_size: FINDINGS_STATE.page_size });
  }
  function mountFindings() {
    showOnlyView("admin-view-findings");
    const root = document.getElementById("admin-view-findings");
    if (!root) return;
    _hydrateFiltersFromUrl(FINDINGS_STATE, FINDINGS_FILTER_KEYS);
    root.innerHTML = `
      ${_renderHeader("Findings", "All findings across scans, with severity and remediation state.", "")}
      ${renderFindingsToolbar()}
      ${_renderBulkBar("findings")}
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr>
            <th style="width:24px"></th>
            <th>ID</th><th>Severity</th><th>Title</th><th>Asset</th><th>Client</th>
            <th>State</th><th>Assignee</th><th>Ticket</th><th></th>
          </tr></thead>
          <tbody id="findings-tbody"></tbody>
        </table>
      </div>
      <div class="admin-scans-pager" id="findings-pager"></div>`;
    document.getElementById("findings-apply").onclick = () => {
      FINDINGS_STATE.filters.q = document.getElementById("findings-f-q").value.trim();
      FINDINGS_STATE.filters.severity = document.getElementById("findings-f-sev").value;
      FINDINGS_STATE.filters.remediation_status = document.getElementById("findings-f-status").value;
      FINDINGS_STATE.filters.client_id = document.getElementById("findings-f-client").value.trim();
      FINDINGS_STATE.filters.asset_id = document.getElementById("findings-f-asset").value.trim();
      FINDINGS_STATE.filters.scanner = document.getElementById("findings-f-scanner").value;
      FINDINGS_STATE.page_size = parseInt(document.getElementById("findings-f-pagesize").value, 10) || 50;
      FINDINGS_STATE.page = 1;
      _syncFindingsUrl();
      loadFindings();
    };
    document.getElementById("findings-reset").onclick = () => {
      FINDINGS_STATE.filters = { q: "", severity: "", remediation_status: "", client_id: "", asset_id: "", scanner: "" };
      FINDINGS_STATE.page = 1; FINDINGS_STATE.page_size = 50;
      _syncFindingsUrl();
      mountFindings();
    };
    loadFindings();
  }

  // ── Reports ────────────────────────────────────────────────────────
  const REPORTS_STATE = {
    page: 1, page_size: 50,
    filters: { q: "", client_id: "", asset_id: "", share_state: "" },
    loading: false,
  };

  function buildReportsQuery() {
    const p = new URLSearchParams();
    p.set("page", REPORTS_STATE.page);
    p.set("page_size", REPORTS_STATE.page_size);
    Object.entries(REPORTS_STATE.filters).forEach(([k, v]) => {
      if (v === "" || v == null) return;
      p.set(k, v);
    });
    return p.toString();
  }

  function renderReportsToolbar() {
    const f = REPORTS_STATE.filters;
    return `
      <div class="admin-scans-toolbar">
        <input id="reports-f-q" type="text" placeholder="Search asset / URL" value="${escapeHtml(f.q || "")}" style="min-width:220px" />
        <input id="reports-f-client" type="number" min="1" placeholder="Client ID" value="${escapeHtml(f.client_id || "")}" style="width:110px" />
        <input id="reports-f-asset" type="number" min="1" placeholder="Asset ID" value="${escapeHtml(f.asset_id || "")}" style="width:110px" />
        <select id="reports-f-share">
          <option value="">All share states</option>
          <option value="shared"${f.share_state==="shared"?" selected":""}>Shared</option>
          <option value="unshared"${f.share_state==="unshared"?" selected":""}>Unshared</option>
        </select>
        <select id="reports-f-pagesize">
          ${[25,50,100,200].map(n => `<option value="${n}"${REPORTS_STATE.page_size===n?" selected":""}>${n}/page</option>`).join("")}
        </select>
        <button class="admin-topbar-btn" id="reports-apply">Apply</button>
        <button class="admin-topbar-btn" id="reports-reset">Reset</button>
      </div>`;
  }

  async function loadReports() {
    if (REPORTS_STATE.loading) return;
    REPORTS_STATE.loading = true;
    const tbody = document.getElementById("reports-tbody");
    if (tbody) tbody.innerHTML = `<tr><td colspan="8" style="color:#9aa0a6;padding:0.8rem">Loading…</td></tr>`;
    try {
      const res = await api(`/api/reports/list?${buildReportsQuery()}`);
      renderReportsBody(res);
    } catch (e) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="8" style="color:#d68a8a;padding:0.8rem">${escapeHtml(String(e?.message || e))}</td></tr>`;
    } finally {
      REPORTS_STATE.loading = false;
    }
  }

  function renderReportsBody(res) {
    const items = res.reports || [];
    const tbody = document.getElementById("reports-tbody");
    if (!tbody) return;
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="8" style="color:#9aa0a6;padding:0.8rem">No reports match these filters.</td></tr>`;
    } else {
      tbody.innerHTML = items.map((r) => `
        <tr>
          <td style="color:#9aa0a6">#${r.scan_id}</td>
          <td>${escapeHtml(r.asset_name || "—")}<div style="font-size:0.72rem;color:#6b7280">${escapeHtml(r.asset_base_url || "")}</div></td>
          <td>${escapeHtml(r.client_name || "—")}</td>
          <td style="font-size:0.78rem;color:#9aa0a6">${fmtTime(r.completed_at || r.requested_at)}</td>
          <td style="text-align:right;color:#d8dde3">${r.finding_count ?? 0}</td>
          <td><span class="admin-pill ${r.share_state==="shared"?"is-ok":"is-info"}">${escapeHtml(r.share_state || "—")}</span>${r.active_share_count>0?` <span style="font-size:0.72rem;color:#9aa0a6">${r.active_share_count} link(s)</span>`:""}</td>
          <td>${escapeHtml(r.branding_state || "default")}</td>
          <td style="text-align:right">
            <button class="admin-topbar-btn js-report-open" data-scan="${r.scan_id}" data-asset="${r.asset_id}">Open</button>
          </td>
        </tr>`).join("");
      tbody.querySelectorAll(".js-report-open").forEach((b) => {
        b.onclick = () => {
          try { localStorage.setItem("sw_active_asset", String(b.dataset.asset)); } catch (_) {}
          window.location.hash = `#section-detail?scan=${encodeURIComponent(b.dataset.scan)}`;
          window.location.reload();
        };
      });
    }
    const pager = document.getElementById("reports-pager");
    if (pager) {
      const start = (res.page - 1) * res.page_size + (items.length ? 1 : 0);
      const end = (res.page - 1) * res.page_size + items.length;
      const totalPages = Math.max(1, Math.ceil((res.total || 0) / res.page_size));
      pager.innerHTML = `
        Showing ${start.toLocaleString()}–${end.toLocaleString()} of ${(res.total || 0).toLocaleString()} ·
        page ${res.page} / ${totalPages}
        <button class="admin-topbar-btn" id="reports-prev" ${res.page <= 1 ? "disabled" : ""}>Prev</button>
        <button class="admin-topbar-btn" id="reports-next" ${!res.has_more ? "disabled" : ""}>Next</button>`;
      const prev = document.getElementById("reports-prev");
      const next = document.getElementById("reports-next");
      if (prev) prev.onclick = () => { REPORTS_STATE.page = Math.max(1, REPORTS_STATE.page - 1); loadReports(); };
      if (next) next.onclick = () => { REPORTS_STATE.page += 1; loadReports(); };
    }
  }

  const REPORTS_FILTER_KEYS = ["q","client_id","asset_id","share_state"];
  function _syncReportsUrl() {
    _writeRouteQuery("reports", { ...REPORTS_STATE.filters, page: REPORTS_STATE.page, page_size: REPORTS_STATE.page_size });
  }
  function mountReports() {
    showOnlyView("admin-view-reports");
    const root = document.getElementById("admin-view-reports");
    if (!root) return;
    _hydrateFiltersFromUrl(REPORTS_STATE, REPORTS_FILTER_KEYS);
    root.innerHTML = `
      ${_renderHeader("Reports", "Generated PDF/HTML reports across scans, with share state.", "")}
      ${renderReportsToolbar()}
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr>
            <th>Scan</th><th>Asset</th><th>Client</th><th>Completed</th>
            <th style="text-align:right">Findings</th><th>Share</th><th>Branding</th><th></th>
          </tr></thead>
          <tbody id="reports-tbody"></tbody>
        </table>
      </div>
      <div class="admin-scans-pager" id="reports-pager"></div>`;
    document.getElementById("reports-apply").onclick = () => {
      REPORTS_STATE.filters.q = document.getElementById("reports-f-q").value.trim();
      REPORTS_STATE.filters.client_id = document.getElementById("reports-f-client").value.trim();
      REPORTS_STATE.filters.asset_id = document.getElementById("reports-f-asset").value.trim();
      REPORTS_STATE.filters.share_state = document.getElementById("reports-f-share").value;
      REPORTS_STATE.page_size = parseInt(document.getElementById("reports-f-pagesize").value, 10) || 50;
      REPORTS_STATE.page = 1;
      _syncReportsUrl();
      loadReports();
    };
    document.getElementById("reports-reset").onclick = () => {
      REPORTS_STATE.filters = { q: "", client_id: "", asset_id: "", share_state: "" };
      REPORTS_STATE.page = 1; REPORTS_STATE.page_size = 50;
      _syncReportsUrl();
      mountReports();
    };
    loadReports();
  }

  function bridgeToLegacy(route) {
    // For routes not yet owned by the shell: turn the shell off and let the
    // existing single-page UI render the corresponding section.
    const legacyId = LEGACY_MAP[route];
    setShellMode(false);
    if (legacyId && typeof navigateTo === "function") {
      navigateTo(legacyId);
    }
  }

  function handleRouteChange() {
    const route = parseRoute();
    if (!route) {
      // Not a shell URL — leave legacy view alone.
      setShellMode(false);
      return;
    }
    // Phase 1 gate: shell is super_admin-only. Anyone else hitting a
    // #/route URL is bounced back to the legacy view (no soft denial UI
    // here yet — handled by route guards on each backend endpoint).
    const role = ((state && state.currentUser && state.currentUser.role) || "").toString();
    if (role !== "super_admin") {
      setShellMode(false);
      return;
    }
    setShellMode(true);
    highlightActive(route);
    // Update topbar user info
    const u = (state && state.currentUser) || {};
    const userEl = document.getElementById("admin-topbar-user");
    if (userEl) userEl.textContent = `${u.name || u.email || "—"} · ${u.role || ""}`;
    if (OWNED_ROUTES.has(route)) {
      if (route === "dashboard") mountDashboard();
      else if (route === "scans") mountScans();
      else if (route === "assets") mountAssets();
      else if (route === "findings") mountFindings();
      else if (route === "reports") mountReports();
      else if (route === "platform") mountPlatform();
      else if (route === "clients") mountClients();
      else if (route === "team") mountTeam();
      else if (route === "alerts") mountAlerts();
      else if (route === "integrations") mountIntegrations();
      else if (route === "tasks") mountTasks();
      else if (route === "auth-profiles") mountAuthProfiles();
      else if (route === "schedules") mountSchedules();
      else if (route === "protection") mountProtection();
      else if (route === "trust") mountTrust();
      else if (route === "scan-access") mountScanAccess();
      else if (route === "zap-import") mountZapImport();
    } else {
      bridgeToLegacy(route);
    }
  }

  function init() {
    if (window._adminShellInit) return;
    window._adminShellInit = true;
    window.addEventListener("hashchange", handleRouteChange);
    _wireGlobalSearch();
    const exitBtn = document.getElementById("admin-topbar-exit");
    if (exitBtn) exitBtn.onclick = () => {
      window.location.hash = "#section-welcome";
      setShellMode(false);
    };
    const logoutBtn = document.getElementById("admin-topbar-logout");
    if (logoutBtn) logoutBtn.onclick = () => {
      const real = document.getElementById("btn-logout");
      if (real) real.click();
    };
    // Inject "Admin Console" launcher into the legacy nav for super_admin.
    const tryInject = () => {
      const u = (state && state.currentUser) || null;
      if (!u || (u.role || "") !== "super_admin") return false;
      const host = document.getElementById("user-nav-info");
      if (!host || document.getElementById("btn-admin-console")) return true;
      const btn = document.createElement("button");
      btn.id = "btn-admin-console";
      btn.className = "btn-logout";
      btn.type = "button";
      btn.title = "Open the new Admin Console";
      btn.style.marginRight = "0.4rem";
      btn.textContent = "Admin Console";
      btn.onclick = () => { window.location.hash = "#/dashboard"; };
      host.insertBefore(btn, host.firstChild);
      return true;
    };
    // Poll briefly because currentUser populates async after login.
    let tries = 0;
    const t = setInterval(() => {
      if (tryInject() || ++tries > 30) clearInterval(t);
    }, 500);
    // Honor a deep-link on first load.
    if (parseRoute()) handleRouteChange();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }

  // ---- Phase 3: Platform / Clients / Team / Alerts / Integrations ----
  // Each view follows the same pattern: showOnlyView(), render a small
  // toolbar + table + pager, fetch the lightweight /list endpoint, render
  // rows. "Open" buttons bridge to the legacy detail screens via
  // LEGACY_DETAIL_MAP so we don't rebuild settings/edit forms here.

  const _esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
  const _fmtTime = (s) => {
    if (!s) return "—";
    try { return new Date(s).toLocaleString(); } catch (e) { return String(s); }
  };

  function _bridgeOpen(routeOrId) {
    // Switch back to the legacy SPA on the matching section so the user
    // gets the existing settings / detail UI (not rebuilt in this phase).
    const legacyId = LEGACY_DETAIL_MAP[routeOrId] || PHASE4_LEGACY_DETAIL[routeOrId] || routeOrId;
    setShellMode(false);
    if (legacyId && typeof navigateTo === "function") navigateTo(legacyId);
  }

  // Phase 4 legacy detail/edit fallbacks for the 7 newly migrated routes.
  // Each one points at a still-existing legacy section that handles
  // creation/editing flows we intentionally did not rebuild.
  const PHASE4_LEGACY_DETAIL = {
    "tasks": "section-tasks",
    "auth-profiles": "section-auth",
    "schedules": "section-schedules",
    "protection": "section-protection",
    "trust": "section-trust",
    "scan-access": "section-scan-access",
    "zap-import": "section-zap",
  };

  // ---- Phase 4 polish helpers ---------------------------------------
  function _renderHeader(title, subtitle, actionsHtml) {
    return `<div class="admin-page-header">
      <div>
        <h2>${_esc(title)}</h2>
        ${subtitle ? `<div class="admin-page-subtitle">${_esc(subtitle)}</div>` : ""}
      </div>
      <div class="admin-page-actions">${actionsHtml || ""}</div>
    </div>`;
  }
  function _renderEmpty(title, body, ctaHtml) {
    return `<div class="admin-empty">
      <strong>${_esc(title)}</strong>
      <div>${_esc(body || "")}</div>
      ${ctaHtml ? `<div style="margin-top:0.6rem">${ctaHtml}</div>` : ""}
    </div>`;
  }
  function _renderBulkBar(scope) {
    // Disabled placeholder — Phase 4 ships UI scaffolding only.
    return `<div class="admin-bulk-bar" id="${scope}-bulk-bar">
      <input type="checkbox" id="${scope}-bulk-all" />
      <label for="${scope}-bulk-all" style="cursor:pointer">Select all on page</label>
      <span id="${scope}-bulk-count">0 selected</span>
      <span style="flex:1"></span>
      <button class="admin-topbar-btn" id="${scope}-bulk-actions" disabled title="Bulk actions ship in a follow-up">Bulk actions ▾</button>
    </div>`;
  }
  function _wireBulkBar(scope, tbodyId) {
    const all = document.getElementById(`${scope}-bulk-all`);
    const count = document.getElementById(`${scope}-bulk-count`);
    const btn = document.getElementById(`${scope}-bulk-actions`);
    const tbody = document.getElementById(tbodyId);
    if (!all || !count || !btn || !tbody) return;
    function refresh() {
      const boxes = tbody.querySelectorAll("input.js-bulk-row");
      const checked = tbody.querySelectorAll("input.js-bulk-row:checked");
      count.textContent = `${checked.length} selected`;
      btn.disabled = checked.length === 0;
      all.checked = boxes.length > 0 && checked.length === boxes.length;
    }
    all.onchange = () => {
      tbody.querySelectorAll("input.js-bulk-row").forEach((b) => { b.checked = all.checked; });
      refresh();
    };
    // tbody is reused across renders — guard against listener accumulation.
    if (!tbody._bulkWired) {
      tbody.addEventListener("change", (ev) => {
        if (ev.target && ev.target.classList && ev.target.classList.contains("js-bulk-row")) {
          // Pull current refs each time — counters live in DOM by id.
          const c = document.getElementById(`${scope}-bulk-count`);
          const b = document.getElementById(`${scope}-bulk-actions`);
          const a = document.getElementById(`${scope}-bulk-all`);
          if (!c || !b || !a) return;
          const boxes = tbody.querySelectorAll("input.js-bulk-row");
          const checked = tbody.querySelectorAll("input.js-bulk-row:checked");
          c.textContent = `${checked.length} selected`;
          b.disabled = checked.length === 0;
          a.checked = boxes.length > 0 && checked.length === boxes.length;
        }
      });
      tbody._bulkWired = true;
    }
    refresh();
  }
  function _parseRouteQuery() {
    const h = window.location.hash || "";
    const i = h.indexOf("?");
    if (i < 0) return {};
    const p = new URLSearchParams(h.slice(i + 1));
    const out = {};
    p.forEach((v, k) => { out[k] = v; });
    return out;
  }
  function _writeRouteQuery(route, params) {
    const p = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v === "" || v == null) return;
      p.set(k, String(v));
    });
    const qs = p.toString();
    const next = `#/${route}${qs ? "?" + qs : ""}`;
    if (window.location.hash !== next) {
      // Replace, not push — avoids polluting browser history with every
      // filter tweak. The user can still copy the URL to share state.
      history.replaceState(null, "", next);
    }
  }
  function _hydrateFiltersFromUrl(state, allowedKeys) {
    const q = _parseRouteQuery();
    let touched = false;
    allowedKeys.forEach((k) => {
      if (k in q) { state.filters[k] = q[k]; touched = true; }
    });
    if (q.page) { state.page = parseInt(q.page, 10) || 1; touched = true; }
    if (q.page_size) { state.page_size = parseInt(q.page_size, 10) || 50; touched = true; }
    if (q.sort && "sort" in state) { state.sort = q.sort; touched = true; }
    return touched;
  }

  // ---- Global search launcher ---------------------------------------
  let _searchSeq = 0;
  let _searchTimer = null;
  async function _runGlobalSearch(term) {
    const seq = ++_searchSeq;
    const box = document.getElementById("admin-topbar-search-results");
    if (!box) return;
    if (!term || term.length < 2) { box.hidden = true; box.innerHTML = ""; return; }
    box.hidden = false;
    box.innerHTML = `<div class="admin-search-empty">Searching…</div>`;
    const enc = encodeURIComponent(term);
    // Hit four lightweight list endpoints in parallel; ignore failures.
    const [aRes, cRes, sRes, fRes] = await Promise.allSettled([
      api(`/api/assets/list?q=${enc}&page=1&page_size=5`),
      api(`/api/clients/list?q=${enc}&page=1&page_size=5`),
      api(`/api/scans/list?q=${enc}&page=1&page_size=5`),
      api(`/api/findings/list?q=${enc}&page=1&page_size=5`),
    ]);
    if (seq !== _searchSeq) return; // a newer query has superseded us
    const assets = (aRes.status === "fulfilled" && aRes.value?.assets) || [];
    const clients = (cRes.status === "fulfilled" && cRes.value?.clients) || [];
    const scans = (sRes.status === "fulfilled" && sRes.value?.scans) || [];
    const findings = (fRes.status === "fulfilled" && fRes.value?.findings) || [];
    const blocks = [];
    assets.slice(0, 5).forEach((a) => blocks.push({
      kind: "asset", label: `${a.name || a.base_url || "Asset"} #${a.id}`,
      href: `#/assets?q=${enc}`, asset: a.id,
    }));
    clients.slice(0, 5).forEach((c) => blocks.push({
      kind: "client", label: `${c.name || "Client"} #${c.id}`,
      href: `#/clients`, client: c.id,
    }));
    scans.slice(0, 5).forEach((s) => blocks.push({
      kind: "scan", label: `Scan #${s.id} · ${s.target || s.asset_name || ""}`,
      href: `#/scans?q=${enc}`, scan: s.id,
    }));
    findings.slice(0, 5).forEach((f) => blocks.push({
      kind: "finding", label: `${f.severity || "?"} · ${f.title || ""}`.slice(0, 80),
      href: `#/findings?q=${enc}`,
    }));
    if (!blocks.length) {
      box.innerHTML = `<div class="admin-search-empty">No matches for “${_esc(term)}”.</div>`;
      return;
    }
    box.innerHTML = blocks.map((b, idx) => `
      <div class="admin-search-result${idx === 0 ? " is-active" : ""}" data-href="${_esc(b.href)}">
        <span class="admin-search-result-kind">${b.kind}</span>${_esc(b.label)}
      </div>`).join("");
    box.querySelectorAll(".admin-search-result").forEach((el) => {
      el.onclick = () => {
        const href = el.getAttribute("data-href");
        box.hidden = true;
        const inp = document.getElementById("admin-topbar-search");
        if (inp) inp.value = "";
        if (href) window.location.hash = href;
      };
    });
  }
  function _wireGlobalSearch() {
    const inp = document.getElementById("admin-topbar-search");
    const box = document.getElementById("admin-topbar-search-results");
    if (!inp || inp._wired) return;
    inp._wired = true;
    inp.addEventListener("input", () => {
      const v = inp.value.trim();
      clearTimeout(_searchTimer);
      _searchTimer = setTimeout(() => _runGlobalSearch(v), 180);
    });
    inp.addEventListener("focus", () => {
      if (inp.value.trim().length >= 2) box.hidden = false;
    });
    document.addEventListener("click", (ev) => {
      if (!box) return;
      if (ev.target === inp || box.contains(ev.target)) return;
      box.hidden = true;
    });
    inp.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") { box.hidden = true; inp.blur(); }
    });
  }

  function _renderPager(elId, state, reload) {
    const el = document.getElementById(elId);
    if (!el) return;
    const totalPages = Math.max(1, Math.ceil((state.total || 0) / (state.page_size || 50)));
    el.innerHTML = `
      <button type="button" class="btn-secondary" id="${elId}-prev"${state.page <= 1 ? " disabled" : ""}>← Prev</button>
      <span style="margin:0 0.75rem">Page ${state.page} of ${totalPages} — ${state.total || 0} total</span>
      <button type="button" class="btn-secondary" id="${elId}-next"${!state.has_more ? " disabled" : ""}>Next →</button>`;
    document.getElementById(`${elId}-prev`).onclick = () => { if (state.page > 1) { state.page--; reload(); } };
    document.getElementById(`${elId}-next`).onclick = () => { if (state.has_more) { state.page++; reload(); } };
  }

  // ---- Platform ------------------------------------------------------
  const PLATFORM_STATE = { totals: null, scanners: [], jobs: {}, tenants: [] };
  async function mountPlatform() {
    showOnlyView("admin-view-platform");
    const root = document.getElementById("admin-view-platform");
    if (!root) return;
    root.innerHTML = `<p class="admin-view-loading">Loading platform…</p>`;
    let health = {}, tenants = [];
    try {
      const [hRes, tRes] = await Promise.allSettled([
        fetch("/api/platform/health", { credentials: "include" }).then((r) => r.json()),
        fetch("/api/platform/tenants", { credentials: "include" }).then((r) => r.json()),
      ]);
      if (hRes.status === "fulfilled" && hRes.value && hRes.value.ok) health = hRes.value;
      if (tRes.status === "fulfilled" && tRes.value && tRes.value.tenants) tenants = tRes.value.tenants;
    } catch (e) { /* render with what we have */ }
    PLATFORM_STATE.totals = health.totals || {};
    PLATFORM_STATE.scanners = health.scanners || [];
    PLATFORM_STATE.jobs = health.jobs || {};
    PLATFORM_STATE.tenants = tenants;

    const t = PLATFORM_STATE.totals;
    const kpis = `
      <div class="admin-kpi-row" style="display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:1rem">
        ${[
          ["Tenants", `${t.users_active || 0} / ${t.users_total || 0}`],
          ["Clients", t.clients_total || 0],
          ["Assets", t.assets_total || 0],
          ["Scans", `${t.scans_running || 0} running / ${t.scans_total || 0}`],
          ["Unread alerts", t.alerts_unread || 0],
        ].map(([k, v]) => `<div class="admin-kpi"><div class="admin-kpi-label">${_esc(k)}</div><div class="admin-kpi-value">${_esc(String(v))}</div></div>`).join("")}
      </div>`;
    const scannerRows = (PLATFORM_STATE.scanners || []).map((s) => `
      <tr>
        <td>${_esc(s.id || "")}</td>
        <td>${s.available ? '<span style="color:#1a7f37">available</span>' : '<span style="color:#b42318">unavailable</span>'}</td>
        <td><code>${_esc(s.installed_path || s.path_hint || "")}</code></td>
      </tr>`).join("") || `<tr><td colspan="3">No scanners registered.</td></tr>`;
    const j = PLATFORM_STATE.jobs;
    const jobRow = `
      <div style="display:flex;gap:1.5rem;flex-wrap:wrap;margin-bottom:1rem">
        ${["queued", "running", "completed", "failed", "cancelled"].map((s) =>
          `<span><strong>${_esc(s)}</strong>: ${_esc(String(j[s] || 0))}</span>`).join("")}
      </div>`;
    const tenantRows = tenants.map((u) => `
      <tr>
        <td>${_esc(u.name || "")}</td><td>${_esc(u.email || "")}</td>
        <td>${_esc(u.role || "")}</td>
        <td style="text-align:right">${_esc(String(u.asset_count || 0))}</td>
        <td style="text-align:right">${_esc(String(u.scan_count || 0))}</td>
        <td>${_fmtTime(u.last_session_at)}</td>
        <td>${u.is_active ? "active" : '<span style="color:#b42318">suspended</span>'}</td>
      </tr>`).join("") || `<tr><td colspan="7">No tenants yet.</td></tr>`;
    root.innerHTML = `
      ${kpis}
      <h3 style="margin-top:0">Scanner readiness</h3>
      <div style="overflow-x:auto;margin-bottom:1.5rem">
        <table class="admin-scans-table"><thead><tr><th>Scanner</th><th>Status</th><th>Path</th></tr></thead><tbody>${scannerRows}</tbody></table>
      </div>
      <h3>Job queue</h3>
      ${jobRow}
      <h3>Tenants <button type="button" class="btn-secondary" id="platform-open-legacy" style="float:right">Manage in legacy →</button></h3>
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr><th>Name</th><th>Email</th><th>Role</th><th style="text-align:right">Assets</th><th style="text-align:right">Scans</th><th>Last session</th><th>State</th></tr></thead>
          <tbody>${tenantRows}</tbody>
        </table>
      </div>`;
    const legacyBtn = document.getElementById("platform-open-legacy");
    if (legacyBtn) legacyBtn.onclick = () => _bridgeOpen("platform");
  }

  // ---- Clients -------------------------------------------------------
  const CLIENTS_STATE = { page: 1, page_size: 50, total: 0, has_more: false, q: "" };
  async function loadClients() {
    const tbody = document.getElementById("clients-tbody");
    if (!tbody) return;
    tbody.innerHTML = `<tr><td colspan="7">Loading…</td></tr>`;
    const qs = new URLSearchParams({
      page: String(CLIENTS_STATE.page), page_size: String(CLIENTS_STATE.page_size),
    });
    if (CLIENTS_STATE.q) qs.set("q", CLIENTS_STATE.q);
    let data = {};
    try {
      data = await fetch(`/api/clients/list?${qs.toString()}`, { credentials: "include" }).then((r) => r.json());
    } catch (e) { tbody.innerHTML = `<tr><td colspan="7">Failed to load.</td></tr>`; return; }
    if (!data.ok) { tbody.innerHTML = `<tr><td colspan="7">${_esc(data.message || "Failed to load.")}</td></tr>`; return; }
    CLIENTS_STATE.total = data.total || 0;
    CLIENTS_STATE.has_more = !!data.has_more;
    const rows = (data.clients || []).map((c) => `
      <tr>
        <td>${_esc(c.name || "")}</td>
        <td style="text-align:right">${_esc(String(c.member_count || 0))}</td>
        <td style="text-align:right">${_esc(String(c.asset_count || 0))}</td>
        <td style="text-align:right">${_esc(String(c.scan_count || 0))}</td>
        <td>${c.has_branding ? "yes" : "—"}</td>
        <td>${_fmtTime(c.last_scan_at)}</td>
        <td><button type="button" class="btn-secondary" data-open-client="${_esc(String(c.id))}">Open</button></td>
      </tr>`).join("") || `<tr><td colspan="7">No clients.</td></tr>`;
    tbody.innerHTML = rows;
    tbody.querySelectorAll("[data-open-client]").forEach((btn) => {
      btn.onclick = () => _bridgeOpen("clients");
    });
    _renderPager("clients-pager", CLIENTS_STATE, loadClients);
  }
  function mountClients() {
    showOnlyView("admin-view-clients");
    const root = document.getElementById("admin-view-clients");
    if (!root) return;
    root.innerHTML = `
      <div style="display:flex;gap:0.5rem;align-items:center;margin-bottom:0.75rem">
        <input type="text" id="clients-q" placeholder="Search by name…" value="${_esc(CLIENTS_STATE.q)}" style="flex:1;padding:0.4rem"/>
        <button type="button" class="btn-secondary" id="clients-apply">Apply</button>
        <button type="button" class="btn-secondary" id="clients-reset">Reset</button>
      </div>
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr><th>Name</th><th style="text-align:right">Members</th><th style="text-align:right">Assets</th><th style="text-align:right">Scans</th><th>Branding</th><th>Last scan</th><th></th></tr></thead>
          <tbody id="clients-tbody"></tbody>
        </table>
      </div>
      <div class="admin-scans-pager" id="clients-pager"></div>`;
    document.getElementById("clients-apply").onclick = () => {
      CLIENTS_STATE.q = document.getElementById("clients-q").value.trim();
      CLIENTS_STATE.page = 1; loadClients();
    };
    document.getElementById("clients-reset").onclick = () => {
      CLIENTS_STATE.q = ""; CLIENTS_STATE.page = 1; mountClients();
    };
    loadClients();
  }

  // ---- Team ----------------------------------------------------------
  const TEAM_STATE = { page: 1, page_size: 50, total: 0, has_more: false, q: "", role: "", is_active: "" };
  async function loadTeam() {
    const tbody = document.getElementById("team-tbody");
    if (!tbody) return;
    tbody.innerHTML = `<tr><td colspan="7">Loading…</td></tr>`;
    const qs = new URLSearchParams({
      page: String(TEAM_STATE.page), page_size: String(TEAM_STATE.page_size),
    });
    if (TEAM_STATE.q) qs.set("q", TEAM_STATE.q);
    if (TEAM_STATE.role) qs.set("role", TEAM_STATE.role);
    if (TEAM_STATE.is_active) qs.set("is_active", TEAM_STATE.is_active);
    let data = {};
    try {
      data = await fetch(`/api/users/list?${qs.toString()}`, { credentials: "include" }).then((r) => r.json());
    } catch (e) { tbody.innerHTML = `<tr><td colspan="7">Failed to load.</td></tr>`; return; }
    if (!data.ok) { tbody.innerHTML = `<tr><td colspan="7">${_esc(data.message || "Failed to load.")}</td></tr>`; return; }
    TEAM_STATE.total = data.total || 0;
    TEAM_STATE.has_more = !!data.has_more;
    const rows = (data.users || []).map((u) => `
      <tr>
        <td>${_esc(u.name || "")}</td><td>${_esc(u.email || "")}</td>
        <td>${_esc(u.role || "")}</td>
        <td>${u.is_active ? "active" : '<span style="color:#b42318">suspended</span>'}</td>
        <td style="text-align:right">${_esc(String(u.asset_count || 0))}</td>
        <td>${_fmtTime(u.last_session_at)}</td>
        <td><button type="button" class="btn-secondary" data-open-team="${_esc(String(u.id))}">Open</button></td>
      </tr>`).join("") || `<tr><td colspan="7">No users.</td></tr>`;
    tbody.innerHTML = rows;
    tbody.querySelectorAll("[data-open-team]").forEach((btn) => {
      btn.onclick = () => _bridgeOpen("team");
    });
    _renderPager("team-pager", TEAM_STATE, loadTeam);
  }
  function mountTeam() {
    showOnlyView("admin-view-team");
    const root = document.getElementById("admin-view-team");
    if (!root) return;
    const roleOpts = ["", "super_admin", "admin", "analyst", "developer", "viewer"]
      .map((r) => `<option value="${_esc(r)}"${TEAM_STATE.role === r ? " selected" : ""}>${_esc(r ? roleLabel(r) : "Any role")}</option>`).join("");
    root.innerHTML = `
      <div style="display:flex;gap:0.5rem;align-items:center;margin-bottom:0.75rem;flex-wrap:wrap">
        <input type="text" id="team-q" placeholder="Search name or email…" value="${_esc(TEAM_STATE.q)}" style="flex:1;min-width:14rem;padding:0.4rem"/>
        <select id="team-role">${roleOpts}</select>
        <select id="team-active">
          <option value=""${TEAM_STATE.is_active === "" ? " selected" : ""}>Any state</option>
          <option value="1"${TEAM_STATE.is_active === "1" ? " selected" : ""}>Active</option>
          <option value="0"${TEAM_STATE.is_active === "0" ? " selected" : ""}>Suspended</option>
        </select>
        <button type="button" class="btn-secondary" id="team-apply">Apply</button>
        <button type="button" class="btn-secondary" id="team-reset">Reset</button>
      </div>
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>State</th><th style="text-align:right">Assets</th><th>Last session</th><th></th></tr></thead>
          <tbody id="team-tbody"></tbody>
        </table>
      </div>
      <div class="admin-scans-pager" id="team-pager"></div>`;
    document.getElementById("team-apply").onclick = () => {
      TEAM_STATE.q = document.getElementById("team-q").value.trim();
      TEAM_STATE.role = document.getElementById("team-role").value;
      TEAM_STATE.is_active = document.getElementById("team-active").value;
      TEAM_STATE.page = 1; loadTeam();
    };
    document.getElementById("team-reset").onclick = () => {
      TEAM_STATE.q = ""; TEAM_STATE.role = ""; TEAM_STATE.is_active = "";
      TEAM_STATE.page = 1; mountTeam();
    };
    loadTeam();
  }

  // ---- Alerts --------------------------------------------------------
  const ALERTS_STATE = { page: 1, page_size: 50, total: 0, has_more: false, q: "", severity: "", alert_type: "", include_dismissed: "0" };
  async function loadAlerts() {
    const tbody = document.getElementById("alerts-tbody");
    if (!tbody) return;
    tbody.innerHTML = `<tr><td colspan="7">Loading…</td></tr>`;
    const qs = new URLSearchParams({
      page: String(ALERTS_STATE.page), page_size: String(ALERTS_STATE.page_size),
      include_dismissed: ALERTS_STATE.include_dismissed || "0",
    });
    if (ALERTS_STATE.q) qs.set("q", ALERTS_STATE.q);
    if (ALERTS_STATE.severity) qs.set("severity", ALERTS_STATE.severity);
    if (ALERTS_STATE.alert_type) qs.set("alert_type", ALERTS_STATE.alert_type);
    let data = {};
    try {
      data = await fetch(`/api/alerts/list?${qs.toString()}`, { credentials: "include" }).then((r) => r.json());
    } catch (e) { tbody.innerHTML = `<tr><td colspan="7">Failed to load.</td></tr>`; return; }
    if (!data.ok) { tbody.innerHTML = `<tr><td colspan="7">${_esc(data.message || "Failed to load.")}</td></tr>`; return; }
    ALERTS_STATE.total = data.total || 0;
    ALERTS_STATE.has_more = !!data.has_more;
    const rows = (data.alerts || []).map((a) => `
      <tr${a.read ? "" : ' style="font-weight:600"'}>
        <td>${_esc(a.severity || "")}</td>
        <td>${_esc(a.alert_type || "")}</td>
        <td>${_esc(a.title || "")}</td>
        <td>${_esc(a.asset_name || "")}</td>
        <td>${_esc(a.client_name || "—")}</td>
        <td>${_fmtTime(a.created_at)}</td>
        <td>${a.dismissed ? "dismissed" : (a.read ? "read" : "unread")}</td>
      </tr>`).join("") || `<tr><td colspan="7">No alerts.</td></tr>`;
    tbody.innerHTML = rows;
    _renderPager("alerts-pager", ALERTS_STATE, loadAlerts);
  }
  function mountAlerts() {
    showOnlyView("admin-view-alerts");
    const root = document.getElementById("admin-view-alerts");
    if (!root) return;
    const sevOpts = ["", "critical", "high", "medium", "low", "info"]
      .map((s) => `<option value="${_esc(s)}"${ALERTS_STATE.severity === s ? " selected" : ""}>${_esc(s || "Any severity")}</option>`).join("");
    root.innerHTML = `
      <div style="display:flex;gap:0.5rem;align-items:center;margin-bottom:0.75rem;flex-wrap:wrap">
        <input type="text" id="alerts-q" placeholder="Search title / message / asset…" value="${_esc(ALERTS_STATE.q)}" style="flex:1;min-width:14rem;padding:0.4rem"/>
        <select id="alerts-sev">${sevOpts}</select>
        <input type="text" id="alerts-type" placeholder="Type (e.g. new_findings)" value="${_esc(ALERTS_STATE.alert_type)}" style="padding:0.4rem"/>
        <label><input type="checkbox" id="alerts-dismissed"${ALERTS_STATE.include_dismissed === "1" ? " checked" : ""}/> Include dismissed</label>
        <button type="button" class="btn-secondary" id="alerts-apply">Apply</button>
        <button type="button" class="btn-secondary" id="alerts-reset">Reset</button>
        <button type="button" class="btn-secondary" id="alerts-channels">Channels →</button>
      </div>
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr><th>Severity</th><th>Type</th><th>Title</th><th>Asset</th><th>Client</th><th>Created</th><th>State</th></tr></thead>
          <tbody id="alerts-tbody"></tbody>
        </table>
      </div>
      <div class="admin-scans-pager" id="alerts-pager"></div>`;
    document.getElementById("alerts-apply").onclick = () => {
      ALERTS_STATE.q = document.getElementById("alerts-q").value.trim();
      ALERTS_STATE.severity = document.getElementById("alerts-sev").value;
      ALERTS_STATE.alert_type = document.getElementById("alerts-type").value.trim();
      ALERTS_STATE.include_dismissed = document.getElementById("alerts-dismissed").checked ? "1" : "0";
      ALERTS_STATE.page = 1; loadAlerts();
    };
    document.getElementById("alerts-reset").onclick = () => {
      ALERTS_STATE.q = ""; ALERTS_STATE.severity = ""; ALERTS_STATE.alert_type = "";
      ALERTS_STATE.include_dismissed = "0"; ALERTS_STATE.page = 1; mountAlerts();
    };
    document.getElementById("alerts-channels").onclick = () => _bridgeOpen("alerts");
    loadAlerts();
  }

  // ---- Integrations --------------------------------------------------
  async function mountIntegrations() {
    showOnlyView("admin-view-integrations");
    const root = document.getElementById("admin-view-integrations");
    if (!root) return;
    root.innerHTML = `<p class="admin-view-loading">Loading integrations…</p>`;
    let data = {};
    try {
      data = await fetch("/api/integrations", { credentials: "include" }).then((r) => r.json());
    } catch (e) { root.innerHTML = `<p>Failed to load integrations.</p>`; return; }
    const items = (data.integrations || data.configs || []);
    const rows = items.map((i) => `
      <tr>
        <td>${_esc(i.provider || "")}</td>
        <td>${i.enabled ? "enabled" : "disabled"}</td>
        <td>${i.configured ? '<span style="color:#1a7f37">configured</span>' : '<span style="color:#b42318">missing token</span>'}</td>
        <td><code>${_esc(i.base_url || "")}</code></td>
        <td>${_esc(i.project_key || i.repo || "")}</td>
        <td>${_fmtTime(i.updated_at)}</td>
      </tr>`).join("") || `<tr><td colspan="6">No integrations registered.</td></tr>`;
    root.innerHTML = `
      <div style="display:flex;gap:0.5rem;margin-bottom:0.75rem">
        <button type="button" class="btn-secondary" id="integrations-open-legacy">Configure in legacy →</button>
      </div>
      <div style="overflow-x:auto">
        <table class="admin-scans-table">
          <thead><tr><th>Provider</th><th>Enabled</th><th>Token</th><th>Base URL</th><th>Scope</th><th>Updated</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;
    document.getElementById("integrations-open-legacy").onclick = () => _bridgeOpen("integrations");
  }

  // ── Phase 4: Tasks ─────────────────────────────────────────────────
  // Each new mount keeps the same shell pattern: header, toolbar (or
  // status row), table or summary cards, _bridgeOpen() fallback for
  // detail/edit flows that still live in the legacy SPA.

  const TASKS_STATE = { loading: false };

  async function mountTasks() {
    showOnlyView("admin-view-tasks");
    const root = document.getElementById("admin-view-tasks");
    if (!root) return;
    root.innerHTML = `
      ${_renderHeader("Tasks", "Background scan and report jobs queued or running across the cluster.",
        `<button class="admin-topbar-btn" id="tasks-refresh">Refresh</button>
         <button class="admin-topbar-btn" id="tasks-legacy">Open legacy →</button>`)}
      <div id="tasks-body"><p class="admin-view-loading">Loading tasks…</p></div>`;
    document.getElementById("tasks-refresh").onclick = () => mountTasks();
    document.getElementById("tasks-legacy").onclick = () => _bridgeOpen("tasks");
    let data = {};
    try {
      data = await api("/api/jobs");
    } catch (e) {
      document.getElementById("tasks-body").innerHTML =
        `<div class="admin-empty"><strong>Failed to load tasks</strong><div>${_esc(e?.message || e)}</div></div>`;
      return;
    }
    const jobs = data.jobs || data.items || [];
    if (!jobs.length) {
      document.getElementById("tasks-body").innerHTML = _renderEmpty(
        "No background tasks", "When scans or reports are running you'll see them tracked here.", "");
      return;
    }
    const rows = jobs.map((j) => `
      <tr>
        <td style="color:#9aa0a6">#${_esc(j.id || "")}</td>
        <td>${_esc(j.kind || j.type || "—")}</td>
        <td>${_esc(j.target || j.asset_name || "—")}</td>
        <td>${_esc(j.status || "—")}</td>
        <td>${_esc(j.progress != null ? String(j.progress) : "—")}</td>
        <td style="font-size:0.78rem;color:#9aa0a6">${_fmtTime(j.started_at || j.created_at)}</td>
        <td style="font-size:0.78rem;color:#9aa0a6">${_fmtTime(j.updated_at || j.finished_at)}</td>
      </tr>`).join("");
    document.getElementById("tasks-body").innerHTML = `
      <div style="overflow-x:auto"><table class="admin-scans-table">
        <thead><tr><th>ID</th><th>Kind</th><th>Target</th><th>Status</th><th>Progress</th><th>Started</th><th>Updated</th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>`;
  }

  // ── Phase 4: Auth Profiles ─────────────────────────────────────────
  async function mountAuthProfiles() {
    showOnlyView("admin-view-auth-profiles");
    const root = document.getElementById("admin-view-auth-profiles");
    if (!root) return;
    root.innerHTML = `
      ${_renderHeader("Auth Profiles", "Login/credential profiles attached to scans for authenticated crawls.",
        `<button class="admin-topbar-btn" id="auth-refresh">Refresh</button>
         <button class="admin-topbar-btn" id="auth-legacy">Manage in legacy →</button>`)}
      <div id="auth-body"><p class="admin-view-loading">Loading auth profiles…</p></div>`;
    document.getElementById("auth-refresh").onclick = () => mountAuthProfiles();
    document.getElementById("auth-legacy").onclick = () => _bridgeOpen("auth-profiles");
    let data = {};
    try { data = await api("/api/auth-profiles"); }
    catch (e) {
      document.getElementById("auth-body").innerHTML =
        `<div class="admin-empty"><strong>Failed to load</strong><div>${_esc(e?.message || e)}</div></div>`;
      return;
    }
    const items = data.profiles || data.items || [];
    if (!items.length) {
      document.getElementById("auth-body").innerHTML = _renderEmpty(
        "No auth profiles yet",
        "Authenticated scans need a login profile. Create one in the legacy view.",
        `<button class="admin-topbar-btn" onclick="document.getElementById('auth-legacy').click()">Open legacy</button>`);
      return;
    }
    const rows = items.map((p) => `
      <tr>
        <td style="color:#9aa0a6">#${_esc(p.id)}</td>
        <td>${_esc(p.name || "—")}</td>
        <td>${_esc(p.method || p.kind || "—")}</td>
        <td>${_esc(p.asset_name || (p.asset_id ? `asset ${p.asset_id}` : "—"))}</td>
        <td>${_esc(p.owner_email || "—")}</td>
        <td style="font-size:0.78rem;color:#9aa0a6">${_fmtTime(p.updated_at || p.created_at)}</td>
      </tr>`).join("");
    document.getElementById("auth-body").innerHTML = `
      <div style="overflow-x:auto"><table class="admin-scans-table">
        <thead><tr><th>ID</th><th>Name</th><th>Method</th><th>Asset</th><th>Owner</th><th>Updated</th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>`;
  }

  // ── Phase 4: Schedules ─────────────────────────────────────────────
  async function mountSchedules() {
    showOnlyView("admin-view-schedules");
    const root = document.getElementById("admin-view-schedules");
    if (!root) return;
    root.innerHTML = `
      ${_renderHeader("Schedules", "Recurring scan schedules across all assets.",
        `<button class="admin-topbar-btn" id="sched-refresh">Refresh</button>
         <button class="admin-topbar-btn" id="sched-legacy">Manage in legacy →</button>`)}
      <div id="sched-body"><p class="admin-view-loading">Loading schedules…</p></div>`;
    document.getElementById("sched-refresh").onclick = () => mountSchedules();
    document.getElementById("sched-legacy").onclick = () => _bridgeOpen("schedules");
    let data = {};
    try { data = await api("/api/schedules"); }
    catch (e) {
      document.getElementById("sched-body").innerHTML =
        `<div class="admin-empty"><strong>Failed to load</strong><div>${_esc(e?.message || e)}</div></div>`;
      return;
    }
    const items = data.schedules || data.items || [];
    if (!items.length) {
      document.getElementById("sched-body").innerHTML = _renderEmpty(
        "No schedules", "Set up recurring scans from the legacy schedule editor.", "");
      return;
    }
    const rows = items.map((s) => `
      <tr>
        <td style="color:#9aa0a6">#${_esc(s.id)}</td>
        <td>${_esc(s.asset_name || (s.asset_id ? `asset ${s.asset_id}` : "—"))}</td>
        <td>${_esc(s.cadence || s.cron || "—")}</td>
        <td>${_esc(s.scanner || "—")}</td>
        <td>${s.enabled ? '<span class="admin-pill is-ok">enabled</span>' : '<span class="admin-pill">paused</span>'}</td>
        <td style="font-size:0.78rem;color:#9aa0a6">${_fmtTime(s.next_run_at || s.next_at)}</td>
        <td style="font-size:0.78rem;color:#9aa0a6">${_fmtTime(s.last_run_at || s.last_at)}</td>
      </tr>`).join("");
    document.getElementById("sched-body").innerHTML = `
      <div style="overflow-x:auto"><table class="admin-scans-table">
        <thead><tr><th>ID</th><th>Asset</th><th>Cadence</th><th>Scanner</th><th>Status</th><th>Next run</th><th>Last run</th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>`;
  }

  // ── Phase 4: Protection ────────────────────────────────────────────
  async function mountProtection() {
    showOnlyView("admin-view-protection");
    const root = document.getElementById("admin-view-protection");
    if (!root) return;
    root.innerHTML = `
      ${_renderHeader("Protection", "Live protection status, recent blocks, and recommendations.",
        `<button class="admin-topbar-btn" id="prot-refresh">Refresh</button>
         <button class="admin-topbar-btn" id="prot-legacy">Open legacy →</button>`)}
      <div id="prot-body"><p class="admin-view-loading">Loading protection…</p></div>`;
    document.getElementById("prot-refresh").onclick = () => mountProtection();
    document.getElementById("prot-legacy").onclick = () => _bridgeOpen("protection");
    const [statusR, blocksR, recsR] = await Promise.allSettled([
      api("/api/protection/status"),
      api("/api/protection/blocks"),
      api("/api/protection/recommendations"),
    ]);
    const status = (statusR.status === "fulfilled" && statusR.value) || {};
    const blocks = ((blocksR.status === "fulfilled" && blocksR.value) || {}).blocks || [];
    const recs = ((recsR.status === "fulfilled" && recsR.value) || {}).recommendations || [];
    const blockRows = blocks.slice(0, 50).map((b) => `
      <tr>
        <td style="font-size:0.78rem;color:#9aa0a6">${_fmtTime(b.at || b.timestamp)}</td>
        <td>${_esc(b.ip || b.source || "—")}</td>
        <td>${_esc(b.rule || b.reason || "—")}</td>
        <td>${_esc(b.target || b.path || "—")}</td>
      </tr>`).join("") || `<tr><td colspan="4" style="padding:0">${_renderEmpty("No recent blocks", "Nothing has tripped a protection rule recently.", "")}</td></tr>`;
    const recRows = recs.slice(0, 20).map((r) => `
      <li><strong>${_esc(r.title || r.id || "—")}</strong> — ${_esc(r.summary || r.body || "")}</li>`).join("")
      || "<li>No recommendations right now.</li>";
    document.getElementById("prot-body").innerHTML = `
      <div class="admin-kpi-grid">
        <div class="admin-kpi"><div class="admin-kpi-label">Status</div><div class="admin-kpi-value">${_esc(status.state || status.status || "—")}</div><div class="admin-kpi-sub">${_esc(status.summary || "")}</div></div>
        <div class="admin-kpi"><div class="admin-kpi-label">Blocks (24h)</div><div class="admin-kpi-value">${(status.blocks_24h ?? blocks.length).toLocaleString()}</div></div>
        <div class="admin-kpi"><div class="admin-kpi-label">Recommendations</div><div class="admin-kpi-value">${recs.length.toLocaleString()}</div></div>
      </div>
      <div class="admin-card"><h3>Recent blocks</h3>
        <div style="overflow-x:auto"><table class="admin-scans-table">
          <thead><tr><th>When</th><th>Source</th><th>Rule</th><th>Target</th></tr></thead>
          <tbody>${blockRows}</tbody>
        </table></div>
      </div>
      <div class="admin-card"><h3>Recommendations</h3><ul style="margin:0;padding-left:1.2rem">${recRows}</ul></div>`;
  }

  // ── Phase 4: Trust ─────────────────────────────────────────────────
  async function mountTrust() {
    showOnlyView("admin-view-trust");
    const root = document.getElementById("admin-view-trust");
    if (!root) return;
    root.innerHTML = `
      ${_renderHeader("Trust", "Trust scorecard, compliance posture, and weekly snapshot.",
        `<button class="admin-topbar-btn" id="trust-refresh">Refresh</button>
         <button class="admin-topbar-btn" id="trust-legacy">Open legacy →</button>`)}
      <div id="trust-body"><p class="admin-view-loading">Loading trust…</p></div>`;
    document.getElementById("trust-refresh").onclick = () => mountTrust();
    document.getElementById("trust-legacy").onclick = () => _bridgeOpen("trust");
    const [scR, comR, snR, wkR] = await Promise.allSettled([
      api("/api/trust/scorecard"), api("/api/trust/compliance"),
      api("/api/trust/snapshot"), api("/api/trust/weekly"),
    ]);
    const sc = (scR.status === "fulfilled" && scR.value) || {};
    const com = (comR.status === "fulfilled" && comR.value) || {};
    const sn = (snR.status === "fulfilled" && snR.value) || {};
    const wk = (wkR.status === "fulfilled" && wkR.value) || {};
    const grade = sc.grade || sc.letter || "—";
    const score = sc.score != null ? sc.score : (sn.score != null ? sn.score : "—");
    const frameworks = (com.frameworks || com.items || []);
    const frameworkRows = frameworks.slice(0, 25).map((f) => `
      <tr>
        <td>${_esc(f.framework || f.name || "—")}</td>
        <td>${_esc(f.status || (f.passing != null ? (f.passing ? "passing" : "gaps") : "—"))}</td>
        <td>${_esc(f.score != null ? String(f.score) : "—")}</td>
      </tr>`).join("") || `<tr><td colspan="3" style="padding:0">${_renderEmpty("No frameworks", "No compliance frameworks tracked yet.", "")}</td></tr>`;
    document.getElementById("trust-body").innerHTML = `
      <div class="admin-kpi-grid">
        <div class="admin-kpi"><div class="admin-kpi-label">Grade</div><div class="admin-kpi-value">${_esc(grade)}</div></div>
        <div class="admin-kpi"><div class="admin-kpi-label">Score</div><div class="admin-kpi-value">${_esc(String(score))}</div></div>
        <div class="admin-kpi"><div class="admin-kpi-label">This week's delta</div><div class="admin-kpi-value">${_esc(String(wk.delta != null ? wk.delta : "—"))}</div><div class="admin-kpi-sub">${_esc(wk.summary || "")}</div></div>
      </div>
      <div class="admin-card"><h3>Compliance frameworks</h3>
        <div style="overflow-x:auto"><table class="admin-scans-table">
          <thead><tr><th>Framework</th><th>Status</th><th>Score</th></tr></thead>
          <tbody>${frameworkRows}</tbody>
        </table></div>
      </div>`;
  }

  // ── Phase 4/5: Authorized Scanner Access (admin shell view) ────────
  async function mountScanAccess() {
    showOnlyView("admin-view-scan-access");
    const root = document.getElementById("admin-view-scan-access");
    if (!root) return;
    root.innerHTML = `
      ${_renderHeader("Assessment Access", "Per-user secret that authorizes SiteWatch scanner traffic on assets you have verified.",
        `<button class="admin-topbar-btn" id="sa-refresh">Refresh</button>
         <button class="admin-topbar-btn" id="sa-rotate">Rotate secret</button>`)}
      <div id="sa-body"><p class="admin-view-loading">Loading…</p></div>`;
    async function load() {
      let data = {};
      try { data = await api("/api/scan-access"); }
      catch (e) {
        document.getElementById("sa-body").innerHTML =
          `<div class="admin-empty"><strong>Failed to load</strong><div>${_esc(e?.message || e)}</div></div>`;
        return;
      }
      const snippets = data.snippets || {};
      const snippetRows = Object.entries(snippets).map(([k, v]) =>
        `<div class="admin-card"><h3>${_esc(k)}</h3><pre style="white-space:pre-wrap;color:#d8dde3;background:#0e1115;padding:0.7rem;border-radius:4px;overflow-x:auto">${_esc(typeof v === "string" ? v : JSON.stringify(v, null, 2))}</pre></div>`).join("");
      document.getElementById("sa-body").innerHTML = `
        <div class="admin-card">
          <h3>Authorized Scanner Access header</h3>
          <p style="color:#9aa0a6">On assets you have verified ownership of, allow this header so legitimate scanner traffic isn't filtered as bot traffic.</p>
          <p><code>${_esc(data.header_name || "X-SiteWatch-Auth")}: ${_esc(data.secret || "—")}</code></p>
        </div>
        ${snippetRows || ""}`;
    }
    document.getElementById("sa-refresh").onclick = load;
    document.getElementById("sa-rotate").onclick = async () => {
      if (!confirm("Rotate the Authorized Scanner Access secret? Existing customer-side rules using the old value will stop authorizing scanner traffic.")) return;
      try {
        await api("/api/scan-access/regenerate", { method: "POST" });
        await load();
      } catch (e) { alert("Rotate failed: " + (e?.message || e)); }
    };
    load();
  }

  // ── Phase 4: ZAP Import ────────────────────────────────────────────
  function mountZapImport() {
    showOnlyView("admin-view-zap-import");
    const root = document.getElementById("admin-view-zap-import");
    if (!root) return;
    root.innerHTML = `
      ${_renderHeader("ZAP Import",
        "Import OWASP ZAP scan reports as findings for an existing asset.", "")}
      <div class="admin-card">
        <p style="color:#9aa0a6">Paste a ZAP JSON report below and pick the asset to attach the findings to.
          Findings are created as new scan records owned by the selected asset.</p>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:0.6rem;margin-bottom:0.6rem">
          <label style="display:flex;flex-direction:column;font-size:0.78rem;color:#9aa0a6">Asset ID
            <input id="zap-asset-id" type="number" min="1" class="admin-topbar-search" />
          </label>
          <label style="display:flex;flex-direction:column;font-size:0.78rem;color:#9aa0a6">Scanner label (optional)
            <input id="zap-label" type="text" class="admin-topbar-search" placeholder="zap" />
          </label>
        </div>
        <textarea id="zap-json" rows="12" placeholder="Paste ZAP JSON…"
          style="width:100%;background:#0e1115;border:1px solid #2a3038;color:#d8dde3;border-radius:4px;padding:0.6rem;font-family:monospace;font-size:0.78rem"></textarea>
        <div style="display:flex;gap:0.5rem;margin-top:0.6rem;align-items:center">
          <button class="admin-topbar-btn" id="zap-import-btn">Import</button>
          <button class="admin-topbar-btn" id="zap-legacy-btn">Open legacy importer →</button>
          <span id="zap-status" style="color:#9aa0a6;font-size:0.8rem"></span>
        </div>
      </div>`;
    document.getElementById("zap-legacy-btn").onclick = () => _bridgeOpen("zap-import");
    document.getElementById("zap-import-btn").onclick = async () => {
      const status = document.getElementById("zap-status");
      const aid = parseInt(document.getElementById("zap-asset-id").value, 10);
      const raw = document.getElementById("zap-json").value.trim();
      if (!aid || !raw) { status.textContent = "Asset ID and JSON are both required."; return; }
      let parsed;
      try { parsed = JSON.parse(raw); }
      catch (e) { status.textContent = "Invalid JSON: " + e.message; return; }
      status.textContent = "Importing…";
      try {
        const res = await api("/api/zap-import", {
          method: "POST",
          body: JSON.stringify({
            asset_id: aid,
            label: document.getElementById("zap-label").value.trim() || undefined,
            report: parsed,
          }),
        });
        const n = res?.imported ?? res?.findings_created ?? "?";
        status.textContent = `Imported ${n} finding(s). Scan #${res?.scan_id ?? "—"}.`;
      } catch (e) {
        status.textContent = "Import failed: " + (e?.message || e);
      }
    };
  }

  // Expose for debugging.
  window._adminShell = {
    handleRouteChange, setShellMode,
    mountDashboard, mountScans, mountAssets, mountFindings, mountReports,
    mountPlatform, mountClients, mountTeam, mountAlerts, mountIntegrations,
    mountTasks, mountAuthProfiles, mountSchedules, mountProtection,
    mountTrust, mountScanAccess, mountZapImport,
  };
})();
