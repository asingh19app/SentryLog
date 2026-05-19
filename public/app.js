/**
 * SentryLog dashboard client.
 *
 * Single-page UI. Tabs switch views. Header actions trigger backend
 * ingest/scan/reset. Clicking an alert opens a modal with related raw
 * events.
 */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const ingestBtn = $("#ingest-btn");
const scanBtn = $("#scan-btn");
const resetBtn = $("#reset-btn");
const modalBackdrop = $("#modal-backdrop");

let currentSeverityFilter = "";
let currentSourceFilter = "";

// ============================================================
// Tab switching
// ============================================================
$$(".tab").forEach(tab => {
  tab.addEventListener("click", () => {
    $$(".tab").forEach(t => t.classList.remove("active"));
    $$(".view").forEach(v => v.classList.remove("active"));
    tab.classList.add("active");
    const view = tab.dataset.view;
    $(`#view-${view}`).classList.add("active");
    if (view === "rules") loadRules();
    if (view === "alerts") loadAlerts();
    if (view === "events") loadEvents();
  });
});

// ============================================================
// Filter chips
// ============================================================
$$('#view-alerts .chip').forEach(chip => {
  chip.addEventListener("click", () => {
    $$('#view-alerts .chip').forEach(c => c.classList.remove("active"));
    chip.classList.add("active");
    currentSeverityFilter = chip.dataset.severity || "";
    loadAlerts();
  });
});

$$('#view-events .chip').forEach(chip => {
  chip.addEventListener("click", () => {
    $$('#view-events .chip').forEach(c => c.classList.remove("active"));
    chip.classList.add("active");
    currentSourceFilter = chip.dataset.source || "";
    loadEvents();
  });
});

// ============================================================
// Header actions
// ============================================================
ingestBtn.addEventListener("click", async () => {
  ingestBtn.disabled = true;
  ingestBtn.querySelector(".btn-icon").textContent = "⏳";
  try {
    const r = await fetch("/api/ingest/samples", { method: "POST" });
    const data = await r.json();
    console.log("Ingested:", data);
    await refreshAll();
  } catch (err) {
    console.error(err);
    alert("Ingestion failed: " + err.message);
  } finally {
    ingestBtn.disabled = false;
    ingestBtn.querySelector(".btn-icon").textContent = "↻";
  }
});

scanBtn.addEventListener("click", async () => {
  scanBtn.disabled = true;
  try {
    await fetch("/api/scan", { method: "POST" });
    await refreshAll();
  } finally {
    scanBtn.disabled = false;
  }
});

resetBtn.addEventListener("click", async () => {
  if (!confirm("Clear all events and alerts?")) return;
  await fetch("/api/reset", { method: "POST" });
  await refreshAll();
});

// ============================================================
// Loaders
// ============================================================

async function refreshAll() {
  await Promise.all([loadStats(), loadAlerts(), loadEvents()]);
}

async function loadStats() {
  const r = await fetch("/api/stats");
  const stats = await r.json();

  // KPI numbers
  const totalEvents = Object.values(stats.events_by_source).reduce((a, b) => a + b, 0);
  const totalAlerts = Object.values(stats.alerts_by_severity).reduce((a, b) => a + b, 0);
  const sourceCount = Object.keys(stats.events_by_source).length;

  $("#kpi-events").textContent = totalEvents;
  $("#kpi-events-sub").textContent = `across ${sourceCount} source${sourceCount === 1 ? "" : "s"}`;
  $("#kpi-alerts").textContent = totalAlerts;
  $("#kpi-critical").textContent = stats.alerts_by_severity.critical || 0;
  $("#kpi-high").textContent = stats.alerts_by_severity.high || 0;

  // Badges in tabs
  $("#alerts-badge").textContent = totalAlerts;
  $("#events-badge").textContent = totalEvents;

  // Severity bars
  renderSeverityBars(stats.alerts_by_severity);

  // Top IPs table
  renderTopIps(stats.top_source_ips);

  // Rules fired table
  renderRulesFired(stats.alerts_by_rule);
}

function renderSeverityBars(bySev) {
  const order = ["critical", "high", "medium", "low", "info"];
  const total = order.reduce((s, k) => s + (bySev[k] || 0), 0);
  $("#severity-total").textContent = `total: ${total}`;

  const target = $("#severity-bars");
  if (total === 0) {
    target.innerHTML = `<div class="empty-state">Load sample data to populate the dashboard.</div>`;
    return;
  }
  const max = Math.max(...order.map(k => bySev[k] || 0), 1);
  target.innerHTML = order.map(sev => {
    const n = bySev[sev] || 0;
    const pct = max > 0 ? (n / max) * 100 : 0;
    return `
      <div class="severity-bar ${sev}">
        <div class="severity-bar-label">${sev}</div>
        <div class="severity-bar-track">
          <div class="severity-bar-fill" style="width: ${pct}%"></div>
        </div>
        <div class="severity-bar-count">${n}</div>
      </div>`;
  }).join("");
}

function renderTopIps(rows) {
  const tbody = $("#top-ips-table tbody");
  if (!rows || !rows.length) {
    tbody.innerHTML = `<tr><td colspan="3" class="empty-row">—</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map(r => {
    const countryClass = (r.src_country === "RFC1918" || r.src_country === "LOCAL")
      ? "private"
      : (r.src_country && r.src_country !== "UNKNOWN" && r.src_country !== "US" ? "foreign" : "");
    return `
      <tr>
        <td>${escapeHtml(r.src_ip)}</td>
        <td><span class="country-tag ${countryClass}">${escapeHtml(r.src_country || "?")}</span></td>
        <td class="num">${r.event_count}</td>
      </tr>`;
  }).join("");
}

function renderRulesFired(rows) {
  const tbody = $("#rules-fired-table tbody");
  if (!rows || !rows.length) {
    tbody.innerHTML = `<tr><td colspan="3" class="empty-row">—</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map(r => `
    <tr>
      <td>${escapeHtml(r.rule_name)}</td>
      <td><span class="outcome-tag ${r.severity}">${r.severity}</span></td>
      <td class="num">${r.n}</td>
    </tr>`).join("");
}

async function loadAlerts() {
  const params = new URLSearchParams();
  if (currentSeverityFilter) params.set("severity", currentSeverityFilter);
  const r = await fetch("/api/alerts?" + params);
  const { alerts } = await r.json();

  const target = $("#alerts-list");
  if (!alerts.length) {
    target.innerHTML = `<div class="empty-state">No alerts ${currentSeverityFilter ? "at this severity" : "yet. Click <strong>Load sample data</strong> in the header"}.</div>`;
    return;
  }

  target.innerHTML = alerts.map(a => `
    <div class="alert-card ${a.severity}" data-alert-id="${a.id}">
      <div class="alert-stripe"></div>
      <div class="alert-body">
        <div class="alert-title">${escapeHtml(a.title)}</div>
        <div class="alert-meta">
          <span class="pill severity">${a.severity}</span>
          ${a.mitre_technique ? `<span class="pill mitre">${escapeHtml(a.mitre_technique)}</span>` : ""}
          <span>${escapeHtml(a.rule_id)}</span>
          ${a.event_count ? `<span>${a.event_count} event${a.event_count === 1 ? "" : "s"}</span>` : ""}
        </div>
        <div class="alert-description">${escapeHtml(a.description)}</div>
      </div>
      <div class="alert-arrow">›</div>
    </div>
  `).join("");

  // Wire click handlers
  $$('.alert-card').forEach(card => {
    card.addEventListener("click", () => openAlertModal(card.dataset.alertId));
  });
}

async function loadEvents() {
  const params = new URLSearchParams();
  if (currentSourceFilter) params.set("source", currentSourceFilter);
  params.set("limit", "300");
  const r = await fetch("/api/events?" + params);
  const { events } = await r.json();

  const tbody = $("#events-table tbody");
  if (!events.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-row">No events.</td></tr>`;
    return;
  }
  tbody.innerHTML = events.map(e => `
    <tr>
      <td>${formatTime(e.timestamp)}</td>
      <td><span class="source-tag">${shortSource(e.source)}</span></td>
      <td>${escapeHtml(e.user || "—")}</td>
      <td>${escapeHtml(e.src_ip || "—")}${e.src_country && e.src_country !== "RFC1918" && e.src_country !== "LOCAL" ? ` <span class="country-tag">${escapeHtml(e.src_country)}</span>` : ""}</td>
      <td>${escapeHtml(e.action)}</td>
      <td><span class="outcome-tag ${e.outcome}">${e.outcome}</span></td>
      <td>${eventDetail(e)}</td>
    </tr>`).join("");
}

async function loadRules() {
  const r = await fetch("/api/rules");
  const { rules } = await r.json();
  $("#rules-list").innerHTML = rules.map(rule => `
    <div class="rule-card">
      <div class="rule-id">${escapeHtml(rule.rule_id)}</div>
      <div class="rule-name">${escapeHtml(rule.rule_name)}</div>
      ${rule.mitre_technique ? `<div class="rule-mitre">MITRE ${escapeHtml(rule.mitre_technique)}</div>` : ""}
      <div class="rule-description">${escapeHtml(rule.description)}</div>
    </div>`).join("");
}

// ============================================================
// Modal
// ============================================================
async function openAlertModal(alertId) {
  const r = await fetch(`/api/alerts/${alertId}`);
  const { alert: a, events } = await r.json();

  $("#modal-rule").textContent = a.rule_id;
  $("#modal-title").textContent = a.title;
  $("#modal-description").textContent = a.description;
  $("#modal-meta").innerHTML = `
    <span class="pill severity ${a.severity}">${a.severity}</span>
    ${a.mitre_technique ? `<span class="pill mitre">MITRE ${escapeHtml(a.mitre_technique)}</span>` : ""}
    <span class="pill">${escapeHtml(a.rule_name)}</span>
    ${a.src_ip ? `<span class="pill">src: ${escapeHtml(a.src_ip)}</span>` : ""}
    ${a.user ? `<span class="pill">user: ${escapeHtml(a.user)}</span>` : ""}
  `;
  $("#modal-events").innerHTML = events.length
    ? events.map(e => `
        <div class="modal-event">
          <span class="ts">${formatTime(e.timestamp)}</span>
          ${escapeHtml(e.raw)}
        </div>`).join("")
    : `<div class="empty-row">No related events.</div>`;

  modalBackdrop.hidden = false;
}

$("#modal-close").addEventListener("click", () => modalBackdrop.hidden = true);
modalBackdrop.addEventListener("click", (e) => {
  if (e.target === modalBackdrop) modalBackdrop.hidden = true;
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") modalBackdrop.hidden = true;
});

// ============================================================
// Helpers
// ============================================================
function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function formatTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19);
}

function shortSource(s) {
  return ({
    "auth_log": "auth.log",
    "access_log": "access.log",
    "windows_event": "windows",
  })[s] || s;
}

function eventDetail(e) {
  if (e.action === "http_request") {
    return `<code>${escapeHtml(e.http_method || "")} ${escapeHtml((e.http_path || "").slice(0, 40))}</code> → ${e.http_status}`;
  }
  if (e.action === "sudo") {
    return `<code>${escapeHtml((e.process || "").slice(0, 50))}</code>`;
  }
  if (e.process) {
    return `<code>${escapeHtml(String(e.process).slice(0, 50))}</code>`;
  }
  return "";
}

// ============================================================
// Initial load
// ============================================================
loadStats().then(() => loadAlerts()).then(() => loadEvents()).then(() => loadRules());
