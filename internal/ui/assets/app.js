const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

const PROFILE_REFERENCES = [
  {
    id: "asd-ism-2030",
    authority: "Australian Signals Directorate (ASD)",
    title: "Information Security Manual (ISM)",
    url: "https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism",
    summary: "ML-KEM-1024 & ML-DSA-87 required; classical & ML-KEM-768 disallowed post-2030",
  },
  {
    id: "nist-ir-8547",
    authority: "US NIST",
    title: "NIST IR 8547: Transition to Post-Quantum Cryptography Standards",
    url: "https://csrc.nist.gov/pubs/ir/8547/ipd",
    summary: "Deprecation 2030, disallowance 2035; PQ/T hybrids permitted",
  },
  {
    id: "nsa-cnsa-2.0",
    authority: "US NSA",
    title: "Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)",
    url: "https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/",
    summary: "Acquisition 2027, full transition 2030-2031; ML-KEM-1024 & AES-256",
  },
  {
    id: "uk-ncsc-2035",
    authority: "UK NCSC",
    title: "Post-Quantum Cryptography Migration Timelines",
    url: "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
    summary: "Staged UK migration milestones: 2028 / 2031 / 2035",
  },
  {
    id: "canada-itsm-40-001",
    authority: "Canadian Centre for Cyber Security (CCCS)",
    title: "ITSAP.00.017 / ITSM.40.001 Quantum-Readiness Guidance",
    url: "https://www.cyber.gc.ca/en/guidance/preparing-your-organization-quantum-threat-cryptography-itsap00017",
    summary: "Canadian PQC migration milestones: 2026 / 2031 / 2035",
  },
  {
    id: "nzism-pqc",
    authority: "NZ NCSC (GCSB)",
    title: "New Zealand Information Security Manual (NZISM)",
    url: "https://www.nzism.gcsb.govt.nz/",
    summary: "New Zealand PQC readiness & 2030 transition target",
  },
  {
    id: "cabf-2026",
    authority: "CA/Browser Forum",
    title: "TLS Baseline Requirements (SC-081v3 / SC-098v2)",
    url: "https://cabforum.org/working-groups/server/baseline-requirements/requirements/",
    summary: "Leaf validity caps: 200d (2026) -> 100d (2027) -> 47d (2029)",
  },
  {
    id: "chrome-164",
    authority: "Google Chrome",
    title: "Chrome Root Program Policy",
    url: "https://www.chromium.org/Home/chromium-security/root-ca-policy/",
    summary: "CA ECDSA P-256 distrust & modern WebPKI policy (2027-03-15)",
  },
  {
    id: "cisa-kev",
    authority: "US CISA",
    title: "Known Exploited Vulnerabilities (KEV) Catalog & BOD 26-04",
    url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    summary: "72h remediation & forensic hold on exploited edge CVEs",
  },
  {
    id: "ietf-tls13",
    authority: "IETF",
    title: "RFC 8446 (TLS 1.3) & RFC 10024 (Hybrid ML-KEM in TLS 1.3)",
    url: "https://datatracker.ietf.org/doc/rfc8446/",
    summary: "TLS 1.3 protocol & X25519MLKEM768 (0x11EC) hybrid key exchange",
  },
];

const PROFILE_REF_ALIASES = {
  "cisa-bod-26-04": "cisa-kev",
  "asd-ism-2026-12": "asd-ism-2030",
  rfc8446: "ietf-tls13",
  rfc10024: "ietf-tls13",
};

function lookupProfileRef(id) {
  const norm = String(id || "").trim().toLowerCase();
  if (!norm) return null;
  const canonical = PROFILE_REF_ALIASES[norm] || norm;
  return PROFILE_REFERENCES.find((r) => r.id === canonical) || null;
}

function renderPolicyLinkHtml(id, extraClass = "policy-chip mono") {
  const ref = lookupProfileRef(id);
  if (!ref) return `<span class="${esc(extraClass)}">${esc(id)}</span>`;
  return `<a class="${esc(extraClass)} ref-link" href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer" title="${esc(`${ref.authority}: ${ref.title}`)}">${esc(id)}</a>`;
}

const state = {
  jobs: [],
  history: [],
  activeScanId: null,
  activeScan: null,
  activeJobScanIds: [],
  railView: "queue",
  findingSeverity: "ALL",
  findingPolicy: "ALL",
  reportQuery: "",
  allExpanded: false,
  pendingAutoSelectJobId: null,
  aiSettings: null,
  aiSelectedProvider: "anthropic",
  aiDiscoveredModels: {},
  chatOpen: false,
  chatHistory: new Map(),
  chatAbortController: null,
  chatStreaming: false,
  chatCloseTimer: null,
};

const els = {
  engineMeta: document.getElementById("engine-meta"),
  scanForm: document.getElementById("scan-form"),
  targetInput: document.getElementById("target-input"),
  portInput: document.getElementById("port-input"),
  discoverToggle: document.getElementById("discover-toggle"),
  discoverPreviewBtn: document.getElementById("discover-preview-btn"),
  discoverPreview: document.getElementById("discover-preview"),
  policySelect: document.getElementById("policy-select"),
  jurisdictionWrap: document.getElementById("jurisdiction-wrap"),
  jurisdictionSelect: document.getElementById("jurisdiction-select"),
  targetError: document.getElementById("target-error"),
  enqueueBtn: document.getElementById("enqueue-btn"),
  queueCount: document.getElementById("queue-count"),
  historyCount: document.getElementById("history-count"),
  queueList: document.getElementById("queue-list"),
  historyList: document.getElementById("history-list"),
  historySearchWrap: document.getElementById("history-search-wrap"),
  historyFilter: document.getElementById("history-filter"),
  emptyState: document.getElementById("empty-state"),
  recentAudits: document.getElementById("recent-audits"),
  recentAuditsList: document.getElementById("recent-audits-list"),
  reportView: document.getElementById("report-view"),
  printReportHeader: document.getElementById("print-report-header"),
  reportTarget: document.getElementById("report-target"),
  reportMeta: document.getElementById("report-meta"),
  reportBadges: document.getElementById("report-badges"),
  endpointSwitcherWrap: document.getElementById("endpoint-switcher-wrap"),
  endpointSelect: document.getElementById("endpoint-select"),
  rescanBtn: document.getElementById("rescan-btn"),
  exportTrigger: document.getElementById("export-trigger"),
  exportMenu: document.getElementById("export-menu"),
  summaryStrip: document.getElementById("summary-strip"),
  keyFacts: document.getElementById("key-facts"),
  jumpLinks: document.getElementById("jump-links"),
  reportSearch: document.getElementById("report-search"),
  toggleFoldBtn: document.getElementById("toggle-fold-btn"),
  reportSections: document.getElementById("report-sections"),
  printReportFooter: document.getElementById("print-report-footer"),
  toast: document.getElementById("status-toast"),
  aiSettingsTrigger: document.getElementById("ai-settings-trigger"),
  aiSettingsMenu: document.getElementById("ai-settings-menu"),
  aiSettingsForm: document.getElementById("ai-settings-form"),
  aiProviderSelect: document.getElementById("ai-provider-select"),
  aiModelSuggestions: document.getElementById("ai-model-suggestions"),
  aiCloudFields: document.getElementById("ai-cloud-fields"),
  aiModelInput: document.getElementById("ai-model-input"),
  aiApiKeyInput: document.getElementById("ai-api-key-input"),
  aiClearSecretBtn: document.getElementById("ai-clear-secret-btn"),
  aiSecretStatus: document.getElementById("ai-secret-status"),
  aiBedrockFields: document.getElementById("ai-bedrock-fields"),
  aiBedrockRegion: document.getElementById("ai-bedrock-region"),
  aiBedrockModel: document.getElementById("ai-bedrock-model"),
  aiBedrockApiKeyWrap: document.getElementById("ai-bedrock-api-key-wrap"),
  aiBedrockApiKey: document.getElementById("ai-bedrock-api-key"),
  aiBedrockClearBtn: document.getElementById("ai-bedrock-clear-btn"),
  aiBedrockKeyStatus: document.getElementById("ai-bedrock-key-status"),
  aiBedrockKeysWrap: document.getElementById("ai-bedrock-keys-wrap"),
  aiAwsAccessKey: document.getElementById("ai-aws-access-key"),
  aiAwsSecretKey: document.getElementById("ai-aws-secret-key"),
  aiAwsSessionToken: document.getElementById("ai-aws-session-token"),
  aiBedrockKeysClearBtn: document.getElementById("ai-bedrock-keys-clear-btn"),
  aiBedrockKeysStatus: document.getElementById("ai-bedrock-keys-status"),
  aiBedrockProfileWrap: document.getElementById("ai-bedrock-profile-wrap"),
  aiAwsProfile: document.getElementById("ai-aws-profile"),
  aiLocalFields: document.getElementById("ai-local-fields"),
  aiLocalStatus: document.getElementById("ai-local-status"),
  aiBinaryPath: document.getElementById("ai-binary-path"),
  aiLocalHttpFields: document.getElementById("ai-local-http-fields"),
  aiLocalHttpStatus: document.getElementById("ai-local-http-status"),
  aiLocalHttpBaseUrl: document.getElementById("ai-local-http-base-url"),
  aiLocalHttpModel: document.getElementById("ai-local-http-model"),
  aiLocalHttpApiKey: document.getElementById("ai-local-http-api-key"),
  aiLocalHttpClearBtn: document.getElementById("ai-local-http-clear-btn"),
  aiLocalHttpSecretStatus: document.getElementById("ai-local-http-secret-status"),
  aiStorageBackend: document.getElementById("ai-storage-backend"),
  aiTestBtn: document.getElementById("ai-test-btn"),
  aiSaveBtn: document.getElementById("ai-save-btn"),
  aiTestStatus: document.getElementById("ai-test-status"),
  askAiBtn: document.getElementById("ask-ai-btn"),
  chatBackdrop: document.getElementById("chat-backdrop"),
  aiChatDrawer: document.getElementById("ai-chat-drawer"),
  chatSubtitle: document.getElementById("chat-subtitle"),
  chatClearBtn: document.getElementById("chat-clear-btn"),
  chatCloseBtn: document.getElementById("chat-close-btn"),
  chatThread: document.getElementById("chat-thread"),
  chatStarters: document.getElementById("chat-starters"),
  chatMessages: document.getElementById("chat-messages"),
  chatForm: document.getElementById("chat-form"),
  chatInput: document.getElementById("chat-input"),
  chatSendBtn: document.getElementById("chat-send-btn"),
};

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function caretSvg() {
  return `<svg class="disclosure-caret" viewBox="0 0 16 16" aria-hidden="true"><path d="M6 3.5L10.5 8L6 12.5" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}

let toastTimer = null;
function showToast(message) {
  els.toast.textContent = message;
  els.toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    els.toast.hidden = true;
  }, 3200);
}

function initTheme() {
  const saved = localStorage.getItem("qaudit-theme") || "system";
  applyTheme(saved);
  document.querySelectorAll('input[name="theme"]').forEach((radio) => {
    radio.checked = radio.value === saved;
    radio.addEventListener("change", () => {
      if (radio.checked) {
        applyTheme(radio.value);
        localStorage.setItem("qaudit-theme", radio.value);
      }
    });
  });
}

function applyTheme(mode) {
  if (mode === "light" || mode === "dark") {
    document.documentElement.dataset.theme = mode;
  } else {
    delete document.documentElement.dataset.theme;
  }
}

async function fetchHealth() {
  try {
    const res = await fetch("/healthz");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const fips = data.fips_enforced ? "FIPS 140-3 enforced" : "Standard crypto";
    els.engineMeta.textContent = `${data.version || "dev"} / ${fips}`;
  } catch {
    els.engineMeta.textContent = "API unreachable";
  }
}

async function fetchHistory() {
  try {
    const res = await fetch("/api/v1/scans");
    if (!res.ok) return;
    const data = await res.json();
    const scans = Array.isArray(data.scans) ? data.scans : [];
    scans.sort((a, b) => new Date(b.started_at || 0) - new Date(a.started_at || 0));
    state.history = scans;
    els.historyCount.textContent = String(scans.length);
    renderHistoryList();
    renderRecentAudits();
  } catch {
    // Keep existing list on transient error.
  }
}

async function fetchQueue() {
  try {
    const res = await fetch("/api/v1/queue");
    if (!res.ok) return;
    const data = await res.json();
    state.jobs = Array.isArray(data.jobs) ? data.jobs : [];
    renderQueueList();
  } catch {
    // SSE will recover when available.
  }
}

function connectQueueEvents() {
  if (typeof EventSource === "undefined") {
    setInterval(fetchQueue, 2500);
    return;
  }
  let hadConnection = false;
  const es = new EventSource("/api/v1/queue/events");
  es.onopen = () => {
    fetchHealth();
    if (hadConnection) {
      fetchQueue();
      fetchHistory();
    }
    hadConnection = true;
  };
  es.onerror = () => {
    els.engineMeta.textContent = "Reconnecting to local API";
  };
  es.addEventListener("queue_snapshot", (ev) => {
    try {
      const data = JSON.parse(ev.data);
      state.jobs = Array.isArray(data.jobs) ? data.jobs : [];
      renderQueueList();
    } catch {
      // ignore malformed frame
    }
  });
  es.addEventListener("job_updated", (ev) => {
    try {
      const job = JSON.parse(ev.data);
      upsertJob(job);
      if (job.status === "completed") {
        fetchHistory();
        if (state.pendingAutoSelectJobId === job.id || !state.activeScanId) {
          state.pendingAutoSelectJobId = null;
          loadScan(job.scan_id, job.scan_ids || []);
        }
      }
    } catch {
      // ignore malformed frame
    }
  });
}

function upsertJob(job) {
  const idx = state.jobs.findIndex((j) => j.id === job.id);
  if (idx >= 0) {
    state.jobs[idx] = job;
  } else {
    state.jobs.unshift(job);
  }
  renderQueueList();
}

function hasInlinePort(raw) {
  const trimmed = raw.trim();
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    return closeIdx > 0 && trimmed.slice(closeIdx + 1).startsWith(":");
  }
  const firstColon = trimmed.indexOf(":");
  return firstColon > 0 && firstColon === trimmed.lastIndexOf(":");
}

function validateTargetClient(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return "Enter a single domain name or IP address.";
  if (/[\s,;]/.test(trimmed)) return "Enter one target at a time (no spaces or commas).";
  if (trimmed.includes("://")) return "Enter a bare domain or IP without http:// or https://.";
  if (trimmed.includes("/")) return "CIDR ranges and URL paths are not supported yet.";
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx <= 1) return "Enter a valid bracketed IPv6 address such as [::1].";
    const rest = trimmed.slice(closeIdx + 1);
    if (rest !== "") {
      if (!rest.startsWith(":")) return "Invalid IPv6 target format.";
      const portNum = Number(rest.slice(1));
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return "Inline port must be between 1 and 65535.";
      }
    }
  } else if (hasInlinePort(trimmed)) {
    const portNum = Number(trimmed.slice(trimmed.lastIndexOf(":") + 1));
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return "Inline port must be between 1 and 65535.";
    }
  }
  return "";
}

function selectedPolicies() {
  if (!els.policySelect || els.policySelect.value !== "auto") {
    return null;
  }
  const jur = els.jurisdictionSelect ? els.jurisdictionSelect.value.trim() : "";
  return jur ? ["auto", jur] : ["auto"];
}

function updatePolicyControls() {
  if (!els.policySelect || !els.jurisdictionWrap) return;
  els.jurisdictionWrap.hidden = els.policySelect.value !== "auto";
}

function updateDiscoverControls() {
  if (!els.discoverToggle) return;
  const on = els.discoverToggle.checked;
  if (els.portInput) {
    els.portInput.disabled = on;
  }
  if (on && els.policySelect && els.policySelect.value !== "auto") {
    els.policySelect.value = "auto";
    updatePolicyControls();
  }
}

async function handleDiscoverPreview() {
  const rawTarget = els.targetInput.value.trim();
  const clientErr = validateTargetClient(rawTarget);
  if (clientErr) {
    showFormError(clientErr);
    return;
  }
  showFormError("");
  if (els.discoverPreviewBtn) els.discoverPreviewBtn.disabled = true;
  if (els.discoverPreview) {
    els.discoverPreview.hidden = false;
    els.discoverPreview.innerHTML = `<p class="discover-status">Probing curated ports…</p>`;
  }

  try {
    const res = await fetch("/api/v1/discover", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: rawTarget }),
    });
    const data = await res.json();
    if (!res.ok) {
      if (els.discoverPreview) {
        els.discoverPreview.innerHTML = `<p class="discover-status error">${esc(data.error || `Discovery failed (HTTP ${res.status})`)}</p>`;
      }
      return;
    }

    const services = Array.isArray(data.services) ? data.services : [];
    if (services.length === 0) {
      els.discoverPreview.innerHTML = `<p class="discover-status">No curated services responded on ${esc(data.target || rawTarget)}.</p>`;
      return;
    }

    if (els.discoverToggle && !els.discoverToggle.checked) {
      els.discoverToggle.checked = true;
      updateDiscoverControls();
    }

    const items = services
      .map((item) => {
        const svc = item.service || {};
        const tgt = item.target || {};
        const role = svc.role || "unknown";
        const product = svc.product ? ` · ${svc.product}` : "";
        const policies = (item.recommended_policies || []).join(", ");
        return `<li class="discover-item">
          <div class="discover-item-main">
            <span class="service-badge">${esc(role)}${esc(product)}</span>
            <span class="discover-endpoint mono">${esc((tgt.transport || "tls").toUpperCase())}:${esc(tgt.port || 443)}</span>
          </div>
          ${policies ? `<span class="discover-policies mono">${esc(policies)}</span>` : ""}
        </li>`;
      })
      .join("");
    els.discoverPreview.innerHTML = `
      <ul class="discover-list">${items}</ul>
      ${data.wireguard_note ? `<p class="discover-note">${esc(data.wireguard_note)}</p>` : ""}
    `;
  } catch (err) {
    if (els.discoverPreview) {
      els.discoverPreview.innerHTML = `<p class="discover-status error">${esc(`Discovery failed: ${err.message}`)}</p>`;
    }
  } finally {
    if (els.discoverPreviewBtn) els.discoverPreviewBtn.disabled = false;
  }
}

async function handleFormSubmit(ev) {
  ev.preventDefault();
  const rawTarget = els.targetInput.value.trim();
  const portVal = parseInt(els.portInput.value, 10) || 443;
  const discoverOn = Boolean(els.discoverToggle && els.discoverToggle.checked);

  const clientErr = validateTargetClient(rawTarget);
  if (clientErr) {
    showFormError(clientErr);
    return;
  }
  const useInlinePort = hasInlinePort(rawTarget);
  if (!discoverOn && !useInlinePort && (portVal < 1 || portVal > 65535)) {
    showFormError("Port must be between 1 and 65535.");
    return;
  }
  showFormError("");

  const payload = {
    target: rawTarget,
    port: discoverOn || useInlinePort ? 0 : portVal,
  };
  if (discoverOn) {
    payload.discover = true;
  }
  const policies = selectedPolicies();
  if (policies && policies.length > 0) {
    payload.policies = policies;
  }

  els.enqueueBtn.disabled = true;
  try {
    const res = await fetch("/api/v1/queue", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      showFormError(data.error || `Failed to queue scan (HTTP ${res.status}).`);
      return;
    }
    state.pendingAutoSelectJobId = data.id;
    upsertJob(data);
    els.targetInput.value = "";
    if (els.discoverPreview) {
      els.discoverPreview.hidden = true;
      els.discoverPreview.innerHTML = "";
    }
    switchRailView("queue");
    showToast(discoverOn ? `Queued auto-discover for ${data.target}` : `Queued ${data.target}:${data.port}`);
  } catch (err) {
    showFormError(`Request failed: ${err.message}`);
  } finally {
    els.enqueueBtn.disabled = false;
  }
}

function showFormError(msg) {
  if (!msg) {
    els.targetError.hidden = true;
    els.targetError.textContent = "";
    els.targetInput.removeAttribute("aria-invalid");
  } else {
    els.targetError.hidden = false;
    els.targetError.textContent = msg;
    els.targetInput.setAttribute("aria-invalid", "true");
  }
}

async function cancelJob(jobId, ev) {
  ev.stopPropagation();
  try {
    const res = await fetch(`/api/v1/queue/${encodeURIComponent(jobId)}`, { method: "DELETE" });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Unable to cancel job");
      return;
    }
    upsertJob(data);
    showToast("Queued scan cancelled");
  } catch {
    showToast("Failed to cancel scan");
  }
}

function switchRailView(view) {
  state.railView = view;
  document.querySelectorAll('input[name="rail-view"]').forEach((r) => {
    r.checked = r.value === view;
  });
  els.queueList.hidden = view !== "queue";
  els.historyList.hidden = view !== "history";
  els.historySearchWrap.hidden = view !== "history";
}

function severityClass(sev) {
  const s = String(sev || "").toUpperCase();
  if (s === "CRITICAL") return "sev-critical";
  if (s === "HIGH") return "sev-high";
  if (s === "MEDIUM") return "sev-medium";
  if (s === "LOW" || s === "INFO") return "sev-low";
  return "sev-pass";
}

function formatRelTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function bindInteractiveRow(el, onActivate) {
  el.addEventListener("click", (ev) => {
    if (ev.target.closest("button")) return;
    onActivate();
  });
  el.addEventListener("keydown", (ev) => {
    if (ev.target.closest("button")) return;
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      onActivate();
    }
  });
}

function renderRecentAudits() {
  if (!els.recentAudits || !els.recentAuditsList) return;
  const recent = state.history.slice(0, 6);
  if (recent.length === 0) {
    els.recentAudits.hidden = true;
    els.recentAuditsList.innerHTML = "";
    return;
  }
  els.recentAudits.hidden = false;
  els.recentAuditsList.innerHTML = recent
    .map((scan) => {
      const host = scan.target?.fqdn || scan.target?.ip || "unknown";
      const port = scan.target?.port || 443;
      const findings = scan.summary?.total_findings || 0;
      const sev = scan.summary?.max_severity || "INFO";
      const cls = findings > 0 ? severityClass(sev) : "sev-pass";
      const label = findings > 0 ? `${sev} (${findings})` : "Pass";
      const timeText = formatRelTime(scan.completed_at || scan.started_at);
      return `<li class="recent-audit-row" data-recent-scan-id="${esc(scan.scan_id)}" tabindex="0" role="button" aria-label="Open audit for ${esc(host)}:${esc(port)}">
        <div class="recent-audit-main">
          <span class="recent-audit-target mono">${esc(host)}:${esc(port)}</span>
          <span class="recent-audit-meta">${esc(timeText)}</span>
        </div>
        <span class="status-pill ${cls}">${esc(label)}</span>
      </li>`;
    })
    .join("");

  els.recentAuditsList.querySelectorAll("[data-recent-scan-id]").forEach((li) => {
    bindInteractiveRow(li, () => loadScan(li.dataset.recentScanId, []));
  });
}

function formatDurationNs(ns) {
  if (!Number.isFinite(ns) || ns <= 0) return "0s";
  const totalSec = Math.round(ns / 1e9);
  if (totalSec < 60) return `${totalSec}s`;
  if (totalSec >= 86400 && totalSec % 86400 === 0 && totalSec / 86400 > 3) {
    return `${totalSec / 86400}d`;
  }
  if (totalSec >= 3600 && totalSec % 3600 === 0) {
    return `${totalSec / 3600}h`;
  }
  if (totalSec >= 60 && totalSec % 60 === 0 && totalSec < 3600) {
    return `${totalSec / 60}m`;
  }
  if (totalSec >= 3600) {
    const h = Math.floor(totalSec / 3600);
    const m = Math.floor((totalSec % 3600) / 60);
    return m > 0 ? `${h}h ${m}m` : `${h}h`;
  }
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return s > 0 ? `${m}m ${s}s` : `${m}m`;
}

function formatEvidenceTier(tier) {
  const map = {
    1: "Tier 1 (Wire confirmed)",
    2: "Tier 2A (Distro vulnerable)",
    3: "Tier 2B (Backport patched)",
    4: "Tier 2C (Env mismatch)",
    5: "Tier 2D (Feature gated)",
    6: "Tier 3 (Upstream inferred)",
  };
  return map[tier] || (tier ? `Tier ${tier}` : "");
}

function renderQueueList() {
  const activeCount = state.jobs.filter((j) => j.status === "queued" || j.status === "running").length;
  els.queueCount.textContent = String(activeCount > 0 ? activeCount : state.jobs.length);

  if (state.jobs.length === 0) {
    els.queueList.innerHTML = `<li class="job-empty">No scans queued yet. Enter a domain or IP above to start.</li>`;
    return;
  }

  els.queueList.innerHTML = state.jobs
    .map((job) => {
      const selected = job.scan_id && job.scan_id === state.activeScanId;
      let statusBadge = "";
      let subRight = formatRelTime(job.created_at);

      if (job.status === "queued") {
        statusBadge = `<span class="status-pill sev-low">Queued #${esc(job.position || 1)}</span>`;
        subRight = `<button type="button" class="job-cancel" data-cancel-id="${esc(job.id)}">Cancel</button>`;
      } else if (job.status === "running") {
        statusBadge = `<span class="status-pill sev-medium">Scanning</span>`;
      } else if (job.status === "completed") {
        const sev = job.summary?.max_severity || "INFO";
        const label = job.summary?.total_findings > 0 ? `${sev} (${job.summary.total_findings})` : "Pass";
        const cls = job.summary?.total_findings > 0 ? severityClass(sev) : "sev-pass";
        statusBadge = `<span class="status-pill ${cls}">${esc(label)}</span>`;
        subRight = `${job.summary?.duration_ms ?? 0} ms`;
      } else if (job.status === "failed") {
        statusBadge = `<span class="status-pill sev-critical">Failed</span>`;
      } else if (job.status === "cancelled") {
        statusBadge = `<span class="status-pill sev-low">Cancelled</span>`;
      }

      const progress = job.status === "running" ? `<progress class="job-progress" aria-label="Scanning in progress"></progress>` : "";
      const errLine = job.error ? `<div class="field-error">${esc(job.error)}</div>` : "";
      const clickable = job.status === "completed" && job.scan_id
        ? `data-scan-id="${esc(job.scan_id)}" data-job-id="${esc(job.id)}" tabindex="0" role="button" aria-label="Open report for ${esc(job.target)}:${esc(job.port)}"`
        : "";

      return `<li class="job-item" ${clickable} aria-current="${selected ? "true" : "false"}">
        <div class="job-top">
          <span class="job-target mono">${esc(job.target)}:${esc(job.port)}</span>
          ${statusBadge}
        </div>
        <div class="job-sub">
          <span>${esc(job.status === "completed" && job.summary?.target_count > 1 ? `${job.summary.target_count} endpoints` : job.id)}</span>
          <span>${subRight}</span>
        </div>
        ${progress}
        ${errLine}
      </li>`;
    })
    .join("");

  els.queueList.querySelectorAll("[data-cancel-id]").forEach((btn) => {
    btn.addEventListener("click", (ev) => cancelJob(btn.dataset.cancelId, ev));
  });
  els.queueList.querySelectorAll("[data-scan-id]").forEach((li) => {
    bindInteractiveRow(li, () => {
      const job = state.jobs.find((j) => j.id === li.dataset.jobId);
      loadScan(li.dataset.scanId, job?.scan_ids || []);
    });
  });
}

function renderHistoryList() {
  const q = (els.historyFilter.value || "").trim().toLowerCase();
  const filtered = state.history.filter((s) => {
    if (!q) return true;
    const hay = `${s.target?.fqdn || ""} ${s.target?.ip || ""} ${s.scan_id || ""}`.toLowerCase();
    return hay.includes(q);
  });

  if (filtered.length === 0) {
    els.historyList.innerHTML = `<li class="job-empty">${q ? "No matching scans in history." : "No saved scans yet."}</li>`;
    return;
  }

  els.historyList.innerHTML = filtered
    .map((scan) => {
      const host = scan.target?.fqdn || scan.target?.ip || "unknown";
      const port = scan.target?.port || 443;
      const findings = scan.summary?.total_findings || 0;
      const sev = scan.summary?.max_severity || "INFO";
      const cls = findings > 0 ? severityClass(sev) : "sev-pass";
      const label = findings > 0 ? `${sev} (${findings})` : "Pass";
      const selected = scan.scan_id === state.activeScanId;

      return `<li class="job-item" data-history-scan-id="${esc(scan.scan_id)}" tabindex="0" role="button" aria-label="Open saved report for ${esc(host)}:${esc(port)}" aria-current="${selected ? "true" : "false"}">
        <div class="job-top">
          <span class="job-target mono">${esc(host)}:${esc(port)}</span>
          <span class="status-pill ${cls}">${esc(label)}</span>
        </div>
        <div class="job-sub">
          <span class="mono">${esc(scan.target?.ip || "")}</span>
          <span>${esc(formatRelTime(scan.completed_at || scan.started_at))}</span>
        </div>
      </li>`;
    })
    .join("");

  els.historyList.querySelectorAll("[data-history-scan-id]").forEach((li) => {
    bindInteractiveRow(li, () => loadScan(li.dataset.historyScanId, []));
  });
}

function getScanIdFromHash() {
  const m = /^#scan=(.+)$/.exec(window.location.hash || "");
  return m ? decodeURIComponent(m[1]) : "";
}

function syncHash(scanId) {
  const next = scanId ? `#scan=${encodeURIComponent(scanId)}` : "";
  if (window.location.hash !== next) {
    history.replaceState(null, "", next || window.location.pathname + window.location.search);
  }
}

async function loadScan(scanId, siblingScanIds = []) {
  if (!scanId) return;
  try {
    const res = await fetch(`/api/v1/scans/${encodeURIComponent(scanId)}`);
    if (!res.ok) {
      showToast("Failed to load scan report");
      return;
    }
    const scan = await res.json();
    state.activeScanId = scan.scan_id;
    state.activeScan = scan;
    syncHash(scan.scan_id);
    if (siblingScanIds.length > 0) {
      state.activeJobScanIds = siblingScanIds;
    } else if (!state.activeJobScanIds.includes(scanId)) {
      state.activeJobScanIds = [scanId];
    }
    state.findingSeverity = "ALL";
    state.findingPolicy = "ALL";
    state.reportQuery = "";
    state.allExpanded = false;
    els.reportSearch.value = "";
    els.toggleFoldBtn.textContent = "Expand all";

    if (state.chatAbortController) {
      state.chatAbortController.abort();
      state.chatAbortController = null;
      setChatStreaming(false);
    }

    renderQueueList();
    renderHistoryList();
    renderReport();
    renderChatSubtitle();
    renderChatThread();
  } catch {
    showToast("Error loading scan report");
  }
}

function getPqcStatus(tx) {
  if (!tx) return { label: "Not observed", cls: "sev-low", detail: "No handshake transcript" };
  if (tx.tls) {
    if (tx.tls.pqc_supported_groups?.length) {
      return {
        label: "ML-KEM ready",
        cls: "sev-pass",
        detail: tx.tls.pqc_supported_groups.join(", "),
      };
    }
    if (tx.tls.middlebox_pqc_clienthello_drop) {
      return {
        label: "Middlebox drop",
        cls: "sev-high",
        detail: "PQC ClientHello dropped in transit",
      };
    }
    if (tx.tls.obsolete_draft_kyber_only) {
      return {
        label: "Draft Kyber only",
        cls: "sev-medium",
        detail: "Upgrade to NIST ML-KEM",
      };
    }
    return {
      label: "Classical only",
      cls: "sev-medium",
      detail: tx.tls.negotiated_group || "No PQC key share",
    };
  }
  if (tx.ssh) {
    if (tx.ssh.pqc_kex?.length) {
      return { label: "PQC KEX ready", cls: "sev-pass", detail: tx.ssh.pqc_kex.join(", ") };
    }
    return { label: "Classical SSH", cls: "sev-medium", detail: "No ML-KEM KEX observed" };
  }
  if (tx.quic) {
    if (tx.quic.pqc_supported_groups?.length) {
      return { label: "ML-KEM ready", cls: "sev-pass", detail: tx.quic.pqc_supported_groups.join(", ") };
    }
    return { label: "Classical QUIC", cls: "sev-medium", detail: tx.quic.negotiated_group || "No PQC group" };
  }
  return { label: "Not observed", cls: "sev-low", detail: "No PQC key exchange" };
}

function renderReport() {
  const scan = state.activeScan;
  if (!scan) {
    els.emptyState.hidden = false;
    els.reportView.hidden = true;
    renderRecentAudits();
    return;
  }

  els.emptyState.hidden = true;
  els.reportView.hidden = false;

  const targetHost = scan.target?.fqdn || scan.target?.ip || "Unknown target";
  const targetPort = scan.target?.port || 443;
  els.reportTarget.textContent = `${targetHost}:${targetPort}`;

  const metaParts = [];
  if (scan.target?.fqdn && scan.target?.ip) metaParts.push(`IP ${scan.target.ip}`);
  if (scan.target?.transport) metaParts.push(scan.target.transport.toUpperCase());
  if (scan.summary?.duration_ms != null) metaParts.push(`${scan.summary.duration_ms} ms`);
  if (scan.completed_at) metaParts.push(new Date(scan.completed_at).toLocaleString());
  metaParts.push(`ID ${scan.scan_id}`);
  els.reportMeta.textContent = metaParts.join(" · ");

  if (els.reportBadges) {
    const badgeParts = [];
    if (scan.service && scan.service.role) {
      const svcLabel = scan.service.product
        ? `${scan.service.role} · ${scan.service.product}`
        : scan.service.role;
      badgeParts.push(`<span class="service-badge" title="Detected service role">${esc(svcLabel)}</span>`);
    }
    const evalPolicies = Array.isArray(scan.evaluated_policies) ? scan.evaluated_policies : [];
    for (const pol of evalPolicies) {
      badgeParts.push(renderPolicyLinkHtml(pol, "policy-chip mono"));
    }
    if (badgeParts.length > 0) {
      els.reportBadges.innerHTML = badgeParts.join("");
      els.reportBadges.hidden = false;
    } else {
      els.reportBadges.innerHTML = "";
      els.reportBadges.hidden = true;
    }
  }

  // Multi-endpoint switcher if domain resolved to multiple IPs
  if (state.activeJobScanIds.length > 1) {
    els.endpointSwitcherWrap.hidden = false;
    els.endpointSelect.innerHTML = state.activeJobScanIds
      .map((id, idx) => {
        const saved = state.history.find((h) => h.scan_id === id);
        const label = saved?.target?.ip ? `${saved.target.ip} (${id})` : `Endpoint ${idx + 1} (${id})`;
        return `<option value="${esc(id)}" ${id === scan.scan_id ? "selected" : ""}>${esc(label)}</option>`;
      })
      .join("");
  } else {
    els.endpointSwitcherWrap.hidden = true;
  }

  renderPrintHeader(scan);
  renderSummaryStrip(scan);
  renderKeyFacts(scan);
  renderSections(scan);
  renderPrintFooter(scan);
}

function renderPrintHeader(scan) {
  if (!els.printReportHeader) return;
  const targetHost = scan.target?.fqdn || scan.target?.ip || "Unknown target";
  const targetPort = scan.target?.port || 443;
  const transport = (scan.target?.transport || "tls").toUpperCase();
  const utcDate = scan.completed_at
    ? new Date(scan.completed_at).toISOString().replace("T", " ").slice(0, 19) + " UTC"
    : new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
  const svcDesc = scan.service?.role
    ? scan.service.product
      ? `${scan.service.role} (${scan.service.product})`
      : scan.service.role
    : "Unspecified";
  const policies = Array.isArray(scan.evaluated_policies) && scan.evaluated_policies.length > 0
    ? scan.evaluated_policies.join(", ")
    : "Standard baseline";

  els.printReportHeader.innerHTML = `
    <div class="print-masthead">
      <div class="print-brand">
        <svg class="print-brand-mark" viewBox="0 0 64 64" width="36" height="36" aria-hidden="true">
          <path d="M32 8L53 20V44L32 56L11 44V20Z" fill="none" stroke="currentColor" stroke-width="3.5" stroke-linejoin="round" />
          <circle cx="32" cy="32" r="13.5" fill="none" stroke="currentColor" stroke-width="3.5" />
          <path d="M37.5 37.5L48.5 48.5" fill="none" stroke="currentColor" stroke-width="3.8" stroke-linecap="round" />
          <path d="M32 25L39 32L32 39L25 32Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" opacity="0.75" />
          <circle cx="32" cy="25" r="2.3" fill="currentColor" />
          <circle cx="39" cy="32" r="2.3" fill="currentColor" />
          <circle cx="32" cy="39" r="2.3" fill="currentColor" />
          <circle cx="25" cy="32" r="2.3" fill="currentColor" />
        </svg>
        <div class="print-brand-text">
          <span class="print-brand-wordmark">QAudit</span>
          <span class="print-report-type">Cryptographic Assurance Audit Report</span>
        </div>
      </div>
      <div class="print-classification">NON-AUTHENTICATING WIRE ASSURANCE</div>
    </div>
    <dl class="print-meta-grid">
      <div><dt>Target</dt><dd class="mono">${esc(`${targetHost}:${targetPort} (${transport})`)}</dd></div>
      <div><dt>Scan ID</dt><dd class="mono">${esc(scan.scan_id || "-")}</dd></div>
      <div><dt>Completed</dt><dd>${esc(utcDate)}</dd></div>
      <div><dt>Detected Service</dt><dd>${esc(svcDesc)}</dd></div>
      <div><dt>Evaluated Profiles</dt><dd class="mono">${esc(policies)}</dd></div>
      ${scan.target?.fqdn && scan.target?.ip ? `<div><dt>Resolved IP</dt><dd class="mono">${esc(scan.target.ip)}</dd></div>` : ""}
    </dl>
  `;
}

function getNegotiatedProtocolSummary(tx) {
  if (!tx) return { primary: "Not observed", detail: "-" };
  if (tx.tls) {
    const t = tx.tls;
    const primary = `${t.negotiated_version || "TLS"} / ${t.negotiated_cipher || "-"}`;
    const parts = [];
    if (t.negotiated_group) parts.push(`Group: ${t.negotiated_group}`);
    if (t.alpn) parts.push(`ALPN: ${t.alpn}`);
    return { primary, detail: parts.join(" | ") || "Standard handshake" };
  }
  if (tx.quic) {
    const q = tx.quic;
    return {
      primary: `QUIC ${q.version || ""} / ${q.negotiated_cipher || "-"}`,
      detail: q.negotiated_group ? `Group: ${q.negotiated_group}` : "QUIC handshake",
    };
  }
  if (tx.dtls) {
    const d = tx.dtls;
    return {
      primary: `${d.negotiated_version || "DTLS"} / ${d.negotiated_cipher || "-"}`,
      detail: d.cookie_exchange ? "Cookie exchange observed" : "DTLS handshake",
    };
  }
  if (tx.ssh) {
    const s = tx.ssh;
    return {
      primary: "SSH",
      detail: s.banner || "SSH banner observed",
    };
  }
  if (tx.ikev2) {
    return {
      primary: "IKEv2",
      detail: tx.ikev2.selected_proposal || "IKEv2 proposal",
    };
  }
  return { primary: "Not observed", detail: "-" };
}

function getLeafCertSummary(tx) {
  const certs = tx?.tls?.certificates || tx?.quic?.certificates || tx?.dtls?.certificates || [];
  if (!certs.length) return { primary: "No certificate", detail: "-" };
  const leaf = certs[0];
  const days = typeof leaf.validity_days === "number" ? `${leaf.validity_days.toFixed(1)}d` : "-";
  const exp = leaf.not_after ? new Date(leaf.not_after).toISOString().slice(0, 10) : "-";
  const keyDesc = [
    leaf.key_algorithm || "",
    leaf.key_bits ? `${leaf.key_bits}-bit` : "",
    leaf.curve || "",
  ]
    .filter(Boolean)
    .join(" ");
  return {
    primary: leaf.issuer || leaf.subject || "Leaf X.509",
    detail: `Validity ${days} (exp ${exp})${keyDesc ? ` | ${keyDesc}` : ""}`,
  };
}

function renderKeyFacts(scan) {
  if (!els.keyFacts) return;
  const findings = scan.findings || [];
  const vulns = scan.vulnerabilities || [];
  const activeKEV = vulns.filter((v) => v.kev && !v.suppressed).length;
  const maxCVSS = vulns.reduce((m, v) => Math.max(m, v.cvss_v4 || 0, v.cvss_v3 || 0), 0);

  const bySev = scan.summary?.by_severity || {};
  const sevParts = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map(
    (k) => `${k[0]}:${bySev[k] || 0}`
  );
  const maxSev = findings.length > 0 ? scan.summary?.max_severity || "INFO" : "PASS";

  const pqc = getPqcStatus(scan.transcript);
  const pr = scan.summary?.pqc_readiness;
  const downgradeSurf = Array.isArray(pr?.downgrade_surface) && pr.downgrade_surface.length > 0
    ? ` | Downgrade: ${pr.downgrade_surface.join(", ")}`
    : "";
  const pqcDetail = `${pqc.detail}${downgradeSurf}`;

  const hndlValue = pr
    ? `${pr.hndl_priority || "-"} (${pr.hndl_score ?? "-"}/100)`
    : "Not scored";
  const agilityDetail = pr
    ? `Agility: ${pr.crypto_agility_tier || "-"} (${pr.crypto_agility_score ?? "-"}/100)`
    : "No PQC readiness summary";

  const proto = getNegotiatedProtocolSummary(scan.transcript);
  const leaf = getLeafCertSummary(scan.transcript);

  const net = scan.network || {};
  const hasRoca = findings.some((f) => String(f.rule_id || "").toLowerCase().includes("roca"));
  const hasSslbl = findings.some((f) => String(f.rule_id || "").toLowerCase().includes("sslbl"));
  const intelParts = [];
  if (net.domain_age_days > 0 || net.domain_newly_registered) {
    intelParts.push(`RDAP ${net.domain_age_days || 0}d${net.domain_newly_registered ? " (newly reg <30d)" : ""}`);
  }
  if (net.rpki_state) {
    intelParts.push(`RPKI ${net.rpki_state}`);
  }
  if (hasRoca) intelParts.push("ROCA flagged");
  if (hasSslbl) intelParts.push("SSLBL flagged");
  const intelPrimary = intelParts.length > 0 ? intelParts[0] : "No threat flags";
  const intelDetail = intelParts.length > 1 ? intelParts.slice(1).join(" | ") : "RDAP / RPKI / ROCA / SSLBL checked";

  const svcPrimary = scan.service?.role
    ? scan.service.product
      ? `${scan.service.role} (${scan.service.product})`
      : scan.service.role
    : "General endpoint";
  const evalPolicies = Array.isArray(scan.evaluated_policies) ? scan.evaluated_policies : [];
  const policyHtml = evalPolicies.length > 0
    ? evalPolicies.map((p) => renderPolicyLinkHtml(p, "kf-policy-link mono")).join(" ")
    : "Default baseline";

  els.keyFacts.innerHTML = `
    <div class="key-facts-head">
      <h2 class="key-facts-title">Key Facts Executive Summary</h2>
    </div>
    <div class="key-facts-grid">
      <div class="key-facts-card">
        <span class="kf-label">Overall Verdict &amp; Findings</span>
        <span class="kf-value">${esc(maxSev)} (${findings.length})</span>
        <span class="kf-detail mono">${esc(sevParts.join("  "))}</span>
      </div>
      <div class="key-facts-card">
        <span class="kf-label">PQC Key Exchange Posture</span>
        <span class="kf-value">${esc(pqc.label)}</span>
        <span class="kf-detail">${esc(pqcDetail)}</span>
      </div>
      <div class="key-facts-card">
        <span class="kf-label">HNDL / Mosca &amp; Agility</span>
        <span class="kf-value">${esc(hndlValue)}</span>
        <span class="kf-detail">${esc(agilityDetail)}</span>
      </div>
      <div class="key-facts-card">
        <span class="kf-label">Negotiated Protocol &amp; Cipher</span>
        <span class="kf-value mono">${esc(proto.primary)}</span>
        <span class="kf-detail">${esc(proto.detail)}</span>
      </div>
      <div class="key-facts-card">
        <span class="kf-label">Leaf Certificate &amp; Validity</span>
        <span class="kf-value">${esc(leaf.primary)}</span>
        <span class="kf-detail">${esc(leaf.detail)}</span>
      </div>
      <div class="key-facts-card">
        <span class="kf-label">Correlated CVEs &amp; CISA KEV</span>
        <span class="kf-value">${vulns.length} CVE(s) / ${activeKEV} KEV</span>
        <span class="kf-detail">${maxCVSS > 0 ? `Max CVSS ${maxCVSS.toFixed(1)}` : "No active CVSS scored"}</span>
      </div>
      <div class="key-facts-card">
        <span class="kf-label">Domain Age &amp; Threat Intel</span>
        <span class="kf-value">${esc(intelPrimary)}</span>
        <span class="kf-detail">${esc(intelDetail)}</span>
      </div>
      <div class="key-facts-card">
        <span class="kf-label">Service &amp; Compliance Scope</span>
        <span class="kf-value">${esc(svcPrimary)}</span>
        <span class="kf-detail kf-policies">${policyHtml}</span>
      </div>
    </div>
  `;
}

function renderPrintFooter(scan) {
  if (!els.printReportFooter) return;
  const targetHost = scan.target?.fqdn || scan.target?.ip || "Unknown target";
  const targetPort = scan.target?.port || 443;
  const utcDate = scan.completed_at
    ? new Date(scan.completed_at).toISOString().slice(0, 10)
    : new Date().toISOString().slice(0, 10);
  els.printReportFooter.innerHTML = `
    <span class="mono">${esc(`${targetHost}:${targetPort}`)} | Scan ${esc(scan.scan_id || "-")} | ${esc(utcDate)} UTC</span>
    <span>Generated by QAudit (non-authenticating wire-level cryptographic assurance probe)</span>
  `;
}

function renderSummaryStrip(scan) {
  const findings = scan.findings || [];
  const vulns = scan.vulnerabilities || [];
  const activeKEV = vulns.filter((v) => v.kev && !v.suppressed).length;
  const maxSev = findings.length > 0 ? scan.summary?.max_severity || "INFO" : "PASS";
  const verdictCls = findings.length > 0 ? severityClass(maxSev) : "sev-pass";
  const verdictLabel = findings.length > 0 ? maxSev : "Pass";
  const pqc = getPqcStatus(scan.transcript);

  const sevCounts = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .map((k) => {
      const n = scan.summary?.by_severity?.[k] || 0;
      return n > 0 ? `${n} ${k.toLowerCase()}` : null;
    })
    .filter(Boolean)
    .join(", ");

  els.summaryStrip.innerHTML = `
    <div class="summary-cell">
      <span class="summary-label">Posture verdict</span>
      <span class="summary-value"><span class="status-pill ${verdictCls}">${esc(verdictLabel)}</span></span>
      <span class="summary-detail">${esc(scan.target?.transport?.toUpperCase() || "TLS")} endpoint</span>
    </div>
    <div class="summary-cell">
      <span class="summary-label">Post-quantum readiness</span>
      <span class="summary-value"><span class="status-pill ${pqc.cls}">${esc(pqc.label)}</span></span>
      <span class="summary-detail mono">${esc(pqc.detail)}</span>
    </div>
    <div class="summary-cell">
      <span class="summary-label">Policy findings</span>
      <span class="summary-value">${findings.length}</span>
      <span class="summary-detail">${esc(sevCounts || "No policy violations")}</span>
    </div>
    <div class="summary-cell">
      <span class="summary-label">Correlated CVEs</span>
      <span class="summary-value">${vulns.length}</span>
      <span class="summary-detail">${activeKEV > 0 ? `${activeKEV} active CISA KEV` : "No active KEV matched"}</span>
    </div>
  `;
}

function renderSections(scan) {
  const q = state.reportQuery.trim().toLowerCase();
  const html = [
    renderVulnsSection(scan, q),
    renderFindingsSection(scan, q),
    renderProtocolSection(scan, q),
    renderCertsSection(scan, q),
    renderDnsSection(scan, q),
    renderTelemetrySection(scan, q),
    renderReferencesSection(scan, q),
    renderRawJsonSection(scan),
  ].join("");

  els.reportSections.innerHTML = html;
  bindSectionControls(scan);
}

function renderVulnsSection(scan, query) {
  const all = scan.vulnerabilities || [];
  const filtered = all.filter((v) => !query || JSON.stringify(v).toLowerCase().includes(query));
  const active = filtered.filter((v) => !v.suppressed);
  const suppressed = filtered.filter((v) => v.suppressed);

  active.sort((a, b) => {
    const ka = a.kev ? 1 : 0;
    const kb = b.kev ? 1 : 0;
    if (ka !== kb) return kb - ka;
    const ca = Math.max(a.cvss_v4 || 0, a.cvss_v3 || 0);
    const cb = Math.max(b.cvss_v4 || 0, b.cvss_v3 || 0);
    return cb - ca;
  });

  const openAttr = active.length > 0 || (query && filtered.length > 0) || state.allExpanded ? "open" : "";
  const countText = active.length > 0 ? `${active.length} active` : all.length > 0 ? `${all.length} suppressed` : "0 matched";

  const renderVulnRow = (v) => {
    const cvss = Math.max(v.cvss_v4 || 0, v.cvss_v3 || 0);
    const sevCls = v.kev ? "sev-critical" : cvss >= 9 ? "sev-critical" : cvss >= 7 ? "sev-high" : cvss >= 4 ? "sev-medium" : "sev-low";
    const badge = v.kev ? "CISA KEV" : cvss > 0 ? `CVSS ${cvss.toFixed(1)}` : v.vex_state || "Matched";
    const epssText = v.epss ? `EPSS ${(v.epss.score * 100).toFixed(1)}%` : "";
    const tierLabel = formatEvidenceTier(v.evidence_tier);
    const confidenceText = Number.isFinite(v.confidence) && v.confidence > 0 ? `${Math.round(v.confidence * 100)}%` : "";
    const slas = (v.applicable_slas || [])
      .map((s) => {
        const parts = [`mitigate ${formatDurationNs(s.mitigation_window)}`, `fix ${formatDurationNs(s.permanent_fix_window)}`];
        if (s.forensic_hold_pre_patch) parts.push("Forensic hold required");
        return `${s.framework}${s.control_id ? ` ${s.control_id}` : ""} (${parts.join(", ")})`;
      })
      .join("; ");

    return `<details class="item-fold" ${state.allExpanded ? "open" : ""}>
      <summary>
        <span class="status-pill ${sevCls}">${esc(badge)}</span>
        <span class="item-title mono">${esc(v.cve_id)} ${v.component_name ? `· ${esc(v.component_name)}` : ""}</span>
        <span class="item-meta">${esc(epssText || v.vex_state || "")}</span>
        ${caretSvg()}
      </summary>
      <div class="item-detail">
        ${v.kev ? `<p class="detail-prose"><strong>CISA KEV action:</strong> ${esc(v.kev.required_action)} (Due ${esc(v.kev.due_date)}, Ransomware: ${esc(v.kev.known_ransomware_campaign_use || "Unknown")})</p>` : ""}
        ${v.vex_detail ? `<p class="detail-prose">${esc(v.vex_detail)}</p>` : ""}
        <dl class="detail-kv">
          <dt>VEX state</dt><dd>${esc(v.vex_state || "affected")} ${v.vex_justification ? `(${esc(v.vex_justification)})` : ""}</dd>
          ${tierLabel ? `<dt>Evidence tier</dt><dd>${esc(tierLabel)}</dd>` : ""}
          ${confidenceText ? `<dt>Confidence</dt><dd>${esc(confidenceText)}</dd>` : ""}
          ${v.source_name ? `<dt>Source</dt><dd>${esc(v.source_name)}</dd>` : ""}
          ${v.aliases?.length ? `<dt>Aliases</dt><dd class="mono">${esc(v.aliases.join(", "))}</dd>` : ""}
          ${v.matched_cpe ? `<dt>Matched CPE</dt><dd class="mono">${esc(v.matched_cpe)}</dd>` : ""}
          ${v.matched_purl ? `<dt>Matched PURL</dt><dd class="mono">${esc(v.matched_purl)}</dd>` : ""}
          ${v.cwes?.length ? `<dt>CWEs</dt><dd class="mono">${esc(v.cwes.join(", "))}</dd>` : ""}
          ${v.ssvc ? `<dt>SSVC</dt><dd>Exploitation: ${esc(v.ssvc.exploitation)}, Automatable: ${esc(v.ssvc.automatable)}, Impact: ${esc(v.ssvc.technical_impact)}</dd>` : ""}
          ${slas ? `<dt>Regulatory SLAs</dt><dd>${esc(slas)}</dd>` : ""}
        </dl>
      </div>
    </details>`;
  };

  let body = "";
  if (scan.vuln_db_warning) {
    body += `<p class="vuln-warning-banner">${esc(scan.vuln_db_warning)}</p>`;
  }
  if (active.length === 0 && suppressed.length === 0) {
    body += `<p class="muted-note">${query ? "No vulnerabilities match the current filter." : "No correlated vulnerabilities detected for this endpoint."}</p>`;
  } else {
    if (active.length > 0) {
      body += `<div class="row-stack">${active.map(renderVulnRow).join("")}</div>`;
    }
    if (suppressed.length > 0) {
      body += `<details class="sub-fold" ${state.allExpanded ? "open" : ""}>
        <summary><span>Suppressed or not-affected CVEs (${suppressed.length})</span>${caretSvg()}</summary>
        <div class="sub-fold-body"><div class="row-stack">${suppressed.map(renderVulnRow).join("")}</div></div>
      </details>`;
    }
  }

  return `<details class="report-section" id="sec-vulns" ${openAttr}>
    <summary>
      <div class="section-title-wrap">
        <h2>Vulnerabilities &amp; CISA KEV</h2>
        <span class="section-count">${esc(countText)}</span>
      </div>
      ${caretSvg()}
    </summary>
    <div class="section-body">${body}</div>
  </details>`;
}

function renderFindingsSection(scan, query) {
  const all = [...(scan.findings || [])].sort((a, b) => {
    const d = (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0);
    return d !== 0 ? d : String(a.rule_id || "").localeCompare(String(b.rule_id || ""));
  });

  const policies = [...new Set(all.map((f) => f.policy).filter(Boolean))].sort();

  const filtered = all.filter((f) => {
    if (state.findingSeverity !== "ALL" && f.severity !== state.findingSeverity) return false;
    if (state.findingPolicy !== "ALL" && f.policy !== state.findingPolicy) return false;
    if (query && !JSON.stringify(f).toLowerCase().includes(query)) return false;
    return true;
  });

  const openAttr = all.length > 0 || (query && filtered.length > 0) || state.allExpanded ? "open" : "";
  const sevOptions = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

  const filterBar = all.length > 0 ? `
    <div class="filter-bar">
      <fieldset class="segmented-control" aria-label="Filter findings by severity">
        <legend class="sr-only">Severity filter</legend>
        ${sevOptions
          .map(
            (sev) => `<label class="segment">
              <input type="radio" name="finding-sev" value="${sev}" ${state.findingSeverity === sev ? "checked" : ""}>
              <span>${sev === "ALL" ? "All" : sev[0] + sev.slice(1).toLowerCase()}</span>
            </label>`
          )
          .join("")}
      </fieldset>
      ${
        policies.length > 1
          ? `<select id="finding-policy-select" class="native-select" aria-label="Filter by policy">
              <option value="ALL">All policies</option>
              ${policies.map((p) => `<option value="${esc(p)}" ${state.findingPolicy === p ? "selected" : ""}>${esc(p)}</option>`).join("")}
            </select>`
          : ""
      }
    </div>` : "";

  const rows = filtered.length
    ? `<div class="row-stack screen-findings-list">${filtered
        .map(
          (f) => `<details class="item-fold" ${state.allExpanded ? "open" : ""}>
            <summary>
              <span class="status-pill ${severityClass(f.severity)}">${esc(f.severity)}</span>
              <span class="item-title">${esc(f.title)}</span>
              <span class="item-meta">${esc(f.policy || "")}${f.rule_id ? ` · ${esc(f.rule_id)}` : ""}</span>
              ${caretSvg()}
            </summary>
            <div class="item-detail">
              ${f.description ? `<p class="detail-prose">${esc(f.description)}</p>` : ""}
              <dl class="detail-kv">
                <dt>Rule ID</dt><dd class="mono">${esc(f.rule_id || "-")}</dd>
                <dt>Policy</dt><dd class="mono">${f.policy ? renderPolicyLinkHtml(f.policy, "mono") : "-"}</dd>
                ${f.clause ? `<dt>Clause</dt><dd>${esc(f.clause)}</dd>` : ""}
                ${f.sunset_date ? `<dt>Sunset date</dt><dd>${esc(f.sunset_date)}</dd>` : ""}
                ${f.evidence ? `<dt>Evidence</dt><dd class="mono">${esc(f.evidence)}</dd>` : ""}
                ${f.remediation ? `<dt>Remediation</dt><dd>${esc(f.remediation)}</dd>` : ""}
              </dl>
            </div>
          </details>`
        )
        .join("")}</div>
      <div class="table-wrap print-findings-table">
        <table class="data-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Rule &amp; Profile</th>
              <th>Finding &amp; Evidence</th>
              <th>Remediation</th>
              <th>Sunset</th>
            </tr>
          </thead>
          <tbody>
            ${filtered
              .map(
                (f) => `<tr>
                  <td><span class="status-pill ${severityClass(f.severity)}">${esc(f.severity)}</span></td>
                  <td class="mono">${esc(f.rule_id || "-")}<br>${f.policy ? renderPolicyLinkHtml(f.policy, "mono") : "-"}</td>
                  <td><strong>${esc(f.title)}</strong>${f.evidence ? `<br><span class="mono">${esc(f.evidence)}</span>` : ""}</td>
                  <td>${esc(f.remediation || "-")}</td>
                  <td class="mono">${esc(f.sunset_date || "-")}</td>
                </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>`
    : `<p class="muted-note">${all.length === 0 ? "No policy violations recorded." : "No findings match the active filters."}</p>`;

  return `<details class="report-section" id="sec-findings" ${openAttr}>
    <summary>
      <div class="section-title-wrap">
        <h2>Compliance &amp; policy findings</h2>
        <span class="section-count">${filtered.length} of ${all.length}</span>
      </div>
      ${caretSvg()}
    </summary>
    <div class="section-body">${filterBar}${rows}</div>
  </details>`;
}

function kvItem(label, value, mono = false) {
  if (value === undefined || value === null || value === "") return "";
  return `<div class="kv-item"><dt>${esc(label)}</dt><dd class="${mono ? "mono" : ""}">${esc(value)}</dd></div>`;
}

function renderProtocolSection(scan, query) {
  const tx = scan.transcript || {};
  const hasAnyProto = Boolean(tx.tls || tx.quic || tx.dtls || tx.ssh || tx.ikev2);
  const queryMatched = !query || (hasAnyProto && JSON.stringify(tx).toLowerCase().includes(query));
  const parts = [];

  if (query && hasAnyProto && !queryMatched) {
    parts.push(`<p class="muted-note">No protocol transcript fields match the current filter.</p>`);
  } else {
    if (tx.tls) {
      const t = tx.tls;
      parts.push(`<dl class="kv-grid">
        ${kvItem("Negotiated version", t.negotiated_version || "None", true)}
        ${kvItem("Negotiated cipher", t.negotiated_cipher || "None", true)}
        ${kvItem("Negotiated group", t.negotiated_group || "None", true)}
        ${kvItem("Supported versions", (t.supported_versions || []).join(", ") || "None", true)}
        ${kvItem("PQC groups", (t.pqc_supported_groups || []).join(", ") || "None", true)}
        ${kvItem("ALPN", t.alpn || "None", true)}
        ${kvItem("OCSP stapling", t.ocsp_stapling ? `Enabled (${t.ocsp_status || "ok"})` : "Not stapled")}
        ${kvItem("Server cipher preference", t.server_cipher_preference ? "Enforced" : "Client order")}
        ${t.starttls_protocol ? kvItem("STARTTLS", `${t.starttls_protocol} (${t.starttls_succeeded ? "succeeded" : "failed"})`, true) : ""}
      </dl>`);

      parts.push(`<details class="sub-fold" ${state.allExpanded || (query && queryMatched) || t.middlebox_pqc_clienthello_drop || t.hrr_pqc_downgrade ? "open" : ""}>
        <summary><span>Post-quantum &amp; middlebox diagnostics</span>${caretSvg()}</summary>
        <div class="sub-fold-body">
          <dl class="kv-grid">
            ${kvItem("Pure ML-KEM groups", (t.pure_mlkem_groups || []).join(", ") || "None", true)}
            ${kvItem("ML-DSA signature schemes", (t.mldsa_signature_schemes || []).join(", ") || "None", true)}
            ${kvItem("Merkle Tree Certs (MTC)", t.mtc_supported ? "Supported" : "Not observed")}
            ${kvItem("Draft Kyber", t.obsolete_draft_kyber_only ? "Obsolete draft only" : t.draft_kyber_supported ? "Supported" : "No")}
            ${kvItem("PQC ClientHello drop", t.middlebox_pqc_clienthello_drop ? "Detected" : "No")}
            ${kvItem("HelloRetryRequest (HRR)", t.hello_retry_required ? "Required" : "No")}
            ${kvItem("HRR PQC downgrade", t.hrr_pqc_downgrade ? "Detected" : "No")}
            ${kvItem("Middlebox probes (350B / 1450B / 1850B)", `${t.middlebox_probe_350b_ok ? "OK" : "Fail"} / ${t.middlebox_probe_1450b_ok ? "OK" : "Fail"} / ${t.middlebox_probe_1850b_ok ? "OK" : "Fail"}`, true)}
            ${kvItem("ML-DSA ext 50 drop", t.mldsa_ext50_middlebox_drop ? "Detected" : "No")}
            ${t.delegated_credential_alg ? kvItem("Delegated credential", `${t.delegated_credential_alg}${t.delegated_credential_valid_s ? ` (${t.delegated_credential_valid_s}s)` : ""}`, true) : ""}
            ${t.delegated_credential_classical_under_pqc ? kvItem("DC classical under PQC", "Yes") : ""}
          </dl>
        </div>
      </details>`);

      parts.push(`<details class="sub-fold" ${state.allExpanded || (query && queryMatched) || (t.weak_suites?.length > 0) ? "open" : ""}>
        <summary><span>Handshake hardening &amp; edge signals</span>${caretSvg()}</summary>
        <div class="sub-fold-body">
          <dl class="kv-grid">
            ${kvItem("Secure renegotiation", t.secure_renegotiation ? "Supported" : "No")}
            ${kvItem("Fallback SCSV", t.fallback_scsv_supported ? "Supported" : "No")}
            ${kvItem("TLS 1.3 downgrade sentinel", t.missing_downgrade_sentinel ? "Missing" : "Present")}
            ${kvItem("Active TLS 1.3 downgrade", t.active_tls13_downgrade ? "Detected" : "No")}
            ${kvItem("0-RTT early data", t.early_data_accepted ? "Accepted" : "Rejected / disabled")}
            ${kvItem("Compression", t.compression_enabled ? "Enabled" : "Disabled")}
            ${kvItem("Default vhost leak (no-SNI)", t.default_vhost_leak ? "Detected" : "No")}
            ${kvItem("Incomplete wire chain", t.incomplete_cert_chain_wire ? "Yes" : "No")}
            ${t.ffdhe_min_bits ? kvItem("FFDHE minimum bits", `${t.ffdhe_min_bits} bit`, true) : ""}
            ${t.weak_suites?.length ? kvItem("Weak suites", t.weak_suites.join(", "), true) : ""}
            ${t.edge_headers?.length ? kvItem("Edge headers", t.edge_headers.join(", "), true) : ""}
            ${t.errors?.length ? kvItem("Probe errors", t.errors.join("; ")) : ""}
          </dl>
        </div>
      </details>`);
    }

    if (tx.quic) {
      const q = tx.quic;
      parts.push(`<details class="sub-fold" open>
        <summary><span>QUIC transcript</span>${caretSvg()}</summary>
        <div class="sub-fold-body">
          <dl class="kv-grid">
            ${kvItem("Version", q.version || "-", true)}
            ${kvItem("Cipher", q.negotiated_cipher || "-", true)}
            ${kvItem("Group", q.negotiated_group || "-", true)}
            ${kvItem("PQC groups", (q.pqc_supported_groups || []).join(", ") || "None", true)}
            ${kvItem("ALPN", q.alpn || "-", true)}
            ${kvItem("QUIC v2", q.quic_v2_supported ? "Supported" : "No")}
            ${kvItem("Multi-datagram PQC", q.multi_datagram_pqc ? "Yes" : "No")}
            ${kvItem("Retry received", q.retry_received ? "Yes" : "No")}
            ${kvItem("Chaos probe dropped", q.chaos_probe_dropped ? "Yes" : "No")}
            ${q.alert_desc ? kvItem("Alert", q.alert_desc, true) : ""}
            ${q.errors?.length ? kvItem("Probe errors", q.errors.join("; ")) : ""}
          </dl>
        </div>
      </details>`);
    }

    if (tx.dtls) {
      const dt = tx.dtls;
      parts.push(`<details class="sub-fold" open>
        <summary><span>DTLS transcript</span>${caretSvg()}</summary>
        <div class="sub-fold-body">
          <dl class="kv-grid">
            ${kvItem("Negotiated version", dt.negotiated_version || "-", true)}
            ${kvItem("Negotiated cipher", dt.negotiated_cipher || "-", true)}
            ${kvItem("Cookie exchange", dt.cookie_exchange ? "Observed" : "No")}
            ${dt.alert_desc ? kvItem("Alert", dt.alert_desc, true) : ""}
            ${dt.errors?.length ? kvItem("Probe errors", dt.errors.join("; ")) : ""}
          </dl>
        </div>
      </details>`);
    }

    if (tx.ssh) {
      const s = tx.ssh;
      parts.push(`<dl class="kv-grid">
        ${kvItem("SSH banner", s.banner || "-", true)}
        ${kvItem("SSHv1 supported", s.ssh1_supported ? "Yes (insecure)" : "No")}
        ${kvItem("Terrapin (CVE-2023-48795)", s.terrapin || "-", true)}
        ${kvItem("Strict KEX", s.strict_kex_supported ? "Supported" : "Not supported")}
        ${kvItem("PQC KEX", (s.pqc_kex || []).join(", ") || "None", true)}
        ${kvItem("PQC host keys", (s.pqc_host_keys || []).join(", ") || "None", true)}
        ${kvItem("Deprecated algorithms", (s.deprecated_algorithms || []).join(", ") || "None", true)}
        ${s.vendor_non_intersection ? kvItem("Vendor non-intersection", s.non_intersection_detail || "Detected") : ""}
        ${s.errors?.length ? kvItem("Probe errors", s.errors.join("; ")) : ""}
      </dl>`);
      parts.push(`<details class="sub-fold" ${state.allExpanded || (query && queryMatched) ? "open" : ""}>
        <summary><span>Advertised SSH algorithms &amp; ext-info</span>${caretSvg()}</summary>
        <div class="sub-fold-body">
          <dl class="detail-kv">
            <dt>KEX</dt><dd class="mono">${esc((s.kex_algorithms || []).join(", ") || "-")}</dd>
            <dt>Host keys</dt><dd class="mono">${esc((s.host_key_algorithms || []).join(", ") || "-")}</dd>
            <dt>Ciphers (c2s)</dt><dd class="mono">${esc((s.encryption_c2s || []).join(", ") || "-")}</dd>
            <dt>Ciphers (s2c)</dt><dd class="mono">${esc((s.encryption_s2c || []).join(", ") || "-")}</dd>
            <dt>MACs (c2s)</dt><dd class="mono">${esc((s.mac_c2s || []).join(", ") || "-")}</dd>
            <dt>MACs (s2c)</dt><dd class="mono">${esc((s.mac_s2c || []).join(", ") || "-")}</dd>
            ${s.ext_info_server_sig_algs?.length ? `<dt>EXT_INFO sig algs</dt><dd class="mono">${esc(s.ext_info_server_sig_algs.join(", "))}</dd>` : ""}
            ${s.ext_info_weak_user_auth?.length ? `<dt>EXT_INFO weak auth</dt><dd class="mono">${esc(s.ext_info_weak_user_auth.join(", "))}</dd>` : ""}
            ${s.ext_info_pqc_user_auth?.length ? `<dt>EXT_INFO PQC auth</dt><dd class="mono">${esc(s.ext_info_pqc_user_auth.join(", "))}</dd>` : ""}
          </dl>
        </div>
      </details>`);
    }

    if (tx.ikev2) {
      const ike = tx.ikev2;
      parts.push(`<dl class="kv-grid">
        ${kvItem("Selected proposal", ike.selected_proposal || "-", true)}
        ${ike.responder_spi ? kvItem("Responder SPI", ike.responder_spi, true) : ""}
        ${kvItem("ADDKE ML-KEM (RFC 9370)", (ike.addke_mlkem_supported || []).join(", ") || "None", true)}
        ${kvItem("IKE_INTERMEDIATE", ike.intermediate_supported ? "Supported" : "No")}
        ${kvItem("NAT-T 4500", ike.natt_port_4500 ? "Yes" : "No")}
        ${kvItem("IKEv1 aggressive mode", ike.ikev1_aggressive_mode ? "Detected" : "No")}
        ${kvItem("Fragmentation", ike.fragmentation_supported ? "Supported" : "No")}
        ${ike.classical_accepted_groups?.length ? kvItem("Classical accepted groups", ike.classical_accepted_groups.join(", "), true) : ""}
        ${kvItem("Weak algorithms", (ike.weak_algorithms || []).join(", ") || "None", true)}
        ${ike.vendor_ids?.length ? kvItem("Vendor IDs", ike.vendor_ids.join(", "), true) : ""}
        ${ike.errors?.length ? kvItem("Probe errors", ike.errors.join("; ")) : ""}
      </dl>`);
    }
  }

  const body = parts.length ? parts.join("") : `<p class="muted-note">No protocol transcript captured.</p>`;
  const protoLabel = [tx.tls && "TLS", tx.quic && "QUIC", tx.dtls && "DTLS", tx.ssh && "SSH", tx.ikev2 && "IKEv2"]
    .filter(Boolean)
    .join(" / ") || "None";

  return `<details class="report-section" id="sec-protocol" ${!query || queryMatched || state.allExpanded ? "open" : ""}>
    <summary>
      <div class="section-title-wrap">
        <h2>Protocol &amp; wire transcript</h2>
        <span class="section-count">${esc(protoLabel)}</span>
      </div>
      ${caretSvg()}
    </summary>
    <div class="section-body">${body}</div>
  </details>`;
}

function renderCertsSection(scan, query) {
  const certs = scan.transcript?.tls?.certificates || scan.transcript?.quic?.certificates || scan.transcript?.dtls?.certificates || [];
  const filtered = certs.filter((c) => !query || JSON.stringify(c).toLowerCase().includes(query));
  const openAttr = certs.length > 0 || (query && filtered.length > 0) || state.allExpanded ? "open" : "";

  const rows = filtered.length
    ? `<div class="row-stack">${filtered
        .map((c, idx) => {
          const isExpired = c.not_after && new Date(c.not_after).getTime() < Date.now();
          const role = isExpired ? "Expired" : c.is_self_signed ? "Self-signed" : c.is_ca ? "CA" : "Leaf";
          const roleHtml = isExpired
            ? `<span class="status-pill sev-critical">${esc(role)}</span>`
            : c.is_self_signed
              ? `<span class="status-pill sev-medium">${esc(role)}</span>`
              : `<span class="cert-role">${esc(role)}</span>`;
          const days = Number.isFinite(c.validity_days) ? `${Math.round(c.validity_days)}d` : "";
          const sans = c.sans || [];
          const keyDesc = [c.key_algorithm, c.key_bits ? `${c.key_bits}-bit` : "", c.curve].filter(Boolean).join(" ");

          return `<details class="item-fold" ${idx === 0 || state.allExpanded ? "open" : ""}>
            <summary>
              ${roleHtml}
              <span class="item-title">${esc(c.subject || "Unknown subject")}</span>
              <span class="item-meta">${esc(keyDesc)}${days ? ` · ${days}` : ""}</span>
              ${caretSvg()}
            </summary>
            <div class="item-detail">
              <dl class="detail-kv">
                <dt>Issuer</dt><dd>${esc(c.issuer || "-")}</dd>
                <dt>Validity</dt><dd>${esc(c.not_before ? new Date(c.not_before).toISOString().slice(0, 10) : "-")} to ${esc(c.not_after ? new Date(c.not_after).toISOString().slice(0, 10) : "-")} (${days})</dd>
                <dt>Key &amp; signature</dt><dd class="mono">${esc(keyDesc)} / ${esc(c.signature_algorithm || "-")}</dd>
                <dt>SHA-256</dt><dd class="mono">${esc(c.sha256 || "-")}</dd>
                <dt>SPKI SHA-256</dt><dd class="mono">${esc(c.spki_sha256 || "-")}</dd>
                <dt>Serial</dt><dd class="mono">${esc(c.serial_number || "-")}</dd>
                ${c.pki_scope ? `<dt>PKI scope</dt><dd>${esc(c.pki_scope)}</dd>` : ""}
                ${c.sct_count ? `<dt>CT SCTs</dt><dd>${esc(c.sct_count)} embedded</dd>` : ""}
              </dl>
              ${
                sans.length > 0
                  ? sans.length <= 8
                    ? `<dl class="detail-kv"><dt>SANs (${sans.length})</dt><dd class="inline-list">${sans.map((s) => `<span>${esc(s)}</span>`).join("")}</dd></dl>`
                    : `<details class="sub-fold" ${state.allExpanded ? "open" : ""}>
                        <summary><span>Subject Alternative Names (${sans.length})</span>${caretSvg()}</summary>
                        <div class="sub-fold-body inline-list">${sans.map((s) => `<span>${esc(s)}</span>`).join("")}</div>
                      </details>`
                  : ""
              }
            </div>
          </details>`;
        })
        .join("")}</div>`
    : `<p class="muted-note">${certs.length > 0 && query ? "No certificates match the current filter." : "No X.509 certificates observed."}</p>`;

  return `<details class="report-section" id="sec-certs" ${openAttr}>
    <summary>
      <div class="section-title-wrap">
        <h2>Certificate chain &amp; WebPKI</h2>
        <span class="section-count">${certs.length} ${certs.length === 1 ? "certificate" : "certificates"}</span>
      </div>
      ${caretSvg()}
    </summary>
    <div class="section-body">${rows}</div>
  </details>`;
}

function renderDnsSection(scan, query) {
  const d = scan.transcript?.dns;
  const hasIssues = d && ((d.dnssec_weak_algorithms?.length > 0) || d.cyclic_cname_loop || (d.errors?.length > 0));
  const queryMatched = !query || (d && JSON.stringify(d).toLowerCase().includes(query));
  const openAttr = hasIssues || (query && queryMatched) || state.allExpanded ? "open" : "";

  if (!d) {
    return `<details class="report-section" id="sec-dns" ${state.allExpanded ? "open" : ""}>
      <summary>
        <div class="section-title-wrap">
          <h2>DNS cryptographic posture</h2>
          <span class="section-count">Not queried</span>
        </div>
        ${caretSvg()}
      </summary>
      <div class="section-body"><p class="muted-note">No DNS cryptographic records were collected for this target.</p></div>
    </details>`;
  }

  if (query && !queryMatched) {
    return `<details class="report-section" id="sec-dns" ${state.allExpanded ? "open" : ""}>
      <summary>
        <div class="section-title-wrap">
          <h2>DNS cryptographic posture</h2>
          <span class="section-count">${(d.caa?.length || 0)} CAA · ${(d.tlsa?.length || 0)} TLSA · ${(d.https?.length || 0)} HTTPS</span>
        </div>
        ${caretSvg()}
      </summary>
      <div class="section-body"><p class="muted-note">No DNS records match the current filter.</p></div>
    </details>`;
  }

  const caaTable = d.caa?.length
    ? `<details class="sub-fold" ${state.allExpanded || (query && queryMatched) ? "open" : ""}>
        <summary><span>CAA records (${d.caa.length})</span>${caretSvg()}</summary>
        <div class="sub-fold-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Tag</th><th>Value</th><th>Flag</th><th>Account URI</th></tr></thead>
            <tbody>${d.caa.map((r) => `<tr><td class="mono">${esc(r.tag)}</td><td class="mono">${esc(r.value)}</td><td>${esc(r.flag)}</td><td class="mono">${esc(r.account_uri || "-")}</td></tr>`).join("")}</tbody>
          </table>
        </div>
      </details>`
    : "";

  const tlsaTable = d.tlsa?.length
    ? `<details class="sub-fold" ${state.allExpanded || (query && queryMatched) ? "open" : ""}>
        <summary><span>TLSA / DANE records (${d.tlsa.length})</span>${caretSvg()}</summary>
        <div class="sub-fold-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Usage</th><th>Selector</th><th>Matching type</th><th>Cert data</th></tr></thead>
            <tbody>${d.tlsa.map((r) => `<tr><td>${esc(r.usage)}</td><td>${esc(r.selector)}</td><td>${esc(r.matching_type)}</td><td class="mono">${esc(r.cert_data_hex)}</td></tr>`).join("")}</tbody>
          </table>
        </div>
      </details>`
    : "";

  const httpsTable = d.https?.length
    ? `<details class="sub-fold" ${state.allExpanded || (query && queryMatched) ? "open" : ""}>
        <summary><span>HTTPS / SVCB records (${d.https.length})</span>${caretSvg()}</summary>
        <div class="sub-fold-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Priority</th><th>Target</th><th>ALPN</th><th>IPv4 hints</th><th>IPv6 hints</th><th>ECH</th></tr></thead>
            <tbody>${d.https.map((r) => `<tr><td>${esc(r.priority)}</td><td class="mono">${esc(r.target)}</td><td class="mono">${esc((r.alpn || []).join(", ") || "-")}</td><td class="mono">${esc((r.ipv4_hints || []).join(", ") || "-")}</td><td class="mono">${esc((r.ipv6_hints || []).join(", ") || "-")}</td><td>${r.has_ech ? "Published" : "No"}</td></tr>`).join("")}</tbody>
          </table>
        </div>
      </details>`
    : "";

  return `<details class="report-section" id="sec-dns" ${openAttr}>
    <summary>
      <div class="section-title-wrap">
        <h2>DNS cryptographic posture</h2>
        <span class="section-count">${(d.caa?.length || 0)} CAA · ${(d.tlsa?.length || 0)} TLSA · ${(d.https?.length || 0)} HTTPS</span>
      </div>
      ${caretSvg()}
    </summary>
    <div class="section-body">
      <dl class="kv-grid">
        ${kvItem("A records", (d.a_records || []).join(", ") || "None", true)}
        ${kvItem("AAAA records", (d.aaaa_records || []).join(", ") || "None", true)}
        ${d.cname_chain?.length ? kvItem("CNAME chain", d.cname_chain.join(" -> "), true) : ""}
        ${d.cyclic_cname_loop ? kvItem("Cyclic CNAME loop", "Detected") : ""}
        ${kvItem("DNSSEC algorithms", (d.dnssec_algorithms || []).join(", ") || "None", true)}
        ${d.dnssec_weak_algorithms?.length ? kvItem("Weak DNSSEC algorithms", d.dnssec_weak_algorithms.join(", "), true) : ""}
        ${kvItem("MTA-STS", d.mta_sts || "Not configured", true)}
        ${kvItem("TLS-RPT", d.tls_rpt || "Not configured", true)}
        ${kvItem("CAA account URI", d.caa_has_account_uri ? "Present" : "Not present")}
        ${d.errors?.length ? kvItem("DNS errors", d.errors.join("; ")) : ""}
      </dl>
      ${caaTable}
      ${tlsaTable}
      ${httpsTable}
    </div>
  </details>`;
}

function renderTelemetrySection(scan, query) {
  const fp = scan.fingerprint || {};
  const net = scan.network || {};
  const attr = fp.attribution;
  const queryMatched = !query || JSON.stringify({ fp, net }).toLowerCase().includes(query);
  const openAttr = (query && queryMatched) || state.allExpanded ? "open" : "";

  const alertTable = fp.alert_vectors?.length
    ? `<details class="sub-fold" ${state.allExpanded || (query && queryMatched) ? "open" : ""}>
        <summary><span>TLS alert vectors (${fp.alert_vectors.length})</span>${caretSvg()}</summary>
        <div class="sub-fold-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Probe</th><th>Alert</th><th>TCP close</th></tr></thead>
            <tbody>${fp.alert_vectors
              .map((v) => `<tr><td class="mono">${esc(v.probe_name)}</td><td class="mono">${esc(v.alert_name || `${v.alert_level}:${v.alert_desc}`)}</td><td>${esc(v.tcp_close_mode || "-")}</td></tr>`)
              .join("")}</tbody>
          </table>
        </div>
      </details>`
    : "";

  const summaryBits = [];
  if (attr?.product) summaryBits.push(attr.product);
  if (net.asn) summaryBits.push(`AS${net.asn}`);
  if (net.vendor) summaryBits.push(net.vendor);

  const ja4Entries = fp.ja4_plus ? Object.entries(fp.ja4_plus).map(([k, v]) => `${k}=${v}`).join(", ") : "";

  const body = query && !queryMatched
    ? `<p class="muted-note">No telemetry or network fields match the current filter.</p>`
    : `<dl class="kv-grid">
        ${kvItem("Attributed library", attr ? `${attr.product} ${attr.version_range || ""} (${Math.round((attr.confidence || 0) * 100)}%)`.trim() : "Unknown")}
        ${attr?.evidence?.length ? kvItem("Attribution evidence", attr.evidence.join(", "), true) : ""}
        ${kvItem("JARM", fp.jarm, true)}
        ${kvItem("PQ-JARM", fp.pq_jarm, true)}
        ${kvItem("HASSH", fp.hassh, true)}
        ${kvItem("ServerHello hash", fp.server_hello_hash, true)}
        ${ja4Entries ? kvItem("JA4+", ja4Entries, true) : ""}
        ${kvItem("ASN", net.asn ? `AS${net.asn} ${net.as_name || ""}`.trim() : "")}
        ${net.as_domain ? kvItem("AS domain", net.as_domain, true) : ""}
        ${kvItem("Cloud / edge", [net.vendor, net.service, net.region].filter(Boolean).join(" "))}
        ${net.category ? kvItem("Network category", net.category) : ""}
        ${net.is_anycast ? kvItem("Anycast", "Yes") : ""}
        ${net.edge_pop ? kvItem("Edge PoP", net.edge_pop, true) : ""}
        ${kvItem("Location", [net.country_code, net.continent_code].filter(Boolean).join(" / "))}
        ${kvItem("RPKI ROA", net.rpki_state)}
        ${net.rpki_max_length_loose ? kvItem("RPKI max-length", "Loose") : ""}
      </dl>
      ${alertTable}`;

  return `<details class="report-section" id="sec-telemetry" ${openAttr}>
    <summary>
      <div class="section-title-wrap">
        <h2>Fingerprints, attribution &amp; network</h2>
        <span class="section-count">${esc(summaryBits.join(" · ") || "Telemetry")}</span>
      </div>
      ${caretSvg()}
    </summary>
    <div class="section-body">${body}</div>
  </details>`;
}

function renderReferencesSection(scan, query) {
  const evalSet = new Set();
  for (const pid of scan.evaluated_policies || []) {
    const ref = lookupProfileRef(pid);
    if (ref) evalSet.add(ref.id);
  }
  const hasVulns = (scan.vulnerabilities || []).length > 0;
  const hasWebOrTls = Boolean(scan.transcript?.tls || scan.transcript?.quic || scan.transcript?.dtls);

  const sorted = [...PROFILE_REFERENCES].sort((a, b) => {
    const ea = evalSet.has(a.id) ? 0 : 1;
    const eb = evalSet.has(b.id) ? 0 : 1;
    return ea - eb;
  });

  const filtered = sorted.filter((r) => {
    if (!query) return true;
    return `${r.id} ${r.authority} ${r.title} ${r.summary}`.toLowerCase().includes(query);
  });

  const openAttr = query || state.allExpanded ? "open" : "";
  const body = filtered.length
    ? `<div class="table-wrap">
        <table class="data-table ref-table">
          <thead>
            <tr>
              <th>Profile / ID</th>
              <th>Authority</th>
              <th>Authoritative Document</th>
              <th>Key Milestones &amp; Scope</th>
            </tr>
          </thead>
          <tbody>
            ${filtered
              .map((r) => {
                let scopeTag = "";
                if (evalSet.has(r.id)) {
                  scopeTag = `<span class="ref-badge ref-badge-evaluated">Evaluated</span>`;
                } else if ((r.id === "cisa-kev" && hasVulns) || (r.id === "ietf-tls13" && hasWebOrTls)) {
                  scopeTag = `<span class="ref-badge ref-badge-applicable">Applicable</span>`;
                }
                return `<tr>
                  <td class="mono">${esc(r.id)}${scopeTag ? `<br>${scopeTag}` : ""}</td>
                  <td>${esc(r.authority)}</td>
                  <td><a class="ref-link" href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.title)}</a></td>
                  <td>${esc(r.summary)}</td>
                </tr>`;
              })
              .join("")}
          </tbody>
        </table>
      </div>`
    : `<p class="muted-note">No standards match the current filter.</p>`;

  return `<details class="report-section" id="sec-references" ${openAttr}>
    <summary>
      <div class="section-title-wrap">
        <h2>Authoritative Standards &amp; Profile References</h2>
        <span class="section-count">${filtered.length} standards</span>
      </div>
      ${caretSvg()}
    </summary>
    <div class="section-body">${body}</div>
  </details>`;
}

function renderRawJsonSection(scan) {
  return `<details class="report-section print-hide" id="sec-raw">
    <summary>
      <div class="section-title-wrap">
        <h2>Raw JSON payload</h2>
        <span class="section-count">Full API response</span>
      </div>
      ${caretSvg()}
    </summary>
    <div class="section-body">
      <div class="code-toolbar">
        <button type="button" id="copy-json-btn" class="btn-secondary">Copy JSON</button>
      </div>
      <pre class="code-block"><code>${esc(JSON.stringify(scan, null, 2))}</code></pre>
    </div>
  </details>`;
}

function bindSectionControls(scan) {
  els.reportSections.querySelectorAll('input[name="finding-sev"]').forEach((r) => {
    r.addEventListener("change", () => {
      if (r.checked) {
        state.findingSeverity = r.value;
        renderSections(scan);
      }
    });
  });

  const policySel = document.getElementById("finding-policy-select");
  if (policySel) {
    policySel.addEventListener("change", () => {
      state.findingPolicy = policySel.value;
      renderSections(scan);
    });
  }

  const copyBtn = document.getElementById("copy-json-btn");
  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(JSON.stringify(scan, null, 2));
        showToast("Copied scan JSON to clipboard");
      } catch {
        showToast("Clipboard unavailable");
      }
    });
  }
}

function handleExport(format) {
  if (!state.activeScanId) return;
  if (typeof els.exportMenu.hidePopover === "function") {
    try {
      els.exportMenu.hidePopover();
    } catch {
      // ignore if already closed
    }
  }

  const id = encodeURIComponent(state.activeScanId);
  if (format === "markdown") {
    triggerDownload(`/api/v1/scans/${id}/markdown?download=1`);
  } else if (format === "json") {
    triggerDownload(`/api/v1/scans/${id}?download=1`);
  } else if (format === "cyclonedx") {
    triggerDownload(`/api/v1/scans/${id}/cbom?download=1`);
  } else if (format === "sarif") {
    triggerDownload(`/api/v1/scans/${id}/sarif?download=1`);
  } else if (format === "pdf") {
    exportPdfReport();
  }
}

function triggerDownload(url) {
  const a = document.createElement("a");
  a.href = url;
  a.download = "";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

function exportPdfReport() {
  const scan = state.activeScan;
  if (!scan) return;
  const prevTitle = document.title;
  const prevQuery = state.reportQuery;
  const prevSeverity = state.findingSeverity;
  const prevPolicy = state.findingPolicy;
  const prevSearchVal = els.reportSearch ? els.reportSearch.value : "";

  const hadFilter = Boolean(prevQuery || prevSeverity !== "ALL" || prevPolicy !== "ALL");
  if (hadFilter) {
    state.reportQuery = "";
    state.findingSeverity = "ALL";
    state.findingPolicy = "ALL";
    if (els.reportSearch) els.reportSearch.value = "";
    renderReport();
  }

  const host = (scan.target?.fqdn || scan.target?.ip || "report").replace(/[^a-zA-Z0-9._-]/g, "_");
  const dateStr = new Date().toISOString().slice(0, 10);
  document.title = `qaudit-${host}-${dateStr}`;

  const detailsEls = [...els.reportSections.querySelectorAll("details:not(#sec-raw)")];
  const prevStates = detailsEls.map((d) => d.open);
  detailsEls.forEach((d) => {
    d.open = true;
  });

  const restore = () => {
    document.title = prevTitle;
    if (hadFilter) {
      state.reportQuery = prevQuery;
      state.findingSeverity = prevSeverity;
      state.findingPolicy = prevPolicy;
      if (els.reportSearch) els.reportSearch.value = prevSearchVal;
      renderReport();
    } else {
      detailsEls.forEach((d, i) => {
        d.open = prevStates[i];
      });
    }
    window.removeEventListener("afterprint", restore);
  };
  window.addEventListener("afterprint", restore);
  window.print();
}

async function handleRescan() {
  const scan = state.activeScan;
  if (!scan) return;
  const target = scan.target?.fqdn || scan.target?.ip;
  const port = scan.target?.port || 443;
  if (!target) return;

  els.rescanBtn.disabled = true;
  try {
    const res = await fetch("/api/v1/queue", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, port }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || `Failed to queue re-scan (HTTP ${res.status})`);
      return;
    }
    state.pendingAutoSelectJobId = data.id;
    upsertJob(data);
    switchRailView("queue");
    showToast(`Queued ${data.target}:${data.port}`);
  } catch {
    showToast("Failed to queue re-scan");
  } finally {
    els.rescanBtn.disabled = false;
  }
}

function initEvents() {
  els.scanForm.addEventListener("submit", handleFormSubmit);
  if (els.discoverToggle) {
    els.discoverToggle.addEventListener("change", updateDiscoverControls);
  }
  if (els.discoverPreviewBtn) {
    els.discoverPreviewBtn.addEventListener("click", handleDiscoverPreview);
  }
  if (els.policySelect) {
    els.policySelect.addEventListener("change", updatePolicyControls);
  }
  updateDiscoverControls();
  updatePolicyControls();
  els.targetInput.addEventListener("input", () => {
    if (!els.targetError.hidden) showFormError("");
  });

  document.querySelectorAll('input[name="rail-view"]').forEach((r) => {
    r.addEventListener("change", () => {
      if (r.checked) switchRailView(r.value);
    });
  });

  els.historyFilter.addEventListener("input", renderHistoryList);

  els.endpointSelect.addEventListener("change", () => {
    if (els.endpointSelect.value) {
      loadScan(els.endpointSelect.value, state.activeJobScanIds);
    }
  });

  els.rescanBtn.addEventListener("click", handleRescan);

  els.exportMenu.addEventListener("beforetoggle", (ev) => {
    if (ev.newState === "open" && !CSS.supports("anchor-name", "--a")) {
      const rect = els.exportTrigger.getBoundingClientRect();
      els.exportMenu.style.top = `${rect.bottom + 6}px`;
      els.exportMenu.style.right = `${Math.max(8, window.innerWidth - rect.right)}px`;
      els.exportMenu.style.left = "auto";
    }
  });

  els.exportMenu.querySelectorAll("[data-export]").forEach((btn) => {
    btn.addEventListener("click", () => handleExport(btn.dataset.export));
  });

  els.jumpLinks.querySelectorAll("a[href^='#']").forEach((link) => {
    link.addEventListener("click", () => {
      const target = document.getElementById(link.getAttribute("href").slice(1));
      if (target && target.tagName === "DETAILS") {
        target.open = true;
      }
    });
  });

  els.reportSearch.addEventListener("input", () => {
    state.reportQuery = els.reportSearch.value;
    if (state.activeScan) renderSections(state.activeScan);
  });

  els.reportSearch.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && els.reportSearch.value) {
      els.reportSearch.value = "";
      state.reportQuery = "";
      if (state.activeScan) renderSections(state.activeScan);
    }
  });

  els.toggleFoldBtn.addEventListener("click", () => {
    state.allExpanded = !state.allExpanded;
    els.toggleFoldBtn.textContent = state.allExpanded ? "Collapse all" : "Expand all";
    els.reportSections.querySelectorAll("details:not(#sec-raw)").forEach((d) => {
      d.open = state.allExpanded;
    });
  });

  window.addEventListener("hashchange", () => {
    const hashId = getScanIdFromHash();
    if (hashId && hashId !== state.activeScanId) {
      loadScan(hashId, []);
    } else if (!hashId && state.activeScanId) {
      state.activeScanId = null;
      state.activeScan = null;
      renderQueueList();
      renderHistoryList();
      renderReport();
    }
  });

  initAISettingsEvents();
  initChatEvents();
}

function getAIProvider(id) {
  const providers = state.aiSettings?.providers;
  if (!Array.isArray(providers)) return null;
  return providers.find((p) => p.id === id) || null;
}

async function fetchAISettings() {
  try {
    const res = await fetch("/api/v1/ai/settings");
    if (!res.ok) return;
    const data = await res.json();
    state.aiSettings = data;
    if (data.active_provider) {
      state.aiSelectedProvider = data.active_provider;
    } else if (Array.isArray(data.providers) && data.providers.length > 0) {
      state.aiSelectedProvider = data.providers[0].id;
    }
    renderAISettingsForm();
    renderChatSubtitle();
  } catch {
    // AI settings endpoint may not be ready yet.
  }
}

function formatSecretStatus(prov) {
  if (!prov) return "Not configured";
  if (prov.secret_source === "keychain") {
    return prov.secret_hint ? `Stored in Keychain (${prov.secret_hint})` : "Stored in Keychain";
  }
  if (prov.secret_source === "encrypted_file") {
    return prov.secret_hint ? `Stored in encrypted file (${prov.secret_hint})` : "Stored in encrypted file";
  }
  if (prov.secret_source === "env") {
    return "Using environment variable";
  }
  if (prov.secret_source === "cli") {
    return "Using local CLI session";
  }
  if (prov.kind === "local_http") {
    return "No API key (optional for local servers)";
  }
  return "Not configured";
}

function hasStoredLocalSecret(prov) {
  return prov?.secret_source === "keychain" || prov?.secret_source === "encrypted_file";
}

function setAITestStatus(message, kind = "") {
  if (!message) {
    els.aiTestStatus.hidden = true;
    els.aiTestStatus.textContent = "";
    els.aiTestStatus.className = "ai-test-status";
    return;
  }
  els.aiTestStatus.hidden = false;
  els.aiTestStatus.textContent = message;
  els.aiTestStatus.className = kind ? `ai-test-status is-${kind}` : "ai-test-status";
}

function syncBedrockAuthModeUI(mode, prov) {
  els.aiBedrockApiKeyWrap.hidden = mode !== "api_key";
  els.aiBedrockKeysWrap.hidden = mode !== "keys";
  els.aiBedrockProfileWrap.hidden = mode !== "profile";

  const localStored = hasStoredLocalSecret(prov);
  els.aiBedrockClearBtn.hidden = !localStored;
  els.aiBedrockKeysClearBtn.hidden = !localStored;
  els.aiBedrockKeyStatus.textContent = formatSecretStatus(prov);

  if (prov?.aws_access_key_hint || prov?.aws_secret_key_hint) {
    const parts = [prov.aws_access_key_hint, prov.aws_secret_key_hint].filter(Boolean);
    els.aiBedrockKeysStatus.textContent = `Saved keys: ${parts.join(" / ")}`;
  } else {
    els.aiBedrockKeysStatus.textContent = formatSecretStatus(prov);
  }
}

function renderAIModelSuggestions(id, prov) {
  els.aiModelSuggestions.textContent = "";
  const seen = new Set();
  const discovered = Array.isArray(state.aiDiscoveredModels[id]) ? state.aiDiscoveredModels[id] : [];
  const suggested = Array.isArray(prov?.suggested_models) ? prov.suggested_models : [];
  [...discovered, ...suggested].forEach((m) => {
    if (!m || seen.has(m)) return;
    seen.add(m);
    const opt = document.createElement("option");
    opt.value = m;
    els.aiModelSuggestions.appendChild(opt);
  });
}

function isLocalHTTPProvider(id, prov) {
  return prov?.kind === "local_http" || id === "ollama" || id === "lmstudio";
}

function renderAISettingsForm() {
  const id = state.aiSelectedProvider;
  els.aiProviderSelect.value = id;

  const backend = state.aiSettings?.storage_backend === "encrypted_file"
    ? "Encrypted local file (0600)"
    : "OS Keychain";
  els.aiStorageBackend.textContent = backend;

  const prov = getProviderConfig(id);
  renderAIModelSuggestions(id, prov);

  if (id === "bedrock") {
    els.aiCloudFields.hidden = true;
    els.aiBedrockFields.hidden = false;
    els.aiLocalFields.hidden = true;
    els.aiLocalHttpFields.hidden = true;

    els.aiBedrockRegion.value = prov?.region || "us-east-1";
    els.aiBedrockModel.value = prov?.model || "";
    els.aiBedrockModel.placeholder = prov?.default_model || "anthropic.claude-...";
    els.aiBedrockApiKey.value = "";
    els.aiAwsAccessKey.value = "";
    els.aiAwsSecretKey.value = "";
    els.aiAwsSessionToken.value = "";
    els.aiAwsProfile.value = prov?.aws_profile || "";

    const mode = prov?.aws_auth_mode || "api_key";
    document.querySelectorAll('input[name="aws-auth-mode"]').forEach((r) => {
      r.checked = r.value === mode;
    });
    syncBedrockAuthModeUI(mode, prov);
    return;
  }

  if (prov?.kind === "local" || id === "antigravity" || id === "claude_code" || id === "codex") {
    els.aiCloudFields.hidden = true;
    els.aiBedrockFields.hidden = true;
    els.aiLocalFields.hidden = false;
    els.aiLocalHttpFields.hidden = true;

    const available = Boolean(prov?.available);
    if (available) {
      els.aiLocalStatus.textContent = prov?.detected_binary
        ? `Detected: ${prov.detected_binary}`
        : (prov?.status_note || "Available");
    } else {
      els.aiLocalStatus.textContent = prov?.status_note || "Not found on PATH";
    }
    els.aiLocalStatus.classList.toggle("is-unavailable", !available);
    els.aiBinaryPath.value = prov?.binary_path || "";
    return;
  }

  if (isLocalHTTPProvider(id, prov)) {
    els.aiCloudFields.hidden = true;
    els.aiBedrockFields.hidden = true;
    els.aiLocalFields.hidden = true;
    els.aiLocalHttpFields.hidden = false;

    els.aiLocalHttpStatus.textContent = prov?.status_note || (prov?.default_base_url ? `Endpoint: ${prov.default_base_url}/v1` : "Local server");
    els.aiLocalHttpStatus.classList.remove("is-unavailable");
    els.aiLocalHttpBaseUrl.value = prov?.base_url || "";
    els.aiLocalHttpBaseUrl.placeholder = prov?.default_base_url || "http://127.0.0.1:11434";
    els.aiLocalHttpModel.value = prov?.model || "";
    els.aiLocalHttpModel.placeholder = prov?.default_model || "Default model";
    els.aiLocalHttpApiKey.value = "";
    els.aiLocalHttpSecretStatus.textContent = formatSecretStatus(prov);
    els.aiLocalHttpClearBtn.hidden = !hasStoredLocalSecret(prov);
    return;
  }

  els.aiCloudFields.hidden = false;
  els.aiBedrockFields.hidden = true;
  els.aiLocalFields.hidden = true;
  els.aiLocalHttpFields.hidden = true;

  els.aiModelInput.value = prov?.model || "";
  els.aiModelInput.placeholder = prov?.default_model || "Default model";
  els.aiApiKeyInput.value = "";
  els.aiSecretStatus.textContent = formatSecretStatus(prov);
  els.aiClearSecretBtn.hidden = !hasStoredLocalSecret(prov);
}

function getProviderConfig(id) {
  return getAIProvider(id);
}

async function clearProviderSecret() {
  const id = state.aiSelectedProvider;
  setAITestStatus("");
  try {
    const res = await fetch("/api/v1/ai/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: id, clear_secret: true }),
    });
    const data = await res.json();
    if (!res.ok) {
      setAITestStatus(data.error || `Failed to clear credentials (HTTP ${res.status})`, "error");
      return;
    }
    state.aiSettings = data;
    renderAISettingsForm();
    renderChatSubtitle();
    setAITestStatus("Stored credentials cleared.", "ok");
  } catch {
    setAITestStatus("Failed to clear credentials.", "error");
  }
}

async function handleAISettingsSave(ev) {
  ev.preventDefault();
  setAITestStatus("");
  const id = state.aiSelectedProvider;
  const prov = getProviderConfig(id);
  const payload = {};
  let hasProviderChanges = false;

  if (id !== state.aiSettings?.active_provider) {
    payload.active_provider = id;
  }

  if (id === "bedrock") {
    const region = els.aiBedrockRegion.value.trim();
    const model = els.aiBedrockModel.value.trim();
    const authMode = document.querySelector('input[name="aws-auth-mode"]:checked')?.value || "api_key";

    if (region !== (prov?.region || "")) {
      payload.region = region;
      hasProviderChanges = true;
    }
    if (model !== (prov?.model || "")) {
      payload.model = model;
      hasProviderChanges = true;
    }
    if (authMode !== (prov?.aws_auth_mode || "api_key")) {
      payload.aws_auth_mode = authMode;
      hasProviderChanges = true;
    }

    if (authMode === "api_key") {
      const apiKey = els.aiBedrockApiKey.value.trim();
      if (apiKey) {
        payload.api_key = apiKey;
        hasProviderChanges = true;
      }
    } else if (authMode === "keys") {
      const accessKey = els.aiAwsAccessKey.value.trim();
      const secretKey = els.aiAwsSecretKey.value.trim();
      const sessionToken = els.aiAwsSessionToken.value.trim();
      if (accessKey) {
        payload.aws_access_key_id = accessKey;
        hasProviderChanges = true;
      }
      if (secretKey) {
        payload.aws_secret_access_key = secretKey;
        hasProviderChanges = true;
      }
      if (sessionToken) {
        payload.aws_session_token = sessionToken;
        hasProviderChanges = true;
      }
    } else if (authMode === "profile") {
      const profile = els.aiAwsProfile.value.trim();
      if (profile !== (prov?.aws_profile || "")) {
        payload.aws_profile = profile;
        hasProviderChanges = true;
      }
    }
  } else if (prov?.kind === "local" || id === "antigravity" || id === "claude_code" || id === "codex") {
    const binaryPath = els.aiBinaryPath.value.trim();
    if (binaryPath !== (prov?.binary_path || "")) {
      payload.binary_path = binaryPath;
      hasProviderChanges = true;
    }
  } else if (isLocalHTTPProvider(id, prov)) {
    const baseUrl = els.aiLocalHttpBaseUrl.value.trim();
    const model = els.aiLocalHttpModel.value.trim();
    const apiKey = els.aiLocalHttpApiKey.value.trim();
    if (baseUrl !== (prov?.base_url || "")) {
      payload.base_url = baseUrl;
      hasProviderChanges = true;
    }
    if (model !== (prov?.model || "")) {
      payload.model = model;
      hasProviderChanges = true;
    }
    if (apiKey) {
      payload.api_key = apiKey;
      hasProviderChanges = true;
    }
  } else {
    const model = els.aiModelInput.value.trim();
    const apiKey = els.aiApiKeyInput.value.trim();
    if (model !== (prov?.model || "")) {
      payload.model = model;
      hasProviderChanges = true;
    }
    if (apiKey) {
      payload.api_key = apiKey;
      hasProviderChanges = true;
    }
  }

  if (hasProviderChanges) {
    payload.provider = id;
  }

  if (Object.keys(payload).length === 0) {
    setAITestStatus("No changes to save.");
    return;
  }

  els.aiSaveBtn.disabled = true;
  try {
    const res = await fetch("/api/v1/ai/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      setAITestStatus(data.error || `Failed to save settings (HTTP ${res.status})`, "error");
      return;
    }
    state.aiSettings = data;
    renderAISettingsForm();
    renderChatSubtitle();
    setAITestStatus("Settings saved.", "ok");
  } catch {
    setAITestStatus("Failed to save settings.", "error");
  } finally {
    els.aiSaveBtn.disabled = false;
  }
}

async function handleAITest() {
  const id = state.aiSelectedProvider;
  els.aiTestBtn.disabled = true;
  setAITestStatus("Testing connection...");
  try {
    const res = await fetch("/api/v1/ai/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: id }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      setAITestStatus(data.message || data.error || `Test failed (HTTP ${res.status})`, "error");
      return;
    }
    if (Array.isArray(data.discovered_models) && data.discovered_models.length > 0) {
      state.aiDiscoveredModels[id] = data.discovered_models;
      if (state.aiSelectedProvider === id) {
        renderAIModelSuggestions(id, getProviderConfig(id));
      }
    }
    const latency = Number.isFinite(data.latency_ms) ? ` (${data.latency_ms} ms)` : "";
    const detail = data.message || data.model || "Connected";
    setAITestStatus(`Connected${latency}: ${detail}`, "ok");
  } catch {
    setAITestStatus("Connection test failed.", "error");
  } finally {
    els.aiTestBtn.disabled = false;
  }
}

function initAISettingsEvents() {
  els.aiSettingsMenu.addEventListener("beforetoggle", (ev) => {
    if (ev.newState === "open") {
      setAITestStatus("");
      if (!state.aiSettings) {
        fetchAISettings();
      } else {
        renderAISettingsForm();
      }
      if (!CSS.supports("anchor-name", "--a")) {
        const rect = els.aiSettingsTrigger.getBoundingClientRect();
        els.aiSettingsMenu.style.top = `${rect.bottom + 6}px`;
        els.aiSettingsMenu.style.right = `${Math.max(12, window.innerWidth - rect.right)}px`;
        els.aiSettingsMenu.style.left = "auto";
      }
    }
  });

  els.aiProviderSelect.addEventListener("change", () => {
    state.aiSelectedProvider = els.aiProviderSelect.value;
    setAITestStatus("");
    renderAISettingsForm();
  });

  document.querySelectorAll('input[name="aws-auth-mode"]').forEach((radio) => {
    radio.addEventListener("change", () => {
      if (radio.checked) {
        syncBedrockAuthModeUI(radio.value, getProviderConfig("bedrock"));
      }
    });
  });

  els.aiClearSecretBtn.addEventListener("click", clearProviderSecret);
  els.aiBedrockClearBtn.addEventListener("click", clearProviderSecret);
  els.aiBedrockKeysClearBtn.addEventListener("click", clearProviderSecret);
  els.aiLocalHttpClearBtn.addEventListener("click", clearProviderSecret);
  els.aiTestBtn.addEventListener("click", handleAITest);
  els.aiSettingsForm.addEventListener("submit", handleAISettingsSave);
}

function renderChatSubtitle() {
  if (!els.chatSubtitle) return;
  els.chatSubtitle.textContent = "";

  const scan = state.activeScan;
  const host = scan?.target?.fqdn || scan?.target?.ip || "";
  const port = scan?.target?.port || 443;
  const targetLabel = host ? `${host}:${port}` : "No active scan";

  const targetSpan = document.createElement("span");
  targetSpan.className = "mono";
  targetSpan.textContent = targetLabel;
  els.chatSubtitle.appendChild(targetSpan);

  const activeId = state.aiSettings?.active_provider;
  const prov = activeId ? getProviderConfig(activeId) : null;
  const ready = prov && (prov.configured || prov.available);

  const sep = document.createElement("span");
  sep.textContent = "·";
  els.chatSubtitle.appendChild(sep);

  if (ready) {
    const model = prov.model || prov.default_model || "";
    const provSpan = document.createElement("span");
    provSpan.textContent = model ? `${prov.label} · ${model}` : prov.label;
    els.chatSubtitle.appendChild(provSpan);
  } else {
    const configBtn = document.createElement("button");
    configBtn.type = "button";
    configBtn.className = "text-action";
    configBtn.textContent = "Configure AI";
    configBtn.addEventListener("click", () => {
      if (typeof els.aiSettingsMenu.showPopover === "function") {
        els.aiSettingsMenu.showPopover();
      }
    });
    els.chatSubtitle.appendChild(configBtn);
  }
}

function openChatDrawer() {
  clearTimeout(state.chatCloseTimer);
  state.chatOpen = true;
  els.chatBackdrop.hidden = false;
  els.aiChatDrawer.hidden = false;
  renderChatSubtitle();
  renderChatThread();

  requestAnimationFrame(() => {
    els.chatBackdrop.classList.add("is-open");
    els.aiChatDrawer.classList.add("is-open");
    els.chatInput.focus();
  });
}

function closeChatDrawer() {
  if (!state.chatOpen) return;
  state.chatOpen = false;
  els.chatBackdrop.classList.remove("is-open");
  els.aiChatDrawer.classList.remove("is-open");

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const delay = reduced ? 0 : 220;
  clearTimeout(state.chatCloseTimer);
  state.chatCloseTimer = setTimeout(() => {
    if (!state.chatOpen) {
      els.chatBackdrop.hidden = true;
      els.aiChatDrawer.hidden = true;
    }
  }, delay);
}

function setChatStreaming(streaming) {
  state.chatStreaming = streaming;
  els.chatSendBtn.textContent = streaming ? "Stop" : "Send";
  els.chatSendBtn.type = streaming ? "button" : "submit";
}

function getActiveChatMessages() {
  if (!state.activeScanId) return [];
  if (!state.chatHistory.has(state.activeScanId)) {
    state.chatHistory.set(state.activeScanId, []);
  }
  return state.chatHistory.get(state.activeScanId);
}

function appendInlineFormatted(parent, text) {
  const tokenRe = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  let lastIndex = 0;
  let match;
  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parent.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
    }
    const token = match[0];
    if (token.startsWith("`") && token.endsWith("`")) {
      const code = document.createElement("code");
      code.textContent = token.slice(1, -1);
      parent.appendChild(code);
    } else if (token.startsWith("**") && token.endsWith("**")) {
      const strong = document.createElement("strong");
      strong.textContent = token.slice(2, -2);
      parent.appendChild(strong);
    }
    lastIndex = tokenRe.lastIndex;
  }
  if (lastIndex < text.length) {
    parent.appendChild(document.createTextNode(text.slice(lastIndex)));
  }
}

function renderSafeMarkdown(text) {
  const frag = document.createDocumentFragment();
  const lines = String(text ?? "").replaceAll("\r\n", "\n").split("\n");
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trimStart().startsWith("```")) {
      const codeLines = [];
      i++;
      while (i < lines.length && !lines[i].trimStart().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      const pre = document.createElement("pre");
      pre.className = "chat-code-block";
      const code = document.createElement("code");
      code.textContent = codeLines.join("\n");
      pre.appendChild(code);
      frag.appendChild(pre);
      continue;
    }

    if (line.trim() === "") {
      i++;
      continue;
    }

    const headingMatch = /^(#{1,3})\s+(.*)$/.exec(line);
    if (headingMatch) {
      const tag = headingMatch[1].length <= 2 ? "h3" : "h4";
      const h = document.createElement(tag);
      appendInlineFormatted(h, headingMatch[2]);
      frag.appendChild(h);
      i++;
      continue;
    }

    if (/^\s*[-*]\s+/.test(line)) {
      const ul = document.createElement("ul");
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        const li = document.createElement("li");
        appendInlineFormatted(li, lines[i].replace(/^\s*[-*]\s+/, ""));
        ul.appendChild(li);
        i++;
      }
      frag.appendChild(ul);
      continue;
    }

    if (/^\s*\d+\.\s+/.test(line)) {
      const ol = document.createElement("ol");
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        const li = document.createElement("li");
        appendInlineFormatted(li, lines[i].replace(/^\s*\d+\.\s+/, ""));
        ol.appendChild(li);
        i++;
      }
      frag.appendChild(ol);
      continue;
    }

    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].trimStart().startsWith("```") &&
      !/^#{1,3}\s+/.test(lines[i]) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i])
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    const p = document.createElement("p");
    appendInlineFormatted(p, paraLines.join(" "));
    frag.appendChild(p);
  }

  return frag;
}

function createChatMessageElement(msg) {
  const wrap = document.createElement("div");
  if (msg.role === "user") {
    wrap.className = "chat-msg chat-msg-user";
    wrap.textContent = msg.content;
  } else if (msg.role === "error") {
    wrap.className = "chat-msg chat-msg-error";
    wrap.textContent = msg.content;
  } else {
    wrap.className = "chat-msg chat-msg-assistant";
    wrap.appendChild(renderSafeMarkdown(msg.content));
  }
  return wrap;
}

function renderChatThread() {
  const messages = getActiveChatMessages();
  els.chatStarters.hidden = messages.length > 0;
  els.chatMessages.textContent = "";
  messages.forEach((msg) => {
    els.chatMessages.appendChild(createChatMessageElement(msg));
  });
  els.chatThread.scrollTop = els.chatThread.scrollHeight;
}

async function sendChatMessage(rawPrompt) {
  const prompt = rawPrompt.trim();
  if (!prompt || state.chatStreaming) return;
  if (!state.activeScanId) {
    showToast("Open a scan report first");
    return;
  }

  const messages = getActiveChatMessages();
  messages.push({ role: "user", content: prompt });
  els.chatStarters.hidden = true;
  els.chatMessages.appendChild(createChatMessageElement({ role: "user", content: prompt }));

  const assistantMsg = { role: "assistant", content: "" };
  messages.push(assistantMsg);
  const assistantEl = createChatMessageElement(assistantMsg);
  els.chatMessages.appendChild(assistantEl);
  els.chatThread.scrollTop = els.chatThread.scrollHeight;

  const controller = new AbortController();
  state.chatAbortController = controller;
  setChatStreaming(true);

  const apiMessages = messages
    .filter((m) => (m.role === "user" || m.role === "assistant") && m.content !== "")
    .map((m) => ({ role: m.role, content: m.content }));

  try {
    const res = await fetch("/api/v1/ai/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({
        scan_id: state.activeScanId,
        provider: state.aiSettings?.active_provider || state.aiSelectedProvider,
        messages: apiMessages,
      }),
    });

    if (!res.ok) {
      let errMsg = `Request failed (HTTP ${res.status})`;
      try {
        const errData = await res.json();
        if (errData.error) errMsg = errData.error;
      } catch {
        // ignore non-JSON error body
      }
      throw new Error(errMsg);
    }

    if (!res.body) {
      throw new Error("Streaming response unavailable.");
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let eventName = "message";
    let dataLines = [];

    const dispatchEvent = () => {
      if (dataLines.length === 0) return;
      const rawData = dataLines.join("\n");
      const currentEvent = eventName;
      eventName = "message";
      dataLines = [];

      let parsed = null;
      try {
        parsed = JSON.parse(rawData);
      } catch {
        return;
      }

      if (currentEvent === "delta" && typeof parsed.text === "string") {
        assistantMsg.content += parsed.text;
        assistantEl.textContent = "";
        assistantEl.appendChild(renderSafeMarkdown(assistantMsg.content));
        els.chatThread.scrollTop = els.chatThread.scrollHeight;
      } else if (currentEvent === "error") {
        const errText = parsed.error || "Assistant error";
        assistantEl.className = "chat-msg chat-msg-error";
        assistantEl.textContent = errText;
        assistantMsg.role = "error";
        assistantMsg.content = errText;
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";

      for (const line of lines) {
        if (line === "") {
          dispatchEvent();
        } else if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
    }
    if (dataLines.length > 0) {
      dispatchEvent();
    }
  } catch (err) {
    if (err.name === "AbortError") {
      if (!assistantMsg.content) {
        messages.pop();
        assistantEl.remove();
      }
    } else {
      const errText = err.message || "Failed to reach AI assistant.";
      assistantEl.className = "chat-msg chat-msg-error";
      assistantEl.textContent = errText;
      assistantMsg.role = "error";
      assistantMsg.content = errText;
    }
  } finally {
    if (state.chatAbortController === controller) {
      state.chatAbortController = null;
      setChatStreaming(false);
    }
  }
}

function initChatEvents() {
  els.askAiBtn.addEventListener("click", () => {
    if (state.chatOpen) {
      closeChatDrawer();
    } else {
      openChatDrawer();
    }
  });

  els.chatBackdrop.addEventListener("click", closeChatDrawer);
  els.chatCloseBtn.addEventListener("click", closeChatDrawer);

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && state.chatOpen) {
      closeChatDrawer();
    }
  });

  els.chatClearBtn.addEventListener("click", () => {
    if (state.chatAbortController) {
      state.chatAbortController.abort();
      state.chatAbortController = null;
      setChatStreaming(false);
    }
    if (state.activeScanId) {
      state.chatHistory.set(state.activeScanId, []);
    }
    renderChatThread();
  });

  els.chatThread.querySelectorAll(".chat-starter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      sendChatMessage(btn.dataset.prompt || btn.textContent);
    });
  });

  els.chatInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      if (!state.chatStreaming) {
        const val = els.chatInput.value;
        els.chatInput.value = "";
        sendChatMessage(val);
      }
    }
  });

  els.chatSendBtn.addEventListener("click", () => {
    if (state.chatStreaming && state.chatAbortController) {
      state.chatAbortController.abort();
    }
  });

  els.chatForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (state.chatStreaming) return;
    const val = els.chatInput.value;
    els.chatInput.value = "";
    sendChatMessage(val);
  });
}

initTheme();
initEvents();
fetchHealth();
fetchQueue();
fetchHistory();
fetchAISettings();
connectQueueEvents();

const initialScanId = getScanIdFromHash();
if (initialScanId) {
  loadScan(initialScanId, []);
}
