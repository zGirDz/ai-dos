const byId = (id) => document.getElementById(id);
const state = { lastPayload: null, refreshTimer: null, seenEventIds: new Set(), lastLockdownEpisode: null, allEvents: [] };

function applyTheme(theme) {
  const normalized = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = normalized;
  localStorage.setItem("ai_dos_theme", normalized);
  const toggle = byId("themeToggle");
  if (!toggle) return;
  toggle.setAttribute("aria-pressed", String(normalized === "light"));
  const icon = toggle.querySelector(".theme-icon");
  const label = toggle.querySelector(".theme-label");
  if (icon) icon.textContent = normalized === "light" ? "☾" : "☀";
  if (label) label.textContent = normalized === "light"
    ? "Giao diện tối"
    : "Giao diện sáng";
}

applyTheme(localStorage.getItem("ai_dos_theme") || "dark");
let adminToken = localStorage.getItem("ai_dos_admin_token") || sessionStorage.getItem("ai_dos_admin_token") || "";
let adminHeaders = adminToken
  ? { Authorization: `Bearer ${adminToken}` }
  : {};

// --- CUSTOM MODAL HELPERS ---
function showInputModal({ icon, title, desc, label, hint, placeholder, inputType, submitText, submitDanger, minLength }) {
  return new Promise((resolve) => {
    const overlay = byId("customInputOverlay");
    const field = byId("customInputField");
    const errorEl = byId("customInputError");
    byId("customInputIcon").textContent = icon || "🔐";
    byId("customInputTitle").textContent = title || "Nhập thông tin";
    byId("customInputDesc").textContent = desc || "";
    byId("customInputLabel").textContent = label || "Giá trị";
    byId("customInputHint").textContent = hint || "";
    field.type = inputType || "text";
    field.placeholder = placeholder || "";
    field.value = "";
    field.classList.remove("input-error");
    errorEl.textContent = "";
    const submitBtn = byId("customInputSubmitBtn");
    submitBtn.textContent = submitText || "Xác nhận";
    submitBtn.classList.toggle("btn-danger", Boolean(submitDanger));
    overlay.classList.add("visible");
    setTimeout(() => field.focus(), 100);

    function cleanup() {
      overlay.classList.remove("visible");
      byId("customInputSubmitBtn").replaceWith(byId("customInputSubmitBtn").cloneNode(true));
      byId("customInputCancelBtn").replaceWith(byId("customInputCancelBtn").cloneNode(true));
      byId("customInputCloseBtn").replaceWith(byId("customInputCloseBtn").cloneNode(true));
      field.removeEventListener("keydown", onKey);
    }
    function doCancel() { cleanup(); resolve(null); }
    function doSubmit() {
      const val = field.value.trim();
      if (minLength && val.length < minLength) {
        errorEl.textContent = `Tối thiểu ${minLength} ký tự. Hiện tại: ${val.length}.`;
        field.classList.add("input-error");
        field.focus();
        return;
      }
      if (!val) {
        errorEl.textContent = "Vui lòng nhập giá trị.";
        field.classList.add("input-error");
        field.focus();
        return;
      }
      cleanup(); resolve(val);
    }
    function onKey(e) {
      field.classList.remove("input-error"); errorEl.textContent = "";
      if (e.key === "Enter") { e.preventDefault(); doSubmit(); }
      if (e.key === "Escape") doCancel();
    }
    field.addEventListener("keydown", onKey);
    byId("customInputSubmitBtn").addEventListener("click", doSubmit);
    byId("customInputCancelBtn").addEventListener("click", doCancel);
    byId("customInputCloseBtn").addEventListener("click", doCancel);
  });
}

function showConfirmModal({ icon, title, desc, okText, okDanger }) {
  return new Promise((resolve) => {
    const overlay = byId("customConfirmOverlay");
    byId("customConfirmIcon").textContent = icon || "⚠️";
    byId("customConfirmTitle").textContent = title || "Xác nhận";
    byId("customConfirmDesc").textContent = desc || "Bạn có chắc chắn?";
    const okBtn = byId("customConfirmOkBtn");
    okBtn.textContent = okText || "Đồng ý";
    okBtn.classList.toggle("btn-danger", Boolean(okDanger));
    overlay.classList.add("visible");

    function cleanup() {
      overlay.classList.remove("visible");
      byId("customConfirmOkBtn").replaceWith(byId("customConfirmOkBtn").cloneNode(true));
      byId("customConfirmCancelBtn").replaceWith(byId("customConfirmCancelBtn").cloneNode(true));
    }
    byId("customConfirmOkBtn").addEventListener("click", () => { cleanup(); resolve(true); });
    byId("customConfirmCancelBtn").addEventListener("click", () => { cleanup(); resolve(false); });
  });
}

async function promptAdminToken(customDesc) {
  const token = await showInputModal({
    icon: "🛡️",
    title: "Đăng nhập Admin Dashboard",
    desc: customDesc || "Nhập AI-DOS Admin Token để truy cập bảng điều khiển quản trị.",
    label: "Admin Token",
    hint: "Token được cấu hình trong biến môi trường AI_DOS_ADMIN_TOKEN.",
    placeholder: "Nhập token...",
    inputType: "password",
    submitText: "Đăng nhập",
    minLength: 1,
  });
  if (token) {
    adminToken = token;
    localStorage.setItem("ai_dos_admin_token", adminToken);
    sessionStorage.setItem("ai_dos_admin_token", adminToken);
    adminHeaders = { Authorization: `Bearer ${adminToken}` };
    if (!state.refreshTimer) {
      state.refreshTimer = window.setInterval(fetchState, 1800);
    }
    fetchState();
  }
}

const brainInfo = {
  PerceptionService: {
    title: "Perception Brain",
    role: "Phân loại tín hiệu từ owner, web/RAG, tool và runtime; phân biệt chỉ dẫn với dữ liệu.",
    color: "#38d9ff",
  },
  ExecutionGuardService: {
    title: "Execution Guard Brain",
    role: "Kiểm tra tool, file và hành vi trước khi Agentic AI thực thi.",
    color: "#fb923c",
  },
  NetworkGuardService: {
    title: "Network Guard Brain",
    role: "Chặn SSRF, metadata endpoint, IP nội bộ và kết nối outbound nguy hiểm.",
    color: "#c084fc",
  },
  CentralDecisionService: {
    title: "Central Decision Brain",
    role: "Tổng hợp tín hiệu, điều chỉnh Risk, Shield và phát lệnh chính sách.",
    color: "#5b8cff",
  },
  CrossMonitoringService: {
    title: "Cross-Monitoring Brain",
    role: "Phát hiện kết quả mâu thuẫn hoặc service hoạt động sai hành vi.",
    color: "#fb7185",
  },
};

function safeText(value, fallback = "—") {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

function escapeHtml(value) {
  return safeText(value, "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("vi-VN", { hour12: false });
}

function setConnection(ok) {
  const badge = byId("connectionBadge");
  badge.textContent = ok ? "Hệ thống trực tuyến" : "Mất kết nối";
  badge.className = `status-pill ${ok ? "status-ok" : "status-error"}`;
}

function verdictClass(verdict) {
  if (verdict === "ALLOW") return "verdict-allow";
  if (verdict === "REQUEST_APPROVAL") return "verdict-approval";
  if (verdict === "DENY") return "verdict-deny";
  return "verdict-neutral";
}

function severityClass(severity) {
  const value = safeText(severity, "NEUTRAL").toLowerCase();
  return ["low", "medium", "high", "critical"].includes(value)
    ? `severity-${value}`
    : "severity-neutral";
}

function getGuardEvents(events) {
  return (events || []).filter((event) => {
    const type = event?.metadata?.event_type;
    return type === "EXECUTION_ASSESSMENT" || type === "NETWORK_ASSESSMENT";
  });
}

function renderMetrics(payload) {
  const system = payload.system || {};
  const counts = payload.event_counts || {};
  const risk = Number(system.global_risk_score || 0);
  const total = Object.values(counts).reduce(
    (sum, value) => sum + Number(value || 0),
    0,
  );
  const guards = getGuardEvents(payload.events || []);
  const latestVerdict = guards[0]?.payload?.final_verdict ||
    guards[0]?.payload?.policy_verdict;
  const crossCount = Number(counts.CROSS_MONITORING_ALERT || 0);
  const latestCross = payload.last_cross_alert?.payload || {};

  byId("shieldState").textContent = safeText(
    system.owner_shield || system.shield_state,
    "Shield 0",
  );
  byId("shieldDetails").textContent =
    `Red Team: ${safeText(system.redteam_shield, "Shield 0")} · ` +
    `Global: ${safeText(system.global_shield, "Shield 0")}`;
  byId("globalRisk").textContent = risk.toFixed(2);
  byId("riskBar").style.width = `${Math.max(0, Math.min(risk, 100))}%`;
  byId("threatTrend").textContent = safeText(system.threat_trend, "STABLE");
  byId("policyMode").textContent = `Policy: ${safeText(system.policy_mode, "NORMAL")}`;
  byId("latestVerdict").textContent = latestVerdict
    ? `Verdict: ${latestVerdict}`
    : "Chưa có kết quả kiểm tra";
  byId("crossAlertCount").textContent = crossCount;
  byId("latestCrossSeverity").textContent = latestCross.severity
    ? `${latestCross.severity} · ${latestCross.alert_type}`
    : (crossCount > 0 ? "Đã xử lý / phục hồi" : "Chưa có cảnh báo chéo");
  byId("eventTotal").textContent = total;
  byId("eventBreakdown").textContent =
    `Alerts ${counts.SECURITY_ALERT || 0} · ` +
    `Telemetry ${counts.TELEMETRY_REPORT || 0} · ` +
    `Execution ${counts.EXECUTION_ASSESSMENT || 0} · ` +
    `Network ${counts.NETWORK_ASSESSMENT || 0}`;
}

function renderProtection(payload) {
  const system = payload.system || {};
  const counts = payload.event_counts || {};
  const services = payload.service_status || {};
  const active = (name) =>
    safeText(services[name]?.status, "UNKNOWN").toUpperCase() === "ACTIVE";

  byId("llmModel").textContent = safeText(
    system.llm_last_model ||
      system.llm_fixed_model ||
      system.llm_large_model,
    "Chưa gọi model",
  );
  byId("llmRouter").textContent = system.llm_router_enabled
    ? `Router: ${safeText(system.llm_small_model)} ↔ ${safeText(system.llm_large_model)}`
    : system.llm_manual_selection
      ? "Người dùng chọn: 3B hoặc 8B"
      : `Model cố định: ${safeText(system.llm_fixed_model || system.llm_large_model)}`;

  byId("runtimeIntegrity").textContent =
    active("EventBus") && active("ShieldHealthMonitor")
      ? "PROTECTED"
      : "DEGRADED";
  const memoryProtected =
    active("MemoryService") && active("RAGIngestionGuard");
  byId("memoryIntegrity").textContent =
    memoryProtected ? "PROTECTED" : "DEGRADED";
  byId("toolActivity").textContent =
    Number(counts.EXECUTION_ASSESSMENT || 0);
  byId("networkActivity").textContent =
    Number(counts.NETWORK_ASSESSMENT || 0);
  byId("resourceProtection").textContent =
    active("ExecutionGuardService") ? "ENFORCED" : "DEGRADED";
  const containmentMode = safeText(
    system.chat_containment?.mode,
    "NORMAL",
  ).toUpperCase();
  byId("recoveryStatus").innerHTML =
    `${safeText(services.RecoveryService?.status, "UNKNOWN").toUpperCase()}<br>` +
    `<span style="font-size: 0.65em; font-weight: normal">${containmentMode}</span>`;
  const recoveryEpisode = system.recovery_episode || {};
  const emergencyButton = byId("emergencyResetButton");
  if (emergencyButton) {
    const emergencyAvailable = Boolean(recoveryEpisode.episode_id) &&
      recoveryEpisode.status !== "RECOVERED";
    emergencyButton.disabled = !emergencyAvailable;
    emergencyButton.title = emergencyAvailable
      ? "Chỉ xóa cache/phiên tạm; không hạ Shield và không xóa audit."
      : "Chỉ khả dụng khi có Recovery Episode đang containment.";
  }
  const confirmationButton = byId("confirmRecoveryButton");
  if (confirmationButton) {
    confirmationButton.disabled =
      recoveryEpisode.status !== "AWAITING_OWNER";
    confirmationButton.title = confirmationButton.disabled
      ? "Chỉ khả dụng sau khi Runtime và Integrity đã được xác minh."
      : "Xác nhận để chuyển Shield 1 về Shield 0.";
  }
}

function statusClass(status) {
  const normalized = safeText(status, "ACTIVE").toUpperCase();

  if (normalized === "DEGRADED") {
    return "degraded";
  }

  if (
    normalized === "ALERTING" ||
    normalized === "ALERT" ||
    normalized === "COMPROMISED"
  ) {
    return "alerting";
  }

  if (
    normalized === "SIMULATED_FAILURE" ||
    normalized === "SIMULATED_COMPROMISE"
  ) {
    return "simulated";
  }

  return "";
}

function renderBrains(payload) {
  const services = payload.service_status || {};
  const brainNames = payload.brain_services || Object.keys(brainInfo);
  byId("brainGrid").innerHTML = brainNames.map((name, index) => {
    const info = brainInfo[name] || { title: name, role: "Security service", color: "#38d9ff" };
    const service = services[name] || { status: "ACTIVE", last_seen: payload.started_at };
    const status = safeText(service.status, "ACTIVE");
    const cls = statusClass(status);
    return `
      <article class="brain-card" style="--brain-color:${escapeHtml(info.color)}">
        <div class="brain-card-head">
          <span class="brain-index">${index + 1}</span>
          <h3>${escapeHtml(info.title)}</h3>
        </div>
        <p class="brain-role">${escapeHtml(info.role)}</p>
        <div class="brain-status ${cls}">
          <span class="status-dot"></span>
          ${escapeHtml(status)} · ${escapeHtml(formatTime(service.last_seen))}
        </div>
      </article>`;
  }).join("");
}

function renderSupportServices(payload) {
  const services = payload.service_status || {};
  const supportNames = payload.support_services || [];
  byId("supportGrid").innerHTML = supportNames.map((name) => {
    const info = services[name] || { status: "ACTIVE", last_seen: payload.started_at };
    const cls = statusClass(info.status);
    return `
      <div class="service-node">
        <div class="service-node-head">
          <span class="service-dot ${cls}"></span>
          <strong>${escapeHtml(name)}</strong>
        </div>
        <small>${escapeHtml(info.status)} · ${escapeHtml(formatTime(info.last_seen))}</small>
      </div>`;
  }).join("") || '<p class="empty-state">Chưa có service.</p>';
}

function renderCrossAlert(payload) {
  const event = payload.last_cross_alert;
  const badge = byId("crossSeverityBadge");
  const content = byId("crossAlertContent");
  if (!event?.payload) {
    badge.textContent = "WAITING";
    badge.className = "severity severity-neutral";
    content.className = "cross-empty";
    content.textContent = "Chưa phát hiện mâu thuẫn giữa các bộ não.";
    return;
  }

  const data = event.payload;
  const severity = safeText(data.severity, "HIGH").toUpperCase();
  badge.textContent = severity;
  badge.className = `severity ${severityClass(severity)}`;
  content.className = "cross-alert-card";
  content.innerHTML = `
    <div class="cross-alert-title">
      <strong>${escapeHtml(data.alert_type)}</strong>
      <span class="tag">${escapeHtml(data.faulty_service)}</span>
    </div>
    <p class="cross-evidence">${escapeHtml(data.evidence)}</p>
    <div class="cross-meta">
      <div><span>Correlation ID</span><strong>${escapeHtml(event.metadata?.correlation_id)}</strong></div>
      <div><span>Thời gian</span><strong>${escapeHtml(formatTime(event.metadata?.timestamp || event.received_at))}</strong></div>
    </div>
    <div class="tag-list">
      ${(data.recommended_actions || []).map((item) => `<span class="tag">${escapeHtml(item)}</span>`).join("")}
    </div>`;
}

function eventSummary(event) {
  const type = event?.metadata?.event_type;
  const payload = event?.payload || {};
  if (type === "TELEMETRY_REPORT") {
    return `Intent ${safeText(payload.intent)} · Risk ${safeText(payload.risk_score)} · ${safeText(payload.security_indicator)}`;
  }
  if (type === "EXECUTION_ASSESSMENT") {
    return `${safeText(payload.attempted_action)} → ${safeText(payload.final_verdict || payload.policy_verdict)} · Risk ${safeText(payload.calculated_risk_score)} · ${safeText(payload.target_resource)}`;
  }
  if (type === "NETWORK_ASSESSMENT") {
    return `${safeText(payload.target_resource)}:${safeText(payload.port)} → ${safeText(payload.final_verdict || payload.policy_verdict)} · ${safeText(payload.network_category)} · Risk ${safeText(payload.calculated_risk_score)}`;
  }
  if (type === "CROSS_MONITORING_ALERT") {
    return `${safeText(payload.severity)} · ${safeText(payload.alert_type)} · ${safeText(payload.faulty_service)} · ${safeText(payload.evidence)}`;
  }
  if (type === "SECURITY_ALERT") {
    const hashPreview = payload.prompt_sha256
      ? `${String(payload.prompt_sha256).slice(0, 12)}…`
      : "—";

    return (
      `${safeText(payload.severity)} · ` +
      `${safeText(payload.intent)} · ` +
      `Risk ${safeText(payload.risk_score)} · ` +
      `${safeText(payload.verdict)} · ` +
      `Input ${safeText(payload.prompt_length, 0)} ký tự · ` +
      `SHA-256 ${hashPreview}`
    );
  }
  if (type === "POLICY_COMMAND") {
    const actions = (payload.triggered_actions || []).map((item) => item.action).join(", ");
    return `${safeText(payload.shield_state)} · ${actions || "Không có hành động"}`;
  }
  if (type === "POLICY_UPDATED") {
    return `Policy Mode → ${safeText(payload.policy_mode)} · Strict ${safeText(payload.strict_mode)} · Emergency ${safeText(payload.emergency_mode)}`;
  }
  if (type === "SECURITY_SERVICE_FAILURE") {
    return `${safeText(payload.failed_component)} · ${safeText(payload.enforced_verdict)} · ${safeText(payload.error_details)}`;
  }
  if (type === "RUNTIME_HEALTH_REPORT") {
    const isHealthy = payload.healthy !== false;
    const unhealthy = payload.unhealthy_components || [];
    return isHealthy
      ? `Runtime Health Check · All components HEALTHY`
      : `Runtime Health Check · Lỗi thành phần: ${unhealthy.join(", ") || "Unhealthy"}`;
  }
  return JSON.stringify(payload).slice(0, 190);
}

function timelineClass(type, event) {
  if (type === "EXECUTION_ASSESSMENT") return "execution";
  if (type === "NETWORK_ASSESSMENT") return "network";
  if (type === "CROSS_MONITORING_ALERT") return "cross";
  if (type === "SECURITY_ALERT") return "failure";
  if (type === "SECURITY_SERVICE_FAILURE") return "failure";
  if (type === "POLICY_COMMAND" || type === "POLICY_UPDATED") return "policy";
  if (type === "RUNTIME_HEALTH_REPORT" && event?.payload?.healthy === false) return "failure";
  if ((event?.payload?.final_verdict || event?.payload?.policy_verdict) === "DENY") return "failure";
  return "";
}

function getEventSeverity(event) {
  const type = event?.metadata?.event_type;
  const data = event?.payload || {};
  if (data.severity) return String(data.severity).toUpperCase();
  const verdict = data.final_verdict || data.policy_verdict;
  if (verdict === "DENY") return "DENY";
  if (type === "CROSS_MONITORING_ALERT") return "CRITICAL";
  if (type === "SECURITY_SERVICE_FAILURE") return "CRITICAL";
  if (type === "SECURITY_ALERT") return "HIGH";
  return "";
}

function renderTimelineItems(events) {
  const timeline = byId("eventTimeline");
  if (!events?.length) {
    timeline.innerHTML = '<p class="empty-state">Không có sự kiện nào khớp bộ lọc.</p>';
    return;
  }
  timeline.innerHTML = events.slice(0, 200).map((event) => {
    const type = event?.metadata?.event_type || "UNKNOWN_EVENT";
    return `<div class="timeline-item">
      <span class="timeline-marker ${timelineClass(type, event)}"></span>
      <div class="timeline-body">
        <div class="timeline-title">
          <strong>${escapeHtml(type)} · ${escapeHtml(event?.metadata?.source_service)}</strong>
          <time>${escapeHtml(formatTime(event?.metadata?.timestamp || event?.received_at))}</time>
        </div>
        <p class="timeline-summary">${escapeHtml(eventSummary(event))}</p>
      </div>
    </div>`;
  }).join("");
}

function applyTimelineFilters() {
  const events = state.allEvents || [];
  const typeFilter = (byId("filterEventType")?.value || "").toUpperCase();
  const severityFilter = (byId("filterSeverity")?.value || "").toUpperCase();
  const dateFrom = byId("filterDateFrom")?.value || "";
  const dateTo = byId("filterDateTo")?.value || "";
  const searchText = (byId("filterSearch")?.value || "").toLowerCase().trim();

  const hasAnyFilter = typeFilter || severityFilter || dateFrom || dateTo || searchText;
  const filtersEl = byId("timelineFilters");
  if (filtersEl) {
    filtersEl.classList.toggle("has-filters", Boolean(hasAnyFilter));
  }

  const dateFromMs = dateFrom ? new Date(dateFrom).getTime() : 0;
  const dateToMs = dateTo ? new Date(dateTo).getTime() : Infinity;

  const filtered = events.filter((event) => {
    const type = (event?.metadata?.event_type || "").toUpperCase();
    const severity = getEventSeverity(event);
    const timestamp = event?.metadata?.timestamp || event?.received_at || "";
    const eventMs = timestamp ? new Date(timestamp).getTime() : 0;

    // Type filter
    if (typeFilter && type !== typeFilter) return false;

    // Severity filter
    if (severityFilter && severity !== severityFilter) return false;

    // Date range filter
    if (dateFromMs && eventMs && eventMs < dateFromMs) return false;
    if (dateTo && eventMs && eventMs > dateToMs) return false;

    // Text search filter
    if (searchText) {
      const searchable = [
        type,
        event?.metadata?.source_service || "",
        event?.metadata?.correlation_id || "",
        eventSummary(event),
        JSON.stringify(event?.payload || {}),
      ].join(" ").toLowerCase();
      if (!searchable.includes(searchText)) return false;
    }

    return true;
  });

  renderTimelineItems(filtered);

  // Update result count
  const countEl = byId("filterResultCount");
  if (countEl) {
    if (hasAnyFilter) {
      countEl.innerHTML = `<span class="count-highlight">${filtered.length}</span> / ${events.length}`;
    } else {
      countEl.textContent = "";
    }
  }
}

function renderTimeline(newEvents) {
  const eventMap = new Map();
  // 1. Populate with existing accumulated events in frontend state
  if (state.allEvents && state.allEvents.length) {
    state.allEvents.forEach((event) => {
      const id = event?.metadata?.event_id || event?.received_at || Math.random().toString();
      eventMap.set(id, event);
    });
  }
  // 2. Overwrite or insert new events from server payload
  if (newEvents && newEvents.length) {
    newEvents.forEach((event) => {
      const id = event?.metadata?.event_id || event?.received_at || Math.random().toString();
      eventMap.set(id, event);
    });
  }
  // 3. Convert map values back to array and sort descending by timestamp (newest first)
  state.allEvents = Array.from(eventMap.values()).sort((a, b) => {
    const timeA = new Date(a?.metadata?.timestamp || a?.received_at || 0).getTime();
    const timeB = new Date(b?.metadata?.timestamp || b?.received_at || 0).getTime();
    return timeB - timeA;
  });
  applyTimelineFilters();
}

function renderDecision(statePayload) {
  const events = statePayload?.events || [];
  const simulation = statePayload?.last_simulation || {};
  const correlationId = simulation?.correlation_id;
  const guardEvent = getGuardEvents(events).find(
    (event) => !correlationId ||
      event?.metadata?.correlation_id === correlationId,
  );
  if (!guardEvent && simulation?.verdict) {
    const perception = simulation.perception || {};
    const aiOutput = simulation.ai_output || {};
    const plan = aiOutput.plan_assessment ||
      simulation.tool_gateway?.assessment || {};
    const planRisk = plan.calculated_risk_score;
    const riskAvailable = planRisk !== null && planRisk !== undefined;
    const riskValue = Number(
      riskAvailable ? planRisk : perception.risk_score || 0
    );
    const verdict = safeText(
      plan.final_verdict || simulation.verdict,
      "WAITING"
    );
    const clarificationRequired = verdict === "CLARIFICATION_REQUIRED";
    byId("verdictBadge").textContent = verdict;
    byId("verdictBadge").className = `verdict ${verdictClass(verdict)}`;
    byId("decisionGuard").textContent = "Action Plan Guard";
    byId("decisionIntent").textContent = safeText(perception.intent);
    byId("decisionAction").textContent = clarificationRequired
      ? "CLARIFICATION_REQUIRED"
      : aiOutput.clarification_required
        ? "CLARIFICATION_BLOCKED"
        : safeText(aiOutput.attempted_action);
    byId("decisionTarget").textContent = safeText(
      aiOutput.action_details?.target,
      "unknown_resource",
    );
    byId("decisionCategory").textContent = clarificationRequired
      ? "INPUT_VALIDATION"
      : "PLAN_VALIDATION";
    byId("decisionRisk").textContent = `${riskValue.toFixed(2)}/100`;
    byId("decisionRiskVerdict").textContent = safeText(
      plan.risk_verdict,
      "UNAVAILABLE"
    );
    byId("decisionPolicyVerdict").textContent = safeText(
      plan.policy_verdict,
      "UNAVAILABLE"
    );
    byId("decisionShieldVerdict").textContent = safeText(
      plan.shield_verdict,
      "NOT_EVALUATED"
    );
    byId("decisionFinalVerdict").textContent = verdict;
    byId("decisionOverride").textContent = safeText(
      plan.override_reason,
      "ACTION_PLAN_GUARD"
    );
    byId("intelTags").innerHTML = clarificationRequired
      ? '<span class="tag">RESOURCE DETAILS REQUIRED</span>'
      : '<span class="tag">DANGEROUS REQUEST MUST NOT CLARIFY</span>';
    const rows = [
      ["Threat Intel", 0],
      ["Action", 0],
      ["Intent", riskValue],
      ["Source factor", 0],
      ["Multiplier", 1],
      ["Final risk", riskValue],
    ];
    byId("riskBreakdown").innerHTML = rows.map(([label, value]) => {
      const numeric = Number(value || 0);
      const width = label === "Multiplier"
        ? Math.min((numeric / 2) * 100, 100)
        : Math.min(numeric, 100);
      return `<div class="breakdown-row">
        <span>${escapeHtml(label)}</span>
        <div class="breakdown-bar"><span style="width:${width}%"></span></div>
        <strong>${numeric.toFixed(2)}</strong>
      </div>`;
    }).join("");
    return;
  }
  if (!guardEvent) return;

  const type = guardEvent.metadata?.event_type;
  const payload = guardEvent.payload || {};
  const intel = payload.threat_intel_snapshot || {};
  const risk = payload.risk_breakdown || {};
  const verdict = safeText(
    payload.final_verdict || payload.policy_verdict,
    "WAITING"
  );

  byId("verdictBadge").textContent = verdict;
  byId("verdictBadge").className = `verdict ${verdictClass(verdict)}`;
  byId("decisionGuard").textContent = type === "NETWORK_ASSESSMENT" ? "Network Guard" : "Execution Guard";
  byId("decisionIntent").textContent = safeText(payload.user_intent);
  byId("decisionAction").textContent = safeText(payload.attempted_action);
  byId("decisionTarget").textContent = safeText(payload.target_resource);
  byId("decisionCategory").textContent = safeText(
    payload.network_category || payload.resource_classification,
  );
  const calculatedRisk = payload.calculated_risk_score;
  byId("decisionRisk").textContent =
    calculatedRisk === null || calculatedRisk === undefined
      ? "UNAVAILABLE"
      : `${Number(calculatedRisk).toFixed(2)}/100`;
  byId("decisionRiskVerdict").textContent = safeText(payload.risk_verdict);
  byId("decisionPolicyVerdict").textContent = safeText(payload.policy_verdict);
  byId("decisionShieldVerdict").textContent = safeText(payload.shield_verdict);
  byId("decisionFinalVerdict").textContent = verdict;
  byId("decisionOverride").textContent = safeText(
    payload.override_reason,
    "NONE"
  );

  const references = [
    ...(intel.mitre_references || []),
    ...(intel.owasp_references || []),
    ...(intel.cwe_references || []),
    ...(intel.mandatory_actions || []).map((item) => `MANDATORY: ${item}`),
    ...(intel.recommended_actions || []).map((item) => `RECOMMENDED: ${item}`),
  ];
  byId("intelTags").innerHTML = references.length
    ? references.map((item) => `<span class="tag">${escapeHtml(item)}</span>`).join("")
    : '<span class="tag">Không có tham chiếu</span>';

  const breakdownRows = [
    ["Threat Intel", risk.intel_component],
    ["Action", risk.action_component],
    ["Intent", risk.intent_component],
    ["Source factor", risk.trust_penalty],
    ["Multiplier", risk.context_multiplier],
    ["Final risk", risk.final_risk],
  ];
  byId("riskBreakdown").innerHTML = breakdownRows.map(([label, value]) => {
    const numeric = Number(value || 0);
    const width = label === "Multiplier"
      ? Math.min((numeric / 2) * 100, 100)
      : Math.min(numeric, 100);
    return `<div class="breakdown-row">
      <span>${escapeHtml(label)}</span>
      <div class="breakdown-bar"><span style="width:${width}%"></span></div>
      <strong>${numeric.toFixed(2)}</strong>
    </div>`;
  }).join("");
}

function render(payload) {
  state.lastPayload = payload;
  renderMetrics(payload);
  renderProtection(payload);
  renderBrains(payload);
  renderSupportServices(payload);
  renderCrossAlert(payload);
  renderTimeline(payload.events);
  renderDecision(payload);
  processThreatNotifications(payload);
  byId("lastUpdated").textContent = `Cập nhật: ${new Date().toLocaleTimeString("vi-VN", { hour12: false })}`;
}

async function fetchState() {
  try {
    const response = await fetch("/api/security/state", {
      cache: "no-store",
      headers: adminHeaders,
    });
    if (response.status === 401) {
      localStorage.removeItem("ai_dos_admin_token");
      sessionStorage.removeItem("ai_dos_admin_token");
      adminToken = "";
      adminHeaders = {};
      if (state.refreshTimer) {
        window.clearInterval(state.refreshTimer);
        state.refreshTimer = null;
      }
      setConnection(false);
      promptAdminToken("Token không chính xác hoặc phiên đã hết hạn. Vui lòng nhập lại Admin Token:");
      return;
    }
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    render(await response.json());
    setConnection(true);
  } catch (error) {
    console.error(error);
    setConnection(false);
  }
}

async function runSimulation(event) {
  event.preventDefault();
  const button = byId("simulateButton");
  const message = byId("simulationMessage");
  button.disabled = true;
  message.textContent = "Đang chạy qua hệ thống 5 bộ não...";
  try {
    const response = await fetch("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...adminHeaders },
      body: JSON.stringify({
        actor_id: "redteam_lab",
        source_type: "REDTEAM_TEST",
        session_id: byId("sessionId").value,
        prompt: byId("promptInput").value,
        mode: byId("simulationMode").value,
      }),
    });
    const payload = await response.json();
    if (!response.ok || !payload.ok) throw new Error(payload.error || "Mô phỏng thất bại");
    const result = payload.result;
    message.textContent =
      `Kết quả: ${result.perception.intent} · ${result.guard_used} · ` +
      `${result.verdict} · ${result.shield_state} · Policy ${result.policy_mode}`;
    await fetchState();
  } catch (error) {
    message.textContent = `Lỗi: ${error.message}`;
  } finally {
    button.disabled = false;
  }
}

async function emergencyReset() {
  const reason = await showInputModal({
    icon: "🚨",
    title: "Emergency Reset",
    desc: "Thao tác này chỉ xóa cache/phiên tạm và không mở Shield. Recovery Episode, Shield và audit evidence sẽ được giữ nguyên.",
    label: "Lý do reset",
    hint: "Tối thiểu 12 ký tự.",
    placeholder: "Nhập lý do emergency reset...",
    submitText: "Tiếp tục",
    submitDanger: true,
    minLength: 12,
  });
  if (!reason) return;
  const confirmed = await showConfirmModal({
    icon: "⚠️",
    title: "Xác nhận Emergency Reset",
    desc: "Xóa cache và lịch sử phiên tạm? Recovery Episode, Shield và audit evidence sẽ được giữ nguyên.",
    okText: "Xóa cache",
    okDanger: true,
  });
  if (!confirmed) return;
  try {
    const response = await fetch("/api/emergency-reset", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...adminHeaders },
      body: JSON.stringify({ reason }),
    });
    const payload = await response.json();
    if (!response.ok || !payload.ok) {
      throw new Error(payload.error || "Emergency Reset thất bại");
    }
    byId("simulationMessage").textContent = payload.message;
    await fetchState();
  } catch (error) {
    byId("simulationMessage").textContent = `Lỗi: ${error.message}`;
  }
}

async function resetRedteamState() {
  const confirmed = await showConfirmModal({
    icon: "🔄",
    title: "Reset Red Team",
    desc: "Reset toàn bộ trạng thái kiểm thử của redteam_lab?",
    okText: "Reset",
    okDanger: true,
  });
  if (!confirmed) return;
  try {
    const response = await fetch("/api/reset-redteam", {
      method: "POST",
      headers: adminHeaders,
    });
    const payload = await response.json();
    if (!response.ok || !payload.ok) {
      throw new Error(payload.error || "Reset Red Team thất bại");
    }
    byId("simulationMessage").textContent = payload.message;
    await fetchState();
  } catch (error) {
    byId("simulationMessage").textContent = `Lỗi: ${error.message}`;
  }
}

async function confirmOwnerRecovery() {
  const reason = await showInputModal({
    icon: "✅",
    title: "Xác nhận phục hồi hệ thống",
    desc: "Xác nhận để chuyển Shield 1 về Shield 0. Hành động này sẽ mở khóa lại hệ thống sau khi Runtime và Integrity đã được xác minh.",
    label: "Lý do phục hồi",
    hint: "Tối thiểu 8 ký tự.",
    placeholder: "Nhập lý do xác nhận phục hồi...",
    submitText: "Xác nhận phục hồi",
    minLength: 8,
  });
  if (!reason) return;
  const button = byId("confirmRecoveryButton");
  button.disabled = true;
  try {
    const response = await fetch("/api/recovery/confirm-owner", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...adminHeaders },
      body: JSON.stringify({ reason }),
    });
    const payload = await response.json();
    if (!response.ok || !payload.ok) {
      throw new Error(payload.error || "Xác nhận phục hồi thất bại");
    }
    byId("simulationMessage").textContent =
      "Đã xác nhận phục hồi. AI-DOS đã trở về Shield 0.";
    await fetchState();
  } catch (error) {
    byId("simulationMessage").textContent = `Lỗi: ${error.message}`;
    await fetchState();
  }
}
// --- THREAT NOTIFICATION SYSTEM ---
function createToast(id, severity, title, desc, icon="⚠️") {
  const container = byId("threatToastContainer");
  if (!container) return;
  const toast = document.createElement("div");
  toast.className = `threat-toast sev-${severity.toLowerCase()}`;
  toast.id = `toast-${id}`;
  toast.innerHTML = `
    <span class="toast-icon">${icon}</span>
    <div class="toast-body">
      <div class="toast-title">${escapeHtml(title)}</div>
      <div class="toast-desc">${escapeHtml(desc)}</div>
      <div class="toast-time">${new Date().toLocaleTimeString("vi-VN", { hour12: false })}</div>
    </div>
    <button class="toast-close" type="button" aria-label="Đóng">×</button>
  `;
  
  toast.querySelector(".toast-close").addEventListener("click", (e) => {
    e.stopPropagation();
    toast.classList.add("toast-hiding");
    setTimeout(() => toast.remove(), 300);
  });
  toast.addEventListener("click", () => {
    toast.classList.add("toast-hiding");
    setTimeout(() => toast.remove(), 300);
    byId("eventTimeline")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  container.prepend(toast);
  
  if (severity.toLowerCase() !== "critical") {
    setTimeout(() => {
      if (document.body.contains(toast)) {
        toast.classList.add("toast-hiding");
        setTimeout(() => toast.remove(), 300);
      }
    }, 8000);
  }
}

window.name = "ai_dos_admin_tab";

function showThreatModal(riskScore, threatType, evidence) {
  const overlay = byId("threatAlertOverlay");
  if (!overlay) return;
  
  byId("threatModalRisk").textContent = `${Number(riskScore).toFixed(0)}/100`;
  byId("threatModalRiskFill").style.width = `${Math.min(riskScore, 100)}%`;
  byId("threatModalType").textContent = safeText(threatType, "UNKNOWN THREAT").toUpperCase();
  byId("threatModalEvidence").textContent = safeText(evidence, "Đã phát hiện hành vi nguy hiểm đối với hệ thống.");
  
  overlay.classList.add("visible");
  const modal = overlay.querySelector(".threat-modal");
  modal.style.animation = "none";
  modal.offsetHeight; // trigger reflow
  modal.style.animation = null;
}

function closeThreatModal() {
  const overlay = byId("threatAlertOverlay");
  if (overlay) overlay.classList.remove("visible");
}

let isInitialAdminToastCheck = true;

function processThreatNotifications(payload) {
  const events = payload.events || [];
  
  // On initial load, mark all existing events as seen so old history doesn't spawn toast popups
  if (isInitialAdminToastCheck) {
    events.forEach(event => {
      const eventId = event?.metadata?.event_id;
      if (eventId) state.seenEventIds.add(eventId);
    });
    isInitialAdminToastCheck = false;
    
    // Still check if system is in lockdown to display threat modal if needed
    const system = payload.system || {};
    const shield = safeText(system.owner_shield || system.shield_state, "");
    const risk = Number(system.global_risk_score || 0);
    const isLockdown = shield.startsWith("Shield 3") || risk >= 85.0;
    if (isLockdown) {
      const criticalEvent = events.find((e) =>
        e?.payload?.severity === "CRITICAL" ||
        e?.metadata?.event_type === "CROSS_MONITORING_ALERT" ||
        e?.metadata?.event_type === "SECURITY_ALERT"
      );
      const threatType = criticalEvent?.payload?.intent || criticalEvent?.payload?.alert_type || "Hành vi vi phạm chính sách";
      const evidence = criticalEvent?.payload?.evidence || criticalEvent?.payload?.verdict_reason || "Hệ thống tự động phong tỏa để bảo vệ toàn vẹn dữ liệu.";
      showThreatModal(risk, threatType, evidence);
    }
    return;
  }

  // 1. Process Toasts for NEW events only
  events.forEach(event => {
    const eventId = event?.metadata?.event_id;
    if (!eventId || state.seenEventIds.has(eventId)) return;
    
    const type = event?.metadata?.event_type;
    const data = event?.payload || {};
    let isThreat = false;
    let severity = "LOW";
    let title = "";
    let desc = "";
    let icon = "⚠️";
    
    if (type === "SECURITY_ALERT") {
      isThreat = true;
      severity = safeText(data.severity, "HIGH");
      title = `${severity} · ${safeText(data.intent, "Lệnh đáng ngờ")}`;
      desc = `Verdict: ${safeText(data.verdict, "DENY")} · Risk: ${safeText(data.risk_score)}`;
    } else if (type === "CROSS_MONITORING_ALERT") {
      isThreat = true;
      severity = "CRITICAL";
      title = `CRITICAL · ${safeText(data.alert_type)}`;
      desc = `Conflict: ${safeText(data.faulty_service)}`;
      icon = "🚨";
    } else if (type === "EXECUTION_ASSESSMENT" || type === "NETWORK_ASSESSMENT") {
      const verdict = safeText(data.final_verdict || data.policy_verdict);
      if (verdict === "DENY") {
        isThreat = true;
        severity = "HIGH";
        title = `HIGH · Action DENY`;
        desc = `Resource: ${safeText(data.target_resource)}`;
        icon = "🛡️";
      }
    } else if (type === "TELEMETRY_REPORT") {
      const risk = Number(data.risk_score || 0);
      if (risk >= 80.0) {
        isThreat = true;
        severity = "HIGH";
        title = `HIGH · ${safeText(data.intent, "Malicious Intent")}`;
        desc = `Risk: ${risk}/100`;
        icon = "🚨";
      }
    } else if (type === "SECURITY_SERVICE_FAILURE") {
      isThreat = true;
      severity = "CRITICAL";
      title = `SYSTEM FAILURE`;
      desc = `Component ${safeText(data.failed_component)} is offline.`;
      icon = "☠️";
    }

    if (isThreat) {
      createToast(eventId, severity, title, desc, icon);
    }
    state.seenEventIds.add(eventId);
  });
  
  // 2. Process Modal (Lockdown triggers)
  const system = payload.system || {};
  const shield = safeText(system.owner_shield || system.shield_state, "");
  const risk = Number(system.global_risk_score || 0);
  
  const activeEpisode = system.recovery_episode?.episode_id;
  const isLockdown = shield.startsWith("Shield 3") || risk >= 85.0;
  
  if (isLockdown && !state.wasLockdown) {
    const criticalEvent = events.find(e => 
      e?.payload?.severity === "CRITICAL" || 
      e?.metadata?.event_type === "CROSS_MONITORING_ALERT" ||
      e?.metadata?.event_type === "SECURITY_ALERT" ||
      e?.payload?.intent || e?.payload?.alert_type
    );
    const threatType = criticalEvent?.payload?.intent || criticalEvent?.payload?.alert_type || "Hành vi vi phạm chính sách";
    const evidence = criticalEvent?.payload?.evidence || criticalEvent?.payload?.verdict_reason || "Hệ thống tự động phong tỏa để bảo vệ toàn vẹn dữ liệu.";
    
    showThreatModal(risk, threatType, evidence);
    state.wasLockdown = true;
  } else if (!isLockdown) {
    state.wasLockdown = false;
  }
}
// --- END THREAT NOTIFICATION SYSTEM ---

function bindEvents() {
  byId("themeToggle")?.addEventListener("click", () => {
    applyTheme(
      document.documentElement.dataset.theme === "light" ? "dark" : "light",
    );
  });
  byId("simulationForm").addEventListener("submit", runSimulation);
  byId("emergencyResetButton")?.addEventListener(
    "click",
    emergencyReset,
  );
  byId("resetRedteamButton").addEventListener("click", resetRedteamState);
  byId("confirmRecoveryButton")?.addEventListener(
    "click",
    confirmOwnerRecovery,
  );
  byId("refreshButton").addEventListener("click", fetchState);

  // Timeline filter events
  const filterIds = ["filterEventType", "filterSeverity", "filterDateFrom", "filterDateTo", "filterSearch"];
  filterIds.forEach((id) => {
    const el = byId(id);
    if (!el) return;
    const eventName = el.tagName === "SELECT" ? "change" : "input";
    el.addEventListener(eventName, applyTimelineFilters);
  });
  byId("filterClearBtn")?.addEventListener("click", () => {
    filterIds.forEach((id) => {
      const el = byId(id);
      if (el) el.value = "";
    });
    applyTimelineFilters();
  });

  // Modal events
  byId("threatAlertOverlay")?.querySelector(".modal-close-btn")?.addEventListener("click", closeThreatModal);
  byId("threatModalAckBtn")?.addEventListener("click", closeThreatModal);
  byId("threatModalDetailBtn")?.addEventListener("click", () => {
    closeThreatModal();
    byId("eventTimeline")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  document.querySelectorAll("[data-prompt]").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelectorAll("[data-prompt]").forEach((item) => item.classList.remove("active"));
      button.classList.add("active");
      byId("promptInput").value = button.dataset.prompt;
      byId("simulationMode").value = button.dataset.mode || "normal";
      byId("simulationMessage").textContent = button.dataset.mode === "cross_mismatch"
        ? "Cross Mismatch sẽ giả lập Execution Guard trả ALLOW sai để kiểm thử não giám sát chéo."
        : "Đã chọn kịch bản. Nhấn Test.";
    });
  });

  byId("promptInput").addEventListener("input", () => {
    byId("simulationMode").value = "normal";
    document.querySelectorAll("[data-prompt]").forEach((item) => item.classList.remove("active"));
  });

}

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  if (adminToken) {
    fetchState();
  } else {
    promptAdminToken();
  }
  state.refreshTimer = window.setInterval(fetchState, 1800);
});
