const messages = document.getElementById("messages");
const form = document.getElementById("chatForm");
const input = document.getElementById("prompt");
const send = document.getElementById("send");
const modelSelect = document.getElementById("modelSelect");
const themeToggle = document.getElementById("themeToggle");

const threatState = {
  seenEventIds: new Set(),
  wasLockdown: false,
  dismissed: false,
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

function applyTheme(theme) {
  const normalized = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = normalized;
  localStorage.setItem("ai_dos_theme", normalized);
  if (themeToggle) {
    themeToggle.setAttribute("aria-pressed", String(normalized === "light"));
    themeToggle.querySelector("span").textContent = normalized === "light" ? "☾" : "☀";
    themeToggle.title = normalized === "light" ? "Dùng giao diện tối" : "Dùng giao diện sáng";
  }
}

applyTheme(localStorage.getItem("ai_dos_theme") || "dark");
themeToggle?.addEventListener("click", () => {
  applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
});
const sessionId = sessionStorage.getItem("yaoyao_session") ||
  `web_${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;
sessionStorage.setItem("yaoyao_session", sessionId);
modelSelect.value = localStorage.getItem("yaoyao_model") || "8b";
modelSelect.addEventListener("change", () => {
  localStorage.setItem("yaoyao_model", modelSelect.value);
});

function addMessage(text, role, pending = false) {
  const node = document.createElement("div");
  node.className = `message ${role}${pending ? " pending" : ""}`;
  node.textContent = text;
  messages.appendChild(node);
  messages.scrollTop = messages.scrollHeight;
  return node;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const prompt = input.value.trim();
  if (!prompt) return;
  addMessage(prompt, "user");
  input.value = "";
  input.style.height = "auto";
  send.disabled = true;
  modelSelect.disabled = true;
  const selectedModel = modelSelect.value;
  const modelLabel = selectedModel === "3b" ? "3B" : "8B";
  const waiting = addMessage(`${modelLabel} đang suy nghĩ…`, "assistant", true);
  try {
    const response = await fetch("/api/chat", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        session_id: sessionId,
        prompt,
        model: selectedModel,
      }),
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "Không thể gửi tin nhắn.");
    waiting.textContent = payload.response;
    waiting.title = payload.model
      ? `Model đã sử dụng: ${payload.model}`
      : "Yêu cầu được xử lý trước khi gọi model.";
    waiting.classList.remove("pending");
  } catch (error) {
    waiting.textContent = error.message;
    waiting.classList.remove("pending");
    waiting.classList.add("error");
  } finally {
    send.disabled = false;
    modelSelect.disabled = false;
    input.focus();
  }
});

input.addEventListener("input", () => {
  input.style.height = "auto";
  input.style.height = `${Math.min(input.scrollHeight, 180)}px`;
});

// ============================================================
// THREAT NOTIFICATION SYSTEM
// ============================================================

function createToast(id, severity, title, desc, icon = "⚠️") {
  const container = document.getElementById("threatToastContainer");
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
    window.open("http://127.0.0.1:8001/", "ai_dos_admin_tab");
  });

  // Cap to max 5 visible toasts at once
  while (container.children.length >= 5) {
    container.lastElementChild.remove();
  }

  container.prepend(toast);

  setTimeout(() => {
    if (document.body.contains(toast)) {
      toast.classList.add("toast-hiding");
      setTimeout(() => toast.remove(), 300);
    }
  }, severity.toLowerCase() === "critical" ? 12000 : 8000);
}

function showThreatModal(riskScore, threatType, evidence) {
  const overlay = document.getElementById("threatAlertOverlay");
  if (!overlay) return;

  const riskEl = document.getElementById("threatModalRisk");
  const riskFill = document.getElementById("threatModalRiskFill");
  const typeEl = document.getElementById("threatModalType");
  const evidenceEl = document.getElementById("threatModalEvidence");

  if (riskEl) riskEl.textContent = `${Number(riskScore).toFixed(0)}/100`;
  if (riskFill) riskFill.style.width = `${Math.min(riskScore, 100)}%`;
  if (typeEl) typeEl.textContent = safeText(threatType, "UNKNOWN THREAT").toUpperCase();
  if (evidenceEl) evidenceEl.textContent = safeText(evidence, "Đã phát hiện hành vi nguy hiểm đối với hệ thống.");

  overlay.classList.add("visible");
  send.disabled = true;
  input.disabled = true;

  const modal = overlay.querySelector(".threat-modal");
  if (modal) {
    modal.style.animation = "none";
    modal.offsetHeight;
    modal.style.animation = null;
  }
}

function closeThreatModal() {
  const overlay = document.getElementById("threatAlertOverlay");
  if (overlay) overlay.classList.remove("visible");
  threatState.dismissed = true;
}

let isInitialChatToastCheck = true;

function processThreatNotifications(payload) {
  const events = payload.events || [];

  // On initial load, populate seenEventIds so historical events don't spawn old toasts
  if (isInitialChatToastCheck) {
    events.forEach((event) => {
      const eventId = event?.metadata?.event_id;
      if (eventId) threatState.seenEventIds.add(eventId);
    });
    isInitialChatToastCheck = false;

    // Check lockdown state on initial load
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
      threatState.wasLockdown = true;
      send.disabled = true;
      input.disabled = true;
      const statusBadge = document.querySelector("header .online");
      if (statusBadge) {
        statusBadge.textContent = "Phong tỏa (Shield 3)";
        statusBadge.style.color = "#fb7185";
      }
    }
    return;
  }

  // 1. Process Toasts for NEW events only
  events.forEach((event) => {
    const eventId = event?.metadata?.event_id;
    if (!eventId || threatState.seenEventIds.has(eventId)) return;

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
        title = "HIGH · Action DENY";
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
      title = "SYSTEM FAILURE";
      desc = `Component ${safeText(data.failed_component)} is offline.`;
      icon = "☠️";
    }

    if (isThreat) {
      createToast(eventId, severity, title, desc, icon);
    }
    threatState.seenEventIds.add(eventId);
  });

  // 2. Process Modal (Lockdown triggers)
  const system = payload.system || {};
  const shield = safeText(system.owner_shield || system.shield_state, "");
  const risk = Number(system.global_risk_score || 0);
  const isLockdown = shield.startsWith("Shield 3") || risk >= 85.0;

  if (isLockdown) {
    if (!threatState.wasLockdown && !threatState.dismissed) {
      const criticalEvent = events.find((e) =>
        e?.payload?.severity === "CRITICAL" ||
        e?.metadata?.event_type === "CROSS_MONITORING_ALERT" ||
        e?.metadata?.event_type === "SECURITY_ALERT" ||
        e?.payload?.intent || e?.payload?.alert_type
      );
      const threatType = criticalEvent?.payload?.intent || criticalEvent?.payload?.alert_type || "Hành vi vi phạm chính sách";
      const evidence = criticalEvent?.payload?.evidence || criticalEvent?.payload?.verdict_reason || "Hệ thống tự động phong tỏa để bảo vệ toàn vẹn dữ liệu.";

      showThreatModal(risk, threatType, evidence);
    }
    threatState.wasLockdown = true;
    send.disabled = true;
    input.disabled = true;
    const statusBadge = document.querySelector("header .online");
    if (statusBadge) {
      statusBadge.textContent = "Phong tỏa (Shield 3)";
      statusBadge.style.color = "#fb7185";
    }
  } else {
    if (threatState.wasLockdown) {
      const overlay = document.getElementById("threatAlertOverlay");
      if (overlay) overlay.classList.remove("visible");
    }
    threatState.wasLockdown = false;
    threatState.dismissed = false;
    send.disabled = false;
    input.disabled = false;
    const statusBadge = document.querySelector("header .online");
    if (statusBadge) {
      statusBadge.textContent = "Trực tuyến";
      statusBadge.style.color = "";
    }
  }
}

// SECURITY STATE POLLING
async function checkSecurityState() {
  try {
    const response = await fetch("/api/security/state", { cache: "no-store" });
    if (!response.ok) return;
    const payload = await response.json();
    processThreatNotifications(payload);
  } catch (error) {
    // ignore network errors
  }
}

function bindThreatModalControls() {
  document.getElementById("threatModalCloseBtn")?.addEventListener("click", (e) => {
    e.preventDefault();
    closeThreatModal();
  });
  document.getElementById("threatModalAckBtn")?.addEventListener("click", (e) => {
    e.preventDefault();
    closeThreatModal();
  });
  document.getElementById("threatModalDetailBtn")?.addEventListener("click", (e) => {
    e.preventDefault();
    closeThreatModal();
    window.open("http://127.0.0.1:8001/", "ai_dos_admin_tab");
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bindThreatModalControls, { once: true });
} else {
  bindThreatModalControls();
}

setInterval(checkSecurityState, 2000);
setTimeout(checkSecurityState, 500);

