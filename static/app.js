const viewState = {
  lastSnapshot: null,
  selectedAttackId: null,
  attackIndex: new Map(),
  pollHandle: null,
};

function byId(id) {
  return document.getElementById(id);
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

function prepareCanvas(canvas) {
  const ratio = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || canvas.width;
  const height = canvas.clientHeight || canvas.height;
  canvas.width = Math.floor(width * ratio);
  canvas.height = Math.floor(height * ratio);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  return { ctx, width, height };
}

function setText(id, value) {
  const node = byId(id);
  if (node) {
    node.textContent = value;
  }
}

function setPill(id, text, tone) {
  const node = byId(id);
  if (!node) {
    return;
  }
  node.textContent = text;
  node.className = `status-pill ${tone}`;
}

function threatTone(level) {
  if (level === "CRITICAL") {
    return "danger";
  }
  if (level === "HIGH" || level === "ELEVATED") {
    return "warn";
  }
  return "ok";
}

function zoneTone(zone) {
  if (zone === "critical") {
    return "danger";
  }
  if (zone === "elevated") {
    return "warn";
  }
  return "ok";
}

function updateHeader(snapshot) {
  const { system, emf, control } = snapshot;
  setPill("modePill", system.mode, control.enabled ? "ok" : "warn");
  setPill("threatPill", `${system.threat_level} THREAT`, threatTone(system.threat_level));

  const emfLabel =
    emf.zone === "critical"
      ? "EMF ANOMALY DETECTED"
      : emf.zone === "elevated"
        ? "EMF ELEVATED"
        : "EMF NOMINAL";
  setPill("emfPill", emfLabel, zoneTone(emf.zone));

  setText("uptime", system.uptime);
  setText("systemSource", system.source || "Backend snapshot");
  setText("systemDevice", system.device || "Unknown");
  setText("lastSync", system.timestamp || "--:--:--");
}

function updateMetrics(snapshot) {
  const { control, thermal, honeypot, rf, system } = snapshot;
  const gridStatus = byId("gridStatus");
  gridStatus.textContent = control.status_label;
  gridStatus.className = `metric-value ${control.enabled ? "active" : "standby"}`;
  setText("gridDetail", control.message);
  setText("openSessions", String(honeypot.open_sessions));
  setText("decoyCount", String(Math.max(rf.decoy_bins.length, rf.decoy_ssids.length)));
  setText("thermalDelta", `${(thermal.decoy_c - thermal.ambient_c).toFixed(1)}C`);
  setText("threatSummary", `${honeypot.attack_log.length} captured events from backend`);

  const threatBaseline = {
    LOW: 22,
    ELEVATED: 52,
    HIGH: 72,
    CRITICAL: 90,
  }[system.threat_level] ?? 48;
  const saturation = clamp(
    Math.round(threatBaseline + honeypot.open_sessions * 2 + rf.decoy_bins.length),
    8,
    100
  );
  const meter = byId("threatMeter");
  meter.style.width = `${saturation}%`;
  meter.className = `meter-fill ${threatTone(system.threat_level)}`;
}

function setThermalFill(id, value) {
  const fill = byId(id);
  if (!fill) {
    return;
  }
  fill.style.width = `${clamp((value / 60) * 100, 10, 100)}%`;
}

function updateThermal(snapshot) {
  const { thermal } = snapshot;
  setText("thermalAmbient", `${thermal.ambient_c.toFixed(1)}C`);
  setText("thermalCore", `${thermal.core_c.toFixed(1)}C`);
  setText("thermalDecoy", `${thermal.decoy_c.toFixed(1)}C`);
  setText("thermalStatus", thermal.status);
  setThermalFill("ambientFill", thermal.ambient_c);
  setThermalFill("coreFill", thermal.core_c);
  setThermalFill("decoyFill", thermal.decoy_c);
}

function drawEmfGauge(emf) {
  const canvas = byId("emfGauge");
  const { ctx, width, height } = prepareCanvas(canvas);
  const centerX = width / 2;
  const centerY = height - 20;
  const radius = Math.min(width * 0.3, height * 0.65);
  const value = clamp(emf.current_ut, 0, 50);
  const segments = [
    { limit: 18, color: "#74ff83" },
    { limit: 32, color: "#e3ba3a" },
    { limit: 50, color: "#ff5959" },
  ];

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#071108";
  ctx.fillRect(0, 0, width, height);
  ctx.lineWidth = 14;

  let previousLimit = 0;
  segments.forEach((segment) => {
    const startAngle = Math.PI + (previousLimit / 50) * Math.PI;
    const endAngle = Math.PI + (segment.limit / 50) * Math.PI;
    ctx.beginPath();
    ctx.strokeStyle = segment.color;
    ctx.arc(centerX, centerY, radius, startAngle, endAngle);
    ctx.stroke();
    previousLimit = segment.limit;
  });

  const angle = Math.PI + (value / 50) * Math.PI;
  ctx.beginPath();
  ctx.strokeStyle = "#f0ffe9";
  ctx.lineWidth = 3;
  ctx.moveTo(centerX, centerY);
  ctx.lineTo(centerX + (radius - 18) * Math.cos(angle), centerY + (radius - 18) * Math.sin(angle));
  ctx.stroke();

  ctx.beginPath();
  ctx.fillStyle = "#f0ffe9";
  ctx.arc(centerX, centerY, 7, 0, Math.PI * 2);
  ctx.fill();

  ctx.fillStyle = "rgba(203, 236, 183, 0.8)";
  ctx.font = "11px Consolas";
  ctx.fillText("SAFE", centerX - radius - 8, centerY - 10);
  ctx.fillText("ELEV", centerX - 16, centerY - radius - 10);
  ctx.fillText("CRIT", centerX + radius - 30, centerY - 10);
}

function drawEmfHistory(emf) {
  const canvas = byId("emfHistory");
  const { ctx, width, height } = prepareCanvas(canvas);
  const values = emf.history.length ? emf.history : [emf.current_ut];
  const maxValue = Math.max(...values, 45);
  const gap = 4;
  const barWidth = Math.max(8, (width - gap * (values.length - 1)) / values.length);

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#071108";
  ctx.fillRect(0, 0, width, height);

  values.forEach((value, index) => {
    const normalized = clamp(value / maxValue, 0.08, 1);
    const barHeight = normalized * (height - 18);
    const x = index * (barWidth + gap);
    const y = height - barHeight - 8;
    ctx.fillStyle = value >= 32 ? "#ff5959" : value >= 18 ? "#e3ba3a" : "#74ff83";
    ctx.fillRect(x, y, barWidth, barHeight);
  });
}

function updateEmf(snapshot) {
  const { emf } = snapshot;
  setText("emfValue", `${emf.current_ut.toFixed(1)} uT`);
  const zone = byId("emfZone");
  zone.textContent = emf.zone.toUpperCase();
  zone.className = `zone-pill ${emf.zone}`;
  drawEmfGauge(emf);
  drawEmfHistory(emf);
}

function drawRfSpectrum(rf) {
  const canvas = byId("rfCanvas");
  const { ctx, width, height } = prepareCanvas(canvas);
  const margin = { top: 20, right: 18, bottom: 26, left: 22 };
  const chartHeight = height - margin.top - margin.bottom;
  const chartWidth = width - margin.left - margin.right;
  const values = rf.values.length ? rf.values : [-80];
  const minValue = -92;
  const maxValue = -42;
  const barWidth = chartWidth / values.length;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#071108";
  ctx.fillRect(0, 0, width, height);

  ctx.strokeStyle = "rgba(116, 255, 131, 0.08)";
  ctx.lineWidth = 1;
  for (let line = 0; line <= 4; line += 1) {
    const y = margin.top + (chartHeight / 4) * line;
    ctx.beginPath();
    ctx.moveTo(margin.left, y);
    ctx.lineTo(width - margin.right, y);
    ctx.stroke();
  }

  values.forEach((value, index) => {
    const x = margin.left + index * barWidth;
    const normalized = (value - minValue) / (maxValue - minValue);
    const barHeight = clamp(normalized, 0.02, 1) * chartHeight;
    const y = height - margin.bottom - barHeight;
    const isDecoy = rf.decoy_bins.includes(index);
    ctx.fillStyle = isDecoy ? "rgba(255, 89, 89, 0.75)" : "rgba(116, 255, 131, 0.78)";
    ctx.fillRect(x + 2, y, Math.max(3, barWidth - 4), barHeight);
  });

  const realX = margin.left + rf.real_signature.bin * barWidth + barWidth / 2;
  ctx.setLineDash([5, 5]);
  ctx.strokeStyle = "#e3ba3a";
  ctx.beginPath();
  ctx.moveTo(realX, margin.top);
  ctx.lineTo(realX, height - margin.bottom);
  ctx.stroke();
  ctx.setLineDash([]);
}

function renderSsids(ssids) {
  const container = byId("ssidList");
  container.innerHTML = "";
  if (!ssids.length) {
    const tag = document.createElement("span");
    tag.className = "ssid-tag";
    tag.textContent = "No decoy carriers reported";
    container.appendChild(tag);
    return;
  }

  ssids.forEach((ssid) => {
    const tag = document.createElement("span");
    tag.className = "ssid-tag";
    tag.textContent = ssid;
    container.appendChild(tag);
  });
}

function renderAttackLog(entries) {
  const body = byId("attackLogBody");
  body.innerHTML = "";
  viewState.attackIndex = new Map(entries.map((entry) => [entry.id, entry]));

  if (!viewState.selectedAttackId || !viewState.attackIndex.has(viewState.selectedAttackId)) {
    viewState.selectedAttackId = entries[0]?.id || null;
  }

  entries.forEach((entry) => {
    const row = document.createElement("tr");
    row.className = "log-row";
    if (entry.id === viewState.selectedAttackId) {
      row.classList.add("active");
    }
    row.innerHTML = `
      <td>${entry.timestamp}</td>
      <td>${entry.ip}</td>
      <td>${entry.spoofed_mac}</td>
      <td>${entry.command}</td>
      <td><span class="severity ${entry.severity}">${entry.severity}</span></td>
    `;
    row.addEventListener("click", () => {
      viewState.selectedAttackId = entry.id;
      renderAttackLog(entries);
      renderSessionDetail();
    });
    body.appendChild(row);
  });
}

function renderSessionDetail() {
  const selected = viewState.attackIndex.get(viewState.selectedAttackId);
  const credentialList = byId("credentialList");
  const commandList = byId("commandList");
  credentialList.innerHTML = "";
  commandList.innerHTML = "";

  if (!selected) {
    setText("sessionTitle", "Select a log row");
    setText("sessionMeta", "Waiting for selection");
    return;
  }

  setText("sessionTitle", selected.id);
  setText("sessionMeta", `${selected.timestamp} | ${selected.ip} | ${selected.protocol}`);

  selected.credential_attempts.forEach((item) => {
    const node = document.createElement("div");
    node.className = "detail-item";
    node.textContent = item;
    credentialList.appendChild(node);
  });

  selected.commands.forEach((item, index) => {
    const node = document.createElement("div");
    node.className = "detail-item";
    node.textContent = `${index + 1}. ${item}`;
    commandList.appendChild(node);
  });
}

function renderModules(items) {
  const container = byId("deceptionList");
  container.innerHTML = "";
  items.forEach((item) => {
    const tone = item.state === "FAULT" ? "fault" : item.state === "ACTIVE" ? "active" : "standby";
    const card = document.createElement("article");
    card.className = "module-card";
    card.innerHTML = `
      <div class="module-head">
        <h3>${item.label}</h3>
        <span class="module-state ${tone}">${item.state}</span>
      </div>
      <div class="metric-foot">${item.detail}</div>
    `;
    container.appendChild(card);
  });
}

function renderEvents(events) {
  const container = byId("eventFeed");
  container.innerHTML = "";
  events.forEach((event) => {
    const card = document.createElement("article");
    card.className = `event-card ${event.level}`;
    card.innerHTML = `
      <div class="kicker">${event.timestamp} | ${event.level}</div>
      <div>${event.message}</div>
    `;
    container.appendChild(card);
  });
}

function showToast(message, tone = "ok") {
  const toast = byId("toast");
  toast.textContent = message;
  toast.className = `toast ${tone}`;
}

function updateDashboard(snapshot) {
  viewState.lastSnapshot = snapshot;
  updateHeader(snapshot);
  updateMetrics(snapshot);
  updateThermal(snapshot);
  updateEmf(snapshot);
  drawRfSpectrum(snapshot.rf);
  renderSsids(snapshot.rf.decoy_ssids);
  renderAttackLog(snapshot.honeypot.attack_log);
  renderSessionDetail();
  renderModules(snapshot.deception);
  renderEvents(snapshot.events);
}

async function fetchStatus() {
  const response = await fetch("/api/status", { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Backend status fetch failed.");
  }
  const snapshot = await response.json();
  updateDashboard(snapshot);
}

async function sendCommand(action) {
  try {
    const response = await fetch("/api/command", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    const payload = await response.json();
    if (!response.ok || !payload.ok) {
      throw new Error(payload.message || "Command failed.");
    }
    updateDashboard(payload.snapshot);
    showToast(payload.message, "ok");
  } catch (error) {
    showToast(error.message, "error");
  }
}

function bindControls() {
  document.querySelectorAll("[data-action]").forEach((button) => {
    button.addEventListener("click", () => {
      sendCommand(button.dataset.action);
    });
  });

  window.addEventListener("resize", () => {
    if (viewState.lastSnapshot) {
      updateDashboard(viewState.lastSnapshot);
    }
  });
}

function startPolling() {
  if (viewState.pollHandle) {
    return;
  }
  viewState.pollHandle = window.setInterval(() => {
    fetchStatus().catch(() => showToast("Polling backend failed.", "error"));
  }, 5000);
}

document.addEventListener("DOMContentLoaded", () => {
  bindControls();
  fetchStatus()
    .then(() => startPolling())
    .catch(() => showToast("Dashboard loaded, but backend status is unavailable.", "error"));
});
