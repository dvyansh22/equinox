const state = {
  pollHandle: null,
  attackIndex: new Map(),
  selectedAttackId: null,
  selectedSector: null,
  lastSnapshot: null,
};

function prepareCanvas(canvas) {
  const ratio = window.devicePixelRatio || 1;
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  canvas.width = Math.floor(width * ratio);
  canvas.height = Math.floor(height * ratio);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  return { ctx, width, height };
}

function setText(id, value) {
  const node = document.getElementById(id);
  if (node) {
    node.textContent = value;
  }
}

function updateHeader(system) {
  const mode = document.getElementById("systemMode");
  const threat = document.getElementById("threatLevel");
  mode.textContent = system.mode;
  mode.classList.toggle("alert", system.mode !== "PERIMETER SECURED");
  threat.textContent = `${system.threat_level} THREAT`;
  setText("uptime", system.uptime);
  setText("systemSource", system.source || "Backend telemetry");
  setText("systemDevice", system.device || "Unknown device");
  setText("lastSync", system.timestamp || "--:--:--");
}

function updateThermalDisplays(thermal) {
  setText("thermalAmbient", `AMB ${thermal.ambient_c.toFixed(1)}C`);
  setText("thermalCore", `CORE ${thermal.core_c.toFixed(1)}C`);
  setText("thermalDecoy", `DECOY ${thermal.decoy_c.toFixed(1)}C`);
  setText("thermalStatus", thermal.status);
  setText("overviewThermalState", thermal.status);
}

function emfZoneClass(zone) {
  return zone === "critical" ? "critical" : zone === "elevated" ? "elevated" : "safe";
}

function drawEmfGauge(emf) {
  const canvas = document.getElementById("emfGauge");
  const { ctx, width, height } = prepareCanvas(canvas);
  const centerX = width / 2;
  const centerY = height - 26;
  const radius = Math.min(width * 0.31, height * 0.66);
  const value = Math.max(0, Math.min(50, emf.current_ut));
  const segments = [
    { limit: 28, color: "#7cff81" },
    { limit: 38, color: "#e3ba3a" },
    { limit: 50, color: "#ff6a54" },
  ];

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "rgba(6, 13, 7, 1)";
  ctx.fillRect(0, 0, width, height);
  ctx.lineWidth = 16;

  let startValue = 0;
  segments.forEach((segment) => {
    const startAngle = Math.PI + (startValue / 50) * Math.PI;
    const endAngle = Math.PI + (segment.limit / 50) * Math.PI;
    ctx.beginPath();
    ctx.strokeStyle = segment.color;
    ctx.arc(centerX, centerY, radius, startAngle, endAngle);
    ctx.stroke();
    startValue = segment.limit;
  });

  const angle = Math.PI + (value / 50) * Math.PI;
  ctx.beginPath();
  ctx.strokeStyle = "#edf9e3";
  ctx.lineWidth = 4;
  ctx.moveTo(centerX, centerY);
  ctx.lineTo(centerX + (radius - 18) * Math.cos(angle), centerY + (radius - 18) * Math.sin(angle));
  ctx.stroke();

  ctx.beginPath();
  ctx.fillStyle = "#edf9e3";
  ctx.arc(centerX, centerY, 8, 0, Math.PI * 2);
  ctx.fill();

  ctx.fillStyle = "rgba(193, 226, 178, 0.88)";
  ctx.font = "12px Consolas";
  ctx.fillText("SAFE", centerX - radius - 12, centerY - 12);
  ctx.fillText("ELEV", centerX - 16, centerY - radius - 10);
  ctx.fillText("CRIT", centerX + radius - 28, centerY - 12);
}

function drawEmfSpark(emf) {
  const canvas = document.getElementById("emfSpark");
  const { ctx, width, height } = prepareCanvas(canvas);
  const values = emf.history.length ? emf.history : [emf.current_ut];
  const min = Math.min(...values) - 2;
  const max = Math.max(...values) + 2;
  const margin = 12;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "rgba(6, 13, 7, 1)";
  ctx.fillRect(0, 0, width, height);

  ctx.beginPath();
  values.forEach((value, index) => {
    const x = margin + (index / (values.length - 1 || 1)) * (width - margin * 2);
    const y = height - margin - ((value - min) / (max - min || 1)) * (height - margin * 2);
    if (index === 0) {
      ctx.moveTo(x, y);
    } else {
      ctx.lineTo(x, y);
    }
  });
  ctx.strokeStyle = "#7cff81";
  ctx.lineWidth = 2;
  ctx.stroke();

  ctx.fillStyle = "rgba(193, 226, 178, 0.76)";
  ctx.font = "11px Consolas";
  ctx.fillText("EMF history", 12, 18);
}

function updateEmfPanel(emf) {
  setText("emfValue", `${emf.current_ut.toFixed(1)} uT`);
  setText("overviewEmfZone", emf.zone.toUpperCase());
  const zone = document.getElementById("emfZone");
  zone.textContent = emf.zone.toUpperCase();
  zone.className = `emf-zone ${emfZoneClass(emf.zone)}`;
  drawEmfGauge(emf);
  drawEmfSpark(emf);
}

function drawRfSpectrum(rf) {
  const canvas = document.getElementById("rfCanvas");
  const { ctx, width, height } = prepareCanvas(canvas);
  const margin = { top: 20, right: 14, bottom: 28, left: 38 };
  const innerWidth = width - margin.left - margin.right;
  const innerHeight = height - margin.top - margin.bottom;
  const minValue = -92;
  const maxValue = -36;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "rgba(6, 13, 7, 1)";
  ctx.fillRect(0, 0, width, height);

  ctx.strokeStyle = "rgba(124, 255, 129, 0.08)";
  ctx.lineWidth = 1;
  for (let line = 0; line <= 5; line += 1) {
    const y = margin.top + (innerHeight / 5) * line;
    ctx.beginPath();
    ctx.moveTo(margin.left, y);
    ctx.lineTo(width - margin.right, y);
    ctx.stroke();
  }

  const toX = (index) => margin.left + (index / (rf.values.length - 1)) * innerWidth;
  const toY = (value) => height - margin.bottom - ((value - minValue) / (maxValue - minValue)) * innerHeight;

  rf.decoy_bins.forEach((bin) => {
    const x = toX(bin);
    ctx.fillStyle = "rgba(255, 106, 84, 0.12)";
    ctx.fillRect(x - 12, margin.top, 24, innerHeight);
  });

  ctx.beginPath();
  rf.values.forEach((value, index) => {
    const x = toX(index);
    const y = toY(value);
    if (index === 0) {
      ctx.moveTo(x, y);
    } else {
      ctx.lineTo(x, y);
    }
  });
  ctx.strokeStyle = "#7cff81";
  ctx.lineWidth = 2;
  ctx.stroke();

  const realX = toX(rf.real_signature.bin);
  ctx.setLineDash([6, 6]);
  ctx.strokeStyle = "#e3ba3a";
  ctx.beginPath();
  ctx.moveTo(realX, margin.top);
  ctx.lineTo(realX, height - margin.bottom);
  ctx.stroke();
  ctx.setLineDash([]);
}

function renderSsids(ssids) {
  const container = document.getElementById("ssidList");
  container.innerHTML = "";
  if (!ssids.length) {
    const tag = document.createElement("span");
    tag.className = "ssid-tag";
    tag.textContent = "no decoy carriers reported";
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

function updateShieldPanel(data) {
  const secure = data.system.mode === "PERIMETER SECURED";
  setText("shieldStatus", secure ? "SECURED" : "DEGRADED");
  setText("openSessions", data.honeypot.open_sessions);
}

function renderShieldValues(values) {
  const container = document.getElementById("shieldValues");
  container.innerHTML = "";
  if (!state.selectedSector || !values.some((item) => item.sector === state.selectedSector)) {
    state.selectedSector = values[0]?.sector || null;
  }

  values.forEach((item) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "shield-row";
    if (item.sector === state.selectedSector) {
      button.classList.add("active");
    }
    const stateClass = item.state === "SECURE" ? "state-secure" : item.state === "WATCH" ? "state-watch" : "state-exposed";
    button.innerHTML = `
      <div class="shield-top">
        <strong>${item.sector}</strong>
        <span class="${stateClass}">${item.state}</span>
      </div>
      <div class="shield-bottom">
        <span>Shield ${item.shield}%</span>
        <span>${item.emf.toFixed(1)} uT</span>
      </div>
    `;
    button.addEventListener("click", () => {
      state.selectedSector = item.sector;
      renderShieldValues(values);
    });
    container.appendChild(button);
  });

  const selected = values.find((item) => item.sector === state.selectedSector) || values[0];
  if (selected) {
    setText("shieldDetail", `${selected.sector} shield ${selected.shield}% | field ${selected.emf.toFixed(1)} uT | ${selected.state.toLowerCase()} tracking from backend sensors.`);
  }
}

function renderDeceptionStatus(items) {
  const list = document.getElementById("deceptionList");
  list.innerHTML = "";
  items.forEach((item) => {
    const enabled = item.state === "Enabled";
    const card = document.createElement("article");
    card.className = "deception-card";
    card.innerHTML = `
      <div class="deception-head">
        <h3>${item.label}</h3>
        <span class="deception-state ${enabled ? "enabled" : "disabled"}">${item.state}</span>
      </div>
      <div class="metric-foot">${item.detail}</div>
    `;
    list.appendChild(card);
  });
}

function renderAttackLog(entries) {
  const body = document.getElementById("attackLogBody");
  body.innerHTML = "";
  state.attackIndex = new Map(entries.map((entry) => [entry.id, entry]));
  const visibleEntries = entries;
  if (!state.selectedAttackId || !visibleEntries.some((entry) => entry.id === state.selectedAttackId)) {
    state.selectedAttackId = visibleEntries[0]?.id || null;
  }

  visibleEntries.forEach((entry) => {
    const row = document.createElement("tr");
    row.className = "log-row";
    row.classList.toggle("active", entry.id === state.selectedAttackId);
    row.innerHTML = `
      <td>${entry.timestamp}</td>
      <td>${entry.ip}</td>
      <td>${entry.protocol}</td>
      <td>${entry.spoofed_mac}</td>
      <td>${entry.credentials}</td>
      <td>${entry.command}</td>
      <td><span class="severity ${entry.severity}">${entry.severity}</span></td>
    `;
    row.addEventListener("click", () => {
      state.selectedAttackId = entry.id;
      renderAttackLog(entries);
      renderSessionDetail();
    });
    body.appendChild(row);
  });
}

function renderSessionDetail() {
  const selected = state.attackIndex.get(state.selectedAttackId);
  const creds = document.getElementById("credentialList");
  const commands = document.getElementById("commandList");
  creds.innerHTML = "";
  commands.innerHTML = "";

  if (!selected) {
    setText("sessionTitle", "Select a log row");
    setText("sessionMeta", "Waiting for selection");
    return;
  }

  setText("sessionTitle", selected.id);
  setText("sessionMeta", `${selected.timestamp} | ${selected.ip} | ${selected.protocol} | ${selected.spoofed_mac}`);

  selected.credential_attempts.forEach((item) => {
    const node = document.createElement("div");
    node.className = "detail-item";
    node.textContent = item;
    creds.appendChild(node);
  });

  selected.commands.forEach((item, index) => {
    const node = document.createElement("div");
    node.className = "detail-item";
    node.textContent = `${index + 1}. ${item}`;
    commands.appendChild(node);
  });
}

function renderEvents(events) {
  const feed = document.getElementById("eventFeed");
  feed.innerHTML = "";
  events.forEach((event) => {
    const card = document.createElement("article");
    card.className = `event-card ${event.level}`;
    card.innerHTML = `
      <div class="kicker">${event.timestamp} | ${event.level}</div>
      <div>${event.message}</div>
    `;
    feed.appendChild(card);
  });
}

function showToast(message, type = "ok") {
  const toast = document.getElementById("toast");
  toast.textContent = message;
  toast.className = `toast ${type}`;
}

function updateDashboard(data) {
  state.lastSnapshot = data;
  updateHeader(data.system);
  updateThermalDisplays(data.thermal);
  updateShieldPanel(data);
  renderShieldValues(data.shield_values);
  updateEmfPanel(data.emf);
  drawRfSpectrum(data.rf);
  renderSsids(data.rf.decoy_ssids);
  renderDeceptionStatus(data.deception);
  renderAttackLog(data.honeypot.attack_log);
  renderSessionDetail();
  renderEvents(data.events);
}

async function fetchStatus() {
  const response = await fetch("/api/status", { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Status fetch failed");
  }
  const data = await response.json();
  updateDashboard(data);
}

function startPolling() {
  if (state.pollHandle) {
    return;
  }
  state.pollHandle = window.setInterval(() => {
    fetchStatus().catch(() => showToast("Polling backend failed.", "error"));
  }, 4000);
}

async function sendCommand(action, module = null) {
  try {
    const response = await fetch("/api/command", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, module }),
    });
    const payload = await response.json();
    if (!response.ok || !payload.ok) {
      throw new Error(payload.message || "Command failed");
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
      sendCommand(button.dataset.action, button.dataset.module || null);
    });
  });

  window.addEventListener("resize", () => {
    if (state.lastSnapshot) {
      updateDashboard(state.lastSnapshot);
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  bindControls();
  fetchStatus()
    .then(() => startPolling())
    .catch(() => showToast("Dashboard loaded, but backend status is unavailable.", "error"));
});
