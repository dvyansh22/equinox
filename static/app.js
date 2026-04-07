const stateList = document.getElementById('state-list');
const lastEvent = document.getElementById('last-event');
const mapEl = document.getElementById('map');
const honeypotLog = document.getElementById('honeypot-log');
const thermalGrid = document.getElementById('thermal-grid');
const rfCanvas = document.getElementById('rf-chart');
const rfCtx = rfCanvas.getContext('2d');

const buttons = {
  rf: document.getElementById('btn-rf'),
  thermal: document.getElementById('btn-thermal'),
  honeypot: document.getElementById('btn-honeypot'),
  event: document.getElementById('btn-event')
};

async function fetchState() {
  const res = await fetch('/api/state');
  return res.json();
}

async function toggle(action) {
  await fetch('/api/activate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action })
  });
  updateDashboard();
}

async function logEvent() {
  await fetch('/api/simulate-event', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'scan-probe' })
  });
  updateDashboard();
}

function paintChart(points) {
  const width = rfCanvas.width;
  const height = rfCanvas.height;
  rfCtx.clearRect(0, 0, width, height);
  rfCtx.fillStyle = 'rgba(13, 29, 52, 0.95)';
  rfCtx.fillRect(0, 0, width, height);
  rfCtx.strokeStyle = '#5bf2c3';
  rfCtx.lineWidth = 2;
  rfCtx.beginPath();
  points.forEach((point, idx) => {
    const x = (idx / (points.length - 1)) * width;
    const y = height - (point.power / 90) * height;
    if (idx === 0) rfCtx.moveTo(x, y);
    else rfCtx.lineTo(x, y);
  });
  rfCtx.stroke();
}

function setMap(nodes) {
  mapEl.innerHTML = '';
  nodes.real_nodes.forEach(node => {
    const item = document.createElement('div');
    item.className = 'node real';
    item.style.left = `${node.x}px`;
    item.style.top = `${node.y}px`;
    item.textContent = node.id;
    mapEl.appendChild(item);
  });
  nodes.phantom_nodes.forEach(node => {
    const item = document.createElement('div');
    item.className = 'node phantom';
    item.style.left = `${node.x}px`;
    item.style.top = `${node.y}px`;
    item.textContent = `${node.id} (${node.status})`;
    mapEl.appendChild(item);
  });
}

function setThermalGrid(data) {
  thermalGrid.innerHTML = '';
  data.flat().slice(0, 80).forEach(temp => {
    const cell = document.createElement('div');
    cell.className = 'thermal-cell';
    const intensity = Math.min(1, Math.max(0, (temp - 18) / 25));
    const hue = 220 - intensity * 220;
    cell.style.background = `hsl(${hue}, 95%, ${35 + intensity * 30}%)`;
    thermalGrid.appendChild(cell);
  });
}

function setLog(entries) {
  honeypotLog.innerHTML = '';
  entries.forEach(log => {
    const item = document.createElement('div');
    item.className = 'log-entry';
    item.innerHTML = `<strong>${log.time}</strong><div>${log.message}</div><div style="color: var(--muted);">${log.details.signal} / ${log.details.severity}</div>`;
    honeypotLog.appendChild(item);
  });
}

async function updateDashboard() {
  const [state, rfData, thermalData] = await Promise.all([
    fetchState(),
    fetch('/api/rf-spectrum').then(r => r.json()),
    fetch('/api/thermal-feed').then(r => r.json())
  ]);
  stateList.innerHTML = `
    <li>RF Phantom: ${state.rf_active ? 'ON' : 'OFF'}</li>
    <li>Thermal Mask: ${state.thermal_active ? 'ON' : 'OFF'}</li>
    <li>Cyber Honeypot: ${state.honeypot_active ? 'ON' : 'OFF'}</li>
    <li>Phantom Bots Active: ${state.phantom_nodes.filter(n => n.status === 'active').length}</li>
  `;
  lastEvent.textContent = state.last_event || 'No actions yet';
  setMap(state);
  paintChart(rfData);
  setThermalGrid(thermalData);
  setLog(state.honeypot_log);
}

buttons.rf.addEventListener('click', () => toggle('rf'));
buttons.thermal.addEventListener('click', () => toggle('thermal'));
buttons.honeypot.addEventListener('click', () => toggle('honeypot'));
buttons.event.addEventListener('click', logEvent);

updateDashboard();
setInterval(updateDashboard, 4000);
