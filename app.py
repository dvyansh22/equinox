from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
import random
import datetime

app = Flask(__name__)
CORS(app)

state = {
    "rf_active": False,
    "thermal_active": False,
    "honeypot_active": False,
    "last_event": None,
    "phantom_nodes": [
        {"id": "RF-BOT-1", "type": "RF", "x": 70, "y": 160, "status": "idle"},
        {"id": "THERMAL-BOT-1", "type": "Thermal", "x": 290, "y": 140, "status": "idle"},
        {"id": "HONEYPOT-1", "type": "Cyber", "x": 510, "y": 180, "status": "idle"}
    ],
    "real_nodes": [
        {"id": "REAL-RPi-5", "type": "Orchestrator", "x": 80, "y": 80},
        {"id": "REAL-RPi-4", "type": "SDR/Honeypot", "x": 320, "y": 80},
        {"id": "REAL-MLX90640", "type": "ThermalCam", "x": 540, "y": 80}
    ],
    "rf_spectrum": [],
    "thermal_feed": [],
    "honeypot_log": []
}

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/state', methods=['GET'])
def get_state():
    return jsonify(state)

@app.route('/api/activate', methods=['POST'])
def activate():
    payload = request.json or {}
    action = payload.get('action')
    timestamp = datetime.datetime.utcnow().isoformat() + 'Z'

    if action == 'rf':
        state['rf_active'] = not state['rf_active']
        state['phantom_nodes'][0]['status'] = 'active' if state['rf_active'] else 'idle'
        state['last_event'] = f"{timestamp} - RF deception {'activated' if state['rf_active'] else 'deactivated'}"
    elif action == 'thermal':
        state['thermal_active'] = not state['thermal_active']
        state['phantom_nodes'][1]['status'] = 'active' if state['thermal_active'] else 'idle'
        state['last_event'] = f"{timestamp} - Thermal masking {'activated' if state['thermal_active'] else 'deactivated'}"
    elif action == 'honeypot':
        state['honeypot_active'] = not state['honeypot_active']
        state['phantom_nodes'][2]['status'] = 'active' if state['honeypot_active'] else 'idle'
        state['last_event'] = f"{timestamp} - Honeypot {'activated' if state['honeypot_active'] else 'deactivated'}"
    else:
        return jsonify({"error": "Unknown action"}), 400

    return jsonify(state)

@app.route('/api/simulate-event', methods=['POST'])
def simulate_event():
    event_type = request.json.get('type', 'probe')
    timestamp = datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    log_entry = {
        'time': timestamp,
        'source': 'enemy-scan',
        'message': f"Simulated {event_type} event",
        'details': {
            'signal': random.choice(['Wi-Fi', 'BLE', 'thermal', 'web-scan']),
            'severity': random.choice(['low', 'medium', 'high'])
        }
    }
    state['honeypot_log'].insert(0, log_entry)
    if len(state['honeypot_log']) > 20:
        state['honeypot_log'].pop()
    return jsonify(log_entry)

@app.route('/api/rf-spectrum', methods=['GET'])
def rf_spectrum():
    if not state['rf_spectrum']:
        state['rf_spectrum'] = [
            {'freq': 2400 + i * 10, 'power': random.randint(10, 60)}
            for i in range(20)
        ]
    for point in state['rf_spectrum']:
        point['power'] = max(5, min(80, point['power'] + random.randint(-5, 5)))
    return jsonify(state['rf_spectrum'])

@app.route('/api/thermal-feed', methods=['GET'])
def thermal_feed():
    data = []
    for row in range(10):
        data.append([round(20 + random.random() * 15 + (5 if state['thermal_active'] and row in (4,5) else 0), 1) for _ in range(16)])
    state['thermal_feed'] = data
    return jsonify(data)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
