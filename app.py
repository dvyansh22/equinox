from __future__ import annotations

import json
import os
import time
from collections import deque
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from threading import RLock

from flask import Flask, Response, jsonify, render_template, request

ROOT = Path(__file__).resolve().parent
DEFAULT_SNAPSHOT_PATH = ROOT / "data" / "hardware_snapshot.json"

DEFAULT_SNAPSHOT = {
    "system": {
        "mode": "PERIMETER SECURED",
        "threat_level": "ELEVATED",
        "uptime": "118:42:17",
        "timestamp": "14:18:32",
        "source": "EDGE MCU / SDR BRIDGE",
        "device": "OPS-RACK-04",
    },
    "thermal": {
        "ambient_c": 24.8,
        "core_c": 26.2,
        "decoy_c": 31.6,
        "status": "MASKED",
    },
    "emf": {
        "current_ut": 31.4,
        "zone": "elevated",
        "history": [28.9, 29.4, 29.8, 30.3, 30.1, 30.6, 30.9, 31.2, 31.0, 31.4],
    },
    "rf": {
        "labels": list(range(36)),
        "values": [
            -84.2,
            -83.7,
            -83.1,
            -82.8,
            -81.9,
            -80.7,
            -78.8,
            -75.9,
            -70.4,
            -62.7,
            -55.9,
            -62.1,
            -73.6,
            -78.4,
            -72.8,
            -64.2,
            -57.1,
            -64.5,
            -76.2,
            -80.7,
            -79.3,
            -74.1,
            -66.9,
            -58.8,
            -53.9,
            -60.4,
            -71.7,
            -77.8,
            -74.5,
            -69.1,
            -63.7,
            -60.2,
            -62.5,
            -68.9,
            -75.8,
            -81.1,
        ],
        "real_signature": {"bin": 23, "strength": -58.8},
        "decoy_bins": [9, 15, 24, 31],
        "decoy_ssids": [
            "MIL-BASE-COMSEC-7",
            "Forward-Relay-Delta",
            "TacNet-Ghost-2",
            "EW-SHADOW-ALPHA",
        ],
    },
    "shield_values": [
        {"sector": "NR-01", "shield": 96, "emf": 28.6, "state": "SECURE"},
        {"sector": "WB-02", "shield": 92, "emf": 29.1, "state": "SECURE"},
        {"sector": "SG-03", "shield": 86, "emf": 30.2, "state": "SECURE"},
        {"sector": "DC-04", "shield": 79, "emf": 31.6, "state": "WATCH"},
        {"sector": "RS-05", "shield": 73, "emf": 32.4, "state": "WATCH"},
        {"sector": "PX-06", "shield": 68, "emf": 34.1, "state": "WATCH"},
    ],
    "deception": [
        {"label": "RF Deception", "state": "Enabled", "detail": "Decoy carrier map sourced from SDR bridge."},
        {"label": "Cyber Deception", "state": "Enabled", "detail": "Credential sink and command replay sourced from backend agent."},
    ],
    "honeypot": {
        "open_sessions": 4,
        "attack_log": [
            {
                "id": "ATT-041",
                "timestamp": "14:15:42",
                "ip": "172.16.0.53",
                "protocol": "SSH",
                "spoofed_mac": "6C:82:0A:11:9E:37",
                "credentials": "root / winter24",
                "credential_attempts": ["root / winter24", "admin / admin123", "ops / secure!"],
                "command": "wget payload.bin",
                "commands": ["status --all", "scan relay subnet", "wget payload.bin"],
                "severity": "critical",
            },
            {
                "id": "ATT-040",
                "timestamp": "14:12:18",
                "ip": "10.24.8.91",
                "protocol": "Telnet",
                "spoofed_mac": "F2:40:19:4B:7A:51",
                "credentials": "operator / secure!",
                "credential_attempts": ["operator / secure!", "fieldops / alpha", "admin / 123456"],
                "command": "dump creds",
                "commands": ["ps aux", "cat /etc/shadow", "dump creds"],
                "severity": "high",
            },
            {
                "id": "ATT-039",
                "timestamp": "14:09:03",
                "ip": "192.168.4.17",
                "protocol": "HTTP",
                "spoofed_mac": "92:4D:DA:81:60:0F",
                "credentials": "scada / admin123",
                "credential_attempts": ["scada / admin123", "root / 123456", "operator / winter24"],
                "command": "status --all",
                "commands": ["status --all", "scan relay subnet", "ps aux"],
                "severity": "medium",
            },
            {
                "id": "ATT-038",
                "timestamp": "14:05:27",
                "ip": "192.168.1.168",
                "protocol": "Modbus",
                "spoofed_mac": "28:61:A7:0E:23:B1",
                "credentials": "admin / 123456",
                "credential_attempts": ["admin / 123456", "root / alpha", "ops / winter24"],
                "command": "modbus write 0x04",
                "commands": ["status --all", "modbus write 0x04", "reboot generator-a"],
                "severity": "critical",
            },
            {
                "id": "ATT-037",
                "timestamp": "14:01:56",
                "ip": "172.20.6.19",
                "protocol": "SSH",
                "spoofed_mac": "50:EE:81:19:0B:4A",
                "credentials": "fieldops / alpha",
                "credential_attempts": ["fieldops / alpha", "admin / secure!", "ops / admin123"],
                "command": "scan relay subnet",
                "commands": ["ps aux", "scan relay subnet", "status --all"],
                "severity": "high",
            },
            {
                "id": "ATT-036",
                "timestamp": "13:57:21",
                "ip": "10.10.44.72",
                "protocol": "HTTP",
                "spoofed_mac": "A4:31:F8:79:55:09",
                "credentials": "admin / secure!",
                "credential_attempts": ["admin / secure!", "root / admin123", "operator / 123456"],
                "command": "cat /etc/shadow",
                "commands": ["status --all", "cat /etc/shadow", "dump creds"],
                "severity": "high",
            },
        ],
    },
    "events": [
        {"timestamp": "14:17:44", "level": "ok", "message": "RF bridge heartbeat stable across 4 decoy carriers."},
        {"timestamp": "14:16:53", "level": "warn", "message": "Western perimeter field strength elevated above 31 uT."},
        {"timestamp": "14:15:42", "level": "critical", "message": "Credential capture pipeline recorded hostile SSH replay on ATT-041."},
        {"timestamp": "14:11:09", "level": "ok", "message": "Thermal masking remained within ambient drift tolerance."},
    ],
}


def _coerce_float(value: object, fallback: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return fallback


def _format_duration(value: object, fallback: str = "--:--:--") -> str:
    if isinstance(value, str) and value.strip():
        return value
    if isinstance(value, (int, float)):
        total = max(0, int(value))
        hours, remainder = divmod(total, 3600)
        minutes, seconds = divmod(remainder, 60)
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
    return fallback


class HardwareSnapshotBackend:
    def __init__(self, snapshot_path: Path) -> None:
        self.lock = RLock()
        self.snapshot_path = snapshot_path
        self.command_history: deque[dict] = deque(maxlen=8)
        self.cached_snapshot = deepcopy(DEFAULT_SNAPSHOT)
        self.last_source_error: str | None = None
        self._log_event("Hardware telemetry backend online.", "ok")
        self._log_event(f"Snapshot source: {self.snapshot_path.name}", "ok")

    def _format_clock(self, stamp: float | None = None) -> str:
        if stamp is None:
            stamp = time.time()
        return datetime.fromtimestamp(stamp).strftime("%H:%M:%S")

    def _log_event(self, message: str, level: str = "info") -> None:
        self.command_history.appendleft({"timestamp": self._format_clock(), "level": level, "message": message})

    def _read_snapshot(self) -> dict:
        if self.snapshot_path.exists():
            try:
                payload = json.loads(self.snapshot_path.read_text(encoding="utf-8"))
                self.cached_snapshot = payload
                self.last_source_error = None
                return payload
            except (OSError, json.JSONDecodeError) as exc:
                message = f"{type(exc).__name__}: {exc}"
                if message != self.last_source_error:
                    self._log_event("Hardware snapshot unreadable. Serving cached backend telemetry.", "warn")
                    self.last_source_error = message
        elif self.last_source_error != "missing":
            self._log_event("Hardware snapshot file not found. Serving bundled backend telemetry.", "warn")
            self.last_source_error = "missing"
        return deepcopy(self.cached_snapshot)

    def _normalize_system(self, raw: dict) -> dict:
        snapshot_timestamp = raw.get("timestamp")
        if not snapshot_timestamp:
            snapshot_timestamp = self._format_clock(self.snapshot_path.stat().st_mtime) if self.snapshot_path.exists() else self._format_clock()
        return {
            "mode": str(raw.get("mode") or "PERIMETER SECURED"),
            "threat_level": str(raw.get("threat_level") or "ELEVATED"),
            "uptime": _format_duration(raw.get("uptime")),
            "timestamp": str(snapshot_timestamp),
            "source": str(raw.get("source") or "BACKEND HARDWARE SNAPSHOT"),
            "device": str(raw.get("device") or self.snapshot_path.name),
        }

    def _normalize_thermal(self, raw: dict) -> dict:
        return {
            "ambient_c": round(_coerce_float(raw.get("ambient_c"), 24.8), 1),
            "core_c": round(_coerce_float(raw.get("core_c"), 26.2), 1),
            "decoy_c": round(_coerce_float(raw.get("decoy_c"), 31.6), 1),
            "status": str(raw.get("status") or "MASKED"),
        }

    def _normalize_emf(self, raw: dict) -> dict:
        history = raw.get("history") if isinstance(raw.get("history"), list) else []
        history_values = [round(_coerce_float(value, 0.0), 1) for value in history[:24] if isinstance(value, (int, float, str))]
        current = round(_coerce_float(raw.get("current_ut"), history_values[-1] if history_values else 0.0), 1)
        if not history_values:
            history_values = [current]
        zone = str(raw.get("zone") or ("safe" if current < 28 else "elevated" if current < 38 else "critical")).lower()
        if zone not in {"safe", "elevated", "critical"}:
            zone = "safe"
        return {"current_ut": current, "zone": zone, "history": history_values}

    def _normalize_rf(self, raw: dict) -> dict:
        values_raw = raw.get("values") if isinstance(raw.get("values"), list) else []
        values = [round(_coerce_float(value, -80.0), 1) for value in values_raw[:64] if isinstance(value, (int, float, str))]
        if len(values) < 2:
            values = deepcopy(DEFAULT_SNAPSHOT["rf"]["values"])
        labels_raw = raw.get("labels") if isinstance(raw.get("labels"), list) else []
        labels = labels_raw[: len(values)] if len(labels_raw) == len(values) else list(range(len(values)))
        real_signature = raw.get("real_signature") if isinstance(raw.get("real_signature"), dict) else {}
        real_bin = int(real_signature.get("bin", len(values) // 2))
        real_bin = max(0, min(len(values) - 1, real_bin))
        return {
            "labels": labels,
            "values": values,
            "real_signature": {
                "bin": real_bin,
                "strength": round(_coerce_float(real_signature.get("strength"), values[real_bin]), 1),
            },
            "decoy_bins": [max(0, min(len(values) - 1, int(bin_value))) for bin_value in raw.get("decoy_bins", []) if isinstance(bin_value, (int, float))][:12],
            "decoy_ssids": [str(item) for item in raw.get("decoy_ssids", []) if str(item).strip()][:8],
        }

    def _normalize_shields(self, raw: object) -> list[dict]:
        if not isinstance(raw, list) or not raw:
            raw = DEFAULT_SNAPSHOT["shield_values"]
        shield_values = []
        for item in raw[:8]:
            if not isinstance(item, dict):
                continue
            state = str(item.get("state") or "WATCH").upper()
            shield_values.append(
                {
                    "sector": str(item.get("sector") or f"SEC-{len(shield_values) + 1:02d}"),
                    "shield": max(0, min(100, int(_coerce_float(item.get("shield"), 0)))),
                    "emf": round(_coerce_float(item.get("emf"), 0.0), 1),
                    "state": state if state in {"SECURE", "WATCH", "EXPOSED"} else "WATCH",
                }
            )
        return shield_values or deepcopy(DEFAULT_SNAPSHOT["shield_values"])

    def _normalize_deception(self, raw: object) -> list[dict]:
        if not isinstance(raw, list) or not raw:
            raw = DEFAULT_SNAPSHOT["deception"]
        normalized = []
        for item in raw[:4]:
            if not isinstance(item, dict):
                continue
            state = str(item.get("state") or "Disabled").title()
            normalized.append(
                {
                    "label": str(item.get("label") or "Module"),
                    "state": "Enabled" if state == "Enabled" else "Disabled",
                    "detail": str(item.get("detail") or "Backend state available."),
                }
            )
        return normalized or deepcopy(DEFAULT_SNAPSHOT["deception"])

    def _normalize_attack_log(self, raw: object) -> list[dict]:
        if not isinstance(raw, list) or not raw:
            raw = DEFAULT_SNAPSHOT["honeypot"]["attack_log"]
        normalized = []
        for index, item in enumerate(raw[:18]):
            if not isinstance(item, dict):
                continue
            commands = item.get("commands") if isinstance(item.get("commands"), list) else []
            command_list = [str(command) for command in commands[:10] if str(command).strip()]
            credentials = item.get("credential_attempts") if isinstance(item.get("credential_attempts"), list) else []
            credential_list = [str(entry) for entry in credentials[:10] if str(entry).strip()]
            severity = str(item.get("severity") or "medium").lower()
            if severity not in {"critical", "high", "medium"}:
                severity = "medium"
            fallback_command = command_list[-1] if command_list else str(item.get("command") or "status --all")
            normalized.append(
                {
                    "id": str(item.get("id") or f"ATT-{index + 1:03d}"),
                    "timestamp": str(item.get("timestamp") or "--:--:--"),
                    "ip": str(item.get("ip") or "0.0.0.0"),
                    "protocol": str(item.get("protocol") or "UNKNOWN"),
                    "spoofed_mac": str(item.get("spoofed_mac") or "--:--:--:--:--:--"),
                    "credentials": str(item.get("credentials") or (credential_list[0] if credential_list else "n/a")),
                    "credential_attempts": credential_list or [str(item.get("credentials") or "n/a")],
                    "command": str(item.get("command") or fallback_command),
                    "commands": command_list or [fallback_command],
                    "severity": severity,
                }
            )
        return normalized or deepcopy(DEFAULT_SNAPSHOT["honeypot"]["attack_log"])

    def _normalize_events(self, raw: object) -> list[dict]:
        base_events = []
        if isinstance(raw, list):
            for item in raw[:12]:
                if not isinstance(item, dict):
                    continue
                base_events.append(
                    {
                        "timestamp": str(item.get("timestamp") or "--:--:--"),
                        "level": str(item.get("level") or "info").lower(),
                        "message": str(item.get("message") or ""),
                    }
                )
        if not base_events:
            base_events = deepcopy(DEFAULT_SNAPSHOT["events"])
        events = list(self.command_history) + base_events
        return events[:12]

    def _build_snapshot(self, payload: dict) -> dict:
        system = self._normalize_system(payload.get("system", {}))
        thermal = self._normalize_thermal(payload.get("thermal", {}))
        emf = self._normalize_emf(payload.get("emf", {}))
        rf = self._normalize_rf(payload.get("rf", {}))
        shield_values = self._normalize_shields(payload.get("shield_values"))
        deception = self._normalize_deception(payload.get("deception"))
        attack_log = self._normalize_attack_log(payload.get("honeypot", {}).get("attack_log"))
        open_sessions_raw = payload.get("honeypot", {}).get("open_sessions")
        open_sessions = max(0, min(12, int(_coerce_float(open_sessions_raw, len(attack_log)))))
        return {
            "system": system,
            "thermal": thermal,
            "emf": emf,
            "rf": rf,
            "shield_values": shield_values,
            "deception": deception,
            "honeypot": {"open_sessions": open_sessions, "attack_log": attack_log},
            "events": self._normalize_events(payload.get("events")),
        }

    def handle_command(self, action: str, module: str | None = None) -> dict:
        del module
        with self.lock:
            if action == "activate_grid":
                message = "Enable deception request queued to hardware backend."
                level = "ok"
            elif action == "standby":
                message = "Disable deception request queued to hardware backend."
                level = "warn"
            elif action in {"trigger_probe", "inject_probe"}:
                return {"ok": False, "message": "Demo attack injection is disabled in hardware-backed mode."}
            else:
                return {"ok": False, "message": "Unknown command."}

            self._log_event(message, level)
            return {"ok": True, "message": message, "snapshot": self.get_snapshot()}

    def get_snapshot(self) -> dict:
        with self.lock:
            payload = self._read_snapshot()
            return self._build_snapshot(payload)


app = Flask(__name__)
snapshot_path = Path(os.environ.get("PHANTOM_GRID_SNAPSHOT_PATH", DEFAULT_SNAPSHOT_PATH))
backend = HardwareSnapshotBackend(snapshot_path)


@app.get("/")
def index() -> str:
    return render_template("index.html")


@app.get("/api/status")
def status() -> Response:
    return jsonify(backend.get_snapshot())


@app.post("/api/command")
def command() -> Response:
    payload = request.get_json(silent=True) or {}
    action = payload.get("action", "")
    module = payload.get("module")
    result = backend.handle_command(action, module)
    status_code = 200 if result.get("ok") else 400
    return jsonify(result), status_code


@app.get("/api/stream")
def stream() -> Response:
    def event_stream():
        while True:
            yield f"data: {json.dumps(backend.get_snapshot())}\n\n"
            time.sleep(4)

    return Response(
        event_stream(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
