from __future__ import annotations

import json
import os
from collections import deque
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

from flask import Flask, jsonify, render_template, request

ROOT = Path(__file__).resolve().parent
DEFAULT_SNAPSHOT_PATH = ROOT / "data" / "hardware_snapshot.json"

DEFAULT_SNAPSHOT = {
    "system": {
        "mode": "PERIMETER SECURED",
        "threat_level": "CRITICAL",
        "uptime": "02:47:33",
        "timestamp": "20:47:33",
        "source": "EDGE MCU / SDR BRIDGE",
        "device": "OPS-RACK-04",
    },
    "thermal": {
        "ambient_c": 22.1,
        "core_c": 28.4,
        "decoy_c": 43.1,
        "status": "DECOY HOLD",
    },
    "emf": {
        "current_ut": 41.2,
        "zone": "critical",
        "history": [18.6, 20.4, 22.1, 24.7, 26.2, 28.8, 30.1, 33.9, 35.4, 37.2, 38.8, 41.2],
    },
    "rf": {
        "labels": list(range(24)),
        "values": [
            -84.2, -83.0, -82.1, -81.8, -79.4, -76.2, -71.0, -66.1,
            -61.7, -58.9, -64.8, -73.5, -75.8, -68.4, -59.3, -55.8,
            -60.1, -66.6, -71.4, -69.2, -63.6, -58.7, -62.1, -70.4,
        ],
        "real_signature": {"bin": 15, "strength": -55.8},
        "decoy_bins": [7, 9, 14, 21],
        "decoy_ssids": [
            "PHANTOM-ALPHA",
            "PHANTOM-BRAVO",
            "PHANTOM-GHOST",
            "PHANTOM-MESH",
        ],
    },
    "deception": [
        {"label": "RF Phantom Emitter", "state": "ACTIVE", "detail": "Decoy carrier broadcast sourced from SDR backend."},
        {"label": "Thermal Masking", "state": "ACTIVE", "detail": "Decoy thermal envelope locked to backend camera feed."},
        {"label": "Cyber Honeypot", "state": "ACTIVE", "detail": "Credential sink and command replay running on backend node."},
        {"label": "MQTT Relay", "state": "ACTIVE", "detail": "Telemetry bridge relaying field values to the dashboard."},
        {"label": "LoRa Mesh Comms", "state": "STANDBY", "detail": "Fallback comms path armed but not transmitting."},
    ],
    "honeypot": {
        "open_sessions": 5,
        "attack_log": [
            {
                "id": "ATT-053",
                "timestamp": "20:45:31",
                "ip": "10.10.0.180",
                "protocol": "Telnet",
                "spoofed_mac": "CA:FE:BA:BE:E3:34",
                "credentials": "admin / admin",
                "credential_attempts": ["admin / admin", "root / toor", "operator / letmein"],
                "command": "dump creds",
                "commands": ["uname -a", "cat /etc/shadow", "dump creds"],
                "severity": "critical",
            },
            {
                "id": "ATT-052",
                "timestamp": "20:44:13",
                "ip": "10.10.0.4",
                "protocol": "HTTP",
                "spoofed_mac": "CA:FE:BA:BE:55:1D",
                "credentials": "scada / admin123",
                "credential_attempts": ["scada / admin123", "root / 123456", "operator / secure!"],
                "command": "recon /api",
                "commands": ["GET /status", "GET /metrics", "recon /api"],
                "severity": "high",
            },
            {
                "id": "ATT-051",
                "timestamp": "20:42:28",
                "ip": "192.168.1.89",
                "protocol": "SSH",
                "spoofed_mac": "CA:AD:BE:EF:38:1E",
                "credentials": "field / zone4",
                "credential_attempts": ["field / zone4", "root / winter24", "ops / alpha"],
                "command": "/etc/shadow",
                "commands": ["whoami", "cat /etc/shadow", "grep admin /etc/passwd"],
                "severity": "critical",
            },
            {
                "id": "ATT-050",
                "timestamp": "20:41:19",
                "ip": "172.16.0.249",
                "protocol": "HTTP",
                "spoofed_mac": "CA:FE:BA:BE:94:1E",
                "credentials": "api / guest",
                "credential_attempts": ["api / guest", "operator / letmein", "root / admin123"],
                "command": "scan relay",
                "commands": ["GET /relay/map", "GET /relay/state", "scan relay"],
                "severity": "medium",
            },
            {
                "id": "ATT-049",
                "timestamp": "20:39:57",
                "ip": "172.16.0.178",
                "protocol": "SSH",
                "spoofed_mac": "CA:FE:BA:BE:00:4E",
                "credentials": "operator / letmein",
                "credential_attempts": ["operator / letmein", "ops / secure!", "root / qwerty"],
                "command": "dropper.sh",
                "commands": ["wget dropper.sh", "chmod +x dropper.sh", "./dropper.sh"],
                "severity": "high",
            },
        ],
    },
    "events": [
        {"timestamp": "20:45:31", "level": "critical", "message": "New attacker session attached to the deception relay."},
        {"timestamp": "20:44:13", "level": "warn", "message": "Spoofed API route probed through captive interface."},
        {"timestamp": "20:43:01", "level": "ok", "message": "Thermal camera ambient compensation remained stable."},
        {"timestamp": "20:42:28", "level": "critical", "message": "Credential replay attempt captured by honeypot backend."},
    ],
}


def _clock_label(stamp: datetime | None = None) -> str:
    return (stamp or datetime.now(timezone.utc)).strftime("%H:%M:%S")


def _coerce_float(value: object, fallback: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return fallback


def _format_duration(value: object, fallback: str = "--:--:--") -> str:
    if isinstance(value, str) and value.strip():
        return value
    if isinstance(value, (int, float)):
        total_seconds = max(0, int(value))
        hours, remainder = divmod(total_seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
    return fallback


def _normalize_module_state(value: object) -> str:
    state = str(value or "STANDBY").upper()
    aliases = {
        "ENABLED": "ACTIVE",
        "ONLINE": "ACTIVE",
        "ACTIVE": "ACTIVE",
        "DISABLED": "STANDBY",
        "OFFLINE": "STANDBY",
        "STANDBY": "STANDBY",
        "FAULT": "FAULT",
    }
    return aliases.get(state, "STANDBY")


class DashboardBackend:
    def __init__(self, snapshot_path: Path) -> None:
        self.lock = RLock()
        self.snapshot_path = snapshot_path
        self.cached_snapshot = deepcopy(DEFAULT_SNAPSHOT)
        self.command_history: deque[dict] = deque(maxlen=8)
        self.last_source_error: str | None = None
        self.control_enabled: bool | None = None
        self._log_event("Backend telemetry channel ready.", "ok")

    def _log_event(self, message: str, level: str = "ok") -> None:
        tone = str(level or "ok").lower()
        if tone not in {"ok", "warn", "critical"}:
            tone = "ok"
        self.command_history.appendleft(
            {
                "timestamp": _clock_label(),
                "level": tone,
                "message": message,
            }
        )

    def _read_snapshot(self) -> dict:
        if self.snapshot_path.exists():
            try:
                payload = json.loads(self.snapshot_path.read_text(encoding="utf-8"))
                if isinstance(payload, dict):
                    self.cached_snapshot = payload
                    self.last_source_error = None
                    return payload
            except (OSError, json.JSONDecodeError) as exc:
                message = f"{type(exc).__name__}: {exc}"
                if message != self.last_source_error:
                    self._log_event("Snapshot source unreadable. Serving cached backend telemetry.", "warn")
                    self.last_source_error = message
        elif self.last_source_error != "missing":
            self._log_event("Snapshot source missing. Serving bundled backend telemetry.", "warn")
            self.last_source_error = "missing"

        return deepcopy(self.cached_snapshot)

    def _normalize_system(self, raw: object) -> dict:
        data = raw if isinstance(raw, dict) else {}
        timestamp = data.get("timestamp")
        if not isinstance(timestamp, str) or not timestamp.strip():
            timestamp = _clock_label()

        threat_level = str(data.get("threat_level") or "ELEVATED").upper()
        if threat_level not in {"LOW", "ELEVATED", "HIGH", "CRITICAL"}:
            threat_level = "ELEVATED"

        return {
            "mode": str(data.get("mode") or "PERIMETER SECURED"),
            "threat_level": threat_level,
            "uptime": _format_duration(data.get("uptime")),
            "timestamp": timestamp,
            "source": str(data.get("source") or "BACKEND SNAPSHOT"),
            "device": str(data.get("device") or self.snapshot_path.name),
        }

    def _normalize_thermal(self, raw: object) -> dict:
        data = raw if isinstance(raw, dict) else {}
        return {
            "ambient_c": round(_coerce_float(data.get("ambient_c"), 22.0), 1),
            "core_c": round(_coerce_float(data.get("core_c"), 28.0), 1),
            "decoy_c": round(_coerce_float(data.get("decoy_c"), 40.0), 1),
            "status": str(data.get("status") or "MASKED").upper(),
        }

    def _normalize_emf(self, raw: object) -> dict:
        data = raw if isinstance(raw, dict) else {}
        history_raw = data.get("history") if isinstance(data.get("history"), list) else []
        history = [round(_coerce_float(item, 0.0), 1) for item in history_raw[:18]]
        current = round(_coerce_float(data.get("current_ut"), history[-1] if history else 0.0), 1)
        if not history:
            history = [current]
        zone = str(data.get("zone") or "").lower()
        if zone not in {"safe", "elevated", "critical"}:
            zone = "safe" if current < 18 else "elevated" if current < 32 else "critical"
        return {
            "current_ut": current,
            "zone": zone,
            "history": history,
        }

    def _normalize_rf(self, raw: object) -> dict:
        data = raw if isinstance(raw, dict) else {}
        values_raw = data.get("values") if isinstance(data.get("values"), list) else []
        values = [round(_coerce_float(item, -80.0), 1) for item in values_raw[:48]]
        if len(values) < 8:
            values = deepcopy(DEFAULT_SNAPSHOT["rf"]["values"])

        labels_raw = data.get("labels") if isinstance(data.get("labels"), list) else []
        labels = labels_raw[: len(values)] if len(labels_raw) == len(values) else list(range(len(values)))

        real_signature_raw = data.get("real_signature") if isinstance(data.get("real_signature"), dict) else {}
        real_bin = int(_coerce_float(real_signature_raw.get("bin"), len(values) // 2))
        real_bin = max(0, min(len(values) - 1, real_bin))

        decoy_bins_raw = data.get("decoy_bins") if isinstance(data.get("decoy_bins"), list) else []
        decoy_bins = [
            max(0, min(len(values) - 1, int(_coerce_float(item, 0))))
            for item in decoy_bins_raw[:12]
        ]

        decoy_ssids_raw = data.get("decoy_ssids") if isinstance(data.get("decoy_ssids"), list) else []
        decoy_ssids = [str(item) for item in decoy_ssids_raw[:10] if str(item).strip()]

        return {
            "labels": labels,
            "values": values,
            "real_signature": {
                "bin": real_bin,
                "strength": round(_coerce_float(real_signature_raw.get("strength"), values[real_bin]), 1),
            },
            "decoy_bins": decoy_bins,
            "decoy_ssids": decoy_ssids,
        }

    def _normalize_deception(self, raw: object) -> list[dict]:
        items = raw if isinstance(raw, list) and raw else DEFAULT_SNAPSHOT["deception"]
        normalized: list[dict] = []
        for item in items[:8]:
            if not isinstance(item, dict):
                continue
            normalized.append(
                {
                    "label": str(item.get("label") or "Module"),
                    "state": _normalize_module_state(item.get("state")),
                    "detail": str(item.get("detail") or "Backend state available."),
                }
            )
        return normalized or deepcopy(DEFAULT_SNAPSHOT["deception"])

    def _normalize_attack_log(self, raw: object) -> list[dict]:
        items = raw if isinstance(raw, list) and raw else DEFAULT_SNAPSHOT["honeypot"]["attack_log"]
        normalized: list[dict] = []
        for index, item in enumerate(items[:18]):
            if not isinstance(item, dict):
                continue

            commands_raw = item.get("commands") if isinstance(item.get("commands"), list) else []
            commands = [str(command) for command in commands_raw[:10] if str(command).strip()]

            credentials_raw = item.get("credential_attempts") if isinstance(item.get("credential_attempts"), list) else []
            credential_attempts = [str(entry) for entry in credentials_raw[:10] if str(entry).strip()]

            command = str(item.get("command") or (commands[-1] if commands else "status"))
            credential = str(item.get("credentials") or (credential_attempts[0] if credential_attempts else "n/a"))
            severity = str(item.get("severity") or "medium").lower()
            if severity not in {"low", "medium", "high", "critical"}:
                severity = "medium"

            normalized.append(
                {
                    "id": str(item.get("id") or f"ATT-{index + 1:03d}"),
                    "timestamp": str(item.get("timestamp") or "--:--:--"),
                    "ip": str(item.get("ip") or "0.0.0.0"),
                    "protocol": str(item.get("protocol") or "UNKNOWN"),
                    "spoofed_mac": str(item.get("spoofed_mac") or "--:--:--:--:--:--"),
                    "credentials": credential,
                    "credential_attempts": credential_attempts or [credential],
                    "command": command,
                    "commands": commands or [command],
                    "severity": severity,
                }
            )
        return normalized or deepcopy(DEFAULT_SNAPSHOT["honeypot"]["attack_log"])

    def _normalize_events(self, raw: object) -> list[dict]:
        items = raw if isinstance(raw, list) and raw else DEFAULT_SNAPSHOT["events"]
        normalized: list[dict] = []
        for item in items[:16]:
            if not isinstance(item, dict):
                continue
            level = str(item.get("level") or "ok").lower()
            if level not in {"ok", "warn", "critical"}:
                level = "ok"
            normalized.append(
                {
                    "timestamp": str(item.get("timestamp") or "--:--:--"),
                    "level": level,
                    "message": str(item.get("message") or ""),
                }
            )
        return normalized or deepcopy(DEFAULT_SNAPSHOT["events"])

    def _build_snapshot(self, payload: dict) -> dict:
        system = self._normalize_system(payload.get("system"))
        thermal = self._normalize_thermal(payload.get("thermal"))
        emf = self._normalize_emf(payload.get("emf"))
        rf = self._normalize_rf(payload.get("rf"))
        deception = self._normalize_deception(payload.get("deception"))
        honeypot_data = payload.get("honeypot") if isinstance(payload.get("honeypot"), dict) else {}
        attack_log = self._normalize_attack_log(honeypot_data.get("attack_log"))
        open_sessions = int(_coerce_float(honeypot_data.get("open_sessions"), len(attack_log)))
        events = self._normalize_events(payload.get("events"))

        return {
            "system": system,
            "thermal": thermal,
            "emf": emf,
            "rf": rf,
            "deception": deception,
            "honeypot": {
                "open_sessions": max(0, min(24, open_sessions)),
                "attack_log": attack_log,
            },
            "events": events,
        }

    def _resolve_control_state(self, snapshot: dict) -> bool:
        if self.control_enabled is None:
            mode = str(snapshot["system"].get("mode") or "").upper()
            self.control_enabled = "STANDBY" not in mode and "DISABLE" not in mode
        return self.control_enabled

    def _apply_control_overlay(self, snapshot: dict) -> dict:
        enabled = self._resolve_control_state(snapshot)
        snapshot["system"]["mode"] = "PERIMETER SECURED" if enabled else "FORCE STANDBY"
        snapshot["system"]["command_state"] = "ACTIVE" if enabled else "STANDBY"

        snapshot["control"] = {
            "enabled": enabled,
            "status_label": "GRID ACTIVE" if enabled else "GRID STANDBY",
            "message": "Backend command channel armed." if enabled else "Backend command channel holding modules in standby.",
        }

        adjusted_modules = []
        for item in snapshot["deception"]:
            module = dict(item)
            if module["state"] != "FAULT":
                module["state"] = "ACTIVE" if enabled else "STANDBY"
            adjusted_modules.append(module)
        snapshot["deception"] = adjusted_modules

        snapshot["events"] = (list(self.command_history) + snapshot["events"])[:16]
        return snapshot

    def handle_command(self, action: str) -> dict:
        with self.lock:
            if action == "activate_grid":
                self.control_enabled = True
                message = "Command uplinked: activate grid."
                self._log_event(message, "ok")
            elif action == "standby":
                self.control_enabled = False
                message = "Command uplinked: force standby."
                self._log_event(message, "warn")
            else:
                return {"ok": False, "message": "Unknown command."}

            return {"ok": True, "message": message, "snapshot": self.get_snapshot()}

    def get_snapshot(self) -> dict:
        with self.lock:
            payload = self._read_snapshot()
            snapshot = self._build_snapshot(payload)
            return self._apply_control_overlay(snapshot)


app = Flask(__name__)
backend = DashboardBackend(Path(os.environ.get("PHANTOM_GRID_SNAPSHOT_PATH", DEFAULT_SNAPSHOT_PATH)))


@app.get("/")
def index() -> str:
    return render_template("index.html")


@app.get("/api/status")
def status():
    return jsonify(backend.get_snapshot())


@app.post("/api/command")
def command():
    payload = request.get_json(silent=True) or {}
    result = backend.handle_command(str(payload.get("action") or ""))
    return jsonify(result), (200 if result.get("ok") else 400)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
