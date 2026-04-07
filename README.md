# PHANTOM GRID Dashboard

A Flask dashboard for the PHANTOM GRID concept with a wide horizontal operations layout.

## Data Source

The app no longer depends on generated frontend telemetry. It reads its dashboard payload from a backend snapshot source instead:

- default snapshot path: `data/hardware_snapshot.json`
- override path: `PHANTOM_GRID_SNAPSHOT_PATH`

That means a hardware bridge, SDR process, MQTT consumer, or another backend agent can keep writing the same JSON shape to that file and the UI will render it directly.

## Run

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

## Notes

- The dashboard polls `/api/status` for backend data.
- Enable and disable actions are sent to the backend command endpoint.
- Demo attack injection is disabled in hardware-backed mode.
- Update `data/hardware_snapshot.json` or point `PHANTOM_GRID_SNAPSHOT_PATH` to your real hardware snapshot feed.
