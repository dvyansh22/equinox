# PHANTOM GRID Dashboard

A demo Flask dashboard for the PHANTOM GRID embedded systems hackathon project.

## Features
- Toggle RF phantom, thermal masking, and honeypot deception
- Live simulated RF spectrum graph
- Thermal feed visualization
- Operational map with real and phantom nodes
- Honeypot attack log simulation

## Setup
1. Create and activate a Python virtual environment.
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. Install dependencies.
   ```powershell
   pip install -r requirements.txt
   ```
3. Run the Flask app.
   ```powershell
   python app.py
   ```
4. Open `http://127.0.0.1:5000` in your browser.

## Notes
- This demo uses simulated RF, thermal, and honeypot data.
- Replace the API endpoints and MQTT control logic with your actual embedded system integration for a full PHANTOM GRID implementation.
