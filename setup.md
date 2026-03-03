# Cyber IDS Setup Guide

This guide shows how to set up, configure `.env`, and run the project locally.

## 1) Prerequisites

- Python 3.10+ (recommended)
- `pip`
- Windows PowerShell (or Git Bash)
- Internet connection for API features

Notes:

- Packet capture (`scapy`) may require running terminal as Administrator.
- `yara-python` can be OS-sensitive; if install fails, update pip first and retry.

## 2) Create virtual environment

From project root:

### PowerShell

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

### Git Bash

```bash
python -m venv venv
source venv/Scripts/activate
python -m pip install --upgrade pip
```

## 3) Install dependencies

```bash
pip install -r requirements.txt
```

## 4) Create `.env`

Create a file named `.env` in project root and paste this template:

```dotenv
# Flask
SECRET_KEY=change-this-to-a-random-secret
FLASK_ENV=development

# Network Interface (optional, keep empty for auto-detect)
NETWORK_INTERFACE=

# Email Settings (optional)
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
ALERT_EMAIL_FROM=
ALERT_EMAIL_TO=

# GROQ AI (chatbot)
GROQ_API_KEY=
GROQ_MODEL=llama-3.1-8b-instant

# IP Reputation (optional)
ABUSEIPDB_API_KEY=
```

## 5) Run the app

```bash
python app.py
```

You should see:

- `Starting Flask server...`
- `Access the dashboard at: http://127.0.0.1:5001`

## 6) Open dashboard

- Main dashboard: http://127.0.0.1:5001
- IDS page: http://127.0.0.1:5001/dashboard/ids
- File scanner: http://127.0.0.1:5001/dashboard/scanner
- Chatbot: http://127.0.0.1:5001/dashboard/chatbot

## 7) Quick API checks

### Capture status

```bash
curl http://127.0.0.1:5001/api/capture/status
```

### Test classifier (PowerShell)

```powershell
$body = @{ attack_type = 'normal' } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:5001/api/test/classify' -ContentType 'application/json' -Body $body
```

### Test classifier (Bash)

```bash
curl -X POST http://127.0.0.1:5001/api/test/classify \
  -H "Content-Type: application/json" \
  -d '{"attack_type":"normal"}'
```

## 8) Common issues

- **Port mismatch**: app runs on `5001` (not `5000`).
- **PowerShell curl errors**: use `curl.exe` or `Invoke-RestMethod`.
- **Chatbot model errors**: ensure `.env` has `GROQ_MODEL=llama-3.1-8b-instant` and valid `GROQ_API_KEY`.
- **Capture start permission issues**: run terminal as Administrator.

---


