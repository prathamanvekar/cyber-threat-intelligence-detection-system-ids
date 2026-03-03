# Cyber Threat Intelligence Detection System (IDS)

A comprehensive, ML-powered Intrusion Detection System that combines machine learning, real-time packet capture, and threat intelligence to identify and respond to cyber threats in real-time.

## 🎯 Features

### Core Detection & Analysis

- **ML-Based Threat Classification**: Uses ensemble models (Random Forest, XGBoost, Voting Classifier, Isolation Forest) to classify network traffic and identify attack patterns
- **Real-Time Packet Capture**: Sniffs and analyzes network packets in real-time
- **Feature Extraction**: Automatically extracts relevant network features for threat detection
- **Attack Mapping**: Correlates detected threats with known attack types

### Security Operations

- **IP Blocker & Whitelist Management**: Quickly block malicious IPs or whitelist safe ones
- **IP Reputation Checking**: Validates IPs against threat intelligence databases (AbuseIPDB integration)
- **File Scanning**: YARA-based malware detection for uploaded files
- **Email Alerts**: Automatic notifications for detected threats

### User Interface & Reporting

- **Interactive Dashboard**: Real-time visualization of threats, statistics, and system health
- **AI Chatbot**: GROQ-powered chatbot for querying threat intelligence and system status
- **Report Generation**: Generate detailed PDF/visual reports on detected attacks
- **WebSocket Support**: Live updates across all connected dashboards via SocketIO

### Data Management

- **SQLite Database**: Persistent storage of attacks, scans, and alerts
- **Attack History**: Track all detected threats with detailed metadata
- **Scan Logs**: Complete audit trail of file scans and results
- **Dashboard Analytics**: Aggregate statistics and trends visualization

## 🚀 Quick Start

### Prerequisites

- **Python 3.10+** (recommended: 3.11 or 3.12)
- **pip** package manager
- Administrator access (for packet capture on Windows)
- Internet connection (for AI chatbot and IP reputation checks)

### Installation

1. **Clone the repository**

   ```bash
   git clone https://github.com/yourusername/cyber-ids.git
   cd cyber-ids
   ```

2. **Create a virtual environment**

   **PowerShell:**

   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   python -m pip install --upgrade pip
   ```

   **Git Bash/Linux/macOS:**

   ```bash
   python -m venv venv
   source venv/Scripts/activate
   python -m pip install --upgrade pip
   ```

3. **Install dependencies**

   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables**

   Create a `.env` file in the project root:

   ```dotenv
   # Flask Configuration
   SECRET_KEY=your-random-secret-key-here-change-in-production
   FLASK_ENV=development

   # Network Settings (optional - leave empty for auto-detect)
   NETWORK_INTERFACE=

   # GROQ AI API (for chatbot feature)
   GROQ_API_KEY=your-groq-api-key
   GROQ_MODEL=llama-3.1-8b-instant

   # Email Alerts (optional)
   SMTP_SERVER=smtp.gmail.com
   SMTP_PORT=587
   SMTP_USERNAME=your-email@gmail.com
   SMTP_PASSWORD=your-app-password
   ALERT_EMAIL_FROM=your-email@gmail.com
   ALERT_EMAIL_TO=recipient@example.com,another@example.com

   # IP Reputation (optional)
   ABUSEIPDB_API_KEY=your-abuseipdb-key
   ```

### Running the Application

```bash
python app.py
```

You'll see output like:

```
============================================================
INITIALIZING CYBER THREAT IDS
============================================================

Loading ML models...
✓ Classifier loaded successfully
✓ Feature extractor initialized
✓ IP Blocker initialized
✓ File Scanner initialized
✓ Report Generator initialized

============================================================
SYSTEM READY
============================================================

Starting Flask server...
Access the dashboard at: http://127.0.0.1:5001
```

## 📊 Accessing the Dashboard

Open your browser and navigate to:

- **Main Dashboard**: http://127.0.0.1:5001
- **IDS Monitoring**: http://127.0.0.1:5001/dashboard/ids
- **File Scanner**: http://127.0.0.1:5001/dashboard/scanner
- **IP Reputation**: http://127.0.0.1:5001/dashboard/ip_reputation
- **AI Chatbot**: http://127.0.0.1:5001/dashboard/chatbot
- **Reports**: http://127.0.0.1:5001/dashboard/reports

## 🔧 API Endpoints

### Capture Control

```bash
# Check capture status
curl http://127.0.0.1:5001/api/capture/status

# Start packet capture
curl -X POST http://127.0.0.1:5001/api/capture/start

# Stop packet capture
curl -X POST http://127.0.0.1:5001/api/capture/stop
```

### Threat Classification

```bash
# Test classifier (PowerShell)
$body = @{ attack_type = 'normal' } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:5001/api/test/classify' `
  -ContentType 'application/json' -Body $body

# Test classifier (Bash)
curl -X POST http://127.0.0.1:5001/api/test/classify \
  -H "Content-Type: application/json" \
  -d '{"attack_type":"normal"}'
```

### File Scanning

```bash
# Upload file for malware scanning (PowerShell)
$file = @{file=([System.IO.FileInfo](Get-Item "path/to/file")).OpenRead()}
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:5001/api/scan' `
  -Form $file

# Upload file (Bash)
curl -X POST http://127.0.0.1:5001/api/scan \
  -F "file=@path/to/file"
```

### IP Reputation

```bash
# Check IP reputation
curl "http://127.0.0.1:5001/api/ip/check?ip=192.168.1.1"
```

## 📁 Project Structure

```
cyber-ids/
├── app.py                 # Main Flask application
├── config.py             # Configuration settings
├── requirements.txt      # Python dependencies
├── database/
│   ├── __init__.py
│   ├── db.py            # SQLite database interface
│   └── schema.sql       # Database schema
├── modules/
│   ├── classifier.py      # ML threat classifier
│   ├── packet_capture.py  # Network packet sniffing
│   ├── feature_extractor.py # Feature engineering
│   ├── file_scanner.py    # YARA-based malware detection
│   ├── ip_blocker.py      # IP blocking/whitelist
│   ├── ip_reputation.py   # IP reputation checking
│   ├── email_alerts.py    # Email notifications
│   ├── chatbot.py         # AI chatbot (GROQ)
│   └── report_generator.py # Report generation
├── models/
│   ├── voting_classifier.pkl  # Ensemble ML model
│   ├── isolation_forest.pkl   # Anomaly detection model
│   ├── feature_config.json    # Feature mappings
│   └── service_mapping.json   # Service definitions
├── templates/            # HTML dashboard templates
├── static/
│   ├── css/             # Dashboard styles
│   └── js/              # Dashboard scripts
└── database/
    └── ids_database.db  # SQLite database (auto-created)
```

## ⚙️ Configuration

### Key Settings in `config.py`

- `SECRET_KEY`: Flask session encryption (change in production)
- `DATABASE_PATH`: SQLite database location
- `NETWORK_INTERFACE`: Network adapter for packet capture (auto-detect if None)
- `MAX_CONTENT_LENGTH`: Maximum file upload size (50MB default)
- `GROQ_API_KEY`: AI chatbot API key
- `SMTP_*`: Email alert configuration

### Feature Configuration

Edit `models/feature_config.json` to customize:

- Network features to extract
- Attack type classifications
- Detection thresholds

## 🔐 Security Considerations

- **Change `SECRET_KEY`** in production to a random, secure value
- **Use HTTPS** when deploying to production
- **Limit file upload size** based on your system resources
- **Secure SMTP credentials** - use environment variables, not hardcoded
- **Restrict API access** - add authentication in production
- **Run as non-admin** when possible (except packet capture, which requires elevated privileges)

## 🐛 Troubleshooting

### Common Issues

| Issue                                | Solution                                                                 |
| ------------------------------------ | ------------------------------------------------------------------------ |
| **Port already in use**              | Change port in `config.py` or kill process using port 5001               |
| **Packet capture permission denied** | Run terminal/PowerShell as Administrator                                 |
| **YARA rules not loading**           | Ensure `yara_rules/` directory exists with YARA rule files               |
| **Chatbot not responding**           | Verify `GROQ_API_KEY` in `.env` and that API has quota available         |
| **ML models not loading**            | Check that model files exist in `models/` directory                      |
| **Email alerts failing**             | Verify SMTP credentials in `.env` (Gmail requires app-specific password) |

### Enable Debug Mode

Add to `.env`:

```dotenv
FLASK_DEBUG=1
FLASK_ENV=development
```

## 📚 Dependencies

- **Flask**: Web framework
- **scikit-learn, XGBoost**: Machine learning models
- **Scapy**: Packet capture and analysis
- **YARA**: Malware pattern matching
- **GROQ**: AI chatbot API client
- **ReportLab, Matplotlib**: Report generation
- **SocketIO**: Real-time dashboard updates

See [requirements.txt](requirements.txt) for complete list.

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see LICENSE file for details.

## 📧 Support

For issues, questions, or suggestions:

- Open an issue on GitHub
- Check existing documentation in `setup.md`
- Review the troubleshooting section above

## 🎓 How It Works

1. **Network Monitoring**: The system captures live network packets from your network interface
2. **Feature Extraction**: Network flows are processed to extract ML-relevant features
3. **Threat Classification**: The ensemble ML model analyzes features and predicts threat type
4. **File Scanning**: Uploaded files are scanned against YARA malware signatures
5. **IP Intelligence**: Detected IPs are checked against threat databases
6. **Alert & Response**: Threats trigger email alerts and IP blocking actions
7. **Reporting**: Comprehensive reports are generated for security analysis

## 🔄 Real-Time Updates

The dashboard uses WebSocket connections to display:

- Live threat detections (updated instantly)
- Packet capture statistics
- Scan results
- System health metrics

Open multiple browser tabs to see real-time synchronization across all dashboards.

---

**Built with ❤️ for cybersecurity professionals and threat hunters**
