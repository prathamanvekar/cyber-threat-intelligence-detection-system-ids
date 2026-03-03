-- NSL-KDD Intrusion Detection System Database Schema

-- Attacks Log Table
CREATE TABLE IF NOT EXISTS attacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45),
    source_port INTEGER,
    destination_port INTEGER,
    protocol VARCHAR(10),
    attack_type VARCHAR(20) NOT NULL,
    attack_category VARCHAR(20) NOT NULL,
    confidence FLOAT NOT NULL,
    features JSON,
    top_features JSON,
    is_blocked BOOLEAN DEFAULT FALSE,
    is_false_positive BOOLEAN DEFAULT FALSE,
    notes TEXT
);

-- Blocked IPs Table
CREATE TABLE IF NOT EXISTS blocked_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address VARCHAR(45) UNIQUE NOT NULL,
    reason VARCHAR(255),
    attack_type VARCHAR(20),
    confidence FLOAT,
    blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME,
    is_permanent BOOLEAN DEFAULT FALSE,
    blocked_by VARCHAR(50) DEFAULT 'auto',
    unblocked_at DATETIME,
    status VARCHAR(20) DEFAULT 'active'
);

-- Whitelist Table
CREATE TABLE IF NOT EXISTS whitelist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address VARCHAR(45) UNIQUE NOT NULL,
    reason VARCHAR(255),
    added_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    added_by VARCHAR(50) DEFAULT 'admin'
);

-- File Scans Table
CREATE TABLE IF NOT EXISTS file_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename VARCHAR(255) NOT NULL,
    file_path VARCHAR(500),
    file_size INTEGER,
    file_hash_md5 VARCHAR(32),
    file_hash_sha256 VARCHAR(64),
    scan_time DATETIME DEFAULT CURRENT_TIMESTAMP,
    is_malicious BOOLEAN,
    confidence FLOAT,
    threat_type VARCHAR(100),
    matched_rules JSON,
    scan_details TEXT
);

-- Generated Reports Table
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_name VARCHAR(255) NOT NULL,
    report_type VARCHAR(50),
    date_from DATE,
    date_to DATE,
    generated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    file_path VARCHAR(500),
    file_size INTEGER
);

-- Hourly Statistics Table (for quick dashboard loading)
CREATE TABLE IF NOT EXISTS hourly_stats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hour_timestamp DATETIME NOT NULL,
    total_packets INTEGER DEFAULT 0,
    normal_count INTEGER DEFAULT 0,
    dos_count INTEGER DEFAULT 0,
    probe_count INTEGER DEFAULT 0,
    r2l_count INTEGER DEFAULT 0,
    u2r_count INTEGER DEFAULT 0,
    blocked_count INTEGER DEFAULT 0,
    UNIQUE(hour_timestamp)
);

-- System Settings Table
CREATE TABLE IF NOT EXISTS settings (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Chatbot History Table
CREATE TABLE IF NOT EXISTS chat_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id VARCHAR(100),
    user_message TEXT NOT NULL,
    bot_response TEXT NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for faster queries
CREATE INDEX IF NOT EXISTS idx_attacks_timestamp ON attacks(timestamp);
CREATE INDEX IF NOT EXISTS idx_attacks_source_ip ON attacks(source_ip);
CREATE INDEX IF NOT EXISTS idx_attacks_attack_category ON attacks(attack_category);
CREATE INDEX IF NOT EXISTS idx_blocked_ips_status ON blocked_ips(status);
CREATE INDEX IF NOT EXISTS idx_hourly_stats_timestamp ON hourly_stats(hour_timestamp);
