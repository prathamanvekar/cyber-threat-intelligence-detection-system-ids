"""
Configuration settings for Cyber Threat IDS
"""

import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()


class Config:
    """Base configuration"""

    # Flask Settings
    SECRET_KEY = os.getenv('SECRET_KEY', 'your-secret-key-change-in-production')
    DEBUG = True

    # Database
    DATABASE_PATH = os.path.join(os.path.dirname(__file__), 'database', 'ids_database.db')

    # Model Paths
    MODELS_DIR = os.path.join(os.path.dirname(__file__), 'models')

    # Reports Directory
    REPORTS_DIR = os.path.join(os.path.dirname(__file__), 'reports')

    # Logs Directory
    LOGS_DIR = os.path.join(os.path.dirname(__file__), 'logs')

    # YARA Rules Directory
    YARA_RULES_DIR = os.path.join(os.path.dirname(__file__), 'yara_rules')

    # Upload folder for file scanning
    UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), 'uploads')
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50MB max file size

    # Network Interface for Packet Capture
    NETWORK_INTERFACE = os.getenv('NETWORK_INTERFACE', None)  # None = auto-detect

    # Email Settings (SMTP)
    SMTP_SERVER = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
    SMTP_PORT = int(os.getenv('SMTP_PORT', 587))
    SMTP_USERNAME = os.getenv('SMTP_USERNAME', '')
    SMTP_PASSWORD = os.getenv('SMTP_PASSWORD', '')
    ALERT_EMAIL_FROM = os.getenv('ALERT_EMAIL_FROM', '')
    ALERT_EMAIL_TO = os.getenv('ALERT_EMAIL_TO', '').split(',')

    # GROQ AI API Key and model
    GROQ_API_KEY = os.getenv('GROQ_API_KEY', '')
    GROQ_MODEL = os.getenv('GROQ_MODEL', 'llama-3.1-8b-instant')

    # IP Reputation APIs
    ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY', '')

    # IP Blocking Settings
    AUTO_BLOCK_ENABLED = True
    AUTO_BLOCK_THRESHOLD = 0.85
    AUTO_BLOCK_ATTACK_TYPES = ['DOS', 'U2R']
    BLOCK_DURATION_MINUTES = 60

    # Alert Settings
    ALERT_THRESHOLD = 0.70
    EMAIL_ALERTS_ENABLED = False

    # Whitelist IPs
    WHITELISTED_IPS = [
        '127.0.0.1',
        '192.168.1.1',
    ]

    # Detection Settings
    DETECTION_WINDOW_SECONDS = 2
    MAX_ALERTS_DISPLAY = 100


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False
    AUTO_BLOCK_ENABLED = True
    EMAIL_ALERTS_ENABLED = True


config_by_name = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig
}


def get_config():
    env = os.getenv('FLASK_ENV', 'development')
    return config_by_name.get(env, DevelopmentConfig)
