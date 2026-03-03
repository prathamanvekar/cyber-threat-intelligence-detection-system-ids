"""
Database operations for Cyber Threat IDS
"""

import sqlite3
import json
import os
from datetime import datetime, timedelta
from contextlib import contextmanager
from config import get_config

config = get_config()


def get_db_path():
    """Get database path and ensure directory exists"""
    db_dir = os.path.dirname(config.DATABASE_PATH)
    if not os.path.exists(db_dir):
        os.makedirs(db_dir)
    return config.DATABASE_PATH


def init_db():
    """Initialize database with schema"""
    db_path = get_db_path()
    schema_path = os.path.join(os.path.dirname(__file__), 'schema.sql')

    with sqlite3.connect(db_path) as conn:
        with open(schema_path, 'r') as f:
            conn.executescript(f.read())
        conn.commit()

    print(f"Database initialized at: {db_path}")


@contextmanager
def get_db_connection():
    """Context manager for database connections"""
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


# ============================================================
# ATTACK OPERATIONS
# ============================================================

def log_attack(source_ip, attack_category, confidence, features=None,
               top_features=None, destination_ip=None, source_port=None,
               destination_port=None, protocol=None, attack_type=None):
    """Log a detected attack to database"""

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO attacks (
                source_ip, destination_ip, source_port, destination_port,
                protocol, attack_type, attack_category, confidence,
                features, top_features
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            protocol,
            attack_type or attack_category,
            attack_category,
            confidence,
            json.dumps(features) if features else None,
            json.dumps(top_features) if top_features else None
        ))
        conn.commit()

        # Update hourly stats
        update_hourly_stats(attack_category)

        return cursor.lastrowid


def get_attacks(limit=100, offset=0, attack_category=None,
                start_date=None, end_date=None, source_ip=None):
    """Get attack logs with optional filters"""

    with get_db_connection() as conn:
        query = 'SELECT * FROM attacks WHERE 1=1'
        params = []

        if attack_category:
            query += ' AND attack_category = ?'
            params.append(attack_category)

        if source_ip:
            query += ' AND source_ip = ?'
            params.append(source_ip)

        if start_date:
            query += ' AND timestamp >= ?'
            params.append(start_date)

        if end_date:
            query += ' AND timestamp <= ?'
            params.append(end_date)

        query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])

        cursor = conn.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]


def get_attack_stats(hours=24):
    """Get attack statistics for the specified time period"""

    with get_db_connection() as conn:
        since = datetime.now() - timedelta(hours=hours)

        # Total attacks by category
        cursor = conn.execute('''
            SELECT attack_category, COUNT(*) as count
            FROM attacks
            WHERE timestamp >= ?
            GROUP BY attack_category
        ''', (since,))

        category_counts = {row['attack_category']: row['count'] for row in cursor.fetchall()}

        # Top attacker IPs
        cursor = conn.execute('''
            SELECT source_ip, COUNT(*) as attack_count,
                   MAX(confidence) as max_confidence,
                   GROUP_CONCAT(DISTINCT attack_category) as attack_types
            FROM attacks
            WHERE timestamp >= ? AND attack_category != 'Normal'
            GROUP BY source_ip
            ORDER BY attack_count DESC
            LIMIT 10
        ''', (since,))

        top_attackers = [dict(row) for row in cursor.fetchall()]

        # Hourly distribution
        cursor = conn.execute('''
            SELECT strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                   COUNT(*) as count
            FROM attacks
            WHERE timestamp >= ? AND attack_category != 'Normal'
            GROUP BY hour
            ORDER BY hour
        ''', (since,))

        hourly_distribution = [dict(row) for row in cursor.fetchall()]

        # Total counts
        cursor = conn.execute('''
            SELECT COUNT(*) as total_attacks,
                   SUM(CASE WHEN attack_category != 'Normal' THEN 1 ELSE 0 END) as attack_count,
                   SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END) as blocked_count
            FROM attacks
            WHERE timestamp >= ?
        ''', (since,))

        totals = dict(cursor.fetchone())

        return {
            'category_counts': category_counts,
            'top_attackers': top_attackers,
            'hourly_distribution': hourly_distribution,
            'totals': totals
        }


def mark_false_positive(attack_id):
    """Mark an attack as false positive"""
    with get_db_connection() as conn:
        conn.execute('''
            UPDATE attacks SET is_false_positive = 1 WHERE id = ?
        ''', (attack_id,))
        conn.commit()


# ============================================================
# IP BLOCKING OPERATIONS
# ============================================================

def block_ip(ip_address, reason, attack_type=None, confidence=None,
             blocked_by='auto', duration_minutes=60, permanent=False):
    """Block an IP address"""

    # Check whitelist
    if is_whitelisted(ip_address):
        return None, "IP is whitelisted"

    expires_at = None if permanent else datetime.now() + timedelta(minutes=duration_minutes)

    with get_db_connection() as conn:
        try:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO blocked_ips (
                    ip_address, reason, attack_type, confidence,
                    blocked_at, expires_at, is_permanent, blocked_by, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active')
            ''', (
                ip_address, reason, attack_type, confidence,
                datetime.now(), expires_at, permanent, blocked_by
            ))
            conn.commit()

            # Update attack records
            conn.execute('''
                UPDATE attacks SET is_blocked = 1
                WHERE source_ip = ? AND is_blocked = 0
            ''', (ip_address,))
            conn.commit()

            return cursor.lastrowid, None

        except Exception as e:
            return None, str(e)


def unblock_ip(ip_address):
    """Unblock an IP address"""
    with get_db_connection() as conn:
        conn.execute('''
            UPDATE blocked_ips
            SET status = 'unblocked', unblocked_at = ?
            WHERE ip_address = ? AND status = 'active'
        ''', (datetime.now(), ip_address))
        conn.commit()


def get_blocked_ips(status='active'):
    """Get list of blocked IPs"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT * FROM blocked_ips
            WHERE status = ?
            ORDER BY blocked_at DESC
        ''', (status,))
        return [dict(row) for row in cursor.fetchall()]


def is_ip_blocked(ip_address):
    """Check if an IP is currently blocked"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT * FROM blocked_ips
            WHERE ip_address = ? AND status = 'active'
            AND (is_permanent = 1 OR expires_at > ?)
        ''', (ip_address, datetime.now()))
        return cursor.fetchone() is not None


def cleanup_expired_blocks():
    """Clean up expired IP blocks"""
    with get_db_connection() as conn:
        conn.execute('''
            UPDATE blocked_ips
            SET status = 'expired'
            WHERE status = 'active'
            AND is_permanent = 0
            AND expires_at <= ?
        ''', (datetime.now(),))
        conn.commit()


# ============================================================
# WHITELIST OPERATIONS
# ============================================================

def add_to_whitelist(ip_address, reason='Admin added', added_by='admin'):
    """Add IP to whitelist"""
    with get_db_connection() as conn:
        try:
            conn.execute('''
                INSERT INTO whitelist (ip_address, reason, added_by)
                VALUES (?, ?, ?)
            ''', (ip_address, reason, added_by))
            conn.commit()

            # Remove from blocked if present
            unblock_ip(ip_address)
            return True, None
        except sqlite3.IntegrityError:
            return False, "IP already whitelisted"


def remove_from_whitelist(ip_address):
    """Remove IP from whitelist"""
    with get_db_connection() as conn:
        conn.execute('DELETE FROM whitelist WHERE ip_address = ?', (ip_address,))
        conn.commit()


def is_whitelisted(ip_address):
    """Check if IP is whitelisted"""
    # Check config whitelist
    if ip_address in config.WHITELISTED_IPS:
        return True

    # Check database whitelist
    with get_db_connection() as conn:
        cursor = conn.execute(
            'SELECT 1 FROM whitelist WHERE ip_address = ?',
            (ip_address,)
        )
        return cursor.fetchone() is not None


def get_whitelist():
    """Get all whitelisted IPs"""
    with get_db_connection() as conn:
        cursor = conn.execute('SELECT * FROM whitelist ORDER BY added_at DESC')
        db_whitelist = [dict(row) for row in cursor.fetchall()]

    # Add config whitelist
    config_whitelist = [
        {'ip_address': ip, 'reason': 'Config file', 'added_by': 'system'}
        for ip in config.WHITELISTED_IPS
    ]

    return config_whitelist + db_whitelist


# ============================================================
# FILE SCAN OPERATIONS
# ============================================================

def log_file_scan(filename, file_hash_sha256, is_malicious, confidence,
                  threat_type=None, matched_rules=None, file_path=None,
                  file_size=None, file_hash_md5=None, scan_details=None):
    """Log a file scan result"""

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO file_scans (
                filename, file_path, file_size, file_hash_md5, file_hash_sha256,
                is_malicious, confidence, threat_type, matched_rules, scan_details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            filename, file_path, file_size, file_hash_md5, file_hash_sha256,
            is_malicious, confidence, threat_type,
            json.dumps(matched_rules) if matched_rules else None,
            scan_details
        ))
        conn.commit()
        return cursor.lastrowid


def get_file_scans(limit=50):
    """Get recent file scan results"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT * FROM file_scans ORDER BY scan_time DESC LIMIT ?
        ''', (limit,))
        return [dict(row) for row in cursor.fetchall()]


# ============================================================
# REPORT OPERATIONS
# ============================================================

def log_report(report_name, report_type, date_from, date_to, file_path, file_size):
    """Log a generated report"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO reports (
                report_name, report_type, date_from, date_to, file_path, file_size
            ) VALUES (?, ?, ?, ?, ?, ?)
        ''', (report_name, report_type, date_from, date_to, file_path, file_size))
        conn.commit()
        return cursor.lastrowid


def get_reports(limit=20):
    """Get list of generated reports"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT * FROM reports ORDER BY generated_at DESC LIMIT ?
        ''', (limit,))
        return [dict(row) for row in cursor.fetchall()]


# ============================================================
# STATISTICS OPERATIONS
# ============================================================

def update_hourly_stats(attack_category):
    """Update hourly statistics"""
    current_hour = datetime.now().replace(minute=0, second=0, microsecond=0)

    category_column_map = {
        'Normal': 'normal_count',
        'DOS': 'dos_count',
        'Probe': 'probe_count',
        'R2L': 'r2l_count',
        'U2R': 'u2r_count'
    }

    column = category_column_map.get(attack_category, 'normal_count')

    with get_db_connection() as conn:
        # Try to update existing record
        cursor = conn.execute(f'''
            UPDATE hourly_stats
            SET total_packets = total_packets + 1,
                {column} = {column} + 1
            WHERE hour_timestamp = ?
        ''', (current_hour,))

        # If no record exists, insert new one
        if cursor.rowcount == 0:
            conn.execute(f'''
                INSERT INTO hourly_stats (hour_timestamp, total_packets, {column})
                VALUES (?, 1, 1)
            ''', (current_hour,))

        conn.commit()


def get_dashboard_stats():
    """Get statistics for dashboard display"""
    with get_db_connection() as conn:
        # Today's stats
        today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)

        cursor = conn.execute('''
            SELECT
                SUM(total_packets) as total_packets,
                SUM(normal_count) as normal_count,
                SUM(dos_count) as dos_count,
                SUM(probe_count) as probe_count,
                SUM(r2l_count) as r2l_count,
                SUM(u2r_count) as u2r_count
            FROM hourly_stats
            WHERE hour_timestamp >= ?
        ''', (today,))

        today_stats = dict(cursor.fetchone())

        # Active blocks count
        cursor = conn.execute('''
            SELECT COUNT(*) as blocked_count FROM blocked_ips WHERE status = 'active'
        ''')
        blocked_count = cursor.fetchone()['blocked_count']

        return {
            'today': today_stats,
            'blocked_ips_count': blocked_count
        }


# ============================================================
# CHAT HISTORY OPERATIONS
# ============================================================

def save_chat_message(session_id, user_message, bot_response):
    """Save chat message to history"""
    with get_db_connection() as conn:
        conn.execute('''
            INSERT INTO chat_history (session_id, user_message, bot_response)
            VALUES (?, ?, ?)
        ''', (session_id, user_message, bot_response))
        conn.commit()


def get_chat_history(session_id, limit=50):
    """Get chat history for a session"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT * FROM chat_history
            WHERE session_id = ?
            ORDER BY timestamp DESC
            LIMIT ?
        ''', (session_id, limit))
        return [dict(row) for row in cursor.fetchall()]


# Initialize database on import
if __name__ == '__main__':
    init_db()
    print("Database initialized successfully!")
