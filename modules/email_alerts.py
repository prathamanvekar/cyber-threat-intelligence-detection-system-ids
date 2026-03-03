"""
Email Alerts Module
Sends SMTP email notifications for detected attacks
"""

import smtplib
import threading
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from config import get_config

config = get_config()


class EmailAlerter:
    """
    Email alerter for sending attack notifications
    """

    def __init__(self):
        self.enabled = config.EMAIL_ALERTS_ENABLED
        self.smtp_server = config.SMTP_SERVER
        self.smtp_port = config.SMTP_PORT
        self.username = config.SMTP_USERNAME
        self.password = config.SMTP_PASSWORD
        self.from_email = config.ALERT_EMAIL_FROM
        self.to_emails = config.ALERT_EMAIL_TO

        # Rate limiting
        self.last_alert_time = {}
        self.alert_cooldown = 60  # Seconds between alerts for same IP

    def send_alert(self, attack_info):
        """
        Send attack alert email

        Args:
            attack_info: Dictionary with attack details
        """
        if not self.enabled:
            return False, "Email alerts disabled"

        if not all([self.smtp_server, self.username, self.password, self.to_emails]):
            return False, "Email not configured"

        # Rate limiting check
        source_ip = attack_info.get('source_ip', 'unknown')
        now = datetime.now()

        if source_ip in self.last_alert_time:
            elapsed = (now - self.last_alert_time[source_ip]).total_seconds()
            if elapsed < self.alert_cooldown:
                return False, f"Rate limited ({self.alert_cooldown - elapsed:.0f}s remaining)"

        self.last_alert_time[source_ip] = now

        # Send in background thread
        thread = threading.Thread(
            target=self._send_email,
            args=(attack_info,),
            daemon=True
        )
        thread.start()

        return True, "Alert email queued"

    def _send_email(self, attack_info):
        """Send email (runs in thread)"""
        try:
            # Create message
            msg = MIMEMultipart('alternative')
            msg['Subject'] = self._create_subject(attack_info)
            msg['From'] = self.from_email
            msg['To'] = ', '.join(self.to_emails)

            # Create HTML body
            html_body = self._create_html_body(attack_info)
            text_body = self._create_text_body(attack_info)

            msg.attach(MIMEText(text_body, 'plain'))
            msg.attach(MIMEText(html_body, 'html'))

            # Send email
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.username, self.password)
                server.sendmail(self.from_email, self.to_emails, msg.as_string())

            print(f"Alert email sent for {attack_info.get('source_ip')}")

        except Exception as e:
            print(f"Error sending email: {e}")

    def _create_subject(self, attack_info):
        """Create email subject"""
        severity = "CRITICAL" if attack_info.get('confidence', 0) > 0.9 else "WARNING"
        attack_type = attack_info.get('attack_category', 'Unknown')
        source_ip = attack_info.get('source_ip', 'Unknown')

        return f"[{severity}] {attack_type} Attack Detected from {source_ip}"

    def _create_text_body(self, attack_info):
        """Create plain text email body"""
        return f"""
INTRUSION DETECTION ALERT
=========================

Timestamp: {attack_info.get('timestamp', datetime.now().isoformat())}
Attack Type: {attack_info.get('attack_category', 'Unknown')}
Source IP: {attack_info.get('source_ip', 'Unknown')}
Destination IP: {attack_info.get('destination_ip', 'Unknown')}
Confidence: {attack_info.get('confidence', 0) * 100:.1f}%

Top Triggering Features:
{self._format_features_text(attack_info.get('top_features', []))}

Action Taken: {attack_info.get('action', 'Alert generated')}

---
This is an automated alert from your IDS system.
        """

    def _create_html_body(self, attack_info):
        """Create HTML email body"""
        confidence = attack_info.get('confidence', 0) * 100
        color = "#e74c3c" if confidence > 90 else "#f39c12" if confidence > 70 else "#3498db"

        return f"""
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 0; padding: 20px; }}
        .header {{ background: {color}; color: white; padding: 20px; border-radius: 5px; }}
        .content {{ padding: 20px; background: #f9f9f9; margin-top: 10px; border-radius: 5px; }}
        .feature {{ background: white; padding: 10px; margin: 5px 0; border-left: 3px solid {color}; }}
        table {{ width: 100%; border-collapse: collapse; }}
        td {{ padding: 8px; border-bottom: 1px solid #ddd; }}
        .label {{ font-weight: bold; width: 150px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🚨 Intrusion Detection Alert</h1>
        <p>{attack_info.get('attack_category', 'Unknown')} Attack Detected</p>
    </div>

    <div class="content">
        <table>
            <tr><td class="label">Timestamp:</td><td>{attack_info.get('timestamp', datetime.now().isoformat())}</td></tr>
            <tr><td class="label">Attack Type:</td><td><strong>{attack_info.get('attack_category', 'Unknown')}</strong></td></tr>
            <tr><td class="label">Source IP:</td><td>{attack_info.get('source_ip', 'Unknown')}</td></tr>
            <tr><td class="label">Destination IP:</td><td>{attack_info.get('destination_ip', 'Unknown')}</td></tr>
            <tr><td class="label">Confidence:</td><td><strong>{confidence:.1f}%</strong></td></tr>
            <tr><td class="label">Action Taken:</td><td>{attack_info.get('action', 'Alert generated')}</td></tr>
        </table>

        <h3>Top Triggering Features:</h3>
        {self._format_features_html(attack_info.get('top_features', []))}
    </div>

    <p style="color: #666; font-size: 12px; margin-top: 20px;">
        This is an automated alert from your Intrusion Detection System.
    </p>
</body>
</html>
        """

    def _format_features_text(self, features):
        """Format features for text email"""
        if not features:
            return "  No feature data available"

        lines = []
        for f in features:
            lines.append(f"  • {f['feature']}: {f['value']} (importance: {f['importance']:.3f})")
        return '\n'.join(lines)

    def _format_features_html(self, features):
        """Format features for HTML email"""
        if not features:
            return "<p>No feature data available</p>"

        html = ""
        for f in features:
            html += f"""
            <div class="feature">
                <strong>{f['feature']}</strong>: {f['value']}
                (importance: {f['importance']:.3f})
            </div>
            """
        return html


# Singleton instance
_alerter_instance = None


def get_alerter():
    """Get or create alerter instance"""
    global _alerter_instance
    if _alerter_instance is None:
        _alerter_instance = EmailAlerter()
    return _alerter_instance
