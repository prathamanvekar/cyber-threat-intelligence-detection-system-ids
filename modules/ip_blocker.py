"""
IP Blocker Module
Handles blocking and unblocking of malicious IP addresses
Supports Linux (iptables), Windows (netsh), and application-level blocking
"""

import subprocess
import platform
import threading
from datetime import datetime, timedelta
from config import get_config
from database.db import (
    block_ip as db_block_ip,
    unblock_ip as db_unblock_ip,
    is_ip_blocked,
    is_whitelisted,
    get_blocked_ips,
    cleanup_expired_blocks
)

config = get_config()


class IPBlocker:
    """
    IP Blocker class that handles firewall-level and application-level blocking
    """

    def __init__(self):
        self.os_type = platform.system().lower()
        self.blocked_ips_memory = set()  # In-memory set for fast lookup
        self.lock = threading.Lock()

        # Load existing blocked IPs
        self._load_blocked_ips()

        # Start cleanup thread
        self._start_cleanup_thread()

    def _load_blocked_ips(self):
        """Load blocked IPs from database"""
        try:
            blocked = get_blocked_ips(status='active')
            with self.lock:
                self.blocked_ips_memory = {b['ip_address'] for b in blocked}
            print(f"Loaded {len(self.blocked_ips_memory)} blocked IPs")
        except Exception as e:
            print(f"Error loading blocked IPs: {e}")

    def _start_cleanup_thread(self):
        """Start background thread to cleanup expired blocks"""
        def cleanup_loop():
            while True:
                try:
                    cleanup_expired_blocks()
                    self._load_blocked_ips()
                except Exception as e:
                    print(f"Cleanup error: {e}")
                threading.Event().wait(60)  # Run every minute

        thread = threading.Thread(target=cleanup_loop, daemon=True)
        thread.start()

    def block(self, ip_address, reason, attack_type=None, confidence=None,
              blocked_by='auto', duration_minutes=None, permanent=False):
        """
        Block an IP address

        Args:
            ip_address: IP to block
            reason: Reason for blocking
            attack_type: Type of attack detected
            confidence: Detection confidence
            blocked_by: 'auto' or 'admin'
            duration_minutes: How long to block
            permanent: If True, block permanently

        Returns:
            Tuple of (success, message)
        """
        # Check whitelist
        if is_whitelisted(ip_address):
            return False, f"IP {ip_address} is whitelisted and cannot be blocked"

        # Check if already blocked
        if self.is_blocked(ip_address):
            return False, f"IP {ip_address} is already blocked"

        # Set duration
        duration = duration_minutes or config.BLOCK_DURATION_MINUTES

        # Add to database
        block_id, error = db_block_ip(
            ip_address=ip_address,
            reason=reason,
            attack_type=attack_type,
            confidence=confidence,
            blocked_by=blocked_by,
            duration_minutes=duration,
            permanent=permanent
        )

        if error:
            return False, error

        # Add to memory set
        with self.lock:
            self.blocked_ips_memory.add(ip_address)

        # Try to add firewall rule
        firewall_result = self._add_firewall_rule(ip_address)

        message = f"IP {ip_address} blocked successfully"
        if not firewall_result:
            message += " (application-level only, firewall rule failed)"

        return True, message

    def unblock(self, ip_address):
        """
        Unblock an IP address

        Args:
            ip_address: IP to unblock

        Returns:
            Tuple of (success, message)
        """
        # Remove from database
        db_unblock_ip(ip_address)

        # Remove from memory
        with self.lock:
            self.blocked_ips_memory.discard(ip_address)

        # Remove firewall rule
        self._remove_firewall_rule(ip_address)

        return True, f"IP {ip_address} unblocked successfully"

    def is_blocked(self, ip_address):
        """
        Check if an IP is blocked

        Args:
            ip_address: IP to check

        Returns:
            Boolean indicating if blocked
        """
        with self.lock:
            return ip_address in self.blocked_ips_memory

    def get_all_blocked(self):
        """Get list of all blocked IPs"""
        return get_blocked_ips(status='active')

    def _add_firewall_rule(self, ip_address):
        """Add firewall rule to block IP"""
        try:
            if self.os_type == 'linux':
                return self._add_iptables_rule(ip_address)
            elif self.os_type == 'windows':
                return self._add_windows_rule(ip_address)
            elif self.os_type == 'darwin':  # macOS
                return self._add_pf_rule(ip_address)
            else:
                print(f"Unsupported OS for firewall rules: {self.os_type}")
                return False
        except Exception as e:
            print(f"Error adding firewall rule: {e}")
            return False

    def _remove_firewall_rule(self, ip_address):
        """Remove firewall rule"""
        try:
            if self.os_type == 'linux':
                return self._remove_iptables_rule(ip_address)
            elif self.os_type == 'windows':
                return self._remove_windows_rule(ip_address)
            elif self.os_type == 'darwin':
                return self._remove_pf_rule(ip_address)
            return False
        except Exception as e:
            print(f"Error removing firewall rule: {e}")
            return False

    # Linux iptables
    def _add_iptables_rule(self, ip_address):
        """Add iptables rule (Linux)"""
        try:
            # Block incoming
            subprocess.run(
                ['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'],
                check=True, capture_output=True
            )
            # Block outgoing
            subprocess.run(
                ['sudo', 'iptables', '-A', 'OUTPUT', '-d', ip_address, '-j', 'DROP'],
                check=True, capture_output=True
            )
            print(f"iptables rule added for {ip_address}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"iptables error: {e}")
            return False

    def _remove_iptables_rule(self, ip_address):
        """Remove iptables rule (Linux)"""
        try:
            subprocess.run(
                ['sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP'],
                capture_output=True
            )
            subprocess.run(
                ['sudo', 'iptables', '-D', 'OUTPUT', '-d', ip_address, '-j', 'DROP'],
                capture_output=True
            )
            return True
        except Exception:
            return False

    # Windows netsh
    def _add_windows_rule(self, ip_address):
        """Add Windows Firewall rule"""
        try:
            rule_name = f"IDS_Block_{ip_address.replace('.', '_')}"

            # Block inbound
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={rule_name}_IN',
                'dir=in', 'action=block',
                f'remoteip={ip_address}'
            ], check=True, capture_output=True, shell=True)

            # Block outbound
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={rule_name}_OUT',
                'dir=out', 'action=block',
                f'remoteip={ip_address}'
            ], check=True, capture_output=True, shell=True)

            print(f"Windows Firewall rule added for {ip_address}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"Windows Firewall error: {e}")
            return False

    def _remove_windows_rule(self, ip_address):
        """Remove Windows Firewall rule"""
        try:
            rule_name = f"IDS_Block_{ip_address.replace('.', '_')}"
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name={rule_name}_IN'
            ], capture_output=True, shell=True)
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name={rule_name}_OUT'
            ], capture_output=True, shell=True)
            return True
        except Exception:
            return False

    # macOS pf
    def _add_pf_rule(self, ip_address):
        """Add pf rule (macOS)"""
        # Note: pf rules require more complex handling
        # This is a simplified version
        print(f"macOS pf blocking not fully implemented for {ip_address}")
        return False

    def _remove_pf_rule(self, ip_address):
        """Remove pf rule (macOS)"""
        return False

    def should_auto_block(self, attack_category, confidence):
        """
        Determine if an attack should trigger auto-blocking

        Args:
            attack_category: Type of attack
            confidence: Detection confidence

        Returns:
            Boolean indicating if should block
        """
        if not config.AUTO_BLOCK_ENABLED:
            return False

        # Check if attack type is in auto-block list
        if attack_category in config.AUTO_BLOCK_ATTACK_TYPES:
            return confidence >= config.AUTO_BLOCK_THRESHOLD

        # For other attacks, require higher confidence
        return confidence >= 0.95


# Singleton instance
_blocker_instance = None


def get_blocker():
    """Get or create blocker instance"""
    global _blocker_instance
    if _blocker_instance is None:
        _blocker_instance = IPBlocker()
    return _blocker_instance
