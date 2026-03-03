"""
IP Reputation Module
Checks IP reputation using external APIs (AbuseIPDB)
"""

import requests
from datetime import datetime, timedelta
from config import get_config

config = get_config()


class IPReputationChecker:
    """
    Check IP reputation using AbuseIPDB and other sources
    """

    def __init__(self):
        self.abuseipdb_key = config.ABUSEIPDB_API_KEY
        self.cache = {}  # Simple in-memory cache
        self.cache_duration = timedelta(hours=1)

    def check_ip(self, ip_address):
        """
        Check IP reputation

        Args:
            ip_address: IP to check

        Returns:
            Dictionary with reputation data
        """
        # Check cache
        cached = self._get_from_cache(ip_address)
        if cached:
            return cached

        result = {
            'ip_address': ip_address,
            'checked_at': datetime.now().isoformat(),
            'abuseipdb': None,
            'overall_score': 50,  # Default neutral score
            'risk_level': 'Unknown',
            'is_malicious': False
        }

        # Check AbuseIPDB
        if self.abuseipdb_key:
            abuseipdb_result = self._check_abuseipdb(ip_address)
            if abuseipdb_result:
                result['abuseipdb'] = abuseipdb_result
                result['overall_score'] = 100 - abuseipdb_result.get('abuseConfidenceScore', 0)
                result['is_malicious'] = abuseipdb_result.get('abuseConfidenceScore', 0) > 50

        # Determine risk level
        score = result['overall_score']
        if score >= 80:
            result['risk_level'] = 'Low'
        elif score >= 50:
            result['risk_level'] = 'Medium'
        elif score >= 20:
            result['risk_level'] = 'High'
        else:
            result['risk_level'] = 'Critical'

        # Cache result
        self._add_to_cache(ip_address, result)

        return result

    def _check_abuseipdb(self, ip_address):
        """Check IP on AbuseIPDB"""
        try:
            url = 'https://api.abuseipdb.com/api/v2/check'

            headers = {
                'Accept': 'application/json',
                'Key': self.abuseipdb_key
            }

            params = {
                'ipAddress': ip_address,
                'maxAgeInDays': 90,
                'verbose': True
            }

            response = requests.get(url, headers=headers, params=params, timeout=10)

            if response.status_code == 200:
                data = response.json().get('data', {})

                return {
                    'ipAddress': data.get('ipAddress'),
                    'isPublic': data.get('isPublic'),
                    'abuseConfidenceScore': data.get('abuseConfidenceScore', 0),
                    'countryCode': data.get('countryCode'),
                    'countryName': data.get('countryName'),
                    'isp': data.get('isp'),
                    'domain': data.get('domain'),
                    'totalReports': data.get('totalReports', 0),
                    'numDistinctUsers': data.get('numDistinctUsers', 0),
                    'lastReportedAt': data.get('lastReportedAt'),
                    'usageType': data.get('usageType'),
                    'isTor': data.get('isTor', False),
                    'isWhitelisted': data.get('isWhitelisted', False),
                    'reports': data.get('reports', [])[:5]  # Last 5 reports
                }
            else:
                print(f"AbuseIPDB API error: {response.status_code}")
                return None

        except Exception as e:
            print(f"Error checking AbuseIPDB: {e}")
            return None

    def _get_from_cache(self, ip_address):
        """Get cached result if still valid"""
        if ip_address in self.cache:
            cached_time, data = self.cache[ip_address]
            if datetime.now() - cached_time < self.cache_duration:
                data['from_cache'] = True
                return data
        return None

    def _add_to_cache(self, ip_address, data):
        """Add result to cache"""
        self.cache[ip_address] = (datetime.now(), data)

    def get_ip_info(self, ip_address):
        """
        Get basic IP information (without external API)

        Args:
            ip_address: IP to check

        Returns:
            Dictionary with basic IP info
        """
        import socket

        info = {
            'ip_address': ip_address,
            'is_private': self._is_private_ip(ip_address),
            'version': 4 if '.' in ip_address else 6,
        }

        # Try reverse DNS
        try:
            hostname = socket.gethostbyaddr(ip_address)[0]
            info['hostname'] = hostname
        except socket.herror:
            info['hostname'] = None

        return info

    def _is_private_ip(self, ip_address):
        """Check if IP is private"""
        import ipaddress

        try:
            ip = ipaddress.ip_address(ip_address)
            return ip.is_private
        except ValueError:
            return False


# Singleton instance
_checker_instance = None


def get_ip_checker():
    """Get or create IP checker instance"""
    global _checker_instance
    if _checker_instance is None:
        _checker_instance = IPReputationChecker()
    return _checker_instance
