"""
Feature Extractor Module
Extracts features from network packets for ML classification
This module is used alongside packet_capture.py
"""

import numpy as np
from datetime import datetime


class FeatureExtractor:
    """
    Extracts and validates features from network packet data
    for use with the trained ML models
    """

    # Expected feature order for the model
    FEATURE_ORDER = [
        'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
        'logged_in', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
        'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'dst_host_srv_count'
    ]

    # Valid values for categorical features
    VALID_PROTOCOLS = ['tcp', 'udp', 'icmp']

    VALID_FLAGS = [
        'OTH', 'REJ', 'RSTO', 'RSTOS0', 'RSTR', 'S0', 'S1', 'S2', 'S3', 'SF', 'SH'
    ]

    def __init__(self):
        self.extraction_count = 0

    def extract(self, packet_info):
        """
        Extract features from packet info dictionary

        Args:
            packet_info: Dictionary with packet details

        Returns:
            Dictionary with extracted features
        """
        self.extraction_count += 1

        features = {}

        # Duration (for single packets, this is 0)
        features['duration'] = packet_info.get('duration', 0)

        # Protocol type
        protocol = packet_info.get('protocol', 'tcp').lower()
        features['protocol_type'] = protocol if protocol in self.VALID_PROTOCOLS else 'tcp'

        # Service
        features['service'] = packet_info.get('service', 'other')

        # Flag
        flag = packet_info.get('flag', 'SF')
        features['flag'] = flag if flag in self.VALID_FLAGS else 'SF'

        # Byte counts
        features['src_bytes'] = max(0, int(packet_info.get('src_bytes', 0)))
        features['dst_bytes'] = max(0, int(packet_info.get('dst_bytes', 0)))

        # Logged in
        features['logged_in'] = 1 if packet_info.get('logged_in') else 0

        # Count features
        features['count'] = max(0, int(packet_info.get('count', 1)))
        features['srv_count'] = max(0, int(packet_info.get('srv_count', 1)))

        # Rate features (bounded 0-1)
        features['serror_rate'] = self._bound_rate(packet_info.get('serror_rate', 0))
        features['srv_serror_rate'] = self._bound_rate(packet_info.get('srv_serror_rate', 0))
        features['rerror_rate'] = self._bound_rate(packet_info.get('rerror_rate', 0))
        features['srv_rerror_rate'] = self._bound_rate(packet_info.get('srv_rerror_rate', 0))
        features['same_srv_rate'] = self._bound_rate(packet_info.get('same_srv_rate', 1))

        # Destination host service count
        features['dst_host_srv_count'] = min(255, max(0, int(packet_info.get('dst_host_srv_count', 0))))

        return features

    def _bound_rate(self, value):
        """Ensure rate is between 0 and 1"""
        try:
            return max(0.0, min(1.0, float(value)))
        except (ValueError, TypeError):
            return 0.0

    def validate_features(self, features):
        """
        Validate that all required features are present and valid

        Args:
            features: Dictionary of features

        Returns:
            Tuple of (is_valid, error_message)
        """
        for feature in self.FEATURE_ORDER:
            if feature not in features:
                return False, f"Missing feature: {feature}"

        # Validate protocol
        if features['protocol_type'] not in self.VALID_PROTOCOLS:
            return False, f"Invalid protocol: {features['protocol_type']}"

        # Validate flag
        if features['flag'] not in self.VALID_FLAGS:
            return False, f"Invalid flag: {features['flag']}"

        return True, None

    def create_test_features(self, attack_type='normal'):
        """
        Create test features for testing the classifier

        Args:
            attack_type: Type of attack to simulate

        Returns:
            Dictionary with test features
        """
        if attack_type == 'dos':
            # DOS attack characteristics
            return {
                'duration': 0,
                'protocol_type': 'tcp',
                'service': 'http',
                'flag': 'S0',
                'src_bytes': 0,
                'dst_bytes': 0,
                'logged_in': 0,
                'count': 150,
                'srv_count': 10,
                'serror_rate': 1.0,
                'srv_serror_rate': 1.0,
                'rerror_rate': 0.0,
                'srv_rerror_rate': 0.0,
                'same_srv_rate': 0.1,
                'dst_host_srv_count': 20
            }
        elif attack_type == 'probe':
            # Probe attack characteristics
            return {
                'duration': 0,
                'protocol_type': 'tcp',
                'service': 'private',
                'flag': 'REJ',
                'src_bytes': 0,
                'dst_bytes': 0,
                'logged_in': 0,
                'count': 300,
                'srv_count': 5,
                'serror_rate': 0.0,
                'srv_serror_rate': 0.0,
                'rerror_rate': 1.0,
                'srv_rerror_rate': 1.0,
                'same_srv_rate': 0.05,
                'dst_host_srv_count': 10
            }
        else:
            # Normal traffic characteristics
            return {
                'duration': 0,
                'protocol_type': 'tcp',
                'service': 'http',
                'flag': 'SF',
                'src_bytes': 500,
                'dst_bytes': 2000,
                'logged_in': 1,
                'count': 5,
                'srv_count': 5,
                'serror_rate': 0.0,
                'srv_serror_rate': 0.0,
                'rerror_rate': 0.0,
                'srv_rerror_rate': 0.0,
                'same_srv_rate': 1.0,
                'dst_host_srv_count': 200
            }
