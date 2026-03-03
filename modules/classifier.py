"""
ML Classifier Module for Cyber Threat IDS
Loads trained models and makes predictions
"""

import pickle
import json
import os
import numpy as np
import pandas as pd
from config import get_config

config = get_config()


class ThreatClassifier:
    """
    Threat classifier using trained Random Forest, XGBoost,
    Voting Classifier, and Isolation Forest models
    """

    def __init__(self):
        self.models_loaded = False
        self.voting_classifier = None
        self.isolation_forest = None
        self.random_forest = None
        self.xgboost = None
        self.scaler = None
        self.label_encoders = None
        self.feature_config = None
        self.feature_importance = None
        self.service_mapping = None

        # Load models
        self._load_models()

    def _load_models(self):
        """Load all trained models and artifacts"""
        try:
            models_dir = config.MODELS_DIR

            # Load Voting Classifier (primary model)
            with open(os.path.join(models_dir, 'voting_classifier.pkl'), 'rb') as f:
                self.voting_classifier = pickle.load(f)
            print("✓ Voting Classifier loaded")

            # Load Isolation Forest (anomaly detection)
            with open(os.path.join(models_dir, 'isolation_forest.pkl'), 'rb') as f:
                self.isolation_forest = pickle.load(f)
            print("✓ Isolation Forest loaded")

            # Load individual models for feature importance
            with open(os.path.join(models_dir, 'random_forest_model.pkl'), 'rb') as f:
                self.random_forest = pickle.load(f)
            print("✓ Random Forest loaded")

            with open(os.path.join(models_dir, 'xgboost_model.pkl'), 'rb') as f:
                self.xgboost = pickle.load(f)
            print("✓ XGBoost loaded")

            # Load Scaler
            with open(os.path.join(models_dir, 'scaler.pkl'), 'rb') as f:
                self.scaler = pickle.load(f)
            print("✓ Scaler loaded")

            # Load Label Encoders
            with open(os.path.join(models_dir, 'label_encoders.pkl'), 'rb') as f:
                self.label_encoders = pickle.load(f)
            print("✓ Label Encoders loaded")

            # Load Feature Config
            with open(os.path.join(models_dir, 'feature_config.json'), 'r') as f:
                self.feature_config = json.load(f)
            print("✓ Feature Config loaded")

            # Load Feature Importance
            self.feature_importance = pd.read_csv(
                os.path.join(models_dir, 'feature_importance.csv')
            )
            print("✓ Feature Importance loaded")

            # Load Service Mapping
            with open(os.path.join(models_dir, 'service_mapping.json'), 'r') as f:
                self.service_mapping = json.load(f)
            print("✓ Service Mapping loaded")

            self.models_loaded = True
            print("\n✓ All models loaded successfully!")

        except Exception as e:
            print(f"✗ Error loading models: {e}")
            self.models_loaded = False
            raise

    def preprocess_features(self, features_dict):
        """
        Preprocess raw features for model input

        Args:
            features_dict: Dictionary with feature names and values

        Returns:
            Scaled numpy array ready for prediction
        """
        # Expected features in order
        feature_columns = self.feature_config['feature_columns']

        # Create feature array
        features = []

        for col in feature_columns:
            if col.endswith('_encoded'):
                # Handle encoded categorical features
                original_col = col.replace('_encoded', '')
                value = features_dict.get(original_col, 'other')

                # Get encoder
                encoder = self.label_encoders.get(original_col)
                if encoder:
                    try:
                        encoded_value = encoder.transform([str(value)])[0]
                    except ValueError:
                        # Unknown category - use most common (0)
                        encoded_value = 0
                else:
                    encoded_value = 0

                features.append(encoded_value)
            else:
                # Numeric feature
                features.append(float(features_dict.get(col, 0)))

        # Convert to numpy array and reshape
        features_array = np.array(features).reshape(1, -1)

        # Scale features
        features_scaled = self.scaler.transform(features_array)

        return features_scaled

    def predict(self, features_dict):
        """
        Make prediction on network traffic

        Args:
            features_dict: Dictionary with extracted features

        Returns:
            Dictionary with prediction results
        """
        if not self.models_loaded:
            raise RuntimeError("Models not loaded!")

        # Preprocess features
        features_scaled = self.preprocess_features(features_dict)

        # Get predictions from Voting Classifier
        prediction = self.voting_classifier.predict(features_scaled)[0]
        probabilities = self.voting_classifier.predict_proba(features_scaled)[0]

        # Get anomaly score from Isolation Forest
        anomaly_score = self.isolation_forest.decision_function(features_scaled)[0]
        is_anomaly = bool(self.isolation_forest.predict(features_scaled)[0] == -1)

        # Get class name
        class_mapping = self.feature_config['class_mapping']
        predicted_class = class_mapping[str(prediction)]
        confidence = float(probabilities[prediction])

        # Get top contributing features
        top_features = self._get_top_features(features_dict, features_scaled)

        # Determine if it's an attack
        is_attack = bool(predicted_class != 'Normal' or is_anomaly)

        return {
            'predicted_class': predicted_class,
            'confidence': confidence,
            'probabilities': {
                class_mapping[str(i)]: float(prob)
                for i, prob in enumerate(probabilities)
            },
            'is_attack': is_attack,
            'is_anomaly': is_anomaly,
            'anomaly_score': float(anomaly_score),
            'top_features': top_features
        }

    def _get_top_features(self, features_dict, features_scaled, top_n=3):
        """Get top contributing features for this prediction"""

        # Get feature importance
        feature_columns = self.feature_config['feature_columns']
        importances = self.feature_importance['avg_importance'].values

        # Calculate contribution (importance * normalized feature value)
        contributions = []

        for i, col in enumerate(feature_columns):
            importance = importances[i]
            value = features_scaled[0][i]
            contribution = abs(importance * value)

            # Get original feature name
            original_col = col.replace('_encoded', '')
            original_value = features_dict.get(original_col, 0)

            contributions.append({
                'feature': original_col,
                'importance': float(importance),
                'value': original_value,
                'contribution': float(contribution)
            })

        # Sort by contribution and return top N
        contributions.sort(key=lambda x: x['contribution'], reverse=True)
        return contributions[:top_n]

    def get_service_from_port(self, port, protocol='tcp'):
        """Map port number to service name"""
        if not self.service_mapping:
            return 'other'

        port_mapping = self.service_mapping.get('port_to_service', {})

        # Try to find port in mapping
        service = port_mapping.get(str(port), port_mapping.get(port))

        if service:
            return service

        # Return default based on protocol
        if protocol.lower() == 'tcp':
            return self.service_mapping.get('default_tcp', 'other')
        elif protocol.lower() == 'udp':
            return self.service_mapping.get('default_udp', 'other')
        elif protocol.lower() == 'icmp':
            return self.service_mapping.get('default_icmp', 'eco_i')

        return 'other'

    def get_feature_importance_summary(self):
        """Get feature importance for display"""
        return self.feature_importance.to_dict('records')


# Singleton instance
_classifier_instance = None

def get_classifier():
    """Get or create classifier instance"""
    global _classifier_instance
    if _classifier_instance is None:
        _classifier_instance = ThreatClassifier()
    return _classifier_instance
