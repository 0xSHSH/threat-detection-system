"""Compatibility adapter for numeric DataFrames and the original training API."""

import numpy as np
import yaml
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import DBSCAN


class ThreatDetector:
    def __init__(self, config=None, config_path=None):
        if config_path:
            with open(config_path) as f:
                config = yaml.safe_load(f)
        self.config = config or {}
        self.rf_model = self.isolation = None

    def train_supervised_model(self, X, y):
        self.rf_model = RandomForestClassifier(random_state=42).fit(X, y)

    def train_unsupervised_model(self, X):
        self.isolation = make_pipeline(
            StandardScaler(), IsolationForest(contamination=0.05, random_state=42)
        ).fit(X)

    train_behavioral_model = train_unsupervised_model

    def train_model(self, X, y):
        self.train_supervised_model(X, y)
        self.train_unsupervised_model(X)

    def detect_threats(self, data):
        if self.rf_model is None and self.isolation is None:
            raise RuntimeError("Train before calling detect_threats")
        probs = np.zeros(len(data))
        if self.rf_model is not None:
            model = self.rf_model
            probs = model.predict_proba(data)[:, model.classes_ != 0].sum(axis=1)
        anomalies = (
            self.isolation.predict(data) < 0
            if self.isolation is not None
            else np.zeros(len(data), bool)
        )
        return dict(
            threat_scores=np.maximum(probs, anomalies.astype(float)),
            threat_probabilities_rf=probs,
            anomalies=np.flatnonzero(anomalies),
            threats_detected=(probs > 0.5) | anomalies,
        )
