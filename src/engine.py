"""Flow classification and calibration. No packet contents enter the model."""

from pathlib import Path
import hashlib, sklearn
import time
import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPRegressor
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
CLASSES = ["Normal", "DDoS pattern", "Port scan pattern", "Exfiltration pattern"]
FEATURES = ["Bytes", "Packets", "Duration", "Bytes / packet", "Packets / second"]
TECH = {
    "DDoS pattern": "T1498",
    "Port scan pattern": "T1046",
    "Exfiltration pattern": "T1041",
    "Failed logins": "T1110",
    "Unusual DNS": "T1071.004",
    "Periodic contact": "T1071",
}
REQUIRED = [
    "timestamp",
    "source_ip",
    "dest_ip",
    "protocol",
    "dest_port",
    "bytes",
    "packets",
    "duration",
]


def normalize(df):
    missing = set(REQUIRED) - set(df)
    if missing or not 1 <= len(df) <= 10000:
        raise ValueError(
            "Expected 1–10,000 rows. Missing fields: " + ", ".join(sorted(missing))
        )
    df = df.copy().reset_index(drop=True)
    df["timestamp"] = pd.to_datetime(
        df.timestamp, utc=True, format="mixed", errors="coerce"
    )
    if df.timestamp.isna().any():
        raise ValueError("Invalid timestamp")
    for name in [
        "bytes",
        "packets",
        "duration",
        "dest_port",
        "failed_logins",
        "dns_length",
    ]:
        a = pd.to_numeric(
            df[name] if name in df else pd.Series(0, index=df.index), errors="coerce"
        )
        if (
            not np.isfinite(a).all()
            or (a < (1 if name == "packets" else 0)).any()
            or (a > (65535 if name == "dest_port" else 1e15)).any()
        ):
            raise ValueError("Invalid " + name)
        if name != "duration" and (a % 1 != 0).any():
            raise ValueError("Expected integer " + name)
        df[name] = a
    for col in ["source_ip", "dest_ip", "protocol"]:
        if (
            not df[col]
            .astype(str)
            .str.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,126}|:[0-9a-fA-F:]{1,44}")
            .all()
            or df[col].isna().any()
        ):
            raise ValueError("Invalid " + col)
    return df


def features(df):
    return np.log1p(
        np.column_stack(
            [
                df.bytes,
                df.packets,
                df.duration,
                df.bytes / df.packets,
                df.packets / df.duration.clip(lower=0.001),
            ]
        )
    )


def corpus():
    frames = []
    for i, name in enumerate(["normal", "ddos", "port_scan", "data_exfiltration"]):
        d = pd.read_csv(ROOT / "data" / f"{name}_traffic.csv")
        d["target"] = i
        frames.append(d)
    return normalize(pd.concat(frames, ignore_index=True))


class Engine:
    def __init__(self, seed=42):
        start = time.perf_counter()
        df = corpus()
        train, test = train_test_split(
            df, test_size=0.25, stratify=df.target, random_state=seed
        )
        self.test = test.reset_index(drop=True)
        self.scaler = StandardScaler().fit(features(train))
        X = self.scaler.transform(features(train))
        normal = X[train.target.to_numpy() == 0]
        self.rf = RandomForestClassifier(
            n_estimators=100, random_state=seed, class_weight="balanced"
        ).fit(X, train.target)
        self.iforest = IsolationForest(contamination=0.03, random_state=seed).fit(
            normal
        )
        self.ae = MLPRegressor(
            hidden_layer_sizes=(8, 3, 8),
            activation="tanh",
            max_iter=600,
            random_state=seed,
        ).fit(normal, normal)
        self.cut = np.quantile(self.errors(normal), 0.97)
        db = DBSCAN(eps=0.85, min_samples=5).fit(normal)
        self.near = NearestNeighbors(n_neighbors=1).fit(db.components_)
        self.eps = db.eps
        self.version = hashlib.sha256(
            features(train).tobytes()
            + train.target.to_numpy().tobytes()
            + Path(__file__).read_bytes()
            + sklearn.__version__.encode()
        ).hexdigest()[:10]
        probs, flags = self.predict(test)
        y = test.target.to_numpy()
        pred = probs.argmax(1)
        metrics = {}
        for label, values in {
            "Forest": pred > 0,
            **flags,
            "Hybrid": (pred > 0) | (sum(flags.values()) >= 2),
        }.items():
            tn, fp, fn, tp = (
                confusion_matrix(y > 0, values, labels=[False, True]).ravel().tolist()
            )
            metrics[label] = dict(
                tp=tp,
                fp=fp,
                tn=tn,
                fn=fn,
                precision=tp / max(1, tp + fp),
                recall=tp / max(1, tp + fn),
            )
        self.report = dict(
            version=self.version,
            seed=seed,
            train=len(train),
            test=len(test),
            models=metrics,
            classes=classification_report(
                y, pred, target_names=CLASSES, output_dict=True, zero_division=0
            ),
            importance=dict(zip(FEATURES, self.rf.feature_importances_.tolist())),
            seconds=round(time.perf_counter() - start, 3),
        )

    def errors(self, X):
        return ((self.ae.predict(X) - X) ** 2).mean(axis=1)

    def predict(self, df):
        X = self.scaler.transform(features(df))
        flags = {
            "Isolation forest": self.iforest.predict(X) < 0,
            "Autoencoder": self.errors(X) > self.cut,
            "DBSCAN": self.near.kneighbors(X)[0][:, 0] > self.eps,
        }
        return self.rf.predict_proba(X), flags

    def score(self, df, blocked):
        df = normalize(df)
        probs, flags = self.predict(df)
        periodic = set()
        for pair, group in df.groupby(["source_ip", "dest_ip"]):
            if len(group) >= 6:
                delta = group.timestamp.sort_values().diff().dt.total_seconds().dropna()
                if delta.mean() >= 5 and delta.std() / delta.mean() < 0.05:
                    periodic.add(pair)
        events = []
        for i, r in enumerate(df.itertuples()):
            pred = int(probs[i].argmax())
            hits = [k for k, v in flags.items() if v[i]]
            reasons = []
            if r.source_ip in blocked or r.dest_ip in blocked:
                reasons.append("Watchlist match")
            if r.failed_logins >= 5:
                reasons.append("Failed logins")
            if r.dest_port == 53 and r.dns_length > 90:
                reasons.append("Unusual DNS")
            if r.bytes / max(r.duration, 1) > 10_000_000:
                reasons.append("High bandwidth")
            if (r.source_ip, r.dest_ip) in periodic:
                reasons.append("Periodic contact")
            if pred:
                reasons.append(CLASSES[pred])
            if len(hits) >= 2:
                reasons.append("Anomaly consensus")
            risk = min(
                100,
                round(55 * (1 - probs[i, 0]))
                + 12 * len(hits)
                + (
                    60
                    if reasons and reasons[0] not in CLASSES + ["Anomaly consensus"]
                    else 0
                ),
            )
            kind = reasons[0] if reasons else "Normal"
            events.append(
                dict(
                    time=r.timestamp.isoformat(),
                    src=str(r.source_ip),
                    dst=str(r.dest_ip),
                    port=int(r.dest_port),
                    protocol=str(r.protocol),
                    size=int(r.bytes),
                    kind=kind,
                    risk=risk,
                    severity=(
                        "Info"
                        if not reasons
                        else (
                            "Critical"
                            if risk >= 85
                            else "High" if risk >= 65 else "Medium"
                        )
                    ),
                    evidence=reasons + hits,
                    technique=TECH.get(kind),
                    model=self.version,
                    prediction=CLASSES[pred],
                    confidence=round(float(probs[i, pred]), 3),
                )
            )
        return events
