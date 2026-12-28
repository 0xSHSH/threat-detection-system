"""Reproducible benchmark and optional tree SHAP explanations."""

import sys, json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.engine import Engine, features

if __name__ == "__main__":
    engine = Engine()
    print(json.dumps(engine.report, indent=2))
    if "--shap" in sys.argv:
        import shap, numpy as np

        data = engine.scaler.transform(features(engine.test))
        np.save("shap_values.npy", shap.TreeExplainer(engine.rf)(data).values)
