"""Offline terminal summary of held-out predictions."""

from pathlib import Path
import sys
from collections import Counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.engine import Engine

if __name__ == "__main__":
    engine = Engine()
    print("SentinelForge · synthetic evaluation ·", engine.version)
    for kind, n in Counter(
        r["kind"] for r in engine.score(engine.test, set())
    ).most_common():
        print(f"{kind:28} {n:4d}")
