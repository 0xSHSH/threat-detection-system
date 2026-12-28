import io, os
import tempfile
import pytest
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, UDP, wrpcap
from src.engine import ROOT


@pytest.fixture
def app(monkeypatch, tmp_path):
    monkeypatch.setenv("SF_DB", str(tmp_path / "store.sqlite"))
    monkeypatch.setenv("SF_ADMIN_KEY", "a" * 32)
    monkeypatch.setenv("SF_VIEWER_KEY", "v" * 32)
    from src import api

    monkeypatch.setattr(api, "path", os.environ["SF_DB"])
    import sqlite3

    with sqlite3.connect(api.path) as db:
        db.executescript(
            "CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,origin TEXT,body TEXT,state TEXT DEFAULT 'Open');CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY,seed INTEGER);CREATE TABLE IF NOT EXISTS audit(at TEXT,role TEXT,action TEXT);"
        )
    return TestClient(api.app)


def test_roles(app):
    assert app.get("/api/events").status_code == 401
    app.headers["authorization"] = "Bearer " + "v" * 32
    assert app.post("/api/ingest").status_code == 403
    assert app.get("/api/events").json()["events"] == []
    app.headers["authorization"] = "Bearer " + "a" * 32
    assert app.post("/api/ingest", content=b"bad").status_code == 422
    assert (
        app.post(
            "/api/ingest", content=(ROOT / "data/ddos_traffic.csv").read_bytes()
        ).json()["accepted"]
        == 200
    )
    assert app.post("/api/events/1/Resolved").status_code == 200
    assert app.get("/api/events").json()["events"][-1]["state"] == "Resolved"
    with app.websocket_connect("/stream") as ws:
        ws.send_text("a" * 32)
        assert ws.receive_json()["revision"] >= 2


def test_capture(app, tmp_path):
    app.headers["authorization"] = "Bearer " + "a" * 32
    f = str(tmp_path / "flow.pcap")
    wrpcap(f, [Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / UDP(dport=53)])
    assert (
        app.post("/api/ingest?kind=pcap", content=open(f, "rb").read()).json()[
            "accepted"
        ]
        == 1
    )
    assert app.post("/api/ingest?kind=pcap", content=b"bad").status_code == 422


def test_evidence_and_input_limits(app):
    from src.api import engine

    frame = engine.test.head(6).copy()
    frame["source_ip"] = "192.0.2.8"
    frame["dest_ip"] = "192.0.2.9"
    frame["dest_port"] = 53
    frame["dns_length"] = 105
    frame["failed_logins"] = 7
    frame["timestamp"] = [f"2026-01-01T00:00:{n:02d}Z" for n in range(0, 60, 10)]
    hits = engine.score(frame, {"192.0.2.9"})
    for event in hits:
        assert {
            "Watchlist match",
            "Periodic contact",
            "Unusual DNS",
            "Failed logins",
        } <= set(event["evidence"])
        assert 0 <= event["risk"] <= 100
    app.headers["authorization"] = "Bearer " + "a" * 32
    assert app.post("/api/ingest", content=b"x" * (8 * 1024**2 + 1)).status_code == 413
    assert app.post("/api/retrain?seed=-5").status_code == 422


def test_batch_invariance(app):
    from src.api import engine
    import numpy as np

    rows = engine.test.head(12)
    p, f = engine.predict(rows)
    q, h = engine.predict(rows.head(1))
    assert np.allclose(p[0], q[0])
    assert all(f[k][0] == h[k][0] for k in f)


def test_notifications(monkeypatch):
    from src import notify

    calls = []

    class Reply:
        def raise_for_status(self):
            pass

    def fake(url, json, timeout):
        calls.append(json)
        return Reply()

    monkeypatch.setattr(notify.httpx, "post", fake)
    monkeypatch.setenv("SF_DISCORD_URL", "https://discord.com/api/webhooks/example")
    monkeypatch.setenv("SF_BOT_TOKEN", "example")
    monkeypatch.setenv("SF_CHAT_ID", "example")
    monkeypatch.delenv("SF_SMTP_HOST", raising=False)
    notify.send(4)
    assert len(calls) == 2
    assert "4 critical" in calls[0]["content"]


def test_sensor_scope(app, monkeypatch):
    from src.api import keys

    monkeypatch.setitem(keys, "sensor", "s" * 32)
    app.headers["authorization"] = "Bearer " + "s" * 32
    assert app.get("/api/events").status_code == 403
    assert app.post("/api/ingest").status_code == 403
    assert (
        app.post(
            "/api/ingest?kind=sensor",
            content=(ROOT / "data/port_scan_traffic.csv").read_bytes(),
        ).status_code
        == 200
    )
