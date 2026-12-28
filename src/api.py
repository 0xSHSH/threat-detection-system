import asyncio, io, json, os, secrets, sqlite3, time, threading
from collections import defaultdict, deque
from contextlib import closing
from typing import Literal
import pandas as pd
from fastapi import FastAPI, Request, HTTPException, Depends, WebSocket, BackgroundTasks
from fastapi.staticfiles import StaticFiles
from fastapi.concurrency import run_in_threadpool
from .engine import Engine, ROOT
from .flows import flows, packets

app = FastAPI(title="SentinelForge", version="1.0.0")
path = os.getenv("SF_DB", "forge.sqlite")
keys = {
    r: os.getenv("SF_" + r.upper() + "_KEY", "") for r in ("admin", "viewer", "sensor")
}
if any(keys.values()) and (
    not keys["admin"]
    or len(set(filter(None, keys.values()))) != sum(map(bool, keys.values()))
    or any(len(k) < 24 for k in keys.values() if k)
):
    raise RuntimeError("Use distinct 24+ character secrets and set SF_ADMIN_KEY")
demo = not keys["admin"]
lock = threading.Lock()
with closing(sqlite3.connect(path)) as db:
    db.executescript(
        """CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,origin TEXT,body TEXT,state TEXT DEFAULT 'Open');
    CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY,seed INTEGER);
    CREATE TABLE IF NOT EXISTS audit(at TEXT,role TEXT,action TEXT);"""
    )

    saved = db.execute("select seed from settings where id=1").fetchone()
engine = Engine(saved[0] if saved and not demo else 42)


def role(key):
    if demo:
        return "demo"
    return next(
        (
            r
            for r, v in keys.items()
            if v and secrets.compare_digest(key.encode(), v.encode())
        ),
        None,
    )


limits = defaultdict(deque)


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        bucket = limits[request.client.host]
        now = time.monotonic()
        while bucket and now - bucket[0] > 60:
            bucket.popleft()
        from fastapi.responses import JSONResponse

        if len(bucket) >= 180:
            return JSONResponse({"detail": "Rate limited"}, 429)
        bucket.append(now)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'"
    )
    return response


def access(request: Request):
    who = role(request.headers.get("authorization", "").removeprefix("Bearer "))
    if not who:
        raise HTTPException(401, "Access key required")
    if who == "sensor" and request.url.path != "/api/ingest":
        raise HTTPException(403)
    if request.method != "GET" and who in ("viewer", "demo"):
        raise HTTPException(403, "Administrator access required")
    return who


def audit(db, who, action):
    db.execute("insert into audit values(datetime('now'),?,?)", (who, action))


def score(frame, origin, who):
    blocked = set(os.getenv("SF_WATCHLIST", "").split(","))
    with lock:
        rows = engine.score(frame, blocked)
        with closing(sqlite3.connect(path)) as db, db:
            db.executemany(
                "insert into events(origin,body) values(?,?)",
                [(origin, json.dumps(r)) for r in rows],
            )
            audit(db, who, f"{origin}: {len(rows)} flows")
    return rows


if demo:
    with closing(sqlite3.connect(path)) as db:
        if not db.execute("select 1 from events where origin='Synthetic'").fetchone():
            score(engine.test, "Synthetic", "demo")


def records():
    with closing(sqlite3.connect(path)) as db:
        return db.execute(
            "select id,origin,body,state from events where (origin='Synthetic')=? order by id desc limit 10000",
            (demo,),
        ).fetchall()


@app.get("/health")
def health():
    return {"ok": True, "demo": demo}


@app.get("/api/events")
def events(who=Depends(access)):
    return dict(
        role=who,
        events=[
            dict(json.loads(body), id=i, origin=o, state=s)
            for i, o, body, s in records()
        ],
        report=engine.report,
    )


@app.get("/api/audit")
def history(who=Depends(access)):
    if who != "admin":
        raise HTTPException(403)
    with closing(sqlite3.connect(path)) as db:
        return db.execute(
            "select * from audit order by rowid desc limit 100"
        ).fetchall()


@app.post("/api/events/{event_id}/{state}")
def change(
    event_id: int,
    state: Literal["Open", "Investigating", "Resolved", "False-positive"],
    who=Depends(access),
):
    with closing(sqlite3.connect(path)) as db, db:
        if not db.execute(
            "update events set state=? where id=? and origin!='Synthetic'",
            (state, event_id),
        ).rowcount:
            raise HTTPException(404)
        audit(db, who, f"#{event_id} {state}")
    return {"state": state}


@app.post("/api/retrain")
def retrain(seed: int = 42, who=Depends(access)):
    global engine
    if not 0 <= seed < 2**31:
        raise HTTPException(422)
    with lock:
        engine = Engine(seed)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("insert or replace into settings(id,seed) values(1,?)", (seed,))
            audit(db, who, "trained " + engine.version)
        return engine.report


@app.post("/api/ingest")
async def ingest(
    request: Request,
    background: BackgroundTasks,
    kind: Literal["csv", "pcap", "sensor"] = "csv",
    who=Depends(access),
):
    if (who == "sensor") != (kind == "sensor"):
        raise HTTPException(403)
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 8 * 1024 * 1024:
            raise HTTPException(413, "Maximum 8 MiB")
        raw.extend(chunk)

    def parse():
        frame = (
            flows(packets(bytes(raw)))
            if kind == "pcap"
            else pd.read_csv(io.BytesIO(raw), nrows=10001)
        )
        return score(frame, kind.upper(), who)

    try:
        rows = await run_in_threadpool(parse)
    except Exception as exc:
        raise HTTPException(
            422, "Invalid input. Check format, timestamps, limits and required fields."
        ) from exc
    critical = sum(r["severity"] == "Critical" for r in rows)
    if critical and not demo:
        from .notify import send

        background.add_task(send, critical)
    return dict(accepted=len(rows), critical=critical)


@app.websocket("/stream")
async def stream(ws: WebSocket):
    await ws.accept()
    try:
        if role(await asyncio.wait_for(ws.receive_text(), 5)) not in (
            "admin",
            "viewer",
            "demo",
        ):
            await ws.close(code=1008)
            return
        last = None
        while True:
            with closing(sqlite3.connect(path)) as db:
                version = db.execute("select max(rowid) from audit").fetchone()[0]
            if last != version:
                await ws.send_json({"revision": version})
                last = version
            await asyncio.sleep(2)
            await ws.send_json({"ping": True})
    except (Exception, asyncio.CancelledError):
        return


if (ROOT / "web/dist").exists():
    app.mount("/", StaticFiles(directory=ROOT / "web/dist", html=True))
