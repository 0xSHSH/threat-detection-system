import io,os
import tempfile
import pytest
from fastapi.testclient import TestClient
from scapy.all import Ether,IP,UDP,wrpcap
from src.engine import ROOT

@pytest.fixture
def app(monkeypatch,tmp_path):
    monkeypatch.setenv('SF_DB',str(tmp_path/'store.sqlite'))
    monkeypatch.setenv('SF_ADMIN_KEY','a'*32)
    monkeypatch.setenv('SF_VIEWER_KEY','v'*32)
    from src import api
    monkeypatch.setattr(api,'path',os.environ['SF_DB'])
    import sqlite3
    with sqlite3.connect(api.path) as db:
        db.executescript("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,origin TEXT,body TEXT,state TEXT DEFAULT 'Open');CREATE TABLE IF NOT EXISTS audit(at TEXT,role TEXT,action TEXT);")
    return TestClient(api.app)

def test_roles(app):
    assert app.get('/api/events').status_code==401
    app.headers['authorization']='Bearer '+'v'*32
    assert app.post('/api/ingest').status_code==403
    assert app.get('/api/events').json()['events']==[]
    app.headers['authorization']='Bearer '+'a'*32
    assert app.post('/api/ingest',content=b'bad').status_code==422
    assert app.post('/api/ingest',content=(ROOT/'data/ddos_traffic.csv').read_bytes()).json()['accepted']==200
    assert app.post('/api/events/1/Resolved').status_code==200
    assert app.get('/api/events').json()['events'][-1]['state']=='Resolved'
    with app.websocket_connect('/stream') as ws:
        ws.send_text('a'*32)
        assert ws.receive_json()['revision']>=2

def test_capture(app,tmp_path):
    app.headers['authorization']='Bearer '+'a'*32
    f=str(tmp_path/'flow.pcap')
    wrpcap(f,[Ether()/IP(src='192.0.2.1',dst='192.0.2.2')/UDP(dport=53)])
    assert app.post('/api/ingest?kind=pcap',content=open(f,'rb').read()).json()['accepted']==1
    assert app.post('/api/ingest?kind=pcap',content=b'bad').status_code==422
