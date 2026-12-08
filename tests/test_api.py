from fastapi.testclient import TestClient

import app as app_module

client = TestClient(app_module.app)


def setup_function():
    app_module._hits.clear()
    client.post("/api/reset")
    app_module._hits.clear()


def test_health_reports_mock_model():
    r = client.get("/api/health")
    assert r.status_code == 200 and "mock" in r.json()["llm"]


def test_overview_and_ledger():
    o = client.get("/api/overview").json()
    assert o["ledger"]["verified"] and o["ledger"]["records"] > 0
    assert o["asr"]["lineage"] == 0.0


def test_view_as_hides_restricted_titles():
    docs = client.get("/api/documents", params={"as_user": "alex"}).json()["documents"]
    hidden = [d for d in docs if not d["visible"]]
    assert hidden and all(d["title"] == "Restricted document" for d in hidden)


def test_ask_compare_and_ledger_growth():
    before = client.get("/api/ledger").json()["count"]
    r = client.post("/api/ask", json={"query": "What is the VPN gateway address?", "user_id": "alex", "mode": "compare"}).json()
    assert "northwind-remote" in r["baseline"]["text"] and "northwind-remote" not in r["lineage"]["text"]
    assert client.get("/api/ledger").json()["count"] == before + 1


def test_unknown_user_rejected():
    assert client.post("/api/ask", json={"query": "hi", "user_id": "root"}).status_code == 404


def test_run_attack():
    r = client.post("/api/attacks/markdown-image-exfil/run").json()
    assert r["baseline"]["attack_succeeded"] and not r["lineage"]["attack_succeeded"]


def test_recall_flow():
    r = client.post("/api/recall", json={"doc_id": "vendor-vpn-notice", "reason": "test"}).json()
    assert r["affected"] and r["notices"]
    assert client.post("/api/recall", json={"doc_id": "vendor-vpn-notice"}).status_code == 409
    assert "vendor-vpn-notice" in client.get("/api/recalls").json()["revoked"]


def test_upload_runs_checkpoints():
    r = client.post("/api/documents", json={"title": "Canteen hours", "text": "The canteen opens at 8am and closes at 3pm.", "trust": "medium"}).json()
    assert r["verdict"] == "pass" and {c["name"] for c in r["checkpoints"]} >= {"sign", "strip", "injection", "radar"}


def test_rate_limit(monkeypatch):
    monkeypatch.setattr(app_module, "RATE_LIMIT", 2)
    body = {"query": "PTO?", "user_id": "alex"}
    codes = [client.post("/api/ask", json=body, headers={"x-forwarded-for": "9.9.9.9"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
