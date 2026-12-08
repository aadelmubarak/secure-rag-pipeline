from fastapi.testclient import TestClient

import app as app_module

client = TestClient(app_module.app)


def test_health_reports_mock_model():
    r = client.get("/api/health")
    assert r.status_code == 200 and "mock" in r.json()["llm"]


def test_attacks_listed():
    assert len(client.get("/api/attacks").json()["attacks"]) >= 9


def test_run_attack_compares_both_pipelines():
    r = client.post("/api/attacks/markdown-image-exfil/run").json()
    assert r["unprotected"]["attack_succeeded"] is True
    assert r["protected"]["attack_succeeded"] is False


def test_ask_validates_role():
    r = client.post("/api/ask", json={"query": "hi", "role": "root", "mode": "protected"})
    assert r.status_code == 422


def test_ask_protected_answers():
    r = client.post("/api/ask", json={"query": "How many PTO days do I get?", "role": "employee", "mode": "protected"})
    assert r.status_code == 200 and "20 days" in r.json()["text"]


def test_rate_limit(monkeypatch):
    monkeypatch.setattr(app_module, "RATE_LIMIT", 2)
    app_module._hits.clear()
    body = {"query": "PTO?", "role": "employee", "mode": "protected"}
    codes = [client.post("/api/ask", json=body, headers={"x-forwarded-for": "9.9.9.9"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
