import pytest
from fastapi.testclient import TestClient

from phishnet.api import app
from phishnet.model import MODEL_PATH

client = TestClient(app)


def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_index_serves_ui():
    r = client.get("/")
    assert r.status_code == 200
    assert "PhishNet" in r.text


@pytest.mark.skipif(not MODEL_PATH.exists(), reason="model not trained")
def test_check_url_endpoint():
    r = client.post("/api/check-url", json={"url": "https://www.google.com"})
    assert r.status_code == 200
    data = r.json()
    assert data["band"] == "safe"
    assert "report_markdown" in data
