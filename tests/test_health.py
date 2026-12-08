from unittest.mock import patch

from fastapi.testclient import TestClient

from api.main import app


def test_liveness() -> None:
    assert TestClient(app).get("/health").json() == {"status": "alive"}


def test_recovery() -> None:
    with patch("api.main.check_dependencies", side_effect=[OSError(), None]):
        client = TestClient(app)
        assert client.get("/ready").status_code == 503
        assert client.get("/health").status_code == 200
        assert client.get("/ready").json() == {"status": "ready"}


def test_body_rejected() -> None:
    assert TestClient(app).request("GET", "/health", content=b"x").status_code == 413


def test_rate_limit() -> None:
    from fastapi import FastAPI

    from api.main import RequestLimits

    probe = FastAPI()
    probe.add_middleware(RequestLimits)
    client = TestClient(probe)
    for _ in range(120):
        assert client.get("/missing").status_code == 404
    assert client.get("/missing").status_code == 429
