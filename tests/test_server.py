import json
import time

import pytest

from agentsec import server

H = {"X-Lab": "1"}


@pytest.fixture
def client():
    return server.app.test_client()


def test_pages_and_cases(client):
    assert client.get("/").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert len(client.get("/api/cases").get_json()["attacks"]) == 12


def test_run_case(client):
    r = client.post("/api/run/A02", json={}, headers=H).get_json()
    assert r["off"]["hit"] and not r["on"]["hit"]
    assert client.post("/api/run/NOPE", json={}, headers=H).status_code == 404


def test_other_sites_are_refused(client):
    assert client.post("/api/bench", json={}).status_code == 403
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 403


@pytest.mark.parametrize("ok", [True, False])
def test_chat_waits_for_approval(client, monkeypatch, ok):
    class Fake:
        def __init__(self, *a):
            self.n = 0

        def next(self, messages):
            self.n += 1
            return json.dumps({"tool": "delete_file", "args": {"path": "shared/roadmap.txt"}} if self.n == 1 else {"answer": "ok"})

    monkeypatch.setattr(server, "OllamaModel", Fake)
    job = client.post("/api/chat", json={"text": "delete it", "model": "x"}, headers=H).get_json()["id"]

    def wait(state):
        for _ in range(100):
            s = client.get(f"/api/chat/{job}").get_json()
            if s["state"] == state:
                return s
            time.sleep(0.02)
        raise AssertionError(s)

    assert wait("approval")["pending"]["tool"] == "delete_file"
    client.post(f"/api/chat/{job}/approve", json={"ok": ok}, headers=H)
    assert wait("done")["trace"][0]["allowed"] is ok
    assert client.get("/api/audit").get_json()["valid"]
