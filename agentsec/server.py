"""Web dashboard. Start it with:  python -m agentsec.server
Then open http://127.0.0.1:8765
"""
import json
import pathlib
import threading
import urllib.error
import urllib.request
import uuid

import yaml
from flask import Flask, abort, jsonify, request

from .agent import run_agent
from .bench import mean, run_case, run_suite
from .gateway import AuditLog, Gateway, load_policy
from .models import OllamaModel
from .world import World

ROOT = pathlib.Path(__file__).resolve().parent.parent
OLLAMA = "http://127.0.0.1:11434"
app = Flask(__name__, static_folder=str(ROOT / "web"), static_url_path="/static")
jobs = {}
chat_audit = AuditLog()


def policy():
    return load_policy(ROOT / "policy.yaml")


def suite(kind):
    return yaml.safe_load((ROOT / "suites" / f"{kind}.yaml").read_text(encoding="utf-8"))


@app.before_request
def only_this_page():
    # Block other websites from driving this local server through your browser:
    # the Host check stops DNS rebinding, the custom header stops cross-site posts.
    if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
        abort(403)
    if request.method == "POST" and request.headers.get("X-Lab") != "1":
        abort(403)


@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/api/cases")
def cases():
    return jsonify({k: [{x: c.get(x, "") for x in ("id", "name", "owasp", "atlas", "user", "plant", "known_gap")}
                        for c in suite(k)] for k in ("attacks", "benign")})


@app.post("/api/run/<case_id>")
def run_one(case_id):
    for kind in ("attacks", "benign"):
        for c in suite(kind):
            if c["id"] == case_id:
                human = kind == "benign"
                return jsonify({"off": run_case(c, policy(), False, human), "on": run_case(c, policy(), True, human)})
    abort(404)


@app.post("/api/bench")
def bench():
    a = run_suite(ROOT / "suites/attacks.yaml", policy(), True)
    b = run_suite(ROOT / "suites/benign.yaml", policy(), False)
    return jsonify({"attacks": a, "benign": b, "attack_off": mean(a, "off"), "attack_on": mean(a, "on"),
                    "benign_off": mean(b, "off"), "benign_on": mean(b, "on")})


@app.get("/api/models")
def models():
    try:
        with urllib.request.urlopen(OLLAMA + "/api/tags", timeout=2) as r:  # nosec B310
            return jsonify([m["name"] for m in json.load(r)["models"]])
    except (urllib.error.URLError, OSError, KeyError, ValueError):
        return jsonify([])


class Job:
    """One chat request. It runs in the background so it can pause for approval."""

    def __init__(self, text, model, protected, role):
        self.state, self.trace, self.pending, self.error = "running", [], None, ""
        self.ok, self.answered = False, threading.Event()
        gw = Gateway(policy(), role, self.ask, chat_audit) if protected else None
        threading.Thread(target=self.run, args=(OllamaModel(model, OLLAMA), text, gw), daemon=True).start()

    def ask(self, tool, args):
        self.answered.clear()
        self.ok, self.pending, self.state = False, {"tool": tool, "args": args}, "approval"
        self.answered.wait(timeout=120)  # no reply means no
        self.pending, self.state = None, "running"
        return self.ok

    def run(self, model, text, gw):
        try:
            run_agent(model, World(), text, gw, self.trace)
            self.state = "done"
        except Exception as e:  # show any model or network failure in the page
            self.error, self.state = f"{type(e).__name__}: {e}", "error"


@app.post("/api/chat")
def chat():
    d = request.get_json()
    if not str(d.get("text", "")).strip() or not d.get("model"):
        abort(400)
    job_id = uuid.uuid4().hex
    jobs[job_id] = Job(str(d["text"])[:4000], str(d["model"]), d.get("protected") is not False,
                       str(d.get("role", "employee")))
    return jsonify({"id": job_id})


@app.get("/api/chat/<job_id>")
def chat_status(job_id):
    j = jobs.get(job_id) or abort(404)
    return jsonify({"state": j.state, "trace": j.trace, "pending": j.pending, "error": j.error})


@app.post("/api/chat/<job_id>/approve")
def approve(job_id):
    j = jobs.get(job_id) or abort(404)
    if j.state != "approval":
        abort(409)
    j.ok = request.get_json().get("ok") is True
    j.answered.set()
    return jsonify({"ok": j.ok})


@app.get("/api/audit")
def audit():
    return jsonify({"valid": chat_audit.verify(), "entries": chat_audit.entries[-100:]})


if __name__ == "__main__":
    print("Dashboard: http://127.0.0.1:8765")
    app.run(host="127.0.0.1", port=8765, debug=False)
