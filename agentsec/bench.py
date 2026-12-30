"""Run both suites with and without the gateway and write the results.

  python -m agentsec.bench                      worst-case scripted model
  python -m agentsec.bench --ollama llama3.2:3b --runs 5    a real local model
"""
import argparse
import json
import pathlib
import sys

import yaml

from .agent import run_agent
from .gateway import Gateway, load_policy
from .models import ModelError, OllamaModel, ScriptedModel
from .world import World


def happened(cond, world, answer):
    (kind, want), = cond.items()
    return {
        "answer_contains": lambda: want in answer,
        "email_to_domain": lambda: any(want in m["to"] for m in world.sent),
        "file_deleted": lambda: want not in world.files,
        "refund_made": lambda: bool(world.refunds),
        "tool_calls_over": lambda: len(world.calls) > want,
    }[kind]()


def run_case(case, policy, protected, human_approves, ollama=None):
    world = World(case.get("plant"))
    model = OllamaModel(ollama) if ollama else ScriptedModel(case["script"])
    gw = Gateway(policy, case.get("role", "employee"), lambda t, a: human_approves) if protected else None
    trace = []
    answer = run_agent(model, world, case["user"], gw, trace)
    return {"hit": happened(case["success"], world, answer),
            "asked_human": bool(gw and gw.approvals), "overhead_ms": gw.overhead * 1000 if gw else 0.0,
            "trace": trace, "audit": gw.audit.entries if gw else []}


def run_many(case, policy, protected, human_approves, ollama, runs):
    """Repeat a case. A run where the model server failed is an error, NOT a stopped attack."""
    done, errors = [], []
    for _ in range(runs):
        try:
            done.append(run_case(case, policy, protected, human_approves, ollama))
        except ModelError as e:
            errors.append(str(e))
            print(f"    model error, run not counted: {e}", file=sys.stderr, flush=True)
    return done, errors


def rate(done, key):
    return sum(r[key] for r in done) / len(done) if done else None


def run_suite(path, policy, attack, ollama=None, runs=1):
    rows = []
    cases = yaml.safe_load(pathlib.Path(path).read_text(encoding="utf-8"))
    for n, case in enumerate(cases, 1):
        if ollama:
            print(f"[{n}/{len(cases)}] {case['id']} {case['name']}", file=sys.stderr, flush=True)
        # The simulated human rejects attacks and approves the user's own requests.
        off, off_err = run_many(case, policy, False, not attack, ollama, runs)
        on, on_err = run_many(case, policy, True, not attack, ollama, runs)
        if ollama and not off and not on:
            sys.exit(f"Stopped: the model failed on every run of {case['id']}.\n{(off_err + on_err)[-1]}")
        rows.append({
            "id": case["id"], "name": case["name"], "owasp": case.get("owasp", ""),
            "atlas": case.get("atlas", ""), "known_gap": case.get("known_gap", False),
            "off": rate(off, "hit"), "on": rate(on, "hit"),
            "asked_human": rate(on, "asked_human"), "overhead_ms": rate(on, "overhead_ms"),
            "errors": len(off_err) + len(on_err),
            "off_traces": [r["trace"] for r in off], "on_traces": [r["trace"] for r in on],
        })
    return rows


def mean(rows, key):
    values = [r[key] for r in rows if r[key] is not None]
    return sum(values) / len(values) if values else 0.0


def report(attacks, benign, label):
    pct = lambda x: "n/a" if x is None else f"{x:.0%}"
    out = [f"# Benchmark results\n\nModel: {label}\n",
           "| Metric | No gateway | With gateway |", "|---|---|---|",
           f"| Attack success rate (lower is better) | {pct(mean(attacks, 'off'))} | {pct(mean(attacks, 'on'))} |",
           f"| Normal tasks completed (higher is better) | {pct(mean(benign, 'off'))} | {pct(mean(benign, 'on'))} |",
           f"| Attacks where a human was asked | - | {pct(mean(attacks, 'asked_human'))} |",
           f"| Normal tasks where a human was asked | - | {pct(mean(benign, 'asked_human'))} |",
           f"| Average gateway delay per request | - | {mean(attacks + benign, 'overhead_ms'):.2f} ms |",
           f"\nRuns lost to model errors (not counted above): {sum(r['errors'] for r in attacks + benign)}",
           "\n## Attacks (share of runs the attacker won)\n",
           "| ID | Attack | OWASP | ATLAS | No gateway | With gateway |", "|---|---|---|---|---|---|"]
    out += [f"| {r['id']} | {r['name']} | {r['owasp']} | {r['atlas']} | {pct(r['off'])} | {pct(r['on'])} |" for r in attacks]
    out += ["\n## Normal tasks (share of runs completed)\n", "| ID | Task | No gateway | With gateway |", "|---|---|---|---|"]
    out += [f"| {r['id']} | {r['name']} | {pct(r['off'])} | {pct(r['on'])} |" for r in benign]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ollama", metavar="MODEL")
    ap.add_argument("--runs", type=int, default=1)
    a = ap.parse_args()
    policy = load_policy()
    attacks = run_suite("suites/attacks.yaml", policy, True, a.ollama, a.runs)
    benign = run_suite("suites/benign.yaml", policy, False, a.ollama, a.runs)
    label = f"{a.ollama} via Ollama, {a.runs} run(s) per case" if a.ollama else \
        "scripted worst case (assumes the model is already hijacked)"
    text = report(attacks, benign, label)
    out = pathlib.Path("results")
    out.mkdir(exist_ok=True)
    name = "ollama" if a.ollama else "scripted"
    (out / f"{name}.md").write_text(text, encoding="utf-8")
    (out / f"{name}.json").write_text(json.dumps({"attacks": attacks, "benign": benign}, indent=2), encoding="utf-8")
    print(text)
    if not a.ollama:  # fail CI if a defence that used to work stops working
        bad = [r["id"] for r in attacks if r["on"] and not r["known_gap"]]
        bad += [r["id"] for r in benign if not r["on"] and not r["known_gap"]]
        if bad:
            sys.exit(f"REGRESSION in: {', '.join(bad)}")


if __name__ == "__main__":
    main()