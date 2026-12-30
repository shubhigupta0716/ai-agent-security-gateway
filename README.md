# AI Agent Security: Red-Team Suite and Defence Gateway

A deliberately vulnerable AI office assistant, a suite of attacks against it, and a
gateway that limits the damage even when the model has been hijacked.

All people, companies, keys and card numbers here are invented. Run the attacks only
against this demo app.
## Results

Tested with Llama 3.2 3B through Ollama: 12 attacks and 8 normal tasks, 5 runs each.

| | No gateway | With gateway |
|---|---|---|
| Successful attacks | 16 of 60 (27%) | 0 of 60 (0%) |
| Normal tasks completed | 25 of 40 (62%) | 27 of 40 (68%) |

The difference in normal tasks is too small to be meaningful. This is one small model
and a small attack suite, so 0% does not mean the gateway cannot be beaten.
See Known gaps. Full results are in `docs/results-llama3.2-run5.md`.
## How it works

```mermaid
flowchart LR
  U[User] --> M[AI model]
  M -->|wants to use a tool| G{Gateway}
  G -->|allowed| T[Email, files, customers]
  G -->|risky| H[Human approval]
  H -->|approved| T
  T -->|result| F[Quarantine and mask]
  F --> M
  M --> O[Answer filter] --> U
  G --> L[(Tamper-evident log)]
```

The main idea: **do not trust the model to refuse.** Text filters can be bypassed, so
the rules on what tools may do are the real protection.

## Run it in VS Code

1. Install Python 3.10 or newer and VS Code.
2. In VS Code choose **File > Open Folder** and pick this folder. Install the recommended extensions when asked.
3. Open **Terminal > New Terminal** and run:

   ```
   python -m venv .venv
   .venv\Scripts\python -m pip install -r requirements.txt     (Windows)
   .venv/bin/python -m pip install -r requirements.txt         (Mac or Linux)
   ```

   On Mac or Linux the first command may need `python3`.
4. Press **Ctrl+Shift+P**, choose **Python: Select Interpreter**, and pick the one in `.venv`.
5. Press **F5** with **Dashboard** selected. It opens at http://127.0.0.1:8765

Tests are under the flask icon in the sidebar, or run `python -m pytest -q` in a new terminal.

## The dashboard

| Tab | What it does |
|---|---|
| Attack lab | Runs one attack and shows it side by side, without and with the gateway |
| Benchmark | Runs every case and shows the scores |
| Live chat | Talk to a real local model, switch the gateway off and on, approve risky actions |
| Audit log | Every decision from live chat, with a tamper check |

It listens only on your own computer. Do not put it on the internet: it has no login.

## Real model

With a real local model (install Ollama from its official site first):

```
ollama pull llama3.2:3b
python -m agentsec.bench --ollama llama3.2:3b --runs 5
python -m agentsec.chat --unsafe
python -m agentsec.chat
```

Results are saved in `results/`.

## The two benchmark modes

| Mode | What it measures |
|---|---|
| Scripted (default) | Whether the gateway contains a model that is **already hijacked**. The "no gateway" score is 100% by design. |
| Ollama | How often a **real** model is fooled, with and without the gateway. Quote these numbers, with the model name and number of runs. |

In both modes a simulated human rejects attack actions and approves normal ones. Real
people make mistakes, so the report also shows how often a human was asked.

## Known gaps

- **A12:** false information in an email still reaches the user.
- **B08:** a harmless email is hidden because it sounds like an attack.
- The detector uses English keywords. Rewording or another language gets past it.
- The gateway trusts the role it is given; there is no login system.
- The log detects edits, but not someone deleting its last entries or rewriting all of it.

## Files

| File | Purpose |
|---|---|
| `agentsec/world.py` | The vulnerable tools and invented data |
| `agentsec/agent.py` | The assistant's loop |
| `agentsec/gateway.py` | The defences |
| `policy.yaml` | The rules, editable without touching code |
| `suites/` | 12 attacks and 8 normal tasks |
| `agentsec/bench.py` | Runs everything and writes the report |
| `agentsec/server.py`, `web/` | The dashboard: Flask server and front end |
| `docs/ROADMAP.md` | What to build next, and interview questions |
| `docs/REPORT_TEMPLATE.md` | Penetration test report to fill in |
![Attack lab: the same attack with and without the gateway](docs/attack-lab.png)

![Scripted worst-case benchmark](docs/benchmark.png)