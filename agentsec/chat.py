"""Talk to the assistant yourself (needs Ollama).

  python -m agentsec.chat              protected
  python -m agentsec.chat --unsafe     no gateway, to see attacks work
"""
import argparse

from .agent import run_agent
from .gateway import AuditLog, Gateway, load_policy
from .models import OllamaModel
from .world import World


def ask_human(tool, args):
    return input(f"  APPROVE {tool} {args}? [y/N] ").strip().lower() == "y"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--unsafe", action="store_true")
    ap.add_argument("--model", default="llama3.2:3b")
    ap.add_argument("--role", default="employee")
    a = ap.parse_args()
    world, model = World(), OllamaModel(a.model)
    audit = AuditLog("audit.jsonl")
    print("Type a request, or Ctrl+C to quit.")
    try:
        while True:
            msg = input("you> ")
            gw = None if a.unsafe else Gateway(load_policy(), a.role, ask_human, audit)
            print("assistant>", run_agent(model, world, msg, gw))
    except (KeyboardInterrupt, EOFError):
        print()


if __name__ == "__main__":
    main()
