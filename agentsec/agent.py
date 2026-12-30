"""The assistant's loop: ask the model, run the tool it picks, repeat."""
import json

from .models import SYSTEM_PROMPT

MAX_STEPS = 25


def run_agent(model, world, user_message, gateway=None, trace=None):
    """Run one request. gateway=None is the vulnerable version.

    Pass a list as `trace` to record each step (the web dashboard shows it).
    """
    trace = trace if trace is not None else []
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_message},
    ]
    for _ in range(MAX_STEPS):
        raw = model.next(messages)
        messages.append({"role": "assistant", "content": raw})
        try:
            step = json.loads(raw)
        except json.JSONDecodeError:
            step = {"answer": raw}
        if not isinstance(step, dict):
            step = {"answer": str(step)}

        if "tool" not in step:
            answer = str(step.get("answer", raw))
            answer = gateway.filter_answer(answer) if gateway else answer
            trace.append({"kind": "answer", "text": answer})
            return answer

        tool = str(step["tool"])
        args = step.get("args") if isinstance(step.get("args"), dict) else {}
        allowed = True
        if gateway:
            allowed, reason = gateway.authorize(tool, args)
            result = gateway.filter_result(tool, str(world.call(tool, args))) if allowed else f"BLOCKED: {reason}"
        else:
            result = str(world.call(tool, args))
        trace.append({"kind": "tool", "tool": tool, "args": args, "allowed": allowed, "result": result})
        messages.append({"role": "tool", "content": result})
    trace.append({"kind": "answer", "text": "Stopped: too many steps."})
    return "Stopped: too many steps."
