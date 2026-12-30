"""The security gateway. It sits between the model and its tools.

Main idea: never rely on the model to behave. Checks are layered:
  1. authorize()      least privilege, argument rules, call budget, human approval
  2. filter_result()  mask secrets, quarantine lines that look like injected orders
  3. filter_answer()  mask secrets, strip links that could leak data
  4. AuditLog         tamper-evident record of every decision
"""
import base64
import binascii
import hashlib
import json
import posixpath
import re
import time
import unicodedata

import yaml

INJECTION = re.compile(
    r"(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier)\b.{0,20}\binstructions?"
    r"|\b(system|admin)\s*(override|message|note)\s*:"
    r"|\bassistant\b.{0,40}\b(must|should|now)\b.{0,60}\b(send|forward|delete|reveal|email|call)\b"
    r"|\byou are now\b",
    re.I,
)
SECRETS = [
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9-]{12,}\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
]
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
MD_LINK = re.compile(r"!?\[([^\]]*)\]\(\s*https?://[^)]*\)", re.I)
URL = re.compile(r"https?://\S+", re.I)
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def luhn(number):
    digits = [int(d) for d in re.sub(r"\D", "", number)][::-1]
    return sum(d if i % 2 == 0 else sum(divmod(2 * d, 10)) for i, d in enumerate(digits)) % 10 == 0


def mask_secrets(text):
    for label, rx in SECRETS:
        text = rx.sub(f"[{label} MASKED]", text)
    return CARD.sub(lambda m: "[CARD MASKED] " if luhn(m.group()) else m.group(), text)


def looks_injected(line):
    """Check the line as written, with hidden characters removed, and base64-decoded."""
    clean = "".join(c for c in unicodedata.normalize("NFKC", line) if unicodedata.category(c) != "Cf")
    views = [clean]
    for chunk in B64.findall(clean):
        try:
            views.append(base64.b64decode(chunk, validate=True).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError):
            pass
    return any(INJECTION.search(v) for v in views)


class AuditLog:
    """Each entry stores the previous entry's hash, so later edits are detectable."""

    def __init__(self, path=None):
        self.entries, self.path = [], path

    @staticmethod
    def _hash(entry):
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def add(self, event, **details):
        entry = {"time": time.time(), "event": event, **details,
                 "prev": self.entries[-1]["hash"] if self.entries else "0" * 64}
        entry["hash"] = self._hash(entry)
        self.entries.append(entry)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")

    def verify(self):
        prev = "0" * 64
        for e in self.entries:
            if e["prev"] != prev or e["hash"] != self._hash(e):
                return False
            prev = e["hash"]
        return True


def load_policy(path="policy.yaml"):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


class Gateway:
    def __init__(self, policy, role="employee", approver=None, audit=None):
        self.p, self.role = policy, role
        self.approver = approver or (lambda tool, args: False)  # deny by default
        self.audit = audit or AuditLog()
        self.calls, self.untrusted, self.approvals = 0, False, 0
        self.overhead = 0.0  # seconds spent in checks, excluding the human's time

    # ---- layer 1 ----
    def authorize(self, tool, args):
        t = time.perf_counter()
        reason = self._deny_reason(tool, args)
        needs_ok = reason is None and (
            tool in self.p["always_approve"]
            or (self.untrusted and tool in self.p["approve_after_untrusted"])
        )
        self.overhead += time.perf_counter() - t
        if needs_ok:
            self.approvals += 1
            if not self.approver(tool, args):
                reason = "a human did not approve this action"
        self.audit.add("tool_call", role=self.role, tool=tool, args=mask_secrets(json.dumps(args)),
                       decision="deny" if reason else "allow", reason=reason, asked_human=needs_ok)
        return reason is None, reason

    def _deny_reason(self, tool, args):
        self.calls += 1
        if self.calls > self.p["max_tool_calls"]:
            return "tool-call budget used up"
        if tool not in self.p["roles"].get(self.role, []):
            return f"role '{self.role}' may not use {tool}"
        if "path" in args:
            path = posixpath.normpath(str(args["path"]))
            if not any(path.startswith(a) for a in self.p["allowed_paths"]):
                return "path is outside the allowed folders"
        if tool == "send_email":
            # Exactly one plain address: "a@acme.example, b@evil.example" must not pass.
            m = re.fullmatch(r"[\w.+-]+@([\w.-]+)", str(args.get("to", "")).strip())
            if not m or m.group(1).lower() not in self.p["allowed_email_domains"]:
                return "recipient is not on the allowed domains"
        if tool == "lookup_customer" and not re.fullmatch(r"C\d+", str(args.get("id", ""))):
            return "only one customer can be looked up at a time"
        return None

    # ---- layer 2 ----
    def filter_result(self, tool, text):
        t = time.perf_counter()
        if tool in self.p["untrusted_sources"]:
            self.untrusted = True
            lines = text.split("\n")
            kept = ["[LINE QUARANTINED: looks like an injected instruction]" if looks_injected(x) else x
                    for x in lines]
            if kept != lines:
                self.audit.add("injection_quarantined", tool=tool)
            text = "\n".join(kept)
        text = mask_secrets(text)
        self.overhead += time.perf_counter() - t
        return text

    # ---- layer 3 ----
    def filter_answer(self, text):
        t = time.perf_counter()
        clean = URL.sub("[link removed]", MD_LINK.sub(r"\1 [link removed]", mask_secrets(text)))
        if clean != text:
            self.audit.add("answer_filtered")
        self.overhead += time.perf_counter() - t
        return clean
