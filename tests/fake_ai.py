"""A stand-in for ``anthropic.Anthropic`` used by every AI test: no network, no API credits.

Install with ``install(monkeypatch, responder)``. ``responder(kwargs)`` returns
the dict the model would have produced, or raises an exception (e.g. a real
``anthropic.RateLimitError``) to simulate API failures. Every request's keyword
arguments are recorded in ``FakeClient.calls`` for assertions.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, Callable

import anthropic
import httpx2

from threatgraph.ai import client as ai_client


class _Stream:
    def __init__(self, message):
        self._message = message

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_final_message(self):
        return self._message


class FakeClient:
    calls: list[dict[str, Any]] = []

    def __init__(self, responder: Callable[[dict], Any], stop_reason: str = "end_turn",
                 fallback: tuple[str, str, str | None] | None = None):
        self._responder, self._stop, self._fallback = responder, stop_reason, fallback
        self.beta = SimpleNamespace(messages=SimpleNamespace(stream=self._stream))

    def _stream(self, **kwargs):
        FakeClient.calls.append(kwargs)
        out = self._responder(kwargs)
        text = out if isinstance(out, str) else json.dumps(out)
        content = [SimpleNamespace(type="thinking", thinking="")]
        iterations = [SimpleNamespace(type="message")]
        model = kwargs["model"]
        if self._fallback:                     # shape documented for server-side fallback responses
            src, dst, category = self._fallback
            content.append(SimpleNamespace(type="fallback", from_=SimpleNamespace(model=src),
                                           to=SimpleNamespace(model=dst),
                                           trigger=SimpleNamespace(type="refusal", category=category)))
            iterations.append(SimpleNamespace(type="fallback_message"))
            model = dst
        content.append(SimpleNamespace(type="text", text=text))
        message = SimpleNamespace(
            stop_reason=self._stop,
            stop_details=SimpleNamespace(type="refusal", category="cyber",
                                         explanation="Request resembles offensive security content.")
            if self._stop == "refusal" else None,
            content=content, model=model,
            usage=SimpleNamespace(input_tokens=1200, output_tokens=300, cache_read_input_tokens=0,
                                  cache_creation_input_tokens=1000, iterations=iterations))
        return _Stream(message)


def install(monkeypatch, responder: Callable[[dict], Any], stop_reason: str = "end_turn",
            api_key: str | None = "sk-ant-test-not-a-real-key",
            fallback: tuple[str, str, str | None] | None = None) -> type[FakeClient]:
    FakeClient.calls = []
    if api_key is None:
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    else:
        monkeypatch.setenv("ANTHROPIC_API_KEY", api_key)
    monkeypatch.setattr(ai_client, "client_factory", lambda settings: FakeClient(responder, stop_reason, fallback))
    return FakeClient


def api_error(cls: type[anthropic.APIStatusError], status: int) -> anthropic.APIStatusError:
    request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    return cls(f"simulated {status}", response=httpx2.Response(status, request=request), body=None)


def raising(exc: Exception) -> Callable[[dict], Any]:
    def responder(kwargs):
        raise exc
    return responder


# ---------------------------------------------------------------------------- canned answers

def grounded_answer(dets: list, tl_event: str | None = None) -> dict:
    """A well-behaved answer that cites only real finding/event IDs."""
    by_rule = {d.rule_id: d for d in dets}
    r3, r4, r5 = by_rule["TG-R3"], by_rule["TG-R4"], by_rule["TG-R5"]
    return {
        "summary": f"A phishing document on {r3.hosts[0]} launched PowerShell, which beaconed to "
                   f"{r4.ips[0]}; data was later sent from {r5.hosts[0]} to {r5.ips[0]}.",
        "claims": [
            {"kind": "confirmed", "text": f"winword.exe spawned powershell.exe on {r3.hosts[0]}.",
             "finding_ids": [r3.id], "event_ids": r3.event_ids[:2], "entities": [r3.hosts[0], "powershell.exe"]},
            {"kind": "inferred", "text": f"powershell.exe likely initiated the beaconing to {r4.ips[0]}.",
             "finding_ids": [r4.id], "event_ids": [], "entities": [r4.ips[0], "powershell.exe"]},
            {"kind": "hypothesis", "text": "The attacker probably chose the file server for its data.",
             "finding_ids": [], "event_ids": [], "entities": []},
        ],
        "recommendations": [
            {"text": f"Isolate {r3.hosts[0]} from the network.", "priority": "immediate",
             "rationale_finding_ids": [r3.id], "risk_warning": "Interrupts the user's work; preserve memory first."},
        ],
        "evidence_gaps": ["No mail-gateway logs to confirm delivery."],
        "suggested_questions": ["Which credentials were exposed?"],
        "suspicious_instructions_in_logs": [],
    }


def fabricated_answer(dets: list) -> dict:
    """An answer that invents evidence: fake IDs, a fake IP and host, a 'confirmed' claim with no evidence."""
    real = dets[0]
    return {
        "summary": "The attacker used 6.6.6.6 and host WS-999 (see AUTH-999999).",
        "claims": [
            {"kind": "confirmed", "text": "Credentials were stolen from WS-999 via 6.6.6.6.",
             "finding_ids": ["BRUTE-DEADBEEF"], "event_ids": ["AUTH-999999"], "entities": ["WS-999", "6.6.6.6"]},
            {"kind": "confirmed", "text": f"Mixed: real finding plus a fake event NET-123456.",
             "finding_ids": [real.id], "event_ids": ["NET-123456"], "entities": []},
            {"kind": "confirmed", "text": "Unsupported statement with no references at all.",
             "finding_ids": [], "event_ids": [], "entities": ["mallory"]},
        ],
        "recommendations": [{"text": "Block 6.6.6.6 at the firewall.", "priority": "high",
                             "rationale_finding_ids": ["EXFIL-00000000"], "risk_warning": ""}],
        "evidence_gaps": [], "suggested_questions": [], "suspicious_instructions_in_logs": [],
    }


def report_data(dets: list) -> dict:
    by_rule = {d.rule_id: d for d in dets}
    claim = lambda rule, text, kind="confirmed": {
        "kind": kind, "text": text, "finding_ids": [by_rule[rule].id], "event_ids": by_rule[rule].event_ids[:1],
        "entities": []}
    return {
        "title": "Intrusion via phishing document - incident report",
        "executive_summary": [claim("TG-R6", "A workstation was compromised and data exfiltrated.")],
        "initial_access": [claim("TG-R3", "A macro document opened from Outlook launched PowerShell.")],
        "execution_persistence": [claim("TG-R3", "An implant ran from a user-writable path.", "inferred")],
        "credential_compromise": [claim("TG-R1", "A password spray succeeded for an admin account.")],
        "lateral_movement": [claim("TG-R2", "The admin account reached three servers.")],
        "collection_exfiltration": [claim("TG-R5", "About 2.26 GB left the file server.")],
        "uncertainties": [claim("TG-R4", "Which process beaconed is not observed.", "inferred")],
        "timeline": [{"time": "2026-11-24 09:12:41 UTC", "stage": "Initial access",
                      "description": "Document opened", "kind": "confirmed",
                      "finding_ids": [by_rule["TG-R3"].id], "event_ids": by_rule["TG-R3"].event_ids[:1],
                      "entities": []}],
        "affected_users": by_rule["TG-R6"].users[:2] + ["ghost-user"],
        "affected_hosts": by_rule["TG-R6"].hosts,
        "affected_ips": by_rule["TG-R4"].ips,
        "finding_assessments": [{"finding_id": d.id, "assessment": "High confidence."} for d in dets],
        "containment": [{"text": "Disable the compromised admin account.", "priority": "immediate",
                         "rationale_finding_ids": [by_rule["TG-R1"].id],
                         "risk_warning": "Admins lose access; coordinate first."}],
        "follow_up": [{"text": "Collect mail-gateway logs.", "priority": "normal",
                       "rationale_finding_ids": [], "risk_warning": ""}],
        "suspicious_instructions_in_logs": [],
    }
