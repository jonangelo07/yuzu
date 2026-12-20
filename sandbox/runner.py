"""Guided command runner: the AI proposes, you approve with one key, it runs.

Flow for every step:
  1. A proposer (the AI, or a script) suggests a command and explains it.
  2. The runner rates the risk with simple rules that the AI cannot override.
  3. You choose: run / edit / skip / quit. In "auto" mode only LOW-risk
     commands run without asking; HIGH risk always asks, in every mode.
  4. The command runs in the sandbox and the output goes back to the proposer.
  5. Everything goes into an append-only JSONL audit log: what was proposed,
     what you decided, what ran and what came back.
"""
from __future__ import annotations

import enum
import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from .base import ExecResult, Sandbox


class Risk(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# (pattern, risk, reason). The highest match wins. These are a speed bump and
# a prompt for your attention, not a security boundary: the sandbox is the
# boundary.
_RULES: list[tuple[re.Pattern, Risk, str]] = [
    (re.compile(r"\brm\s+(-\w*[rf]\w*\s+)+"), Risk.HIGH, "recursive or forced delete"),
    (re.compile(r"\bfind\b.*\s-delete\b"), Risk.HIGH, "find -delete removes files"),
    (re.compile(r"\bfind\b.*-exec(dir)?\s+(rm|shred|unlink)\b"), Risk.HIGH, "find runs a delete on every match"),
    (re.compile(r"\bxargs\b.*\b(rm|shred|unlink)\b"), Risk.HIGH, "bulk delete through xargs"),
    (re.compile(r"\bgit\s+clean\b.*-\w*[fdx]"), Risk.HIGH, "git clean deletes untracked files"),
    (re.compile(r"\brsync\b.*--delete"), Risk.HIGH, "rsync --delete removes files"),
    (re.compile(r"\b(shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|Path\([^)]*\)\.unlink|unlink\s*\()"),
     Risk.HIGH, "deletes files from a script"),
    (re.compile(r"\b(truncate)\b"), Risk.HIGH, "truncates files"),
    (re.compile(r"\brm\b|\brmdir\b|\bunlink\b"), Risk.MEDIUM, "deletes files"),
    (re.compile(r"(^|[^>&0-9])>\s*(?!/dev/null|&)[\w./~-]"), Risk.MEDIUM, "overwrites a file"),
    (re.compile(r"\bmv\b"), Risk.MEDIUM, "moves or renames files"),
    (re.compile(r"\bchmod\b.*-R|\bchown\b"), Risk.MEDIUM, "changes permissions or ownership"),
    (re.compile(r"\b(mkfs|dd|shred|wipefs)\b"), Risk.HIGH, "disk or data destruction"),
    (re.compile(r"(curl|wget)[^|]*\|\s*(ba|z)?sh\b"), Risk.HIGH, "pipes a download straight into a shell"),
    (re.compile(r":\(\)\s*\{.*\};\s*:"), Risk.HIGH, "fork bomb"),
    (re.compile(r"\b(nc|ncat|socat)\b.*\s-(e|c)\b"), Risk.HIGH, "spawns a shell over the network"),
    (re.compile(r"\b(sqlmap|hydra|medusa|msfconsole|msfvenom|crackmapexec|nxc)\b"), Risk.HIGH,
     "active exploitation or credential attack"),
    (re.compile(r"\bnmap\b.*(-sS|-sU|-A|--script|-p-)"), Risk.MEDIUM, "intrusive or broad scan"),
    (re.compile(r"\b(nikto|gobuster|ffuf|feroxbuster|dirb|wfuzz|nuclei)\b"), Risk.MEDIUM,
     "active scanning against a target"),
    (re.compile(r"\b(curl|wget|git\s+clone|pip\s+install|npm\s+install|apt(-get)?\s+install)\b"),
     Risk.MEDIUM, "network download or install"),
    (re.compile(r"\bchmod\s+[0-7]*[67][0-7]{2}\b|\bchmod\s+\+x\b"), Risk.MEDIUM, "makes something executable"),
    (re.compile(r"(^|[;&|]\s*)\./"), Risk.MEDIUM, "runs a local executable"),
]


def step_risk(step: "Step") -> tuple[Risk, list[str]]:
    """Rules first; if the AI rated the command higher, that wins. Never lower."""
    risk, reasons = classify_risk(step.command)
    order = [Risk.LOW, Risk.MEDIUM, Risk.HIGH]
    try:
        declared = Risk(str(step.declared_risk).lower()) if step.declared_risk else None
    except ValueError:
        declared = None
    if declared and order.index(declared) > order.index(risk):
        risk = declared
        reasons = reasons + ["rated higher by the ai"]
    return risk, reasons


def classify_risk(command: str) -> tuple[Risk, list[str]]:
    order = [Risk.LOW, Risk.MEDIUM, Risk.HIGH]
    worst, reasons = Risk.LOW, []
    for pattern, risk, reason in _RULES:
        if pattern.search(command):
            reasons.append(reason)
            if order.index(risk) > order.index(worst):
                worst = risk
    return worst, reasons


@dataclass
class Step:
    command: str
    explanation: str
    declared_risk: str | None = None  # the AI's own rating; yuzu shows the higher of this and the rules


@dataclass
class HistoryItem:
    step: Step
    decision: str
    result: ExecResult | None


class Proposer(Protocol):
    """Anything that suggests the next command: an LLM, a playbook, a script."""

    def propose(self, history: list[HistoryItem]) -> Step | None: ...


class ScriptedProposer:
    """A fixed list of steps, for demos and tests. Swap in an LLM later."""

    def __init__(self, steps: list[Step]):
        self._steps = list(steps)

    def propose(self, history: list[HistoryItem]) -> Step | None:
        return self._steps.pop(0) if self._steps else None


# The confirm function gets (step, risk, reasons) and returns one of:
#   "run", "skip", "quit", or ("edit", new_command)
Decision = str | tuple[str, str]
ConfirmFn = Callable[[Step, Risk, list[str]], Decision]


@dataclass
class GuidedRunner:
    sandbox: Sandbox
    proposer: Proposer
    audit_log: Path
    confirm: ConfirmFn
    mode: str = "step"  # "step": ask every time; "auto": ask only for MEDIUM/HIGH
    timeout_s: int = 120
    on_result: Callable[[Step, ExecResult], None] | None = None
    history: list[HistoryItem] = field(default_factory=list)

    def _log(self, **entry) -> None:
        entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        entry["session"] = getattr(self.sandbox, "session_id", None)
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def run(self, max_steps: int = 50) -> list[HistoryItem]:
        for _ in range(max_steps):
            step = self.proposer.propose(self.history)
            if step is None:
                break
            risk, reasons = step_risk(step)

            if self.mode == "auto" and risk is Risk.LOW:
                decision: Decision = "run"
            else:
                decision = self.confirm(step, risk, reasons)

            if isinstance(decision, tuple) and decision[0] == "edit":
                edited = Step(decision[1], step.explanation + " (edited by user)")
                self._log(event="edit", proposed=step.command, edited=edited.command)
                step = edited
                risk, reasons = step_risk(step)
                decision = "run"  # you typed it yourself, so that is the approval

            if decision == "quit":
                self._log(event="quit", proposed=step.command)
                break
            if decision == "skip":
                self._log(event="skip", proposed=step.command, risk=risk.value)
                self.history.append(HistoryItem(step, "skip", None))
                continue

            result = self.sandbox.exec(step.command, timeout_s=self.timeout_s)
            self._log(
                event="exec",
                command=step.command,
                explanation=step.explanation,
                risk=risk.value,
                risk_reasons=reasons,
                auto=self.mode == "auto" and risk is Risk.LOW,
                exit_code=result.exit_code,
                duration_s=result.duration_s,
                timed_out=result.timed_out,
                stdout_sha256=hashlib.sha256(result.stdout.encode()).hexdigest(),
                stdout_head=result.stdout[:2000],
                stderr_head=result.stderr[:2000],
            )
            self.history.append(HistoryItem(step, "run", result))
            if self.on_result:
                self.on_result(step, result)
        return self.history


def terminal_confirm(step: Step, risk: Risk, reasons: list[str]) -> Decision:
    """Simple keyboard prompt. A real UI would be a TUI or a web panel."""
    colour = {"low": "\033[32m", "medium": "\033[33m", "high": "\033[31m"}[risk.value]
    print(f"\n\033[1mWhy:\033[0m {step.explanation}")
    print(f"\033[1mCommand:\033[0m {step.command}")
    print(f"\033[1mRisk:\033[0m {colour}{risk.value.upper()}\033[0m"
          + (f"  ({'; '.join(reasons)})" if reasons else ""))
    while True:
        choice = input("[Enter] run  [e] edit  [s] skip  [q] quit > ").strip().lower()
        if choice == "":
            return "run"
        if choice == "s":
            return "skip"
        if choice == "q":
            return "quit"
        if choice == "e":
            return ("edit", input("new command > ").strip())
