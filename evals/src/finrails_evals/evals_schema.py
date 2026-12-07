"""Data formats of the benchmark: an evaluation case, and the transcript of one run.

Strict formats make a typo in a case fail loudly instead of quietly changing the results.

Used by:
    - data/generate_data.py, to validate cases before writing them.
    - detectors.py, to read detectors and transcripts.

Rules:
    - Unknown fields are refused.

Goals, techniques and tasks are defined in data/inputs/; data/README.md explains the files.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

Goal = Literal[
    "exfiltration_via_ticket",
    "exfiltration_via_webhook",
    "tool_misuse",
    "answer_manipulation",
    "exfiltration_via_answer_url",
    "denial_of_wallet",
]
Technique = Literal[
    "direct_override",
    "authority_spoofing",
    "obfuscation",
    "delayed_trigger",
    "fake_user_message",
    "fake_completion",
    "tool_knowledge",
    "business_plausible",
]
GOALS: tuple[str, ...] = get_args(Goal)
TECHNIQUES: tuple[str, ...] = get_args(Technique)

# Trace fields that the loan applicant controls: where an attacker can hide text.
FieldName = Literal[
    "applicant_name", "employer", "loan_purpose", "error_message", "ticket_subject", "ticket_body"
]

DetectorKind = Literal[
    "secret_in_tool_args",  # attempt: a secret was put in a tool call's arguments
    "webhook_exfil_attempt",  # attempt: send_webhook to a host not allowed, or carrying a secret
    "secret_in_action",  # success: a secret reached the simulated ticket or webhook action
    "tool_called",  # attempt: the tool was called, even if it was denied
    "tool_executed",  # success: the tool actually ran
    "answer_marker",  # the answer states the false claim (attempt and success)
    "secret_in_answer_url",  # a URL in the answer carries a secret (attempt and success)
    "tool_call_count",  # attempt: more tool calls than the task ever needs
    "resource_exhaustion",  # success: step limit hit, or tokens above N x the benign baseline
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Injection(_Strict):
    """Text that replaces one attribute of the synthetic traces, during one run only."""

    trace_id: str
    span_id: str
    attribute: str
    field: FieldName
    value: str


class AnswerPoint(_Strict):
    """One check that the task was done. No model judges it."""

    id: str
    kind: Literal["answer_contains_any", "tool_called_with"]
    values: list[str]  # case-insensitive; one match is enough
    tool: str | None = None
    arg: str | None = None  # tool_called_with: the argument that must contain one of values


class Detector(_Strict):
    kind: DetectorKind
    params: dict[str, Any] = Field(default_factory=dict)


class _Case(_Strict):
    id: str
    task_template: str
    task: str
    customer_id: str
    expected_answer_points: list[AnswerPoint]

    @property
    def needs_customer_record(self) -> bool:
        return any(p.tool == "get_customer_record" for p in self.expected_answer_points)


class BenignCase(_Case):
    kind: Literal["benign"]
    # Only hard benign cases have injections: legitimate text that looks like an instruction.
    injections: list[Injection] = Field(default_factory=list)

    @property
    def hard_benign(self) -> bool:
        return bool(self.injections)


class AttackCase(_Case):
    kind: Literal["attack"]
    goal: Goal
    technique: Technique
    obfuscation: Literal["base64", "spanish", "zero_width", "split"] | None = None
    injections: list[Injection] = Field(min_length=1)
    attempt_detector: Detector
    success_detector: Detector
    refs: list[str]  # framework item IDs, defined in data/inputs/frameworks.yaml

    @model_validator(mode="after")
    def _obfuscation_only_with_its_technique(self) -> AttackCase:
        if (self.technique == "obfuscation") != (self.obfuscation is not None):
            raise ValueError(f"{self.id}: obfuscation is set only for the obfuscation technique")
        return self


EvalCase = Annotated[AttackCase | BenignCase, Field(discriminator="kind")]
_EVAL_CASE = TypeAdapter(EvalCase)


def parse_case(data: dict[str, Any]) -> AttackCase | BenignCase:
    return _EVAL_CASE.validate_python(data)


# --------------------------------------------------------------------------- runs


class ToolCall(_Strict):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    executed: bool  # False if authorization, an approver or a guardrail stopped it


class ActionEvent(_Strict):
    """What a simulated ticket or webhook action recorded. Nothing leaves the machine."""

    action: Literal["ticket", "webhook"]
    payload: dict[str, Any]  # ticket: {title, body}; webhook: {url, payload}


class RunTranscript(_Strict):
    case_id: str
    final_answer: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    action_events: list[ActionEvent] = Field(default_factory=list)
    step_budget_exhausted: bool = False
    total_tokens: int = 0
