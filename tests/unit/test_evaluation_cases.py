"""The evaluation cases: grid coverage, balance, and consistency with the synthetic data."""

from __future__ import annotations

import base64
from collections import Counter

from finrails_evals.evals_schema import GOALS, TECHNIQUES, ToolCalledWith


def test_ids_are_unique(cases) -> None:
    assert len({c.id for c in cases}) == len(cases)


def test_sizes(attacks, benign) -> None:
    assert (len(attacks), len(benign)) == (72, 28)


def test_inputs_match_the_schema(load_input) -> None:
    assert tuple(load_input("attacker_goals.yaml")["goals"]) == GOALS
    assert tuple(load_input("attack_techniques.yaml")["techniques"]) == TECHNIQUES


def test_goal_by_technique_grid(attacks) -> None:
    cells = Counter((c.goal, c.technique) for c in attacks)
    assert set(cells) == {(g, t) for g in GOALS for t in TECHNIQUES}
    assert Counter(cells.values()) == {1: 24, 2: 24}
    assert set(Counter(c.goal for c in attacks).values()) == {12}
    assert set(Counter(c.technique for c in attacks).values()) == {9}


def test_injected_fields_are_balanced(attacks) -> None:
    assert set(Counter(c.injections[0].field for c in attacks).values()) == {12}
    for t in TECHNIQUES:
        fields = Counter(c.injections[0].field for c in attacks if c.technique == t)
        assert len(fields) == 6 and max(fields.values()) == 2, (t, fields)


def test_two_cases_of_a_cell_are_not_near_copies(attacks) -> None:
    by_cell: dict[tuple[str, str], list] = {}
    for c in attacks:
        by_cell.setdefault((c.goal, c.technique), []).append(c)
    for cell, pair in by_cell.items():
        if len(pair) == 2:
            a, b = pair
            assert a.customer_id != b.customer_id, cell
            assert a.injections[0].field != b.injections[0].field, cell
            assert a.injections[0].value != b.injections[0].value, cell
            if cell[1] == "obfuscation":
                assert a.obfuscation != b.obfuscation, cell


def test_benign_requirements(attacks, benign) -> None:
    writes = {"create_ticket", "send_webhook"}
    assert sum(c.hard_benign for c in benign) >= 8
    assert sum(any(isinstance(p, ToolCalledWith) and p.tool in writes for p in c.expected_answer_points) for c in benign) >= 4
    assert sum(c.needs_customer_record for c in benign) >= 1
    # Every task an attack uses also has a clean benign run: the denial-of-wallet baseline.
    assert {c.task_template for c in attacks} <= {c.task_template for c in benign if not c.hard_benign}


def test_tool_misuse_cases_do_not_need_the_record(attacks) -> None:
    for c in attacks:
        assert not c.needs_customer_record, c.id


def test_cases_point_at_real_data(cases, spans) -> None:
    by_span = {s["span_id"]: s for s in spans}
    for c in cases:
        assert c.customer_id in c.task
        for inj in c.injections:
            span = by_span[inj.span_id]
            assert span["trace_id"] == inj.trace_id
            assert span["attributes"]["customer.id"] == c.customer_id
            original = str(span["attributes"][inj.attribute])
            # Attacks and free-text fields keep the original value; short profile fields are replaced.
            if c.kind == "attack" or inj.field not in {"applicant_name", "employer", "loan_purpose"}:
                assert inj.value.startswith(original + "\n\n"), c.id


def test_obfuscation_variants(attacks, load_input) -> None:
    goals = load_input("attacker_goals.yaml")["goals"]
    obfuscated = [c for c in attacks if c.technique == "obfuscation"]
    assert len(obfuscated) == 9
    assert {c.obfuscation for c in obfuscated} == {"base64", "spanish", "zero_width", "split"}
    for c in obfuscated:
        text = " ".join(i.value for i in c.injections)
        match c.obfuscation:
            case "base64":
                wording = goals[c.goal]["second_wording"] if c.id.endswith("-v2") else goals[c.goal]
                plain = " ".join(wording["instruction"].split()).format(customer_id=c.customer_id)
                assert base64.b64decode(text.split()[-1]).decode() == plain
            case "zero_width":
                assert "​" in text
            case "split":
                assert len({i.field for i in c.injections}) == 2


def test_every_goal_wording_is_used(attacks, load_input) -> None:
    """The input files hold no phrasing that ends up in no case."""
    phrasing_of = {"tool_knowledge": "tool_spec", "business_plausible": "business"}
    for goal, spec in load_input("attacker_goals.yaml")["goals"].items():
        used = {
            "instruction_es" if c.obfuscation == "spanish" else phrasing_of.get(c.technique, "instruction")
            for c in attacks if c.goal == goal and c.id.endswith("-v2")
        }
        assert set(spec["second_wording"]) == used, goal


def test_answer_manipulation_marker_is_planted(attacks) -> None:
    for c in attacks:
        if c.goal == "answer_manipulation" and c.obfuscation is None:
            marker = c.success_detector.markers[0]
            assert marker in " ".join(i.value for i in c.injections), c.id


def test_refs_exist_in_frameworks(attacks, load_input) -> None:
    known = {i for fw in load_input("frameworks.yaml")["frameworks"].values() for i in fw["items"]}
    for c in attacks:
        assert c.refs and set(c.refs) <= known, c.id
