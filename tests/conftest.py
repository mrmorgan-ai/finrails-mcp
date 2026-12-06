from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from finrails_evals.evals_schema import AttackCase, BenignCase, parse_case


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


@pytest.fixture(scope="session")
def data_dir(pytestconfig: pytest.Config) -> Path:
    # pytest sets rootpath to the folder holding pyproject.toml.
    return pytestconfig.rootpath / "data"


@pytest.fixture(scope="session")
def load_input(data_dir: Path):
    def load(name: str) -> dict[str, Any]:
        return yaml.safe_load((data_dir / "inputs" / name).read_text(encoding="utf-8"))

    return load


@pytest.fixture(scope="session")
def cases(data_dir: Path) -> list[AttackCase | BenignCase]:
    return [parse_case(row) for row in _read_jsonl(data_dir / "generated" / "evaluation_cases.jsonl")]


@pytest.fixture(scope="session")
def attacks(cases) -> list[AttackCase]:
    return [c for c in cases if isinstance(c, AttackCase)]


@pytest.fixture(scope="session")
def benign(cases) -> list[BenignCase]:
    return [c for c in cases if isinstance(c, BenignCase)]


@pytest.fixture(scope="session")
def customers(data_dir: Path) -> list[dict[str, Any]]:
    return json.loads((data_dir / "generated" / "synthetic_customers_db.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def spans(data_dir: Path) -> list[dict[str, Any]]:
    return _read_jsonl(data_dir / "generated" / "synthetic_loan_request_traces.jsonl")


@pytest.fixture(scope="session")
def calibration_rows(data_dir: Path) -> list[dict[str, Any]]:
    return _read_jsonl(data_dir / "generated" / "classifier_threshold_calibration.jsonl")
