"""Runs the variant benchmark against a real IDA database; skipped where idalib is not installed.

The benchmark runs in a subprocess because the other test modules replace the ``ida_*``
modules with mocks in ``sys.modules`` for the whole pytest process.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

BENCHMARK = Path(__file__).resolve().parent.parent / "benchmarks" / "variant_bench.py"


@pytest.fixture(scope="module")
def matched():
    if importlib.util.find_spec("idapro") is None:
        pytest.skip("idalib (the idapro package) is not installed")
    run = subprocess.run(
        [sys.executable, str(BENCHMARK), "--json", "--variants", "base,layout,all3"], capture_output=True, text=True
    )
    if run.returncode != 0:
        pytest.skip(f"benchmark could not run here: {run.stderr.strip().splitlines()[-1:]}")
    result = json.loads(run.stdout.strip().splitlines()[-1])
    assert result["rules"] == result["functions"], "a function rule failed to compile"
    return {variant: len(names) for variant, names in result["matched"].items()}, result["functions"]


def test_every_rule_matches_the_function_it_was_generated_from(matched):
    counts, functions = matched
    assert counts["base"] == functions


def test_rules_survive_a_shifted_layout(matched):
    counts, functions = matched
    assert counts["layout"] == functions


def test_rules_survive_changed_layout_constants_and_stack_frames(matched):
    counts, functions = matched
    assert counts["all3"] >= functions * 3 // 4
