"""The composite action's gate step: how the CLI's exit code is reported.

The step's script is run exactly as written in action.yml, with a stand-in
for the `sec-recon-gate` executable. What it pins: the step reports 0 or 1
only when the gate got far enough to write its report, and everything else
is 2, "the gate could not run".
"""

import os
import subprocess
from pathlib import Path
from typing import NamedTuple

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

# Stand-ins for the gate executable. Each records its arguments, one per
# line, and finds the --report path the step passes, as the real CLI would.
_RECORD_ARGS = 'printf "%s\\n" "$@" > "$RUNNER_TEMP/gate-args"\n'
_FIND_REPORT = 'while [ $# -gt 0 ]; do [ "$1" = "--report" ] && report="$2"; shift; done\n'
_WRITES_REPORT = _RECORD_ARGS + _FIND_REPORT + 'echo "{}" > "$report"\n'
_CRASH = 'echo "Traceback (most recent call last):" >&2\nexit 1\n'


class StepRun(NamedTuple):
    code: int
    outputs: dict[str, str]
    stderr: str
    gate_args: list[str] | None  # None when the gate was never started


def _gate_step_script() -> str:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    (step,) = [s for s in action["runs"]["steps"] if s.get("id") == "gate"]
    script = step["run"]
    assert isinstance(script, str)
    return script


def _run_step(
    runner_temp: Path, gate_stub: str, *, sbom_path: str = "sbom.json", strict: str = "false"
) -> StepRun:
    """Run the step with `gate_stub` standing in for the gate."""
    stub = runner_temp / "sec-recon-gate-venv" / "bin" / "sec-recon-gate"
    stub.parent.mkdir(parents=True, exist_ok=True)
    stub.write_text("#!/bin/bash\n" + gate_stub)
    stub.chmod(0o755)
    outputs_file = runner_temp / "github_output"
    outputs_file.unlink(missing_ok=True)
    args_file = runner_temp / "gate-args"
    args_file.unlink(missing_ok=True)
    # GitHub runs `shell: bash` steps with these flags.
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", _gate_step_script()],
        env={
            "PATH": os.environ["PATH"],
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_OUTPUT": str(outputs_file),
            "GITHUB_TOKEN": "",
            "SBOM_PATH": sbom_path,
            "FAIL_ON": "act",
            "STRICT": strict,
            "ARTIFACT_URI": "",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    written = outputs_file.read_text() if outputs_file.exists() else ""
    outputs = dict(line.split("=", 1) for line in written.splitlines())
    gate_args = args_file.read_text().splitlines() if args_file.exists() else None
    return StepRun(proc.returncode, outputs, proc.stderr, gate_args)


@pytest.mark.parametrize(
    ("gate_stub", "step_code", "exit_code", "verdict"),
    [
        (_WRITES_REPORT + "exit 0\n", 0, "0", "pass"),
        # A policy failure: the step itself succeeds so the SARIF still
        # uploads, and the last step enforces the code.
        (_WRITES_REPORT + "exit 1\n", 0, "1", "fail"),
        ("exit 2\n", 2, "2", "fail"),
    ],
)
def test_gate_exit_code_is_passed_through(
    tmp_path: Path, gate_stub: str, step_code: int, exit_code: str, verdict: str
) -> None:
    run = _run_step(tmp_path, gate_stub)

    assert run.code == step_code
    assert run.outputs["exit-code"] == exit_code
    assert run.outputs["verdict"] == verdict


def test_exit_one_without_a_report_is_reported_as_two(tmp_path: Path) -> None:
    # The interpreter died before the gate judged anything (a failed import
    # ahead of main(), say). That is "could not run", not a verdict.
    run = _run_step(tmp_path, _CRASH)

    assert run.code == 2
    assert run.outputs["exit-code"] == "2"


def test_exit_zero_without_a_report_is_not_a_pass(tmp_path: Path) -> None:
    # A pass always writes the report. An exit 0 with none is the CLI doing
    # something other than gating (printing --help, say).
    run = _run_step(tmp_path, "exit 0\n")

    assert run.code == 2
    assert run.outputs["exit-code"] == "2"
    assert run.outputs["verdict"] == "fail"


@pytest.mark.parametrize("killed_with", [137, 143, 127, 3])
def test_any_other_exit_code_is_reported_as_two(tmp_path: Path, killed_with: int) -> None:
    # OOM kill, SIGTERM, missing binary: the published contract is 0 / 1 / 2,
    # and none of these is a verdict, report file or not.
    run = _run_step(tmp_path, _WRITES_REPORT + f"exit {killed_with}\n")

    assert run.code == 2
    assert run.outputs["exit-code"] == "2"
    assert run.outputs["verdict"] == "fail"


def test_report_left_by_an_earlier_run_does_not_vouch_for_a_crash(tmp_path: Path) -> None:
    # The action used twice in one job shares RUNNER_TEMP.
    first = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n")
    second = _run_step(tmp_path, _CRASH)

    assert first.code == 0
    assert second.code == 2
    assert second.outputs["exit-code"] == "2"


@pytest.mark.parametrize("sbom_path", ["--help", "-h", "--strict", "sbom.json"])
def test_sbom_path_is_always_read_as_a_path(tmp_path: Path, sbom_path: str) -> None:
    # `sbom-path: --help` must not make the CLI print its help and exit 0.
    run = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n", sbom_path=sbom_path)

    assert run.gate_args is not None
    assert run.gate_args[-2:] == ["--", sbom_path]
    assert sbom_path not in run.gate_args[:-2]


@pytest.mark.parametrize(
    ("strict", "passed"),
    [
        ("true", True),
        ("True", True),
        ("TRUE", True),
        ("false", False),
        ("False", False),
    ],
)
def test_strict_is_read_case_insensitively(tmp_path: Path, strict: str, passed: bool) -> None:
    # YAML `strict: True` reaches the step as the string "True". Read as
    # "not true", it would silently run a strict job without --strict.
    run = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n", strict=strict)

    assert run.code == 0
    assert run.gate_args is not None
    assert ("--strict" in run.gate_args) is passed


@pytest.mark.parametrize("strict", ["yes", "1", "on", "", "truee"])
def test_strict_that_is_neither_true_nor_false_stops_the_step(tmp_path: Path, strict: str) -> None:
    run = _run_step(tmp_path, _WRITES_REPORT + "exit 0\n", strict=strict)

    assert run.code == 2
    assert run.gate_args is None  # the gate never ran under a guessed setting
    assert run.stderr.count("\n") == 1
    assert "strict" in run.stderr
    assert run.outputs["exit-code"] == "2"
    assert run.outputs["verdict"] == "fail"
