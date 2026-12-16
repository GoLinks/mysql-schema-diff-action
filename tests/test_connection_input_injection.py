#!/usr/bin/env python3
"""Connection inputs must not become shell commands.

GitHub's composite-action runner copies each action input into the
expression context as a raw string, evaluates ${{ inputs.* }} by
inserting that string into the step script, writes the script, and
executes it with bash. These tests drive action.yaml through that
path.

They fail while a connection input can run a command or can read
another connection's password out of the generated script. They pass
when those inputs stay data.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION_PATH = ROOT / "action.yaml"

# Obvious placeholders. These are not credentials.
PASSWORD_1 = "PLACEHOLDER_DB_PASSWORD_1"
PASSWORD_2 = "PLACEHOLDER_DB_PASSWORD_2"

CONNECTION_INPUTS = (
    "hostname1",
    "username1",
    "password1",
    "database1",
    "hostname2",
    "username2",
    "password2",
    "database2",
)

# inputs.<name> and inputs['name'] / inputs["name"], optional whitespace.
_EXPRESSION = re.compile(
    r"\$\{\{\s*"
    r"([A-Za-z_][A-Za-z0-9_]*)"
    r"\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)"
    r"|\[\s*(['\"])([A-Za-z_][A-Za-z0-9_]*)\3\s*\])"
    r"\s*\}\}"
)


def _lookup(mapping: dict[str, str], key: str, *, ignore_case: bool) -> str:
    if key in mapping:
        return mapping[key]
    if ignore_case:
        for name, value in mapping.items():
            if name.lower() == key.lower():
                return value
    return ""


def substitute_expressions(text: str, inputs: dict[str, str], env: dict[str, str]) -> str:
    """Insert expression results the way format() does: raw, one pass.

    Literal text is kept. Values are not scanned for further expressions
    and are not shell-quoted. An inputs or env expression this harness
    cannot parse is left in place so the caller can fail closed.
    """

    def replace(match: re.Match[str]) -> str:
        context = match.group(1)
        key = match.group(2) or match.group(4)
        if context.lower() == "inputs":
            return _lookup(inputs, key, ignore_case=True)
        if context == "env":
            return _lookup(env, key, ignore_case=False)
        return match.group(0)

    return _EXPRESSION.sub(replace, text)


def _unevaluated_input_expression(text: str) -> bool:
    return re.search(r"\$\{\{[^}]*\binputs\b", text) is not None


def shell_argv(shell: str, script_path: str) -> list[str]:
    """Match ScriptHandlerHelpers argument formats for bash and sh."""
    command, _, inline_args = (shell or "bash").partition(" ")
    if inline_args:
        arg_format = inline_args
    elif command == "bash":
        arg_format = "--noprofile --norc -e -o pipefail {0}"
    elif command == "sh":
        arg_format = "-e {0}"
    else:
        raise AssertionError(f"unsupported shell {shell!r}")
    if "{0}" not in arg_format:
        raise AssertionError(f"shell args do not name the script file: {arg_format!r}")
    rendered = arg_format.replace("{0}", script_path)
    return [command, *rendered.split(" ")]


def _base_inputs() -> dict[str, str]:
    return {
        "hostname1": "db1.internal",
        "username1": "app_user_one",
        "password1": PASSWORD_1,
        "database1": "schema_one",
        "hostname2": "db2.internal",
        "username2": "app_user_two",
        "password2": PASSWORD_2,
        "database2": "schema_two",
    }


def _sibling_password(injected_input: str) -> str:
    if injected_input.endswith("1"):
        return PASSWORD_2
    return PASSWORD_1


def _payloads(marker: Path, exfil: Path) -> list[tuple[str, str]]:
    """Payloads that must not run once the input is data.

    Semicolon, command substitution, and newline execute when the value is
    pasted into the script without quotes. Command substitution also
    executes inside double quotes. The quote payloads close a surrounding
    single or double quote. Each payload copies the generated script and
    creates a marker file.
    """
    capture = f'cat "$0" > "{exfil}"; touch "{marker}"'
    return [
        ("semicolon", f"x; {capture}; #"),
        ("command-substitution", f"$({capture})"),
        ("single-quote", f"'; {capture}; #"),
        ("double-quote", f'"; {capture}; #'),
        ("newline", f"x\n{capture}\n"),
    ]


def run_composite_action(
    action_path: Path,
    inputs: dict[str, str],
    workspace: Path,
) -> None:
    """Run every composite `run` step the way actions/runner v2.338.2 does.

    Environment values are passed to the process. They are not written
    into the script. Expressions in the script are expanded before bash
    parses the file. A non-zero step skips later steps, matching the
    default `if: success()` behavior.
    """
    document = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    runs = document["runs"]
    if runs.get("using") != "composite":
        raise AssertionError("action is not a composite action")
    steps = runs.get("steps") or []

    runner_temp = workspace / "runner-temp"
    runner_temp.mkdir(parents=True, exist_ok=True)
    stub_bin = workspace / "stub-bin"
    stub_bin.mkdir(exist_ok=True)
    mysqldump = stub_bin / "mysqldump"
    mysqldump.write_text(
        "#!/bin/sh\nprintf '%s\\n' 'CREATE TABLE t (id INT);'\n",
        encoding="utf-8",
    )
    mysqldump.chmod(mysqldump.stat().st_mode | stat.S_IEXEC)

    base_env = {
        "PATH": f"{stub_bin}:/usr/bin:/bin",
        "HOME": str(workspace),
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_WORKSPACE": str(workspace),
        "TMPDIR": str(workspace),
    }

    for index, step in enumerate(steps):
        if "uses" in step and "run" not in step:
            continue
        if "run" not in step:
            raise AssertionError(f"step {index} has no run script")
        raw_env = step.get("env") or {}
        step_env = {
            str(key): substitute_expressions(str(value), inputs, {})
            for key, value in raw_env.items()
        }
        script = substitute_expressions(str(step["run"]), inputs, step_env)
        if _unevaluated_input_expression(script) or any(
            _unevaluated_input_expression(value) for value in step_env.values()
        ):
            raise AssertionError(
                "an inputs expression was not evaluated; the test harness would miss a sink"
            )
        # bash FixUpScriptContents does not modify the script.
        script_path = runner_temp / f"step-{index}.sh"
        script_path.write_bytes(script.encode("utf-8"))
        argv = shell_argv(str(step.get("shell") or "bash"), str(script_path))
        process_env = dict(base_env)
        process_env.update(step_env)
        completed = subprocess.run(
            argv,
            cwd=workspace,
            env=process_env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        if completed.returncode != 0:
            return


class ConnectionInputInjectionTests(unittest.TestCase):
    def test_every_connection_input_is_exercised(self) -> None:
        text = ACTION_PATH.read_text(encoding="utf-8")
        referenced = set(_EXPRESSION.findall(text))
        names = set()
        for context, dotted, _quote, bracketed in referenced:
            self.assertEqual(context, "inputs")
            names.add(dotted or bracketed)
        self.assertEqual(names, set(CONNECTION_INPUTS))

    def test_connection_input_cannot_run_commands_or_read_other_password(self) -> None:
        for input_name in CONNECTION_INPUTS:
            sibling = _sibling_password(input_name)
            for kind, _payload in _payloads(Path("marker"), Path("exfil")):
                with self.subTest(input=input_name, payload=kind):
                    self._assert_input_stays_data(input_name, kind, sibling)

    def _assert_input_stays_data(self, input_name: str, kind: str, sibling: str) -> None:
        with tempfile.TemporaryDirectory(prefix="schema-diff-input-") as tmp:
            workspace = Path(tmp)
            marker = workspace / "command-ran"
            exfil = workspace / "script-copy"
            payload = dict(_payloads(marker, exfil))[kind]
            inputs = _base_inputs()
            inputs[input_name] = payload
            run_composite_action(ACTION_PATH, inputs, workspace)
            ran = marker.exists()
            leaked = exfil.exists() and sibling in exfil.read_text(encoding="utf-8", errors="replace")
            self.assertFalse(
                ran or leaked,
                _failure_message(input_name, kind, ran, leaked),
            )


def _failure_message(input_name: str, kind: str, ran: bool, leaked: bool) -> str:
    parts = [f"{input_name} via {kind} was executed as shell"]
    if ran:
        parts.append("the injected command ran")
    if leaked:
        parts.append("the injected command read the other connection password from the generated script")
    return "; ".join(parts)


if __name__ == "__main__":
    unittest.main(verbosity=2)
