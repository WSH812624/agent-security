# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""d5: UndeterminedShellGuardComponent — conservative admission, default off (A1)."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from agent_shield.tool_permission import PermissionLevel as L
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.routing import CandidateKind, CommandDialect, RouteContext
from agent_shield.tool_permission.undetermined_guard import UndeterminedShellGuardComponent

_GUARD = {"undetermined_shell_guard": {"enabled": True}}
_ORIGINAL = RouteContext(
    kind=CandidateKind.ORIGINAL,
    command_dialect=CommandDialect.POSIX_SHELL,
    is_shell=True,
)


def _engine(config: dict) -> PermissionEngine:
    return PermissionEngine({"shell_allowlist": None, "package_builtin_rules": False, **config})


def _check(config: dict, command: str, **args) -> PermissionResult:
    return asyncio.run(_engine(config).check_permission("bash", {"command": command, **args}))


def _assert_undetermined(result) -> None:
    assert result.permission is L.UNDETERMINED
    assert result.undetermined is True
    assert result.manual_approval_required is True
    assert result.undetermined_reason
    assert result.matched_rule == "undetermined_shell_guard:unresolved_file_access"


def test_disabled_by_default_never_activates() -> None:
    """A1: without the explicit config key the component stays silent."""
    result = _check({"tools": {"bash": "allow"}}, "make all")
    assert result.permission is L.ALLOW
    assert result.undetermined is False
    assert result.manual_approval_required is False


def test_file_guard_disabled_keeps_it_inactive() -> None:
    config = {**_GUARD, "file_guard": {"enabled": False}, "tools": {"bash": "allow"}}
    assert _check(config, "make all").permission is L.ALLOW


def test_file_guard_off_switch_wins_over_guard_enabled() -> None:
    component = UndeterminedShellGuardComponent()
    component.configure({**_GUARD, "file_guard": {"enabled": False}})
    assert component.active() is False


def test_component_active_when_enabled() -> None:
    component = UndeterminedShellGuardComponent()
    component.configure(_GUARD)
    assert component.active() is True


@pytest.mark.parametrize(("command", "reason"), [
    ("make $(whoami)", "dynamic_or_empty_command"),
    ("make `id`", "dynamic_or_empty_command"),
    ("cat *.txt", "glob_characters"),
    ("cat [ab].txt", "glob_characters"),
    ("cat ./in > ./out", "output_redirection"),
    ("cat < ./in", "input_redirection"),
    ("make all", "unknown_command"),
    ("ls && cat ./f", "compound_command"),
])
def test_conservative_checks_flag_undetermined_commands(command, reason, tmp_path) -> None:
    component = UndeterminedShellGuardComponent()
    component.configure({**_GUARD, "runtime": {"workspace_root": str(tmp_path)}})
    result = asyncio.run(component.evaluate(
        "bash", {"command": command}, route=_ORIGINAL,
    ))
    assert result is not None, command
    _assert_undetermined(result)
    assert result.undetermined_reason == reason


def test_unknown_command_with_empty_native_accesses(tmp_path: Path) -> None:
    """白名单命令但 native 抽取为空（无操作数）→ 不可判定。"""
    with tempfile.TemporaryDirectory() as workspace:
        component = UndeterminedShellGuardComponent()
        component.configure({
            **_GUARD,
            "runtime": {"workspace_root": workspace},
        })
        result = asyncio.run(component.evaluate(
            "bash", {"command": "cat"}, route=_ORIGINAL,
        ))
        assert result is not None
        _assert_undetermined(result)
        assert result.undetermined_reason == "empty_native_accesses"


def test_no_file_commands_and_path_commands_with_accesses_stay_silent(tmp_path: Path) -> None:
    with tempfile.TemporaryDirectory() as workspace:
        root = Path(workspace)
        (root / "input.txt").write_text("data", encoding="utf-8")
        component = UndeterminedShellGuardComponent()
        component.configure({**_GUARD, "runtime": {"workspace_root": workspace}})
        for command in ("echo ok", "pwd", "cat ./input.txt"):
            result = asyncio.run(component.evaluate(
                "bash", {"command": command}, route=_ORIGINAL,
            ))
            assert result is None, command


def test_non_original_candidates_do_not_double_flag() -> None:
    component = UndeterminedShellGuardComponent()
    component.configure(_GUARD)
    subcommand = RouteContext(
        kind=CandidateKind.SUBCOMMAND,
        command_dialect=CommandDialect.POSIX_SHELL,
        is_shell=True,
    )
    assert asyncio.run(component.evaluate("bash", {"command": "make all"}, route=subcommand)) is None


def test_non_shell_tools_do_not_trigger() -> None:
    component = UndeterminedShellGuardComponent()
    component.configure(_GUARD)
    assert asyncio.run(component.evaluate(
        "read_file", {"path": "x"}, route=RouteContext(kind=CandidateKind.ORIGINAL, is_shell=False),
    )) is None


def test_engine_merges_undetermined_with_allow() -> None:
    config = {**_GUARD, "tools": {"bash": "allow"}}
    result = _check(config, "make all")
    _assert_undetermined(result)
    assert result.permission is L.UNDETERMINED


def test_engine_merge_strictest_beats_undetermined() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        deny = {
            **_GUARD,
            "tools": {"bash": "allow"},
            "runtime": {"workspace_root": workspace},
            "file_guard": {
                "enabled": True,
                "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
                "paths": [{"path": str(Path(workspace) / "secret"), "read": "deny"}],
            },
        }
        result = _check(deny, "cat $(find ./secret)")
        assert result.permission is L.DENY

        asked = {
            **_GUARD,
            "tools": {"bash": "allow"},
            "runtime": {"workspace_root": workspace},
            "file_guard": {
                "enabled": True,
                "defaults": {"read": "ask", "write": "ask", "exec": "ask"},
            },
        }
        # cat ./secret determinably ASKs via file_guard; merged level stays ASK.
        asked_result = _check(asked, "cat ./secret")
        assert asked_result.permission is L.ASK
        assert asked_result.undetermined is False


def test_guard_uses_injected_shell_category(tmp_path: Path) -> None:
    engine = _engine({
        **_GUARD,
        "categories": {"shell": ["my_shell"]},
        "tools": {"bash": "allow", "my_shell": "allow"},
        "runtime": {"workspace_root": str(tmp_path)},
    })
    flagged = asyncio.run(engine.check_permission("my_shell", {"command": "make all"}))
    _assert_undetermined(flagged)
    silent = asyncio.run(engine.check_permission("bash", {"command": "make all"}))
    assert silent.permission is L.ALLOW
