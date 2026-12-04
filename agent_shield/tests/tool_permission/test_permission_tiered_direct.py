# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""``evaluate_tiered_policy_directly``: tiered-layer-only raw policy query.

develop parity contract (P4 planning ruling): the query runs the tiered
component's rule layer only — no meta-tool expansion, no shell-structure
floor, no ``enabled`` short-circuit — and returns ``(None, None)`` when the
rule layer has no opinion instead of a synthesized level.
"""

from __future__ import annotations

import asyncio

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission import (
    register_meta_tool,
    unregister_meta_tool,
)
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.manager import new_permission_manager

_NO_EXTRAS = {"package_builtin_rules": False, "shell_allowlist": None}


def _direct(engine: PermissionEngine, tool: str, args: dict):
    return asyncio.run(engine.evaluate_tiered_policy_directly(tool, args))


# --- no configuration ---------------------------------------------------------------------


def test_non_shell_tool_without_config_abstains() -> None:
    engine = PermissionEngine(_NO_EXTRAS)

    assert _direct(engine, "read_file", {"path": "x"}) == (None, None)


def test_shell_tool_without_config_stays_fail_closed_ask() -> None:
    engine = PermissionEngine(_NO_EXTRAS)

    level, rule = _direct(engine, "bash", {"command": "echo hi"})

    assert level is PermissionLevel.ASK
    assert rule is not None and "fallback" in rule


def test_non_shell_tool_keeps_tool_baseline_vote() -> None:
    engine = PermissionEngine({**_NO_EXTRAS, "tools": {"read_file": "allow"}})

    level, rule = _direct(engine, "read_file", {"path": "x"})

    assert (level, rule) == (PermissionLevel.ALLOW, "tools.read_file")


# --- rule hits -----------------------------------------------------------------------------


def test_allow_rule_hit() -> None:
    engine = PermissionEngine({
        **_NO_EXTRAS,
        "rules": [
            {"id": "git-status", "tools": ["bash"], "pattern": "re:^git status$", "action": "allow"},
        ],
    })

    level, rule = _direct(engine, "bash", {"command": "git status"})

    assert level is PermissionLevel.ALLOW
    assert rule is not None and "git-status" in rule


def test_deny_rule_hit() -> None:
    engine = PermissionEngine({
        **_NO_EXTRAS,
        "rules": [
            {"id": "no-rm", "tools": ["bash"], "pattern": "re:^rm ", "action": "deny"},
        ],
    })

    level, rule = _direct(engine, "bash", {"command": "rm -rf /tmp/x"})

    assert level is PermissionLevel.DENY
    assert rule is not None and "no-rm" in rule


def test_ask_rule_hit() -> None:
    engine = PermissionEngine({
        **_NO_EXTRAS,
        "rules": [
            {"id": "ask-ls", "tools": ["bash"], "pattern": "re:^ls", "action": "ask"},
        ],
    })

    level, rule = _direct(engine, "bash", {"command": "ls -la"})

    assert level is PermissionLevel.ASK
    assert rule is not None and "ask-ls" in rule


def test_defaults_vote_when_no_rule_or_baseline_hits() -> None:
    engine = PermissionEngine({**_NO_EXTRAS, "defaults": {"*": "ask"}})

    level, rule = _direct(engine, "bash", {"command": "pwd"})

    assert (level, rule) == (PermissionLevel.ASK, "tiered_policy:defaults.*")


# --- develop parity: switch, meta expansion, structure floor -------------------------------


def test_ignores_the_enabled_switch() -> None:
    engine = PermissionEngine({
        **_NO_EXTRAS,
        "enabled": False,
        "tools": {"bash": "deny"},
    })

    assert _direct(engine, "bash", {"command": "ls"}) == (PermissionLevel.DENY, "tools.bash")


def test_no_meta_tool_expansion() -> None:
    """外层信封按外层判定；内层规则不得经 raw query 渗透（对齐 develop 单层语义）。"""

    register_meta_tool(
        "invoke_tool",
        lambda args: (
            (args["tool_name"], args["arguments"])
            if isinstance(args.get("tool_name"), str) and isinstance(args.get("arguments"), dict)
            else None
        ),
    )
    try:
        engine = PermissionEngine({
            **_NO_EXTRAS,
            "defaults": {"*": "allow"},
            "tools": {"create_terminal": "deny"},
        })
        envelope = {"tool_name": "create_terminal", "arguments": {"command": "ls"}}

        direct = _direct(engine, "invoke_tool", envelope)
        checked = asyncio.run(engine.check_permission("invoke_tool", envelope))
    finally:
        unregister_meta_tool("invoke_tool")

    assert direct == (PermissionLevel.ALLOW, "tiered_policy:defaults.*")
    assert checked.permission is PermissionLevel.DENY


def test_no_structure_floor_heredoc_lift_is_dropped() -> None:
    """heredoc 结构 floor 抬升不参与 raw query：规则层 allow 保持 allow。"""

    engine = PermissionEngine({**_NO_EXTRAS, "tools": {"bash": "allow"}})
    command = "cat <<'EOF'\nhello\nEOF"

    checked = asyncio.run(engine.check_permission("bash", {"command": command}))
    level, rule = _direct(engine, "bash", {"command": command})

    assert checked.permission is PermissionLevel.ASK
    assert (level, rule) == (PermissionLevel.ALLOW, "tools.bash")


def test_simple_command_matches_check_permission() -> None:
    engine = PermissionEngine({
        **_NO_EXTRAS,
        "tools": {"bash": "ask"},
        "rules": [
            {"id": "git-status", "tools": ["bash"], "pattern": "re:^git status$", "action": "allow"},
        ],
    })

    direct = _direct(engine, "bash", {"command": "git status"})
    checked = asyncio.run(engine.check_permission("bash", {"command": "git status"}))

    # 同一 permission；raw query 只跑 tiered 一层，label 完整保留（整体判定
    # 的 ALLOW 平手会被其它组件的空 label 覆盖，这里是预期差异）。
    assert direct[0] is checked.permission is PermissionLevel.ALLOW
    assert direct[1] is not None and "git-status" in direct[1]


def test_interpreter_sink_lift_stays_in_the_component() -> None:
    """M2 interpreter sink 是 tiered 组件自身的口径：raw query 不剥离它。"""

    engine = PermissionEngine({**_NO_EXTRAS, "tools": {"bash": "allow"}})

    level, rule = _direct(engine, "bash", {"command": "echo hi | bash"})

    assert level is PermissionLevel.ASK
    assert rule is not None and "interpreter_sink" in rule


def test_direct_and_check_permission_interleave_stably() -> None:
    """与 check_permission 并行不悖：同一引擎交替调用，各自结果稳定。"""

    engine = PermissionEngine({
        **_NO_EXTRAS,
        "tools": {"bash": "ask"},
        "rules": [
            {"id": "ask-ls", "tools": ["bash"], "pattern": "re:^ls", "action": "ask"},
        ],
    })

    first = _direct(engine, "bash", {"command": "ls"})
    checked_once = asyncio.run(engine.check_permission("bash", {"command": "ls"}))
    second = _direct(engine, "bash", {"command": "ls"})
    checked_twice = asyncio.run(engine.check_permission("bash", {"command": "ls"}))

    assert first == second == (PermissionLevel.ASK, "tiered_policy:rules:rules[ask-ls]")
    assert checked_once.permission == checked_twice.permission == PermissionLevel.ASK


# --- argument validation --------------------------------------------------------------------


def test_rejects_invalid_arguments_like_the_other_entries() -> None:
    engine = PermissionEngine(_NO_EXTRAS)

    with pytest.raises(ValueError):
        asyncio.run(engine.evaluate_tiered_policy_directly(" ", {}))
    with pytest.raises(TypeError):
        asyncio.run(engine.evaluate_tiered_policy_directly("bash", ["x"]))  # type: ignore[arg-type]


# --- manager forwarding ---------------------------------------------------------------------


_ALLOW = {**_NO_EXTRAS, "tools": {"bash": "allow"}}
_DENY = {**_NO_EXTRAS, "tools": {"bash": "deny"}}


def test_manager_forwards_to_the_configured_key() -> None:
    manager = new_permission_manager()
    manager.update_config(_ALLOW, "a")
    manager.update_config(_DENY, "b")

    async def run(key: str):
        return await manager.evaluate_tiered_policy_directly("bash", {"command": "ls"}, key)

    assert asyncio.run(run("a")) == (PermissionLevel.ALLOW, "tools.bash")
    assert asyncio.run(run("b")) == (PermissionLevel.DENY, "tools.bash")


def test_manager_one_off_config_without_registering() -> None:
    manager = new_permission_manager()
    keys_before = manager.keys()

    level, rule = asyncio.run(
        manager.evaluate_tiered_policy_directly("bash", {"command": "ls"}, config=_DENY)
    )

    assert (level, rule) == (PermissionLevel.DENY, "tools.bash")
    assert manager.keys() == keys_before


def test_manager_config_takes_precedence_over_key() -> None:
    manager = new_permission_manager()
    manager.update_config(_ALLOW, "a")

    level, _rule = asyncio.run(
        manager.evaluate_tiered_policy_directly("bash", {"command": "ls"}, "missing", config=_DENY)
    )

    assert level is PermissionLevel.DENY


def test_manager_unregistered_key_raises() -> None:
    manager = new_permission_manager()
    manager.update_config(_ALLOW)

    with pytest.raises(KeyError):
        asyncio.run(manager.evaluate_tiered_policy_directly("bash", {"command": "ls"}, "missing"))


def test_manager_one_off_config_is_deep_copied() -> None:
    manager = new_permission_manager()
    config = {"tools": {"bash": "deny"}, "package_builtin_rules": False, "shell_allowlist": None}

    level, _rule = asyncio.run(
        manager.evaluate_tiered_policy_directly("bash", {"command": "ls"}, config=config)
    )
    config["tools"]["bash"] = "allow"

    assert level is PermissionLevel.DENY
    assert config["tools"]["bash"] == "allow"
