# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

from __future__ import annotations

import asyncio

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.routing import CandidateKind, CommandDialect, RouteContext
from agent_shield.tool_permission.toolguard.tiered import TieredPolicyComponent

_BASH_ROUTE = RouteContext(
    kind=CandidateKind.ORIGINAL,
    command_dialect=CommandDialect.POSIX_SHELL,
    is_shell=True,
)


def test_rule_match_and_strictest_across_builtin_and_user() -> None:
    component = TieredPolicyComponent()
    component.configure(
        {
            "rules": [
                {"id": "builtin-ask", "layer": "builtin", "tools": ["bash"],
                 "match_type": "command", "pattern": "re:danger", "action": "ask"},
                {"id": "user-deny", "tools": ["bash"],
                 "match_type": "command", "pattern": "re:danger", "action": "deny"},
            ]
        }
    )

    result = asyncio.run(
        component.evaluate(
            "bash", {"command": "echo danger"},
            route=_BASH_ROUTE,
        )
    )

    assert result is not None
    assert result.permission is PermissionLevel.DENY
    assert result.matched_rule is not None
    # Matching object is identical, so the user's action replaces the
    # builtin action and the detector remains attributed to the builtin rule.
    assert "builtin:deny" in result.matched_rule
    assert "builtin-ask" in result.matched_rule
    assert "user-deny" not in result.matched_rule


@pytest.mark.parametrize(
    ("mode", "expected"),
    [("normal", PermissionLevel.ALLOW), ("strict", PermissionLevel.ASK)],
)
def test_medium_severity_without_action_uses_permission_mode(mode, expected) -> None:
    component = TieredPolicyComponent()
    component.configure(
        {
            "permission_mode": mode,
            "package_builtin_rules": False,
            "rules": [
                {"tools": ["bash"], "pattern": "re:review", "severity": "MEDIUM"},
            ],
        }
    )

    result = asyncio.run(
        component.evaluate("bash", {"command": "review"}, route=_BASH_ROUTE)
    )

    assert result is not None
    assert result.permission is expected


@pytest.mark.parametrize("action", ["ask", "deny", "allow"])
def test_command_wildcards_respect_the_effective_rule_action(action):
    component = TieredPolicyComponent()
    component.configure({
        "rules": [
            {"id": "example", "layer": "builtin", "tools": ["bash"],
             "pattern": "printf *", "action": "deny"},
            {"tools": ["bash"], "pattern": "printf *", "action": action},
        ],
        "approval_overrides": [
            {"tools": ["bash"], "pattern": "printf *", "action": "allow"},
        ],
        "defaults": {"*": "ask"},
    })
    command = "printf '(draft)'"
    result = asyncio.run(component.evaluate("bash", {"command": command}, route=_BASH_ROUTE))
    assert component.match_approval("bash", command) is None
    if action == "allow":
        assert result.permission is PermissionLevel.ASK
        assert "defaults" in result.matched_rule
    else:
        assert result.permission is PermissionLevel(action)
        assert "example" in result.matched_rule


def test_action_override_uses_tools_and_pattern_not_id() -> None:
    component = TieredPolicyComponent()
    component.configure(
        {
            "rules": [
                {"id": "builtin-id", "layer": "builtin", "tools": ["bash"],
                 "pattern": "re:danger", "action": "deny"},
                {"id": "different-id", "tools": ["bash"],
                 "pattern": "re:danger", "action": "allow"},
            ]
        }
    )

    result = asyncio.run(
        component.evaluate(
            "bash", {"command": "danger"},
            route=_BASH_ROUTE,
        )
    )

    assert result is not None
    assert result.permission is PermissionLevel.ALLOW
    assert result.matched_rule is not None
    assert "builtin-id" in result.matched_rule
    assert "different-id" not in result.matched_rule


@pytest.mark.parametrize("action", ["ask", "deny"])
def test_approval_override_precedes_rule_and_baseline(action) -> None:
    component = TieredPolicyComponent()
    component.configure(
        {
            "tools": {"bash": "ask"},
            "rules": [{"id": "policy", "tools": ["bash"], "pattern": "re:danger", "action": action}],
            "approval_overrides": [
                {"id": "approved", "tools": ["bash"], "pattern": "re:danger", "action": "allow"}
            ],
        }
    )

    result = asyncio.run(
        component.evaluate(
            "bash", {"command": "danger"},
            route=_BASH_ROUTE,
        )
    )

    assert result is not None
    assert result.permission is PermissionLevel.ALLOW
    assert result.matched_rule is not None
    assert "approval_overrides" in result.matched_rule


def test_approval_overrides_tool_deny_baseline() -> None:
    """tools.*.deny is a baseline only; approval wins (no early-exit special case)."""
    component = TieredPolicyComponent()
    component.configure(
        {
            "tools": {"bash": "deny"},
            "approval_overrides": [
                {"id": "approved", "tools": ["bash"], "pattern": "re:.*", "action": "allow"}
            ],
        }
    )

    result = asyncio.run(
        component.evaluate(
            "bash", {"command": "echo safe"},
            route=_BASH_ROUTE,
        )
    )

    assert result is not None
    assert result.permission is PermissionLevel.ALLOW
    assert result.matched_rule is not None
    assert "approval_overrides" in result.matched_rule


def test_default_undetermined_and_engine_registration() -> None:
    engine = PermissionEngine({"defaults": {"*": "undetermined"}, "shell_allowlist": None})

    result = asyncio.run(engine.check_permission("bash", {"command": "echo hello"}))

    assert result.permission is PermissionLevel.UNDETERMINED


def test_non_shell_tools_use_tiered_defaults() -> None:
    component = TieredPolicyComponent()
    component.configure({"defaults": {"*": "deny"}})
    route = RouteContext(kind=CandidateKind.ORIGINAL, is_shell=False)

    result = asyncio.run(component.evaluate("read_file", {"path": "x"}, route=route))

    assert result is not None
    assert result.permission is PermissionLevel.DENY
    assert result.matched_rule == "tiered_policy:defaults.*"


def test_update_config_replaces_prepared_policy() -> None:
    engine = PermissionEngine({"defaults": {"*": "allow"}})
    engine.update_config({"defaults": {"*": "deny"}})

    result = asyncio.run(engine.check_permission("bash", {"command": "echo hello"}))

    assert result.permission is PermissionLevel.DENY


def test_builtin_and_user_rules_for_different_patterns_take_strictest() -> None:
    component = TieredPolicyComponent()
    component.configure(
        {
            "rules": [
                {"id": "builtin-ask", "layer": "builtin", "tools": ["bash"],
                 "pattern": "re:danger", "action": "ask"},
                {"id": "user-allow", "tools": ["bash"],
                 "pattern": "re:echo", "action": "allow"},
            ]
        }
    )

    result = asyncio.run(
        component.evaluate("bash", {"command": "echo danger"}, route=_BASH_ROUTE)
    )

    assert result is not None
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule is not None
    assert "builtin-ask" in result.matched_rule
    assert "user-allow" not in result.matched_rule


@pytest.mark.parametrize("action", ["allow", "ask", "deny", "undetermined"])
def test_rule_actions_accept_all_permission_levels(action: str) -> None:
    component = TieredPolicyComponent()
    component.configure(
        {"rules": [{"id": "level", "tools": ["bash"], "pattern": "re:danger", "action": action}]}
    )

    result = asyncio.run(
        component.evaluate(
            "bash", {"command": "danger"},
            route=_BASH_ROUTE,
        )
    )

    assert result is not None
    assert result.permission is PermissionLevel(action)


# --- M1: severity → action table lock -------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "mode", "expected"),
    [
        ("LOW", "normal", PermissionLevel.ALLOW),
        ("LOW", "strict", PermissionLevel.ALLOW),
        ("MEDIUM", "normal", PermissionLevel.ALLOW),
        ("MEDIUM", "strict", PermissionLevel.ASK),
        ("HIGH", "normal", PermissionLevel.ASK),
        ("HIGH", "strict", PermissionLevel.ASK),
        ("CRITICAL", "normal", PermissionLevel.ASK),
        ("CRITICAL", "strict", PermissionLevel.DENY),
    ],
)
def test_severity_table_full_snapshot(severity, mode, expected) -> None:
    component = TieredPolicyComponent()
    component.configure({
        "permission_mode": mode,
        "package_builtin_rules": False,
        "rules": [{"id": "sev", "tools": ["bash"], "pattern": "re:danger", "severity": severity}],
    })

    result = asyncio.run(component.evaluate("bash", {"command": "danger"}, route=_BASH_ROUTE))

    assert result is not None
    assert result.permission is expected


def test_explicit_action_overrides_severity() -> None:
    component = TieredPolicyComponent()
    component.configure({
        "package_builtin_rules": False,
        "rules": [{
            "id": "both", "tools": ["bash"], "pattern": "re:danger",
            "severity": "CRITICAL", "action": "ask",
        }],
    })

    result = asyncio.run(component.evaluate("bash", {"command": "danger"}, route=_BASH_ROUTE))

    assert result is not None
    assert result.permission is PermissionLevel.ASK


@pytest.mark.parametrize("severity", ["UNKNOWN", "info", "blocker"])
def test_unknown_severity_maps_to_ask(severity) -> None:
    component = TieredPolicyComponent()
    component.configure({
        "package_builtin_rules": False,
        "rules": [{"id": "sev", "tools": ["bash"], "pattern": "re:danger", "severity": severity}],
    })

    result = asyncio.run(component.evaluate("bash", {"command": "danger"}, route=_BASH_ROUTE))

    assert result is not None
    assert result.permission is PermissionLevel.ASK


def test_rule_without_action_and_severity_does_not_participate() -> None:
    """M1 裁决口径：无 action 且无 severity 的规则不参与判定（develop 对齐）。"""
    component = TieredPolicyComponent()
    component.configure({
        "tools": {"bash": "allow"},
        "package_builtin_rules": False,
        "rules": [{"id": "silent", "tools": ["bash"], "pattern": "re:danger"}],
    })

    result = asyncio.run(component.evaluate("bash", {"command": "danger"}, route=_BASH_ROUTE))

    assert result is not None
    assert result.permission is PermissionLevel.ALLOW
    assert "silent" not in (result.matched_rule or "")


def test_rule_without_action_but_with_severity_still_participates() -> None:
    component = TieredPolicyComponent()
    component.configure({
        "tools": {"bash": "allow"},
        "package_builtin_rules": False,
        "rules": [{"id": "sev", "tools": ["bash"], "pattern": "re:danger", "severity": "HIGH"}],
    })

    result = asyncio.run(component.evaluate("bash", {"command": "danger"}, route=_BASH_ROUTE))

    assert result is not None
    assert result.permission is PermissionLevel.ASK


@pytest.mark.parametrize("mode", ["weird", "", None])
def test_invalid_permission_mode_falls_back_to_normal(mode) -> None:
    component = TieredPolicyComponent()
    config = {
        "package_builtin_rules": False,
        "rules": [{"id": "sev", "tools": ["bash"], "pattern": "re:danger", "severity": "MEDIUM"}],
    }
    if mode is not None:
        config["permission_mode"] = mode
    component.configure(config)

    result = asyncio.run(component.evaluate("bash", {"command": "danger"}, route=_BASH_ROUTE))

    assert result is not None
    assert result.permission is PermissionLevel.ALLOW


# --- d1: categories.shell injection ----------------------------------------------------


def test_injected_shell_category_expands_shorthand_and_routing() -> None:
    from agent_shield.tool_permission.routing import is_shell_tool

    config = {
        "categories": {"shell": ["bash", "custom_shell"]},
        "tools": {"custom_shell": "allow"},
        "package_builtin_rules": False,
        "rules": [{"id": "guard", "tools": ["shell"], "pattern": "re:danger", "action": "deny"}],
    }
    component = TieredPolicyComponent()
    component.configure(config)

    for tool in ("bash", "custom_shell"):
        result = asyncio.run(component.evaluate(tool, {"command": "danger"}, route=_BASH_ROUTE))
        assert result is not None, tool
        assert result.permission is PermissionLevel.DENY, tool
        assert "guard" in result.matched_rule, tool
    # Non-injected tools do not become shell tools.
    assert is_shell_tool("other_tool", config["categories"]["shell"]) is False
    assert is_shell_tool("custom_shell", config["categories"]["shell"]) is True
    assert is_shell_tool("bash") is True


def test_missing_category_falls_back_to_hardcoded_set() -> None:
    from agent_shield.tool_permission.routing import is_shell_tool

    component = TieredPolicyComponent()
    component.configure({
        "package_builtin_rules": False,
        "rules": [{"id": "guard", "tools": ["shell"], "pattern": "re:danger", "action": "deny"}],
    })

    result = asyncio.run(component.evaluate("bash", {"command": "danger"}, route=_BASH_ROUTE))

    assert result is not None
    assert result.permission is PermissionLevel.DENY
    # The injected-vs-default distinction on the routing seam.
    assert is_shell_tool("bash") is True
    assert is_shell_tool("totally_new_shell") is False


def test_injected_category_extends_package_builtin_rules() -> None:
    engine = PermissionEngine({
        "categories": {"shell": ["bash", "custom_shell"]},
        "tools": {"bash": "allow", "custom_shell": "allow"},
        "shell_allowlist": None,
    })

    result = asyncio.run(
        engine.check_permission("custom_shell", {"command": "shutdown now"})
    )

    assert result.permission is PermissionLevel.DENY
    assert "shell_system_shutdown_or_reboot" in (result.matched_rule or "")
