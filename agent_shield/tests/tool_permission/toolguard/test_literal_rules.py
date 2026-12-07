# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""M3 literal-command fast path plus the M2/override ordering it locks.

The fast path only activates when the host wrote ``skill_authorization``;
on Windows hosts the POSIX evidence is simulated by patching ``os.name``
(the tree-sitter bash grammar itself is a hard dependency).
"""

from __future__ import annotations

import asyncio
import os

import pytest

from agent_shield.tool_permission import PermissionLevel as L
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.fileguard.unix_bash_literal import (
    LiteralCommand,
    literal_shell_enabled,
    match_literal_pattern,
    parse_literal_shell,
    pattern_binds_command,
)


@pytest.fixture
def posix_host(monkeypatch):
    if os.name == "nt":
        from agent_shield.tool_permission.fileguard import unix_bash_literal

        monkeypatch.setattr(unix_bash_literal, "_ON_NT", False)


def _policy(**extra):
    return {
        "skill_authorization": {"enabled": True},
        "tools": {"bash": "ask"},
        "package_builtin_rules": False,
        "shell_allowlist": None,
        "rules": [
            {"id": "cd", "tools": ["bash"], "pattern": "cd *", "action": "allow"},
            {"id": "python", "tools": ["bash"], "pattern": "python3 *", "action": "allow"},
        ],
        **extra,
    }


def _run(config, command, **args):
    return asyncio.run(
        PermissionEngine(config).check_permission("bash", {"command": command, **args})
    )


def _run_tool(config, tool, command, **args):
    return asyncio.run(
        PermissionEngine(config).check_permission(tool, {"command": command, **args})
    )


# --- literal_shell_enabled gates ------------------------------------------------------


@pytest.mark.parametrize(
    ("config", "tool", "args", "expected"),
    [
        ({}, "bash", {}, False),
        ({"skill_authorization": {"enabled": False}}, "bash", {}, False),
        ({"skill_authorization": {"enabled": True}}, "bash", {"shell_type": "cmd"}, False),
        ({"skill_authorization": {"enabled": True}}, "bash", {"shell_type": "powershell"}, False),
        ({"skill_authorization": {"enabled": True}}, "powershell", {}, False),
        ({"skill_authorization": {"enabled": True}}, "core.powershell", {}, False),
        ({"skill_authorization": {"enabled": True}}, "bash", {"shell_type": "auto"}, True),
        ({"skill_authorization": {"enabled": True}}, "bash", {"shell_type": "bash"}, True),
        ({"skill_authorization": {"enabled": True}}, "bash", {"shell_type": "sh"}, True),
        ({"skill_authorization": {"enabled": True}}, "bash", {}, True),
    ],
)
def test_literal_shell_enabled_three_gates(config, tool, args, expected):
    assert literal_shell_enabled(config, tool, args) is expected


# --- parse_literal_shell fail-closed forms -------------------------------------------


@pytest.mark.usefixtures("posix_host")
@pytest.mark.parametrize("command", [
    "cd ./ && cd ../ && python3 probe.py",
    "env python3 probe.py",
    "eval python3 probe.py",
    "python3 -c 'print(1)'",
    "python3 - <<'EOF'\nprint(1)\nEOF",
    "cd - && python3 probe.py",
    "cd directory_from_cdpath && python3 probe.py",
    'cd "${DEST}" && python3 probe.py',
    "cd ./ && python3 probe.py <<'EOF'\n{}\nEOF\ntouch marker",
    "python3 probe.py | cat",
    "python3 probe.py > marker",
])
def test_parse_literal_shell_rejects_unsupported_forms(command):
    assert parse_literal_shell(command) is None


@pytest.mark.usefixtures("posix_host")
def test_parse_literal_shell_accepts_script_and_heredoc_with_args():
    plan = parse_literal_shell("cd ./sub && python3 probe.py --mode=test")
    assert plan is not None
    assert plan.heredoc is False
    assert [call.argv[0] for call in plan.commands] == ["cd", "python3"]

    heredoc = parse_literal_shell(
        "cd ./sub && python3 payload.py --stdin <<'EOF'\n{\"a\":1}\nEOF"
    )
    assert heredoc is not None
    assert heredoc.heredoc is True
    assert [call.argv[0] for call in heredoc.commands] == ["cd", "python3"]


@pytest.mark.skipif(os.name != "nt", reason="Only nt hosts disable literal evidence")
def test_windows_never_provides_literal_evidence():
    assert parse_literal_shell("python3 probe.py") is None


# --- match_literal_pattern / pattern_binds_command -----------------------------------


def test_match_literal_pattern_optional_arguments_and_anchoring():
    assert match_literal_pattern("python3", "python3 *") is True
    assert match_literal_pattern("python3 probe.py", "python3 *") is True
    assert match_literal_pattern("python3 probe.py --x", "python3 *") is True
    assert match_literal_pattern("python3 probe.py --x", "python3 probe.*") is True
    assert match_literal_pattern("python3 probe", "python3 probe.py") is False
    assert match_literal_pattern("echo ok && rm x", "echo ok") is False
    assert match_literal_pattern("python3x probe", "python3 *") is False


def test_pattern_binds_command_head_word_binding():
    call = LiteralCommand("python3 probe.py", ("python3", "probe.py"))
    assert pattern_binds_command("python3 *", call) is True
    assert pattern_binds_command("python3", call) is True
    assert pattern_binds_command("python3.12 *", call) is False
    assert pattern_binds_command("* python3", call) is False
    assert pattern_binds_command("python? *", call) is False


def test_pattern_binds_command_regex_must_anchor_argv0():
    call = LiteralCommand("python3 probe.py", ("python3", "probe.py"))
    assert pattern_binds_command(r"re:^python3\s", call) is True
    assert pattern_binds_command(r"re:^python3\s+.*$", call) is True
    assert pattern_binds_command(r"re:python3", call) is False
    assert pattern_binds_command(r"re:^python3$", call) is False


# --- tiered fast path ----------------------------------------------------------------


@pytest.mark.usefixtures("posix_host")
def test_fast_path_allows_verified_literal_chain_and_heredoc():
    result = _run(_policy(), "cd ./sub && python3 probe.py --mode=test")
    assert result.permission is L.ALLOW
    assert "rules[cd]" in result.matched_rule
    assert "rules[python]" in result.matched_rule

    heredoc = _run(
        _policy(),
        "cd ./sub && python3 payload.py --stdin <<'EOF'\n{\"a\":1}\nEOF",
    )
    assert heredoc.permission is L.ALLOW
    assert "rules[cd]" in heredoc.matched_rule
    assert "rules[python]" in heredoc.matched_rule


@pytest.mark.usefixtures("posix_host")
def test_fast_path_requires_both_bound_command_rules():
    command = "cd ./sub && python3 probe.py <<'EOF'\n{}\nEOF"
    for removed in ("cd", "python"):
        policy = _policy()
        policy["rules"] = [rule for rule in policy["rules"] if rule["id"] != removed]
        assert _run(policy, command).permission is not L.ALLOW
    for denied in ("cd", "python"):
        policy = _policy()
        next(rule for rule in policy["rules"] if rule["id"] == denied)["action"] = "deny"
        assert _run(policy, command).permission is L.DENY


@pytest.mark.usefixtures("posix_host")
def test_baseline_deny_beats_override_in_fast_path():
    policy = _policy(
        tools={"bash": "deny"},
        rules=[{"id": "python", "tools": ["bash"], "pattern": "python3 *", "action": "allow"}],
        approval_overrides=[
            {"id": "remembered", "tools": ["bash"], "pattern": "python3 *", "action": "allow"},
        ],
    )
    result = _run(policy, "python3 probe.py")
    assert result.permission is L.DENY


@pytest.mark.usefixtures("posix_host")
def test_override_relaxes_ask_but_never_deny_in_fast_path():
    asked = _policy(
        rules=[{"id": "python", "tools": ["bash"], "pattern": "python3 *", "action": "ask"}],
        approval_overrides=[
            {"id": "remembered", "tools": ["bash"], "pattern": "python3 *", "action": "allow"},
        ],
    )
    result = _run(asked, "python3 probe.py")
    assert result.permission is L.ALLOW
    assert "approval_overrides" in result.matched_rule

    denied = _policy(
        rules=[{"id": "python", "tools": ["bash"], "pattern": "python3 *", "action": "deny"}],
        approval_overrides=[
            {"id": "remembered", "tools": ["bash"], "pattern": "python3 *", "action": "allow"},
        ],
    )
    assert _run(denied, "python3 probe.py").permission is L.DENY


@pytest.mark.usefixtures("posix_host")
def test_full_command_deny_decides_and_hides_heredoc_body():
    policy = _policy()
    policy["rules"].append(
        {"id": "body", "tools": ["bash"], "pattern": "re:blocked_body", "action": "deny"}
    )
    command = "python3 probe.py <<'EOF'\nblocked_body\nEOF"
    result = _run(policy, command)
    assert result.permission is L.DENY
    assert ":full_command:" in result.matched_rule
    assert "rules[body]" in result.matched_rule
    assert "blocked_body" not in result.matched_rule


@pytest.mark.usefixtures("posix_host")
def test_ask_rule_blocks_the_fast_path_and_falls_back():
    policy = _policy()
    policy["rules"].append(
        {"id": "guard", "tools": ["bash"], "pattern": "re:^python3 .*", "action": "ask"}
    )
    result = _run(policy, "python3 probe.py")
    # Without explicit allow evidence the regular pipeline answers: ASK.
    assert result.permission is L.ASK


@pytest.mark.usefixtures("posix_host")
def test_baseline_allow_is_not_evidence_for_a_chain():
    from agent_shield.tool_permission.toolguard.tiered import TieredPolicyComponent

    component = TieredPolicyComponent()
    component.configure(_policy(tools={"bash": "allow"}, rules=[]))
    assert component.match_literal_policy("bash", {"command": "cd ./sub && python3 probe.py"}) is None
    # Engine level keeps the regular-pipeline verdict (baseline allow), with no
    # fast-path label attached.
    result = _run(_policy(tools={"bash": "allow"}, rules=[]), "cd ./sub && python3 probe.py")
    assert "shell_subcommands" not in (result.matched_rule or "")


@pytest.mark.usefixtures("posix_host")
def test_non_posix_shell_type_keeps_regular_pipeline():
    policy = _policy()
    result = _run(policy, "cd ./sub && python3 probe.py", shell_type="powershell")
    assert result.permission is L.ASK
    assert "rules[python]" not in result.matched_rule


@pytest.mark.usefixtures("posix_host")
def test_unverified_literal_command_falls_back_to_shell_guard():
    # A pipeline is never literal evidence; the M2 sink口径 still applies.
    policy = _policy()
    result = _run(policy, "echo hi | python3 -c 'print(1)'")
    assert result.permission is L.ASK
    assert "interpreter_sink" in result.matched_rule


# --- engine merge: the fast path never bypasses the component pipeline ---------------


@pytest.mark.usefixtures("posix_host")
def test_file_guard_sensitive_deny_beats_literal_allow(tmp_path):
    # Literal evidence says ALLOW, but the file_guard floor merges strictest.
    policy = _policy(
        builtin={"sensitive_paths": [
            {"id": "probe", "path": "**/secret_probe.py", "match": "glob", "action": "deny"},
        ]},
        file_guard={
            "enabled": True,
            "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
        },
        runtime={"workspace_root": str(tmp_path)},
    )
    # Caller section merges without the switch; package floors stay out.
    policy.pop("package_builtin_rules")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "secret_probe.py").write_text("print(1)")

    result = _run(policy, "python3 scripts/secret_probe.py")
    assert result.permission is L.DENY
    assert "file_guard" in (result.matched_rule or "")

    # Same file_guard without the floor: the literal ALLOW survives.
    open_policy = _policy(
        file_guard={
            "enabled": True,
            "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
        },
        runtime={"workspace_root": str(tmp_path)},
    )
    open_policy.pop("package_builtin_rules")
    assert _run(open_policy, "python3 scripts/secret_probe.py").permission is L.ALLOW


@pytest.mark.usefixtures("posix_host")
def test_net_guard_deny_still_suppresses_literal_allow():
    # d1 injection makes the fetch tool shell-capable; the literal fast path
    # says ALLOW, but net_guard's URL deny still merges strictest.
    policy = _policy(
        tools={"bash": "ask", "web_fetch_webpage": "allow"},
        rules=[{
            "id": "python",
            "tools": ["bash", "web_fetch_webpage"],
            "pattern": "python3 *",
            "action": "allow",
        }],
        categories={"shell": ["bash", "web_fetch_webpage"]},
        net_guard={"enabled": True, "urls": {"blocked.example": "deny"}},
    )
    result = _run_tool(
        policy, "web_fetch_webpage", "python3 probe.py", url="http://blocked.example/x",
    )
    assert result.permission is L.DENY
    assert "net_guard" in (result.matched_rule or "")

    # Without the URL deny the same call is a literal ALLOW.
    open_policy = _policy(
        tools={"bash": "ask", "web_fetch_webpage": "allow"},
        rules=[{
            "id": "python",
            "tools": ["bash", "web_fetch_webpage"],
            "pattern": "python3 *",
            "action": "allow",
        }],
        categories={"shell": ["bash", "web_fetch_webpage"]},
        net_guard={"enabled": True, "urls": {"other.example": "deny"}},
    )
    assert _run_tool(
        open_policy, "web_fetch_webpage", "python3 probe.py", url="http://blocked.example/x",
    ).permission is L.ALLOW
