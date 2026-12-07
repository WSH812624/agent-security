# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""b1-b3 PermissionResult extensions: defaults, merge semantics, component fills."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from agent_shield.tool_permission import PermissionLevel as L
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.fileguard.file_guard import build_file_guard_checker
from agent_shield.tool_permission.models import PathHit, PermissionResult, ShellSummary
from agent_shield.tool_permission.netguard.component import NetGuardComponent


def test_new_fields_have_defaults_and_positional_construction_survives() -> None:
    result = PermissionResult(L.ALLOW, "rule", "reason")
    assert result.permission is L.ALLOW
    assert result.path_hits == []
    assert result.undetermined is False
    assert result.undetermined_reason is None
    assert result.manual_approval_required is False
    assert result.shell_summary is None


def test_merge_dedups_path_hits_on_path_action_level_rule() -> None:
    hit_a = PathHit(path="/x", action="read", level=L.ASK, rule="file_guard:glob", source="file_guard")
    hit_b = PathHit(path="/y", action="write", level=L.DENY, rule=None, source="file_guard")
    merged = PermissionEngine.merge_results([
        PermissionResult(permission=L.ASK, path_hits=[hit_a, hit_a]),
        PermissionResult(permission=L.DENY, path_hits=[hit_a, hit_b]),
    ])
    assert merged.permission is L.DENY
    assert merged.path_hits == [hit_a, hit_b]


def test_merge_undetermined_flags_or_and_first_reason_wins() -> None:
    merged = PermissionEngine.merge_results([
        PermissionResult(permission=L.ALLOW),
        PermissionResult(
            permission=L.UNDETERMINED,
            undetermined=True,
            undetermined_reason="dynamic_command",
            manual_approval_required=True,
        ),
        PermissionResult(
            permission=L.ALLOW,
            undetermined=True,
            undetermined_reason="second_reason",
        ),
    ])
    assert merged.permission is L.UNDETERMINED
    assert merged.undetermined is True
    assert merged.undetermined_reason == "dynamic_command"
    assert merged.manual_approval_required is True


def test_merge_shell_summary_takes_first_non_none() -> None:
    first = ShellSummary(dialect="posix_shell", subcommands=("ls",), flags=())
    second = ShellSummary(dialect="powershell", subcommands=("dir",), flags=())
    merged = PermissionEngine.merge_results([
        PermissionResult(permission=L.ALLOW, shell_summary=None),
        PermissionResult(permission=L.ALLOW, shell_summary=first),
        PermissionResult(permission=L.ALLOW, shell_summary=second),
    ])
    assert merged.shell_summary is first


def test_merge_rank_snapshot_with_undetermined() -> None:
    base = PermissionResult(permission=L.ALLOW)
    assert PermissionEngine.merge_results([
        base, PermissionResult(permission=L.UNDETERMINED),
    ]).permission is L.UNDETERMINED
    assert PermissionEngine.merge_results([
        PermissionResult(permission=L.UNDETERMINED),
        PermissionResult(permission=L.ASK),
    ]).permission is L.ASK
    assert PermissionEngine.merge_results([
        PermissionResult(permission=L.UNDETERMINED),
        PermissionResult(permission=L.DENY),
    ]).permission is L.DENY
    assert PermissionEngine.merge_results([
        PermissionResult(permission=L.UNDETERMINED),
    ]).permission is L.UNDETERMINED


def test_engine_attaches_shell_summary_for_shell_calls() -> None:
    engine = PermissionEngine({
        "package_builtin_rules": False,
        "tools": {"bash": "allow"},
        "shell_allowlist": None,
    })
    result = asyncio.run(engine.check_permission(
        "bash", {"command": "echo ok > f.txt && cat g.txt"},
    ))
    summary = result.shell_summary
    assert summary is not None
    assert summary.dialect == "posix_shell"
    assert "echo ok > f.txt" in summary.subcommands
    assert "has_output_redirection" in summary.flags
    assert "has_pipeline" not in summary.flags


def test_engine_leaves_shell_summary_none_for_non_shell_calls() -> None:
    engine = PermissionEngine({"package_builtin_rules": False, "tools": {"read_file": "allow"}})
    result = asyncio.run(engine.check_permission("read_file", {"path": "x"}))
    assert result.shell_summary is None


def test_file_guard_fills_path_hits_for_ask_and_deny_accesses() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        root = Path(workspace).resolve()
        checker = build_file_guard_checker(
            {
                "file_guard": {
                    "enabled": True,
                    "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
                    "paths": [
                        {"path": (root / "secret").as_posix(), "read": "deny"},
                        {"path": (root / "notes").as_posix(),
                         "read": "ask", "write": "ask", "exec": "ask"},
                    ],
                },
            },
            workspace_root=root,
        )
        assert checker is not None
        result = checker.evaluate_accesses([
            (root / "secret", "read"),
            (root / "notes", "read"),
            (root / "allowed.txt", "read"),
        ])
        assert result is not None
        assert result.permission is L.DENY
        assert len(result.path_hits) == 3
        by_path = {hit.path: hit for hit in result.path_hits}
        assert by_path[(root / "secret").as_posix()].level is L.DENY
        assert by_path[(root / "notes").as_posix()].level is L.ASK
        assert by_path[(root / "allowed.txt").as_posix()].level is L.ALLOW
        assert all(hit.source == "file_guard" for hit in result.path_hits)


def test_file_guard_legacy_projection_uses_external_source() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        outside = Path(workspace).parent / "outside.txt"
        checker = build_file_guard_checker(
            {
                "file_guard": {"enabled": True},
                "external_directory": {"*": "deny"},
            },
            workspace_root=Path(workspace),
        )
        assert checker is not None
        assert checker.mode == "legacy"
        result = checker.evaluate_accesses([(outside, "read")])
        assert result is not None
        assert result.permission is L.DENY
        assert result.path_hits
        assert all(hit.source == "external" for hit in result.path_hits)


def test_net_guard_fills_path_hits_for_urls() -> None:
    component = NetGuardComponent()
    component.configure({"net_guard": {"enabled": True}})
    result = component.evaluate_url_policy("fetch_webpage", {"url": "https://example.com/page"})
    assert result is not None
    assert len(result.path_hits) == 1
    hit = result.path_hits[0]
    assert hit.path == "https://example.com/page"
    assert hit.action == "fetch"
    assert hit.source == "net_guard"
    assert hit.level is not None


def test_net_guard_path_hits_redact_secret_queries() -> None:
    component = NetGuardComponent()
    component.configure({"net_guard": {"enabled": True}})
    result = component.evaluate_url_policy(
        "fetch_webpage", {"url": "https://example.com/data?token=SENSITIVE_VALUE"},
    )
    assert result is not None
    assert result.path_hits
    assert "SENSITIVE_VALUE" not in str(result.path_hits)
