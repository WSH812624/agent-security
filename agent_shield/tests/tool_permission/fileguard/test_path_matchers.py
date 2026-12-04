# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""M4: PathMatcher.match_path parent-directory walk + fileguard glob wiring."""

from __future__ import annotations

import tempfile
from pathlib import Path

from agent_shield.tool_permission.fileguard.file_guard import build_file_guard_checker
from agent_shield.tool_permission.fileguard.path_matchers import (
    build_command_allow_pattern,
    contains_path,
    match_path,
    match_wildcard,
)


def test_match_wildcard_basics() -> None:
    assert match_wildcard("ls -la", "ls *") is True
    assert match_wildcard("ls", "ls *") is True
    assert match_wildcard("git status; rm x", "git status *") is False
    assert match_wildcard("git a | sh", "git *") is False
    assert match_wildcard("", "ls *") is False
    assert match_wildcard("ls", "") is False


def test_match_wildcard_internal_star_with_trailing_args() -> None:
    # An internal ``*`` must stay a wildcard even when the tail becomes the
    # optional-argument group; a leftover raw ``*`` would be a regex quantifier
    # on the preceding character (tiered compiler ordering parity).
    assert match_wildcard("dir/a.log x", "dir/*.log *") is True
    assert match_wildcard("dir/a x", "dir/* *") is True
    assert match_wildcard("python a.py -c x", "python * -c *") is True
    # The quantifier bug must not turn a directory-scoped allow into a
    # directory-free match either.
    assert match_wildcard("dir.log", "dir/*.log *") is False
    assert match_wildcard("python a.py -c x; rm y", "python * -c *") is False


def test_match_path_hits_the_full_path() -> None:
    assert match_path("/workspace/data/*", "/workspace/data/file.txt") is True
    assert match_path("/workspace/data", "/workspace/data") is True
    assert match_path("/other/*", "/workspace/data/file.txt") is False


def test_match_path_walks_parent_directories() -> None:
    assert match_path("/workspace/*", "/workspace/data/deep/file.txt") is True
    assert match_path("/workspace/data", "/workspace/data/deep/file.txt") is True
    assert match_path("/workspace", "/workspace/data/deep/file.txt") is True
    assert match_path("/outside/*", "/workspace/data/deep/file.txt") is False


def test_match_path_normalizes_windows_separators() -> None:
    assert match_path("C:\\workspace\\*", "C:/workspace/data/file.txt") is True
    assert match_path("C:/workspace/*", "C:\\workspace\\data\\file.txt") is True


def test_match_path_empty_inputs() -> None:
    assert match_path("", "/x") is False
    assert match_path("/x", "") is False


def test_build_command_allow_pattern() -> None:
    assert build_command_allow_pattern("start chrome") == "start chrome *"
    assert build_command_allow_pattern("npm install") == "npm install *"
    assert build_command_allow_pattern("ls") == "ls *"
    # The produced pattern matches the bare command via trailing-optional.
    assert match_wildcard("npm", build_command_allow_pattern("npm")) is True


def test_contains_path_keeps_previous_contract() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        assert contains_path(tmp, str(Path(tmp) / "child")) is True
        parent = Path(tmp).parent
        assert contains_path(str(Path(tmp) / "child"), str(parent)) is False


def test_fileguard_glob_rule_hits_files_below_matched_directory() -> None:
    """A ``dir/*`` glob rule reaches deep files via the parent-directory walk."""
    with tempfile.TemporaryDirectory() as workspace:
        root = Path(workspace).resolve()
        checker = build_file_guard_checker(
            {
                "file_guard": {
                    "enabled": True,
                    "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
                    "paths": [{
                        "path": (root / "keys").as_posix() + "/*",
                        "match": "glob",
                        "read": "ask",
                        "write": "ask",
                        "exec": "ask",
                    }],
                },
            },
            workspace_root=root,
        )
        assert checker is not None
        deep = root / "keys" / "nested" / "server.pem"
        asked = checker.evaluate_accesses([(deep, "read")])
        assert asked is not None
        assert asked.permission.name == "ASK"
        assert "glob" in (asked.matched_rule or "")


def test_fileguard_prefix_rule_behaviour_is_unchanged() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        root = Path(workspace).resolve()
        checker = build_file_guard_checker(
            {
                "file_guard": {
                    "enabled": True,
                    "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
                    "paths": [{
                        "path": (root / "keys").as_posix(),
                        "read": "deny",
                        "write": "deny",
                        "exec": "deny",
                    }],
                },
            },
            workspace_root=root,
        )
        assert checker is not None
        denied = checker.evaluate_accesses([(root / "keys" / "nested" / "k.pem", "read")])
        assert denied is not None
        assert denied.permission.name == "DENY"
        assert "prefix" in (denied.matched_rule or "")
        allowed = checker.evaluate_accesses([(root / "other.txt", "read")])
        assert allowed is None
