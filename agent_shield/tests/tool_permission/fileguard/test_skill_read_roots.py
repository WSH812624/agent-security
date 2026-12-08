# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Regression reproduction: skill read roots must lift only the defaults question.

Mirrors jiuwenswarm's develop behavior (PR !12917): reads under the agent's own
skill folders skip the ``file_guard.defaults`` ask, while explicit path/glob
rules and denies keep their answers, and ``..``/symlink escapes stay judged.
The workspace is a subdirectory; the skill folders sit outside it, like the
host layout (workspace ``work/``, skills ``agent/skills/``).
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.engine import PermissionEngine


def _run(awaitable):
    return asyncio.run(awaitable)


def _engine(workspace: str, skills_root: str | None) -> PermissionEngine:
    # Develop parity (jiuwenswarm PR !12917): the tool baseline and defaults
    # allow; the ASK for these reads comes only from file_guard.defaults, so
    # lifting the defaults question lets the call fall through to allow.
    config = {
        "defaults": {"*": "allow"},
        "tools": {"bash": "allow", "write_file": "allow"},
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "ask", "write": "ask", "exec": "ask"},
            "workspace": {"read": "allow", "write": "allow", "exec": "ask"},
            "paths": [
                {"path": "**/.env*", "match": "glob", "read": "ask", "write": "ask", "exec": "ask"},
            ],
        },
        "runtime": {"workspace_root": workspace},
        "package_builtin_rules": False,
    }
    if skills_root is not None:
        config["runtime"]["skill_read_roots"] = [skills_root]
    return PermissionEngine(config)


def test_skill_read_under_listed_root_is_allowed() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "work"
        work.mkdir()
        skills = Path(tmp) / "agent" / "skills"
        guide = skills / "builtin" / "references" / "guide.md"
        guide.parent.mkdir(parents=True)
        guide.write_text("x\n", encoding="utf-8")

        before = _run(_engine(str(work), None).check_permission(
            "read_file", {"file_path": str(guide)},
        ))
        assert before.permission is PermissionLevel.ASK

        after = _run(_engine(str(work), str(skills)).check_permission(
            "read_file", {"file_path": str(guide)},
        ))
        assert after.permission is PermissionLevel.ALLOW

        shell = _run(_engine(str(work), str(skills)).check_permission(
            "bash", {"command": f"cat {guide}", "shell_type": "bash"},
        ))
        assert shell.permission is PermissionLevel.ALLOW


def test_explicit_rule_write_and_escape_still_hold() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "work"
        work.mkdir()
        skills = Path(tmp) / "agent" / "skills"
        secret = skills / "builtin" / ".env.local"
        secret.parent.mkdir(parents=True)
        secret.write_text("x\n", encoding="utf-8")

        engine = _engine(str(work), str(skills))
        glob_asked = _run(engine.check_permission("read_file", {"file_path": str(secret)}))
        assert glob_asked.permission is PermissionLevel.ASK

        write = _run(engine.check_permission(
            "write_file", {"file_path": str(skills / "builtin" / "new.md")},
        ))
        assert write.permission is PermissionLevel.ASK

        # ``..`` leaves the listed root: the read must keep the defaults ask.
        escaped = _run(engine.check_permission(
            "read_file", {"file_path": f"{skills}/../config/config.yaml"},
        ))
        assert escaped.permission is PermissionLevel.ASK


def test_unlisted_sibling_keeps_asking() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "work"
        work.mkdir()
        skills = Path(tmp) / "agent" / "skills"
        other = Path(tmp) / "agent" / "other"
        target = other / "note.md"
        target.parent.mkdir(parents=True)
        target.write_text("x\n", encoding="utf-8")

        engine = _engine(str(work), str(skills))
        asked = _run(engine.check_permission("read_file", {"file_path": str(target)}))
        assert asked.permission is PermissionLevel.ASK
