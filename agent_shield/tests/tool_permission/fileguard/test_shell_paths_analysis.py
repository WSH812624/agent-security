# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""M5: ShellPathAnalysis evidence model, cd state machine and limits.

The analyzer is pure (develop ``fileguard/shell_paths.py`` migration); like
develop's own suite, the POSIX-cwd cases run on POSIX hosts only. Scope
ownership stays host-side, so the shield-side tests also cover the
``matches`` / ``blocks_remember`` predicates and the
``bind_native_accesses`` channel round-trip.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from agent_shield.tool_permission.fileguard import shell_paths
from agent_shield.tool_permission.fileguard.native_context import (
    bind_native_accesses,
    native_accesses,
)
from agent_shield.tool_permission.fileguard.shell_paths import (
    ShellPathAccess,
    ShellPathAnalysis,
    analyze_posix_shell_paths,
)

posix_only = pytest.mark.skipif(os.name == "nt", reason="Native POSIX path semantics")


def _analyze(command: str, tmp_path: Path, shell_type: str = "bash"):
    return analyze_posix_shell_paths(command, str(tmp_path), shell_type, tmp_path)


def _access_set(analysis: ShellPathAnalysis) -> set[tuple[str, str]]:
    return {(entry.path.as_posix(), entry.action) for entry in analysis.accesses}


@posix_only
def test_complete_coverage_for_cd_and_reads(tmp_path) -> None:
    analysis = _analyze("cd ./sub && cat ./input.txt", tmp_path)
    assert analysis.coverage == "complete"
    accessed = _access_set(analysis)
    assert ((tmp_path / "sub").as_posix(), "read") in accessed
    assert ((tmp_path / "sub" / "input.txt").as_posix(), "read") in accessed


@posix_only
def test_kinds_split_directory_change_and_file_io(tmp_path) -> None:
    analysis = _analyze("cd ./sub && cat ./f", tmp_path)
    kinds = {entry.kind for entry in analysis.accesses}
    assert kinds == {"directory_change", "file_io"}


@posix_only
def test_dotdot_operand_resolves_against_the_current_cwd(tmp_path) -> None:
    (tmp_path / "outer").mkdir()
    analysis = _analyze("cd ./outer && cat ../outside.txt", tmp_path)
    assert analysis.coverage == "complete"
    accessed = _access_set(analysis)
    assert ((tmp_path / "outer").as_posix(), "read") in accessed
    assert ((tmp_path / "outside.txt").as_posix(), "read") in accessed


@posix_only
def test_failed_cd_branch_flags_following_statement_accesses(tmp_path) -> None:
    """A failed cd keeps the pre-cd branch alive across statements (flagged)."""
    analysis = _analyze("cd ./missing_dir; cat ./f.txt", tmp_path)
    assert analysis.coverage == "complete"
    flagged = [entry for entry in analysis.accesses if entry.requires_prior_directory_change_failure]
    assert any(
        entry.kind == "file_io" and entry.path.as_posix() == (tmp_path / "f.txt").as_posix()
        for entry in flagged
    )
    # The branch that actually entered missing_dir stays unflagged.
    assert any(
        entry.kind == "file_io"
        and entry.path.as_posix() == (tmp_path / "missing_dir" / "f.txt").as_posix()
        and not entry.requires_prior_directory_change_failure
        for entry in analysis.accesses
    )


@posix_only
def test_symlink_directory_is_unsupported(tmp_path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable")
    analysis = _analyze("cd ./link && cat ./f", tmp_path)
    assert analysis.coverage == "partial"


@posix_only
def test_mkdir_p_records_missing_parents_as_writes(tmp_path) -> None:
    analysis = _analyze("mkdir -p ./new1/new2", tmp_path)
    assert analysis.coverage == "complete"
    writes = _access_set(analysis)
    assert ((tmp_path / "new1").as_posix(), "write") in writes
    assert ((tmp_path / "new1" / "new2").as_posix(), "write") in writes


@posix_only
def test_unknown_command_is_partial_and_drops_following_branches(tmp_path) -> None:
    analysis = _analyze("make all && cat ./f.txt", tmp_path)
    assert analysis.coverage == "partial"
    assert ((tmp_path / "f.txt").as_posix(), "read") not in _access_set(analysis)


@posix_only
def test_cat_plain_variable_is_partial(tmp_path) -> None:
    analysis = _analyze("cat $TARGET", tmp_path)
    assert analysis.coverage == "partial"
    assert analysis.accesses == ()


@posix_only
def test_redirects_are_recorded(tmp_path) -> None:
    analysis = _analyze("echo ok > ./out.txt", tmp_path)
    assert analysis.coverage == "complete"
    assert ((tmp_path / "out.txt").as_posix(), "write") in _access_set(analysis)


@posix_only
def test_source_size_limit_is_unsupported(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(shell_paths, "_MAX_SOURCE_BYTES", 8)
    analysis = _analyze("cat ./a-very-long-name.txt", tmp_path)
    assert analysis.coverage == "unsupported"


@posix_only
def test_missing_parser_is_unsupported(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(shell_paths, "_get_tree_sitter_bash_parser", lambda: None)
    analysis = _analyze("cat ./f", tmp_path)
    assert analysis.coverage == "unsupported"


@posix_only
def test_access_limit_downgrades_to_partial(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(shell_paths, "_MAX_ACCESSES", 1)
    analysis = _analyze("cat ./a.txt ./b.txt", tmp_path)
    assert analysis.coverage == "partial"


def test_matches_requires_all_four_conditions(tmp_path) -> None:
    analysis = ShellPathAnalysis(
        command="cat ./f",
        workdir=str(tmp_path),
        shell_type="bash",
        cwd=tmp_path,
        coverage="complete",
    )
    assert analysis.matches({"command": "cat ./f", "workdir": str(tmp_path), "shell_type": "bash"}) is True
    assert analysis.matches({"command": "cat ./other", "workdir": str(tmp_path), "shell_type": "bash"}) is False
    assert analysis.matches({"command": "cat ./f", "workdir": "/other", "shell_type": "bash"}) is False
    assert analysis.matches({"command": "cat ./f", "workdir": str(tmp_path), "shell_type": "auto"}) is False
    assert analysis.matches({
        "command": "cat ./f", "workdir": str(tmp_path), "shell_type": "bash", "run_in_background": True,
    }) is False


def test_blocks_remember_conditions(tmp_path) -> None:
    file_posix = (tmp_path / "f").as_posix()
    dir_posix = (tmp_path / "d").as_posix()
    complete = ShellPathAnalysis(
        command="c", workdir=str(tmp_path), shell_type="bash", cwd=tmp_path,
        coverage="complete",
        accesses=(
            ShellPathAccess(tmp_path / "f", "read", "file_io", False),
        ),
    )
    traversal = ShellPathAnalysis(
        command="c", workdir=str(tmp_path), shell_type="bash", cwd=tmp_path,
        coverage="complete",
        accesses=(
            ShellPathAccess(tmp_path / "d", "read", "directory_change", False),
        ),
    )
    partial = ShellPathAnalysis(
        command="c", workdir=str(tmp_path), shell_type="bash", cwd=tmp_path,
        coverage="partial",
    )
    assert complete.blocks_remember({(file_posix, "read")}) is False
    assert traversal.blocks_remember({(dir_posix, "read")}) is True
    # Pure file_io evidence never blocks remembering on its own.
    assert complete.blocks_remember({(dir_posix, "read")}) is False
    assert partial.blocks_remember(set()) is True
    flagged = ShellPathAnalysis(
        command="c", workdir=str(tmp_path), shell_type="bash", cwd=tmp_path,
        coverage="complete",
        accesses=(
            ShellPathAccess(tmp_path / "f", "read", "file_io", True),
        ),
    )
    assert flagged.blocks_remember({(file_posix, "read")}) is True


def test_native_channel_round_trip(tmp_path) -> None:
    assert native_accesses() is None
    accesses = ((tmp_path / "f", "read"),)
    with bind_native_accesses(accesses):
        assert native_accesses() == accesses
    assert native_accesses() is None


def test_native_channel_feeds_file_guard_component(tmp_path) -> None:
    from agent_shield.tool_permission.fileguard.component import FileGuardComponent

    component = FileGuardComponent()
    component.configure({
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
            "paths": [{"path": str(tmp_path / "secret"), "read": "deny"}],
        },
    })
    accesses = ((tmp_path / "secret", "read"),)
    with bind_native_accesses(accesses):
        result = asyncio.run(component.evaluate("bash", {"command": "cat ./secret"}))
    assert result is not None
    assert result.permission.name == "DENY"
    assert any(hit.path == (tmp_path / "secret").as_posix() for hit in result.path_hits)
