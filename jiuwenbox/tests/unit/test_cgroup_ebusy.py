# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Unit tests for cgroup v2 subtree_control EBUSY tolerance (#173)."""

from __future__ import annotations

import errno
from pathlib import Path

import pytest

from jiuwenbox.supervisor import cgroup


def test_ensure_jiuwenbox_root_v2_tolerates_ebusy_on_subtree_control(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cgroup, "_CGROUP_ROOT", tmp_path)
    jiuwenbox_subtree = tmp_path / cgroup._JIUWENBOX_ROOT_NAME / "cgroup.subtree_control"
    calls: list[Path] = []

    def fake_write(path: Path, content: str) -> None:
        del content
        calls.append(path)
        if path == jiuwenbox_subtree:
            raise OSError(errno.EBUSY, "Device or resource busy")

    monkeypatch.setattr(cgroup, "_write_file", fake_write)

    root = cgroup._ensure_jiuwenbox_root_v2()

    assert root == tmp_path / cgroup._JIUWENBOX_ROOT_NAME
    assert root.is_dir()
    assert calls == [tmp_path / "cgroup.subtree_control", jiuwenbox_subtree]


@pytest.mark.parametrize(
    "exc",
    [
        OSError(errno.EACCES, "Permission denied"),
        OSError(errno.ENOENT, "No such file or directory"),
        OSError("missing errno"),
    ],
)
def test_ensure_jiuwenbox_root_v2_raises_on_non_ebusy_subtree_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: OSError
) -> None:
    monkeypatch.setattr(cgroup, "_CGROUP_ROOT", tmp_path)
    jiuwenbox_subtree = tmp_path / cgroup._JIUWENBOX_ROOT_NAME / "cgroup.subtree_control"

    def fake_write(path: Path, content: str) -> None:
        del content
        if path == jiuwenbox_subtree:
            raise exc

    monkeypatch.setattr(cgroup, "_write_file", fake_write)

    with pytest.raises(cgroup.CgroupSetupError, match="failed to enable controllers"):
        cgroup._ensure_jiuwenbox_root_v2()
