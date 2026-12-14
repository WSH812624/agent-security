# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Merge builtin sensitive-path floors into ``file_guard.paths``.

The path list used to be read from a package YAML file. It is now embedded
Python data (d2). Composition lives in :func:`FileGuardComponent.configure`:
a caller-supplied ``config["builtin"]["sensitive_paths"]`` list that carries
usable entries **replaces** the package floors (dual-branch design — hosts
that pass their own builtin data must not be silently pinned by this
package's embedded copy); an empty or unusable list falls back to the
package floors when the host explicitly turns ``package_builtin_rules`` on.
Builtin ``action`` is copied onto read/write/exec; an overlay cannot widen a
builtin path to allow.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_HOME_PREFIX = "~/"
_VALID_ACTIONS = frozenset({"ask", "deny", "allow"})
_AXIS_RANK = {"deny": 0, "ask": 1, "allow": 2}

# Package default path floors (d2): the develop builtin_rules.yaml
# ``sensitive_paths`` list embedded as Python data. FileGuardComponent merges
# it into ``file_guard.paths`` when the host explicitly enables
# ``package_builtin_rules`` and no usable upstream section was supplied; a
# caller-supplied ``builtin.sensitive_paths`` section that carries usable
# entries **replaces** these floors wholesale. Builtin actions can never be
# widened to allow by an overlay.
_PACKAGE_SENSITIVE_PATHS: tuple[dict[str, Any], ...] = (
    {"id": "home_ssh", "path": "~/.ssh/**", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_ssh", "path": "**/.ssh/**", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_env", "path": "**/.env", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_env_ext", "path": "**/.env.*", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_id_rsa", "path": "**/id_rsa", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_id_rsa_ext", "path": "**/id_rsa.*", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_id_ed25519", "path": "**/id_ed25519", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_id_ed25519_ext", "path": "**/id_ed25519.*", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_pem", "path": "**/*.pem", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_pfx", "path": "**/*.pfx", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "any_key", "path": "**/*.key", "match": "glob", "severity": "CRITICAL", "action": "deny"},
    {"id": "home_aws", "path": "~/.aws/**", "match": "glob", "severity": "HIGH", "action": "ask"},
    {"id": "home_gnupg", "path": "~/.gnupg/**", "match": "glob", "severity": "HIGH", "action": "ask"},
    {"id": "home_kube", "path": "~/.kube/**", "match": "glob", "severity": "HIGH", "action": "ask"},
    {"id": "home_docker_config", "path": "~/.docker/config.json", "match": "glob", "severity": "HIGH", "action": "ask"},
    {"id": "home_netrc", "path": "~/.netrc", "match": "glob", "severity": "HIGH", "action": "ask"},
    {"id": "home_npmrc", "path": "~/.npmrc", "match": "glob", "severity": "HIGH", "action": "ask"},
    {"id": "home_gcloud", "path": "~/.config/gcloud/**", "match": "glob", "severity": "HIGH", "action": "ask"},
)


def package_sensitive_paths() -> list[dict[str, Any]]:
    """Fresh copies of the embedded package floors; internal configure input.

    Not part of any public surface: hosts must not import or call this (Q1) —
    FileGuardComponent merges the floors itself.
    """
    return [dict(item) for item in _PACKAGE_SENSITIVE_PATHS]


def _expand_home_path(raw: str) -> str:
    text = str(raw or "").strip()
    if text.startswith(_HOME_PREFIX) or text == "~":
        home = Path.home().as_posix().rstrip("/")
        rest = text[1:].lstrip("/")
        return f"{home}/{rest}" if rest else home
    return text


def _builtin_action(item: Mapping[str, Any]) -> str | None:
    action = item.get("action")
    if not (isinstance(action, str) and action.strip()):
        logger.warning(
            "[PermissionEngine] permission.sensitive_paths.missing_action id=%r",
            item.get("id"),
        )
        return None
    action = action.strip().lower()
    if action not in _VALID_ACTIONS:
        logger.warning(
            "[PermissionEngine] permission.sensitive_paths.invalid_action id=%r action=%r",
            item.get("id"),
            action,
        )
        return None
    if action == "allow":
        logger.warning(
            "[PermissionEngine] permission.sensitive_paths.skip id=%r reason=allow_not_allowed",
            item.get("id"),
        )
        return None
    return action


def normalize_builtin_sensitive_paths(raw: object) -> list[dict[str, Any]]:
    """Turn ``builtin.sensitive_paths`` into file_guard path entries."""

    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        raw_path = item.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            continue
        action = _builtin_action(item)
        if action is None:
            continue
        entry = dict(item)
        entry["path"] = _expand_home_path(raw_path)
        entry["match"] = str(item.get("match") or "glob")
        entry["read"] = action
        entry["write"] = action
        entry["exec"] = action
        entry["layer"] = "builtin"
        out.append(entry)
    return out


def _stricter_axis(left: str, right: str) -> str:
    left_rank = _AXIS_RANK.get(str(left).strip().lower(), 1)
    right_rank = _AXIS_RANK.get(str(right).strip().lower(), 1)
    rank = min(left_rank, right_rank)
    if rank == 0:
        return "deny"
    if rank == 1:
        return "ask"
    return "allow"


def _merge_paths(
    overlay_paths: list[dict[str, Any]],
    packaged: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_key: dict[str, dict[str, Any]] = {}
    for item in packaged:
        key = str(item.get("path") or "").replace("\\", "/")
        if key:
            by_key[key] = dict(item)
    merged: list[dict[str, Any]] = []
    used: set[str] = set()
    for item in overlay_paths:
        path = str(item.get("path") or "").replace("\\", "/")
        if path in by_key:
            floor = by_key[path]
            used.add(path)
            combined = dict(item)
            if floor.get("ignore_case") is True:
                combined["ignore_case"] = True
            for axis in ("read", "write", "exec"):
                overlay_val = str(item.get(axis) or "").strip().lower()
                floor_val = str(floor.get(axis) or "ask").strip().lower()
                if overlay_val == "allow" and floor_val != "allow":
                    combined[axis] = floor_val
                elif overlay_val:
                    combined[axis] = _stricter_axis(overlay_val, floor_val)
                else:
                    combined[axis] = floor_val
            combined["layer"] = "builtin"
            merged.append(combined)
        else:
            merged.append(dict(item))
    for key, item in by_key.items():
        if key not in used:
            merged.append(dict(item))
    return merged


def merge_builtin_sensitive_paths(
    permissions: dict[str, Any],
    raw_paths: object,
) -> dict[str, Any]:
    """Merge the resolved builtin path floors into ``file_guard.paths``.

    ``raw_paths`` is already resolved by the caller (upstream replacement,
    package fallback, or the empty list); only ``file_guard.enabled`` gates
    the merge. Merged paths can never widen a builtin path to allow.
    """

    file_guard = permissions.get("file_guard")
    if not isinstance(file_guard, dict) or not file_guard.get("enabled"):
        return permissions
    packaged = normalize_builtin_sensitive_paths(raw_paths)
    if not packaged:
        return permissions
    paths = [item for item in (file_guard.get("paths") or []) if isinstance(item, dict)]
    updated = dict(file_guard)
    updated["paths"] = _merge_paths(paths, packaged)
    permissions["file_guard"] = updated
    return permissions


__all__ = [
    "merge_builtin_sensitive_paths",
    "normalize_builtin_sensitive_paths",
]
