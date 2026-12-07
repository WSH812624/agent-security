# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Conservative admission for shell commands with statically unknowable file effects (d5).

Migrated from the develop Process CLI's ``requires_manual_command_approval``
judgement. When enabled, a shell tool call whose file impact cannot be
determined statically (dynamic characters, glob characters, non-simple AST,
redirection, commands outside the known path/no-file lists, or empty native
extraction) is answered with ``PermissionLevel.UNDETERMINED`` plus the b2
markers instead of silently inheriting an allow.

评审修正 A1: the component is **disabled by default**
(``undetermined_shell_guard.enabled``, default false). Hosts opt in by
writing the key in their config. It additionally requires ``file_guard`` not
to be disabled: without path protection there is nothing to be conservative
about. Interaction (denying ASK in non-interactive environments) stays a
host-side orchestration decision.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .config_access import runtime_path, runtime_workspace_root
from .fileguard.path_extract import extract_accesses_native
from .fileguard.tool_categories import shell_tools_from_config
from .models import PermissionLevel, PermissionResult
from .routing import CandidateKind, RouteContext
from .toolguard.shell_ast import parse_shell_for_permission

_MATCHED_RULE = "undetermined_shell_guard:unresolved_file_access"

# develop Process CLI conservative sets (ported verbatim).
_DYNAMIC = re.compile(r"\$|`|%[^%\r\n]+%|[\r\n]")
_GLOB_CHARS = frozenset("*?[]")
_NO_FILE_COMMANDS = frozenset({
    "echo", "write-output", "write-host", "pwd", "get-location", "true", "false",
})
_PATH_COMMANDS = frozenset({
    "cat", "type", "ls", "dir", "head", "tail", "get-content", "gc",
    "set-content", "add-content", "out-file", "tee-object",
})


def _command_text(args: Mapping[str, Any]) -> str:
    return str(args.get("command", "") or args.get("cmd", "") or "").strip()


class UndeterminedShellGuardComponent:
    """Flag shell calls whose file accesses cannot be judged statically."""

    def __init__(self) -> None:
        self._enabled = False
        self._shell_tools = shell_tools_from_config({})
        self._workspace: Path | None = None
        self._agent_cwd: Path | None = None
        self._permission_config: dict[str, Any] = {}

    def configure(self, config: Mapping[str, object]) -> None:
        if not isinstance(config, Mapping):
            raise TypeError("Engine configuration must be a mapping")
        section = config.get("undetermined_shell_guard")
        enabled = isinstance(section, Mapping) and section.get("enabled") is True
        file_guard = config.get("file_guard")
        file_guard_on = not (isinstance(file_guard, Mapping) and file_guard.get("enabled") is False)
        self._enabled = enabled and file_guard_on
        self._shell_tools = shell_tools_from_config(config)
        self._workspace = runtime_path(config, "workspace_root") or runtime_workspace_root(config)
        self._agent_cwd = runtime_path(config, "cwd")
        self._permission_config = dict(config)

    def active(self) -> bool:
        """True when the host enabled the guard and file_guard is not off."""

        return self._enabled

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
    ) -> PermissionResult | None:
        if not self._enabled:
            return None
        if tool_name not in self._shell_tools:
            return None
        # One verdict per call: the conservative check judges the whole command.
        if route is not None and route.kind is not CandidateKind.ORIGINAL:
            return None
        return self._conservative_verdict(tool_name, tool_args)

    @staticmethod
    def _undetermined(reason: str) -> PermissionResult:
        return PermissionResult(
            permission=PermissionLevel.UNDETERMINED,
            matched_rule=_MATCHED_RULE,
            reason=(
                "This command's file accesses cannot be determined statically; "
                "explicit approval is required"
            ),
            undetermined=True,
            undetermined_reason=reason,
            manual_approval_required=True,
        )

    def _conservative_verdict(
        self, tool_name: str, tool_args: Mapping[str, object],
    ) -> PermissionResult | None:
        if not isinstance(tool_args, Mapping):
            return self._undetermined("args_not_mapping")
        if self._workspace is None:
            return self._undetermined("no_workspace")
        command = _command_text(tool_args)
        if not command or _DYNAMIC.search(command):
            return self._undetermined("dynamic_or_empty_command")
        if any(char in command for char in _GLOB_CHARS):
            return self._undetermined("glob_characters")
        parsed = parse_shell_for_permission(command)
        if parsed.kind != "ok" or not parsed.subcommands:
            return self._undetermined("unparsed_command")
        # develop ``kind == "simple"`` parity: one leaf, no compound edges and
        # no heredoc / here-string body.
        if len(parsed.subcommands) > 1 or parsed.edges:
            return self._undetermined("compound_command")
        redirects = [
            redirect.strip()
            for sub in parsed.subcommands
            for redirect in (sub.redirects or ())
        ]
        if any(redirect.startswith("<") for redirect in redirects):
            return self._undetermined("input_redirection")
        if any(redirect.startswith(">") for redirect in redirects):
            return self._undetermined("output_redirection")
        for sub in parsed.subcommands:
            if not sub.argv:
                return self._undetermined("command_without_argv")
            name = str(sub.argv[0]).lower()
            if name in _NO_FILE_COMMANDS:
                continue
            if name not in _PATH_COMMANDS:
                return self._undetermined("unknown_command")
            if self._native_accesses_empty(tool_name, tool_args, sub.text):
                # Native extraction is heuristic for redirects, including
                # attached operators and quoted targets. Require a human
                # rather than guess.
                return self._undetermined("empty_native_accesses")
        return None

    def _native_accesses_empty(
        self, tool_name: str, tool_args: Mapping[str, object], subcommand_text: str,
    ) -> bool:
        try:
            sub_args = {**tool_args, "command": subcommand_text}
            accesses = extract_accesses_native(
                tool_name,
                sub_args,
                self._workspace,
                self._permission_config,
                agent_cwd=self._agent_cwd,
            )
        except (OSError, RuntimeError, TypeError, ValueError):
            return True
        return not accesses


__all__ = ["UndeterminedShellGuardComponent"]
