# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Common data models for security permission decisions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class PermissionLevel(StrEnum):
    """Permission levels produced by security components."""

    ALLOW = "allow"
    ASK = "ask"
    UNDETERMINED = "undetermined"
    DENY = "deny"


class RiskLevel(StrEnum):
    """Side-channel risk mark; does not change allow / ask / deny."""

    NONE = "none"
    HIGH = "high"


@dataclass(frozen=True, slots=True)
class PathHit:
    """One touched path / URL with its per-access decision (result extension).

    Consumers group by ``source`` + ``action``; ``level``/``rule`` keep the
    decision evidence of that single access.
    """

    path: str
    action: str
    level: PermissionLevel | None
    rule: str | None
    source: str


@dataclass(frozen=True, slots=True)
class ShellSummary:
    """Shell structure facts captured at the engine's analysis stage (b3).

    ``flags`` reuses the develop ``ShellStructureFlags`` naming so host-side
    parsing logic can move over unchanged.
    """

    dialect: str | None
    subcommands: tuple[str, ...]
    flags: tuple[str, ...]


@dataclass(slots=True)
class PermissionResult:
    """A component result or the final result returned by the engine.

    A component may return a partial result, so ``permission`` is optional at
    that stage.  The engine always returns a result with a permission level.
    """

    permission: PermissionLevel | None = None
    matched_rule: str | None = None
    reason: str | None = None
    warnings: list[str] = field(default_factory=list)
    external_paths: list[str] = field(default_factory=list)
    # ASK-only path rules for "always allow" persistence: (path, action).
    # ``action`` is one of ``read`` / ``write`` / ``exec``. Empty otherwise.
    ask_accesses: list[tuple[str, str]] = field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.NONE
    # --- Result extensions (b1-b3): additive only, every field has a default. ---
    # Per-access path / URL detail (b1). Components may leave it empty.
    path_hits: list[PathHit] = field(default_factory=list)
    # "Access cannot be judged statically" markers (b2): the guard admits it
    # cannot produce a conclusion, which is distinct from a policy ASK.
    undetermined: bool = False
    undetermined_reason: str | None = None
    manual_approval_required: bool = False
    # Shell structure summary (b3). First non-None wins; not merged by union.
    shell_summary: ShellSummary | None = None
