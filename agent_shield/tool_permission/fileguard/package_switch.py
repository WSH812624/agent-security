# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Whether ``package_builtin_rules`` turns on the builtin sensitive-path floor."""

from __future__ import annotations

_FALSE_STRINGS = frozenset({"false", "0", "no", "off"})


def package_rules_enabled(value: object) -> bool:
    """Enable packaged defaults unless the caller explicitly turns them off."""

    if isinstance(value, bool):
        return value
    return not (isinstance(value, str) and value.strip().lower() in _FALSE_STRINGS)


def package_rules_explicitly_enabled(value: object) -> bool:
    """Explicit opt-in: an absent ``package_builtin_rules`` enables nothing.

    Package floors injected into an existing engine would silently change
    verdicts for callers that never wrote the key, so packaged defaults that
    add deny floors require the host to set ``package_builtin_rules``.
    """

    if value is None:
        return False
    return package_rules_enabled(value)


__all__ = ["package_rules_enabled", "package_rules_explicitly_enabled"]
