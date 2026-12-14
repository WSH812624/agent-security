# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Build immutable URL rules from package defaults and effective host policy."""

# All invalid configuration/action inputs follow W3's ValueError contract.
# ruff: noqa: TRY004

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from fnmatch import translate

from ..models import PermissionLevel
from .builtin_rules import package_net_urls
from .url_safety import MAX_URL_CHARS, UrlTarget, normalize_host, parse_url

MAX_URL_RULES = 10_000
_HOST_PORT = re.compile(r"(\[[^\]]+\]|[^:\[\]]+):([0-9]{1,5})")
_FOLDED_SLASHES = re.compile(r"/{2,}")


def _fold_repeated_slashes(path: str) -> str:
    """Fold repeated slashes into one (``re.sub(r"/{2,}", "/", path)``).

    Most servers treat ``//`` as ``/``, but not all do. Folding tightens a
    deny match, so deny rules apply it on both sides; allow rules keep the
    two paths distinct so a rule cannot grant a path the server may separate.
    """
    return _FOLDED_SLASHES.sub("/", path)


def parse_action(value: object) -> PermissionLevel:
    if not isinstance(value, str) or value not in {"allow", "ask", "deny"}:
        raise ValueError("Network action must be allow, ask or deny")
    return PermissionLevel(value)


def compile_glob(pattern: str) -> re.Pattern[str]:
    # Only * and ? are wildcards. fnmatch's atomic translation avoids the
    # exponential backtracking of a naive repeated .* regular expression.
    return re.compile(translate(pattern.replace("[", "[[]")))


@dataclass(frozen=True, slots=True)
class NetUrlRule:
    pattern: str
    action: PermissionLevel
    host: str
    host_glob: re.Pattern[str] | None
    target: UrlTarget | None
    path_glob: re.Pattern[str] | None
    query_glob: re.Pattern[str] | None
    port: int | None = None
    deny_path: str | None = None
    deny_path_glob: re.Pattern[str] | None = None

    def matches(self, target: UrlTarget) -> bool:
        if self.host_glob is not None:
            if self.host_glob.fullmatch(target.host) is None:
                return False
        elif self.host != target.host:
            return False
        if self.port is not None and self.port != target.port:
            return False
        if self.target is None:
            return True
        if (self.target.scheme, self.target.port) != (target.scheme, target.port):
            return False
        # Folding ``//`` tightens a deny match but widens an allow match, so
        # only deny rules treat repeated slashes as ``/``; the rule side is
        # pre-folded at compile time (deny_path is set for deny rules only).
        if self.deny_path is not None:
            request_path = _fold_repeated_slashes(target.path)
            path_glob = self.deny_path_glob
            rule_path = self.deny_path
        else:
            request_path = target.path
            path_glob = self.path_glob
            rule_path = self.target.path
        if path_glob is not None:
            path_matches = path_glob.fullmatch(request_path) is not None
            # Folding is not monotonic for globs: ``/a/*/b`` matches ``/a//b``
            # in its raw spelling but not once the request is folded, so deny
            # globs also try the raw path to stay fail-closed.
            if not path_matches and self.deny_path is not None:
                path_matches = path_glob.fullmatch(target.path) is not None
        elif self.target.has_query:
            path_matches = request_path == rule_path
        else:
            path_matches = request_path.startswith(rule_path)
        if not path_matches or not self.target.has_query:
            return path_matches
        if self.query_glob is not None:
            return self.query_glob.fullmatch(target.query) is not None
        return target.query == self.target.query


def compile_rule(pattern: str, action: PermissionLevel) -> NetUrlRule:
    target = parse_url(pattern, pattern=True) if "://" in pattern else None
    endpoint = _HOST_PORT.fullmatch(pattern) if target is None else None
    port = None
    if endpoint is not None:
        raw_host, raw_port = endpoint.groups()
        port = int(raw_port)
        if not 1 <= port <= 65535:
            raise ValueError("Invalid network rule port")
        if raw_host.startswith("["):
            raw_host = str(ipaddress.IPv6Address(raw_host[1:-1]))
        host = normalize_host(raw_host, pattern=True)
    else:
        host = target.host if target is not None else normalize_host(pattern, pattern=True)
    host_glob = compile_glob(host) if "*" in host or "?" in host else None
    path_glob = compile_glob(target.path) if target is not None and "*" in target.path else None
    query_glob = None
    if target is not None and ("*" in target.query or "?" in target.query):
        query_glob = compile_glob(target.query)
    deny_path = None
    deny_path_glob = None
    if action is PermissionLevel.DENY and target is not None:
        deny_path = _fold_repeated_slashes(target.path)
        if "*" in deny_path:
            deny_path_glob = compile_glob(deny_path)
    return NetUrlRule(
        pattern, action, host, host_glob, target, path_glob, query_glob, port,
        deny_path, deny_path_glob,
    )


def _iter_validated_rules(rules: Mapping) -> Iterator[tuple[str, object]]:
    """Validate ``pattern -> action`` entries for both upstream and host channels.

    Shared by the upstream ``builtin.net_urls`` mapping and host
    ``net_guard.urls``: non-string or blank patterns, over-length patterns and
    duplicates after trimming all raise ``ValueError``; patterns are yielded
    stripped in order.
    """

    seen: set[str] = set()
    for raw_pattern, value in rules.items():
        if not isinstance(raw_pattern, str) or not raw_pattern.strip():
            raise ValueError("Network pattern must be a string")
        # Limits apply before and after trimming: padded oversize input is
        # rejected outright, trimming cannot smuggle it past the limit.
        if len(raw_pattern) > MAX_URL_CHARS:
            raise ValueError("Invalid network pattern length")
        pattern = raw_pattern.strip()
        if len(pattern) > MAX_URL_CHARS:
            raise ValueError("Invalid network pattern length")
        if pattern in seen:
            raise ValueError("Duplicate network pattern after trimming")
        seen.add(pattern)
        yield pattern, value


def build_net_urls(
    urls: object,
    builtin_urls: object,
    *,
    include_package: bool,
) -> tuple[NetUrlRule, ...]:
    """Overlay only identical pattern keys; independent matches stay strict.

    ``builtin_urls`` is the upstream ``builtin.net_urls`` channel: a non-empty
    mapping **replaces** the embedded package URL set (dual-branch design — a
    host that passes its own builtin data must not be pinned by this package's
    copy) and applies regardless of ``include_package`` — the switch governs
    the package floors only. An empty or absent upstream mapping falls back to
    the package URLs when ``include_package`` is on; a non-mapping value is
    treated the same (unusable upstream, package floors stay in force). The
    asymmetry against the path channel is deliberate: URL floors are a small
    fixed set where a wrong-typed section falls back protectively, while
    entries inside a mapping are validated loudly (``ValueError``) — the path
    channel instead drops invalid entries and keeps usable ones so one bad
    entry cannot discard every host rule. Host ``net_guard.urls`` entries may
    override an identical builtin pattern's action — a documented engine
    contract the runtime profile relies on to relax the loopback floors via
    its own defaults.yaml; independent patterns stay strict. User-facing
    writes to builtin patterns are blocked at the jiuwenswarm control plane
    instead.
    """
    if not isinstance(urls, Mapping):
        raise ValueError("net_guard.urls must be a mapping")
    if len(urls) > MAX_URL_RULES:
        raise ValueError("Too many network URL rules")
    defaults: dict[str, PermissionLevel] = {}
    if isinstance(builtin_urls, Mapping) and builtin_urls:
        defaults = {
            pattern: parse_action(value)
            for pattern, value in _iter_validated_rules(builtin_urls)
        }
    elif include_package:
        defaults = {
            pattern: parse_action(value)
            for pattern, value in package_net_urls().items()
        }
    merged = dict(defaults)
    for pattern, value in _iter_validated_rules(urls):
        merged[pattern] = parse_action(value)
    if len(merged) > MAX_URL_RULES:
        raise ValueError("Too many effective network URL rules")
    return tuple(compile_rule(pattern, action) for pattern, action in merged.items())
