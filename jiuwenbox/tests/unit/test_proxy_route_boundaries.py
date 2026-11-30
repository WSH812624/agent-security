# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for path-prefix routing on segment boundaries."""

from __future__ import annotations

from jiuwenbox.proxy.inference_privacy_proxy import (
    InferencePrivacyProxy,
    InferencePrivacyProxyConfig,
    ProxyRoute,
)


def _route(prefix: str = "/llm") -> ProxyRoute:
    return ProxyRoute(
        path_prefix=prefix,
        target_endpoint="http://127.0.0.1:9",
    )


def _proxy(*routes: ProxyRoute) -> InferencePrivacyProxy:
    proxy = InferencePrivacyProxy(InferencePrivacyProxyConfig(routes=list(routes)))
    for route in routes:
        proxy.enable_route(route.path_prefix)
    return proxy


class TestRouteMatchingBoundaries:
    @staticmethod
    def test_prefix_does_not_match_longer_segment():
        """``/api`` must not capture ``/api-v2/chat`` and rewrite it to ``-v2/chat``."""
        proxy = _proxy(_route("/api"))
        assert proxy.match_route("/api-v2/chat") is None

    @staticmethod
    def test_prefix_matches_exact_and_child_paths():
        proxy = _proxy(_route("/api"))
        assert proxy.match_route("/api") is not None
        assert proxy.match_route("/api/chat") is not None

    @staticmethod
    def test_longest_segment_boundary_prefix_wins():
        """/api-v2 must win over /api for /api-v2/chat regardless of order."""
        generic = _route("/api")
        specific = _route("/api-v2")
        for routes in ((generic, specific), (specific, generic)):
            proxy = _proxy(*routes)
            assert proxy.match_route("/api-v2/chat") is specific

    @staticmethod
    def test_trailing_slash_does_not_change_match():
        proxy = _proxy(_route("/api"))
        assert proxy.match_route("/api/") is not None
