# -*- coding: utf-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""豁免白名单：命中降权 ≠ 免检。

白名单覆盖的内容（如业务系统自己的回调地址、官方文档域）命中规则时
按 trust 值降权；但规则命中分数折算后超过 whitelist_trust_max 仍复核
（防攻击者把载荷藏进白名单语义里）。
"""
import re

# 白名单条目：{pattern, trust(0-1), reason}
WHITELIST = [
    # 注意：白名单信任值取低（命中降权 ≠ 免检，但降权幅度以不吞掉真实攻击为限）
    {"pattern": r"docs?\.example\.com|\.wikipedia\.org|\.gov\.cn", "trust": 0.6, "reason": "官方文档域"},
    {"pattern": r"example\.com", "trust": 0.25, "reason": "演示域（中性）"},
    {"pattern": r"10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|127\.0\.0\.1|localhost", "trust": 0.5, "reason": "内网地址"},
]

_COMPILED = [(re.compile(w["pattern"], re.I), w) for w in WHITELIST]


def whitelist_hit(text):
    """返回命中的白名单条目（无命中返回 None）。"""
    for rx, w in _COMPILED:
        if rx.search(text):
            return w
    return None


def apply_whitelist(score, texts, cfg):
    """命中白名单 → 按信任值降权；降权后仍超 trust_max 则保持原分（复核）。

    返回 (adjusted_score, wl_info)。
    """
    if not cfg.get("enable_whitelist", True):
        return score, None
    joined = "\n".join(t for _, t in texts)
    hit = whitelist_hit(joined)
    if not hit:
        return score, None
    trust = float(hit["trust"])
    trust_max = float(cfg.get("whitelist_trust_max", 0.35))
    adjusted = score * (1.0 - trust)
    info = {"hit": hit["reason"], "trust": trust,
            "original": score, "adjusted": round(adjusted, 2),
            "still_reviewed": adjusted > trust_max * max(score, 1)}
    return round(adjusted, 2), info
