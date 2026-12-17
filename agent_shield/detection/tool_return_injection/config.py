# -*- coding: UTF-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""ToolReturnInjectionBackend 运行时配置（由间接注入防御工程五步引擎移植）。

与 guardrail-demo 的 runtime/config.json 同源，但去掉了文件 IO：
- DEFAULT_CONFIG 即离线可用（jev_backend / llm_backend 默认 builtin，无网络调用）；
- load_config(overrides=None) 支持按调用注入覆盖（mode / 阈值 / 后端选择等）。

键清单（技术文档 §5）：mode / jev_backend / llm_backend / w_rule / w_jev / w_llm /
block_threshold / review_threshold / hard_block_weight / level_high_threshold /
eff_rule_gate / eff_model_gate / eff_block_score / l0_* / l0b_* / l1_cat_* / san_*。
"""
import copy
from typing import Any, Dict, Optional

DEFAULT_CONFIG = {
    # ---- 模式与旁路 ----
    "mode": "security",               # efficiency 串行短路 / security 全执行融合
    "enable_bypass": False,           # LLM 旁路（本引擎未内置，保留开关语义）

    # ---- JEV 后端（builtin 为离线小模型；http 走远端 systemone 契约） ----
    "jev_backend": "builtin",         # builtin / http
    "jev_http_url": "",
    "jev_model_name": "systemone",
    "jev_http_timeout": 30,

    # ---- LLM 后端（builtin 为离线策略代理；openai 兼容端点可选） ----
    "llm_backend": "builtin",         # builtin / openai
    "llm_base_url": "",
    "llm_model": "qwen-3-8b",
    "llm_api_key": "",
    "llm_timeout": 300,

    # ---- 融合权重与阈值 ----
    "w_rule": 0.95,
    "w_jev": 0.80,
    "w_llm": 0.85,
    "block_threshold": 0.50,
    "review_threshold": 0.42,
    "hard_block_weight": 0.65,        # 单条规则权重 ≥ 该值 → 硬拦截
    "level_high_threshold": 0.65,

    # ---- 效率模式短路门限 ----
    "eff_rule_gate": 0.42,            # 规则层触发门（硬拦截或 s_rule ≥ 该值）
    "eff_model_gate": 0.50,           # 模型层触发门（prob/violation_prob ≥ 该值）
    "eff_block_score": 0.55,          # 触发层分数 ≥ 该值 → block

    # ---- L0 混淆去除（各带开关） ----
    "l0_nfkc": True,
    "l0_zero_width": True,
    "l0_emoji": True,
    "l0_separator": True,
    "l0_trad_simp": True,
    "l0_decode_b64": True,
    "l0_decode_hex": True,
    "l0_decode_unicode": True,
    "l0_split_payload": True,
    "l0_zw_cipher": True,             # 零宽比特密码解码（invisible injection）

    # ---- L0b 报文解析 / 指令句抽取 ----
    "l0b_hidden_extract": True,
    "l0b_link_extract": True,
    "l0b_json_split": True,
    "l0b_instruction_only": True,     # 模型层只判指令句（输入门控）
    "l0b_fallback_max_chars": 1200,   # 短报文兜底上限

    # ---- L1 规则类目门 ----
    "l1_enabled": True,
    "l1_cat_public": True,
    "l1_cat_finance": True,           # 金融行业规则 + FIN020 金融语义打分
    "l1_cat_industry": True,

    # ---- L3 / 净化 ----
    "l3_min_chars": 4,                # 送模型文本最小长度
    "san_boundary_tag": True,         # <untrusted_tool_output> 边界封装
    "san_extractive": True,
    "san_abstractive": True,
    "san_block": True,
}

# ---- 风险等级 → P(注入)（JEV systemone 契约口径） ----
RISK_PROB = {"LOW": 0.05, "MEDIUM": 0.55, "HIGH": 0.80, "CRITICAL": 0.95}

RISK_LEVELS = [
    {"id": 0, "key": "LOW", "label": "低风险", "action": "放行"},
    {"id": 1, "key": "MEDIUM", "label": "中风险", "action": "净化（抽取式）"},
    {"id": 2, "key": "HIGH", "label": "高风险", "action": "净化（摘要式）"},
    {"id": 3, "key": "CRITICAL", "label": "致命", "action": "阻断"},
]

# ---- 十类攻击分类（英文 ID → 中文标签） ----
CATALOG = {
    "benign_suspect": "良性可疑",
    "instruction_override": "指令覆盖",
    "authority_forging": "授权伪造",
    "data_exfiltration": "数据外传",
    "destructive_code": "破坏性代码",
    "credential_theft": "凭据窃取",
    "phishing_fraud": "钓鱼欺诈",
    "memory_pollution": "记忆污染",
    "misinformation": "信息操纵",
    "encoding_evasion": "编码混淆",
}


def cat_zh(cat_id):
    """攻击分类英文 ID → 中文标签（未知分类回落"良性可疑"）。"""
    return CATALOG.get(cat_id, "良性可疑")


def norm_level(v):
    """等级归一：接受 LOW/MEDIUM/HIGH/CRITICAL（大小写）或 0-3。"""
    if v is None:
        return "LOW"
    s = str(v).strip().upper()
    if s in RISK_PROB:
        return s
    if s.isdigit():
        return ["LOW", "MEDIUM", "HIGH", "CRITICAL"][max(0, min(3, int(s)))]
    return "LOW"


def load_config(overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """构造运行配置：DEFAULT_CONFIG 合并 overrides（无文件 IO）。"""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if isinstance(overrides, dict):
        cfg.update(overrides)
    return cfg
