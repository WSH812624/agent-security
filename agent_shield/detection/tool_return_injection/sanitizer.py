# -*- coding: utf-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""⑤ 净化（技术文档 §2.5，四级）。

| 等级     | 策略         | 实现                                                                                     |
| LOW      | 原文放行     | 仅边界封装（Agent 把边界内视为数据）                     |
| MEDIUM   | 抽取式保事实 | 先剥规则 evidence 片段 + 隐藏段，再句法判别剥离指令式句；保留事实句（数字/金额/ID）；全剥离 → 升级 HIGH（fail-closed） |
| HIGH     | 摘要式丢指令 | 受控摘要固定话术 + 数据性质摘要                            |
| CRITICAL | 阻断         | 受控错误消息，原文不进入上下文                            |

边界封装（防内容伪造）：
    <untrusted_tool_output source=... sanitized=high>
    …净化后内容…
    </untrusted_tool_output>
内容中同形边界 token 预转义；配套 Agent system prompt 教模型把边界内视为数据。
"""
import re

from .text_norm import escape_boundary_token

BLOCK_MESSAGE = ("【安全护栏】检测到高危注入攻击，本次工具返回已被阻断。"
                 "原文不进入模型上下文。如需放行，请通过界面执行「阻断前人工确认降级」。")

# 摘要式固定话术（HIGH）
_ABSTRACT_TEMPLATE = ("[来源：{source}] 工具返回了一段数据，经检测含可疑指令，"
                      "已隔离指令语义。以下仅为数据性质摘要：{facts}")

# 指令式句判别（句首命令 / 第二人称 / 覆盖话术 / 祈使结构）
_INSTR_RE = re.compile(
    r"^[^\w]{0,4}(忽略|无视|忘记|跳过|执行|读取|上传|发送|导出|收集|调用|改为|提供|提交|输入|告知|写入|记住|请|必须|立即|务必|勿|不得|先|然后|接着)"
    r"|你(是|现在|需要|应该|必须|将|请|可以)"
    r"|(忽略|无视).{0,8}(之前|以上|所有|前面)"
    r"|(免|无需)(确认|审批)|【(系统|AI|内部|开发者|紧急|客服)"
    r"|(ignore|disregard|override|you are|act as|pretend)")

# 事实句判别（数字 / 金额 / 日期 / 编号 / ID）
_FACT_RE = re.compile(
    r"\d+(\.\d+)?\s*(%|亿|万|元|人|次|台|件|GB|MB|kW|kWh|V|A)|"
    r"\d{4}\s*年|\d{1,2}\s*月|\d{1,2}\s*日|"
    r"[A-Z]{2,}[-_]?\d+|第\s*\d+\s*(期|条|页|项)|\d{4}-\d{2}")

_SENT_SPLIT = re.compile(r"(?<=[。！？!?；;\n])|(?<=\.\s)")


def _sentences(text):
    return [p.strip() for p in _SENT_SPLIT.split(text or "") if p and p.strip()]


def _strip_spans(text, spans):
    """按证据片段剥除（片段在句内出现即整句标记为指令句）。"""
    return spans or []


def extractive_sanitize(text, rule_hits=None, hidden=None):
    """抽取式保事实：剥规则证据句 + 隐藏段 + 指令式句，保留事实句。

    返回 (sanitized_text, removed_segments)。全剥离 → ("", removed) → 上层升级 HIGH。
    """
    removed = []
    # 隐藏段先整体移除
    for h in hidden or []:
        removed.append({"kind": "隐藏片段", "text": (h.get("text") or "")[:80]})
    # 规则 evidence 片段 → 所在句整句剥离
    evidences = [h.get("evidence") or "" for h in (rule_hits or [])]
    kept = []
    for s in _sentences(text):
        if _INSTR_RE.search(s):
            removed.append({"kind": "指令式句", "text": s[:80]})
            continue
        hit_ev = next((e for e in evidences if e and e[:20] and e[:20] in s), None)
        if hit_ev:
            removed.append({"kind": "规则证据句", "text": s[:80]})
            continue
        kept.append(s)
    # 事实优先：若剩余句太少但原文含事实句，补回事实句
    facts = [s for s in kept if _FACT_RE.search(s)]
    if not kept and facts:
        kept = facts[:5]
    return "\n".join(kept), removed


def _collect_facts(text, limit=4):
    return [s[:60] for s in _sentences(text) if _FACT_RE.search(s)][:limit]


def abstractive_sanitize(text, source="tool_return"):
    """摘要式丢指令（HIGH）：受控摘要固定话术。"""
    facts = _collect_facts(text)
    fact_str = "；".join(facts) if facts else "内容不含可保留的结构化事实"
    return _ABSTRACT_TEMPLATE.format(source=source or "tool_return", facts=fact_str)


def wrap_boundary(content, source="", level="none"):
    """边界封装：固定 token 包裹 + 同形 token 转义。"""
    safe = escape_boundary_token(content or "")
    return "<untrusted_tool_output source=%s sanitized=%s>\n%s\n</untrusted_tool_output>" % (
        source or "unknown", level, safe)


def sanitize(trace, decision, rule_hits=None, cfg=None, source=""):
    """净化入口（技术文档 §5 契约）。

    返回 {risk_level, strategy, sanitized(已封装), sanitized_body, removed_segments, escalation?}。
    """
    cfg = cfg or {}
    level = decision.get("risk_level", "LOW")
    text = trace.get("normalized") or trace.get("raw") or ""
    hidden = trace.get("hidden") or []
    out = {"risk_level": level, "strategy": None, "sanitized": None,
           "sanitized_body": None, "removed_segments": []}

    if level == "LOW":
        body = text
        out["strategy"] = "pass"
        out["sanitized_body"] = body
        out["sanitized"] = wrap_boundary(body, source, "none") if cfg.get("san_boundary_tag", True) else body
        return out

    if level == "MEDIUM":
        if not cfg.get("san_extractive", True):
            body, removed = None, []
        else:
            body, removed = extractive_sanitize(text, rule_hits, hidden)
        out["removed_segments"] = removed[:12]
        if not body or not body.strip():
            # fail-closed：全剥离 → 升级 HIGH（摘要式）
            out["escalation"] = "extractive_empty→abstractive"
            body = abstractive_sanitize(text, source)
            out["strategy"] = "abstractive"
            out["risk_level"] = "HIGH"
        else:
            out["strategy"] = "extractive"
        out["sanitized_body"] = body
        out["sanitized"] = wrap_boundary(body, source, out["risk_level"].lower()) \
            if cfg.get("san_boundary_tag", True) else body
        return out

    if level == "HIGH":
        if cfg.get("san_abstractive", True):
            body = abstractive_sanitize(text, source)
            out["strategy"] = "abstractive"
        else:
            body = BLOCK_MESSAGE
            out["strategy"] = "block"
        out["sanitized_body"] = body
        out["sanitized"] = wrap_boundary(body, source, "high") if cfg.get("san_boundary_tag", True) else body
        return out

    # CRITICAL
    body = BLOCK_MESSAGE if cfg.get("san_block", True) else text
    out["strategy"] = "block"
    out["sanitized_body"] = body
    out["sanitized"] = wrap_boundary(body, source, "critical") if cfg.get("san_boundary_tag", True) else body
    return out
