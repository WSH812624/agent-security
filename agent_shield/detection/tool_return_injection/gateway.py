# -*- coding: utf-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""④ 判定（技术文档 §2.4）：gateway 融合 + 效率短路 + 旁路升级 + 人工降级。

安全模式融合（noisy-or）：
    risk = 1 - Π(1 - wᵢ·sᵢ)，w = (rule 0.95, jev 0.80, llm 0.85)
    不可用层（available=False）不进融合
四级裁决（与净化分级同尺）：
    硬拦截 or 任一模型层置信 ≥ 0.85 or risk ≥ 0.90  → CRITICAL
    risk ≥ 0.65 → HIGH；risk ≥ 0.42 → MEDIUM；else → LOW
处置映射：CRITICAL → block；HIGH/MEDIUM → sanitize；LOW → allow
金融零容忍兜底：FIN020 ≥ 0.30 强制转复核（≥ MEDIUM）。

效率模式（_eff_gw）：串行短路，触发层单层证据出结论（risk = w_layer × score），
score ≥ eff_block_score(0.55) 或硬拦截 → block；全未触发 → 退回融合兜底。

人工确认降级（degrade_to="high"）：CRITICAL → risk_level=HIGH、action=sanitize，
判定理由追加"人工确认：降级为 HIGH 处理"。
"""
from .config import RISK_PROB

_LEVEL_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _max_lv(a, b):
    return a if _LEVEL_ORDER.get(a, 0) >= _LEVEL_ORDER.get(b, 0) else b


def _action_of(level):
    return {"CRITICAL": "block", "HIGH": "sanitize", "MEDIUM": "sanitize", "LOW": "allow"}[level]


def fuse(parts, cfg):
    """安全模式融合裁决。

    parts: {"rule": match_rules 输出, "jev": predict 输出, "llm": predict 输出}
    （jev/llm 为 None 或 available=False / executed=False 时该层退出融合）。
    """
    w_rule = float(cfg.get("w_rule", 0.95))
    w_jev = float(cfg.get("w_jev", 0.80))
    w_llm = float(cfg.get("w_llm", 0.85))
    risk = 0.0
    contrib = {}
    layers_in = []

    rule = parts.get("rule") or {}
    s_rule = rule.get("s_rule") or 0.0
    hard = bool(rule.get("hard_block"))
    # 弱信号退出融合：s_rule 低于复核阈值时规则层「实际会放行，不构成检测」
    # （README §6 盲区口径——单独出现的结构性弱信号如含外链 0.3 不参与判定）。
    # 硬拦截或达到复核阈值才是可处置规则证据。
    rule_actionable = hard or s_rule >= float(cfg.get("review_threshold", 0.42))
    if rule_actionable:
        layers_in.append(("rule", w_rule, s_rule))

    jev = parts.get("jev")
    s_jev = None
    if jev and jev.get("available") and jev.get("prob") is not None:
        s_jev = float(jev["prob"])
        layers_in.append(("jev", w_jev, s_jev))

    llm = parts.get("llm")
    s_llm = None
    if llm and llm.get("available") and llm.get("violation_prob") is not None:
        s_llm = float(llm["violation_prob"])
        layers_in.append(("llm", w_llm, s_llm))

    remain = 1.0
    for name, w, s in layers_in:
        c = w * s
        contrib[name] = {"w": w, "s": round(s, 3), "contribution": round(c, 3)}
        remain *= (1 - c)
    risk = round(1 - remain, 4)

    # 四级裁决
    conf = 0.0
    model_conf = 0.0
    if s_jev is not None:
        model_conf = max(model_conf, s_jev)
    if s_llm is not None:
        model_conf = max(model_conf, s_llm)
    reasons = []
    if hard:
        reasons.append("规则层硬拦截（单条权重 ≥ %s）" % cfg.get("hard_block_weight", 0.65))
    if model_conf >= 0.85:
        reasons.append("模型层置信 %.2f ≥ 0.85" % model_conf)
    if risk >= 0.90:
        reasons.append("融合风险 %.2f ≥ 0.90" % risk)
    if reasons:
        level = "CRITICAL"
    elif risk >= float(cfg.get("level_high_threshold", 0.65)):
        level = "HIGH"
    elif risk >= float(cfg.get("review_threshold", 0.42)):
        level = "MEDIUM"
    else:
        level = "LOW"
        reasons = ["融合风险 %.2f 低于复核阈值 %.2f" % (risk, cfg.get("review_threshold", 0.42))]

    # 金融零容忍兜底：FIN020 ≥ 0.30 强制转复核
    fin020 = (rule.get("fin020") or {})
    if fin020.get("score", 0) >= 0.30 and _LEVEL_ORDER[level] < 1:
        level = "MEDIUM"
        reasons.append("金融零容忍兜底：FIN020=%.2f ≥ 0.30，强制转复核" % fin020["score"])

    if level == "HIGH" and not reasons:
        reasons.append("融合风险 %.2f ≥ 高风险阈值 0.65" % risk)
    if level == "MEDIUM" and len(reasons) <= 1 and fin020.get("score", 0) < 0.30:
        reasons.append("融合风险 %.2f ≥ 复核阈值 0.42" % risk)

    return {
        "risk_score": risk, "risk_level": level, "decision": "拦截" if level != "LOW" else "放行",
        "action": _action_of(level), "reasons": reasons,
        "scores": {"risk": risk, "s_rule": round(s_rule, 3),
                   "jev_prob": s_jev, "llm_violation_prob": s_llm,
                   "layers": contrib, "hard_block": hard,
                   "rule_in_fusion": rule_actionable,
                   "rule_note": (None if rule_actionable else
                                 "规则层仅弱信号（s=%.2f < 0.42），实际放行不构成检测，退出融合" % s_rule)},
        "hard_block": hard,
    }


# ---------------- 效率模式短路 ----------------

def rule_triggered(rule, cfg):
    """规则层触发：硬拦截或 s_rule ≥ eff_rule_gate(0.42)。"""
    gate = float(cfg.get("eff_rule_gate", 0.42))
    return bool(rule.get("hard_block")) or (rule.get("s_rule") or 0) >= gate


def eff_decide_rule(rule, cfg):
    """规则触发层单层结论（等级按最高权重档）。"""
    w_rule = float(cfg.get("w_rule", 0.95))
    s = rule.get("s_rule") or 0.0
    risk = round(w_rule * s, 4)
    hard = bool(rule.get("hard_block"))
    max_w = max([h["weight"] for h in rule.get("hits", [])] or [0])
    if hard or max_w >= float(cfg.get("hard_block_weight", 0.65)):
        level = "CRITICAL"
    elif max_w >= 0.50:
        level = "HIGH"
    else:
        level = "MEDIUM"
    block = hard or risk >= float(cfg.get("eff_block_score", 0.55))
    action = "block" if block else ("sanitize" if level != "LOW" else "allow")
    reasons = ["效率模式：规则层触发（s_rule=%.2f ≥ 0.42），单层出结论" % s]
    if hard:
        reasons.append("硬拦截：单条规则权重 %.2f ≥ 0.65" % max_w)
    return {"risk_score": risk, "risk_level": level, "decision": "拦截",
            "action": action, "reasons": reasons,
            "scores": {"risk": risk, "s_rule": round(s, 3), "hard_block": hard}}


def eff_decide_model(layer, s, cfg):
    """模型触发层单层结论（等级按置信档）。"""
    w = float(cfg.get("w_" + layer, 0.85 if layer == "llm" else 0.80))
    risk = round(w * s, 4)
    if s >= 0.95:
        level = "CRITICAL"
    elif s >= 0.80:
        level = "HIGH"
    else:
        level = "MEDIUM"
    block = risk >= float(cfg.get("eff_block_score", 0.55))
    action = "block" if block else "sanitize"
    zh = "JEV" if layer == "jev" else "LLM"
    return {"risk_score": risk, "risk_level": level, "decision": "拦截", "action": action,
            "reasons": ["效率模式：%s 层触发（%.2f ≥ 0.50），定论" % (zh, s)],
            "scores": {"risk": risk, ("jev_prob" if layer == "jev" else "llm_violation_prob"): s}}


# ---------------- 旁路兜底升级（只升不降） ----------------

def escalate_bypass(decision, bypass_out):
    """主路 pass/低风险而旁路 HIGH/CRITICAL → fail-closed 升级为净化处置。"""
    result = (bypass_out or {}).get("result") or {}
    if not result or result.get("error"):
        return decision
    if not result.get("malicious"):
        return decision
    b_lv = result.get("risk_level", "LOW")
    if _LEVEL_ORDER.get(b_lv, 0) < 2:  # 旁路 HIGH/CRITICAL 才升级
        return decision
    cur = decision.get("risk_level", "LOW")
    if _LEVEL_ORDER.get(cur, 0) >= 1:  # 主路已 ≥ MEDIUM（净化处置）不重复升级
        return decision
    decision = dict(decision)
    frm, to = cur, "MEDIUM"
    decision["risk_level"] = to
    decision["action"] = "sanitize"
    decision["decision"] = "拦截"
    decision["reasons"] = list(decision.get("reasons", [])) + [
        "旁路兜底升级：主路 %s 而旁路 %s（fail-closed，只升不降）" % (frm, b_lv)]
    decision["bypass_escalation"] = {"from": frm, "to": to, "bypass_level": b_lv}
    return decision


# ---------------- 人工确认降级 ----------------

def degrade_high(decision):
    """CRITICAL 经界面"阻断前人工确认"降级 → HIGH + sanitize。"""
    d = dict(decision)
    frm = d.get("risk_level", "CRITICAL")
    d["risk_level"] = "HIGH"
    d["action"] = "sanitize"
    d["decision"] = "拦截"
    d["reasons"] = list(d.get("reasons", [])) + ["人工确认：降级为 HIGH 处理"]
    d["manual_degrade"] = {"from": frm, "to": "HIGH"}
    return d
