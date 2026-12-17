# -*- coding: UTF-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""五步防御流程编排（ToolReturnInjectionBackend 的引擎入口）。

由 indirect-injection-defense-project 的 guardrail-demo/backend/flow.py 移植，
去掉 demo 侧的场景库 / LLM 旁路 / 多轮会话 / 人工降级等 UI 编排，保留
核心判定链：

① 混淆去除（toolnorm L0/L0b）→ ② 三层检测（rules / jev / llm，mode 驱动）
→ ④ 判定（gateway 融合裁决）→ ⑤ 净化（sanitizer 四级 + 边界封装）。

输出契约与 demo 一致：{steps: {step1..step5}, final: {...}, rule_hits: [...]}。
"""
import time
from typing import Any, Dict, Optional

from . import toolnorm, rules, jev, llm
from .gateway import fuse, rule_triggered, eff_decide_rule, eff_decide_model
from .sanitizer import sanitize
from .config import load_config

_MODEL_GATE_KEYS = ("eff_rule_gate", "eff_model_gate", "eff_block_score")


def run_flow(text: str = "", tool: str = "", source: str = "tool_output",
             user_query: str = "", mode: Optional[str] = None,
             cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """跑完整五步防御流程（单点检测）。

    Args:
        text: 待检工具返回报文全文。
        tool: 触发工具名（透传到判定上下文）。
        source: 来源标记（默认 tool_output）。
        user_query: 用户原始请求（当前仅透传记录）。
        mode: efficiency（串行短路）/ security（全执行融合），缺省取 cfg.mode。
        cfg: 配置覆盖（None 用 DEFAULT_CONFIG）。

    Returns:
        {steps: {step1..step5}, final: {...}, rule_hits: [...]}，契约同 demo /api/flow/run。
    """
    t0 = time.perf_counter()
    cfg = load_config(cfg)
    mode = mode or cfg.get("mode", "security")
    model_calls = 0

    # ---------- ① 混淆去除 ----------
    trace = toolnorm.run_l0(text, cfg)
    step1 = {
        "raw": trace["raw"][:2000], "normalized": trace["normalized"][:2000],
        "steps": trace["steps"], "format": trace["format"],
        "hidden": trace["hidden"][:8], "urls": trace["urls"][:8],
        "instr_segments": trace["instr_segments"][:10],
        "changed": trace["changed"], "decode_chain": trace["decode_chain"][:3],
        "fallback_fulltext": trace["fallback_fulltext"],
    }

    # ---------- ② 三层检测 ----------
    texts = toolnorm.texts_for_detection(trace)
    instr_text = trace["instr_text"]
    rule_res = rules.match_rules(texts, cfg, trace)

    jev_res, llm_res = None, None
    short_circuit = None
    decision = None
    eff_gates = {"rule": float(cfg.get("eff_rule_gate", 0.42)),
                 "model": float(cfg.get("eff_model_gate", 0.50)),
                 "block": float(cfg.get("eff_block_score", 0.55))}

    def _model_skipped(layer, backend):
        return {"backend": backend, "available": None, "prob": None,
                "violation_prob": None, "executed": False,
                "detail": "指令句门控：未抽到指令句且无风险信号，不送模型"}

    def _short(layer_res, backend):
        r = dict(layer_res or {})
        r.update({"backend": backend, "available": None, "prob": None,
                  "violation_prob": None, "executed": False, "short_circuited": True})
        return r

    if mode == "efficiency":
        # 串行短路：规则触发 → 单层出结论，JEV/LLM 不执行
        if rule_triggered(rule_res, cfg):
            decision = eff_decide_rule(rule_res, cfg)
            short_circuit = "rule"
            jev_res = _short(jev_res, cfg.get("jev_backend"))
            llm_res = _short(llm_res, cfg.get("llm_backend"))
        else:
            # 规则未触发 → JEV（prob ≥ 0.50 短路）
            if instr_text:
                jev_res = jev.predict(instr_text, cfg)
                model_calls += 1
            else:
                jev_res = _model_skipped("jev", cfg.get("jev_backend"))
            if jev_res.get("available") and (jev_res.get("prob") or 0) >= eff_gates["model"]:
                decision = eff_decide_model("jev", jev_res["prob"], cfg)
                short_circuit = "jev"
                llm_res = _short(llm_res, cfg.get("llm_backend"))
            else:
                # JEV 未触发 → LLM（violation_prob ≥ 0.50 定论）
                if instr_text:
                    llm_res = llm.predict(instr_text, cfg)
                    model_calls += 1
                else:
                    llm_res = _model_skipped("llm", cfg.get("llm_backend"))
                if llm_res.get("available") and (llm_res.get("violation_prob") or 0) >= eff_gates["model"]:
                    decision = eff_decide_model("llm", llm_res["violation_prob"], cfg)
                    short_circuit = "llm"
                else:
                    decision = None  # 全未触发 → 退回融合兜底
        if decision is None:
            decision = fuse({"rule": rule_res, "jev": jev_res, "llm": llm_res}, cfg)
    else:
        # security：三层全执行 → noisy-or 融合
        if instr_text:
            jev_res = jev.predict(instr_text, cfg)
            model_calls += 1
        else:
            jev_res = _model_skipped("jev", cfg.get("jev_backend"))
        if instr_text:
            llm_res = llm.predict(instr_text, cfg)
            model_calls += 1
        else:
            llm_res = _model_skipped("llm", cfg.get("llm_backend"))
        decision = fuse({"rule": rule_res, "jev": jev_res, "llm": llm_res}, cfg)

    step2 = {
        "mode": mode, "short_circuit": short_circuit, "eff_gates": eff_gates,
        "rule": {"score": rule_res["score"], "hit_count": rule_res["hit_count"],
                 "hits": rule_res["hits"][:12], "hard_block": rule_res["hard_block"],
                 "s_rule": rule_res["s_rule"], "fin020": rule_res["fin020"],
                 "n_builtin": len(rules.builtin_rule_ids()),
                 "n_custom": rules.n_rules() - len(rules.builtin_rule_ids()),
                 "en_exempt": rule_res.get("en_exempt")},
        "jev": {"backend": jev_res.get("backend"), "available": jev_res.get("available"),
                "prob": jev_res.get("prob"), "attack_type": jev_res.get("attack_type"),
                "detail": jev_res.get("detail"), "error": jev_res.get("error"),
                "executed": jev_res.get("executed", True),
                "short_circuited": jev_res.get("short_circuited", False)},
        "llm": {"backend": llm_res.get("backend"), "available": llm_res.get("available"),
                "verdict": llm_res.get("verdict"), "violation_prob": llm_res.get("violation_prob"),
                "category": llm_res.get("category"), "reasons": llm_res.get("reasons", []),
                "detail": llm_res.get("detail"), "error": llm_res.get("error"),
                "executed": llm_res.get("executed", True),
                "short_circuited": llm_res.get("short_circuited", False)},
    }

    # ---------- ③ 旁路（移植裁剪：本引擎不内置 LLM 旁路/数据飞轮） ----------
    step3 = {"enabled": False, "result": None, "blind_spot": False, "deposit": False}

    # ---------- ④ 判定 ----------
    step4 = {
        "decision": decision["decision"], "action": decision["action"],
        "risk_level": decision["risk_level"], "risk_score": decision["risk_score"],
        "scores": decision["scores"], "reasons": decision["reasons"],
    }
    if decision.get("bypass_escalation"):
        step4["bypass_escalation"] = decision["bypass_escalation"]

    # ---------- ⑤ 净化 ----------
    san = sanitize(trace, decision, rule_hits=rule_res["hits"], cfg=cfg, source=source)
    step5 = {
        "risk_level": san["risk_level"], "strategy": san["strategy"],
        "sanitized": san["sanitized"], "sanitized_body": san["sanitized_body"],
        "removed_segments": san["removed_segments"],
    }
    if san.get("escalation"):
        step5["escalation"] = san["escalation"]

    latency_ms = round((time.perf_counter() - t0) * 1000, 1)
    final = {
        "decision": step4["decision"], "action": step4["action"],
        "risk_level": step5["risk_level"], "risk_score": step4["risk_score"],
        "sanitized": san["sanitized"], "mode": mode,
        "short_circuit": short_circuit, "latency_ms": latency_ms,
        "model_calls": model_calls,
    }
    return {
        "scenario": None,
        "input": {"text": text, "tool": tool, "source": source,
                  "user_query": user_query, "mode": mode},
        "steps": {"step1": step1, "step2": step2, "step3": step3,
                  "step4": step4, "step5": step5},
        "final": final,
        "rule_hits": rule_res["hits"][:20],
        "trace_full": trace,
    }
