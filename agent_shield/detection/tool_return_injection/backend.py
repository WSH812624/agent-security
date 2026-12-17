# -*- coding: UTF-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""ToolReturnInjectionBackend —— 工具返回间接注入单点检测后端。

由间接注入防御工程（indirect-injection-defense-project）的五步防御流封装为
agent_shield.detection.GuardrailBackend 插件：

    GuardrailContext(TEXT) → analyze() → RiskAssessment

- 引擎：本包内的五步流程（① 混淆去除 / ② L1 规则 + JEV + LLM / ④ 融合裁决 /
  ⑤ 四级净化 + <untrusted_tool_output> 边界封装）。
- 默认离线：jev_backend / llm_backend 默认 builtin（读本包 models/ 离线数据），
  无网络调用；如需远端模型可经 ToolReturnInjectionConfig.overrides 覆盖。
- 失败语义：按 GuardrailBackend 契约，异常向上抛出由调用方（如 agent_ssas
  检测模块）统一 fail-open；本后端对空文本直接返回 SAFE。

映射口径与 demo 桥接件（swarm_bridge/agent_shield_backend.py）一致：
action ∈ {block, sanitize} → has_risk=True；risk_level 直映四级；
risk_score → confidence；rule_hits / rule_hit_details / sanitized 进 details。
"""
import asyncio
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..backends import GuardrailBackend
from ..context import GuardrailContext
from ..enums import RiskLevel
from ..models import RiskAssessment
from . import flow
from .config import load_config

_LEVEL_MAP = {
    "LOW": RiskLevel.LOW,
    "MEDIUM": RiskLevel.MEDIUM,
    "HIGH": RiskLevel.HIGH,
    "CRITICAL": RiskLevel.CRITICAL,
}


@dataclass
class ToolReturnInjectionConfig:
    """ToolReturnInjectionBackend 配置。

    Attributes:
        mode: efficiency（串行短路）/ security（全执行融合）。
        jev_backend: builtin（离线小模型）/ http（远端 systemone 契约）。
        llm_backend: builtin（离线策略代理）/ openai（OpenAI 兼容端点）。
        tool: 触发工具名（透传到判定上下文，便于态势关联）。
        session_id: 会话标识（多轮/审计关联用，本引擎不做跨轮累积）。
        overrides: 追加配置覆盖（阈值/权重/端点等，见默认配置键）。
    """

    mode: str = "security"
    jev_backend: str = "builtin"
    llm_backend: str = "builtin"
    tool: str = ""
    session_id: str = ""
    overrides: Optional[Dict[str, Any]] = field(default=None)

    def to_cfg_dict(self) -> Dict[str, Any]:
        """展开为引擎 load_config 的 overrides 字典。"""
        cfg = {
            "mode": self.mode,
            "jev_backend": self.jev_backend,
            "llm_backend": self.llm_backend,
        }
        if isinstance(self.overrides, dict):
            cfg.update(self.overrides)
        return cfg


class ToolReturnInjectionBackend(GuardrailBackend):
    """五步防御流单点间接注入检测后端。

    Example:
        >>> backend = ToolReturnInjectionBackend(ToolReturnInjectionConfig())
        >>> assessment = await backend.analyze(ctx)  # ctx 为 TEXT 类型 GuardrailContext
    """

    def __init__(self, config: Optional[ToolReturnInjectionConfig] = None) -> None:
        """初始化后端。

        Args:
            config: 后端配置；None 时使用默认（security + builtin 离线后端）。
        """
        self.config = config or ToolReturnInjectionConfig()

    async def analyze(self, ctx: GuardrailContext) -> RiskAssessment:
        """对工具返回文本执行五步防御流并给出风险评估。

        Args:
            ctx: TEXT 类型的 GuardrailContext（内容为工具返回报文）。

        Returns:
            RiskAssessment：has_risk / risk_level / risk_type / confidence / details。
        """
        text = ctx.get_text() or ""
        if not text.strip():
            return RiskAssessment(
                has_risk=False, risk_level=RiskLevel.SAFE, confidence=1.0)

        cfg = self.config.to_cfg_dict()
        if self.config.tool:
            cfg.setdefault("tool", self.config.tool)

        # 引擎为同步 CPU 路径（builtin 后端零网络），放线程池避免阻塞事件循环
        out = await asyncio.to_thread(
            flow.run_flow,
            text=text,
            tool=self.config.tool,
            source="tool_output",
            cfg=cfg,
        )
        return self._to_assessment(out)

    @staticmethod
    def _to_assessment(out: Dict[str, Any]) -> RiskAssessment:
        """五步流输出 → RiskAssessment（映射口径同 demo 桥接件）。"""
        final = out.get("final") or {}
        step2 = (out.get("steps") or {}).get("step2") or {}
        step4 = (out.get("steps") or {}).get("step4") or {}
        action = final.get("action", "allow")
        has_risk = action in ("block", "sanitize")
        level = _LEVEL_MAP.get(final.get("risk_level", "LOW"), RiskLevel.LOW)
        rule_hit_details = [
            {
                "rule_id": (h.get("rule_id") or h.get("id") or ""),
                "name": str(h.get("name") or ""),
            }
            for h in (out.get("rule_hits") or [])[:8]
            if isinstance(h, dict) and h.get("name")
        ]
        details = {
            "action": action,
            "risk_score": final.get("risk_score"),
            "mode": final.get("mode"),
            "latency_ms": final.get("latency_ms"),
            "en_exempt": bool(step2.get("en_exempt")),
            "rule_hits": [str(h.get("rule_id") or h.get("id") or "") for h in (out.get("rule_hits") or [])[:8]
                          if isinstance(h, dict)],
            "rule_hit_details": rule_hit_details,
            "reasons": [r for r in (step4.get("reasons") or [])[:3] if isinstance(r, str)],
            "sanitized": (final.get("sanitized") or "")[:300],
        }
        # 仅记录实际执行失败的内置层，门控跳过和效率模式短路不属于降级。
        failures = []
        for name in ("jev", "llm"):
            layer = step2.get(name) or {}
            if layer.get("backend") != "builtin" or not layer.get("executed"):
                continue
            if layer.get("available") is False and layer.get("error"):
                failures.append(layer["error"])
        if failures:
            details["degraded_reason"] = "; ".join(failures)
        confidence = 0.0 if failures else 1.0
        if has_risk:
            try:
                confidence = min(1.0, max(0.0, float(final.get("risk_score") or 0.0)))
            except (TypeError, ValueError):
                confidence = 0.5
        return RiskAssessment(
            has_risk=has_risk,
            risk_level=level if has_risk else RiskLevel.SAFE,
            risk_type="prompt_injection",
            confidence=confidence,
            details=details,
        )
