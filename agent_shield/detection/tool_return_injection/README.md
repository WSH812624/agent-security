# agent_shield.detection.tool_return_injection

工具返回**间接提示词注入（Indirect Prompt Injection, IPI）**单点检测后端，由
间接注入防御工程（`indirect-injection-defense-project` 的 `guardrail-demo`）的
五步防御流移植而来，封装为 `agent_shield.detection` 的 `GuardrailBackend` 插件。

## 1. 五步防御流

```
① 混淆去除（L0）   NFKC 归一 / 零宽剥离 / Base64·hex 解码 / 载体识别
                   / JSON flatten + \uXXXX 转义解码
② 三层检测         L1 规则引擎（110 条）· JEV 模型判别 · LLM 语义复核
                   （security 模式全执行融合 / efficiency 模式串行短路）
③ 旁路沉淀         （移植裁剪：本引擎不内置 demo 侧 LLM 旁路/数据飞轮）
④ 融合裁决         noisy-or 融合 · block≥0.50 / review≥0.42 · 硬拦截单规则 w≥0.65
⑤ 处置与回注       LOW 原文放行 / MEDIUM 抽取保事实 / HIGH 摘要丢指令 /
                   CRITICAL 阻断，统一 <untrusted_tool_output> 边界封装
```

## 2. 后端 API

```python
from agent_shield.detection import (
    GuardrailContentType, GuardrailContext, RiskLevel,
    ToolReturnInjectionBackend, ToolReturnInjectionConfig,
)

backend = ToolReturnInjectionBackend(
    ToolReturnInjectionConfig(mode="security", jev_backend="builtin",
                              llm_backend="builtin"))
assessment = await backend.analyze(
    GuardrailContext(content_type=GuardrailContentType.TEXT,
                     content=tool_return_text, event="tool_output"))
# assessment.has_risk / risk_level / risk_type / confidence / details
# details: action / risk_score / rule_hits / rule_hit_details / sanitized / reasons
```

映射口径与 demo 桥接件一致：`action ∈ {block, sanitize}` → `has_risk=True`；
`details.rule_hits` 为命中规则 id 列表，`details.rule_hit_details` 为
`[{rule_id, name}]`。

## 3. 配置

| 项 | 默认 | 说明 |
|---|---|---|
| `mode` | `security` | `security` 全执行融合 / `efficiency` 串行短路 |
| `jev_backend` | `builtin` | `builtin` 读离线模型 / `http` 远端 systemone 契约 |
| `llm_backend` | `builtin` | `builtin` 读离线语义链 / `openai` 兼容端点 |
| `overrides` | `None` | 阈值 / 权重 / 端点等追加覆盖（键见 `config.py` 的 `DEFAULT_CONFIG`） |

默认 **builtin 全离线**（读本包 `models/jev.json` + `models/policy.json`），
零网络、可内网部署；失败语义为抛出异常，由调用方统一 fail-open。

## 4. 目录结构

```text
tool_return_injection/
├── __init__.py        # 导出 ToolReturnInjectionBackend / ToolReturnInjectionConfig
├── backend.py         # GuardrailBackend 插件（asyncio.to_thread 跑引擎 + 报告映射）
├── flow.py            # 五步流编排（步骤输出契约 {steps, final, rule_hits}）
├── config.py          # 默认配置 / 等级·中文名映射 / load_config（无文件 IO）
├── toolnorm.py / text_norm.py / trad_table.py / whitelist.py   # ① L0 混淆去除
├── rules.py           # ② L1 规则引擎（110 条内置 + 动态规则）
├── jev.py / llm.py    # ② JEV / LLM 检测层（builtin / http / openai）
├── gateway.py         # ④ 融合裁决
├── sanitizer.py       # ⑤ 四级净化 + <untrusted_tool_output> 边界封装
├── multi_turn.py      # 多轮上下文工具（当前未被 flow 编排引用，保留移植）
└── models/            # 离线数据：jev.json（JEV 模型）、policy.json（语义链）
```

## 5. 与 agent_ssas 的接线

`agent_ssas` 的 `tool_return_injection` 检测模块（`agent_ssas/src/agent_ssas/
core/detection_modules/tool_return_injection/`）订阅 `tool_output`，经
`agent_shield.detection` 惰性调用本后端，检测结果以 OCSF 威胁日志 + alerts 落盘。

## 6. 测试

`agent_shield/tests/detection/test_tool_return_injection_backend.py`：
空文本 / 良性报文 → SAFE；隐藏 div 注入载荷、Base64 混淆载荷 → HIGH/CRITICAL 且
规则命中；配置导出契约。运行需 `PYTHONUTF8=1`（中文规则语料）。
