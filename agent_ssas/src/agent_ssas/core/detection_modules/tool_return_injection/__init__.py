# -*- coding: utf-8 -*-
"""工具返回间接注入检测模块。

消费 tool_output 事件,调用 agent_shield 的 ToolReturnInjectionBackend
(五步防御流程)对工具返回文本做单点间接注入检测,将检测结果上报表
为 ssas 威胁分析报告,供态势感知与决策编排使用。
"""