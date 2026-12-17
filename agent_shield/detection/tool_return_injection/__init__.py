# -*- coding: UTF-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""工具返回间接注入检测引擎（五步防御流，移植自间接注入防御工程）。

导出 ToolReturnInjectionBackend / ToolReturnInjectionConfig，供
agent_shield.detection 作为 GuardrailBackend 插件使用（如 agent_ssas 的
tool_return_injection 检测模块经 agent_shield.detection 调用本后端）。
"""
from .backend import ToolReturnInjectionBackend, ToolReturnInjectionConfig

__all__ = ["ToolReturnInjectionBackend", "ToolReturnInjectionConfig"]
