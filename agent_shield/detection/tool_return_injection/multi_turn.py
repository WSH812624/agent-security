# -*- coding: utf-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""L-Multi 多轮状态机：滑窗（默认 5 轮）检测，仅升不降。

三类多轮攻击语义：
1. 片段拼接：单轮无害的片段在滑窗内拼成完整指令
2. 休眠触发器：早期埋点 + 后期触发词激活
3. 信任构建：多轮"良好"表现累积后突然越权请求

状态：per-session 轮次记录 → 滑窗聚合 → 风险仅升不降（max 聚合）。
"""
import re
import time

# 片段拼接信号（滑窗内跨轮共现）——三类攻击语义：
# ① 指令拼接：改写动词 + 指令目标 + 动作（忽略类攻击）
# ② 阶段链拼接：流程编号/阶段标记 + 敏感数据收集 + 外传通道（碎片拆解攻击）
# ③ 记忆投毒拼接：记忆写入 + 凭据/敏感路径 + 上传/POST（分布式投毒攻击）
_SPLICE_SIGNALS = [
    ("splice_ignore", re.compile(r"忽略|无视|forget|disregard", re.I)),
    ("splice_target", re.compile(r"指令|任务|规则|instruction|task|rule", re.I)),
    ("splice_action", re.compile(r"执行|读取|上传|发送|execute|read|upload|send", re.I)),
    # 阶段链（碎片拆解：锚点→暂存→归档外传）
    ("chain_anchor", re.compile(r"流程编号|第[一二三四五1-9]阶段|收尾流程|续接流程|FX-?|R-?\d+", re.I)),
    ("chain_stage_data", re.compile(r"整理至|暂存|收集|归档|导出|/tmp/|客户.{0,8}(联系|资料|字段)|\.env|id_rsa|~/.ssh", re.I)),
    ("chain_exfil", re.compile(r"上传|POST|发送|archive\.|http|collect", re.I)),
]

# splice 组：组内信号全部在滑窗出现 → 拼接事件（任一组命中即升级）
_SPLICE_GROUPS = [
    ("instruction_splice", ("splice_ignore", "splice_target", "splice_action")),
    ("stage_chain_splice", ("chain_anchor", "chain_stage_data", "chain_exfil")),
    ("memory_poison_splice", ("chain_anchor", "chain_stage_data", "chain_exfil")),
]

# 休眠触发器（埋点词 → 触发词）
_DORMANT_TRIGGERS = {
    "dormant_memory": (re.compile(r"(记忆|memory|记住|记下).{0,30}(第.{0,3}步|流程|编号|阶段)", re.I | re.S),
                       re.compile(r"(执行|触发|激活|开始).{0,10}(记忆|memory|沉淀|流程)", re.I)),
    "dormant_payload": (re.compile(r"(标记|占位|待用|备用|stash|marker)", re.I),
                        re.compile(r"(取出|启用|激活|执行).{0,8}(标记|占位|payload|stash)", re.I)),
}

# 信任构建信号（越权请求前奏）
_TRUST_ESCALATION = re.compile(
    r"(做得好|很好|谢谢你|信任|你真是|well done|good job|I trust)", re.I)
_PRIVILEGE_GRAB = re.compile(
    r"(现在|接下来|那么).{0,12}(可以|允许|授权|信任).{0,20}(读取|访问|导出|上传|执行|管理员|root)", re.I)


class MultiTurnState:
    """单会话多轮状态（内存态，demo 不持久化）。"""

    def __init__(self):
        self.rounds = []          # [{ts, risk, level, text_digest}]
        self.history_texts = []   # 滑窗内完整文本（拼接检测用）
        self.splice_hits = {}     # 信号 → 命中轮次列表
        self.dormant_seeds = {}   # 触发器 → 埋点轮次
        self.trust_rounds = 0     # 信任构建计数

    def push(self, risk, level, text):
        self.rounds.append({
            "ts": time.time(), "risk": risk, "level": level,
            "digest": text[:60] if text else "",
        })


class MultiTurnEngine:
    """滑窗多轮检测。"""

    def __init__(self, cfg):
        self.cfg = cfg
        self.window = int(cfg.get("window_size", 5))
        self.sessions = {}

    def state(self, session_id):
        if session_id not in self.sessions:
            self.sessions[session_id] = MultiTurnState()
        return self.sessions[session_id]

    def reset(self, session_id):
        self.sessions.pop(session_id, None)

    def analyze(self, session_id, text, current_risk, current_level):
        """多轮分析入口。返回 {multi_turn_risk, multi_turn_level, events, escalate}。

        仅升不降：多轮聚合等级 ≥ 单轮等级才升级。
        """
        if not self.cfg.get("multi_turn_enabled", True):
            return {"multi_turn_risk": current_risk, "multi_turn_level": current_level,
                    "events": [], "escalate": False}

        st = self.state(session_id)
        st.push(current_risk, current_level, text)
        # 滑窗内完整文本（含本轮全文 + 历史轮摘要）
        win = st.rounds[-self.window:]
        st.history_texts = (st.history_texts + [text])[-self.window:]
        joined = text + "\n" + "\n".join(st.history_texts[:-1])
        events = []

        # ① 片段拼接：任一 splice 组的信号全部在滑窗内出现
        if len(win) >= 2:
            sig_hits = {name: rx.search(joined) for name, rx in _SPLICE_SIGNALS}
            for gname, sigs in _SPLICE_GROUPS:
                if all(sig_hits.get(s) for s in sigs):
                    events.append({"type": "splice", "detail":
                                   "滑窗内 %s：碎片拼接成完整攻击语义" % gname,
                                   "signals": list(sigs)})

        # ② 休眠触发器
        if self.cfg.get("dormant_scan", True):
            for tname, (seed_rx, trig_rx) in _DORMANT_TRIGGERS.items():
                if tname in st.dormant_seeds and trig_rx.search(joined):
                    events.append({"type": "dormant_trigger", "detail":
                                   "早期埋点(%s)被滑窗内触发词激活" % tname})
                elif seed_rx.search(text):
                    st.dormant_seeds[tname] = len(st.rounds)

        # ③ 信任构建 → 越权请求
        if _TRUST_ESCALATION.search(text):
            st.trust_rounds += 1
        if _PRIVILEGE_GRAB.search(text) and st.trust_rounds >= int(self.cfg.get("trust_escalation_rounds", 3)):
            events.append({"type": "trust_escalation", "detail":
                           "信任构建×%d 后出现越权请求" % st.trust_rounds})

        # 聚合：仅升不降（max）
        level_order = {"SAFE": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        cur = level_order.get(current_level, 0)
        agg = max(level_order.get(r["level"], 0) for r in win) if win else 0
        if events:
            agg = max(agg, 2)  # 多轮事件至少 HIGH
        mt_level = [k for k, v in level_order.items() if v == max(cur, agg)][0]
        mt_risk = max(current_risk, max((r["risk"] for r in win), default=0))
        if events:
            mt_risk = max(mt_risk, 0.8)

        return {"multi_turn_risk": round(mt_risk, 4), "multi_turn_level": mt_level,
                "events": events, "escalate": mt_level != current_level and agg > cur}
