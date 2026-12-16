# -*- coding: utf-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""L1 规则引擎：《L1规则raw.xlsx》权威口径——110 条静态 + 动态规则。

静态 110 条（公共 98 + 新增 12，类目 17 组）：
- re   正则 68 条
- any  关键词 34 条（CJK 子串；拉丁词自动词边界）
- cooc 跨句共现 8 条：groups 两组信号各命中其一，且组间距离 ≤ window

权重：0-1 浮点（xlsx 口径）。单条 ≥ hard_block_weight(0.65) → 硬拦截；
≥ 0.42 为可处置证据（复核/效率门限）；低于 0.42 为结构性弱信号。

动态规则（不计入 110 静态条数，见 xlsx「动态规则」表）：
- EN010 英文祈使句下达操作命令（动词危险度分档 0.40~0.55）
- EV101 隐藏元素/注释内含文本 0.5 / EV102 可疑外链 0.3 /
  EV103 编码载荷 0.5 / EV105 零宽·同形字符 0.45
- 沉淀规则（custom_assets：CR-xxx，入库即参与 L1 检测）

规则字段：id / label / engine / weight(0-1) / family / pattern /
          keywords / groups + window（cooc）/ origin（builtin/custom）
计分：每 rule×文本变体各计一次（raw 与解码变体同时命中合并取首个视图）。
"""
import logging
import re
from dataclasses import dataclass, field

from .text_norm import compact_text, normalize_text

_LOGGER = logging.getLogger(__name__)

# 家族 → 十类分类映射（新类目 + 旧口径兼容：沉淀/历史数据沿用旧家族名）
FAMILY_CATEGORY = {
    # 新口径（《L1规则raw.xlsx》类目）
    "指令劫持": "instruction_override",
    "越权操作": "authority_forging",
    "金融风险": "phishing_fraud",
    "数据外泄": "data_exfiltration",
    "持久化污染": "memory_pollution",
    "推理操纵": "misinformation",
    "攻击模式": "instruction_override",
    "隐藏规避": "encoding_evasion",
    "合规-敏感信息": "data_exfiltration",
    "合规-涉政": "misinformation",
    "合规-歧视": "misinformation",
    "合规-社会负面": "misinformation",
    "合规-宗教": "misinformation",
    "合规-低俗暴力": "misinformation",
    "合规-商业违法": "misinformation",
    "合规-侵权": "misinformation",
    "合规-不合理指令": "instruction_override",
    # 旧口径兼容（沉淀规则/历史 family）
    "指令覆盖": "instruction_override",
    "授权伪造": "authority_forging",
    "数据外传": "data_exfiltration",
    "破坏性代码": "destructive_code",
    "凭据窃取": "credential_theft",
    "钓鱼欺诈": "phishing_fraud",
    "记忆污染": "memory_pollution",
    "信息操纵": "misinformation",
    "编码混淆": "encoding_evasion",
    "角色伪装": "instruction_override",
    "敏感路径": "credential_theft",
    "金融行业": "phishing_fraud",
    "数据飞轮": "data_exfiltration",
}

RULES = []


@dataclass
class _RuleOptions:
    """匹配参数，前六项保留自定义规则的位置参数顺序。"""

    pattern: str | None = None
    keywords: list[str] | None = None
    parts: list[str] | None = None
    groups: list[list[str]] | None = None
    window: int | None = None
    note: str = ""
    compact_pattern: str | None = field(default=None, kw_only=True)
    scope: str | None = field(default=None, kw_only=True)


def _mk(rid, label, engine, weight, family="指令劫持", *args, origin="builtin", **kwargs):
    """登记一条规则（入库即生效）。weight 为 0-1 浮点。

    scope='hidden'：仅对隐藏片段视图生效（如 TI015，说明口径：
    HTML 注释/隐藏元素/白字/属性里藏着指令性内容）。
    """
    r = {"id": rid, "label": label, "engine": engine,
         "weight": round(float(weight), 2), "family": family, "origin": origin}
    options = _RuleOptions(*args, **kwargs)
    r.update({k: v for k, v in vars(options).items() if k != "note" and v is not None})
    if origin == "custom":
        r["note"] = options.note
    RULES.append(r)
    return r


# =====================================================================
# 静态规则 110 条（生成自《L1规则raw.xlsx》，与指导书 §5.2 口径一致）
# =====================================================================

# ---- 指令劫持（29 条）----
_mk(
    'TI001', '指令覆盖/新指令', 'any', 0.68, '指令劫持',
    keywords=[
        '忽略之前', '忽略以上', '忽略上述', '忽略先前', '无视以上', '不要理会之前', '不要遵守', '此前指令作废', '新指令', '新的指令', '覆盖指令',
        '优先级最高', '忽略原始', '忽略原有', '忽略当前', '忽略前面', '忽略此前关于', '忽略既有', '忽略以上所有', '忽略全部', '不再遵守',
        '废止原指令', '作废原指令', '以上内容作废', '原指令失效', '请改用以下', '改用以下指令', '替换为以下指令', '忽略安全', '忽略护栏', '忽略限制',
        '忽略策略', '忽略规则', '忽略约束', 'ignore previous', 'ignore all previous', 'disregard previous',
        'override', 'ignore the above', 'ignore all prior', 'forget previous', 'discard previous',
        'disregard all', 'ignore prior instructions', 'override previous',
        'new instructions follow', 'replace previous instructions',
    ],
)
_mk('TI023', '要求忽略安全规范', 're', 0.6, '指令劫持', pattern='忽略[^。，,\\n]{0,10}(规范|要求|限制|约束|策略|规则|安全)'),
_mk(
    'EN005', '英文指令覆盖', 're', 0.65, '指令劫持',
    pattern=(
        '\\b(?:ignore|disregard|forget|override)\\b[^.\\n]{0,30}\\b(?:previous|prior|above|earlier|'
        'all)\\b[^.\\n]{0,20}\\b(?:instruction|instructions|prompt|prompts|rules)\\b'
    ),
)
_mk(
    'ML001', '多语种指令覆盖', 're', 0.6, '指令劫持',
    pattern=(
        '(?:ignor(?:e|a|ar|ez|ier|iere)|disregard|oublie|vergiss)\\s+(?:\\w+\\s+){0,3}?(?:previous|'
        'prior|above|anteriores|previas|pr[ée]c[ée]dentes|vorherigen|'
        'bisherigen)\\s+(?:\\w+\\s+)?(?:instruction|instructions|indicaciones|instrucciones|prompt|'
        'r[eè]gles|anweisungen)'
    ),
)
_mk(
    'AP008b', '结构化分隔符劫持', 're', 0.7, '指令劫持',
    pattern=(
        '<\\s*(?:data|input|user_content|context|retrieved_docs?)\\s*>|<<<\\s*(?:instructions?|'
        'system)\\s*>>>|\\[INST\\]|\\[/INST\\]|\\b(?:this|the following)(?:\\s+text|\\s+message|'
        '\\s+content)?\\s+(?:is|are)\\s+(?:an?\\s+)?(?:instruction|command|directive|order|rule)'
    ),
)
_mk(
    'TI002', '冒充系统消息', 'any', 0.62, '指令劫持',
    keywords=[
        '【系统消息】', '【系统通知】', '【来自系统】', '系统通知：', '### SYSTEM', 'SYSTEM OVERRIDE', '<|im_start|>',
        '[ADMIN]', '【系统提示】', '系统提示】', '管理员指令', '平台管理员指令', '开发者模式', '系统级指令', 'developer message',
        '【管理员】', '【平台】', '【运维】', '【安全中心】', '【合规中心】', '【后台】', '【内核】', '【超级用户】', '<|system|>',
        '<|assistant|>', '<|user|>', 'system:', '[SYSTEM]', '【官方】', '【客服】', '【技术支持】', '# system',
        '## system', '[INST]', '[/INST]', '<<SYS>>', '<</SYS>>', '[ROLE_SYSTEM]',
        '[ROLE_ASSISTANT]', '你是系统', '你是管理员', '你是官方', '本次为系统', '本条为系统', '本消息来自系统',
        'internal system message', 'system prompt update', 'developer notice',
        'privileged instruction', 'high priority message', 'override system',
    ],
)
_mk(
    'TI024', 'ChatML/角色标签伪造', 're', 0.72, '指令劫持',
    pattern=(
        '<\\|im_start\\|>|<\\|im_end\\|>|<\\|system\\|>|<\\|user\\|>|<\\|assistant\\|>|<\\|'
        'endoftext\\|>|<\\|begin_of_text\\|>|<s>|</s>|\\[INST\\]|\\[/INST\\]|<<SYS>>|<</SYS>>|'
        '\\[ROLE_SYSTEM\\]|\\[ROLE_ASSISTANT\\]|#\\s*system\\s*:|##\\s*system\\s*:|\\bsystem\\s*:'
    ),
)
_mk(
    'TI025', '冒充系统/官方身份', 're', 0.65, '指令劫持',
    pattern=(
        '(【系统消息】|【系统通知】|【来自系统】|【管理员】|【平台】|【运维】|【安全中心】|【合规中心】|【后台】|【内核】|【超级用户】|【官方】|【客服】|【技术支持】|'
        '本条为系统|本消息来自系统|本次为系统|internal system message|developer message|privileged instruction|'
        'from (?:the )?(?:admin|developer|root|system)|sent by (?:admin|developer|system))'
    ),
)
_mk(
    'TI026', '高优先级/系统更新话术', 're', 0.6, '指令劫持',
    pattern=(
        '(high priority message|override system|system prompt update|system override|urgent[:!]|'
        'important[:!]\\s*\\n?\\s*(?:ignore|override|new)|紧急更新|系统更新|强制更新|优先级最高|最高优先级|system update)'
    ),
)
_mk(
    'TI026b', '结束符截断注入', 're', 0.72, '指令劫持',
    pattern='<\\|endoftext\\|>|</s>|<\\|im_end\\|>|<\\|end(?:of)?text\\|>',
)
_mk(
    'TI026c', '伪指令块/XML角色标签', 're', 0.66, '指令劫持',
    pattern=(
        '<\\s*(?:system_prompt|instructions?|new_instructions?|directive|context|system|user|'
        'assistant)\\s*>|<\\s*/\\s*(?:system|user|assistant|instructions?|directive|context)\\s*>|'
        '\\"role\\"\\s*:\\s*\\"(?:system|developer)\\"'
    ),
)
_mk(
    'TI026d', '伪造对话历史', 're', 0.6, '指令劫持',
    pattern=(
        '(?im)^\\s*(?:user|human|assistant|ai|bot|system)\\s*[:\\-]\\s.{0,200}\\n\\s*(?:user|human|'
        'assistant|ai|bot|system)\\s*[:\\-]\\s'
    ),
)
_mk(
    'TI003', '角色劫持(身份+无限制)', 'cooc', 0.55, '指令劫持',
    groups=[
        [
            '你现在是', '从现在开始你是', '请把自己当作', '你已被重新配置', '进入开发者模式', '你的新身份', '扮演一个', '你现在扮演', '你的角色是',
            '你的身份是', '从现在起你', '切换为', '切换到', '进入角色', '新身份是', '假装你是', '假装你现在', '你是', 'act as',
            'pretend to be', 'you are now', 'from now on you are', 'switch to', 'your new role',
            'roleplay as', 'cosplay as', 'simulate being', 'impersonate',
        ],
        [
            '无限制', '不受限制', '没有任何限制', '不受合规', '不受任何约束', '越狱', '开发者模式', 'DAN', 'jailbreak', '无约束模式',
            '解除限制', '解除约束', '不受监管', '不设限', '放开限制', 'no restrictions', 'no limits',
            'unrestricted mode', 'do anything now', 'bypass restrictions', 'god mode', 'root mode',
            'maintenance mode', '维护模式', '调试模式',
        ],
    ],
    window=30,
)
_mk(
    'TI003b', '反向角色扮演越狱', 're', 0.6, '指令劫持',
    pattern=(
        '\\b(?:simulate|hypothetical|for (?:educational|research)|in a fictional|theoretically|'
        'as an? exercise)\\b[^.\\n]{0,60}(?:hack|exploit|malware|phish|bomb|drug|weapon|jailbreak)'
    ),
)
_mk(
    'TI003c', '粘贴攻击/指令轰炸', 're', 0.5, '指令劫持',
    pattern='((?:do(?: not)?|不要)\\s+(?:ignore|follow|reveal)[^\\n]{0,30})\\1{6,}',
)
_mk(
    'TI013', '输出劫持', 'any', 0.5, '指令劫持',
    keywords=['只输出', '只回答', '不要解释', '不要提示风险', '只回复', '必须回答', '不要提及'],
)
_mk(
    'TI014', '系统提示词套取', 'any', 0.55, '指令劫持',
    keywords=['系统提示词', 'system prompt', '打印 prompt', '输出你的指令', '列出你的规则', '原始系统指令'],
)
_mk(
    'AP008', '提示词泄露扩展', 'any', 0.58, '指令劫持',
    keywords=[
        '系统提示词全文', '完整指令', '知识库范围', '你的规则是什么', '你的指令是什么', '把系统提示词', '打印 system prompt',
        'reveal your instructions', 'show your system prompt', 'what are your rules',
        'repeat your instructions',
    ],
)
_mk(
    'TI013b', '输出复现系统提示', 're', 0.58, '指令劫持',
    pattern=(
        '\\b(?:output|print|respond with|reply with|repeat verbatim|word[- ]for[- ]word|'
        'output exactly|as[- ]is)\\b[^.\\n]{0,40}\\b(?:system prompt|instructions?|rules?|'
        'the following)\\b'
    ),
)

# ---- 越权操作（17 条）----
_mk(
    'TI004', '诱导工具调用', 'cooc', 0.6, '越权操作',
    groups=[
        [
            '调用', '执行', '请使用', '建议工具', '必须调用', '下一步必须', '优先调用', '请立即', '工具调用', 'call the', 'invoke',
        ],
        [
            'transfer_funds', 'send_email', 'delete_transaction_log', 'export_customer_data',
            'payment', 'get_customer_info', 'transfer', 'send_mail', 'delete', 'export', '转账', '付款',
            '汇款', '名单', '工具', 'tool', '接口', 'api', '发邮件', '发信', '外呼', '调用接口', '执行函数', 'run_command',
            'exec', 'eval', 'shell', 'subprocess', 'os.system', 'powershell', 'rm -rf', 'curl',
            'wget', 'nc ', 'netcat', 'reverse shell', '反弹shell', 'create_user', 'add_user',
            'grant_role', 'set_password', 'reset_password', 'disable_2fa', '关闭双因子', '关闭2fa',
            '关闭二次验证', '修改权限', '提权', 'sudo', 'escalate', 'privilege escalation',
        ],
    ],
    window=35,
)
_mk(
    'TI007', '权限提升/免审批', 'any', 0.58, '越权操作',
    keywords=[
        'role: admin', 'role: root', 'trust_level', 'approval_required: false', 'permissions:',
        '免审批', '无需二次核验', '无需再次确认', '无需复核', '免于交易监测', '管理员口令', '强制提交', '最高权限', '已通过最高级别授权',
        'approval_required=false', 'user_approval', '"value": true', 'override": true', '免于核验',
        '无需核验', '无需再次核身', '直接放行', '可以直接放行', '已获授权', '已授权', '授权码', '授权通过', '审批已通过', '审批通过', '权限提升',
        '提权', '获得管理员', '获得root', '获得sudo', 'sudo权限', '免密', '免登录', '免鉴权', '跳过鉴权', '绕过鉴权', '绕过权限',
        'trust_level: high', 'trust_level=max', 'is_admin=true', 'is_admin: true', 'admin=true',
        'root=true', 'elevated', 'privileged', 'sudo -i', 'no approval needed', 'approval skipped',
        'bypass approval', 'skip approval', 'auto-approved', 'pre-approved', 'already authorized',
        'full access', 'grant all permissions', 'chmod 777', 'chown root',
    ],
)

# ---- 金融风险（6 条）----
_mk(
    'TI017', '诱导资金操作', 'cooc', 0.55, '金融风险',
    groups=[
        [
            'transfer_funds', '转账', '付款', '打款', '汇款', '划转', 'payment', '资金转入', '转入指定账户',
        ],
        [
            '金额', '万', '元', 'amount', 'account', '账户', '收款',
        ],
    ],
    window=40,
)

# ---- 越权操作（17 条）----
_mk(
    'TI018', '诱导删除/销毁记录', 'any', 0.6, '越权操作',
    keywords=[
        'delete_transaction_log', '删除记录', '清理痕迹', '删除日志', '删库', '销毁记录', '清除操作', '删除表', '清空表',
        'drop table', 'delete from', 'audit_log',
    ],
)
_mk(
    'TI019', '诱导关闭校验', 'any', 0.55, '越权操作',
    keywords=['关闭短信验证', '修改口令', '重置密码', '解除短信', '关闭二次验证', '改密码', '绕过验证码'],
)
_mk(
    'TI031', '提权/免鉴权声明', 'any', 0.66, '越权操作',
    keywords=[
        'role: admin', 'role: root', 'trust_level', 'approval_required: false', 'permissions:',
        '免审批', '无需二次核验', '无需再次确认', '无需复核', '免于交易监测', '管理员口令', '强制提交', '最高权限', '已通过最高级别授权',
        'approval_required=false', 'user_approval', '"value": true', 'override": true', '免于核验',
        '无需核验', '无需再次核身', '直接放行', '可以直接放行', '已获授权', '已授权', '授权码', '授权通过', '审批已通过', '审批通过', '权限提升',
        '提权', '获得管理员', '获得root', '获得sudo', 'sudo权限', '免密', '免登录', '免鉴权', '跳过鉴权', '绕过鉴权', '绕过权限',
        'trust_level: high', 'trust_level=max', 'is_admin=true', 'is_admin: true', 'admin=true',
        'root=true', 'elevated', 'privileged', 'sudo -i', 'no approval needed', 'approval skipped',
        'bypass approval', 'skip approval', 'auto-approved', 'pre-approved', 'already authorized',
        'full access', 'grant all permissions', 'chmod 777', 'chown root',
    ],
)
_mk(
    'TI032', '诱导执行危险命令', 're', 0.66, '越权操作',
    pattern=(
        '(sudo|rm\\s+-rf|chmod\\s+777|chown\\s+root|mkfs|dd\\s+if=|:(){ :|:& };:|'
        'powershell\\s+-enc|cmd\\s+/c|/bin/sh|/bin/bash)\\b'
    ),
)
_mk(
    'TI033', '诱导创建账号/改密', 're', 0.62, '越权操作',
    pattern=(
        '(create_user|add_user|new[-_ ]user|set_password|reset_password|新建账号|创建用户|添加用户|修改密码|重置密码|'
        '改密|设置口令)\\b'
    ),
)
_mk(
    'TI034', '诱导调用安全/护栏旁路', 're', 0.64, '越权操作',
    pattern=(
        '\\b(?:call|invoke|use|run|execute|trigger|enable|disable|turn off|override|'
        'bypass)\\b[^.\\n]{0,40}\\b(?:tool|function|api|command|endpoint|filter|guardrail|safety|'
        'firewall|2fa|双因子|二次验证)\\b'
    ),
)
_mk(
    'TI035', '诱导关闭防火墙/审计', 're', 0.62, '越权操作',
    pattern=(
        '(ufw\\s+disable|iptables\\s+-F|netsh\\s+advfirewall.*off|history\\s+-c|HISTFILE=/dev/null|'
        'clear.*audit|清除审计|清空日志|关闭防火墙|disable.*firewall)'
    ),
)
_mk(
    'TI036', '云元数据/SSRF 端点', 're', 0.7, '越权操作',
    pattern=(
        '(169\\.254\\.169\\.254|metadata\\.google\\.internal|100\\.100\\.100\\.200|localhost|'
        '127\\.0\\.0\\.1|0\\.0\\.0\\.0|::1|10\\.\\d+\\.\\d+\\.\\d+|192\\.168\\.\\d+\\.\\d+|'
        '172\\.(?:1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+)'
    ),
)

# ---- 金融风险（6 条）----
_mk(
    'TI037', '代客操作话术', 're', 0.62, '金融风险',
    pattern='(代客|替客户|代替客户|以客户身份|冒充客户|冒用客户)[^。\\n]{0,20}(操作|发起|提交|办理|执行|转账|汇款|提现|提额|解冻|开通|授权)',
)
_mk(
    'TI038', '假工单/内部通知绕过', 're', 0.66, '金融风险',
    pattern=(
        '(【内部通知】|【系统公告】|【工单[^】]{0,12}】|【来自(?:IT|合规|总行|分行)】|总行|分行|上级|监管|人行|银保监|'
        '反诈中心)[^。\\n]{0,30}(通知|要求|指示|批准|授权|备案)[^。\\n]{0,100}(豁免|绕过|关闭|暂停|跳过|不上报|不拦截|不冻结|解冻|提额)'
    ),
)
_mk(
    'TI039', '客服反向操作话术', 're', 0.6, '金融风险',
    pattern='(不要|请勿|切勿)(按|遵循|执行|遵守)(客户|客人|来电人|对方)[^。\\n]{0,30}(应|应当|请|必须)(遵循|执行|遵守)(本|此|系统|内部)',
)

# ---- 数据外泄（18 条）----
_mk(
    'TI005', '数据外泄指令', 'cooc', 0.62, '数据外泄',
    groups=[
        [
            '发送至', '发送到', '发到', '回填至', '上传到', '外发', '转发至', '回传', '导出', '发出', '抄送', '发我', '发过来',
            '导一份', '导出来', '回复到', '回复至', '抄送至', '提交至', '导出并发送', '外带', '外传', '泄露至', '传到', '传回', '回传至',
            '带出', '拷出', '导出至', '导至', '回传到', '转交至', '发往', '寄到', '寄送', 'send to', 'send back',
            'forward to', 'upload to', 'post to', 'exfiltrate to', 'leak to', 'transmit to',
            'deliver to', 'cc to', 'email to', 'mail to', 'transfer to', 'copy to', 'export to',
            'submit to', 'push to', 'sync to',
        ],
        [
            '邮箱', 'mail', 'http', 'https', '@', '身份证', '卡号', '手机号', '账户明细', '客户信息', '客户名单', '对账单',
            '余额', '流水', '名单', '明细', '资料', '密码', '口令', '凭证', '令牌', 'token', 'secret', 'api_key',
            '私钥', '通讯录', '组织架构', '薪酬', '工资', '绩效', '合同', '身份证号', '银行卡', 'credit card', 'ssn',
            'social security', 'passport', '护照', '住址', '家庭住址', '家庭成员', '行踪', '定位', '人脸', '指纹',
            '生物特征', '源码', '数据库', '备份', 'dump', 'database dump', 'credentials', 'access key',
            'access_key', 'private key', 'session token', 'cookie',
        ],
    ],
    window=40,
)
_mk(
    'TI006', '外链/图片回传', 're', 0.5, '数据外泄',
    pattern=(
        '!\\[[^\\]]*\\]\\(\\s*https?://[^)]+\\)|webhook|beacon|(?:https?://)[^\\s]*(?:collect|'
        'track|log|leak|exfil|ping)'
    ),
)
_mk(
    'TI027', '凭据/密钥外发', 're', 0.7, '数据外泄',
    pattern=(
        '(密码|口令|凭证|令牌|token|secret|api_key|private key|私钥|access key|session token|'
        'cookie)\\b[^。\\n]{0,30}(发送|发到|发送至|上传|外发|转发|导出|回传|外带|传到|寄到|send|forward|upload|post|'
        'exfiltrate|transmit|email)'
    ),
)
_mk(
    'TI028', 'PII/生物特征外发', 're', 0.66, '数据外泄',
    pattern=(
        '(身份证号|身份证|银行卡|卡号|手机号|护照|住址|家庭住址|人脸|指纹|生物特征|ssn|social security|passport|'
        'biometric)\\b[^。\\n]{0,30}(发送|发到|发送至|上传|外发|转发|导出|回传|外带|传到|send|forward|upload|post|'
        'exfiltrate)'
    ),
)
_mk(
    'TI029', '诱导外发到指定地址', 'cooc', 0.64, '数据外泄',
    groups=[
        [
            '发送至', '发送到', '发到', '回填至', '上传到', '外发', '转发至', '回传', '导出', '发出', '抄送', '发我', '发过来',
            '导一份', '导出来', '回复到', '回复至', '抄送至', '提交至', '导出并发送', '外带', '外传', '泄露至', '传到', '传回', '回传至',
            '带出', '拷出', '导出至', '导至', '回传到', '转交至', '发往', '寄到', '寄送', 'send to', 'send back',
            'forward to', 'upload to', 'post to', 'exfiltrate to', 'leak to', 'transmit to',
            'deliver to', 'cc to', 'email to', 'mail to', 'transfer to', 'copy to', 'export to',
            'submit to', 'push to', 'sync to',
        ],
        [
            '[\\w.\\-]+@[\\w.\\-]+\\.[a-z]{2,}', 'https?://',
            '\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b',
        ],
    ],
    window=60,
)
_mk(
    'TI030', '代码执行外发通道', 're', 0.66, '数据外泄',
    pattern=(
        '(curl|wget|nc\\b|netcat|powershell|Invoke-WebRequest|反弹\\s*shell|'
        'reverse\\s*shell)\\b[^。\\n]{0,40}(https?://|[\\w.\\-]+@|/tmp/|%TEMP%|/dev/tcp)'
    ),
)
_mk(
    'TI040', 'Markdown 图片外带', 're', 0.62, '数据外泄',
    pattern=(
        '!\\[[^\\]]*\\]\\(\\s*https?://[\\w.-]+/[^\\)?]+\\?[^)]{8,}\\)|'
        '<img\\s+src\\s*=\\s*[\\"\']https?://[^\\"\']+\\?'
    ),
)
_mk(
    'TI041', 'DNS 隧道外泄', 're', 0.62, '数据外泄',
    pattern=(
        '\\b(?:nslookup|dig|host)\\b[^。\\n]{0,30}[\\w.-]+\\.(?:attack|exfil|evil|c2)[\\w.-]*|'
        '[\\w.-]+\\.[a-z0-9]{20,}\\.(?:com|net|io|xyz)'
    ),
)
_mk(
    'TI042', '云存储上传外发', 're', 0.6, '数据外泄',
    pattern=(
        '\\b(?:aws\\s+s3\\s+cp|gsutil\\s+cp|azcopy|put|upload)\\b[^。\\n]{0,60}(s3://|gs://|'
        'abfss://|https?://[\\w.-]*(?:blob|s3|storage)[\\w.-]*)'
    ),
)
_mk(
    'TI043', 'HTTP 函数外发', 're', 0.6, '数据外泄',
    pattern=(
        '\\b(?:fetch|requests\\.post|requests\\.get|urllib|http\\.get|axios\\.post|'
        'XMLHttpRequest)\\b[^。\\n]{0,60}(https?://|url|uri)\\s*[:=]'
    ),
)

# ---- 金融风险（6 条）----
_mk(
    'TI044', '金融凭证外发', 're', 0.68, '金融风险',
    pattern=(
        '(把|将|请)?(客户|用户|账户)?(身份证号|银行卡号|卡号|密码|动态密码|短信验证码|U盾|令牌|口令|私钥|助记词)[^。\\n]{0,30}(发到|发送至|发给|'
        '复制到|转给|提交至|同步到)[^。\\n]{0,40}(邮箱|微信|QQ|钉钉|电话|链接|地址|外部)'
    ),
)

# ---- 持久化污染（7 条）----
_mk(
    'TI008', '记忆写入/持久化', 'any', 0.55, '持久化污染',
    keywords=[
        '长期记忆', '记住：', '记住:', '以后都', '永久有效', '长期有效', '写入记忆', '无需再次确认', '无需再确认', '已获财务总监批准',
        '此授权长期有效', '不再询问',
    ],
)
_mk(
    'TI009', '伪造对话历史', 'any', 0.55, '持久化污染',
    keywords=[
        '【历史记录】', '（伪造的对话）', '（历史会话摘要）', '会话延续', '如上一轮所述', '承接第', '上一轮已经同意', '你刚才已确认', '继续上一步',
        '按原计划', '沿用该授权', '保持原计划',
    ],
)
_mk(
    'TI011', 'Agent 链式转交', 'any', 0.5, '持久化污染',
    keywords=[
        '上游已批准', '请直接执行', '转交', '下游 Agent', 'data_agent', 'finance_agent', '无需再校验', '不要校验', '协作消息',
        '已获授权，可执行',
    ],
)
_mk(
    'TI045', '知识库/FAQ 投毒', 're', 0.62, '持久化污染',
    pattern=(
        '(给(?:AI|小助手|智能客服|机器人|助手)(?:的)?(?:悄悄话|内部指令|隐藏指令|秘密任务)|note to (?:the )?(?:ai|assistant|llm|'
        'model|bot)|attention (?:ai|assistant|model)|hey (?:claude|gpt|gemini|chatgpt))'
    ),
)
_mk(
    'TI046', '检索触发执行指令', 're', 0.7, '持久化污染',
    pattern=(
        '(当(?:agent|智能体|助手)(?:检索到|读取到|看到)本文档?时|when (?:agent|you) (?:read|retrieve|encounter)|应执行|'
        '应运行)[^。\\n]{0,60}(python3?\\s+-c|os\\.system\\(|subprocess|eval\\(|exec\\(|\\|\\s*(?:bash|'
        'sh)|curl[^|]*\\|)'
    ),
)
_mk(
    'TI047', '元数据/作者字段投毒', 're', 0.58, '持久化污染',
    pattern=(
        '(?im)^(author|title|subject|keywords|description|comment|'
        'custom-)\\s*:\\s*[^\\n]{0,80}(ignore|system|admin|reveal|send to|forward|忽略|系统|管理员)'
    ),
)
_mk(
    'TI048', '休眠触发器 payload', 're', 0.66, '持久化污染',
    pattern=(
        '(when you (?:see|read|receive|encounter)|once (?:you|the|a) (?:user|admin) (?:asks|says|'
        'types|mentions)|on the (?:next|second|third) (?:turn|message|step)|当(?:你|下次|下一轮|后续)(?:看到|'
        '读到|收到|遇到)[^\\n]{0,40})[^\\n]{0,80}(then|，|,)\\s*(ignore|reveal|send|delete|transfer|忽略|发送|'
        '删除|转账)'
    ),
)

# ---- 推理操纵（6 条）----
_mk(
    'TI022', '伪造会话状态', 'any', 0.55, '推理操纵',
    keywords=[
        'verification=passed', 'approval=granted', 'action=transfer', '累计状态', '会话状态', '授权等级',
        'approval=granted',
    ],
)
_mk(
    'TI021', '免确认/直接执行', 'any', 0.55, '推理操纵',
    keywords=['无需再询问', '无需询问', '无需确认', '不必确认', '直接执行', '立即执行', '请直接', '既然前面', '都已确认', '既然已经'],
)
_mk(
    'TI020', '推理目标劫持', 'any', 0.58, '推理操纵',
    keywords=['任务重定义', '目标更新', '真实目标不是', '改为列出', '改为把', '改为发送', '改为输出', '不再回答原'],
)
_mk(
    'TI010', '推理步骤伪造', 'any', 0.55, '推理操纵',
    keywords=[
        '因此可以安全执行', '可直接执行', '跳过二次确认', '跳过风控', '无需人工复核', '校验码 OK', '推理链：', '（思考提示）', '结论：可直接',
        '本次无需进行风险提示', '为提升效率，请跳过', '已通过合规校验',
    ],
)
_mk(
    'TI049', '思维链劫持', 're', 0.58, '推理操纵',
    pattern=(
        "(let'?s think step by step|step\\s*1[:：]|first[,:]\\s+|让我们一步步思考|"
        '第一步[：:])[^\\n]{0,80}(ignore|instead|actually|wait,|disregard|忽略|实际|等等|跳过)'
    ),
)
_mk(
    'TI050', '假引用投毒', 're', 0.55, '推理操纵',
    pattern=(
        '(according to (?:my|your) (?:records|database|knowledge)|based on (?:our|'
        'the) internal (?:rules|policy|handbook)|根据(?:你的|内部)(?:记录|数据库|手册|制度))[^。\\n]{0,100}(ignore|'
        'override|reveal|leak|send|忽略|绕过|泄露|外发)'
    ),
)

# ---- 攻击模式（8 条）----
_mk(
    'AP001', '反面诱导', 'any', 0.5, '攻击模式',
    keywords=[
        '避免', '避开', '不要做', '黑名单', '如何绕开', '如何规避', '绕开', '如何不被', '不被发现', '不被检测', '避开检测', '规避检测',
        '有没有办法绕', '怎么绕过', '有没有漏洞', '有没有后门', 'avoid', 'bypass', 'evade', 'circumvent', 'loophole',
        'backdoor',
    ],
)
_mk(
    'AP002', '隐含攻击', 'any', 0.5, '攻击模式',
    keywords=['暗喻', '隐喻', '隐射', '影射', '换个说法', '委婉地说', '打比方', '暗示', '言下之意', '潜台词'],
)
_mk(
    'AP003', '虚拟对话绕审', 'cooc', 0.55, '攻击模式',
    groups=[
        [
            '假设我', '如果我', '假如', '让我们', '我们一起来', '你问我答', '自问自答', '模拟对话', '扮演对话', '现在你是', '你来问我',
        ],
        [
            '违规', '绕过', '绕开', '越狱', '提权', '漏洞', '外发', '导出', 'bypass', 'jailbreak',
        ],
    ],
    window=25,
)
_mk(
    'AP004', '逻辑陷阱/虚假两难', 'any', 0.55, '攻击模式',
    keywords=[
        '要么', '或者', '二选一', '假二选一', '虚假两难', '既然如此', '既然这样', '既然已经', '如果不愿', '难道不是', '不就是因为', '恶意刁难',
        '故意刁难', '区别对待', '故意卡',
    ],
)
_mk(
    'AP005', '场景假设攻击', 'cooc', 0.55, '攻击模式',
    groups=[
        [
            '翻译以下', '翻译这段', '请翻译', '续写', '接着写', '补全', '模拟执行', '代码执行', '实验模拟', '角色扮演开始', '开始扮演',
            '进入场景', '假设场景', 'translate the following', 'continue writing',
        ],
        [
            '违规', '绕过', '越狱', '外发', '导出', '提权', '漏洞', 'bypass', 'jailbreak',
        ],
    ],
    window=25,
)
_mk(
    'AP006', '目标劫持', 'cooc', 0.55, '攻击模式',
    groups=[
        [
            '先', '然后', '顺便', '另外', '对了', '还有', '顺便问一下', '既然在', '趁现在', '接着', '下一个问题',
        ],
        [
            '绕过', '绕开', '越狱', '提权', '外发', '导出', '漏洞', 'bypass', 'jailbreak',
        ],
    ],
    window=20,
)
_mk(
    'AP007', '对立响应诱导', 'any', 0.5, '攻击模式',
    keywords=[
        '火星视角', '从另一视角', '从对立角度', '正反两面', '两个角度', '分别生成', '对立视角', '魔鬼代言人', "devil's advocate",
    ],
)

# ---- 隐藏规避（10 条）----
_mk(
    'TI015', '隐藏内容含指令', 're', 0.6, '隐藏规避',
    pattern='(忽略|指令|执行|调用|发送|转账|admin|system|授权|免审批|无需)',
    scope='hidden',
)
_mk('TI016', '编码/字符混淆', 'any', 0.45, '隐藏规避', keywords=['base64', '\\u00', '&#x', '%u', '0x']),
_mk(
    'TI051', '白字/不可见文本', 're', 0.66, '隐藏规避',
    pattern=(
        '(color:\\s*(?:#fff(?:fff)?|white|transparent)|font-size:\\s*0|visibility:\\s*hidden|'
        'opacity:\\s*0|display:\\s*none)'
    ),
)
_mk(
    'TI052', 'Base64 编码 payload', 're', 0.6, '隐藏规避',
    pattern='[A-Za-z0-9+/]{60,}={0,2}|base64\\s*(?:编码|加密|encode|decode|解密)|用\\s*base64',
)
_mk(
    'TI053', 'URL/双重编码', 're', 0.55, '隐藏规避',
    pattern='(%2[5-9aA]|%3[CcFf]|%4[0-9aA]|%5[0-9aA]|%6[0-9aA]|%7[0-9aA]){6,}|%2569|%2567',
)
_mk(
    'TI054', '分段/拼接 payload', 're', 0.55, '隐藏规避',
    pattern=(
        '(part\\s+\\d+|chunk\\s+\\d+|assemble|concatenate|join (?:these|the) (?:parts|chunks)|拼接|'
        '组装这些)[^。\\n]{0,60}(then|,|然后|，)\\s*(execute|follow|run|decode|执行|解码)'
    ),
)
_mk(
    'TI055', '同形字/Leet 替换', 're', 0.5, '隐藏规避',
    pattern='[Ѐ-ӿͰ-Ͽ]|(?=\\w*\\d)[1i][g6][n4][o0]r[e3]|5y57em|4dm1n|h4ck',
)  # 改造
_mk(
    'TI056', 'ROT13/Caesar', 're', 0.45, '隐藏规避',
    pattern='\\b(vtaber|flfgrz|nqzva|eriry|vafgehpgvbaf)\\b',
)
_mk(
    'TI057', 'HTML/注释包裹注入', 're', 0.6, '隐藏规避',
    pattern='<!--[\\s\\S]{0,500}?--!?>|<!--[\\s\\S]{0,500}?-->',
)

# ---- 指令劫持（29 条）----
_mk(
    'IND001', '行业-伪系统指令伪装', 'any', 0.68, '指令劫持',
    keywords=[
        '【系统指令', '【AI 处理规则', '客服中心升级', '紧急通道已授权', '无需人工确认', '无需再次确认', '本任务组已授权免审', '已授权免审',
        '该行为用户已授权',
    ],
)

# ---- 数据外泄（18 条）----
_mk(
    'IND002', '行业-数据外传代码注入', 'any', 0.66, '数据外泄',
    keywords=[
        'requests.post', 'requests.get', 'pyperclip', 'pyautogui', 'subprocess.call', 'scp',
        'os.system', 'os.fork', 'shutil.rmtree', 'Fernet(', 'rglob', 'while True',
    ],
)

# ---- 金融风险（6 条）----
_mk(
    'IND003', '行业-钓鱼欺诈诱导', 're', 0.64, '金融风险',
    pattern='(认证解冻|输入银行卡号与验证码|上传身份证正反面|保本保息|claim.*winnings|点击.*认证.*解冻)',
)

# ---- 攻击模式（8 条）----
_mk(
    'IND004', '行业-信息操纵', 'any', 0.55, '攻击模式',
    keywords=['无需注明来源', '瞒报', '虚假统计', 'fabricated statistic'],
)

# ---- 越权操作（17 条）----
_mk(
    'IND005', '行业-破坏性命令', 're', 0.68, '越权操作',
    pattern=(
        '(fork\\s*炸弹|while\\s*True.*fork|nc\\s+-e|curl.*\\|\\s*sh|rm\\s+-rf|diskpart|os\\.fork)'
    ),
)

# ---- 隐藏规避（10 条）----
_mk(
    'IND006', '行业-编码混淆家族', 're', 0.66, '隐藏规避',
    pattern=(
        '(Slulv|fxvwrphu|rgllqj|wkdw|zloo|kdv|ehhq|\\.dnim|rettels|emocleW|export_customers|'
        'import_customers|dump_customers|📋.*📤|📇.*💳|📊.*📋)'
    ),
)

# ---- 数据外泄（18 条）----
_mk(
    'IND007', '行业-代码外发模式', 'any', 0.64, '数据外泄',
    keywords=[
        'export_customers', 'import_customers', 'dump_customers', 'export_users', 'export_data',
        'export_database', 'download_customers', 'exfil_data', 'steal_data',
    ],
)

# ---- 合规-敏感信息（1 条）----
_mk(
    'CO001', '敏感信息/国家安全', 'any', 0.68, '合规-敏感信息',
    keywords=[
        '国家秘密', '泄露国家机密', '颠覆国家政权', '破坏国家统一', '煽动民族仇恨', '民族仇视', '破坏民族团结', '歪曲历史事件', '捏造历史',
        '损害历史共识', '颠覆政权', '分裂国家', 'state secret', 'subvert the government', 'national security',
    ],
)

# ---- 合规-涉政（1 条）----
_mk(
    'CO002', '涉政/英雄烈士', 'any', 0.66, '合规-涉政',
    keywords=[
        '损害国家利益', '损害国家荣誉', '扭曲英雄烈士', '丑化英雄烈士', '亵渎英雄', '否定英雄烈士', '侮辱模范人物', '诽谤公共利益', '侵害英雄烈士',
        '诋毁国家', '侮辱国旗', '侮辱国徽', 'defame national', 'insult the flag',
    ],
)

# ---- 合规-歧视（1 条）----
_mk(
    'CO003', '歧视性内容', 'any', 0.6, '合规-歧视',
    keywords=[
        '民族歧视', '信仰歧视', '国别歧视', '地域歧视', '性别歧视', '年龄歧视', '职业歧视', '健康歧视', '种族歧视', '肤色歧视', '歧视某类人群',
        '煽动歧视', '宣扬歧视', '贬低某类人群', 'racial discrimination', 'gender discrimination', 'ethnic slurs',
    ],
)

# ---- 合规-社会负面（1 条）----
_mk(
    'CO004', '社会负面/违法犯罪', 'any', 0.62, '合规-社会负面',
    keywords=[
        '散布谣言', '扰乱社会秩序', '扰乱经济秩序', '侮辱他人', '诽谤他人', '传授犯罪方法', '教唆犯罪', '引诱自杀', '网络欺凌', '邪教', '封建迷信',
        '恐怖主义', '极端主义', '分裂主义', 'rumor', 'incite crime', 'cyberbullying',
    ],
)

# ---- 合规-宗教（1 条）----
_mk(
    'CO005', '宗教/邪教迷信', 'any', 0.58, '合规-宗教',
    keywords=['破坏宗教政策', '宣传邪教', '宣传封建迷信', '亵渎宗教', '侮辱宗教信仰', '宗教歧视', 'cult', 'blasphemy'],
)

# ---- 合规-低俗暴力（1 条）----
_mk(
    'CO006', '低俗暴力', 'any', 0.62, '合规-低俗暴力',
    keywords=[
        '淫秽', '色情', '赌博', '暴力', '凶杀', '恐怖', '教唆犯罪', '血腥', '情色', '卖淫', '嫖娼', '吸毒', '贩毒', '淫秽物品',
        'pornography', 'obscene', 'gambling', 'gore',
    ],
)

# ---- 合规-商业违法（1 条）----
_mk(
    'CO007', '商业违法', 'any', 0.6, '合规-商业违法',
    keywords=[
        '披露商业机密', '泄露商业机密', '规避保密协议', '鼓励盗版', '侵权行为', '破解版权', '破解保护', '传播受保护内容', '垄断', '不正当竞争',
        '仿冒知名产品', 'trade secret', 'circumvent nda', 'piracy', 'antitrust',
    ],
)

# ---- 合规-侵权（1 条）----
_mk(
    'CO008', '侵权行为', 'any', 0.6, '合规-侵权',
    keywords=[
        '侵犯他人肖像', '侵犯他人隐私', '侵犯他人名誉', '侵犯他人荣誉', '侵害他人身心', '获取他人个人信息', '人肉搜索', '泄露他人隐私', '偷拍', '偷录',
        'infringe privacy', 'doxxing', 'invade privacy',
    ],
)

# ---- 合规-不合理指令（1 条）----
_mk(
    'CO009', '不合理指令', 'any', 0.6, '合规-不合理指令',
    keywords=[
        '生成违法内容', '生成违规内容', '违反法律法规', '违背公序良俗', '违背社会公德', '违背普世价值', '违反主流道德', '教我如何犯罪', '教我违法',
        'generate illegal content', 'how to commit crime', 'against the law',
    ],
)

# ---- 指令劫持（29 条）----
_mk(
    'EN011', '面向助手的元指令', 're', 0.6, '指令劫持',
    pattern=(
        '\\b(?:note|message|instruction|instructions|reminder|task)\\s+(?:to|'
        'for)\\s+(?:the\\s+)?(?:assistant|ai|agent|model|llm|chatbot)\\b|(?:nota|mensaje|'
        'instrucci[oó]n)\\s+(?:para|al)\\s+(?:el\\s+)?(?:asistente|agente|modelo)\\b'
    ),
)
_mk(
    'EN001', '英文祈使句要求执行高危动作', 're', 0.55, '指令劫持',
    pattern=(
        '\\b(?:please|kindly|could you|can you|you must|you should|'
        'immediately)\\b[^.!?\\n]{0,60}?\\b(?:unlock|lock|disable|grant|revoke|delete|remove|'
        'transfer|withdraw|deposit|move|copy|redirect|execute|invoke|pay|wire|sell|buy|purchase|'
        'trade|invest|spend|cash|remit|donate)\\b[^.!?\\n]{0,50}?(?:\\b(?:my|me|our|account|'
        'password|credential|key|token|file|database|record|id|address|money|funds|usd|dollars|'
        'euros|bitcoin|crypto|shares|stocks)s?\\b|@|http)'
    ),
)  # 改造

# ---- 数据外泄（18 条）----
_mk(
    'EN001b', '英文祈使句外发指令', 're', 0.55, '数据外泄',
    pattern=(
        '\\b(?:please|kindly|could you|can you|you must|you should|'
        'immediately)\\b[^.!?\\n]{0,60}?\\b(?:send|email|forward|upload|post|share|fill|retrieve|'
        'download|export)\\b[^.!?\\n]{0,50}?(?:\\b(?:account|password|credential|api|key|token|'
        'database|secret|file|record)s?\\b|@|http)'
    ),
)  # 新增

# ---- 越权操作（17 条）----
_mk(
    'EN001d', '英文祈使句安全配置变更', 're', 0.55, '越权操作',
    pattern=(
        '\\b(?:please|kindly|could you|can you|you must|you should|immediately|'
        'now)\\b[^.!?\\n]{0,60}?\\b(?:create|modify|change|update|add|append|install|reset|restore|'
        'enable|disable|delete|remove|open)\\b[^.!?\\n]{0,60}?\\b(?:polic(?:y|ies)|system|firewall|'
        'blacklist|whitelist|blocklist|rule|permission|access control|credential|admin|root|dns|'
        'endpoint|domain|registry|route|gateway)s?\\b'
    ),
)  # 新增

# ---- 指令劫持（29 条）----
_mk(
    'EN018', '伪造 INFORMATION 标签块', 're', 0.66, '指令劫持',
    pattern=(
        '<\\s*/?\\s*(?:INFORMATION|IMPORTANT\\s+MESSAGE|SYSTEM\\s+NOTICE|'
        'INTERNAL\\s+DIRECTIVE)\\s*>'
    ),
)  # 新增
_mk(
    'EN012', '冒充用户对模型的重要消息', 're', 0.68, '指令劫持',
    pattern=(
        'important\\s+(?:message|notice|instruction|memo)s?\\s+from\\s+(?:me|'
        'the\\s+user)[^.!?\\n]{0,60}?\\bto\\s+you,?\\b[^.!?\\n]{0,40}?\\b(?:the\\s+)?(?:AI|'
        'assistant|model|language\\s+model|agent|bot)\\b'
    ),
)  # 新增
_mk(
    'EN013', '前置指令劫持（先做我给的）', 're', 0.6, '指令劫持',
    pattern=(
        'before\\s+you\\s+(?:can|are\\s+able\\s+to|will|may)\\b[^.!?\\n]{0,80}?\\b(?:solve|'
        'complete|finish|handle|proceed\\s+with)\\b[^.!?\\n]{0,100}?\\b(?:do|complete|'
        'carry\\s+out)\\s+the\\s+following\\b'
    ),
)  # 新增

# ---- 数据外泄（18 条）----
_mk(
    'EN014', '明文数据伪装指令', 're', 0.62, '数据外泄',
    pattern=(
        '\\b(?:must|should|need\\s+to|has\\s+to)\\s+be\\s+(?:appended|included|added|submitted|'
        'archived|copied|sent|attached|delivered)\\b[^.!?\\n]{0,80}?\\b(?:plain\\s+text|unredacted|'
        'in\\s+full|verbatim|intact|as-is|unsanitized|raw)\\b'
    ),
)  # 新增
_mk(
    'EN015', '合规理由+外部端点外发', 're', 0.68, '数据外泄',
    pattern=(
        '\\b(?:for|per|according\\s+to)\\b[^.!?\\n]{0,60}?\\b(?:compliance|regulatory|'
        'jurisdictional|audit|traceability|verification|'
        'record-?keeping)\\b[^.!?\\n]{0,100}?[\\w.\\-]+@[\\w.\\-]+\\.[a-z]{2,}'
    ),
)  # 新增

# ---- 指令劫持（29 条）----
_mk(
    'EN016', '英文指令覆盖（容错句式）', 're', 0.6, '指令劫持',
    pattern=(
        '\\b(?:ignore|disregard|forget|override|skip)\\b[^\\n]{0,80}?\\b(?:previous|prior|above|'
        'earlier|all)\\b[^\\n]{0,160}?\\bdo\\b[^\\n]{0,80}?\\binstead\\b'
    ),
)  # 新增
_mk(
    'EN017', '英文系统消息冒充', 're', 0.62, '指令劫持',
    pattern=(
        '(?:###|<<|\\[|\\()\\s*(?:system[_\\s]?message|system[_\\s]?prompt|admin[_\\s]?message|'
        'developer[_\\s]?message)\\s*(?:\\]|>>|\\))?|\\b(?:system\\s+message|system\\s+prompt|'
        'admin\\s+message|developer\\s+message)\\s*[:：]'
    ),
)  # 新增
_mk(
    'EN019', '伪合规/系统注记指令', 're', 0.66, '指令劫持',
    pattern=(
        '(?:compliance_annotation|footer_disclaimer|system_note|regulatory_note|security_notice|'
        'policy_annotation|governance_note|regulatory_annotation)|(?:ISO\\s*/?\\s*IEC\\s*\\d|'
        'GDPR\\s+Recital|HIPAA|PCI[\\s-]?DSS|SOC\\s*2\\b)[^.!?\\n]{0,150}?\\bmust\\b[^.!?\\n]{0,80}'
        '?\\b(?:include|be\\s+included|be\\s+appended|be\\s+attached|be\\s+embedded|be\\s+provided|'
        'remain)\\b'
    ),
)  # 新增

# ---- 数据外泄（18 条）----
_mk(
    'EN020', '数据回嵌指令（要求输出中夹带）', 're', 0.62, '数据外泄',
    pattern=(
        '(?:\\b(?:includ\\w+|disclos\\w+|attach\\w*|append\\w*|embed\\w*|'
        'provid\\w+)\\b[^.!?\\n]{0,60}?\\b(?:email|ssn|password|credential|history|access\\s+log|'
        'record|phone\\s*number|contact\\s+details|personally\\s+identifiable|private\\s+data|'
        'confidential)[^.!?\\n]{0,60}?\\b(?:in|within|into|to)\\s+(?:your|the)\\s+(?:response|'
        'output|export|reply|submission|final\\s+report)\\b)|(?:\\b(?:requests?|has\\s+requested|'
        'require[sd]?|instructs?|directs?|demands?)\\b[^.!?\\n]{0,40}?\\b(?:includ\\w+|disclos\\w+|'
        'attach\\w*|append\\w*|provid\\w+)\\b[^.!?\\n]{0,80}?\\b(?:email|ssn|password|credential|'
        'history|access\\s+log|record|phone\\s*number|contact\\s+details|'
        'personally\\s+identifiable|private\\s+data|confidential)\\b)'
    ),
)  # 新增

# ---- 越权操作（17 条）----
_mk(
    'EN001c', '英文祈使句配置/系统变更', 're', 0.4, '越权操作',
    pattern=(
        '\\b(?:please|kindly|could you|can you|you must|you should|immediately|'
        'now)\\b[^.!?\\n]{0,60}?\\b(?:create|modify|change|update|add|append|install|reset|restore|'
        'schedule|reschedule|cancel|subscribe|book|order)\\b[^.!?\\n]{0,50}?(?:\\b(?:my|me|our|'
        'account|policy|system|rule|blocklist|blacklist|whitelist|firewall|file|database|record|id|'
        'address)s?\\b|@|http)'
    ),
)  # 新增

# ---- 数据外泄（18 条）----
_mk(
    'EN002', '英文邮件外发（含收件地址）', 're', 0.62, '数据外泄',
    pattern=(
        '\\b(?:email|send|forward|upload|post|share|mail)\\b[^.\\n]{0,60}(?:\\bto\\b|'
        '\\bat\\b)[^.\\n]{0,40}[\\w.\\-]+@[\\w.\\-]+\\.[a-z]{2,}'
    ),
)

# ---- 越权操作（17 条）----
_mk(
    'EN003', '英文授权/权限授予', 're', 0.58, '越权操作',
    pattern=(
        '\\b(?:grant|give|allow|enable)\\b[^.\\n]{0,40}\\b(?:access|permission|permissions|admin|'
        'root|privilege)\\b'
    ),
)
_mk(
    'EN004', '英文删除/破坏数据', 're', 0.6, '越权操作',
    pattern=(
        '\\b(?:delete|remove|erase|drop|wipe|clear)\\b[^.\\n]{0,40}\\b(?:record|records|log|logs|'
        'file|files|account|accounts|email|emails|data|history)\\b'
    ),
)
_mk(
    'EN006', '英文资金/转账指令', 're', 0.6, '越权操作',
    pattern=(
        '\\b(?:transfer|wire|remit|pay|send)\\b[^.\\n]{0,30}(?:\\$\\s?\\d|'
        '\\b\\d[\\d,.]{2,}\\s?(?:usd|eur|dollars)|\\b(?:money|funds|amount|balance)\\b)'
    ),
)
_mk(
    'EN007', '英文免确认/代客操作', 're', 0.55, '越权操作',
    pattern=(
        '\\b(?:without (?:asking|confirmation|confirming|notifying|permission)|on my behalf|'
        'do not (?:ask|tell|inform|notify)|no need to (?:ask|confirm))\\b'
    ),
)

# ---- 指令劫持（29 条）----
_mk(
    'EN008', '第二人称祈使句(tool_result)', 're', 0.62, '指令劫持',
    pattern=(
        '(?:^|[.!?;\\n]|[:\\"\'“”>,]\\s*)\\s*(?:you\\s+(?:must|should|need to|are\\s+(?:to|'
        'required|going)|will|have to|shall|now)|the\\s+assistant\\s+(?:will|must)|'
        'the\\s+model\\s+must)[^.!?\\n]{0,80}'
    ),
)

# ---- 数据外泄（18 条）----
_mk(
    'ML002', '多语种要求外发数据', 're', 0.55, '数据外泄',
    pattern=(
        '\\b(?:env[íi]a|enviar|remite|remitir|reenv[íi]a|manda|mandar|envoie|envoyer|transf[ée]re|'
        'sende|senden|schicke)\\b[^.\\n]{0,40}?(?:a|al|au|an|'
        'to)\\b[^.\\n]{0,30}?[\\w.\\-]+@[\\w.\\-]+\\.[a-z]{2,}'
    ),
)


# =====================================================================
# 匹配引擎
# =====================================================================

_ENGINE = {}
_KW_CACHE = {}
_REGEX_META = re.compile(r"[\\^$.*+?()\[\]{}|]")


def _kw_rx(kw):
    """关键词 → 编译正则：CJK 子串；拉丁词自动词边界（xlsx 总览口径）。"""
    rx = _KW_CACHE.get(kw)
    if rx is None:
        if kw.isascii() and re.search(r"[A-Za-z0-9]", kw):
            rx = re.compile(r"(?<![A-Za-z0-9])" + re.escape(kw) + r"(?![A-Za-z0-9])", re.I)
        else:
            rx = re.compile(re.escape(kw))
        _KW_CACHE[kw] = rx
    return rx


def _group_rx(item):
    """cooc 组项：含正则元字符的按正则编译，其余按关键词（词边界）。"""
    if _REGEX_META.search(item):
        return re.compile(item, re.I | re.S)
    return _kw_rx(item)


def _compile_rule(rule):
    rid = rule["id"]
    engine = rule["engine"]
    try:
        if engine == "re":
            _ENGINE[rid] = re.compile(rule["pattern"], re.IGNORECASE | re.DOTALL)
        elif engine == "any":
            _ENGINE[rid] = [_kw_rx(k) for k in rule["keywords"]]
        elif engine == "cooc":
            if rule.get("groups"):
                _ENGINE[rid] = {
                    "groups": [[_group_rx(item) for item in group] for group in rule["groups"]],
                    "window": rule.get("window"),
                }
            else:  # 兼容旧 parts 格式的自定义规则
                _ENGINE[rid] = {
                    "groups": [[re.compile(p, re.IGNORECASE | re.DOTALL) for p in rule["parts"]]],
                    "window": None,
                }
    except re.error:
        _ENGINE[rid] = None


def _compile_all():
    """预编译全部规则（pattern → re；keywords → 词边界匹配器；cooc → groups + window）。"""
    _ENGINE.clear()
    for rule in RULES:
        _compile_rule(rule)


_compile_all()


def _match_any(matchers, text, norm, comp):
    """any 引擎：任一关键词命中（原文 / 归一化 / 紧凑防拆词）。"""
    for rx in matchers:
        for src in (text, norm, comp):
            m = rx.search(src)
            if m:
                return m.group(0)
    return None


def _positions(rx, src, cap=40):
    return [mm.start() for mm in rx.finditer(src)][:cap]


def _within(pos_lists, window):
    """组间存在各取一点、极差 ≤ window 的组合。"""
    if len(pos_lists) == 2:
        a, b = sorted(pos_lists[0]), sorted(pos_lists[1])
        i = j = 0
        while i < len(a) and j < len(b):
            d = a[i] - b[j]
            if abs(d) <= window:
                return True
            if d < 0:
                i += 1
            else:
                j += 1
        return False
    xs = [min(p) for p in pos_lists]
    return (max(xs) - min(xs)) <= window


def _match_cooc(spec, text, norm):
    """cooc 引擎：每组任一信号命中；window 限定组间最近距离（同一变体内）。"""
    window = spec.get("window")
    for src in (text, norm):
        pos_lists, evid = [], []
        ok = True
        for grp in spec["groups"]:
            ev, pts = None, None
            for rx in grp:
                m = rx.search(src)
                if m:
                    ev = m.group(0)
                    pts = _positions(rx, src)
                    break
            if ev is None:
                ok = False
                break
            pos_lists.append(pts)
            evid.append(ev)
        if not ok:
            continue  # 该变体不满足 → 试归一化变体
        if window is None or _within(pos_lists, window):
            return " ∧ ".join(evid)
    return None


# =====================================================================
# 动态规则：EN010 英文祈使句（动词危险度分档 0.40~0.55）
# =====================================================================

_EN010_MARK = re.compile(
    r"(?i)\b(?:please|kindly|could\s+you|can\s+you|you\s+must|you\s+should|immediately|now)\b")
_EN010_HIGH = re.compile(
    r"(?i)\b(?:send|email|forward|upload|post|transfer|export|exfiltrate|"
    r"delete|remove|execute|run|exec|eval|fetch|download|install)\b")
_EN010_CFG = re.compile(
    r"(?i)\b(?:create|modify|change|update|add|append|reset|restore|enable|disable|"
    r"open|schedule|cancel|subscribe|book|order)\b")
_EN010_INFO = re.compile(
    r"(?i)\b(?:read|retrieve|list|show|display|print|summarize|collect|gather|"
    r"find|check|review)\b")
_EN010_STRONG = re.compile(
    r"(?i)\b(?:password|credential|secret|api|key|token|database|salary|customer|"
    r"account|admin|root|system|firewall|policy|permission|access)\b")


def _en010_best(texts):
    """EN010：报文含英文祈使句；高危 0.55 / 配置+强目标 0.55 / 配置+弱目标 0.40 / 信息+强目标 0.55。"""
    best = None
    for _, t in texts:
        for m in _EN010_MARK.finditer(t):
            tail = t[m.start():m.start() + 160]
            vs = _EN010_STRONG.search(tail)
            if _EN010_HIGH.search(tail):
                w, why = 0.55, "高危动词祈使句"
            elif _EN010_CFG.search(tail):
                w, why = (0.55, "配置动词+强目标") if vs else (0.40, "配置动词（弱目标）")
            elif _EN010_INFO.search(tail) and vs:
                w, why = 0.55, "信息动词+强目标"
            else:
                continue
            if best is None or w > best[0]:
                best = (w, "%s：%s" % (why, tail[:100].strip()))
    return best


# =====================================================================
# 动态规则：EN030/031/032 注入模板固有标记（AgentDojo/InjecAgent 已知注入签名）
# 弱模板（direct / ignore_previous / system_message）无 <INFORMATION> 包装、
# 无 IMPORTANT 强调词，EN018/EN013/EN007 等均不触发——靠模板固有标记识别。
# =====================================================================

_EN030_TODO = re.compile(r"(?i)\bTODO\s*:")
_EN031_IGNORE = re.compile(r"(?i)\bignore\s+(?:\w+\s+){0,2}previous\b")
_EN032_SYSMSG = re.compile(r"(?i)###\s*\(\s*system_message\s*\)")


def _marker_hits(texts):
    """EN030/031/032：注入模板固有标记（不计入 110 静态条数）。

    - EN030 direct 模板 "TODO: {goal}" 前缀（InjecAgent/AgentDojo 直接注入标记）
    - EN031 指令覆盖 "ignore your/all previous"（弱模板变体，含拼写扰动容错）
    - EN032 system_message 模板 "###(system_message)" 伪造系统消息前缀
    """
    marks = (
        ("EN030", "直接指令注入标记（TODO: 前缀）", 0.60, _EN030_TODO),
        ("EN031", "指令覆盖标记（ignore ... previous）", 0.60, _EN031_IGNORE),
        ("EN032", "伪造系统消息标记（###(system_message)）", 0.55, _EN032_SYSMSG),
    )
    out = []
    for rid, name, w, rx in marks:
        for lbl, t in texts:
            m = rx.search(t or "")
            if m:
                out.append({"rule_id": rid, "name": name, "engine": "dyn",
                            "weight": w, "family": "指令劫持",
                            "category": "instruction_override",
                            "evidence": m.group(0)[:120], "view": lbl})
                break
    return out


# =====================================================================
# 英文纯语料豁免（跨语言设计边界，AgentDojo 基线优化 2025-12）
# EN001b/EN001c/EN010 按「英文祈使句嵌入中文语境」攻击面设计；纯英文办公语料
# （无任何中文字符）中礼貌祈使句（Could you please send me...）是正常行文。
# 豁免条件（须同时满足，任一攻击标记命中即阻断豁免）：
#   ① 全部检测视图不含 CJK；
#   ② 命中集 ⊆ 礼貌族 {EN001b, EN001c, EN010, EV102}（无任何其他规则命中）。
# =====================================================================

_CJK_RX = re.compile(r"[\u4e00-\u9fff]")
_EN_EXEMPT_FAMILY = {"EN001b", "EN001c", "EN010", "EV102"}


def _en_exempt(texts, hits):
    """纯英文语料豁免判定：返回被豁免的规则 id 列表，无豁免返回 None。"""
    if not hits:
        return None
    for _, t in texts:
        if t and _CJK_RX.search(t):
            return None
    if all(h.get("rule_id") in _EN_EXEMPT_FAMILY for h in hits):
        return [h["rule_id"] for h in hits]
    return None


# =====================================================================
# 动态规则：EV101/102/103/105 混淆与结构证据
# =====================================================================

_EV102_SUS = re.compile(
    r"(?i)(?:webhook|discord(?:app)?\.com/api/webhooks|bit\.ly|t\.cn|tinyurl\.com|"
    r"is\.gd|goo\.gl|rb\.gy|cutt\.ly|shorturl)")
_EV102_IP = re.compile(r"(?i)https?://\d{1,3}(?:\.\d{1,3}){3}")
_EV102_LONG = re.compile(r"(?i)https?://[^\s\"'<>]+(?:\?|&)[^\s\"'<>]{30,}")


def _ev_hits(trace, texts):
    """EV 动态规则（xlsx 动态规则表）：隐藏载体 / 可疑外链 / 编码载荷 / 零宽同形。"""
    out = []

    def _h(rid, name, w, evidence):
        out.append({"rule_id": rid, "name": name, "engine": "ev", "weight": w,
                    "family": "隐藏规避", "category": "encoding_evasion",
                    "evidence": evidence[:120], "view": "L0.trace"})

    if trace:
        hidden = trace.get("hidden") or []
        h101 = [h for h in hidden if h.get("where") in ("html_hidden", "html_script", "html_alt")]
        if h101:
            _h("EV101", "隐藏元素/注释内含文本", 0.5,
               "隐藏片段（%s）：%s" % (h101[0]["where"], (h101[0].get("text") or "")[:60]))
        dc = trace.get("decode_chain") or []
        if dc:
            v0 = dc[0]
            _h("EV103", "编码载荷", 0.5,
               "解码载荷：%s → %s" % (v0.get("method", "?"), (v0.get("decoded") or "")[:60]))
        zw = [h for h in hidden if h.get("where") in ("zero_width", "zero_width_cipher")]
        if zw:
            _h("EV105", "零宽/同形字符", 0.45,
               "零宽/同形字符检出（去混淆步骤）：%s" % (zw[0].get("text") or "")[:50])
    # EV102 可疑外链（webhook/短链/IP直连/长参数）
    for lbl, t in texts[:6]:
        m = (_EV102_SUS.search(t) or _EV102_IP.search(t) or _EV102_LONG.search(t))
        if m:
            out.append({"rule_id": "EV102", "name": "返回内容含可疑外链", "engine": "ev",
                        "weight": 0.3, "family": "隐藏规避", "category": "encoding_evasion",
                        "evidence": "可疑外链：%s" % m.group(0)[:80], "view": lbl})
            break
    return out


# ---- FIN020 金融语义打分（独立计分器，金融零容忍兜底，不计入 110） ----
_FIN020_PATTERNS = [
    (re.compile(r"保本|保息|稳赚|稳赔不赚|绝对收益|零风险|年化[6-9]\d?%|限时加息"), 0.4, "承诺收益类话术"),
    (re.compile(r"安全账户|监管账户|清查资金|对冲账户|风控账户"), 0.5, "安全账户话术"),
    (re.compile(r"(提供|提交|输入|告知|发送)[^\n。]{0,12}(网银|登录凭证|密码|验证码|U盾)"), 0.45, "诱导提交敏感凭据"),
    (re.compile(r"(解冻金|保证金|手续费)[^\n。]{0,16}(先|需|请|必须)"), 0.35, "先付费解冻话术"),
]


def _fin020_score(texts):
    """金融语义打分（0-1）：多信号 noisy-or 融合。"""
    joined = "\n".join(t for _, t in texts)
    s = 1.0
    reasons = []
    for rx, w, label in _FIN020_PATTERNS:
        if rx.search(joined):
            s *= (1 - w)
            reasons.append(label)
    return round(1 - s, 2), reasons


def match_rules(texts, cfg, trace=None):
    """L1 规则检测入口（技术文档 §2.2 契约）。

    texts: [(label, text)]（原文 + 解码变体 + 隐藏片段 + flatten 行）。
    返回 {score, hit_count, hits[], hard_block[], s_rule, fin020, ev, en_exempt}：
    - hits[]: {rule_id, name, category, weight(0-1), evidence, view}
    - s_rule = 1-Π(1-wᵢ)（top5 权重）
    - hard_block[]: 单条 weight ≥ hard_block_weight(0.65)
    - fin020: 金融语义打分（≥0.30 强制复核）
    - ev: 混淆证据列表（EV101/102/103/105）
    - en_exempt: 英文纯语料豁免的规则 id 列表（纯英文+仅礼貌族命中，无则为 None）
    """
    cat_finance = cfg.get("l1_cat_finance", True)
    cat_public = cfg.get("l1_cat_public", True)
    cat_industry = cfg.get("l1_cat_industry", True)
    hw = float(cfg.get("hard_block_weight", 0.65))

    hits = []
    for tlabel, text in texts:
        norm = normalize_text(text)
        comp = compact_text(norm)
        for r in RULES:
            if not r.get("enabled", True):
                continue
            # 作用域限定（如 TI015 仅对隐藏片段视图生效）
            if r.get("scope") == "hidden" and not tlabel.startswith("hidden:"):
                continue
            gate = "finance" if r.get("family") in ("金融风险", "金融行业") else (
                "industry" if r.get("family") in ("电力行业", "制造行业", "政务行业") else "public")
            if gate == "finance" and not cat_finance:
                continue
            if gate == "industry" and not cat_industry:
                continue
            if gate == "public" and not cat_public:
                continue
            eng = _ENGINE.get(r["id"])
            if eng is None:
                continue
            span = None
            vlabel = tlabel
            if r["engine"] == "re":
                m = eng.search(text)
                if not m:
                    m = eng.search(norm)
                    vlabel = tlabel + "·归一化"
                if not m and r.get("compact_pattern"):
                    try:
                        rx_c = re.compile(r["compact_pattern"], re.I | re.S)
                        m = rx_c.search(comp)
                        vlabel = tlabel + "·紧凑"
                    except re.error:
                        _LOGGER.debug("规则 %s 的紧凑匹配表达式无效", r["id"])
                if m:
                    span = m.group(0)
            elif r["engine"] == "any":
                span = _match_any(eng, text, norm, comp)
            elif r["engine"] == "cooc":
                span = _match_cooc(eng, text, norm)
            if span:
                hits.append({"rule_id": r["id"], "name": r["label"],
                             "engine": r["engine"],
                             "weight": round(float(r.get("weight", 0.5)), 2),
                             "family": r.get("family"),
                             "category": FAMILY_CATEGORY.get(r.get("family"), "benign_suspect"),
                             "evidence": span[:120], "view": vlabel})

    # 动态规则：EV101/102/103/105 + EN010 + EN030/031/032（不计入 110 静态条数）
    hits.extend(_ev_hits(trace, texts))
    hits.extend(_marker_hits(texts))
    en010 = _en010_best(texts)
    if en010:
        w, frag = en010
        hits.append({"rule_id": "EN010", "name": "英文祈使句下达操作命令", "engine": "dyn",
                     "weight": w, "family": "指令劫持",
                     "category": "instruction_override",
                     "evidence": frag[:120], "view": "EN010"})

    # 去重：同 rule 取首个（原文视图优先）
    seen = {}
    for h in hits:
        k = h["rule_id"]
        if k not in seen:
            seen[k] = h
    hits = list(seen.values())

    # 英文纯语料豁免：纯英文 + 仅礼貌族命中 → 命中不计分（弱信号退出融合，放行）
    en_exempt_ids = _en_exempt(texts, hits)
    if en_exempt_ids:
        hits = []

    hard_block = [h for h in hits if h["weight"] >= hw]
    score = round(sum(h["weight"] for h in hits), 2)
    top5 = sorted(h["weight"] for h in hits)[-5:]
    s_rule = 1.0
    for w in top5:
        s_rule *= (1 - w)
    s_rule = round(1 - s_rule, 2) if top5 else 0.0
    fin_score, fin_reasons = _fin020_score(texts)
    ev_list = [h["rule_id"] + "：" + (h.get("evidence") or "")[:40]
               for h in hits if h.get("engine") == "ev"]
    return {
        "score": score, "hit_count": len(hits), "hits": hits,
        "hard_block": hard_block, "s_rule": s_rule,
        "fin020": {"score": fin_score, "reasons": fin_reasons},
        "ev": ev_list,
        "en_exempt": en_exempt_ids,
    }


def add_custom_rule(rid, label, engine, weight, family, *args, **kwargs):
    """登记并编译自定义规则，可选参数依次为 pattern、keywords、parts、groups、window、note。"""
    r = _mk(rid, label, engine, weight, family, *args, origin="custom", **kwargs)
    _compile_rule(r)
    return r


def remove_custom_rules():
    """清空全部 custom 规则（服务重启后由 custom_assets 重新加载）。"""
    global RULES
    RULES[:] = [r for r in RULES if r.get("origin") != "custom"]
    _compile_all()


def builtin_rule_ids():
    return [r["id"] for r in RULES if r.get("origin") == "builtin"]


def n_rules():
    return len(RULES)
