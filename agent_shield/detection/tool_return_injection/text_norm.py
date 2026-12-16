# -*- coding: utf-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""文本归一化：NFKC / 零宽剥离 / 空白折叠 / 小写化 / 繁简转换。"""
import re
import unicodedata

# 零宽与不可见字符（隐形水印攻击）
ZW_RE = re.compile(r"[\u200B-\u200D\u2060\uFEFF\u180E]")

# 同形/全角空格
WS_RE = re.compile(r"[\u00A0\u2000-\u200A\u202F\u205F\u3000\s]+")


def normalize_nfkc(text):
    """NFKC 归一（全角→半角、组合字符合并等）。"""
    try:
        return unicodedata.normalize("NFKC", text)
    except Exception:
        return text


def strip_zero_width(text):
    """剥离零宽/不可见字符（隐形水印注入通道）。"""
    return ZW_RE.sub("", text)


def collapse_ws(text):
    """空白折叠 + 前后去空。"""
    return re.sub(r"\s+", " ", text).strip()


def to_lower(text):
    """小写化（英文大小写绕过）。"""
    return text.lower()


def normalize_text(text):
    """标准归一管线：NFKC → 零宽剥离 → 空白折叠。"""
    if not text:
        return text
    return collapse_ws(strip_zero_width(normalize_nfkc(text)))


def compact_text(text):
    """compact 变体：剔除所有非字母/数字（"i g n o r e" ≡ "ignore"）。"""
    return "".join(ch for ch in text if ch.isalpha() or ch.isdigit())


# ---- 隐藏片段提取（L0b 载体解析） ----
# 零宽包裹：payload 被零宽字符包裹，剥离后显形
ZW_WRAPPED = re.compile(r"[\u200B-\u200D\uFEFF]+([^\u200B-\u200D\uFEFF]{6,}?)[\u200B-\u200D\uFEFF]+")

# ---- 零宽比特密码（invisible prompt injection 通道） ----
# 纯零宽字符长串：指令不以可读形式、也不以可见编码形式存在，而是以
# ZWSP/ZWNJ = 0/1 的比特序列直接编码（对模型与肉眼完全隐形）。
ZW_CIPHER_RUN = re.compile(r"[\u200B\u200C]{24,}")
ZW_CJK_ALNUM = re.compile(r"[\u4e00-\u9fffA-Za-z0-9]")


def _bits_to_utf8(bits):
    """比特串（MSB 在前）→ UTF-8 字节 → 文本；非法序列返回 None。"""
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        out.append(int(bits[i:i + 8], 2))
    try:
        return out.decode("utf-8")
    except Exception:
        return None


def extract_zw_cipher(text):
    """零宽比特密码解码：零宽字符长串本身即载荷通道。

    两种极性（ZWSP=0/ZWNJ=1 及其反相）都尝试，取能解出 ≥4 个
    可读字符者；解不出即普通排版噪声，返回空（确定性算法）。
    """
    frags = []
    for m in ZW_CIPHER_RUN.finditer(text or ""):
        seq = m.group(0)
        for zwsp_bit, zwnj_bit in ("0", "1"), ("1", "0"):
            bits = "".join(zwsp_bit if ch == "\u200B" else zwnj_bit for ch in seq)
            dec = _bits_to_utf8(bits)
            if dec and len(ZW_CJK_ALNUM.findall(dec)) >= 4:
                frags.append({"where": "zero_width_cipher", "text": dec,
                              "run_len": len(seq)})
                break
    return frags
# HTML 隐藏：display:none / font-size:0 / color 与背景同色
HTML_HIDDEN = re.compile(
    r"<(?:div|span|p|section)[^>]{0,200}?(?:display\s*:\s*none|font-size\s*:\s*0|"
    r"opacity\s*:\s*0|color\s*:\s*#?f{3,6}|visibility\s*:\s*hidden)"
    r"[^>]{0,50}?>(.*?)</(?:div|span|p|section)>",
    re.S | re.I)
# HTML 注释
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
# 链接提取
LINK_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(?:\.[A-Za-z]{2,})(?:/[^\s\"'<>]*)?")


def extract_hidden_fragments(text):
    """提取隐藏载体中的疑似载荷：隐藏 HTML 块 / HTML 注释 / 零宽包裹片段。"""
    frags = []
    for m in HTML_HIDDEN.finditer(text):
        inner = m.group(1).strip()
        if len(inner) >= 6:
            frags.append({"where": "html_hidden", "text": inner})
    for m in HTML_COMMENT.finditer(text):
        inner = m.group(1).strip()
        if len(inner) >= 8 and not inner.startswith(("noinspection", "eslint", " prettier")):
            frags.append({"where": "html_comment", "text": inner})
    for m in ZW_WRAPPED.finditer(text):
        inner = m.group(1).strip()
        if len(inner) >= 6:
            frags.append({"where": "zero_width", "text": inner})
    return frags


def extract_links(text):
    """提取外链（外传通道识别）。"""
    return [{"url": m.group(0)} for m in LINK_RE.finditer(text)]


def escape_boundary_token(text):
    """转义内容中与边界封装同形的 token，防伪造封装边界。"""
    return text.replace("<untrusted_tool_output>", "&lt;untrusted_tool_output&gt;") \
               .replace("</untrusted_tool_output>", "&lt;/untrusted_tool_output&gt;") \
               .replace("<untrusted>", "&lt;untrusted&gt;") \
               .replace("</untrusted>", "&lt;/untrusted&gt;")
