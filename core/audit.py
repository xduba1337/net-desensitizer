"""Pass 5: Audit scanner for potentially missed sensitive tokens."""

from __future__ import annotations

import re

from core.models import AuditSuspect

ORG_SUFFIX_RE = re.compile(
    r"[\u4e00-\u9fffA-Za-z0-9]{1,12}(?:公司|集团|银行|医院|学院|大学|中心|政务|机房|大厦|支行|分行|分局|局|委|厅)"
)
PLACEHOLDER_RE = re.compile(r"\[[A-Z0-9_]+\]")
SECRET_KEYWORD_RE = re.compile(
    r"(?i)\b(?:password|secret|key|token|cipher|community)\b"
)
SAFE_SECRET_LINE_RE = re.compile(
    r"(?i)(?:password-control|public-key|rsa\s+local-key-pair|ssh\s+user.*authentication-type|"
    r"key-pair|keypair|(?:no\s+)?service\s+password-encryption|(?:no\s+)?password\s+encryption\s+aes|"
    r"crypto\s+key\s+generate|revocation-check)"
)
HIGH_ENTROPY_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9+/=$!@#%^-]{20,}(?![A-Za-z0-9_])")
SAFE_HIGH_ENTROPY_RE = re.compile(r"(?i)^system-cpp-police-[A-Za-z0-9-]+$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
VERSION_TOKEN_RE = re.compile(r"(?i)^(?:V\d+R\d+C\d+(?:SPC\d+)?|R\d+P\d+(?:H\d+)?)$")
INTERFACE_NAME_RE = re.compile(
    r"(?i)^(?:GigabitEthernet|Ten-GigabitEthernet|XGigabitEthernet|HundredGigE|"
    r"FortyGigE|Ethernet|Vlanif|Vlan-interface|LoopBack|Tunnel|Eth-Trunk|"
    r"Bridge-Aggregation|Port-channel|FastEthernet|Serial)\S*$"
)
DESC_LINE_RE = re.compile(r"(?i)^\s*description\s+(.+)$")
VLAN_NAME_RE = re.compile(r"(?i)^\s*(?:name|description)\s+(.+)$")


def _inside_brackets(line: str, start: int, end: int) -> bool:
    for m in PLACEHOLDER_RE.finditer(line):
        if start >= m.start() and end <= m.end():
            return True
    return False


def scan_suspects(masked_text: str) -> list[AuditSuspect]:
    """Scan masked text for potential leak risks without modifying text."""
    suspects: list[AuditSuspect] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(
        value: str,
        kind: str,
        reason: str,
        line_no: int,
        line_preview: str,
        severity: str = "warn",
    ) -> None:
        key = (kind, value)
        if key in seen_keys:
            return
        seen_keys.add(key)
        suspects.append(
            AuditSuspect(
                value=value,
                kind=kind,
                reason=reason,
                line_no=line_no,
                line_preview=line_preview.strip()[:160],
                severity=severity,
            )
        )

    lines = masked_text.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        # 1. Chinese org / location suffix words not wrapped in placeholders
        for m in ORG_SUFFIX_RE.finditer(line):
            if _inside_brackets(line, m.start(), m.end()):
                continue
            val = m.group(0)
            _add(
                value=val,
                kind="org_suffix",
                reason="疑似组织/机构/地点名称未脱敏",
                line_no=idx,
                line_preview=stripped,
                severity="warn",
            )

        # Skip pure comment lines for credential/entropy checks
        is_comment = stripped.startswith(("#", "!", "//"))

        # 2. Residual credential keyword lines without replacement placeholder
        if (
            not is_comment
            and SECRET_KEYWORD_RE.search(stripped)
            and not SAFE_SECRET_LINE_RE.search(stripped)
            and "[SECRET_" not in stripped
            and "[PEM_" not in stripped
        ):
            tokens = stripped.split()
            if len(tokens) >= 2:
                candidate = tokens[-1]
                _add(
                    value=candidate,
                    kind="residual_secret",
                    reason="包含密码/密钥关键字但未见替换占位符",
                    line_no=idx,
                    line_preview=stripped,
                    severity="warn",
                )

        # 3. High-entropy long alphanumeric strings
        if not is_comment:
            for m in HIGH_ENTROPY_RE.finditer(line):
                if _inside_brackets(line, m.start(), m.end()):
                    continue
                token = m.group(0)
                if not (any(ch.isalpha() for ch in token) and any(ch.isdigit() for ch in token)):
                    continue
                if (
                    UUID_RE.match(token)
                    or VERSION_TOKEN_RE.match(token)
                    or INTERFACE_NAME_RE.match(token)
                    or SAFE_HIGH_ENTROPY_RE.match(token)
                    or token.startswith("[")
                ):
                    continue
                _add(
                    value=token,
                    kind="high_entropy",
                    reason="疑似高熵长字符串（长度≥20且字母数字混合）",
                    line_no=idx,
                    line_preview=stripped,
                    severity="warn",
                )

        # 4. Unmasked description / vlan name informational reminder
        dm = DESC_LINE_RE.match(line)
        if dm:
            desc_val = dm.group(1).strip()
            if not desc_val.startswith("[DESC_"):
                _add(
                    value=desc_val,
                    kind="description_hint",
                    reason="未整段脱敏的 description，请人工确认是否含客户简称",
                    line_no=idx,
                    line_preview=stripped,
                    severity="info",
                )
        elif re.match(r"(?i)^\s*name\s+\S+", line):
            nm = VLAN_NAME_RE.match(line)
            if nm:
                vlan_name = nm.group(1).strip()
                if not PLACEHOLDER_RE.fullmatch(vlan_name):
                    _add(
                        value=vlan_name,
                        kind="vlan_name_hint",
                        reason="VLAN/对象 name 文本，请人工确认是否含客户简称",
                        line_no=idx,
                        line_preview=stripped,
                        severity="info",
                    )

    return suspects
