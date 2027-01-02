# PURPOSE: OWASP LLM06 mitigation - redact credentials and PII.
# Extracted from portfolio-harness for standalone SCP package.

from __future__ import annotations

import re
import unicodedata

# RFC-ish bounds (avoid catastrophic backtracking on long almost-email strings).
_EMAIL_LOCAL_MAX = 64
_EMAIL_DOMAIN_MAX = 253


def _is_email_local_char(c: str) -> bool:
    o = ord(c)
    if c.isalnum():
        return True
    return c in "._%+-"


def _is_domain_label_char(c: str) -> bool:
    return c.isalnum() or c == "-"


def _try_email_span_at(text: str, at: int) -> tuple[int, int] | None:
    """If text[at] is '@', return (start, end_exclusive) for a bounded email-like span, else None."""
    if at < 0 or at >= len(text) or text[at] != "@":
        return None
    lo = max(0, at - _EMAIL_LOCAL_MAX)
    start = at
    while start > lo and _is_email_local_char(text[start - 1]):
        start -= 1
    if start == at:
        return None
    end = at + 1
    hi = min(len(text), at + 1 + _EMAIL_DOMAIN_MAX)
    while end < hi:
        c = text[end]
        if c == ".":
            if end + 1 >= len(text) or not _is_domain_label_char(text[end + 1]):
                break
            end += 1
            continue
        if _is_domain_label_char(c):
            end += 1
            continue
        break
    if end <= at + 1:
        return None
    domain = text[at + 1 : end]
    if "." not in domain:
        return None
    labels = domain.split(".")
    if not labels or any(not lbl for lbl in labels):
        return None
    tld = labels[-1]
    if len(tld) < 2 or not tld.isalpha():
        return None
    return (start, end)


def _mask_emails_linear(text: str) -> str:
    if "@" not in text:
        return text
    out: list[str] = []
    last = 0
    i = 0
    while i < len(text):
        if text[i] != "@":
            i += 1
            continue
        span = _try_email_span_at(text, i)
        if span is None:
            i += 1
            continue
        s, e = span
        out.append(text[last:s])
        out.append("[EMAIL_REDACTED]")
        last = e
        i = e
    out.append(text[last:])
    return "".join(out)


REDACT_PATTERNS = [
    (re.compile(r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?[^\s"\']+["\']?', re.IGNORECASE), r"\1=[REDACTED]"),
    (re.compile(r'(?i)\b(api_key|apikey|secret)\b\s*[:=]\s*["\']?[^\s"\']+["\']?', re.IGNORECASE), r"\1=[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[a-zA-Z0-9._-]{20,}"), "Bearer [REDACTED]"),
    (re.compile(r'(?i)(token|key)\s*[:=]\s*["\']?[a-zA-Z0-9._-]{16,}["\']?', re.IGNORECASE), r"\1=[REDACTED]"),
    (re.compile(r"(?i)AWS_ACCESS_KEY_ID\s*=\s*\S+"), "AWS_ACCESS_KEY_ID=[REDACTED]"),
    (re.compile(r"(?i)AWS_SECRET_ACCESS_KEY\s*=\s*\S+"), "AWS_SECRET_ACCESS_KEY=[REDACTED]"),
    (re.compile(r"postgres://[^\s\"']+"), "postgres://[REDACTED]"),
    (
        re.compile(r"-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----"),
        "-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----",
    ),
    # Typed PEM private keys (RSA, EC, DSA, OPENSSH, ENCRYPTED, ...), masked whole. A block
    # with no END marker (cut-off content) is masked to the end of the text.
    (
        re.compile(
            r"-----BEGIN ([A-Z0-9]+(?: [A-Z0-9]+)* )?PRIVATE KEY-----"
            r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[\s\S]*\Z)"
        ),
        lambda m: "-----BEGIN %sPRIVATE KEY-----\n[REDACTED]\n-----END %sPRIVATE KEY-----"
        % (m.group(1) or "", m.group(1) or ""),
    ),
    # Bare provider tokens: no keyword nearby is needed.
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[AWS_KEY_REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}"), "[GITHUB_TOKEN_REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,255}"), "[GITHUB_TOKEN_REDACTED]"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), "[GITLAB_TOKEN_REDACTED]"),
    (re.compile(r"\bxox[abposre]-[A-Za-z0-9-]{10,}"), "[SLACK_TOKEN_REDACTED]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}"), "[STRIPE_KEY_REDACTED]"),
    (re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"), "sk-[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "sk-[REDACTED]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "[JWT_REDACTED]",
    ),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), "[GOOGLE_KEY_REDACTED]"),
    (re.compile(r"\bsk-[a-zA-Z0-9]{20,}\b"), "sk-[REDACTED]"),
    (re.compile(r"\bSSN:\s*\d{3}-\d{2}-\d{4}\b"), "SSN: [REDACTED]"),
]


# The mask checker plants this shape at runtime. The prefix is concatenated
# so this source file does not contain a token literal.
_PERSONAL_TOKEN = re.compile(
    "(?<![A-Za-z0-9])" + "".join(("gh", "p_")) + "[A-Za-z0-9]{36}(?![A-Za-z0-9])"
)


def _strip_format_chars(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def _mask_patterns(text: str) -> str:
    result = text
    for pattern, replacement in REDACT_PATTERNS:
        result = pattern.sub(replacement, result)
    return _mask_emails_linear(result)


def _has_credential_pattern(text: str) -> bool:
    if _PERSONAL_TOKEN.search(text):
        return True
    for pattern, _replacement in REDACT_PATTERNS:
        if pattern.search(text):
            return True
    return False


def mask(text: str) -> str:
    normalized = _strip_format_chars(text)
    if normalized != text and _has_credential_pattern(normalized):
        return _mask_patterns(normalized)
    return _mask_patterns(text)


def has_secrets(text: str) -> bool:
    """True when credential text is visible.

    Email addresses alone do not count. mask() still redacts those.
    The personal-token shape is included so a value built at runtime fails
    the mask checker. Zero-width and other format characters are ignored so
    a split credential is still treated as visible.
    """
    if _has_credential_pattern(text):
        return True
    normalized = _strip_format_chars(text)
    return normalized != text and _has_credential_pattern(normalized)
