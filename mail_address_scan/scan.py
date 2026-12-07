"""Classify one address-header value as plain form or a single check id."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

CHECK_IDS = (
    "comment",
    "quoted-special",
    "quoted-local",
    "not-single",
    "domain-shape",
    "not-plain",
)

QUOTE_SPECIALS = set('<>@,;:()\\\r\n')
C0_DEL = set(chr(i) for i in range(32)) | {chr(127)}

ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]"
LOCAL_RE = re.compile(r"^" + ATEXT + r"+(?:\." + ATEXT + r"+)*$")
LABEL_RE = re.compile(r"^[A-Za-z0-9-]+$")
UNQUOTED_DISPLAY_RE = re.compile(r"^[A-Za-z0-9 .'-]*[A-Za-z0-9.'-][A-Za-z0-9 .'-]*$")
QUOTED_DISPLAY_INNER_RE = re.compile(r"^[^\"\\<>@,;:()\r\n\x00-\x1f\x7f]+$")
MAX_DISPLAY_CHARS = 60


def is_ignored(value: str) -> bool:
    if value == "" or value.startswith("#"):
        return True
    return all(ch in " \t" for ch in value)


def format_display(value: str) -> str:
    slice_ = value[:MAX_DISPLAY_CHARS]
    parts: List[str] = []
    for ch in slice_:
        code = ord(ch)
        if code < 32 or code == 127:
            parts.append("\\x{:02x}".format(code))
        else:
            parts.append(ch)
    return "".join(parts)


def _is_plain_domain(domain: str) -> bool:
    if not domain:
        return False
    labels = domain.split(".")
    return all(LABEL_RE.match(lab) is not None for lab in labels)


def _is_plain_local(local: str) -> bool:
    return LOCAL_RE.match(local) is not None


def is_plain_form(value: str) -> bool:
    """Return True if value is exactly local@domain or Display <local@domain>."""
    at = value.rfind("@")
    if at <= 0:
        return False
    # Form 1: local@domain
    local, domain = value[:at], value[at + 1 :]
    if _is_plain_local(local) and _is_plain_domain(domain):
        # Must not also look like a display form; this is the whole value.
        return "<" not in value and ">" not in value

    # Form 2: display + spaces + <local@domain>
    if not value.endswith(">"):
        return False
    lt = value.rfind("<")
    if lt <= 0:
        return False
    addr = value[lt + 1 : -1]
    at2 = addr.rfind("@")
    if at2 <= 0:
        return False
    loc, dom = addr[:at2], addr[at2 + 1 :]
    if not (_is_plain_local(loc) and _is_plain_domain(dom)):
        return False
    prefix = value[:lt]
    # one or more ASCII spaces between display and <
    i = len(prefix)
    if i == 0 or prefix[-1] != " ":
        return False
    while i > 0 and prefix[i - 1] == " ":
        i -= 1
    display = prefix[:i]
    if not display:
        return False
    if display.startswith('"') and display.endswith('"') and len(display) >= 2:
        inner = display[1:-1]
        return QUOTED_DISPLAY_INNER_RE.match(inner) is not None
    return UNQUOTED_DISPLAY_RE.match(display) is not None


def _scan_structure(value: str) -> dict:
    """Walk quotes, quoted-pairs and comments; collect triggers."""
    i = 0
    n = len(value)
    in_quote = False
    depth = 0
    pending_bs = False
    saw_comment = False
    unbalanced = False
    quoted_special = False
    unclosed_quote = False
    colon_out = False
    semi_after_colon = False
    comma_out = False
    angle_depth = 0
    angle_count = 0
    source_route = False
    after_lt_skip = False  # just entered <, skipping spaces/comments to see @
    domains: List[str] = []
    domain_chars: List[str] = []
    collecting_domain = False
    has_c0 = any(ch in C0_DEL for ch in value)

    def flush_domain() -> None:
        nonlocal collecting_domain, domain_chars
        if collecting_domain:
            domains.append("".join(domain_chars))
        collecting_domain = False
        domain_chars = []

    def start_domain() -> None:
        nonlocal collecting_domain, domain_chars
        flush_domain()
        collecting_domain = True
        domain_chars = []

    while i < n:
        ch = value[i]

        if depth > 0:
            if pending_bs:
                pending_bs = False
                i += 1
                continue
            if ch == "\\":
                pending_bs = True
                i += 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
            continue

        if in_quote:
            if pending_bs:
                # a backslash was used: quoted-special, next char literal
                quoted_special = True
                pending_bs = False
                if collecting_domain:
                    domain_chars.append(ch)
                i += 1
                continue
            if ch == "\\":
                pending_bs = True
                quoted_special = True
                i += 1
                continue
            if ch == '"':
                in_quote = False
                i += 1
                continue
            if ch in QUOTE_SPECIALS:
                quoted_special = True
            if collecting_domain:
                domain_chars.append(ch)
            i += 1
            continue

        # outside quotes and comments
        if ch == "\\":
            # backslash outside quotes/comments is not a quoted-pair; not-plain later
            flush_domain()
            i += 1
            continue
        if ch == '"':
            in_quote = True
            # quoted local may start here; domain collection should not include quotes
            i += 1
            continue
        if ch == "(":
            saw_comment = True
            depth = 1
            i += 1
            continue
        if ch == ")":
            unbalanced = True
            flush_domain()
            i += 1
            continue
        if ch == "<":
            flush_domain()
            angle_count += 1
            angle_depth += 1
            after_lt_skip = True
            i += 1
            continue
        if ch == ">":
            flush_domain()
            if angle_depth > 0:
                angle_depth -= 1
            after_lt_skip = False
            i += 1
            continue
        if ch == "@":
            if after_lt_skip:
                source_route = True
                after_lt_skip = False
            start_domain()
            i += 1
            continue
        if ch == ":":
            colon_out = True
            flush_domain()
            after_lt_skip = False
            i += 1
            continue
        if ch == ";":
            if colon_out:
                semi_after_colon = True
            flush_domain()
            after_lt_skip = False
            i += 1
            continue
        if ch == ",":
            comma_out = True
            flush_domain()
            after_lt_skip = False
            i += 1
            continue
        if after_lt_skip:
            if ch == " ":
                i += 1
                continue
            after_lt_skip = False
            # non-space, non-@ (already handled): not a source route
        if collecting_domain:
            domain_chars.append(ch)
        i += 1

    if depth > 0:
        unbalanced = True
        saw_comment = True
    if in_quote or pending_bs and in_quote:
        unclosed_quote = True
        quoted_special = True
    # pending backslash at end of a quote already marked unclosed via in_quote
    if in_quote:
        unclosed_quote = True
        quoted_special = True
    flush_domain()

    return {
        "saw_comment": saw_comment or unbalanced,
        "quoted_special": quoted_special or unclosed_quote,
        "colon_group": colon_out and semi_after_colon,
        "comma_out": comma_out,
        "second_angle": angle_count >= 2,
        "source_route": source_route,
        "domains": domains,
        "has_c0": has_c0,
    }


def _quoted_local(value: str) -> bool:
    """True when the mailbox local part is a quoted string (no specials needed)."""
    # Look at addr-spec: inside the last <...> if present and balanced once, else the whole value.
    addr = value
    if "<" in value and value.endswith(">"):
        lt = value.find("<")
        # only treat as angle addr-spec if exactly one < and it ends with >
        if value.count("<") == 1 and value.count(">") == 1:
            addr = value[lt + 1 : -1]
    at = addr.find("@")
    if at <= 0:
        return False
    local = addr[:at]
    return local.startswith('"') and local.endswith('"') and len(local) >= 2


def _domain_shape_hit(info: dict) -> bool:
    if info["has_c0"]:
        return True
    for domain in info["domains"]:
        if not domain:
            return True
        if domain.startswith("[") or "]" in domain:
            return True
        if domain.startswith(".") or domain.endswith(".") or ".." in domain:
            return True
        for ch in domain:
            if ch in C0_DEL or ch in " \t" or ord(ch) > 127:
                return True
            # any whitespace
            if ch.isspace():
                return True
    return False


def classify_value(value: str) -> Optional[str]:
    """Return a check id, or None if the value is plain form."""
    if is_plain_form(value):
        # A plain form has no comments, special quotes, groups, or bad domains.
        # Still run the scanner only if we need to; plain wins.
        return None
    info = _scan_structure(value)
    if info["saw_comment"]:
        return "comment"
    if info["quoted_special"]:
        return "quoted-special"
    if _quoted_local(value):
        return "quoted-local"
    if info["colon_group"] or info["comma_out"] or info["second_angle"] or info["source_route"]:
        return "not-single"
    if _domain_shape_hit(info):
        return "domain-shape"
    return "not-plain"


def scan_text(text: str) -> Tuple[List[str], int, int]:
    """Split text into lines, classify, return (finding lines, plain, flagged)."""
    if text == "":
        return [], 0, 0
    # split on CRLF or LF, keep a trailing empty line only if the file ended with a break
    # and that empty line is a real last line. splitlines() drops a trailing empty.
    # We want physical lines: use splitlines(keepends=False) which does not keep
    # a trailing empty line after a final newline. An empty file is 0 lines.
    # A file "a\n" is one line "a". A file "a\n\n" is two lines "a", "".
    # str.splitlines() treats "a\n" as ["a"] and "a\n\n" as ["a", ""]. Good.
    # It also splits on \r\n and \n and other unicode breaks. We must only split
    # on CRLF or LF, not on other unicode line breaks (U+2028 etc).
    lines = _split_physical(text)
    findings: List[str] = []
    plain = 0
    flagged = 0
    for idx, value in enumerate(lines, start=1):
        if is_ignored(value):
            continue
        cid = classify_value(value)
        if cid is None:
            plain += 1
            continue
        flagged += 1
        findings.append("line {} {}: {}".format(idx, cid, format_display(value)))
    return findings, plain, flagged


def _split_physical(text: str) -> List[str]:
    lines: List[str] = []
    i = 0
    n = len(text)
    buf: List[str] = []
    while i < n:
        ch = text[i]
        if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
            lines.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch == "\n":
            lines.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    # A trailing newline does not create an extra empty line beyond the last
    # terminator already handled. If the file does not end in a newline, the
    # remainder is a last line. If it does, the remainder is empty and we
    # should not add an extra line (same as splitlines).
    if buf or (n > 0 and not text.endswith("\n") and not text.endswith("\r\n")):
        lines.append("".join(buf))
    elif buf:
        lines.append("".join(buf))
    return lines


def render_report(findings: List[str], plain: int, flagged: int) -> str:
    parts = list(findings)
    parts.append("plain={} flagged={}".format(plain, flagged))
    return "\n".join(parts) + "\n"


def check_text(text: str) -> Tuple[str, int]:
    """Return (stdout, exit_code) for a successfully decoded UTF-8 body."""
    findings, plain, flagged = scan_text(text)
    out = render_report(findings, plain, flagged)
    return out, (1 if flagged else 0)
