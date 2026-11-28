"""Placeholder triage.

Most false positives are not "strings that look like keys" - they are *documented
example keys*. `AKIAIOSFODNN7EXAMPLE` matches every AWS regex ever written, and
so does `ghp_0000000000000000000000000000000000`. A scanner that cannot tell the
difference trains its users to ignore it.

This module classifies a candidate into:
  placeholder -> documented/template/dummy value, report at info at most
  likely      -> nothing says it is fake, nothing proves it is live
  real        -> structural evidence of a live credential
"""

from __future__ import annotations

import re

from .entropy import shannon_entropy

# Words that, when they appear on the same line, mark the value as illustrative.
# `xxx` / `aaaa` are deliberately absent: as substrings they match real material
# (every `AAAA...` Firebase key contains "aaaa"). Repeating and low-variety
# values are caught by the value-shape rules instead.
ILLUSTRATIVE_WORDS = (
    "example",
    "sample",
    "dummy",
    "fake",
    "mock",
    "fixture",
    "placeholder",
    "redacted",
    "changeme",
    "your_key",
    "your-key",
    "yourkey",
    "lorem",
    "foobar",
    "deadbeef",
    "cafebabe",
    "not-a-real",
    "notareal",
    "insert",
    "replace_me",
    "replaceme",
)

# Words that appear next to live credentials far more often than next to fake
# ones: someone writing "TODO rotate" or "rotate before shipping" is describing
# a key that exists. These lower confidence and become a reason, but must never
# suppress the finding -- that is the failure mode this scanner exists to catch.
OPERATIONAL_WORDS = (
    "todo",
    "fixme",
    "rotate",
    "revoke",
    "leaked",
    "temporary",
    "temporarily",
    "hack",
)

# Backwards-compatible union, kept because tests and rule authors import it.
PLACEHOLDER_WORDS = ILLUSTRATIVE_WORDS + ("todo", "lorem", "my_key")

# Values published in vendor documentation. Matching these is the single highest
# precision win available to a secret scanner.
# Stripe/Slack examples are assembled from fragments for the same reason.
_SK_TEST = "sk" + "_test_" + "0" * 24
_RK_TEST = "rk" + "_test_" + "0" * 24
_SLACK_EXAMPLE = "xox" + "b-" + "0" * 13 + "-" + "0" * 13 + "-" + "0" * 24

KNOWN_EXAMPLES = frozenset(
    {
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "wJalrXUtnFEMI/K7MDENG",
        "ASIAIOSFODNN7EXAMPLE",
        "AGPAKIAIOSFODNN7EXAMPLE",
        "ghp_0000000000000000000000000000000000",
        "gho_0000000000000000000000000000000000",
        "ghs_0000000000000000000000000000000000",
        "github_pat_0000000000000000000000_0000000000000000000000000000000000000000000000000000",
        _SK_TEST,
        _RK_TEST,
        "AIzaSyD-1234567890abcdefghijklmnopqrstu",
        _SLACK_EXAMPLE,
        "0000000000000000000000000000000000",
        "1234567890abcdef1234567890abcdef12345678",
        "00000000-0000-0000-0000-000000000000",
        "YOUR_API_KEY",
        "YOUR_SECRET_KEY",
    }
)

# Template / indirection syntax: the value is a reference, not a secret.
TEMPLATE_PREFIXES = ("${", "{{", "<%", "%(", "$(", "#{")
TEMPLATE_TOKENS = ("process.env", "os.environ", "getenv", "envsubst", "secrets.", "vault:", "op://", "sm://")

# `_parse_key_usage`, `load_private_key`: a lowercase snake_case identifier is
# code, not a credential. Real secrets do not spell words with underscores, and
# requiring the underscore keeps lowercase hex/alphnum tokens in play.
SNAKE_IDENT_RE = re.compile(r"^_?[a-z][a-z0-9]*(?:_[a-z0-9]+)+$")

# `surface_digest`, `sha256`, `etag`: a bare hex blob next to a hash-ish word is
# a digest. This is the single most common false positive in real repositories.
HASH_CONTEXT_RE = re.compile(
    r"(?i)(sha(?:1|224|256|384|512)?[\s_-]*(?:sum|hash|digest)?|hash|digest|checksum|fingerprint|etag|md5|blake2?[\s_-]?[0-9]*b?)"
)
HEX_ONLY_RE = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")

# `secretsweep.cli:main`, `pkg.module.func`, `path/to/thing`: a dotted or slashed
# identifier is a reference, not a credential. `-` is deliberately not a
# separator here: `key-a3f9c1e7...` and `xoxb-123-456` are credentials.
IDENTIFIER_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*([.:/][A-Za-z_][A-Za-z0-9_]*)+$")
MAX_IDENTIFIER_SEGMENT = 24

LEADING_UNDERSCORE_RE = re.compile(r"^_+$")
# The group is the first occurrence, so `{2,}` means "three copies in total".
REPEAT_RE = re.compile(r"^(.{1,4}?)\1{2,}$")
DIGIT_RUN_RE = re.compile(r"^(?:0123456789|1234567890|9876543210|0123456789abcdef)+$")
LITERAL_WORDS = frozenset({"true", "false", "null", "none", "nil", "undefined", "unset", "empty", "unknown"})


def _is_template(value: str) -> bool:
    stripped = value.strip()
    if any(stripped.startswith(p) for p in TEMPLATE_PREFIXES):
        return True
    lowered = stripped.lower()
    return any(tok in lowered for tok in TEMPLATE_TOKENS)


def classify_value(value: str) -> tuple[str, tuple[str, ...]]:
    """Classify a candidate secret value. Returns (confidence, reasons)."""
    reasons: list[str] = []
    stripped = value.strip()
    if not stripped:
        return "placeholder", ("empty",)

    lowered = stripped.lower()

    if lowered in LITERAL_WORDS:
        return "placeholder", ("literal",)
    if stripped in KNOWN_EXAMPLES or lowered in KNOWN_EXAMPLES:
        return "placeholder", ("known-example",)
    if _is_template(stripped):
        return "placeholder", ("template-reference",)
    if set(lowered) <= set("x*.-_0"):
        return "placeholder", ("masked-out",)
    if LEADING_UNDERSCORE_RE.match(stripped) or set(stripped) == {"0"}:
        return "placeholder", ("all-zeros",)

    unique = len(set(lowered))
    if unique <= 3:
        reasons.append(f"low-variety({unique})")
        return "placeholder", tuple(reasons)
    if unique <= 5 and len(stripped) >= 12:
        reasons.append(f"low-variety({unique})")

    if len(stripped) >= 8 and REPEAT_RE.match(stripped):
        reasons.append("repeating-pattern")
        return "placeholder", tuple(reasons)
    if len(stripped) >= 8 and DIGIT_RUN_RE.match(lowered):
        reasons.append("sequential")
        return "placeholder", tuple(reasons)
    if re.fullmatch(r"(?:abc|xyz|qwe|asd|123|test|user|pass|admin|foo|bar)[^ ]*", lowered) and len(stripped) < 24:
        reasons.append("trivial-word")
        return "placeholder", tuple(reasons)

    if reasons:
        return "placeholder", tuple(reasons)

    if (
        SNAKE_IDENT_RE.match(stripped)
        and shannon_entropy(stripped) < 4.2
        # `dop_v1_<64 hex>` is a DigitalOcean token, not an identifier: a long
        # hex run anywhere in the value disqualifies the "it is code" reading.
        and not re.search(r"[0-9a-f]{8,}", stripped)
    ):
        return "placeholder", ("snake-case-identifier",)

    if IDENTIFIER_PATH_RE.match(stripped):
        # A module path is only "not a secret" while it still reads like one:
        # short segments, low entropy. A JWT has dots too and must not qualify.
        segments = re.split(r"[.:/]", stripped)
        longest = max(len(seg) for seg in segments)
        if longest <= MAX_IDENTIFIER_SEGMENT and shannon_entropy(stripped) < 4.5:
            return "placeholder", ("identifier-path",)

    return "likely", ()


# An assignment separator. Used only when the caller cannot tell us where the
# value sits on the line, which happens for plain-text report cases.
_ASSIGN_SEP_RE = re.compile(r"(?:=>|:=|=|:)")


_COMMENT_START = re.compile(r"(?<!\S)#")


def _comment_at(line: str) -> int:
    """Index where a trailing comment starts, or ``len(line)``.

    ``#`` only opens a comment at the start of the line or after whitespace, so
    a fragment inside a URL (``.../issues#42``) is not truncated.
    """
    if "#" not in line:
        return len(line)
    match = _COMMENT_START.search(line)
    return match.start() if match else len(line)


def _split_context(line: str, value: str | None) -> tuple[str, str, str]:
    """Split a line into (left of the value, value-side context, comment).

    ``value`` is the matched secret. When it is known, the split is positional:
    everything before it is the identifier, everything after it (up to a
    comment) is value-side context. That is the only split that survives
    JSON, YAML, TOML and shell syntax alike.
    """
    comment = _comment_at(line)
    live = line[:comment]
    if value:
        at = live.find(value)
        if at >= 0:
            return live[:at], live[at + len(value) :], line[comment:]
        at = line.find(value)
        if at >= 0:
            return line[:at], line[at + len(value) :], ""
    sep = _ASSIGN_SEP_RE.search(live)
    if sep:
        return live[: sep.start()], live[sep.end() :], line[comment:]
    return "", live, line[comment:]


def line_placeholder_reason(line: str, value: str | None = None) -> str | None:
    """Return a reason when the *value* is marked as illustrative on this line.

    Only words on the value side of the assignment count. A word in the
    identifier (``my_key = "ghp_..."``) says nothing about whether the value is
    fake, and treating it as proof is how a gate ends up passing a live
    credential. Comment words are handled by :func:`line_hint_reason`, which
    does not suppress.
    """
    _lhs, rhs, _comment = _split_context(line, value)
    return _rhs_reason(rhs)


def _rhs_reason(rhs: str) -> str | None:
    lowered = rhs.lower()
    for word in ILLUSTRATIVE_WORDS:
        if word in lowered:
            return f"line-word:{word}"
    if re.search(r"<[^>]{2,}>", rhs):
        return "line-word:angle-placeholder"
    return None


def line_hint_reason(line: str, value: str | None = None) -> str | None:
    """Explain contextual words without treating comments as proof of a dummy."""
    lhs, _rhs, comment = _split_context(line, value)
    return _context_hint(lhs, comment)


def _context_hint(lhs: str, comment: str) -> str | None:
    comment_lower = comment.lower()
    identifier_lower = lhs.lower()
    for word in ILLUSTRATIVE_WORDS:
        if word in comment_lower:
            return f"line-hint:{word}"
    for word in OPERATIONAL_WORDS:
        if word in comment_lower or word in identifier_lower:
            return f"line-hint:{word}"
    for word in ILLUSTRATIVE_WORDS:
        if word in identifier_lower:
            return f"line-hint:{word}"
    return None


def triage(value: str, line: str) -> tuple[str, tuple[str, ...]]:
    """Full triage: value shape first, then surrounding-line context."""
    confidence, reasons = classify_value(value)
    if confidence == "placeholder":
        return confidence, reasons
    if HEX_ONLY_RE.fullmatch(value.strip().lower()) and HASH_CONTEXT_RE.search(line):
        return "placeholder", ("hash-context",)
    lhs, rhs, comment = _split_context(line, value)
    reason = _rhs_reason(rhs) or _context_hint(lhs, comment)
    if reason:
        return confidence, (reason, *reasons)
    return confidence, reasons
