"""Classify, redact and fingerprint configuration values.

Secret values never leave this module except through SecretVault.export(),
which is only called when the operator explicitly asks for a tfvars file.
Everything written to the inventory carries a redacted descriptor plus a
per-run HMAC fingerprint, so identical secrets can be de-duplicated across
config files without the fingerprint being useful outside this run.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
from collections import Counter

from .registry import NOT_SECRET_NAME_RE, SECRET_NAME_RE, SECRET_VALUE_PREFIX_RE, URLISH_ENV_RE

_REF_RE = re.compile(
    r"^\s*(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\{(env|input):[^}]+\}|\{env:[A-Za-z_][A-Za-z0-9_]*\}|%[A-Za-z_]+%)\s*$"
)
_EMBEDDED_REF_RE = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|\{env:([A-Za-z_][A-Za-z0-9_]*)\}")
_URL_CRED_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.I)
_URL_QUERY_SECRET_RE = re.compile(r"[?&](api[_-]?key|key|token|access_token|secret|password|sig)=([^&\s]+)", re.I)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


_PLACEHOLDER_RE = re.compile(
    r"^(user[_-]?provided|your[_-].*|.*[_-]here|<[^>]*>|\[[^\]]*\]|x{3,}.*|\*{3,}|\.{3}|changeme|change[_-]?me|"
    r"replace[_-]?me|todo|tbd|test|dummy|example|sample|placeholder|none|null|nil|n/?a|-|sk-\.\.\.|sk-x+|"
    r"insert[_-].*|enter[_-].*|put[_-].*)$",
    re.I,
)


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.match(value.strip()))


def looks_like_secret_value(value: str) -> bool:
    v = value.strip()
    if v.lower().startswith("bearer ") or v.lower().startswith("basic "):
        return True
    if SECRET_VALUE_PREFIX_RE.match(v):
        return True
    # Long, high-entropy token: letters and digits, no separators that suggest a list or prose.
    if (len(v) >= 24 and re.fullmatch(r"[A-Za-z0-9_\-+/=.:]+", v) and re.search(r"\d", v) and re.search(r"[A-Za-z]", v)
            and "/" not in v.rstrip("=") and not v.startswith("http") and _entropy(v) >= 3.6):
        return True
    return False


def referenced_names(value: str) -> list[str]:
    """Env var names referenced inside a value such as 'Bearer ${TOKEN}'."""
    out = []
    for m in _EMBEDDED_REF_RE.finditer(value or ""):
        out.append(next(g for g in m.groups() if g))
    return out


def classify(name: str, value) -> str:
    """Return the value_kind for a key/value pair.

    literal_secret             credential stored in plain text in the file
    reference                  value points at an env var / input prompt
    placeholder                template value such as 'your_api_key_here'
    literal                    ordinary configuration (paths, flags, URLs)
    empty
    """
    if value is None:
        return "empty"
    if not isinstance(value, str):
        return "literal"
    v = value.strip()
    if not v:
        return "empty"
    if _REF_RE.match(v):
        return "reference"
    if is_placeholder(v):
        return "placeholder"
    if _URL_CRED_RE.match(v) or _URL_QUERY_SECRET_RE.search(v):
        return "literal_secret"
    name_secret = bool(SECRET_NAME_RE.search(name or "")) and not NOT_SECRET_NAME_RE.search(name or "")
    if name and URLISH_ENV_RE.search(name):
        name_secret = False
    if name_secret:
        # "Bearer ${TOKEN}" is a reference with a literal prefix.
        if referenced_names(v) and len(_EMBEDDED_REF_RE.sub("", v).strip().split()) <= 1:
            return "reference"
        if v.lower() in {"true", "false", "none", "null"} or v.isdigit():
            return "literal"
        if v.startswith(("/", "~/", "./")):
            return "literal"
        return "literal_secret"
    if looks_like_secret_value(v):
        return "literal_secret"
    return "literal"


class SecretVault:
    """In-memory store of secret values discovered during a scan."""

    def __init__(self) -> None:
        self._key = os.urandom(32)
        self._values: dict[str, str] = {}

    def fingerprint(self, value: str) -> str:
        return hmac.new(self._key, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]

    def put(self, value: str) -> str:
        fp = self.fingerprint(value)
        self._values[fp] = value
        return fp

    def get(self, fp: str) -> str | None:
        return self._values.get(fp)

    def __len__(self) -> int:
        return len(self._values)


def describe(name: str, value, vault: SecretVault, source: str | None = None) -> dict:
    """Redacted descriptor for one key/value pair."""
    kind = classify(name, value)
    d = {"name": name, "value_kind": kind, "redacted": True}
    if source:
        d["source"] = source
    if kind == "literal_secret":
        d["fingerprint"] = vault.put(str(value).strip())
        d["length"] = len(str(value).strip())
        prefix = SECRET_VALUE_PREFIX_RE.match(str(value).strip())
        if prefix:
            d["prefix_hint"] = prefix.group(0)[:8]
    elif kind == "reference":
        d["references"] = referenced_names(str(value)) or [str(value).strip()]
    elif kind == "literal" and isinstance(value, str) and URLISH_ENV_RE.search(name or ""):
        # Destinations are not secret and are useful for mapping.
        d["redacted"] = False
        d["value"] = value
    return d


def strip_url_secrets(url: str) -> tuple[str, bool]:
    """Remove userinfo and secret query params from a URL for display."""
    had = False
    if _URL_CRED_RE.match(url):
        url = re.sub(r"://[^/@]+@", "://<redacted>@", url, count=1)
        had = True
    if _URL_QUERY_SECRET_RE.search(url):
        url = _URL_QUERY_SECRET_RE.sub(lambda m: m.group(0).split("=")[0] + "=<redacted>", url)
        had = True
    return url, had
