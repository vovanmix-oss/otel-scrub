from __future__ import annotations

import logging

import base64
import hashlib
import hmac
import json
import os
import re
from typing import Any, Callable

from .aes_gcm import aes256_gcm_decrypt, aes256_gcm_encrypt


def is_valid_luhn(raw: str) -> bool:
    digits = re.sub(r"[\s-]", "", raw)
    if not re.fullmatch(r"\d{13,19}", digits) or len(set(digits)) == 1:
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def is_valid_us_ssn(raw: str) -> bool:
    m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", raw)
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    return area not in (0, 666) and area < 900 and group != 0 and serial != 0


_PATTERNS: list[tuple[str, str, re.Pattern[str], Callable[[str], bool] | None]] = [
    (
        "SECRET",
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
        ),
        None,
    ),
    (
        "SECRET",
        "API_KEY",
        re.compile(
            r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{24,}|pypi-[A-Za-z0-9_-]{32,})\b"
        ),
        None,
    ),
    (
        "SECRET",
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b"),
        None,
    ),
    (
        "SECRET",
        "BEARER",
        re.compile(r"\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})\b", re.IGNORECASE),
        None,
    ),
    (
        "PII",
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b"),
        None,
    ),
    ("PII", "SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), is_valid_us_ssn),
    ("PII", "CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), lambda s: is_valid_luhn(s.strip())),
    ("PII", "PHONE", re.compile(r"(?:\+\d{1,3}[\s.-])?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b"), None),
]

_IPV4_SPEC = (
    "PII",
    "IPV4",
    re.compile(r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b"),
    None,
)
_PLACEHOLDER_RE = re.compile(r"<<(?:PII|SECRET):[A-Z0-9_]+_\d+>>")


class ScrubVault:
    def __init__(self, *, key: bytes | None = None, include_ip_addresses: bool = False) -> None:
        self._include_ips = include_ip_addresses
        if key is not None and len(key) != 32:
            raise ValueError("ScrubVault key must be 32 bytes.")
        self._key = bytes(key) if key is not None else os.urandom(32)
        self._hmac_to_token: dict[str, str] = {}
        self._token_to_raw: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    @property
    def key(self) -> bytes:
        return self._key

    def size(self) -> int:
        return len(self._token_to_raw)

    def scan_text(self, text: str) -> list[dict[str, Any]]:
        scrubbed = self.scrub_text(text)
        counts: dict[str, int] = {}
        for m in _PLACEHOLDER_RE.finditer(scrubbed):
            tok = m.group(0)
            counts[tok] = counts.get(tok, 0) + 1
        findings: list[dict[str, Any]] = []
        for placeholder, count in counts.items():
            pm = re.fullmatch(r"<<(SECRET|PII):([A-Z0-9_]+)_\d+>>", placeholder)
            if pm:
                findings.append(
                    {
                        "prefix": pm.group(1),
                        "category": pm.group(2),
                        "placeholder": placeholder,
                        "count": count,
                    }
                )
        return findings

    def _assign(self, prefix: str, category: str, raw_val: str) -> str:
        digest = hmac.new(self._key, f"{category}\0{raw_val}".encode("utf-8"), hashlib.sha256).hexdigest()
        existing = self._hmac_to_token.get(digest)
        if existing:
            return existing
        idx = self._counters.get(category, 0) + 1
        self._counters[category] = idx
        tok = f"<<{prefix}:{category}_{idx}>>"
        self._hmac_to_token[digest] = tok
        self._token_to_raw[tok] = raw_val
        return tok

    def scrub_text(self, text: str) -> str:
        if not text:
            return text
        out = text
        specs = [*_PATTERNS, _IPV4_SPEC] if self._include_ips else _PATTERNS
        for prefix, cat, pattern, validator in specs:
            def _repl(m: re.Match[str], p: str = prefix, c: str = cat, v: Any = validator) -> str:
                s = m.group(0)
                if s.startswith("<<") and s.endswith(">>"):
                    return s
                if v is not None and not v(s):
                    return s
                return self._assign(p, c, s)

            out = pattern.sub(_repl, out)
        return out

    def rehydrate_text(self, text: str) -> str:
        if not text or "<<" not in text:
            return text
        return _PLACEHOLDER_RE.sub(lambda m: self._token_to_raw.get(m.group(0), m.group(0)), text)

    def _transform_value(self, value: Any, mode: str, seen: dict[int, Any]) -> Any:
        if isinstance(value, str):
            return self.scrub_text(value) if mode == "scrub" else self.rehydrate_text(value)
        obj_id = id(value)
        if obj_id in seen:
            return seen[obj_id]
        if isinstance(value, list):
            out_list: list[Any] = []
            seen[obj_id] = out_list
            for item in value:
                out_list.append(self._transform_value(item, mode, seen))
            return out_list
        if isinstance(value, tuple):
            return tuple(self._transform_value(item, mode, seen) for item in value)
        if isinstance(value, dict):
            out_dict: dict[Any, Any] = {}
            seen[obj_id] = out_dict
            for k, v in value.items():
                out_dict[k] = self._transform_value(v, mode, seen)
            return out_dict
        return value

    def scrub_value(self, value: Any) -> Any:
        return self._transform_value(value, "scrub", {})

    def rehydrate_value(self, value: Any) -> Any:
        return self._transform_value(value, "rehydrate", {})

    def export_encrypted(self) -> dict[str, Any]:
        iv = os.urandom(12)
        payload = json.dumps(
            {
                "entries": list(self._token_to_raw.items()),
                "counters": list(self._counters.items()),
            }
        ).encode("utf-8")
        ct, tag = aes256_gcm_encrypt(self._key, iv, payload)
        return {
            "v": 1,
            "alg": "AES-256-GCM",
            "iv": base64.b64encode(iv).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
        }

    @classmethod
    def import_encrypted(cls, envelope: dict[str, Any], key: bytes) -> ScrubVault:
        if envelope.get("v") != 1 or envelope.get("alg") != "AES-256-GCM":
            raise ValueError("Unsupported vault envelope.")
        if len(key) != 32:
            raise ValueError("ScrubVault key must be 32 bytes.")
        for field in ("iv", "tag", "ciphertext"):
            if field not in envelope or not isinstance(envelope[field], str):
                raise ValueError(f"Missing or invalid vault envelope field: {field}.")
        try:
            iv = base64.b64decode(envelope["iv"], validate=True)
            tag = base64.b64decode(envelope["tag"], validate=True)
            ct = base64.b64decode(envelope["ciphertext"], validate=True)
        except Exception as exc:
            raise ValueError("Invalid base64 encoding in vault envelope.") from exc
        if len(iv) != 12:
            raise ValueError(f"Invalid AES-256-GCM IV length: expected 12 bytes, got {len(iv)}.")
        if len(tag) != 16:
            raise ValueError(f"Invalid AES-256-GCM auth tag length: expected 16 bytes, got {len(tag)}.")
        raw_json = aes256_gcm_decrypt(key, iv, ct, tag).decode("utf-8")
        parsed = json.loads(raw_json)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("entries"), list) or not isinstance(parsed.get("counters"), list):
            raise ValueError("Invalid decrypted vault payload structure.")
        vault = cls(key=key)
        for cat, cnt in parsed["counters"]:
            vault._counters[str(cat)] = int(cnt)
        for tok, raw_val in parsed["entries"]:
            vault._token_to_raw[tok] = raw_val
            m = re.fullmatch(r"<<(?:PII|SECRET):([A-Z0-9_]+)_\d+>>", tok)
            if m:
                digest = hmac.new(key, f"{m.group(1)}\0{raw_val}".encode("utf-8"), hashlib.sha256).hexdigest()
                vault._hmac_to_token[digest] = tok
        return vault

    def create_streaming_rehydrator(self) -> StreamingRehydrator:
        return StreamingRehydrator(self)


class StreamingRehydrator:
    MAX_TOKEN_LEN = 48

    def __init__(self, vault: ScrubVault) -> None:
        self._vault = vault
        self._buf = ""

    def push(self, chunk: str) -> str:
        self._buf += chunk
        emitted: list[str] = []
        while self._buf:
            idx = self._buf.find("<")
            if idx == -1:
                emitted.append(self._buf)
                self._buf = ""
                break
            if idx > 0:
                emitted.append(self._buf[:idx])
                self._buf = self._buf[idx:]
            if len(self._buf) == 1:
                break
            if not self._buf.startswith("<<"):
                emitted.append("<")
                self._buf = self._buf[1:]
                continue
            close_idx = self._buf.find(">>", 2)
            if close_idx == -1:
                if len(self._buf) > self.MAX_TOKEN_LEN:
                    emitted.append("<<")
                    self._buf = self._buf[2:]
                    continue
                break
            candidate = self._buf[: close_idx + 2]
            emitted.append(self._vault.rehydrate_text(candidate))
            self._buf = self._buf[close_idx + 2 :]
        return "".join(emitted)

    def flush(self) -> str:
        out = self._vault.rehydrate_text(self._buf)
        self._buf = ""
        return out


class OtelScrubSpanProcessor:
    """Drop-in OpenTelemetry SpanProcessor scrubbing span attributes and events in-place."""

    def __init__(self, vault: ScrubVault, delegate: Any | None = None) -> None:
        self.vault = vault
        self.delegate = delegate

    def _scrub_span(self, span: Any) -> None:
        name = getattr(span, "_name", None)
        if isinstance(name, str):
            try:
                setattr(span, "_name", self.vault.scrub_text(name))
            except AttributeError:
                pass
        attrs = getattr(span, "_attributes", None)
        if attrs is None:
            attrs = getattr(span, "attributes", None)
        if isinstance(attrs, dict):
            for k in list(attrs.keys()):
                attrs[k] = self.vault.scrub_value(attrs[k])
        events = getattr(span, "_events", None)
        if events is None:
            events = getattr(span, "events", None)
        if isinstance(events, (list, tuple)):
            for ev in events:
                ev_attrs = getattr(ev, "_attributes", None)
                if ev_attrs is None:
                    ev_attrs = getattr(ev, "attributes", None)
                if isinstance(ev_attrs, dict):
                    for k in list(ev_attrs.keys()):
                        ev_attrs[k] = self.vault.scrub_value(ev_attrs[k])

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        self._scrub_span(span)
        if self.delegate is not None and hasattr(self.delegate, "on_start"):
            self.delegate.on_start(span, parent_context)

    def on_end(self, span: Any) -> None:
        self._scrub_span(span)
        if self.delegate is not None and hasattr(self.delegate, "on_end"):
            self.delegate.on_end(span)

    def shutdown(self) -> None:
        if self.delegate is not None and hasattr(self.delegate, "shutdown"):
            self.delegate.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        if self.delegate is not None and hasattr(self.delegate, "force_flush"):
            return bool(self.delegate.force_flush(timeout_millis))
        return True


class OtelScrubLoggingFilter(logging.Filter):
    """Standard-library logging.Filter scrubbing LogRecord msg and args before emission."""

    def __init__(self, vault: ScrubVault, name: str = "") -> None:
        super().__init__(name)
        self.vault = vault

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.vault.scrub_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(self.vault.scrub_value(a) for a in record.args)
            elif isinstance(record.args, dict):
                record.args = {k: self.vault.scrub_value(v) for k, v in record.args.items()}
        return True
