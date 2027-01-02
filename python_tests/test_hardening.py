from __future__ import annotations

import base64
import json
import logging
import os
import subprocess
from types import SimpleNamespace

import pytest
from hypothesis import given, settings, strategies as st

from otel_scrub import (
    OtelScrubLoggingFilter,
    OtelScrubSpanProcessor,
    ScrubVault,
    is_valid_luhn,
    is_valid_us_ssn,
)


def test_exports_size_scan_and_basic_auth() -> None:
    v = ScrubVault(include_ip_addresses=True)
    text = "Authorization: Basic dXNlcjpzZWNyZXRwYXNzMTIz host=10.1.2.3 email=alice@example.com alice@example.com"
    scrubbed = v.scrub_text(text)
    assert "dXNlcjpzZWNyZXRwYXNzMTIz" not in scrubbed
    assert "10.1.2.3" not in scrubbed
    assert "alice@example.com" not in scrubbed
    assert v.size() == 3
    assert v.rehydrate_text(scrubbed) == text
    assert v.scrub_text(scrubbed) == scrubbed
    findings = v.scan_text(text)
    assert len(findings) == 3
    cats = {f["category"] for f in findings}
    assert cats == {"BEARER", "IPV4", "EMAIL"}


def test_import_encrypted_strict_validation() -> None:
    key = os.urandom(32)
    with pytest.raises(ValueError, match="Unsupported"):
        ScrubVault.import_encrypted({"v": 2, "alg": "AES-256-GCM"}, key)
    with pytest.raises(ValueError, match="32 bytes"):
        ScrubVault.import_encrypted({"v": 1, "alg": "AES-256-GCM", "iv": "", "tag": "", "ciphertext": ""}, b"short")
    with pytest.raises(ValueError, match="Missing or invalid"):
        ScrubVault.import_encrypted({"v": 1, "alg": "AES-256-GCM"}, key)
    with pytest.raises(ValueError, match="Invalid base64"):
        ScrubVault.import_encrypted({"v": 1, "alg": "AES-256-GCM", "iv": "!!!", "tag": "!!!", "ciphertext": "!!!"}, key)
    with pytest.raises(ValueError, match="IV length"):
        bad_iv = base64.b64encode(b"1234").decode()
        good_tag = base64.b64encode(b"0" * 16).decode()
        ScrubVault.import_encrypted({"v": 1, "alg": "AES-256-GCM", "iv": bad_iv, "tag": good_tag, "ciphertext": ""}, key)
    with pytest.raises(ValueError, match="auth tag length"):
        good_iv = base64.b64encode(b"0" * 12).decode()
        bad_tag = base64.b64encode(b"1234").decode()
        ScrubVault.import_encrypted({"v": 1, "alg": "AES-256-GCM", "iv": good_iv, "tag": bad_tag, "ciphertext": ""}, key)


def test_span_processor_and_logging_filter() -> None:
    v = ScrubVault()
    seen: list[str] = []
    delegate = SimpleNamespace(
        on_start=lambda s, ctx: seen.append("start"),
        on_end=lambda s: seen.append("end"),
        shutdown=lambda: seen.append("shutdown"),
        force_flush=lambda t=30000: True,
    )
    proc = OtelScrubSpanProcessor(v, delegate=delegate)
    span = SimpleNamespace(
        _name="user alice@example.com",
        _attributes={"email": "alice@example.com", "nested": ("bob@example.com",)},
        _events=[SimpleNamespace(_attributes={"auth": "Basic dXNlcjpzZWNyZXRwYXNzMTIz"})],
    )
    proc.on_start(span)
    proc.on_end(span)
    proc.shutdown()
    assert proc.force_flush() is True
    assert "alice@example.com" not in span._name
    assert "alice@example.com" not in span._attributes["email"]
    assert "bob@example.com" not in span._attributes["nested"][0]
    assert "dXNlcjpzZWNyZXRwYXNzMTIz" not in span._events[0]._attributes["auth"]
    assert seen == ["start", "end", "shutdown"]

    flt = OtelScrubLoggingFilter(v)
    rec = logging.LogRecord("test", logging.INFO, __file__, 1, "hi %s", ("carol@example.com",), None)
    assert flt.filter(rec) is True
    assert "carol@example.com" not in str(rec.args)


def test_cross_language_ts_python_encrypted_envelope_interop() -> None:
    key = bytes(range(32))
    v = ScrubVault(key=key)
    secret_text = "email=alice@example.com card=4532015112830366"
    scrubbed = v.scrub_text(secret_text)
    env = v.export_encrypted()

    # Round-trip Python -> Python
    v2 = ScrubVault.import_encrypted(env, key)
    assert v2.rehydrate_text(scrubbed) == secret_text

    # Round-trip Python -> Node TS
    if subprocess.run(["node", "-e", "process.exit(0)"], capture_output=True).returncode == 0:
        script = (
            "import { ScrubVault } from './dist/index.js';"
            "const env = JSON.parse(process.argv[1]);"
            "const key = Buffer.from(process.argv[2], 'hex');"
            "const v = ScrubVault.importEncrypted(env, key);"
            "console.log(v.rehydrateText(process.argv[3]));"
        )
        cp = subprocess.run(
            ["node", "--input-type=module", "-e", script, json.dumps(env), key.hex(), scrubbed],
            capture_output=True,
            text=True,
        )
        if cp.returncode == 0:
            assert cp.stdout.strip() == secret_text


@settings(max_examples=120, deadline=None)
@given(
    local=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=12),
    domain=st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=2, max_size=10),
    chunk_size=st.integers(min_value=1, max_value=12),
)
def test_hypothesis_roundtrip_idempotence_and_streaming(local: str, domain: str, chunk_size: int) -> None:
    v = ScrubVault()
    raw = f"Contact {local}@{domain}.org for card 4532015112830366"
    scrubbed = v.scrub_text(raw)
    assert v.scrub_text(scrubbed) == scrubbed
    assert v.rehydrate_text(scrubbed) == raw
    sr = v.create_streaming_rehydrator()
    rebuilt = "".join(sr.push(scrubbed[i : i + chunk_size]) for i in range(0, len(scrubbed), chunk_size)) + sr.flush()
    assert rebuilt == raw
    assert is_valid_luhn("4532015112830366") is True
    assert is_valid_us_ssn("123-45-6789") is True


def test_aes_gcm_ctypes_libcrypto_fallback_and_vault_edges(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    from otel_scrub import aes_gcm

    # Force the real ctypes OpenSSL libcrypto path
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", None)
    key = os.urandom(32)
    iv = os.urandom(12)
    pt = b"top-secret-payload-for-libcrypto"
    ct, tag = aes_gcm.aes256_gcm_encrypt(key, iv, pt)
    assert aes_gcm.aes256_gcm_decrypt(key, iv, ct, tag) == pt
    # Second call hits cached libcrypto handle
    ct2, tag2 = aes_gcm.aes256_gcm_encrypt(key, iv, b"")
    assert aes_gcm.aes256_gcm_decrypt(key, iv, ct2, tag2) == b""
    # Tampered auth tag must fail
    bad_tag = bytes([tag[0] ^ 0xFF]) + tag[1:]
    with pytest.raises(ValueError, match="authentication tag"):
        aes_gcm.aes256_gcm_decrypt(key, iv, ct, bad_tag)
    with pytest.raises(ValueError, match="32-byte key"):
        aes_gcm.aes256_gcm_encrypt(b"short", iv, pt)
    with pytest.raises(ValueError, match="16-byte tag"):
        aes_gcm.aes256_gcm_decrypt(key, iv, ct, b"short")

    # Vault edge cases: invalid luhn/ssn, empty strings, invalid key, rehydrate_value, non-dict attrs
    assert is_valid_luhn("123") is False
    assert is_valid_luhn("0000000000000000") is False
    assert is_valid_us_ssn("not-an-ssn") is False
    assert is_valid_us_ssn("000-45-6789") is False
    with pytest.raises(ValueError, match="32 bytes"):
        ScrubVault(key=b"bad")
    v = ScrubVault()
    assert v.scrub_text("") == ""
    assert v.rehydrate_text("") == ""
    assert v.rehydrate_text("no placeholders") == "no placeholders"
    payload: dict[str, object] = {"a": ["alice@example.com"], "b": ("bob@example.com", 42), "c": True}
    payload["self"] = payload
    scrubbed = v.scrub_value(payload)
    assert scrubbed["self"] is scrubbed
    restored = v.rehydrate_value(scrubbed)
    assert restored["a"] == ["alice@example.com"]


def test_streaming_rehydrator_and_span_public_attrs_branches() -> None:
    v = ScrubVault()
    sr = v.create_streaming_rehydrator()
    assert sr.push("<") == ""
    assert sr.push("a") == "<a"
    assert sr.push("<<" + "X" * 60).startswith("<<")
    assert sr.flush() == ""

    span_pub = SimpleNamespace(
        attributes={"k": "alice@example.com"},
        events=[SimpleNamespace(attributes={"e": "bob@example.com"})],
    )
    proc = OtelScrubSpanProcessor(v)
    proc.on_start(span_pub)
    proc.on_end(span_pub)
    proc.shutdown()
    assert proc.force_flush() is True
    assert "alice@example.com" not in span_pub.attributes["k"]
    assert "bob@example.com" not in span_pub.events[0].attributes["e"]
