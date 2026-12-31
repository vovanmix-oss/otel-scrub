from __future__ import annotations

import base64
import subprocess
import json
import pytest

from otel_scrub import ScrubVault, is_valid_luhn, is_valid_us_ssn


def test_python_scrub_rehydrate_streaming_and_cross_language_aes_gcm_compat() -> None:
    assert is_valid_luhn("4532-0151-1283-0366") is True
    assert is_valid_luhn("1234-5678-1234-5678") is False
    assert is_valid_us_ssn("000-12-3456") is False

    vault = ScrubVault()
    payload = {
        "prompt": "Email bob@corp.io with key ghp_1234567890abcdefghijklmnopqrstuv and cc bob@corp.io",
        "ssn": "123-45-6789",
    }
    scrubbed = vault.scrub_value(payload)
    assert "bob@corp.io" not in scrubbed["prompt"]
    assert "ghp_" not in scrubbed["prompt"]
    assert scrubbed["prompt"].count("<<PII:EMAIL_1>>") == 2

    envelope = vault.export_encrypted()
    restored = ScrubVault.import_encrypted(envelope, vault.key)
    assert restored.rehydrate_value(scrubbed) == payload

    # Tampered ciphertext must fail OpenSSL AES-256-GCM tag authentication!
    bad_env = dict(envelope)
    bad_env["tag"] = base64.b64encode(b"\x00" * 16).decode("ascii")
    with pytest.raises(ValueError, match="authentication tag"):
        ScrubVault.import_encrypted(bad_env, vault.key)

    # Cross-language verification: decrypt Python's AES-256-GCM vault envelope directly inside Node TS ScrubVault!
    key_b64 = base64.b64encode(vault.key).decode("ascii")
    env_json = json.dumps(envelope)
    node_check = (
        f"import('/tmp/vovanmix-wave2/otel-scrub/dist/index.js').then(m => {{"
        f"const v = m.ScrubVault.importEncrypted({env_json}, Buffer.from('{key_b64}', 'base64'));"
        f"console.log(v.rehydrateText('<<PII:EMAIL_1>>'));"
        f"}})"
    )
    node_out = subprocess.check_output(["node", "-e", node_check], text=True).strip()
    assert node_out == "bob@corp.io"

    # Streaming 2-char chunks
    sr = restored.create_streaming_rehydrator()
    msg = "Hello <<PII:EMAIL_1>> & SSN <<PII:SSN_1>>!"
    rebuilt = "".join(sr.push(msg[i : i + 2]) for i in range(0, len(msg), 2)) + sr.flush()
    assert rebuilt == "Hello bob@corp.io & SSN 123-45-6789!"
