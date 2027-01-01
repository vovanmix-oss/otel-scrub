from __future__ import annotations

import base64
import pytest
from otel_scrub import ScrubVault


def test_import_encrypted_validates_key_iv_and_tag_lengths() -> None:
    v = ScrubVault()
    v.scrub_text("alice@example.com")
    env = v.export_encrypted()

    with pytest.raises(ValueError, match="32 bytes"):
        ScrubVault.import_encrypted(env, b"short")
    with pytest.raises(ValueError, match="IV length"):
        ScrubVault.import_encrypted({**env, "iv": base64.b64encode(b"1234").decode()}, v.key)
    with pytest.raises(ValueError, match="auth tag length"):
        ScrubVault.import_encrypted({**env, "tag": base64.b64encode(b"1234").decode()}, v.key)


def test_scrubs_google_aiza_and_sk_ant_variants_with_streaming_rehydrator() -> None:
    v = ScrubVault()
    raw = "tokens sk-ant-oat01-AAAAAAAAAAAAAAAAAAAAAAAA and AIzaSyD1234567890abcdef1234567890abcde1"
    scrubbed = v.scrub_text(raw)
    assert "sk-ant-" not in scrubbed
    assert "AIza" not in scrubbed
    r = v.create_streaming_rehydrator()
    restored = "".join(r.push(ch) for ch in scrubbed) + r.flush()
    assert restored == raw
