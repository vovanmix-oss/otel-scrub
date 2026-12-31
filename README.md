# otel-scrub

Zero-dependency, deterministic, **reversible AES-256-GCM vault-backed** PII and secret scrubber for unstructured LLM prompts, MCP JSON-RPC tool calls, and OpenTelemetry `gen_ai.*` spans — available identically on **npm (`npm install otel-scrub`)** and **PyPI (`pip install otel-scrub`)**.

## Key Capabilities

- **Co-Reference Preserving Pseudonyms**: Within a `ScrubVault`, identical secrets or PII values always map to the same typed token (`<<PII:EMAIL_1>>`, `<<PII:CARD_1>>`, `<<SECRET:API_KEY_1>>`), allowing LLMs to reason over entity relationships and invoke local tools that rehydrate the real values before execution.
- **Checksum-Verified Detection (Low False Positives)**: Luhn-verified payment cards, SSA-valid US SSNs, RFC 5322 emails, E.164/NANP phone numbers, JWTs, PEM private keys, Bearer/Basic credentials, and OpenAI/Anthropic/GitHub/AWS/Stripe/Slack tokens.
- **Streaming Token-Delta Rehydrator**: `StreamingRehydrator` buffers partial `<<...>>` boundaries across arbitrary 1-byte SSE chunks so tokens split across LLM delta events rehydrate seamlessly without leaking placeholder fragments.
- **Authenticated AES-256-GCM Vault Serialization**: Export and restore encrypted vault mapping tables with 96-bit IV + 128-bit authentication tags using zero third-party packages (`node:crypto` in Node/TS; OpenSSL `libcrypto` `EVP_aes_256_gcm` via `ctypes` in Python).

## License

MIT
