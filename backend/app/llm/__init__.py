"""SVC-LLM · server-side LLM gateway (Phase 09).

The ONLY component permitted to reach the Anthropic API. Enforces redaction (no
secrets/PII in prompts, FR-029), a cost guard, and prompt/response metadata logging.
Disabled by default — a deterministic offline fallback is used unless explicitly
enabled with a server-side API key.
"""
