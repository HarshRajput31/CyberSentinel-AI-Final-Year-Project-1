"""SVC-SIEM — centralized defensive event processing engine.

PostgreSQL is the event store (ADR-0007 fallback adopted in Phase 03). OpenSearch and
Wazuh remain optional future integrations. This package covers parsing, normalization,
ingestion, search, Sigma-subset detection, correlation and ATT&CK coverage.
"""
