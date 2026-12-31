"""Live telemetry ingestion + monitoring-mode management (live/demo/hybrid).

Genuine host telemetry is pushed by read-only collectors to the live-ingest endpoint and
stored with ``data_classification='live'``. Synthetic/demo data keeps
``data_classification='synthetic'``. The two are never conflated; the platform never
silently substitutes demo data for live.
"""
