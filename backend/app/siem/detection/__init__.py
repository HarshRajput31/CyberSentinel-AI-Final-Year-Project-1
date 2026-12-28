"""Sigma-subset detection engine.

We implement a documented SUBSET of the Sigma rule format — equality, list-OR, and the
contains/startswith/endswith/re/gte/lte/gt/lt field modifiers, with and/or/not/()
conditions and the `all of them` / `any of them` shortcuts. We do NOT claim full Sigma
compatibility (see docs/KNOWN_ISSUES.md KI-013 and docs/TESTING_STRATEGY.md).
"""
