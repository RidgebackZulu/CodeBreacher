from typing import Iterable, List

from .models import Chain, Finding


BASE_RECOMMENDATIONS = [
    "Adopt a strict input-validation layer with allowlists per endpoint and per file format.",
    "Add context-aware output encoding (HTML, JS, URL, SQL) at the final sink.",
    "Prefer parameterized queries / prepared statements over string concatenation.",
    "Centralize authz checks in a single gate and log denied access with metadata.",
    "Run fuzz tests in CI for high-risk functions and keep a baseline corpus.",
]


def derive_recommendations(findings: Iterable[Finding], chains: Iterable[Chain]) -> List[str]:
    recs = list(BASE_RECOMMENDATIONS)
    categories = {f.title.lower() for f in findings}

    if any("xss" in item for item in categories):
        recs.append("Use a templating engine that escapes by default and avoid raw HTML insertion.")

    if any("sql" in item for item in categories):
        recs.append("Add query builders or ORM helpers that enforce parameterization.")

    if any("cmd" in item for item in categories):
        recs.append("Replace shell execution with safe library calls and strict allowlists.")

    if any("path" in item for item in categories):
        recs.append("Normalize and canonicalize paths before file access.")

    if chains:
        recs.append("Add taint-tracking tests to ensure outputs are sanitized before reaching sinks.")

    return recs
