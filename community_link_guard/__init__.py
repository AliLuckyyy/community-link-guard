"""community-link-guard: offline phishing-link scoring for moderators."""

from .analyzer import (
    DEFAULT_TRUSTED,
    Finding,
    Verdict,
    analyze_message,
    analyze_url,
    extract_urls,
    registrable_domain,
)

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_TRUSTED",
    "Finding",
    "Verdict",
    "__version__",
    "analyze_message",
    "analyze_url",
    "extract_urls",
    "registrable_domain",
]
