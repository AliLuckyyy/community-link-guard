"""Offline phishing-link analysis for community moderators.

The analyzer never fetches a URL. It scores structural signals that are
visible in the link itself: lookalike domains, punycode, userinfo tricks,
IP-literal hosts, shorteners, brand names parked in subdomains, and more.
Every point of score is explained by a named finding so a moderator can
justify a removal to the member who posted the link.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlparse

# Domains a Web3 / gaming community typically links to. Callers should pass
# their own list; these defaults only make the CLI useful out of the box.
DEFAULT_TRUSTED = (
    "discord.com",
    "discord.gg",
    "telegram.org",
    "t.me",
    "ethereum.org",
    "metamask.io",
    "opensea.io",
    "uniswap.org",
    "github.com",
    "x.com",
)

SHORTENERS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
        "is.gd", "v.gd", "ow.ly", "buff.ly", "shorturl.at", "rebrand.ly",
        "bl.ink", "s.id", "qr.ae", "trib.al",
    }
)

# TLDs that show up disproportionately in throwaway phishing kits.
# Weak signal on its own: plenty of legitimate projects use some of these.
SUSPICIOUS_TLDS = frozenset(
    {"zip", "mov", "click", "rest", "country", "gq", "tk", "ml", "cf", "ga", "top", "quest", "lol", "sbs"}
)

# Two-part public suffixes we handle when finding the registrable domain.
# This is a small built-in subset, not the full Public Suffix List.
TWO_PART_SUFFIXES = frozenset(
    {"co.uk", "org.uk", "com.au", "net.au", "co.nz", "com.br", "co.jp", "co.kr", "com.tr", "co.in", "com.mx", "com.ar"}
)

# Characters that render like Latin letters but are not. Used to build a
# "skeleton" of a hostname so dіscord.com (Cyrillic і) compares equal to
# discord.com.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
    "ο": "o", "α": "a", "е": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ω": "w", "ß": "ss",
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a",
}

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>()\[\]{}\"']+", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    code: str
    points: int
    detail: str

    def to_dict(self) -> dict:
        return {"code": self.code, "points": self.points, "detail": self.detail}


@dataclass
class Verdict:
    url: str
    host: str
    score: int
    level: str  # "safe" | "low" | "medium" | "high"
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "host": self.host,
            "score": self.score,
            "level": self.level,
            "findings": [f.to_dict() for f in self.findings],
        }


def skeleton(text: str) -> str:
    """Fold lookalike characters to their Latin twins for comparison."""
    return "".join(CONFUSABLES.get(ch, ch) for ch in text.lower())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain (eTLD+1) without the full PSL."""
    labels = host.rstrip(".").split(".")
    if len(labels) <= 2:
        return host.rstrip(".")
    if ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _level(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    if score >= 15:
        return "low"
    return "safe"


def analyze_url(url: str, trusted: tuple[str, ...] | list[str] = DEFAULT_TRUSTED) -> Verdict:
    """Score one URL. Pure string analysis: nothing is fetched."""
    raw = url.strip()
    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower().rstrip(".")
    findings: list[Finding] = []

    def add(code: str, points: int, detail: str) -> None:
        findings.append(Finding(code, points, detail))

    if not host:
        add("unparseable", 40, "No hostname could be parsed from this link.")
        return Verdict(raw, host, 40, _level(40), findings)

    trusted_set = {t.lower().rstrip(".") for t in trusted}
    registrable = registrable_domain(host)
    is_trusted = registrable in trusted_set or host in trusted_set

    scheme = parsed.scheme.lower()
    if scheme == "http":
        add("plain_http", 15, "Link uses http, not https.")
    elif scheme not in ("https", ""):
        add("unusual_scheme", 30, f"Link uses the unusual scheme '{scheme}://'.")

    if parsed.username or parsed.password:
        add(
            "userinfo_trick",
            45,
            f"Text before '@' ('{unquote(parsed.username or '')}') is not the site; "
            f"the real host is {host}.",
        )

    try:
        ip = ipaddress.ip_address(host)
        add("ip_host", 40, f"Host is a raw IP address ({ip}), not a domain name.")
        is_ip = True
    except ValueError:
        is_ip = False

    if parsed.port and parsed.port not in (80, 443):
        add("nonstandard_port", 15, f"Link points at nonstandard port {parsed.port}.")

    if "%" in (parsed.netloc or ""):
        add("encoded_host", 25, "Hostname contains percent-encoding, a classic obfuscation trick.")

    if not is_ip:
        labels = host.split(".")
        tld = labels[-1] if len(labels) > 1 else ""
        main_label = registrable.split(".")[0]
        subdomains = labels[: -len(registrable.split("."))] if len(labels) > len(registrable.split(".")) else []

        if any(label.startswith("xn--") for label in labels):
            add("punycode", 35, "Hostname uses punycode (xn--), which can hide lookalike characters.")

        if any(ord(ch) > 127 for ch in host):
            add("unicode_host", 30, "Hostname contains non-ASCII characters that may imitate Latin letters.")

        if host in SHORTENERS or registrable in SHORTENERS:
            add("shortener", 35, f"{registrable} is a link shortener; the real destination is hidden.")

        if tld in SUSPICIOUS_TLDS:
            add("suspicious_tld", 10, f"'.{tld}' is frequently used by throwaway phishing sites.")

        if len(subdomains) >= 3:
            add("deep_subdomains", 15, f"Hostname stacks {len(subdomains)} subdomains, often to bury the real domain.")

        if main_label.count("-") >= 2:
            add("hyphen_stuffing", 10, f"Domain label '{main_label}' is stuffed with hyphens.")

        digit_ratio = sum(ch.isdigit() for ch in main_label) / max(len(main_label), 1)
        if len(main_label) >= 6 and digit_ratio >= 0.4:
            add("digit_heavy", 10, f"Domain label '{main_label}' is mostly digits, typical of generated domains.")

        if not is_trusted:
            host_skeleton = skeleton(host)
            for trusted_domain in sorted(trusted_set):
                brand = trusted_domain.split(".")[0]
                if len(brand) < 4:
                    continue
                trusted_skeleton = skeleton(trusted_domain)
                if host_skeleton == trusted_skeleton or skeleton(registrable) == trusted_skeleton:
                    add(
                        "homograph",
                        70,
                        f"Hostname imitates {trusted_domain} with lookalike characters.",
                    )
                    break
                if any(brand in skeleton(part).split("-") or skeleton(part) == brand for part in subdomains):
                    add(
                        "brand_in_subdomain",
                        65,
                        f"'{brand}' appears in the subdomain, but the actual site is {registrable}, "
                        f"not {trusted_domain}.",
                    )
                    break
                if brand in skeleton(main_label).split("-") and skeleton(main_label) != brand:
                    add(
                        "brand_in_domain",
                        50,
                        f"Domain borrows the name '{brand}' but is not {trusted_domain}.",
                    )
                    break
                distance = levenshtein(skeleton(main_label), skeleton(brand))
                if 0 < distance <= 2 and len(brand) >= 5:
                    add(
                        "lookalike_domain",
                        60 if distance == 1 else 45,
                        f"'{registrable}' is {distance} character(s) away from {trusted_domain} "
                        "— a typosquat pattern.",
                    )
                    break

    if is_trusted and not any(f.code in ("userinfo_trick", "ip_host", "plain_http", "unusual_scheme", "nonstandard_port") for f in findings):
        findings = [Finding("trusted_domain", 0, f"{registrable} is on the trusted list.")]
        return Verdict(raw, host, 0, "safe", findings)

    score = min(100, sum(f.points for f in findings))
    findings.sort(key=lambda f: -f.points)
    return Verdict(raw, host, score, _level(score), findings)


def extract_urls(text: str) -> list[str]:
    """Pull links out of a chat message, trimming trailing punctuation."""
    urls = []
    for match in URL_RE.findall(text):
        urls.append(match.rstrip(".,;:!?\"'"))
    return urls


def analyze_message(text: str, trusted: tuple[str, ...] | list[str] = DEFAULT_TRUSTED) -> list[Verdict]:
    """Score every link in a message, worst first."""
    verdicts = [analyze_url(url, trusted) for url in extract_urls(text)]
    return sorted(verdicts, key=lambda v: -v.score)
