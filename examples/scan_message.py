"""Moderator-style example: scan a message, act on the worst link.

Run from the repository root:  python examples/scan_message.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from community_link_guard import analyze_message

MESSAGE = (
    "Official mint is live, claim before it ends: "
    "https://discord.com/channels/123 and mirror https://disc0rd-giveaway.click/claim"
)

for verdict in analyze_message(MESSAGE):
    print(f"{verdict.level.upper():6} {verdict.score:>3}/100  {verdict.url}")
    for finding in verdict.findings:
        print(f"         - {finding.detail}")
    if verdict.level == "high":
        print("         -> action: delete message, warn member, log the domain")
