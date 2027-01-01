# community-link-guard

**Offline phishing-link scoring for Discord and Telegram moderators.**

Most wallet drains in Web3 and gaming communities do not start with an
exploit. They start with a link: a giveaway on `disc0rd-giveaway.click`, a
"mint" on `discord.com.evil-host.net`, a support page behind a shortener.
The link *looks* right at a glance, and by the time a moderator reads it
character by character, members have already clicked.

`community-link-guard` reads the link the way an attacker hopes nobody
will. It scores structural signals that are visible in the URL itself —
lookalike domains, homograph characters, brand names parked in
subdomains, userinfo tricks, punycode, IP-literal hosts, shorteners — and
explains every point, so a moderator can show the member exactly why the
message was removed.

It never fetches the URL. Checking a suspicious link should not mean
visiting it, and a bot should not need network access to make this call.

## Quick start

No dependencies. Python 3.10+.

```bash
git clone https://github.com/AliLuckyyy/community-link-guard
cd community-link-guard

python -m community_link_guard https://discord.com/channels/123 \
                              https://disc0rd-giveaway.click/claim \
                              "https://discord.com@evil-host.net/claim"
```

Real output:

```text
[OK  ]   0/100  https://discord.com/channels/123
          0  trusted_domain: discord.com is on the trusted list.
[HIGH]  60/100  https://disc0rd-giveaway.click/claim
        +50  brand_in_domain: Domain borrows the name 'discord' but is not discord.com.
        +10  suspicious_tld: '.click' is frequently used by throwaway phishing sites.
[MED ]  45/100  https://discord.com@evil-host.net/claim
        +45  userinfo_trick: Text before '@' ('discord.com') is not the site; the real host is evil-host.net.
```

Exit codes make it scriptable: `0` clean, `1` medium risk present,
`2` high risk present, `64` usage error.

Scan a whole message, or pipe one in:

```bash
python -m community_link_guard --message "mint live https://discord.com.evil-host.net/claim hurry" --json
echo "check this https://bit.ly/3xYzAbc" | python -m community_link_guard
```

## Use it in a bot

```python
from community_link_guard import analyze_message

TRUSTED = ("discord.com", "discord.gg", "yourproject.xyz", "opensea.io")

async def on_message(message):
    for verdict in analyze_message(message.content, trusted=TRUSTED):
        if verdict.level == "high":
            await message.delete()
            reasons = "; ".join(f.detail for f in verdict.findings)
            await message.channel.send(
                f"Removed a likely phishing link ({verdict.host}). {reasons}"
            )
            break
```

`analyze_message` returns verdicts worst-first. `analyze_url` scores a
single link. Every `Verdict` carries `url`, `host`, `score` (0–100),
`level` (`safe` / `low` / `medium` / `high`) and a list of `Finding`s
with stable machine-readable `code`s, so you can allowlist, log, or
localise by code instead of parsing text.

## What it checks

| Signal | Code | Points | Example |
|---|---|---:|---|
| Homograph of a trusted domain | `homograph` | 70 | `disc0rd.com`, `dіscord.com` (Cyrillic і) |
| Brand name in subdomain | `brand_in_subdomain` | 65 | `discord.com.evil-host.net` |
| Typosquat, 1 character off | `lookalike_domain` | 60 | `metamaskk.io` |
| Brand name borrowed in domain | `brand_in_domain` | 50 | `discord-giveaway.xyz` |
| Typosquat, 2 characters off | `lookalike_domain` | 45 | `discrod.com` |
| Userinfo `@` trick | `userinfo_trick` | 45 | `discord.com@evil-host.net` |
| Raw IP host | `ip_host` | 40 | `185.220.10.4/login` |
| Link shortener | `shortener` | 35 | `bit.ly/...` |
| Punycode hostname | `punycode` | 35 | `xn--dscord-5ya.com` |
| Non-ASCII hostname | `unicode_host` | 30 | lookalike letters in the host |
| Percent-encoded host | `encoded_host` | 25 | obfuscated hostname |
| Plain http / deep subdomains / odd port | `plain_http` etc. | 15 | weak signals, they stack |
| Suspicious TLD, hyphen stuffing, digit-heavy label | `suspicious_tld` etc. | 10 | noted, never condemned alone |

Scores are capped at 100. Levels: `safe` < 15, `low` 15–34,
`medium` 35–59, `high` ≥ 60. A domain on your trusted list scores 0 —
unless the link still plays a trick (userinfo, IP host, plain http,
odd port), in which case the trick is reported anyway.

Homograph detection folds lookalike characters (Cyrillic/Greek twins and
digit substitutions like `0→o`, `1→l`) into a skeleton before comparing,
so `disc0rd-giveaway` is recognised as borrowing the `discord` name even
though no substring matches literally.

## Trusted domains

Defaults cover common community destinations (`discord.com`, `t.me`,
`ethereum.org`, `metamask.io`, `opensea.io`, `uniswap.org`, `github.com`,
`x.com`, …). Add your own project domains — this is what makes the
lookalike checks protect *your* brand, not just Discord's:

```bash
python -m community_link_guard --trusted yourproject.xyz --trusted mint.yourproject.xyz <url>
python -m community_link_guard --trusted-file trusted.txt --message "..."
```

`trusted.txt` is one domain per line, `#` for comments. Use
`--no-defaults` to rely only on your own list.

## How it works

```mermaid
flowchart LR
    A[Chat message] --> B[extract_urls]
    B --> C[Parse + registrable domain]
    C --> D{Trusted?}
    D -- yes, no tricks --> E[safe, 0/100]
    D -- no --> F[Structural checks]
    F --> G[Skeleton + edit-distance<br/>vs trusted brands]
    G --> H[Score + named findings]
    H --> I[Moderator action / JSON / exit code]
```

The registrable-domain step is what defeats `discord.com.evil-host.net`:
the tool works out that the actual site is `evil-host.net` and that
`discord` is only decoration in the subdomain.

## Honest limitations

- **Heuristics, not a verdict.** A high score means "a human should look
  before members click", not "proven scam". A legitimate fan site like
  `discord-bot-list.example` will be flagged for borrowing the name;
  allowlist it via `--trusted` if your community uses it.
- **No fetching, by design.** It cannot see where a shortener or redirect
  chain lands, whether a page asks for a seed phrase, or domain age.
  Pair it with a resolver/sandbox step if you need destination checks —
  and never resolve from a moderator's own machine.
- **Small built-in suffix list.** Registrable-domain detection covers
  common two-part suffixes (`co.uk`, `com.au`, …) but is not the full
  Public Suffix List.
- **Brand list = trusted list.** Lookalike checks only protect brands you
  list. Add every domain your community legitimately links to.

## Development

```bash
python -m unittest discover -s tests -v   # 26 tests, stdlib only
python examples/scan_message.py           # moderator-style example
```

CI runs the suite on Python 3.10–3.13.

## Roadmap

- Optional redirect-chain resolution in a sandboxed fetcher, off by default
- Full Public Suffix List support behind a flag
- Discord/Telegram bot templates using this library
- Confusable-skeleton coverage for more scripts

## License

MIT — see [LICENSE](LICENSE).
