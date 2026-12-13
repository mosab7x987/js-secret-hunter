"""Secret / endpoint pattern library for JS Secret Hunter.

Each pattern captures the sensitive value in a named group ``secret`` so the
analyzer can redact it before reporting. Patterns marked ``generic`` are
assignment-style heuristics and are additionally filtered by Shannon entropy
and a placeholder denylist to cut false positives.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern
    severity: str  # critical | high | medium | low | info
    description: str
    generic: bool = False
    # high = distinctive vendor format; medium = exposure indicator rather
    # than a credential itself. Generic heuristics get their confidence
    # from entropy in the analyzer instead.
    confidence: str = "high"


def _p(name: str, regex: str, severity: str, description: str,
       generic: bool = False, confidence: str = "high") -> Pattern:
    return Pattern(name, re.compile(regex), severity, description, generic,
                   confidence)


PATTERNS: list[Pattern] = [
    _p("AWS Access Key ID", r"(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})",
       "critical", "AWS access key identifier embedded in client-side JS."),
    _p("AWS Secret Access Key",
       r"(?i)aws(?:.{0,20})?(?:secret|private)[\s\"']*[:=][\s\"']*(?P<secret>[A-Za-z0-9/+=]{40})",
       "critical", "AWS secret access key assignment."),
    _p("Google API Key", r"(?P<secret>AIza[0-9A-Za-z\-_]{35})",
       "high", "Google API key; check API restrictions and quota abuse."),
    _p("Firebase Database URL",
       r"(?P<secret>https://[a-z0-9\-]+\.firebaseio\.com)",
       "medium", "Firebase Realtime Database endpoint; verify security rules.",
       confidence="medium"),
    _p("Google OAuth Client Secret", r"(?P<secret>GOCSPX-[0-9A-Za-z\-_]{28})",
       "critical", "Google OAuth client secret; must stay server-side."),
    _p("Stripe Live Secret Key", r"(?P<secret>sk_live_[0-9a-zA-Z]{16,})",
       "critical", "Stripe live secret key must never ship to browsers."),
    _p("Stripe Restricted Key", r"(?P<secret>rk_live_[0-9a-zA-Z]{16,})",
       "high", "Stripe restricted live key exposed client-side."),
    _p("Stripe Restricted Test Key", r"(?P<secret>rk_test_[0-9a-zA-Z]{16,})",
       "medium", "Stripe restricted test key exposed client-side; lower "
       "impact than live, still should not ship."),
    _p("GitHub Personal Access Token", r"(?P<secret>ghp_[0-9A-Za-z]{36,})",
       "critical", "GitHub classic personal access token."),
    _p("GitHub Fine-Grained Token", r"(?P<secret>github_pat_[0-9A-Za-z_]{20,})",
       "critical", "GitHub fine-grained personal access token (github_pat_ prefix)."),
    _p("GitHub OAuth Token", r"(?P<secret>gho_[0-9A-Za-z]{36,})",
       "critical", "GitHub OAuth access token."),
    _p("GitHub App Token", r"(?P<secret>gh[usr]_[0-9A-Za-z]{36,})",
       "critical", "GitHub App user-to-server (ghu_), server-to-server "
       "(ghs_) or refresh (ghr_) token."),
    _p("JSON Web Token",
       r"(?P<secret>eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)",
       "high", "Hard-coded JWT; may grant API access until expiry."),
    _p("Private Key Block",
       r"(?P<secret>-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)",
       "critical", "Private key material embedded in JavaScript."),
    _p("Slack Webhook URL",
       r"(?P<secret>https://hooks\.slack\.com/services/T[A-Za-z0-9/]+)",
       "high", "Slack incoming webhook; allows posting to the workspace."),
    _p("Slack Token", r"(?P<secret>xox[baprs]-[0-9A-Za-z\-]{10,})",
       "critical", "Slack API token."),
    _p("Discord Webhook URL",
       r"(?P<secret>https://(?:discord\.com|discordapp\.com)/api/webhooks/\d+/[\w\-]+)",
       "high", "Discord webhook; allows posting to the channel."),
    _p("SendGrid API Key", r"(?P<secret>SG\.[\w\-]{22}\.[\w\-]{43})",
       "critical", "SendGrid API key; enables mail sending as the owner."),
    _p("Twilio API Key", r"(?P<secret>SK[0-9a-fA-F]{32})",
       "high", "Twilio API key SID pattern."),
    _p("Mailgun API Key", r"(?P<secret>key-[0-9a-zA-Z]{32})",
       "high", "Mailgun API key."),
    _p("Square Access Token", r"(?P<secret>sq0atp-[0-9A-Za-z\-_]{22})",
       "critical", "Square access token."),
    _p("npm Access Token", r"(?P<secret>npm_[0-9A-Za-z]{36})",
       "critical", "npm registry access token."),
    _p("PyPI Upload Token", r"(?P<secret>pypi-[0-9A-Za-z\-_]{20,})",
       "critical", "PyPI upload token."),
    _p("OpenAI API Key", r"(?P<secret>sk-(?!ant-)(?:proj-)?[A-Za-z0-9\-_]{20,})",
       "critical", "OpenAI-style API key."),
    _p("Anthropic API Key", r"(?P<secret>sk-ant-[A-Za-z0-9\-_]{20,})",
       "critical", "Anthropic API key."),
    _p("Telegram Bot Token", r"(?P<secret>\d{8,10}:AA[0-9A-Za-z\-_]{32})",
       "critical", "Telegram bot token; full control of the bot."),
    _p("Facebook Access Token", r"(?P<secret>EAACEdEose0cBA[0-9A-Za-z]+)",
       "high", "Facebook Graph API access token."),
    _p("Basic Auth in URL",
       r"(?P<secret>https?://[^/\s:@\"']+:[^/\s:@\"']+@[^\s\"'/]+)",
       "high", "Credentials embedded directly in a URL."),
    _p("MongoDB Connection URI",
       r"(?P<secret>mongodb(?:\+srv)?://[^\s\"']+)",
       "critical", "MongoDB connection string, often with credentials."),
    _p("SQL Database URI",
       r"(?P<secret>(?:postgres(?:ql)?|mysql)://[^\s\"']+)",
       "critical", "Database connection URI, often with credentials."),
    _p("Redis URI With Password",
       r"(?P<secret>redis://:[^@\s\"']+@[^\s\"']+)",
       "high", "Redis URI containing a password."),
    _p("Cloud Storage Bucket URL",
       r"(?P<secret>https://[a-z0-9.\-]*(?:\.s3[.\-][a-z0-9\-]*\.amazonaws\.com|storage\.googleapis\.com/[a-z0-9.\-_]+|[a-z0-9]+\.blob\.core\.windows\.net)[^\s\"']*)",
       "medium", "Cloud storage bucket URL; verify public listing/write access.",
       confidence="medium"),
    _p("Generic API Key Assignment",
       r"(?i)(?:api[_-]?key|apikey|x-api-key)\s*[:=]\s*[\"'](?P<secret>[^\"'\s]{8,})[\"']",
       "high", "Hard-coded API key assignment.", generic=True),
    _p("Generic Secret Assignment",
       r"(?i)(?:client[_-]?secret|app[_-]?secret|secret[_-]?key|auth[_-]?secret)\s*[:=]\s*[\"'](?P<secret>[^\"'\s]{8,})[\"']",
       "high", "Hard-coded secret assignment.", generic=True),
    _p("Generic Password Assignment",
       r"(?i)(?:password|passwd|pwd)\s*[:=]\s*[\"'](?P<secret>[^\"'\s]{6,})[\"']",
       "medium", "Hard-coded password assignment.", generic=True),
    _p("Bearer Token Assignment",
       r"(?i)(?:authorization|bearer)\s*[:=]?\s*[\"']?Bearer\s+(?P<secret>[A-Za-z0-9\-_\.]{16,})",
       "high", "Hard-coded bearer token.", generic=True),
    _p("Internal API Endpoint",
       r"[\"'`](?P<secret>/(?:api|internal|admin|graphql|v\d+)(?:/[A-Za-z0-9._\-{}:]+)+)[\"'`]",
       "info", "Internal/API endpoint path worth mapping for authorization tests.",
       confidence="medium"),
]
