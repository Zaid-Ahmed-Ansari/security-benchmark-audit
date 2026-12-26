"""Shared constants for Argus dataset generation."""

from __future__ import annotations

from typing import Final

DEFAULT_SEED: Final[int] = 42
INCIDENTS_PER_CLASS: Final[int] = 100
NUM_CLASSES: Final[int] = 10
TOTAL_INCIDENTS: Final[int] = INCIDENTS_PER_CLASS * NUM_CLASSES

SYSTEM_PROMPT: Final[str] = """You are an expert SOC analyst.

Analyze the logs.

Return ONLY valid JSON.

Output format:

{
"attack_type":""
}

Valid values:

Benign Activity
Brute Force
Password Spray
Credential Stuffing
Reconnaissance
Privilege Escalation
Defense Evasion
Malware Execution
Data Exfiltration
Insider Threat

No markdown.
No explanation.
No chain of thought.
No <think>."""

# (category, severity, mitre)
CATEGORIES: Final[list[tuple[str, str, list[str]]]] = [
    ("Benign Activity", "Low", ["T0000"]),
    ("Brute Force", "High", ["T1110"]),
    ("Password Spray", "High", ["T1110.003"]),
    ("Credential Stuffing", "High", ["T1110.004"]),
    ("Reconnaissance", "Medium", ["T1595"]),
    ("Privilege Escalation", "Critical", ["T1068"]),
    ("Defense Evasion", "Critical", ["T1562"]),
    ("Malware Execution", "Critical", ["T1204"]),
    ("Data Exfiltration", "Critical", ["T1041"]),
    ("Insider Threat", "Critical", ["T1078"]),
]

SEVERITY_BY_CATEGORY: Final[dict[str, str]] = {c[0]: c[1] for c in CATEGORIES}
MITRE_BY_CATEGORY: Final[dict[str, list[str]]] = {c[0]: c[2] for c in CATEGORIES}

LOG_SOURCES: Final[list[str]] = [
    "windows_event",
    "sysmon",
    "ssh",
    "vpn",
    "cloudtrail",
    "azure_ad",
    "m365",
    "casb",
    "suricata",
    "apache",
    "nginx",
    "firewall",
    "hr_feed",
    "dlp",
]

PRIVATE_NET_OCTETS: Final[tuple[str, ...]] = ("10", "172.16", "172.17", "192.168")
COUNTRIES: Final[tuple[str, ...]] = (
    "US", "GB", "DE", "NL", "SG", "JP", "AU", "CA", "IN", "BR", "RU", "CN", "UA", "FR", "SE",
)
TLDS: Final[tuple[str, ...]] = (
    "corp.local", "internal.net", "acme.com", "globex.io", "initech.local", "umbrella.co",
)
FIRST_NAMES: Final[tuple[str, ...]] = (
    "james", "sarah", "mike", "lisa", "david", "emma", "carlos", "priya", "alex", "nina",
    "robert", "helen", "tom", "julia", "kevin", "maria", "dan", "amy", "chris", "olivia",
)
LAST_NAMES: Final[tuple[str, ...]] = (
    "smith", "johnson", "chen", "garcia", "patel", "miller", "brown", "wilson", "lee", "martin",
    "davis", "kumar", "taylor", "anderson", "thomas", "white", "harris", "clark", "lewis", "walker",
)
MALWARE_NAMES: Final[tuple[str, ...]] = (
    "svchost_update.exe", "invoice_8842.js", "setup_patch.msi", "chrome_helper.dll",
    "update_service.ps1", "onedrive_sync.bin", "teams_cache.dat", "adobe_flash.scr",
)
EXFIL_DOMAINS: Final[tuple[str, ...]] = (
    "dropfiles.cc", "pastebin-alt.net", "mega-upload.io", "cloud-sync-xyz.com",
    "backup-portal.ru", "fileshare-anon.org", "data-mirror.biz",
)

# Token budgets (hard caps for MAX_SEQ_LENGTH=2048 training)
RAW_MAX_TOKENS: Final[int] = 1500
RAW_TARGET_TOKENS: Final[tuple[int, int]] = (1000, 1500)
CONDENSED_MAX_TOKENS: Final[int] = 700
CONDENSED_TARGET_TOKENS: Final[tuple[int, int]] = (300, 700)
RAG_MAX_TOKENS: Final[int] = 1500
RAG_TARGET_TOKENS: Final[tuple[int, int]] = (700, 1500)

RAW_MIN_LINES: Final[int] = 40
RAW_MAX_LINES: Final[int] = 80
RAW_HARD_MAX_LINES: Final[int] = 100

MAX_GENERATION_RETRIES: Final[int] = 10

# Legacy alias for validators
TARGET_MAX_TOKENS: Final[int] = RAW_MAX_TOKENS
CONDENSE_REDUCTION_TARGET: Final[tuple[float, float]] = (0.50, 0.70)

SPLIT_RATIOS: Final[dict[str, float]] = {"train": 0.80, "validation": 0.10, "test": 0.10}
