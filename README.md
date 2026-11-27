# Threat Research

[![validate-detections](https://github.com/ChrisssLeonnn/threat-research/actions/workflows/validate.yml/badge.svg)](https://github.com/ChrisssLeonnn/threat-research/actions/workflows/validate.yml)

Malware and phishing analyses of real attacks against small businesses in Mexico, with IOCs and detection rules.

| Date | Report | Family / technique |
|---|---|---|
| 2026-11 | [Spanish RFQ malspam → VB.NET loader → .NET Reactor → pixel-encoded payload](2026-11-agent-tesla-rfq-mexico/) | Agent Tesla · bitmap steganography · process hollowing |

| Resource | What |
|---|---|
| [`detections/`](detections/) | Sigma and YARA rules, validated in CI |
| [`feeds/`](feeds/) | IOC feed updated daily: CSV, JSON and STIX 2.1 |

**Licence:** reports are CC BY 4.0 and YARA rules are CC0 1.0. All indicators are defanged. No live malware is hosted here; samples are on MalwareBazaar by hash.

**Profiles:** [abuse.ch YARAify](https://yaraify.abuse.ch/user/52083/)
