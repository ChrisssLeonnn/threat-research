# Threat Research

[![validate-detections](https://github.com/ChrisssLeonnn/threat-research/actions/workflows/validate.yml/badge.svg)](https://github.com/ChrisssLeonnn/threat-research/actions/workflows/validate.yml)

Malware and phishing analyses of real attacks against small businesses in Mexico, with IOCs and detection rules.

| Date | Report | Family / technique |
|---|---|---|
| 2026-12 | [Purchase-order lure → padded JScript → reversed-base64 CAB → LuaJIT loader → XLoader](2026-12-purchase-order-js-cab-luajit-formbook-mexico/) | XLoader (FormBook) · LuaJIT FFI loader · hidden Run value · ETW patching · strings and protected functions decrypted |
| 2026-12 | [One stolen hotel mailbox, four lures in eight days](2026-12-stolen-mailbox-xworm-agent-tesla-mexico/) | XWorm · Agent Tesla · campaign tracking · RAR5 under other extensions |
| 2026-11 | ["Comprobante de pago" lure → RAR5 named .lzh → double-extension JS → PowerShell](2026-11-xworm-js-payment-receipt-mexico/) | XWorm · JS dropper · shared C2 network |
| 2026-11 | [Spanish RFQ malspam → VB.NET loader → .NET Reactor → pixel-encoded payload](2026-11-agent-tesla-rfq-mexico/) | XWorm (first published as Agent Tesla) · bitmap steganography · process hollowing |
| 2026-10 | [Facturas CFDI falsas en PDF con contraseña](2026-10-facturas-cfdi-pdf-con-contrasena/) (in Spanish) | Phishing · AES-encrypted PDF lure · hidden link |

| Resource | What |
|---|---|
| [`detections/`](detections/) | Sigma and YARA rules, validated in CI |
| [`feeds/`](feeds/) | IOC feed updated daily: CSV, JSON and STIX 2.1 |

**Licence:** reports are CC BY 4.0 and YARA rules are CC0 1.0. Indicators in the reports are defanged; the feed carries raw values. No live malware is hosted here; samples are on MalwareBazaar by hash.

**Profiles:** [abuse.ch YARAify](https://yaraify.abuse.ch/user/52083/)
