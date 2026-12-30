# Threat Research

[![validate-detections](https://github.com/ChrisssLeonnn/threat-research/actions/workflows/validate.yml/badge.svg)](https://github.com/ChrisssLeonnn/threat-research/actions/workflows/validate.yml)

Malware and phishing analyses of real attacks against small businesses in Mexico, with IOCs and detection rules.

Every case starts with a mail that reached a real mailbox. An automated pipeline quarantines it and drafts the record; each report here was then written and checked by hand. Reports say what was observed, what comes from third-party sandboxes and what is still unknown, and errors are corrected in the open.

## Reports

| Date | Report | Family / technique |
|---|---|---|
| 2026-12 | [Fake "Shopify Support" from Gmail: a lure with no link and no attachment](2026-12-fake-shopify-support-reply-lure/) | Brand impersonation · reply-only phishing · passes SPF, DKIM and DMARC |
| 2026-12 | ["Your page can earn money": Meta monetization phish and its SCAN PROMAX kit](2026-12-meta-monetization-phish-scan-promax-kit/) | Phishing kit · Telegram exfiltration · 2FA theft · Salesforce relay |
| 2026-12 | [Purchase-order lure → padded JScript → reversed-base64 CAB → LuaJIT loader → XLoader](2026-12-purchase-order-js-cab-luajit-formbook-mexico/) | XLoader (FormBook) · LuaJIT FFI loader · hidden Run value · ETW patching · strings and protected functions decrypted |
| 2026-12 | [One stolen hotel mailbox, four lures in eight days (updated: a fifth on 10 Dec)](2026-12-stolen-mailbox-xworm-agent-tesla-mexico/) | XWorm · Agent Tesla · campaign tracking · RAR5 under other extensions |
| 2026-11 | ["Comprobante de pago" lure → RAR5 named .lzh → double-extension JS → PowerShell](2026-11-xworm-js-payment-receipt-mexico/) | XWorm · JS dropper · shared C2 network |
| 2026-11 | [Spanish RFQ malspam → VB.NET loader → .NET Reactor → pixel-encoded payload](2026-11-agent-tesla-rfq-mexico/) | XWorm (first published as Agent Tesla) · bitmap steganography · process hollowing |
| 2026-10 | [Facturas CFDI falsas en PDF con contraseña](2026-10-facturas-cfdi-pdf-con-contrasena/) (in Spanish) | Phishing · AES-encrypted PDF lure · hidden link |

## Resources

| Resource | What |
|---|---|
| [`detections/`](detections/) | Sigma and YARA rules, validated and tested in CI |
| [`feeds/`](feeds/) | IOC feed updated daily: CSV, JSON and STIX 2.1 |
| [`metrics/`](metrics/) | Monthly totals of the triage pipeline |

**Found a mistake or a false positive?** Open an [issue](https://github.com/ChrisssLeonnn/threat-research/issues) with the rule or report name. Please do not attach live malware or personal data.

**Licence:** reports are CC BY 4.0 and YARA rules are CC0 1.0 ([details](LICENSE.md)). Indicators in the reports are defanged; the feed carries raw values. No live malware is hosted here; samples are on MalwareBazaar by hash.

**Profiles:** [abuse.ch YARAify](https://yaraify.abuse.ch/user/52083/)
