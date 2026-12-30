# IOC feed

Indicators of compromise **confirmed** by my mail-triage pipeline (malware and phishing aimed at a small business in Mexico) and by manual analysis.

| File | Format |
|---|---|
| [`iocs.csv`](iocs.csv) | CSV: `first_seen,type,value,role,family,category,reference,incident` |
| [`iocs.json`](iocs.json) | JSON (same fields, plus metadata) |
| [`iocs.stix2.json`](iocs.stix2.json) | STIX 2.1 bundle (TLP:WHITE): indicators, malware families and `indicates` relationships. Ready for MISP / OpenCTI |

- **Values are raw (not defanged)** so tools can ingest them. Handle with care.
- **What is included:** only messages that the pipeline classified as malicious (malware or phishing), plus manually reviewed analyses. Fraud/BEC heuristics are never published.
- **What is left out on purpose:** outbound IPs of shared mail providers (Gmail, Outlook, Amazon SES, SendGrid), URL shorteners as domains, and From addresses that failed DMARC, because their owners were impersonated. The reports still describe them in context.
- **Correction, 2026-12-30:** earlier versions listed one Gmail outbound IP (`74.125.227.132`), the shortener `rebrand.ly` and several spoofed From addresses. **Remove them if you imported them.**
- **Updates:** daily. Samples are on MalwareBazaar (see `reference`). License CC0 1.0.
