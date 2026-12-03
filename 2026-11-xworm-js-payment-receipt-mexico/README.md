# "Comprobante de pago" lure: RAR5 named `.lzh` → double-extension JS → PowerShell → XWorm

*Christopher Leon · 2026-12-03 · TLP:CLEAR*

## TL;DR

- **Lure:** a Spanish "payment receipt for overdue invoices", received by a small business in Mexico on 2026-11-27 19:38 UTC. It landed in the spam folder.
- **Delivery:** an attachment named `….pdf.lzh` that is really a **RAR5** archive with one file inside, `….pdf.lzh.js`.
- **Chain, from sandbox runs:** the script starts PowerShell, drops and runs an executable, injects into another process and uses the Task Scheduler for persistence. The final payload is **XWorm**, C2 `196.251.102[.]231:7007`.
- **Sender:** an authenticated mailbox of a company in Thailand on a Kerio Connect server. The From header carries a display name and no address at all.
- **Overlap:** the C2 is in the same /24 as the XWorm C2 of [a second campaign](../2026-12-stolen-mailbox-xworm-agent-tesla-mexico/) that reached the same mailbox one day earlier through a different stolen account.

## 1. Email

| Field | Value |
|---|---|
| Subject | `COMPROBANTE DE PAGO_11.27.2026` |
| From | `"Asesor financiero" <>`: a display name with an empty address |
| Reply-To | `ventas@franekernl[.]com` |
| Return-Path / envelope sender | `<>` / `<#@[]>` |
| Message-ID | `<2499149814-17952@72.zyplus[.]com>` |
| Authenticated sender | `phongsathorn.m@msgthailand[.]com` (`Received: … authenticated user`) |
| SMTP client | 31.56.54[.]104 (AS58232) |
| First relay | `72.zyplus[.]com` / 43.229.149[.]72, Kerio Connect 9.4.1 (AS56309, Thailand) |
| Exit relay | `223.zyplus[.]com` / 103.13.29[.]223 |
| SPF / DKIM / DMARC | none / none / none |

- The body says the deposit slip for "the overdue invoices" is attached and asks the reader to issue the payment supplement, an echo of the "complemento de pago" that Mexican suppliers issue after being paid. It is signed by a "Finance Department".
- With no address in From there is no domain for DMARC to evaluate, so the result is `none`, not `fail`. Replies would go to the Reply-To domain.
- As in the other campaign, the sending account belongs to a real organisation and was used with valid credentials.

## 2. Attachment

| Layer | Name | Type | Size | sha256 |
|---|---|---|---|---|
| Attachment | `Escanear recibo de pago_2026-11-27_095840.pdf.lzh` | RAR5 | 87,110 B | `1ba6f169a3da4e80369ba75c6adc8a25c152bace7bddf55d2c67cd4d566e36e9` |
| Inside | `Escanear recibo de pago_2026-11-27_095840.pdf.lzh.js` | JavaScript | 116,556 B | `e04612fed47e2f78f8b13c6a24682983ff8007a975432207e6b56b61d7467ce1` |

- The archive starts with the RAR5 magic `52 61 72 21 1A 07 01 00`. `.lzh` is only a label.
- The script inside was last modified at 17:00 UTC on 27 Nov, about two and a half hours before the mail was sent.
- It has 859 lines, plausible identifiers such as `taskRun` and `node782`, a few comment lines and no URL in clear text. I did not deobfuscate it; the behaviour below comes from sandboxes.

## 3. Behaviour

What the [Triage report](https://tria.ge/reports/261127-ytx3fsev5n/) records (score 10/10):

- The JavaScript spawns an unexpected child process and launches **PowerShell**.
- An executable is dropped and run.
- Code is injected into another process (`SetThreadContext`, `WriteProcessMemory`).
- The Task Scheduler COM API is used, and the run is tagged with persistence.
- Outlook profiles are read and video capture drivers are enumerated.
- The **XWorm** payload is detected in memory and its configuration extracted: C2 **`196.251.102[.]231:7007`**.

About the family name: MalwareBazaar labels the sample AsyncRAT; Triage, VMRay and ReversingLabs call it XWorm, and community YARA rules for both families match the payload. I use XWorm because Triage extracted an XWorm configuration.

## 4. Infrastructure overlap

| Campaign | Delivery | XWorm C2 |
|---|---|---|
| This one (27 Nov) | stolen mailbox in Thailand, JS dropper | `196.251.102[.]231:7007` |
| [RFQ lure](../2026-12-stolen-mailbox-xworm-agent-tesla-mexico/) (26 Nov) | stolen hotel mailbox, VB.NET loader | `vallxx[.]duckdns[.]org:4689`, which resolved to `196.251.102[.]69` on 2026-12-03 |

- Both addresses belong to `196.251.102.0/24`, AS403005.
- ThreatFox lists `196.251.102[.]231:7007` as XWorm since 2026-11-18 and `196.251.102[.]69:7007` since 2026-11-10: the same port on both addresses.
- Two delivery routes that share nothing else end on the same network block within one day. That fits one operator, or one hosting cluster used by several. It does not prove either.

## Detection

- **Mail gateway:** quarantine attachments whose content is RAR (`52 61 72 21 1A 07`) and whose extension is not `.rar`; quarantine any archive that holds a `.js`, `.jse`, `.vbs` or `.wsf` file; treat a From header without an address as hostile.
- **Endpoint (Sigma):** [WSH running a double-extension JS from an archive](../detections/sigma/proc_creation_win_wscript_double_extension_js_from_archive.yml). Opening `.js` files with Notepad by default removes the whole chain.
- **Network:** block the C2 address and port in [`iocs.csv`](iocs.csv).

## IOCs

[`iocs.csv`](iocs.csv) in this folder. The same indicators are in the [daily feed](../feeds/). Samples are on MalwareBazaar by hash.

## MITRE ATT&CK

T1586.002 Compromise Accounts: Email Accounts · T1566.001 Spearphishing Attachment · T1036.007 Double File Extension · T1036.008 Masquerade File Type · T1204.002 Malicious File · T1059.007 JavaScript · T1059.001 PowerShell · T1055 Process Injection · T1053.005 Scheduled Task · T1114.001 Local Email Collection · T1125 Video Capture · T1571 Non-Standard Port
