# One stolen hotel mailbox, four lures in eight days: XWorm first, then Agent Tesla

*Christopher Leon · 2026-12-03 · TLP:CLEAR*

Follow-up to [the Spanish "RFQ" malspam of 26 Nov](../2026-11-agent-tesla-rfq-mexico/). The mailbox behind that message kept sending. This report follows the whole run and corrects the family I gave the first sample.

> **Update, 2026-12-30.** The same mailbox sent a fifth lure on 10 December, from a new address. See [section 7](#7-update-a-fifth-mail-on-10-december). The text below stands as published on 3 December.

## TL;DR

- **One sender, four mails.** From 26 Nov to 3 Dec 2026 a small business in Mexico received four Spanish quotation lures. All four were submitted through the same stolen mailbox, `gm.ssh1@ghi-hotels[.]net`, from the same Telmex broadband address in Mexico, `189.232.124[.]16`. Each one spoofed a different From domain.
- **The payload changes.** Mail 1 delivers **XWorm** (C2 `vallxx[.]duckdns[.]org:4689`). Mails 2, 3 and 4 deliver **Agent Tesla**.
- **Every attachment is a RAR5 archive under another extension:** `.gz`, `.UU`, `.gz`, `.arj`. One gateway check, "the content is RAR and the extension is not `.rar`", stops all four.
- **Same loader builder, new build.** Mails 3 and 4 carry a VB.NET decoy application built like the one in mail 1. My first YARA rule was written around that build's decoy strings and missed the new one. A rule written around the builder is below.
- **The abuse report did not stop the mailbox.** The relay's hosting provider acknowledged receipt of the report on 27 Nov. The mailbox sent again on 29 Nov and twice on 3 Dec.
- **Correction.** I published mail 1 as Agent Tesla, following antivirus naming. Two sandboxes that got past its sleep evasion identify the payload as XWorm.

## 1. The four mails

| # | Received (UTC) | Spoofed From domain | Subject | Attachment | Payload |
|---|---|---|---|---|---|
| 1 | 2026-11-26 23:11 | `rmadmon[.]com` | RFQ n.º 534236524 (Imágenes de muestra) | `.gz` → RAR5 → .NET exe, 560,640 B | XWorm |
| 2 | 2026-11-29 20:41 | `cmusa[.]com[.]pe` | Solicitud de nuevos pedidos de venta y presupuestos | `.UU` → RAR5 → .NET exe, 2,719,744 B | Agent Tesla |
| 3 | 2026-12-03 15:42 | `oktomx[.]com` | ¿Podría , por favor, proporcionar lo que se adjunta de inmediato? | `.gz` → RAR5 → .NET exe, 844,288 B | Agent Tesla |
| 4 | 2026-12-03 16:45 | `uta[.]org[.]ar` | OFERTA URGENTE POR EL MATERIAL QUE SE ADJUNTA. | `.arj` → RAR5 → the same exe as mail 3 | Agent Tesla |

- The owners of the four From domains are not involved. Their addresses were spoofed and DMARC failed on every mail.
- The bodies are short HTML in Spanish. Mail 2 says that "a former customer of yours gave us your contact details" and promises 100 % payment in advance. Mail 3 is one line: "Can you supply what is attached immediately?"
- Three of the four reached the inbox past the mailbox provider's spam filter. Only mail 4 went to the spam folder.
- My triage pipeline quarantined mails 2 to 4 between 2 and 5 minutes after delivery. Mail 1 arrived the day before the pipeline went live.

## 2. What never changes: the sender

Headers of mails 2 to 4, read from the raw messages. Mail 1 shows the same sender, relay and client address.

| Field | Value |
|---|---|
| Authenticated sender | `X-Authenticated-Sender: vps100075.inmotionhosting[.]com: gm.ssh1@ghi-hotels[.]net` |
| Relay | `vps100075.inmotionhosting[.]com` / 173.231.228[.]13, Exim 4.100.2, `esmtpsa` over TLS 1.3 |
| SMTP client | 189.232.124[.]16, HELO `acceso-189.232.124.16.prod-infinitum[.]com[.]mx` |
| DKIM | `pass`, but for `d=ghi-hotels[.]net; s=default`: the relay's domain, not the From domain |
| SPF / DMARC | SPF `fail` or `softfail` for the From domain; DMARC `fail` |
| Message-ID | `<YYYYMMDDhhmmss.` + 16 uppercase hex digits + `@` + spoofed domain + `>`, on the sender's clock (UTC−6) |
| MIME boundary | `----=_NextPart_000_0012_` + 8 hex digits + `.` + 8 hex digits |

- The client address did not change in eight days. Whoever submits these mails does it from one fixed broadband line, or through one infected machine on it.
- `X-Authenticated-Sender` is written by the relay, not by the attacker. It is the most reliable field to block on: the From address, the subject, the attachment name and the payload all changed, and this header did not.

## 3. The attachments

| # | Name as sent | Real type | Size | Archive member modified (UTC) |
|---|---|---|---|---|
| 2 | `Especificaciones_de_la_cotización.xlam(~732 KB).UU` | RAR5 | 1,611,918 B | 2026-11-27 22:53 |
| 3 | `Proporcionar información.gz` | RAR5 | 530,762 B | 2026-12-03 13:37 |
| 4 | `Pedido de material, según se adjunta.arj` | RAR5 | 530,786 B | 2026-12-03 13:37 |

Member times as shown by 7-Zip on a host set to UTC.

- All of them start with the RAR5 magic `52 61 72 21 1A 07 01 00`. The extensions are ones that archive tools such as WinRAR handle, and those tools read the format from the content, so the file opens normally.
- Each archive holds one `.exe` with the same base name. In mail 2 the name ends in `.xlam(~732 KB).exe`, which reads like an Excel add-in and its size when Windows hides the extension.
- The archive of mail 2 was packed two days before it was sent. The executable of mails 3 and 4 was packed two hours before the first of them and archived again under a new name for the second: same member, same timestamp, different archive hash.

## 4. The payloads

### 4.1 Mail 1: XWorm, not Agent Tesla

- [Triage](https://tria.ge/reports/261127-ytyc8aev5p/) detects the XWorm payload in memory and extracts the C2 **`vallxx[.]duckdns[.]org:4689`**. VMRay reports the same family. Triage also records the `RegAsm.exe` execution described in the first report.
- ThreatFox has listed that host as an XWorm C2 since 2026-10-26. On 2026-12-03 it resolved to `196.251.102[.]69` (AS403005).
- An independent analyst reproduced the static chain in a comment on the [MalwareBazaar sample page](https://bazaar.abuse.ch/sample/64fe92d83db4cbcc914c6406d802a082bdd48a174a702e1bea1a3b0d5c295bbf/) and reported the same C2: XOR `0xEB` on every 9th byte, a .NET Reactor DLL, and three 76×76 bitmaps that hold 33,939 bytes.
- **What I got wrong.** I took the family from antivirus names on the loader (34 of 68 engines) while the payload was still encrypted. Detections on a crypter name what it usually carries, not what it carries this time. A family belongs in a report only after the payload has been seen.
- The stage 1 rule I published on YARAhub has since matched two samples that other researchers submitted to MalwareBazaar: `dbb6c36fdbce638a4a484cac2ee860922f8a6b11c8e61d396e36bfb36a39bf40` (2026-12-02, labelled DarkTortilla, 560,640 B like mine) and `6e3e9e0ec4b1e0de014dc0324a385cc9b7000b37bc7474343202d321b16c09f0` (2026-11-30, labelled Agent Tesla). The same decoy build travels with different payloads, which fits a shared crypter better than one actor's private tool.

### 4.2 Mail 2: Agent Tesla in a different wrapper

- .NET executable, 2,719,744 B, sha256 `1e15ba90f0dfa86163197521a8351d08bc767aaec3dcfd0055aeaa3378f9604e`. The version information is empty except for a random internal name, `LX_C0lmTD_k-if55Ts_i.exe`.
- Its resource names imitate a legitimate .NET library namespace (`Eco.Persistence.*.bmp`), next to `defaults_cfg.dat`, `glyph_8f10.dat` and `manifest_20be.bin`.
- **A complete .NET DLL sits unencrypted inside `.text`** at file offset 538,376: 87,552 B, sha256 `cf32871bbb044e90e91b4b47d8bf4fbc089610f8e98006b3aa0c586d30583d12`. UnpacMe extracts the same file.
- Family: Agent Tesla according to ANY.RUN, Intezer, VMRay and CERT Polska's MWDB. The [ANY.RUN task](https://app.any.run/tasks/c4d955ee-822c-4336-a989-42070f7d1208) is tagged with SMTP exfiltration, an external IP check and autostart persistence. Triage scored it 3/10, so it did not detonate there.
- This is not the VB.NET loader of mails 1, 3 and 4. It has no Visual Basic runtime and no hex-named resource set.

### 4.3 Mails 3 and 4: the VB.NET decoy loader, rebuilt

The executable of 3 Dec is put together like the one of 26 Nov.

| | Mail 1 (26 Nov) | Mails 3 and 4 (3 Dec) |
|---|---|---|
| sha256 | `64fe92d8…5bbf` | `2164bc90…70b8` |
| Size | 560,640 B | 844,288 B |
| Invented product / company | Adisalix / Segilian | Enegimatid / Ferilam |
| Decoy description | soap and lye safety calculator | "Deterministic Energy Monitoring Dashboard" |
| Resource sets | `kPa9Le2y.Resources`, `28e078f8e523e0.Resources` | `6Ykgm7Ge.Resources`, `6Ykgm7Ge.g`, `8e88a658880770.Resources` |
| Decoy interface | VB.NET WinForms: `mainMenuStrip`, `fileMenu`, `helpMenu`, a DataGridView | the same scaffold |
| Loader calls | VB late binding (`NewLateBinding.LateGet`) | the same |
| Stage 2 | XOR-masked PE in a `.grn` resource | not in a plain resource; not reversed |
| Payload | XWorm | Agent Tesla |

- Both have a resource set whose root namespace is 14 hex digits, a second one named with 8 random characters, and Bitmap resources.
- Triage flags .NET Reactor on both. UnpacMe tags the 3 Dec file `triage_darktortilla_loader`.
- Family of the 3 Dec file: Agent Tesla on [Triage](https://tria.ge/reports/261203-s66bpsaz4l/) (10/10: Outlook profile access, external IP lookup, injection through `SetThreadContext` and `WriteProcessMemory`), on [ANY.RUN](https://app.any.run/tasks/f628458c-b1bc-43af-8b23-ce47f0b640f2) (SMTP exfiltration) and on VMRay.
- I did not reverse this build. Where stage 2 is stored and which mailbox receives the stolen data are still open.

## 5. Related: the JS dropper of 27 Nov

One day after mail 1 the same business received a lure that looks unrelated: another stolen mailbox, another country, a JavaScript dropper instead of an executable. It also delivers XWorm, and its C2, `196.251.102[.]231:7007`, is in the same /24 as the address behind mail 1's C2. ThreatFox also lists `196.251.102[.]69:7007` (2026-11-10), which is the same port on the other address.

I read this as one operator, or one XWorm hosting cluster, served by several delivery routes. It does not prove either. Details in [the JS dropper report](../2026-11-xworm-js-payment-receipt-mexico/).

## 6. Timeline

| Date (UTC) | Event |
|---|---|
| 2026-10-26 | `vallxx[.]duckdns[.]org` first listed on ThreatFox as an XWorm C2 |
| 2026-11-26 | Mail 1 (XWorm) |
| 2026-11-27 | Abuse report with full headers sent to the relay's hosting provider; receipt acknowledged the same day |
| 2026-11-29 | Mail 2 (Agent Tesla) from the same mailbox |
| 2026-12-03 | Mails 3 and 4 (Agent Tesla) from the same mailbox, one hour apart |

## 7. Update: a fifth mail on 10 December

| Field | Value |
|---|---|
| Received (UTC) | 2026-12-10 06:40:30, spam folder; quarantined 52 seconds later |
| Subject | `Confirmación de pago y aviso de remesa` |
| Spoofed From | `reservaciones@tony[.]mx` (domain owner not involved; SPF and DMARC fail) |
| Authenticated sender | the same: `vps100075.inmotionhosting[.]com: gm.ssh1@ghi-hotels[.]net` |
| SMTP client | **new**: `189.189.192[.]41`, again a Telmex address |
| Attachment | `Confirmación de pago y aviso de remesa.uu`, a RAR archive, 171,705 B |
| Inside | `Confirmación de pago y aviso de remesa.exe`, 733,184 B, sha256 `178018527d13704c85080673eba00003fab303f6ec2f8adaee97fb11e60469bb` |
| Payload | Agent Tesla |

- **What changed:** the client address, so the "one fixed line" reading in section 2 no longer holds, and the wrapper. This executable is native **Visual Basic 6**, not .NET, so neither VB.NET loader rule covers it.
- **What did not:** the mailbox, the relay, and a RAR archive under another extension. The two gateway checks below stop this mail as well.
- The family comes from a public [ANY.RUN task](https://app.any.run/tasks/9f5e9675-201c-46ed-a510-c2f1b3feb592): WMI, `InstallUtil.exe` as host for a .NET payload, an external IP check through `ip-api.com`, and SMTP exfiltration. I did not unpack it, and the receiving mailbox is unknown.

## Detection

**Mail gateway**

1. Quarantine attachments whose content is RAR (`52 61 72 21 1A 07`) and whose extension is not `.rar`. This matches 4 of 4 here and the JS dropper too.
2. Quarantine when `X-Authenticated-Sender` names a domain other than the From domain, DMARC fails and an archive is attached.
3. Block `X-Authenticated-Sender` values that end in `gm.ssh1@ghi-hotels.net` until that mailbox is cleaned.

**Hunting in mail logs:** Message-ID matching `^<20\d{12}\.[0-9A-F]{16}@` together with a MIME boundary that starts with `----=_NextPart_000_0012_`.

**Endpoint**

- YARA: [`Loader_VBNET_DecoyWinForms_HexResourceNS_Dec2026`](../detections/yara/Loader_VBNET_DecoyWinForms_HexResourceNS.yar). It matches both builds of the VB.NET loader and does not match the mail 2 executable. I had no clean VB.NET corpus to test it against, so treat it as a hunting rule.
- Sigma: [RegAsm spawned from a user folder](../detections/sigma/proc_creation_win_regasm_parent_user_writable_path.yml) · [Spanish lure executable](../detections/sigma/proc_creation_win_spanish_business_lure_executable.yml)

**Network:** the C2 host and addresses in [`iocs.csv`](iocs.csv).

## IOCs

[`iocs.csv`](iocs.csv) in this folder. The same indicators are in the [daily feed](../feeds/) as CSV, JSON and STIX 2.1. Samples are on MalwareBazaar by hash.

## MITRE ATT&CK

T1586.002 Compromise Accounts: Email Accounts · T1566.001 Spearphishing Attachment · T1036.008 Masquerade File Type · T1204.002 Malicious File · T1027.002 Software Packing · T1055 Process Injection · T1218.009 Regsvcs/Regasm · T1114.001 Local Email Collection · T1016 System Network Configuration Discovery · T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol · T1568 Dynamic Resolution · T1571 Non-Standard Port
