# Purchase-order lure → padded JScript → reversed-base64 CAB → LuaJIT loader → FormBook

*Christopher Leon · 2026-12-10 · TLP:CLEAR*

## TL;DR

- **Lure:** a Spanish "purchase order notification" sent to undisclosed recipients. It reached a small business in Mexico on 2026-12-09 at 06:37 UTC and was quarantined about one minute later.
- **Sender:** infrastructure that belongs to the attacker, not a stolen mailbox. The domain `marverix[.]com` was registered on 2026-11-18 and sends from its own mail server on LeaseWeb (`85.17.162[.]204`). SPF and DMARC pass.
- **Chain:** RAR5 → 2.2 MB JScript padded with Albanian filler text and `\u2655` (♕) runs → base64 stored backwards → CAB in `Documents` → `expand.exe` → renamed LuaJIT runtime plus an obfuscated Lua loader → ETW patching, a hidden Run value and a PE mapped into its own memory.
- **Payload:** **FormBook.** Triage flags it with its FormBook memory rule (score 10/10 on Windows 10 and 11) and Intezer classifies it as FormBook by code reuse. Neither run produced a configuration or network traffic, so no C2 is listed.
- **Why it matters:** public sandboxes that ran the original JScript crashed before reaching the payload and named no family. The three inner stages were pulled out by static analysis and emulation, then shared on MalwareBazaar and YARAify. Once uploaded on its own, the payload was identified within minutes.

## 1. Email

| Field | Value |
|---|---|
| Subject | `Notificación de orden de compra` |
| From / Return-Path | `orders@marverix[.]com` |
| To | `undisclosed-recipients:;`, a bulk send with every target in Bcc |
| Message-ID | `<17b0785ee59ed80783d45a3d58e17964@marverix[.]com>` |
| Date header | 2026-12-08 06:33:13 UTC |
| Received by the target's provider | 2026-12-09 06:37:05 UTC |
| SMTP client | `mail.marverix[.]com` / 85.17.162[.]204, LeaseWeb Netherlands |
| SPF / DKIM / DMARC | pass / none / pass (`p=none`) |

- The body says a purchase order "has been issued for the required goods or services" and asks the reader to review it, confirm receipt and arrange delivery. It closes with "Atentamente," and no name.
- The mail sat in the sender's queue for 24 hours, so the `Date` header is one day older than the delivery.
- An `X-Sender` header, a `=_<32 hex>` MIME boundary and a 32-hex Message-ID point to Roundcube webmail on the attacker's server.
- ReversingLabs first saw the RAR on 2026-12-08 14:00 UTC, so other recipients got it the day before.

## 2. Infrastructure

| Item | Value |
|---|---|
| Domain | `marverix[.]com`, registered 2026-11-18 at Spaceship, last changed 2026-11-25, DNS on Cloudflare |
| A and MX | `mail.marverix[.]com` → 85.17.162[.]204 |
| SPF | `v=spf1 a mx a:marverix.com ip4:85.17.192.119 ip6:2001:1af8:5301:134:1c00:dbff:fe00:216f ?all` |
| DMARC | `p=none`, reports to the domain itself |
| Second server | 85.17.192[.]119, whose reverse DNS is also `mail.marverix[.]com` |
| Web | the default Virtualmin welcome page, last modified 2026-12-06 22:26 UTC |

- Both IPv4 addresses are LeaseWeb Netherlands. Neither they nor the domain were in ThreatFox or URLhaus on 2026-12-10.
- The domain is three weeks old and hosts nothing but a stock control panel page: a sending platform built for this campaign.
- **Timing hint, low confidence:** the files inside the CAB carry 2026-12-06 15:58:18, which is the packing machine's local time. The JScript inside the RAR was saved at 2026-12-06 20:58:38 UTC. They are five hours apart to the second, which would fit a builder clock set to UTC−5. Clocks can be set to anything.

## 3. Chain

| Stage | File | Type | Size | sha256 |
|---|---|---|---|---|
| 0 | `Se adjunta orden de compra.rar` | RAR5 | 1,221,070 B | `7a9dc0b69a64c8a77eb0eaf3370b3cfb55adf63bccae31d44a25ac11f9b1b326` |
| 1 | `Payment Confirmation.JS` | JScript | 2,197,356 B | `3ccfebd706bded7d48d168a46a4f1718884517ffb339aebbfe8c624d30a9672f` |
| 2 | `%USERPROFILE%\Documents\wzxXqnX.cab` | CAB, LZX | 690,312 B | `9885e195c97cc15d8581886e29fabe36b95b6f792f436ce7c163b87011ae5fcf` |
| 2a | `Documents\wzxXqnX\wzxXqnX.exe` | renamed `luajit.exe`, legitimate | 233,984 B | `2b8e3c27f4f0177210ff7d8b24447110d1ddda0498c4c8f63b5a8dda3f75dc74` |
| 2b | `Documents\wzxXqnX\lua51.dll` | LuaJIT runtime, legitimate | 763,392 B | `879eb5221b62ffd3c4c3cebf8c6b227ff5157bde5e7d3a7c10ccae3174383d4c` |
| 3 | `Documents\wzxXqnX\XnqXxzw` | obfuscated Lua | 522,346 B | `7673c0b55d72d1e16c84e8f33941db3b29931b3afbd808d3c9d356232d1527fc` |
| 4 | PE inside stage 3, never written to disk | x86 PE | 286,208 B | `d654c29ff50067473af1d1f7cd395fccc164ec9360e3b2db7fbd9f5f2a219e84` |

Stages 2a and 2b are an unmodified LuaJIT 2.1.1748495995 build from the public LuaJIT-Auto-Builds project, compiled 2025-07-20 and unsigned. They are listed for context only: blocking on their hashes would also hit legitimate software.

### 3.1 JScript dropper

- 42 lines. One of them holds 2.18 million characters: unused arrays and objects, Albanian phrases ("Mirë se vini në Shqipëri…"), 764 fake `/* … */` blocks inside a string, and every meaningful word cut up with runs of `\u2655` that `.split("\u2655…").join("")` removes at run time.
- The payload is a 1.84-million-character string. The script reverses it, strips ten junk characters (`? ! ~ space # $ % ^ & * >`), decodes it with MSXML `bin.base64` and saves it with `ADODB.Stream` to `Documents\wzxXqnX.cab`.
- It writes `Documents\wzxXqnX.mui` containing a random number from 0 to 99, used as a marker by stage 3.
- It runs `cmd.exe /c expand.exe "<cab>" F:* "<Documents\wzxXqnX>"` hidden and waits, runs `wzxXqnX.exe XnqXxzw` hidden, then deletes the CAB.

### 3.2 Lua loader

The script is one 522 KB line: a custom bytecode interpreter driven by coroutines, 24-character identifiers and constants decoded from a 381 KB string. I ran it under LuaJIT on Linux, in an offline container, with a stand-in `ffi` module that records each Windows call and returns plausible values instead of executing anything. In order:

1. Hides its console with `GetConsoleWindow` and `ShowWindow(…, 0)`.
2. Loads `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll`, resolves `NtQueryVirtualMemory` and `RtlCompareMemory` and walks the module's memory. That is the usual setup for blanking the AMSI function name inside `clr.dll`. The emulation did not get past this step, so the patch itself is not confirmed.
3. Overwrites the first 16 bytes of twelve functions with `C3 90 90 …`, a `ret` followed by NOPs. It uses `NtProtectVirtualMemory`, `NtWriteVirtualMemory` and `NtFlushInstructionCache` on `EtwEventWrite`, `EtwEventWriteFull`, `EtwEventWriteTransfer`, `EtwEventWriteString`, `EtwEventEnabled`, `NtTraceEvent`, `NtOpenThread`, `NtSuspendThread`, `NtTerminateThread`, `NtTerminateProcess`, `NtSuspendProcess` and `NtCreateSection`.
4. Looks for `wzxXqnX.mui` next to its own executable. If the marker is there, it:
   - writes `XnqXxzw.vbs`, which starts `wzxXqnX.exe XnqXxzw` hidden;
   - reads the user's SID from the process token;
   - writes a Run value under `HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Run` with `NtSetValueKey`. The value name starts with a NUL character (`\0wzxXqnX`), so Regedit and the Win32 registry API cannot show or delete it. Its data is the path to the VBS.
5. Maps the embedded PE into its own process. It calls `VirtualAllocEx` for RWX memory of `SizeOfImage`, `WriteProcessMemory` for the headers and the section, and `CreateRemoteThread` against its own process. Around those calls it makes five `PAGE_NOACCESS` and five read-write allocations of 4 KB each, apparently as decoys.

- **The marker lands in the wrong folder.** The dropper writes it to `Documents\` and the loader looks in `Documents\wzxXqnX\`. As built, a first infection probably skips the persistence step. The payload is mapped either way: emulation without the marker still reached `CreateRemoteThread`.
- **Strings left by the author,** inside the encrypted constants: `[+] hidden run value written: %s`, `[!] .mui file not found: %s`, `[!] cannot get process path`, `[!] no SID`. The FFI declarations carry comments such as `/* ---- added for NtSetValueKey hidden Run value ---- */` and `// needed by getProcessPath (was missing)`.
- **Why the sandboxes crashed, an inference:** `NtTerminateProcess` is an x86 stdcall function that must pop its arguments. Once it is patched with a bare `ret`, the process cannot exit cleanly. Triage recorded WerFault on `wzxXqnX.exe` on Windows 10 and 11 and no network traffic.

### 3.3 Embedded PE

- x86, one `.text` section, no imports and no relocations. The header timestamp is 2021-02-09, probably fake.
- The first bytes are `4D 5A 45 52 E8 00 00 00 00 58 …`, the stub that lets a PE also run as raw shellcode (the pe_to_shellcode technique).
- About 8 KB of code, followed by roughly 270 KB of encrypted data. Under Speakeasy emulation it spent about 23 million instructions before allocating an RWX region and writing new code into it. That code has no readable strings, builds its strings on the stack and still carries encrypted data.
- Uploaded on its own, the PE ran to completion in [Triage](https://tria.ge/reports/261210-gm5ehsaw81/): FormBook, 10/10, detected by the FormBook rule on the unpacked memory region. Intezer agrees. No configuration was extracted and no network traffic was seen in 150 seconds.

## 4. Detection

- **Mail gateway:** quarantine any archive that holds `.js`, `.jse`, `.vbs` or `.wsf`, whatever the case of the extension. A sender domain under 30 days old plus an archive attachment is a strong signal on its own.
- **YARA:** [`JS_Dropper_QueenPadding_ReversedB64_CAB_Dec2026`](../detections/yara/JS_Dropper_QueenPadding_ReversedB64_CAB.yar). It matched 1 of 1 samples, 0 of 454 legitimate JavaScript files on a Linux server and 0 of 1 earlier JS dropper from another campaign.
- **Sigma:**
  - [script host → `cmd` → `expand` of a CAB in the user profile](../detections/sigma/proc_creation_win_wscript_cmd_expand_cab_user_profile.yml), high;
  - [`lua51.dll` loaded from a user folder](../detections/sigma/image_load_win_lua51_dll_from_user_profile.yml), medium.
- **Endpoint:** opening `.js`, `.jse` and `.vbs` with Notepad by default, or turning off Windows Script Host where it is not needed, stops this chain at stage 1.
- **Hunting:**
  - a Run value whose name starts with NUL: Sysinternals Autoruns lists it, Regedit does not;
  - the folder `Documents\wzxXqnX\`;
  - the files `XnqXxzw`, `XnqXxzw.vbs` and `wzxXqnX.mui`;
  - any process outside `Program Files` loading `lua51.dll`.

## IOCs

[`iocs.csv`](iocs.csv) in this folder. The same indicators are in the [daily feed](../feeds/), except the two legitimate LuaJIT binaries and the IPv6 address. Samples are on MalwareBazaar by hash; the Lua loader is on YARAify.

## MITRE ATT&CK

T1583.001 Acquire Infrastructure: Domains · T1583.004 Server · T1566.001 Spearphishing Attachment · T1204.002 Malicious File · T1059.007 JavaScript · T1059.003 Windows Command Shell · T1059.011 Lua · T1027.013 Encrypted/Encoded File · T1140 Deobfuscate/Decode Files or Information · T1036.003 Rename Legitimate Utilities · T1564.003 Hidden Window · T1562.006 Indicator Blocking · T1562.001 Disable or Modify Tools · T1106 Native API · T1620 Reflective Code Loading · T1547.001 Registry Run Keys / Startup Folder · T1112 Modify Registry · T1614.001 System Language Discovery
