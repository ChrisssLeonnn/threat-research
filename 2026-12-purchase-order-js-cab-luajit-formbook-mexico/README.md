# Purchase-order lure → padded JScript → reversed-base64 CAB → LuaJIT loader → XLoader (FormBook)

*Christopher Leon · 2026-12-10 · TLP:CLEAR*

## TL;DR

- **Lure:** a Spanish "purchase order notification" sent to undisclosed recipients. It reached a small business in Mexico on 2026-12-09 at 06:37 UTC and was quarantined about one minute later.
- **Sender:** infrastructure that belongs to the attacker, not a stolen mailbox. The domain `marverix[.]com` was registered on 2026-11-18 and sends from its own mail server on LeaseWeb (`85.17.162[.]204`). SPF and DMARC pass.
- **Chain:** RAR5 → 2.2 MB JScript padded with Albanian filler text and `\u2655` (♕) runs → base64 stored backwards → CAB in `Documents` → `expand.exe` → renamed LuaJIT runtime plus an obfuscated Lua loader → ETW patching, a hidden Run value and a PE mapped into its own memory.
- **Payload:** **XLoader, the current name of FormBook.** Triage flags it with its FormBook memory rule (score 10/10 on Windows 10 and 11) and Intezer classifies it as FormBook by code reuse. Neither run produced a configuration or network traffic. I decrypted the core's 175 strings and 81 of its 91 encrypted functions without running it, including the C2 decoder, but the C2 list itself stays behind a key built at run time, so no C2 is listed.
- **Earlier reporting:** Morphisec documented the same JScript → LuaJIT → Lua loader → XLoader chain on 2026-11-01, with Greek and Slovenian lures. This sample is a later build of that loader: it adds the CAB and `expand.exe` step, swaps the scheduled task for a Run value that Regedit cannot show, and now targets Mexico from attacker-owned infrastructure. See [section 5](#5-earlier-reporting-and-what-changed).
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

### 3.3 Packed PE and XLoader core

- x86, one `.text` section, no imports and no relocations. The header timestamp is 2021-02-09, probably fake.
- The first bytes are `4D 5A 45 52 E8 00 00 00 00 58 …`, the stub that lets a PE also run as raw shellcode (the pe_to_shellcode technique).
- About 8 KB of packer code, followed by roughly 270 KB of encrypted data. The packer first walks memory one dword at a time looking for a marker, which costs about 23 million instructions under emulation and slows sandboxes and emulators. It then allocates a read-write-execute region of `0x46000` bytes, the image size, and decrypts the core into it.
- The decrypted core, dumped from Speakeasy, matches the XLoader layout that Zscaler and Morphisec describe:
  - 742 function prologues and no strings in the clear: no version, no URL, no `XLNG` marker;
  - 13 `call $+5; pop eax; ret` stubs that return the address of the data or code placed right after them;
  - placeholder constants such as `push 0x88888888; pop eax; ret` and `0x11111123`, which the core patches at run time;
  - `0x90909090` markers around functions that stay encrypted until they are called;
  - about 84 KB of encrypted data at the end of the region.
- Uploaded on its own, the PE ran to completion in [Triage](https://tria.ge/reports/261210-gm5ehsaw81/): FormBook, 10/10, detected by the FormBook rule on the unpacked memory region. Intezer agrees. No configuration was extracted and no network traffic was seen in 150 seconds.
- **Strings.** All 175 strings are encrypted. Each one sits in a small function that writes its bytes on the stack and calls a shared decryptor (`0xa2a1` in the dump). The key is a fixed 20-byte table XOR a byte that changes for each string. The cipher subtracts neighbouring bytes, applies RC4 and subtracts again, the scheme [c2-idang](https://github.com/zv9uvr/c2-idang) describes for an October 8.x build. Decrypted without running the core, they give:
  - 64 Base64 strings, the first of several layers that protect the C2 slots;
  - one separate 20-character Base64 string, which matches the separately encrypted host that Morphisec describes;
  - 12 injection hosts, all different from Morphisec's list: `at.exe`, `ARP.EXE`, `wiaacmgr.exe`, `PING.EXE`, `sxstrace.exe`, `RMActivate.exe`, `setupugc.exe`, `SearchFilterHost.exe`, `wextract.exe`, `psr.exe`, `ROUTE.EXE`, `msfeedssync.exe`;
  - theft targets: Chrome, Edge and Opera login data, Firefox `logins.json`, Outlook profiles, Foxmail and the Windows Vault (`vaultcli.dll`);
  - the HTTP headers of the form POST to the C2, and `PowerShell.exe -noexit` with `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` for running downloaded scripts.
- **Encrypted functions.** Each protected function sits between two 6-byte markers. A wrapper fills a descriptor with the encrypted markers and two 32-bit values. One value is in the wrapper and the other comes from its caller. The key is a fixed table XOR the two values. Both values are constants in the code for most functions, so 76 of the 91 protected functions open statically. A 2³² search over the combined value, the method [c2-idang](https://github.com/zv9uvr/c2-idang) used, opened 5 more; each result was confirmed by both markers. One of these 5 is the C2 decoder: it holds the 64 calls to the slot strings.
- **Emulation.** Speakeasy stops early because it does not implement `RtlGetProcessHeaps`. With a stub for that call, the core passes its initialization, opens five protected functions and reads the first `0x400` bytes of `C:\Windows\system32\ntdll.dll` from disk. It stops there because the emulator has no real `ntdll.dll`.
- **C2 not recovered.** According to [Zscaler](https://www.zscaler.com/blogs/security-research/latest-xloader-obfuscation-methods-and-network-protocol), since version 8.1 XLoader keeps about 65 C2 addresses and decrypts each one only when it uses it; most of them are decoys. In [c2-idang](https://github.com/zv9uvr/c2-idang)'s build, the last layer of the slot decryption and the real host are handled by code in a second protection layer, regions keyed by a value computed at run time, which needed a debugger on Windows to read. That layer is present here too, and neither Triage nor my emulation reached it, so this report lists no C2. For its own sample, Morphisec decrypted 64 candidate hosts plus one host encrypted separately, and noted that the list alone does not tell the real C2 from the decoys.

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

## 5. Earlier reporting and what changed

Morphisec published the same chain on 2026-11-01: [From Business Emails to XLoader: An Order Lure That Led to In-Memory Injection](https://www.morphisec.com/blog/from-business-emails-to-xloader-an-order-lure-that-led-to-in-memory-injection/). Several parts are identical:
- the Lua FFI loader, including the AMSI routine and the same twelve `ntdll` functions overwritten with `ret`;
- the `.mui` marker and the VBS launcher;
- a packed PE with one `.text` section and its entry point at RVA `0x26F0`, which decrypts the XLoader core in memory.

The December build differs in these points:

| | Morphisec, 2026-11-01 | This sample, 2026-12-09 |
|---|---|---|
| Lures | Greek and Slovenian order emails | Spanish purchase-order email to a Mexican business |
| Sending infrastructure | a delivery relay on a Plesk host; ownership of the sending account not established | domain registered by the attacker on 2026-11-18, own mail server on LeaseWeb, SPF and DMARC pass |
| How the runtime arrives | the JScript decodes the LuaJIT executable and the Lua file directly | the JScript decodes a CAB and unpacks it with `expand.exe`; the CAB adds `lua51.dll` |
| Persistence | scheduled task every 10 minutes, created with `schtasks` | Run value whose name starts with NUL, written with `NtSetValueKey` |
| `.mui` marker | the first-run JScript does not create it | the JScript creates it, but in `Documents\` while the loader looks in `Documents\wzxXqnX\` |
| Injection hosts | 12, starting with `cleanmgr.exe`, `clip.exe` and `TSTheme.exe` | 12 different ones, starting with `at.exe`, `ARP.EXE` and `wiaacmgr.exe` |

The author seems to have tried to fix the missing marker and placed it in the wrong folder. The persistence change hides the entry from Regedit and from scheduled-task listings. Sigma rules for scheduled tasks named like the dropped executable will not see this build; the rules in this repo look at the CAB unpacking and at `lua51.dll` instead.

## IOCs

[`iocs.csv`](iocs.csv) in this folder. The same indicators are in the [daily feed](../feeds/), except the two legitimate LuaJIT binaries and the IPv6 address. Samples are on MalwareBazaar by hash; the Lua loader is on YARAify.

## MITRE ATT&CK

T1583.001 Acquire Infrastructure: Domains · T1583.004 Server · T1566.001 Spearphishing Attachment · T1204.002 Malicious File · T1059.007 JavaScript · T1059.003 Windows Command Shell · T1059.011 Lua · T1027.013 Encrypted/Encoded File · T1140 Deobfuscate/Decode Files or Information · T1036.003 Rename Legitimate Utilities · T1564.003 Hidden Window · T1562.006 Indicator Blocking · T1562.001 Disable or Modify Tools · T1106 Native API · T1620 Reflective Code Loading · T1547.001 Registry Run Keys / Startup Folder · T1112 Modify Registry · T1614.001 System Language Discovery
