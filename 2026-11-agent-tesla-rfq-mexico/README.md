# Spanish "RFQ" malspam → VB.NET loader → .NET Reactor DLL → pixel-encoded payload (XWorm)

*Christopher Leon · 2026-11-27 · updated 2026-12-03 · TLP:CLEAR*

> **Update 2026-12-03: the family is XWorm, not Agent Tesla.** Sandbox runs that finished after this report (Triage, VMRay) detect an XWorm payload and extract its C2, `vallxx[.]duckdns[.]org:4689`. The Agent Tesla label below came from antivirus names on the loader while the payload was still encrypted. The static findings stand, and an independent analyst reproduced them on the MalwareBazaar sample page. The same stolen mailbox went on to send Agent Tesla: see the [follow-up](../2026-12-stolen-mailbox-xworm-agent-tesla-mexico/).

## TL;DR

- **Lure:** Spanish-language request for quotation, *"RFQ n.º 534236524 (Imágenes de muestra)"*, received by a Mexican jewelry SMB on 2026-11-26 23:11 UTC.
- **Delivery:** a `.gz` attachment that is really a **RAR5** archive with a .NET executable inside.
- **Chain:** VB.NET decoy app → resource XOR-decoded into a **.NET Reactor**-protected DLL → final payload hidden in the pixels of **3 BMP resources** → injection into `RegAsm.exe`.
- **Family:** XWorm (corrected on 2026-12-03; first published as Agent Tesla, following a VirusTotal consensus of 34/68). Stages 1 and 2 were reversed statically; dynamic behaviour comes from a public ANY.RUN task. The stage 3 payload stays encrypted.
- **Infrastructure:** a compromised hotel mailbox on an InMotion Hosting VPS sent the mail, with the From spoofed to a Mexican domain whose DMARC policy was `p=none`.

## 1. Email

| Field | Value |
|---|---|
| From (spoofed) | `asisplaza@rmadmon[.]com` — DMARC fail, policy `p=none` |
| Authenticated sender | `gm.ssh1@ghi-hotels[.]net` (`X-Authenticated-Sender`) |
| Relay | `vps100075.inmotionhosting[.]com` / 173.231.228[.]13 — the legitimate MX of ghi-hotels.net per its SPF |
| SMTP client | 189.232.124[.]16 (Telmex Infinitum, MX) |
| Message-ID | `20261126181148.BAF16B9CA86ACD8A@rmadmon[.]com` |
| Attachment | `RFQ n.º 534236524 (Imágenes de muestra).gz` — magic `Rar!\x1a\x07\x01\x00` |

**Takeaway for defenders:** the DKIM pass belongs to the relay domain, not to the From domain. The weak DMARC policy on the spoofed domain is what let the message through.

## 2. Stage 1 — `Adisalix.exe` (VB.NET decoy loader)

- PE32 GUI, .NET 4, 560,640 bytes, unsigned, imphash `f34d5f2d4577ed6d9ceec516c1f5a744`.
- VersionInfo: Company "Segilian", Product "Adisalix", comment "Mega artisans in managing chemical processing with precise safety".
- The `#US` heap is full of strings from a fake soap/lye safety calculator, so a quick look sees a harmless app.
- Resources:
  - `Adisalix.opamitokag.grn` — 287,668 B, entropy 7.32 → stage 2
  - `28e078f8e523e0.Resources.resources` — 53,050 B, holds 3 × `System.Drawing.Bitmap` → stage 3

### Control flow, read from IL without executing

1. **Entry point (`0x060001f4`):** builds a decoy `Form` and runs a trivial integrity check that exits if it fails. It then sleeps 40 ms and calls the loader with `"opamitokag.grn"`.
2. **Read:** finds the manifest resource whose name ends with that string and reads it whole.
3. **Decode:** XOR with **235 (0xEB) on every 9th byte**. Both constants (`9` and `235`) appear literally in the IL.
4. **Load:** `Assembly.Load(byte[])` → `GetTypes()`.
5. **Invoke:** iterates the types through VB `NewLateBinding.LateGet`, which keeps `GetMethods`, `GetParameters` and `Invoke` out of the static imports. It calls the first public static parameterless method of the first non-nested type with `Invoke(null, null)` and leaves the trace `[Module] Activated {0}::{1}`.
6. **No key material is passed to stage 2.** The stage 3 key therefore lives inside the protected DLL.

```python
# stage 2 decoder
d = bytearray(open("opamitokag.grn", "rb").read())
for i in range(0, len(d), 9):
    d[i] ^= 0xEB
open("stage2.dll", "wb").write(d)
```

The decoded DLL is byte-identical to the one VirusTotal's sandbox dropped as "payload" (sha256 `a694fb11…a323`).

## 3. Stage 2 — `Ciaderav.dll` (.NET Reactor)

- PE32 DLL, 287,668 B, 41,908-byte overlay. It carries the unregistered ".NET Reactor" banner, and THOR's `SUSP_OBFUSC_NET_Reactor_JIT_Encryption_Feb25` rule matches it.
- Capability hints that survive the obfuscation:
  - API names split into fragments (`Virtual Alloc`, `Write Process Memory`, `Open Process`, `kernel 32.dll`) → process injection.
  - `clrjit.dll` + `GetDelegateForFunctionPointer` → JIT hooking for method decryption.
  - `ShellLink` / `IShellLinkW` / `IPersistFile` → `.lnk` persistence.
  - `HiddenProcessExtensions`, `Mutex`, Registry access.
  - `Aes`, `RijndaelManaged`, `Rfc2898DeriveBytes`, `HMACSHA256/384/512`, `RSACryptoServiceProvider`, `DeflateStream`, `Bitmap` / `BitmapData`.
- Community YARA hits on YARAify: `HUNT_NET_Loader_ImagePixel_To_AssemblyLoad`, `INDICATOR_EXE_Packed_DotNetReactor`, `win_dotnet_vb_stealer_rat`. ClamAV (Sanesecurity) also flags it as `UnRegNetReactor`.

## 4. Stage 3 — pixel-encoded payload

- Three 76×76 24-bpp BMPs. Rendered, they show colour noise followed by black padding.
- Read row-major from the top in stored BGR byte order, **each image starts with an int32 LE length**: 11,533 + 11,533 + 10,873 = 33,939 bytes.
- The data has entropy 7.98, so it is encrypted, which fits the AES / PBKDF2 / HMAC primitives in stage 2.
- Decrypting it needs the key material inside the .NET Reactor-protected methods.

## 5. Dynamic behaviour (ANY.RUN, public task)

[`a34670d9-e4f5-4f54-988d-f88ab286f50a`](https://app.any.run/tasks/a34670d9-e4f5-4f54-988d-f88ab286f50a) — Windows 10 x64, 60 s:

- `RFQ_534236524_Imagenes_de_muestra.exe` → **`RegAsm.exe`**, the classic Agent Tesla hollowing host (T1055.012).
- It reads MachineGuid, the computer name and the supported languages.
- **No exfiltration happened inside the 60-second window.** Sleep-based evasion also defeated VirusTotal's sandboxes, so the C2/SMTP configuration was not recovered.

## 6. Lineage

This is the same loader design Unit 42 described in May 2025: a benign-looking .NET app with bitmap resources → intermediate DLL → Agent Tesla with SMTP exfiltration. This variant differs in two ways:
- Stage 2 is XOR-hidden in a non-image resource.
- Stage 3 is AES-encrypted inside length-prefixed BMPs.

## Detection

- YARA rule: [`Loader_VBNET_Adisalix_XOR9.yar`](Loader_VBNET_Adisalix_XOR9.yar). It is also deployed on YARAhub; it matches stage 1 and does not fire on stage 2 or the clean files I tested.
- Sigma rules: [RegAsm hollowing from a user folder](../detections/sigma/proc_creation_win_regasm_parent_user_writable_path.yml) · [Spanish lure executable](../detections/sigma/proc_creation_win_spanish_business_lure_executable.yml)
- IOCs: [`iocs.csv`](iocs.csv)
- Shared with the community through MalwareBazaar, ThreatFox and YARAify.

## MITRE ATT&CK

T1586.002 · T1566.001 · T1036 · T1027 · T1027.002 · T1027.003 · T1620 · T1055.012 · T1497 · T1547.009
