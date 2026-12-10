# Detections

Detection content that comes out of my investigations. Every rule is validated in CI (`sigma check`, YARA compile).

## Sigma (Windows process creation and image load)

| Rule | Detects | Level | ATT&CK |
|---|---|---|---|
| [RegAsm spawned from a user-writable folder](sigma/proc_creation_win_regasm_parent_user_writable_path.yml) | .NET loader hollowing `RegAsm.exe` (XWorm, Agent Tesla) | high | T1055.012 |
| [Executable with a Spanish business-lure name](sigma/proc_creation_win_spanish_business_lure_executable.yml) | `RFQ…exe`, `Cotización…exe`, `Comprobante…exe` run from Downloads, Desktop or Temp | medium | T1204.002 · T1036.008 |
| [WSH running double-extension JS from an archive](sigma/proc_creation_win_wscript_double_extension_js_from_archive.yml) | `.pdf.lzh.js` / `.pdf.js` droppers opened from RAR, 7z or ZIP | high | T1059.007 · T1036.007 |
| [Script host → cmd → expand of a CAB in the user profile](sigma/proc_creation_win_wscript_cmd_expand_cab_user_profile.yml) | JScript dropper unpacking a CAB into Documents with `expand.exe` (LuaJIT loader → FormBook) | high | T1059.007 · T1059.003 · T1140 |
| [lua51.dll loaded from a user folder](sigma/image_load_win_lua51_dll_from_user_profile.yml) | Renamed `luajit.exe` running a malicious Lua script from Documents, Downloads, Desktop or Temp | medium | T1059.011 · T1620 |

Convert to your SIEM with [sigma-cli](https://github.com/SigmaHQ/sigma-cli), for example `sigma convert -t splunk -p sysmon <rule>`.

## YARA

| Rule | Detects |
|---|---|
| [Loader_VBNET_Adisalix_XOR9_Nov2026](yara/Loader_VBNET_Adisalix_XOR9.yar) | VB.NET decoy loader with a stage-2 PE XORed `0xEB` every 9th byte. Also live on [YARAhub](https://yaraify.abuse.ch/user/52083/) |
| [Loader_VBNET_DecoyWinForms_HexResourceNS_Dec2026](yara/Loader_VBNET_DecoyWinForms_HexResourceNS.yar) | Hunting rule for the builder behind that loader: VB.NET WinForms decoy with a 14-hex-digit resource namespace, Bitmap resources and VB late binding. Matches both builds seen so far (XWorm and Agent Tesla payloads). Also live on [YARAhub](https://yaraify.abuse.ch/user/52083/) |
| [PDF_Encrypted_Invoice_Lure_Hidden_Link](yara/PDF_Encrypted_Invoice_Lure_Hidden_Link.yar) | Tiny AES-encrypted one-page PDF whose only content is a link; the password comes in the email body (Spanish CFDI invoice lures). Matched 2/2 lures and 0/36 legitimate PDFs in a 120-day mailbox test |
| [JS_Dropper_QueenPadding_ReversedB64_CAB_Dec2026](yara/JS_Dropper_QueenPadding_ReversedB64_CAB.yar) | Large JScript dropper padded with thousands of `\u2655` escapes that rebuilds a reversed base64 CAB (LuaJIT loader → FormBook). Matched 1/1 sample, 0/454 legitimate JavaScript files and 0/1 other JS dropper |

## Suricata

Pending. The C2 endpoints recovered so far (XWorm) are in the [feed](../feeds/) and in each report's `iocs.csv`.
