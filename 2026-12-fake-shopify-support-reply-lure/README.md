# Fake "Shopify Support" from Gmail: a lure with no link and no attachment

*Christopher Leon · 2026-12-30 · TLP:CLEAR*

## TL;DR

- **What:** two Spanish emails signed "Equipo de Soporte de Shopify" reached a small online store in Mexico on 29 and 30 December 2026 (UTC), ten and a half hours apart. Both came from ordinary Gmail accounts.
- **No payload:** there is no URL, no attachment and no Reply-To. The only thing the sender wants is **an answer**. What happens after the answer was not observed: nobody replied.
- **Why filters miss it:** SPF, DKIM and DMARC all pass, because the mail really is from Gmail. There is no link or file to scan. The only false element is the display name.
- **What works:** one header check, "display name says Shopify, address is on a free webmail provider". Shopify states that emails from public services such as Gmail [aren't from Shopify](https://help.shopify.com/en/manual/privacy-and-security/account-security/phishing).

## 1. The two mails

| | Mail A | Mail B |
|---|---|---|
| Received (UTC) | 2026-12-29 16:07:41 | 2026-12-30 02:41:17 |
| From | `Shopify <shopifysupport.ssd@gmail[.]com>` | `Shopify <alaricnathancole@gmail[.]com>` |
| Subject | Aumenta la Visibilidad de tu Tienda en Google Mi Negocio (GMB) `[store]`, | Confirmación de la eliminación del sitio web.`[store domain]`, |
| Pretext | help to set up a Google Business Profile | "we have not received your confirmation" of a request to delete the store |
| Pressure | none | answer before 1 January, 5:00 p.m., or some store functions may be restricted |
| What it asks for | reply "Sí" | reply yes or no |
| SPF / DKIM / DMARC | pass / pass / pass | pass / pass / pass |
| `Date` header offset | +0100 | +0100 |

Mail B is the more dangerous of the two. Both answers it offers start a conversation, and the natural reaction of a worried owner, "No, I did not request that", is exactly what it is built to obtain.

### Traits the two share

- Same signature, and the same greeting built from the mailbox name: "Estimado ventas" ("Dear sales").
- The subject ends in the store name or domain **followed by a stray comma**, which looks like a mail-merge template.
- Same `+0100` clock.

These traits fit one sender or one shared template. They do not prove it.

### Two earlier mails, probably related

On 24 November and 10 December the same mailbox received two short Spanish pitches from Gmail accounts named "SHOPIFY EXPERT", also with a `+0100` clock. One offered a "collaboration" for 2 % of sales; the other asked whether it should share an idea. They do not claim to be Shopify itself and I have no proof of malice, so **their addresses are not listed as indicators**.

## 2. Is this known?

I did not find this exact text published. The pattern is well known to merchants: threads on the Shopify community describe [fake store-closure emails](https://community.shopify.com/t/283933) and [a "Shopify legal department" writing from Gmail](https://community.shopify.com/t/me-escriben-supuestamente-de-un-departamento-legal-de-shopify-desde-un-correo-gmail/385214).

## 3. Detection

| Rule | Use | Result |
|---|---|---|
| [`EML_Shopify_DisplayName_Freemail_Dec2026`](../detections/yara/EML_Shopify_Impersonation_Freemail.yar) | raw message; safe to quarantine on | 4 of 4 mails that use the Shopify name (these two and the two "EXPERT" ones) |
| [`EML_Shopify_ReplyOnly_Lure_ES_Dec2026`](../detections/yara/EML_Shopify_Impersonation_Freemail.yar) | raw message; hunting | 2 of 2 "support team" mails |

Neither rule matched any of 964 other emails received by the same mailbox since 1 November 2026. That is one mailbox, so test against your own mail first. The first 250 KB of each message were scanned.

**Limits.** The sender rule reads the header as text. It does not see a display name encoded with RFC 2047 (`=?utf-8?B?…`) or written with look-alike characters. A gateway that decodes the header should apply the same logic after decoding.

**Do not block the sending IPs.** They belong to Google and carry legitimate mail.

## 4. If you receive one

1. Do not reply, not even to say no.
2. Open the Shopify admin by typing its address, and check there for notices.
3. Forward the mail to `phishing@shopify.com`, the address given in [Shopify's phishing guide](https://help.shopify.com/en/manual/privacy-and-security/account-security/phishing).
4. If somebody already answered: share no codes, grant no collaborator access, and review the users and collaborators of the store.

## IOCs

[`iocs.csv`](iocs.csv). Free accounts are disposable; the pattern lasts longer than the addresses.

## MITRE ATT&CK

T1598 Phishing for Information · T1656 Impersonation · T1585.002 Establish Accounts: Email Accounts
