# "Your page can earn money": a Meta monetization phish and its SCAN PROMAX kit

*Christopher Leon · 2026-12-30 · TLP:CLEAR*

## TL;DR

- **Lure:** a Spanish email telling a small business in Mexico that its Facebook page qualifies for content monetization. Received 2026-12-10 13:25 UTC, **in the inbox**.
- **Delivery:** sent through a **free Salesforce org**, so SPF, DKIM and DMARC pass for a Salesforce domain.
- **Kit:** a React page that calls itself **SCAN PROMAX** in its operator messages, which are in Vietnamese. It collects contact data, the password **twice** and up to **three 2FA codes**, and sends them to a Telegram chat as the victim types.
- **My filter missed it.** It was marked clean on arrival and caught only after I rewrote the brand check. Section 4 explains why.
- A second Meta lure, "Meta Verified", arrived six days later through a different route. It is covered in section 5.

## 1. Email

| Field | Value |
|---|---|
| Subject | `Actualizaciones sobre el programa de monetización de Facebook:` |
| From | `Support Al Verified <irulandeiona116_at_outlook[.]com@salesforce-free-mailsend[.]com>` |
| Reply-To | `irulandeiona116@outlook[.]com` |
| Sending IP | 18.176.170[.]171, a **shared Salesforce relay: do not block** |
| SPF / DKIM / DMARC | pass / pass / pass |
| Link | button "Más información" → `hxxps://community-advertising[.]click/creators/content-monetization/` |

- Salesforce rewrites the sender of free orgs: `user@outlook.com` becomes `user_at_outlook.com@salesforce-free-mailsend.com`. The rewritten address therefore reveals the account behind the org.
- The body names the business's page and mailbox and carries Meta's logo and postal address. The last lines undo the act: a small print says it is "not an official communication from Meta", followed by a Salesforce free-edition footer in Chinese.
- The mail asks the reader **not to share the link**, which discourages asking a colleague.

## 2. Landing page

| Item | Value |
|---|---|
| Domain | `community-advertising[.]click`, registered 2026-10-15 at NameSilo, 56 days before the mail |
| Hosting | behind Cloudflare; the origin answers as Apache |
| Title | `Meta for Creators - Monetization` |
| Page | an empty React root; everything is drawn by one JavaScript bundle of 298 KB |
| Icon | loaded from `i.postimg[.]cc`, not from Meta |
| Anti-analysis | a `disable-devtool` script is present but **commented out** |

## 3. The kit

Read statically from the bundle (sha256 `7312635bf80e1f166201009c8fc1e28adb8f46718cd47f703522b30a94888290`). No data was submitted to the page and the bot token was not used.

1. **Profile.** Calls `ipinfo.io`, then `ipwho.is` if that fails, to learn the country. It sets the page language through Google Translate and prefills the phone prefix. The fallback prefix is `+84`, Vietnam.
2. **Form.** Full name, personal and business email, phone, page name, date of birth, content category.
3. **Password, twice.** The first attempt always returns "Incorrect password. Please, try again." Both values are kept.
4. **2FA, three times.** Up to three codes are requested, with a 30-second wait between them: "Incorrect. Please, try again after 30s". This gives the operator time to use each code.
5. **Exfiltration.** The first step creates one Telegram message through `sendMessage`. Every later step rewrites it through `editMessageText`, so the operator watches a single card fill up, and extra replies announce each new code.

| Operator text in the bundle | Meaning |
|---|---|
| `SCAN PROMAX - THÔNG TIN MỚI` | new information |
| `Đang chờ...` | waiting (field still empty) |
| `🔔 2FA lần …/3` | 2FA attempt … of 3 |
| `SCAN PROMAX - HOÀN TẤT` | completed |
| `Hoàn tất! Người dùng đã nhập đủ thông tin.` | done, the user entered everything |

The bot token, chat id and ipinfo key are readable by any visitor. The bot id is `8873076680` and the chat id `-5465712982`. **The full token is withheld**: anyone holding it could reach victims' data.

**Attribution.** The language of the operator messages and the default prefix say who the kit was written for, not who sent this mail.

**Earlier reporting.** Guardio's [AccountDumpling](https://site.guard.io/labs/accountdumpling---hunting-down-the-google-sent-phishing-wave-compromising-30-000-facebook-accounts) (29 April 2026) describes a Vietnamese-linked operation against Facebook accounts with a similar flow: "an initial password entry, a forced retry, and up to three rounds of 2FA codes", with Telegram as the drop. That wave was sent through Google AppSheet. The name SCAN PROMAX, this domain and Salesforce do not appear in it. The method is the same; I have no evidence that the operators are.

## 4. Why a filter that checks links let it through

| Check | Why it stayed silent |
|---|---|
| Authentication | everything passes for Salesforce's domain |
| New-domain check | threshold was 30 days; the domain was 56 days old |
| Deceptive-link check | the button text shows no domain to compare with |
| Phishing lists | the domain was on none of those I use |
| Reply-To mismatch | worth too little on its own |

What fixed it was combining weak signals: **the mail claims to be a brand, does not come from that brand's domains, and shows either an account lure or a cheap, recent or free-hosted link**. Re-run over 50 days of mail (893 messages), the new check changed exactly two verdicts: this mail, and a counterfeit-goods offer.

## 5. A second lure: "Meta Verified", 16 December

| Field | Value |
|---|---|
| Received | 2026-12-16 19:54 UTC, in the spam folder |
| From | `"Meta For Business" <malaiphon.ph@ovec.moe.go[.]th>`, a mailbox of a Thai government education office |
| Authentication | SPF none, DMARC none, DKIM pass for the organisation's Google Workspace key |
| Submitted from | `2405:4802:496b:2c70:2dc2:fc59:fbc6:e50a`, authenticated to `smtp.gmail.com` |
| Pretext | "your page meets the requirements" for the blue badge; button "INICIAR VERIFICACIÓN" |
| Link | `hxxps://rebrand[.]ly/Мета`, whose slug is the word "Meta" **in Cyrillic letters** |

- An authenticated submission plus a valid DKIM signature point to a **compromised mailbox**, not a spoofed address. Its owner is a victim too.
- I did not follow the short link, so the landing page and the kit behind it are unknown. **Nothing here ties this mail to the one of 10 December** beyond the theme.
- `rebrand.ly` is a legitimate shortener. Block the full URL, not the domain.

## 6. Detection

| Rule | Use | Result |
|---|---|---|
| [`PhishKit_ScanPromax_Meta_Telegram_JS_Dec2026`](../detections/yara/PhishKit_ScanPromax_Meta_Telegram.yar) | web content, proxy captures | 1 of 1 bundle |
| [`Phish_Landing_MetaForCreators_Monetization_HTML_Dec2026`](../detections/yara/PhishKit_ScanPromax_Meta_Telegram.yar) | web content | 1 of 1 page |
| [`EML_Salesforce_FreeOrg_Relay_Freemail_Dec2026`](../detections/yara/EML_Salesforce_Free_Relay_Freemail.yar) | raw message; **hunting only** | 1 of 1 mail |

No matches in 6,000 legitimate JavaScript and HTML files from a Linux server, nor in 964 other emails from the same mailbox. Each rule has been tested on a single positive sample, so expect to adjust them.

**Mail gateway**

- Meta brand in the display name, subject or footer, with a sender outside Meta's domains, and a link to `.click`, a shortener or free hosting: quarantine.
- Short links whose path contains non-ASCII letters are rare in business mail and worth a look.

**Network:** a browser that posts to `api.telegram.org/bot…/sendMessage` from a page that is not Telegram's is a strong sign of a credential kit.

## 7. If you typed your data

Change the password from the real site, close all sessions, remove unknown administrators and partners in Business Manager, replace the 2FA method, and check the ad account for spending.

## IOCs

[`iocs.csv`](iocs.csv). The same indicators are in the [daily feed](../feeds/), without the shared infrastructure.

## MITRE ATT&CK

T1566.002 Spearphishing Link · T1583.001 Acquire Infrastructure: Domains · T1585.002 Establish Accounts: Email Accounts · T1586.002 Compromise Accounts: Email Accounts · T1656 Impersonation · T1056.003 Web Portal Capture · T1111 Multi-Factor Authentication Interception · T1567 Exfiltration Over Web Service
