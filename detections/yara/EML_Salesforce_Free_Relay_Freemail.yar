/*
    Salesforce rewrites the From address of free orgs: user@outlook.com becomes
    user_at_outlook.com@salesforce-free-mailsend.com. SPF, DKIM and DMARC then pass for Salesforce's domain.
    Run on the RAW message (.eml).
*/

rule EML_Salesforce_FreeOrg_Relay_Freemail_Dec2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-12-30"
        description = "Hunting rule: mail relayed by a free Salesforce org registered with a free webmail address. The relay is legitimate and shared: use it as one signal, never block the domain or its IPs on this alone."
        reference = "https://github.com/ChrisssLeonnn/threat-research/tree/main/2026-12-meta-monetization-phish-scan-promax-kit"
        license = "CC0 1.0"
        score = 50
    strings:
        $from = /(^|\n)From:[^<\r\n]{0,120}(\r?\n[ \t]+)?<[^<>@\s]{1,64}_at_(gmail|outlook|hotmail|live|yahoo|icloud|aol|gmx|proton|protonmail)\.[a-z.]{2,6}@salesforce-free-mailsend\.com>/ nocase
    condition:
        filesize < 30MB and $from
}
