/*
    Fake "Shopify" mail sent from free webmail accounts.
    Run both rules on the RAW message (.eml). They were written for mail gateways and mailbox hunting.

    Why the sender rule works: SPF, DKIM and DMARC all pass on these mails because they really come from Gmail.
    The only thing that is false is the display name, so that is what the rule reads.
*/

rule EML_Shopify_DisplayName_Freemail_Dec2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-12-30"
        description = "Raw email whose From display name contains 'Shopify' but whose address is on a free webmail provider. Shopify does not write to merchants from free webmail."
        reference = "https://github.com/ChrisssLeonnn/threat-research/tree/main/2026-12-fake-shopify-support-reply-lure"
        license = "CC0 1.0"
        score = 75
    strings:
        // Display name, optional header folding, then an address on a free provider
        $from = /(^|\n)From:[ \t]*"?[^"<\r\n]{0,40}shopify[^"<\r\n]{0,40}"?[ \t]*(\r?\n[ \t]+)?<[^<>@\s]{1,64}@(gmail|googlemail|outlook|hotmail|live|msn|yahoo|ymail|icloud|aol|gmx|proton|protonmail|zoho|yandex|mail)\.(com|net|me|es|com\.mx)>/ nocase
        // First blank line = end of the headers
        $eoh_crlf = "\r\n\r\n"
        $eoh_lf   = "\n\n"
    condition:
        filesize < 30MB and $from and
        // Only the real header counts, not a "From:" line quoted in a reply or a forward
        (
            ($eoh_crlf and @from[1] < @eoh_crlf[1]) or
            (not $eoh_crlf and $eoh_lf and @from[1] < @eoh_lf[1])
        )
}

rule EML_Shopify_ReplyOnly_Lure_ES_Dec2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-12-30"
        description = "Hunting rule: Spanish mail signed by the 'Shopify support team' that has no URL at all and asks for a reply (store deletion request, Google Business Profile offer)."
        reference = "https://github.com/ChrisssLeonnn/threat-research/tree/main/2026-12-fake-shopify-support-reply-lure"
        license = "CC0 1.0"
        score = 60
    strings:
        $sig = "Equipo de Soporte de Shopify" nocase
        // \s covers the line wrapping of text/plain bodies
        $l1  = /solicitud\s+para\s+eliminar\s+su\s+sitio\s+web/ nocase
        $l2  = /Google\s+Mi\s+Negocio/ nocase
        // A real Shopify notice links to the admin; this lure wants an answer, not a click
        $url = /https?:\/\// nocase
    condition:
        filesize < 200KB and $sig and 1 of ($l*) and not $url
}
