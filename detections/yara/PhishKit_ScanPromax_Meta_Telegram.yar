/*
    "SCAN PROMAX": React phishing kit that imitates Meta content monetization and sends what the victim types
    to a Telegram chat. The operator messages are in Vietnamese; they are written below as UTF-8 bytes.
*/

rule PhishKit_ScanPromax_Meta_Telegram_JS_Dec2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-12-30"
        description = "JavaScript bundle of the SCAN PROMAX phishing kit: posts name, contact data, two passwords and three 2FA codes to a Telegram bot and edits the same message as the victim advances."
        reference = "https://github.com/ChrisssLeonnn/threat-research/tree/main/2026-12-meta-monetization-phish-scan-promax-kit"
        hash = "7312635bf80e1f166201009c8fc1e28adb8f46718cd47f703522b30a94888290"
        license = "CC0 1.0"
        score = 90
    strings:
        $name = "SCAN PROMAX"
        $wait = "\xC4\x90ang ch\xE1\xBB\x9D..."       // "Dang cho..." = waiting (field still empty)
        // Exfiltration: one message is created, then edited step by step
        $tg1  = "https://api.telegram.org/bot"
        $tg2  = "/sendMessage"
        $tg3  = "/editMessageText"
        // Labels of the stolen fields
        $f1   = "Password 1:"
        $f2   = "Password 2:"
        $f3   = "2FA 1:"
        $f4   = "2FA 3:"
        // Remote configuration of the bot
        $c1   = "tg_token"
        $c2   = "tg_chat_id"
    condition:
        filesize < 3MB and all of ($tg*) and
        // Survives a rename of the kit: the operator template is enough without its name
        ($name or $wait or all of ($c*)) and 3 of ($f*)
}

rule Phish_Landing_MetaForCreators_Monetization_HTML_Dec2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-12-30"
        description = "HTML shell of the same kit: page titled 'Meta for Creators' with an empty React root and assets that Meta does not use (postimg icon, disable-devtool)."
        reference = "https://github.com/ChrisssLeonnn/threat-research/tree/main/2026-12-meta-monetization-phish-scan-promax-kit"
        hash = "70b3a3ea7edfef083bec6915fd651422056e93f00aca41923d5bf2be4e8a8493"
        license = "CC0 1.0"
        score = 75
    strings:
        $t1   = "<title>Meta for Creators" nocase
        $t2   = "Meta for Creators - Content Monetization" nocase
        $root = "<div id=\"root\"></div>"
        $a1   = "i.postimg.cc/"
        $a2   = "disable-devtool"
        $a3   = "/creators/content-monetization/assets/"
    condition:
        filesize < 50KB and 1 of ($t*) and $root and 1 of ($a*)
}
