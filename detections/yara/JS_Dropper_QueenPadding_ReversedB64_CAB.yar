/*
    The script is mostly padding: thousands of \u2655 (chess queen) escapes removed at run time with split().join().
    Counting the padding (#pad > 1000) is what separates it from normal JavaScript that merely contains the character.
*/
rule JS_Dropper_QueenPadding_ReversedB64_CAB_Dec2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-12-10"
        description = "Large JScript dropper padded with thousands of \\u2655 escapes and single-character junk that is removed with split().join(). It rebuilds a reversed base64 CAB, writes it to the Documents folder with ADODB.Stream and unpacks it with expand.exe. The CAB carries a renamed LuaJIT runtime and an obfuscated Lua loader that maps FormBook in memory. Seen in Spanish purchase-order malspam against Mexican SMBs (Dec 2026)."
        reference = "https://github.com/ChrisssLeonnn/threat-research/tree/main/2026-12-purchase-order-js-cab-luajit-formbook-mexico"
        hash = "3ccfebd706bded7d48d168a46a4f1718884517ffb339aebbfe8c624d30a9672f"
        license = "CC0 1.0"
    strings:
        $pad   = "\\u2655\\u2655" ascii
        $split = ".split(\"\\u2655" ascii
        $join  = ".join(\"\")" ascii
        $ax    = "ActiveXObject" ascii
        $ws    = "WScript" ascii
    condition:
        filesize > 300KB and filesize < 10MB and
        #pad > 1000 and $split and #join > 10 and $ax and $ws
}
