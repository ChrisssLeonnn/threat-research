/*
    Hunting rule for the builder, not for one build.
    $hexns is the trait both builds share: a resource set named with 14 hex digits. The menu names ($ui*) come from
    the decoy WinForms scaffold, and late binding ($lb*) hides the loader calls from static import analysis.
*/
rule Loader_VBNET_DecoyWinForms_HexResourceNS_Dec2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-12-03"
        description = "Hunting rule: VB.NET WinForms decoy loader whose builder adds a resource set with a 14-hex-digit root namespace holding Bitmap resources, and resolves its loader calls through VB late binding. Two builds seen a week apart from the same stolen mailbox, delivering XWorm and Agent Tesla"
        reference = "https://github.com/ChrisssLeonnn/threat-research/tree/main/2026-12-stolen-mailbox-xworm-agent-tesla-mexico"
        yarahub_uuid = "bb9c4855-e319-415b-9412-31f5bf05804b"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        yarahub_reference_md5 = "2e3c3a8a8659f31c1d92dc3260c7e2b3"
        hash = "2164bc9036ed93680bf83b1a3c49d1986105b8cd58e2f961cff54deb3cf970b8"
        hash2 = "64fe92d83db4cbcc914c6406d802a082bdd48a174a702e1bea1a3b0d5c295bbf"
    strings:
        $hexns = /[0-9a-f]{14}\.Resources\.resources/ ascii
        $vb    = "Microsoft.VisualBasic.CompilerServices" ascii
        $lb1   = "NewLateBinding" ascii
        $lb2   = "LateGet" ascii
        $bmp   = "System.Drawing.Bitmap, System.Drawing" ascii
        $ui1   = "mainMenuStrip" ascii
        $ui2   = "fileMenu" ascii
        $ui3   = "helpMenu" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        $hexns and $vb and all of ($lb*) and $bmp and 2 of ($ui*)
}
