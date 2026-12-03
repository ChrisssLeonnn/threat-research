rule Loader_VBNET_DecoyWinForms_HexResourceNS_Dec2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-12-03"
        description = "Hunting rule: VB.NET WinForms decoy loader whose builder adds a resource set with a 14-hex-digit root namespace holding Bitmap resources, and resolves its loader calls through VB late binding. Two builds seen a week apart from the same stolen mailbox, delivering XWorm and Agent Tesla"
        reference = "https://github.com/ChrisssLeonnn/threat-research/tree/main/2026-12-stolen-mailbox-xworm-agent-tesla-mexico"
        hash1 = "64fe92d83db4cbcc914c6406d802a082bdd48a174a702e1bea1a3b0d5c295bbf"
        hash2 = "2164bc9036ed93680bf83b1a3c49d1986105b8cd58e2f961cff54deb3cf970b8"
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
