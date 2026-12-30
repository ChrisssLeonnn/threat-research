/*
    Stage 1 of the Spanish RFQ malspam of 26 Nov 2026.
    $xormz is an MZ header with every 9th byte XORed with 0xEB: 4D^EB=A6 at offset 0 and 00^EB=EB at offset 9.
    The decoy strings belong to this build; for other builds use Loader_VBNET_DecoyWinForms_HexResourceNS.
*/
rule Loader_VBNET_Adisalix_XOR9_Nov2026
{
    meta:
        author = "Christopher Leon"
        date = "2026-11-27"
        description = "VB.NET decoy loader (soap-making app) carrying a .NET Reactor stage-2 DLL in a .grn resource XORed with 0xEB every 9th byte; seen delivering XWorm via Spanish RFQ malspam (first published as Agent Tesla)"
        yarahub_uuid = "f337bf14-8305-46e6-9a12-e5b3f44f8dc5"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        yarahub_reference_md5 = "d62e6c721dbddf24a2feec867f42dcab"
        hash = "64fe92d83db4cbcc914c6406d802a082bdd48a174a702e1bea1a3b0d5c295bbf"
    strings:
        $res   = "opamitokag.grn" ascii wide
        $xormz = { A6 5A 90 00 03 00 00 00 04 EB 00 00 FF FF 00 00 }
        $d1    = "No aluminum tools in use" wide
        $d2    = "MOLD PLAN" wide
        $n1    = "GetManifestResourceStream" ascii
        $n2    = "CreateInstance" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        ($xormz or $res) and 1 of ($d*) and all of ($n*)
}
