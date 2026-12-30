/*
    The PDF is encrypted, so its URL cannot be read; the rule looks at what stays in clear text:
    AES encryption, exactly one page and exactly one link, in a very small file.
    "/Type /Page" also appears inside "/Type /Pages", hence the [^s] in $page.
*/
rule PDF_Encrypted_Invoice_Lure_Hidden_Link
{
    meta:
        author = "Christopher Leon"
        date = "2026-11-27"
        description = "Tiny one-page PDF protected with the standard security handler (AES-128, user password sent in the email body) whose only active content is one link annotation. Used in Spanish CFDI invoice lures against Mexican SMBs (Oct 2026); the encryption hides the URL from mail scanners."
        yarahub_uuid = "7c5562d0-0607-4f47-bfbc-0ae53c609f82"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        yarahub_reference_md5 = "422ff5399e81283d12268fa1d543aecb"
    strings:
        $enc  = "/Encrypt" ascii
        $std  = "/Filter /Standard" ascii
        $aes  = "/AESV2" ascii
        $link = "/Subtype /Link" ascii
        $uri  = "/S /URI" ascii
        $page = /\/Type\s*\/Page[^s]/
    condition:
        uint32(0) == 0x46445025 and filesize < 12KB and
        $enc and $std and $aes and #link == 1 and $uri and #page == 1
}
