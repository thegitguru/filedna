import "pe"

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file, matched per the EICAR layout"
        severity = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        // String at offset 0, total size no more than 128 bytes
        $eicar at 0 and filesize <= 128
}

rule Suspicious_PowerShell_Execution
{
    meta:
        description = "Encoded command, or download combined with in-memory execution"
        severity = "medium"
    strings:
        // -e, -ec, -en, -enc ... -EncodedCommand followed by a Base64 blob
        $enc = /[ \t"'][-\/]e(c|n[codema]{0,12})?[ \t]+["']?[A-Za-z0-9+\/]{40,}={0,2}/ nocase ascii wide

        $ps1 = "powershell" nocase ascii wide
        $ps2 = "pwsh" nocase ascii wide fullword

        $exec1 = "Invoke-Expression" nocase ascii wide
        $exec2 = /\bIEX\b/ nocase ascii wide

        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadData" nocase ascii wide
        $dl3 = "DownloadFile" nocase ascii wide
        $dl4 = "Invoke-WebRequest" nocase ascii wide
        $dl5 = "Invoke-RestMethod" nocase ascii wide
        $dl6 = "Net.WebClient" nocase ascii wide
    condition:
        filesize < 5MB and
        (
            (any of ($ps*) and $enc) or
            (any of ($exec*) and any of ($dl*))
        )
}

rule UPX_Packed_Executable
{
    meta:
        description = "UPX-packed PE or ELF"
        severity = "info"
        note = "Packing alone does not mean malicious"
    strings:
        $magic = "UPX!"
        $info = "$Info: This file is packed with the UPX"
    condition:
        (
            uint16(0) == 0x5A4D and
            for any s in pe.sections : ( s.name == "UPX0" or s.name == "UPX1" )
        )
        or
        (
            uint32(0) == 0x464C457F and ($magic and $info)
        )
}
