/*
 * ViPyrus starter YARA-X rules.
 *
 * These rules are intentionally conservative. They are evidence, not a
 * verdict: many legitimate applications import process, crypto, and network
 * APIs. The Rust capability table and the Python evidence model provide the
 * additional context.
 */

import "pe"

rule vipyrus_packer_sections
{
    meta:
        description = "PE section names match a known packer or protector."
        severity = "medium"
        mitre = "T1027.002"
    condition:
        pe.is_pe and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name == ".upx0" or
            pe.sections[i].name == ".upx1" or
            pe.sections[i].name == ".aspack" or
            pe.sections[i].name == ".themida"
        )
}

rule vipyrus_process_injection_apis
{
    meta:
        description = "PE imports a combination of APIs used for process injection or hollowing."
        severity = "high"
        mitre = "T1055"
    condition:
        pe.is_pe and
        pe.imports(/kernel32|kernelbase/i, /VirtualAllocEx/i) and
        pe.imports(/kernel32|kernelbase/i, /WriteProcessMemory/i) and
        (
            pe.imports(/kernel32|kernelbase/i, /CreateRemoteThread/i) or
            pe.imports(/ntdll/i, /NtUnmapViewOfSection/i) or
            pe.imports(/kernel32|kernelbase/i, /QueueUserAPC/i)
        )
}

rule vipyrus_ransomware_crypto_apis
{
    meta:
        description = "PE imports Windows cryptography and file enumeration APIs used by ransomware."
        severity = "high"
        mitre = "T1486"
    condition:
        pe.is_pe and
        pe.imports(/advapi32/i, /CryptAcquireContext/i) and
        pe.imports(/advapi32/i, /CryptEncrypt/i) and
        (
            pe.imports(/kernel32|kernelbase/i, /FindFirstFile/i) or
            pe.imports(/kernel32|kernelbase/i, /DeleteFile/i)
        )
}

rule vipyrus_credential_access_apis
{
    meta:
        description = "PE imports APIs associated with credential theft or memory dumping."
        severity = "high"
        mitre = "T1003.001"
    condition:
        pe.is_pe and
        (
            (
                pe.imports(/dbghelp/i, /MiniDumpWriteDump/i) and
                pe.imports(/kernel32|kernelbase/i, /OpenProcess/i)
            ) or
            (
                pe.imports(/crypt32/i, /CryptUnprotectData/i) and
                pe.imports(/user32/i, /GetClipboardData/i)
            )
        )
}

rule vipyrus_script_download_indicators
{
    meta:
        description = "File contains strings commonly used by download-and-execute scripts."
        severity = "medium"
        mitre = "T1059.001"
    strings:
        $download_string = "DownloadString" ascii wide
        $invoke_web_request = "Invoke-WebRequest" ascii wide
        $invoke_expression = "Invoke-Expression" ascii wide
        $encoded_command = "-EncodedCommand" ascii wide nocase
    condition:
        2 of them
}
