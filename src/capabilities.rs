use std::collections::BTreeMap;

pub(crate) struct ApiCapability {
    pub(crate) api: &'static str,
    pub(crate) category: &'static str,
    pub(crate) severity: u8,
    pub(crate) mitre: &'static [&'static str],
}

pub(crate) struct CapabilitySummary {
    pub(crate) category: &'static str,
    pub(crate) description: &'static str,
    pub(crate) severity: u8,
    pub(crate) mitre: Vec<&'static str>,
    pub(crate) apis: Vec<String>,
}

// Keep this table deliberately small and explainable. An import is only a
// signal: signed applications can import generic APIs such as CreateProcessW.
pub(crate) const API_CAPABILITIES: &[ApiCapability] = &[
    // Process injection / hollowing.
    ApiCapability {
        api: "VIRTUALALLOCEX",
        category: "Process Injection",
        severity: 8,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "WRITEPROCESSMEMORY",
        category: "Process Injection",
        severity: 9,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "CREATEREMOTETHREAD",
        category: "Process Injection",
        severity: 9,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "CREATEREMOTETHREADEX",
        category: "Process Injection",
        severity: 9,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "NTUNMAPVIEWOFSECTION",
        category: "Process Injection",
        severity: 9,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "ZWUNMAPVIEWOFSECTION",
        category: "Process Injection",
        severity: 9,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "QUEUEUSERAPC",
        category: "Process Injection",
        severity: 8,
        mitre: &["T1055.004"],
    },
    ApiCapability {
        api: "SETTHREADCONTEXT",
        category: "Process Injection",
        severity: 8,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "RESUMETHREAD",
        category: "Process Injection",
        severity: 6,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "VIRTUALPROTECTEX",
        category: "Process Injection",
        severity: 7,
        mitre: &["T1055"],
    },
    // Ransomware and destructive file operations.
    ApiCapability {
        api: "CRYPTACQUIRECONTEXT",
        category: "Ransomware / File Crypto",
        severity: 7,
        mitre: &["T1486"],
    },
    ApiCapability {
        api: "CRYPTENCRYPT",
        category: "Ransomware / File Crypto",
        severity: 8,
        mitre: &["T1486"],
    },
    ApiCapability {
        api: "CRYPTGENKEY",
        category: "Ransomware / File Crypto",
        severity: 7,
        mitre: &["T1486"],
    },
    ApiCapability {
        api: "CRYPTDERIVEKEY",
        category: "Ransomware / File Crypto",
        severity: 6,
        mitre: &["T1486"],
    },
    ApiCapability {
        api: "FINDFIRSTFILE",
        category: "Ransomware / File Crypto",
        severity: 4,
        mitre: &["T1083"],
    },
    ApiCapability {
        api: "FINDNEXTFILE",
        category: "Ransomware / File Crypto",
        severity: 4,
        mitre: &["T1083"],
    },
    ApiCapability {
        api: "DELETEFILE",
        category: "Ransomware / File Crypto",
        severity: 5,
        mitre: &["T1485"],
    },
    ApiCapability {
        api: "MOVEFILEEX",
        category: "Ransomware / File Crypto",
        severity: 4,
        mitre: &["T1486"],
    },
    ApiCapability {
        api: "SETFILEATTRIBUTES",
        category: "Ransomware / File Crypto",
        severity: 3,
        mitre: &["T1222"],
    },
    // Credential and clipboard access.
    ApiCapability {
        api: "GETCLIPBOARDDATA",
        category: "Credential / Clipboard Access",
        severity: 6,
        mitre: &["T1115"],
    },
    ApiCapability {
        api: "OPENCLIPBOARD",
        category: "Credential / Clipboard Access",
        severity: 5,
        mitre: &["T1115"],
    },
    ApiCapability {
        api: "CRYPTUNPROTECTDATA",
        category: "Credential / Clipboard Access",
        severity: 8,
        mitre: &["T1555"],
    },
    ApiCapability {
        api: "CREDENUMERATE",
        category: "Credential / Clipboard Access",
        severity: 8,
        mitre: &["T1555"],
    },
    ApiCapability {
        api: "CREDREAD",
        category: "Credential / Clipboard Access",
        severity: 8,
        mitre: &["T1555"],
    },
    ApiCapability {
        api: "LSARETRIEVEPRIVATEDATA",
        category: "Credential / Clipboard Access",
        severity: 9,
        mitre: &["T1555"],
    },
    ApiCapability {
        api: "MINIDUMPWRITEDUMP",
        category: "Credential / Clipboard Access",
        severity: 9,
        mitre: &["T1003.001"],
    },
    // Network communication and payload retrieval.
    ApiCapability {
        api: "INTERNETOPEN",
        category: "Network Exfiltration",
        severity: 5,
        mitre: &["T1071"],
    },
    ApiCapability {
        api: "INTERNETCONNECT",
        category: "Network Exfiltration",
        severity: 5,
        mitre: &["T1071"],
    },
    ApiCapability {
        api: "HTTPSENDREQUEST",
        category: "Network Exfiltration",
        severity: 6,
        mitre: &["T1071.001"],
    },
    ApiCapability {
        api: "HTTPOPENREQUEST",
        category: "Network Exfiltration",
        severity: 5,
        mitre: &["T1071.001"],
    },
    ApiCapability {
        api: "WINHTTPOPEN",
        category: "Network Exfiltration",
        severity: 5,
        mitre: &["T1071.001"],
    },
    ApiCapability {
        api: "WINHTTPCONNECT",
        category: "Network Exfiltration",
        severity: 5,
        mitre: &["T1071.001"],
    },
    ApiCapability {
        api: "WINHTTPSENDREQUEST",
        category: "Network Exfiltration",
        severity: 6,
        mitre: &["T1071.001"],
    },
    ApiCapability {
        api: "URLDOWNLOADTOFILE",
        category: "Network Exfiltration",
        severity: 7,
        mitre: &["T1105"],
    },
    ApiCapability {
        api: "WSASTARTUP",
        category: "Network Exfiltration",
        severity: 4,
        mitre: &["T1095"],
    },
    ApiCapability {
        api: "GETHOSTBYNAME",
        category: "Network Exfiltration",
        severity: 4,
        mitre: &["T1071"],
    },
    ApiCapability {
        api: "CONNECT",
        category: "Network Exfiltration",
        severity: 3,
        mitre: &["T1095"],
    },
    ApiCapability {
        api: "SEND",
        category: "Network Exfiltration",
        severity: 3,
        mitre: &["T1041"],
    },
    ApiCapability {
        api: "RECV",
        category: "Network Exfiltration",
        severity: 3,
        mitre: &["T1041"],
    },
    // Persistence and service control.
    ApiCapability {
        api: "REGSETVALUEEX",
        category: "Persistence",
        severity: 6,
        mitre: &["T1547.001"],
    },
    ApiCapability {
        api: "REGCREATEKEYEX",
        category: "Persistence",
        severity: 5,
        mitre: &["T1547.001"],
    },
    ApiCapability {
        api: "OPENSERVICEMANAGER",
        category: "Persistence",
        severity: 5,
        mitre: &["T1543.003"],
    },
    ApiCapability {
        api: "CREATESERVICE",
        category: "Persistence",
        severity: 7,
        mitre: &["T1543.003"],
    },
    ApiCapability {
        api: "STARTSERVICE",
        category: "Persistence",
        severity: 5,
        mitre: &["T1543.003"],
    },
    // Execution.
    ApiCapability {
        api: "WINEXEC",
        category: "Execution",
        severity: 7,
        mitre: &["T1059"],
    },
    ApiCapability {
        api: "SHELLEXECUTE",
        category: "Execution",
        severity: 6,
        mitre: &["T1059"],
    },
    ApiCapability {
        api: "CREATEPROCESS",
        category: "Execution",
        severity: 5,
        mitre: &["T1106"],
    },
    ApiCapability {
        api: "CREATEPROCESSASUSER",
        category: "Execution",
        severity: 7,
        mitre: &["T1134.002"],
    },
    // Defense evasion and anti-analysis.
    ApiCapability {
        api: "VIRTUALPROTECT",
        category: "Defense Evasion",
        severity: 5,
        mitre: &["T1055"],
    },
    ApiCapability {
        api: "NTSETINFORMATIONTHREAD",
        category: "Defense Evasion",
        severity: 6,
        mitre: &["T1562.001"],
    },
    ApiCapability {
        api: "SETUNHANDLEDEXCEPTIONFILTER",
        category: "Defense Evasion",
        severity: 4,
        mitre: &["T1562"],
    },
    ApiCapability {
        api: "ISDEBUGGERPRESENT",
        category: "Anti-Analysis",
        severity: 4,
        mitre: &["T1622"],
    },
    ApiCapability {
        api: "CHECKREMOTEDEBUGGERPRESENT",
        category: "Anti-Analysis",
        severity: 5,
        mitre: &["T1622"],
    },
    ApiCapability {
        api: "NTQUERYINFORMATIONPROCESS",
        category: "Anti-Analysis",
        severity: 6,
        mitre: &["T1622"],
    },
    ApiCapability {
        api: "GETTICKCOUNT",
        category: "Anti-Analysis",
        severity: 2,
        mitre: &["T1497.003"],
    },
    ApiCapability {
        api: "SLEEP",
        category: "Anti-Analysis",
        severity: 2,
        mitre: &["T1497.003"],
    },
    // Privilege and token manipulation.
    ApiCapability {
        api: "ADJUSTTOKENPRIVILEGES",
        category: "Privilege Escalation",
        severity: 7,
        mitre: &["T1134.001"],
    },
    ApiCapability {
        api: "OPENPROCESSTOKEN",
        category: "Privilege Escalation",
        severity: 5,
        mitre: &["T1134.001"],
    },
    ApiCapability {
        api: "LOOKUPPRIVILEGEVALUE",
        category: "Privilege Escalation",
        severity: 4,
        mitre: &["T1134.001"],
    },
    ApiCapability {
        api: "IMPERSONATELOGGEDONUSER",
        category: "Privilege Escalation",
        severity: 8,
        mitre: &["T1134"],
    },
    // Process discovery and input capture.
    ApiCapability {
        api: "CREATETOOLHELP32SNAPSHOT",
        category: "Discovery / Input Capture",
        severity: 4,
        mitre: &["T1057"],
    },
    ApiCapability {
        api: "PROCESS32FIRST",
        category: "Discovery / Input Capture",
        severity: 4,
        mitre: &["T1057"],
    },
    ApiCapability {
        api: "PROCESS32NEXT",
        category: "Discovery / Input Capture",
        severity: 4,
        mitre: &["T1057"],
    },
    ApiCapability {
        api: "GETASYNCKEYSTATE",
        category: "Discovery / Input Capture",
        severity: 6,
        mitre: &["T1056.001"],
    },
    ApiCapability {
        api: "SETWINDOWSHOOKEX",
        category: "Discovery / Input Capture",
        severity: 7,
        mitre: &["T1056.001"],
    },
];

fn exact_lookup(name: &str) -> Option<&'static ApiCapability> {
    API_CAPABILITIES.iter().find(|entry| entry.api == name)
}

pub(crate) fn normalize_api_name(name: &str) -> String {
    let upper = name.trim().to_ascii_uppercase();
    if upper.len() > 2 && (upper.ends_with('A') || upper.ends_with('W')) {
        let stripped = &upper[..upper.len() - 1];
        // Only strip the suffix when the unprefixed name is a known API.
        // Otherwise names such as CryptUnprotectData lose a real letter.
        if exact_lookup(stripped).is_some() {
            return stripped.to_string();
        }
    }
    upper
}

pub(crate) fn lookup_api(name: &str) -> Option<&'static ApiCapability> {
    exact_lookup(&normalize_api_name(name))
}

fn category_description(category: &str) -> &'static str {
    match category {
        "Process Injection" => "API imports consistent with injecting code into another process.",
        "Ransomware / File Crypto" => {
            "API imports consistent with file encryption or destructive file operations."
        }
        "Credential / Clipboard Access" => {
            "API imports that can read credentials, clipboard contents, or process memory."
        }
        "Network Exfiltration" => {
            "API imports used for network communication or downloading payloads."
        }
        "Persistence" => "API imports used to survive a reboot or start automatically.",
        "Execution" => "API imports used to launch code or another process.",
        "Defense Evasion" => {
            "API imports often used to hide activity or change memory protections."
        }
        "Anti-Analysis" => {
            "API imports often used to detect debuggers, sandboxes, or timing checks."
        }
        "Privilege Escalation" => "API imports used to manipulate privileges or user tokens.",
        "Discovery / Input Capture" => {
            "API imports used to enumerate processes or capture keyboard input."
        }
        _ => "API imports that may indicate suspicious behavior.",
    }
}

pub(crate) fn summarize_capabilities(imports: &[String]) -> Vec<CapabilitySummary> {
    let mut groups: BTreeMap<&'static str, CapabilitySummary> = BTreeMap::new();

    for import in imports {
        let Some(capability) = lookup_api(import) else {
            continue;
        };

        let summary = groups
            .entry(capability.category)
            .or_insert_with(|| CapabilitySummary {
                category: capability.category,
                description: category_description(capability.category),
                severity: 0,
                mitre: Vec::new(),
                apis: Vec::new(),
            });

        summary.severity = summary.severity.max(capability.severity);
        for technique in capability.mitre {
            if !summary.mitre.iter().any(|seen| seen == technique) {
                summary.mitre.push(technique);
            }
        }
        if !summary.apis.iter().any(|seen| seen == import) {
            summary.apis.push(import.clone());
        }
    }

    groups.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ansi_and_wide_variants() {
        assert_eq!(normalize_api_name("CreateProcessA"), "CREATEPROCESS");
        assert_eq!(normalize_api_name("CreateProcessW"), "CREATEPROCESS");
        assert_eq!(normalize_api_name("VirtualAlloc"), "VIRTUALALLOC");
        assert_eq!(normalize_api_name("WSAStartup"), "WSASTARTUP");
    }

    #[test]
    fn api_names_that_end_in_a_are_not_truncated() {
        assert!(lookup_api("CryptUnprotectData").is_some());
        assert!(lookup_api("GetClipboardData").is_some());
        assert!(lookup_api("LsaRetrievePrivateData").is_some());
        assert_eq!(
            normalize_api_name("CryptUnprotectData"),
            "CRYPTUNPROTECTDATA"
        );
    }

    #[test]
    fn unknown_imports_are_ignored() {
        assert!(lookup_api("DefinitelyNotAWindowsApi").is_none());
        assert!(summarize_capabilities(&["NotAnApi".to_string()]).is_empty());
    }

    #[test]
    fn summaries_group_apis_and_union_mitre() {
        let imports = vec![
            "VirtualAllocEx".to_string(),
            "WriteProcessMemory".to_string(),
            "CreateRemoteThread".to_string(),
            "VirtualAllocEx".to_string(),
        ];

        let summaries = summarize_capabilities(&imports);

        assert_eq!(summaries.len(), 1);
        let injection = &summaries[0];
        assert_eq!(injection.category, "Process Injection");
        assert_eq!(injection.severity, 9);
        assert_eq!(injection.apis.len(), 3);
        assert!(injection.mitre.contains(&"T1055"));
    }

    #[test]
    fn severity_uses_the_highest_matching_api() {
        let summaries =
            summarize_capabilities(&["FindFirstFileW".to_string(), "CryptEncrypt".to_string()]);

        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].severity, 8);
    }
}
