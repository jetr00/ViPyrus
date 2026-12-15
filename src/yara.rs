use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use yara_x::{Compiler, MetaValue, Scanner};

const BUNDLED_RULES: &str = include_str!("../rules/vipyrus_starter.yar");
const MAX_USER_RULE_FILES: usize = 64;
const MAX_USER_RULE_BYTES: u64 = 1024 * 1024;
const YARA_TIMEOUT_SECS: u64 = 120;
const MAX_WARNINGS: usize = 32;

pub(crate) struct YaraMatch {
    pub(crate) rule: String,
    pub(crate) namespace: String,
    pub(crate) tags: Vec<String>,
    pub(crate) description: String,
    pub(crate) severity: String,
    pub(crate) mitre: Vec<String>,
}

pub(crate) struct YaraScan {
    pub(crate) matches: Vec<YaraMatch>,
    pub(crate) rules: Vec<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) error: Option<String>,
}

pub(crate) fn scan_yara(path: &Path, user_rules: Option<&Path>) -> YaraScan {
    let mut warnings = Vec::new();
    let mut compiler = Compiler::new();

    if let Err(error) = compiler.add_source(BUNDLED_RULES) {
        push_warning(
            &mut warnings,
            format!("bundled YARA rules failed to compile: {error}"),
        );
    }

    if let Some(user_path) = user_rules {
        for rule_file in collect_rule_files(user_path, &mut warnings) {
            let display = rule_file.display().to_string();
            match fs::metadata(&rule_file) {
                Ok(metadata) if metadata.len() > MAX_USER_RULE_BYTES => {
                    push_warning(
                        &mut warnings,
                        format!(
                            "user YARA rule {display} is larger than {} KiB; skipped",
                            MAX_USER_RULE_BYTES / 1024
                        ),
                    );
                    continue;
                }
                Ok(_) => {}
                Err(error) => {
                    push_warning(
                        &mut warnings,
                        format!("cannot inspect user YARA rule {display}: {error}"),
                    );
                    continue;
                }
            }

            let source = match fs::read_to_string(&rule_file) {
                Ok(source) => source,
                Err(error) => {
                    push_warning(
                        &mut warnings,
                        format!("cannot read user YARA rule {display}: {error}"),
                    );
                    continue;
                }
            };

            let origin = display.clone();
            if let Err(error) =
                compiler.add_source(yara_x::SourceCode::from(source.as_str()).with_origin(origin))
            {
                push_warning(
                    &mut warnings,
                    format!("user YARA rule {display} failed to compile: {error}"),
                );
            }
        }
    }

    let rules = compiler.build();
    let loaded_rules: Vec<String> = rules
        .iter()
        .map(|rule| rule.identifier().to_string())
        .collect();

    if loaded_rules.is_empty() {
        push_warning(&mut warnings, "no YARA rules were compiled");
    }

    let mut scanner = Scanner::new(&rules);
    scanner.set_timeout(Duration::from_secs(YARA_TIMEOUT_SECS));

    let mut matches = Vec::new();
    let error = match scanner.scan_file(path) {
        Ok(results) => {
            for rule in results.matching_rules() {
                let mut description = String::new();
                let mut severity = "unknown".to_string();
                let mut mitre = Vec::new();

                for (key, value) in rule.metadata() {
                    let Some(text) = meta_value(value) else {
                        continue;
                    };
                    match key {
                        "description" => description = text,
                        "severity" => severity = text.to_ascii_lowercase(),
                        "mitre" => mitre.extend(
                            text.split([',', ';'])
                                .map(str::trim)
                                .filter(|item| !item.is_empty())
                                .map(str::to_string),
                        ),
                        _ => {}
                    }
                }

                matches.push(YaraMatch {
                    rule: rule.identifier().to_string(),
                    namespace: rule.namespace().to_string(),
                    tags: rule
                        .tags()
                        .map(|tag| tag.identifier().to_string())
                        .collect(),
                    description: if description.is_empty() {
                        rule.identifier().to_string()
                    } else {
                        description
                    },
                    severity,
                    mitre,
                });
            }
            None
        }
        Err(error) => Some(error.to_string()),
    };

    matches.sort_by(|left, right| left.rule.cmp(&right.rule));

    YaraScan {
        matches,
        rules: loaded_rules,
        warnings,
        error,
    }
}

fn meta_value(value: MetaValue<'_>) -> Option<String> {
    match value {
        MetaValue::String(text) => Some(text.to_string()),
        MetaValue::Integer(number) => Some(number.to_string()),
        MetaValue::Float(number) => Some(number.to_string()),
        MetaValue::Bool(flag) => Some(flag.to_string()),
        MetaValue::Bytes(_) => None,
    }
}

fn collect_rule_files(path: &Path, warnings: &mut Vec<String>) -> Vec<PathBuf> {
    if !path.exists() {
        push_warning(
            warnings,
            format!("user YARA rule path {} does not exist", path.display()),
        );
        return Vec::new();
    }

    if path.is_file() {
        return vec![path.to_path_buf()];
    }

    if !path.is_dir() {
        push_warning(
            warnings,
            format!(
                "user YARA rule path {} is not a file or directory",
                path.display()
            ),
        );
        return Vec::new();
    }

    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) => {
            push_warning(
                warnings,
                format!(
                    "cannot read user YARA rule directory {}: {error}",
                    path.display()
                ),
            );
            return Vec::new();
        }
    };

    let mut files = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path();
        if !candidate.is_file() {
            continue;
        }
        let extension = candidate
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        if extension.eq_ignore_ascii_case("yar") || extension.eq_ignore_ascii_case("yara") {
            files.push(candidate);
        }
    }

    files.sort();
    if files.len() > MAX_USER_RULE_FILES {
        push_warning(
            warnings,
            format!(
                "user YARA rule directory contains {} files; only the first {MAX_USER_RULE_FILES} are loaded",
                files.len()
            ),
        );
        files.truncate(MAX_USER_RULE_FILES);
    }

    files
}

fn push_warning(warnings: &mut Vec<String>, message: impl Into<String>) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn bundled_rules_compile_cleanly() {
        let mut sample = tempfile::NamedTempFile::new().unwrap();
        sample.write_all(b"not a PE").unwrap();

        let result = scan_yara(sample.path(), None);

        assert!(result.error.is_none(), "{:?}", result.error);
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        assert!(!result.rules.is_empty());
    }

    #[test]
    fn user_rule_can_match_a_file() {
        let mut sample = tempfile::NamedTempFile::new().unwrap();
        sample.write_all(b"vipyrus yara test marker").unwrap();

        let mut rule_file = tempfile::NamedTempFile::new().unwrap();
        rule_file
            .write_all(
                br#"
rule vipyrus_test_match
{
    meta:
        description = "test rule"
        severity = "high"
        mitre = "T1055"
    strings:
        $marker = "vipyrus yara test marker"
    condition:
        $marker
}
"#,
            )
            .unwrap();

        let result = scan_yara(sample.path(), Some(rule_file.path()));

        assert!(result.error.is_none(), "{:?}", result.error);
        assert!(result.rules.iter().any(|rule| rule == "vipyrus_test_match"));
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].severity, "high");
        assert_eq!(result.matches[0].mitre, vec!["T1055".to_string()]);
    }

    #[test]
    fn invalid_user_rule_is_a_warning() {
        let mut sample = tempfile::NamedTempFile::new().unwrap();
        sample.write_all(b"anything").unwrap();

        let mut rule_file = tempfile::NamedTempFile::new().unwrap();
        rule_file.write_all(b"rule broken { condition: ").unwrap();

        let result = scan_yara(sample.path(), Some(rule_file.path()));

        assert!(result.error.is_none(), "{:?}", result.error);
        assert!(!result.warnings.is_empty());
    }
}
