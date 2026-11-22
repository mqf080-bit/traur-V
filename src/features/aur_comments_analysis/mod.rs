//! Time-aware AUR community comment security analysis.
//!
//! Evaluates comments for malware/compromise warnings while distinguishing:
//! - Fresh unmitigated warnings on active packages -> `OverrideGate` (Malicious)
//! - Aged warnings on popular packages -> degraded (`Capability`) or expired (`Ignored`)
//! - Warnings explicitly mitigated by follow-up comments (`fixed`, `false positive`,
//!   `resolved`, `not compromised`, etc.) -> degraded instead of false Malicious
//! - Orphaned/unmitigated warnings on low-popularity packages -> `OverrideGate`
//! - Headerless / timestamp-less comments (e.g. legacy snippets) -> `Provenance`

use crate::features::Feature;
use crate::shared::models::{CommentEntry, PackageContext};
use crate::shared::scoring::{Signal, SignalCategory, SignalRole};

pub const SECURITY_KEYWORDS: &[&str] = &[
    "malware",
    "backdoor",
    "trojan",
    "keylogger",
    "cryptominer",
    "ransomware",
    "rootkit",
    "compromised",
    "virus",
    "suspicious",
    "malicious",
    "spyware",
    "unsafe",
    "dangerous",
    "phishing",
    "exploit",
];

const MITIGATION_PHRASES: &[&str] = &[
    "patched",
    "fixed",
    "resolved",
    "not compromised",
    "false alarm",
    "false positive",
    "different package",
    "removed",
    "addressed",
    "taken down",
];

const HIGH_POP_OVERRIDE_DAYS: i64 = 7;
const HIGH_POP_DEGRADE_DAYS: i64 = 60;
const HIGH_POP_DEGRADED_POINTS: u32 = 20;

const LOW_POP_DEGRADE_NEAR_DAYS: i64 = 30;
const LOW_POP_DEGRADED_NEAR_POINTS: u32 = 20;
const LOW_POP_DEGRADED_FAR_POINTS: u32 = 10;
const MITIGATION_FOLLOWUP_DELAY_SECS: i64 = 3 * 86400;

/// Classification of security warnings found in AUR comments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommentSecurityVerdict {
    /// No unmitigated security warnings found.
    Clean,
    /// Fresh or unmitigated threat -> OverrideGate (Malicious).
    OverrideFire { keyword: &'static str, snippet: String },
    /// Degraded by age or mitigation -> scored capability signal.
    Degraded {
        points: u32,
        keyword: &'static str,
        snippet: String,
    },
    /// Legacy comment without a timestamp -> provenance warning only.
    Untimed { keyword: &'static str, snippet: String },
    /// Old (>60d) warning on an active/popular package -> ignored.
    Ignored,
}

pub fn evaluate_comment_threat(
    comments: &[CommentEntry],
    votes: u32,
    popularity: f64,
    now: i64,
) -> CommentSecurityVerdict {
    if comments.is_empty() {
        return CommentSecurityVerdict::Clean;
    }

    let is_low_popularity = votes < 3 && popularity < 0.01;

    let mut latest_timed: Option<(i64, &'static str, &str)> = None;
    let mut first_untimed: Option<(&'static str, &str)> = None;

    for entry in comments {
        let lower = entry.text.to_lowercase();
        let Some(&keyword) = SECURITY_KEYWORDS.iter().find(|&&kw| lower.contains(kw)) else {
            continue;
        };
        if MITIGATION_PHRASES.iter().any(|mp| lower.contains(mp)) {
            continue;
        }
        match entry.timestamp {
            Some(ts) => {
                if latest_timed.is_none_or(|(best_ts, _, _)| ts > best_ts) {
                    latest_timed = Some((ts, keyword, &entry.text));
                }
            }
            None => {
                if first_untimed.is_none() {
                    first_untimed = Some((keyword, &entry.text));
                }
            }
        }
    }

    let Some((danger_time, keyword, text)) = latest_timed else {
        return match first_untimed {
            Some((kw, text)) => CommentSecurityVerdict::Untimed {
                keyword: kw,
                snippet: truncate_snippet(text),
            },
            None => CommentSecurityVerdict::Clean,
        };
    };

    let snippet = truncate_snippet(text);
    let age_days = (now - danger_time).max(0) / 86400;

    if is_low_popularity {
        let has_mitigation = comments.iter().any(|entry| {
            let Some(ts) = entry.timestamp else {
                return false;
            };
            if ts <= danger_time {
                return false;
            }
            let lower = entry.text.to_lowercase();
            if MITIGATION_PHRASES.iter().any(|mp| lower.contains(mp)) {
                return true;
            }
            let has_danger = SECURITY_KEYWORDS.iter().any(|kw| lower.contains(kw));
            !has_danger && (ts - danger_time) > MITIGATION_FOLLOWUP_DELAY_SECS
        });

        if has_mitigation {
            let points = if age_days < LOW_POP_DEGRADE_NEAR_DAYS {
                LOW_POP_DEGRADED_NEAR_POINTS
            } else {
                LOW_POP_DEGRADED_FAR_POINTS
            };
            CommentSecurityVerdict::Degraded {
                points,
                keyword,
                snippet,
            }
        } else {
            CommentSecurityVerdict::OverrideFire { keyword, snippet }
        }
    } else if age_days < HIGH_POP_OVERRIDE_DAYS {
        CommentSecurityVerdict::OverrideFire { keyword, snippet }
    } else if age_days < HIGH_POP_DEGRADE_DAYS {
        CommentSecurityVerdict::Degraded {
            points: HIGH_POP_DEGRADED_POINTS,
            keyword,
            snippet,
        }
    } else {
        CommentSecurityVerdict::Ignored
    }
}

fn truncate_snippet(text: &str) -> String {
    if text.chars().count() > 120 {
        let prefix: String = text.chars().take(120).collect();
        format!("{prefix}...")
    } else {
        text.to_string()
    }
}

pub struct AurCommentsAnalysis;

impl Feature for AurCommentsAnalysis {
    fn analyze(&self, ctx: &PackageContext) -> Vec<Signal> {
        if ctx.aur_comments.is_empty() {
            return Vec::new();
        }

        let (votes, popularity) = ctx
            .metadata
            .as_ref()
            .map(|m| (m.num_votes, m.popularity))
            .unwrap_or((0, 0.0));

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        match evaluate_comment_threat(&ctx.aur_comments, votes, popularity, now) {
            CommentSecurityVerdict::Clean | CommentSecurityVerdict::Ignored => Vec::new(),
            CommentSecurityVerdict::OverrideFire { keyword, snippet } => vec![Signal {
                id: "M-COMMENTS-SECURITY".to_string(),
                category: SignalCategory::Metadata,
                role: SignalRole::OverrideGate,
                points: 90,
                description: format!(
                    "Recent unmitigated AUR comment warns of security threat (keyword: {keyword})"
                ),
                is_override_gate: true,
                matched_line: Some(snippet),
            }],
            CommentSecurityVerdict::Degraded {
                points,
                keyword,
                snippet,
            } => vec![Signal {
                id: "M-COMMENTS-SECURITY".to_string(),
                category: SignalCategory::Metadata,
                role: SignalRole::Capability,
                points,
                description: format!(
                    "AUR comment mentions past/mitigated security concern (keyword: {keyword})"
                ),
                is_override_gate: false,
                matched_line: Some(snippet),
            }],
            CommentSecurityVerdict::Untimed { keyword, snippet } => vec![Signal {
                id: "M-COMMENTS-SECURITY".to_string(),
                category: SignalCategory::Metadata,
                role: SignalRole::Provenance,
                points: 40,
                description: format!(
                    "AUR comment mentions security concern (keyword: {keyword})"
                ),
                is_override_gate: false,
                matched_line: Some(snippet),
            }],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::models::AurPackage;

    fn has(ids: &[String], id: &str) -> bool {
        ids.iter().any(|s| s == id)
    }

    fn analyze_comments(comments: Vec<&str>) -> Vec<String> {
        let ctx = PackageContext {
            name: "test".into(),
            aur_comments: comments.into_iter().map(CommentEntry::from).collect(),
            ..Default::default()
        };
        AurCommentsAnalysis
            .analyze(&ctx)
            .iter()
            .map(|s| s.id.clone())
            .collect()
    }

    fn make_meta(votes: u32, popularity: f64) -> AurPackage {
        AurPackage {
            name: "pkg".into(),
            package_base: None,
            url: None,
            num_votes: votes,
            popularity,
            out_of_date: None,
            maintainer: Some("alice".into()),
            submitter: Some("alice".into()),
            first_submitted: 0,
            last_modified: 0,
            license: None,
        }
    }

    #[test]
    fn detects_malware_keyword() {
        assert!(has(
            &analyze_comments(vec!["This package contains malware!"]),
            "M-COMMENTS-SECURITY"
        ));
    }

    #[test]
    fn detects_backdoor_keyword() {
        assert!(has(
            &analyze_comments(vec!["Found a backdoor in the install script"]),
            "M-COMMENTS-SECURITY"
        ));
    }

    #[test]
    fn case_insensitive() {
        assert!(has(
            &analyze_comments(vec!["MALICIOUS code detected"]),
            "M-COMMENTS-SECURITY"
        ));
    }

    #[test]
    fn no_keywords_no_signal() {
        assert!(analyze_comments(vec!["Great package, works perfectly!"]).is_empty());
    }

    #[test]
    fn empty_comments_no_signal() {
        assert!(analyze_comments(vec![]).is_empty());
    }

    #[test]
    fn emits_only_one_signal() {
        let ids = analyze_comments(vec![
            "This is malware",
            "Also a trojan",
            "And a backdoor",
        ]);
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn fresh_warning_triggers_override_gate_and_old_popular_is_ignored() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let fresh_ctx = PackageContext {
            name: "pop-pkg".into(),
            metadata: Some(make_meta(50, 2.5)),
            aur_comments: vec![CommentEntry::new(
                Some(now - 2 * 86400),
                "WARNING: latest commit injects malware!",
            )],
            ..Default::default()
        };
        let fresh = AurCommentsAnalysis.analyze(&fresh_ctx);
        assert_eq!(fresh.len(), 1);
        assert!(fresh[0].is_override_gate);
        assert_eq!(fresh[0].role, SignalRole::OverrideGate);

        let old_ctx = PackageContext {
            name: "pop-pkg".into(),
            metadata: Some(make_meta(50, 2.5)),
            aur_comments: vec![CommentEntry::new(
                Some(now - 90 * 86400),
                "This looked suspicious 3 months ago",
            )],
            ..Default::default()
        };
        assert!(AurCommentsAnalysis.analyze(&old_ctx).is_empty());
    }

    #[test]
    fn mitigated_comment_degrades_or_clears() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let fp_ctx = PackageContext {
            name: "pkg".into(),
            metadata: Some(make_meta(1, 0.0)),
            aur_comments: vec![CommentEntry::new(
                Some(now - 86400),
                "Confirmed false positive, not malware.",
            )],
            ..Default::default()
        };
        assert!(AurCommentsAnalysis.analyze(&fp_ctx).is_empty());

        let mitigated_ctx = PackageContext {
            name: "low-pop".into(),
            metadata: Some(make_meta(1, 0.0)),
            aur_comments: vec![
                CommentEntry::new(Some(now - 5 * 86400), "Contains a backdoor!"),
                CommentEntry::new(Some(now - 4 * 86400), "Issue has been fixed and resolved."),
            ],
            ..Default::default()
        };
        let sigs = AurCommentsAnalysis.analyze(&mitigated_ctx);
        assert_eq!(sigs.len(), 1);
        assert!(!sigs[0].is_override_gate);
        assert_eq!(sigs[0].role, SignalRole::Capability);
        assert_eq!(sigs[0].points, LOW_POP_DEGRADED_NEAR_POINTS);
    }
}
