use crate::features::Feature;
use crate::shared::models::PackageContext;
use crate::shared::scoring::{Signal, SignalCategory, SignalRole};
use crate::shared::shell_parse;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

static HAS_CHECKSUMS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(md5|sha1|sha224|sha256|sha384|sha512|b2)sums(_[a-zA-Z0-9_]+)?\s*\+?=")
        .unwrap()
});

static WEAK_CHECKSUMS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(md5|sha1)sums(_[a-zA-Z0-9_]+)?\s*\+?=").unwrap()
});

static STRONG_CHECKSUMS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(sha(256|384|512)|b2)sums(_[a-zA-Z0-9_]+)?\s*\+?=").unwrap()
});

const CHECKSUM_BASES: &[&str] = &[
    "md5sums",
    "sha1sums",
    "sha224sums",
    "sha256sums",
    "sha384sums",
    "sha512sums",
    "b2sums",
];

pub struct ChecksumAnalysis;

impl Feature for ChecksumAnalysis {
    fn analyze(&self, ctx: &PackageContext) -> Vec<Signal> {
        let Some(ref content) = ctx.pkgbuild_content else {
            return Vec::new();
        };

        let mut signals = Vec::new();
        let is_vcs = ctx.name.ends_with("-git")
            || ctx.name.ends_with("-svn")
            || ctx.name.ends_with("-hg")
            || ctx.name.ends_with("-bzr");

        // Check for any checksum arrays
        if !HAS_CHECKSUMS_RE.is_match(content) && !is_vcs {
            signals.push(Signal {
                id: "P-NO-CHECKSUMS".to_string(),
                category: SignalCategory::Pkgbuild,
                role: SignalRole::Fact,
                points: 30,
                description: "No checksum array found in PKGBUILD".to_string(),
                is_override_gate: false,
                matched_line: None,
            });
        }

        // Check if all checksums are SKIP (only flag for non-VCS)
        if !is_vcs && has_all_skip_checksums(content) {
            signals.push(Signal {
                id: "P-SKIP-ALL".to_string(),
                category: SignalCategory::Pkgbuild,
                role: SignalRole::Fact,
                points: 25,
                description: "All checksums are SKIP (no integrity verification)".to_string(),
                is_override_gate: false,
                matched_line: None,
            });
        }

        // Check for weak checksums (md5 or sha1) without stronger alternative
        if WEAK_CHECKSUMS_RE.is_match(content) && !STRONG_CHECKSUMS_RE.is_match(content) {
            signals.push(Signal {
                id: "P-WEAK-CHECKSUMS".to_string(),
                category: SignalCategory::Pkgbuild,
                role: SignalRole::Fact,
                points: 10,
                description: "Using weak checksums (md5/sha1) without stronger alternative"
                    .to_string(),
                is_override_gate: false,
                matched_line: None,
            });
        }

        // Check source count vs checksum count mismatch using stateful bash array
        // parsing (handles `+=`, `{,.sig}`, quoted `)`, `#` comments, `"a"::"b"`).
        let source_counts = aggregate_array_counts(content, &["source"]);
        'outer: for (suffix, (src_count, src_dynamic)) in &source_counts {
            if *src_dynamic || *src_count == 0 {
                continue;
            }
            for algo in CHECKSUM_BASES {
                let cksum_counts = aggregate_array_counts(content, &[algo]);
                if let Some(&(cksum_count, cksum_dynamic)) = cksum_counts.get(suffix)
                    && !cksum_dynamic
                    && cksum_count > 0
                    && cksum_count != *src_count
                {
                    let source_name = format!("source{suffix}");
                    let checksum_name = format!("{algo}{suffix}");
                    signals.push(Signal {
                        id: "P-CHECKSUM-MISMATCH".to_string(),
                        category: SignalCategory::Pkgbuild,
                        role: SignalRole::Fact,
                        points: 25,
                        description: format!(
                            "checksum count mismatch: {source_name} has {src_count} entries but {checksum_name} has {cksum_count}"
                        ),
                        is_override_gate: false,
                        matched_line: None,
                    });
                    break 'outer;
                }
            }
        }

        signals
    }
}

/// Aggregate element counts by architecture suffix (`""`, `"_x86_64"`, ...),
/// respecting both `=` (replaces) and `+=` (appends) assignments.
fn aggregate_array_counts(content: &str, base_names: &[&str]) -> BTreeMap<String, (usize, bool)> {
    let mut map: BTreeMap<String, (usize, bool)> = BTreeMap::new();
    for arr in shell_parse::extract_bash_arrays(content, base_names) {
        if arr.is_append {
            let entry = map.entry(arr.suffix).or_insert((0, false));
            entry.0 += arr.elements.len();
            entry.1 |= arr.has_dynamic;
        } else {
            map.insert(arr.suffix, (arr.elements.len(), arr.has_dynamic));
        }
    }
    map
}

/// Check if the package has checksum arrays where ALL entries are 'SKIP'.
fn has_all_skip_checksums(content: &str) -> bool {
    let arrays = shell_parse::extract_bash_arrays(content, CHECKSUM_BASES);
    let mut found_any = false;

    for arr in arrays {
        if arr.elements.is_empty() {
            continue;
        }
        found_any = true;
        if arr.elements.iter().any(|e| e != "SKIP") {
            return false;
        }
    }

    found_any
}

#[cfg(test)]
fn count_bash_array_words(body: &str) -> usize {
    let wrapped = format!("source=({body})\n");
    shell_parse::extract_bash_arrays(&wrapped, &["source"])
        .into_iter()
        .next()
        .map(|a| a.elements.len())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(name: &str, content: &str) -> Vec<String> {
        let ctx = PackageContext {
            name: name.into(),
            metadata: None,
            pkgbuild_content: Some(content.into()),
            install_script_content: None,
            prior_pkgbuild_content: None,
            git_log: vec![],
            maintainer_packages: vec![],
            github_stars: None,
            github_not_found: false,
            aur_comments: vec![],
            local_sources: vec![],
            source_path: None,
            ..Default::default()
        };
        ChecksumAnalysis.analyze(&ctx).iter().map(|s| s.id.clone()).collect()
    }

    fn has(ids: &[String], id: &str) -> bool {
        ids.iter().any(|s| s == id)
    }

    #[test]
    fn no_checksums() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('https://example.com/a.tar.gz')\n");
        assert!(has(&ids, "P-NO-CHECKSUMS"));
    }

    #[test]
    fn skip_all() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('https://example.com/a.tar.gz')\nsha256sums=('SKIP')\n");
        assert!(has(&ids, "P-SKIP-ALL"));
    }

    #[test]
    fn weak_checksums() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('https://example.com/a.tar.gz')\nsha1sums=('da39a3ee5e6b4b0d3255bfef95601890afd80709')\n");
        assert!(has(&ids, "P-WEAK-CHECKSUMS"));
    }

    #[test]
    fn checksum_mismatch() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('a.tar.gz' 'b.tar.gz')\nsha256sums=('abc123')\n");
        assert!(has(&ids, "P-CHECKSUM-MISMATCH"));
    }

    #[test]
    fn vcs_skip_not_flagged() {
        let ids = analyze("tool-git", "pkgname=tool-git\nsource=('git+https://github.com/user/tool.git')\nsha256sums=('SKIP')\n");
        assert!(!has(&ids, "P-SKIP-ALL"), "VCS package should not flag SKIP checksums");
        assert!(!has(&ids, "P-NO-CHECKSUMS"), "VCS package should not flag missing checksums");
    }

    #[test]
    fn strong_checksum_no_weak_flag() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('a.tar.gz')\nsha256sums=('abc123')\n");
        assert!(!has(&ids, "P-WEAK-CHECKSUMS"));
    }

    // --- Arch-specific array false positive regression ---

    #[test]
    fn checksum_mismatch_points_and_wording() {
        let ctx = PackageContext {
            name: "test-pkg".into(),
            metadata: None,
            pkgbuild_content: Some("source=('a.tar.gz' 'b.tar.gz')\nsha256sums=('abc123')\n".into()),
            install_script_content: None,
            prior_pkgbuild_content: None,
            git_log: vec![],
            maintainer_packages: vec![],
            github_stars: None,
            github_not_found: false,
            aur_comments: vec![],
            local_sources: vec![],
            source_path: None,
            ..Default::default()
        };
        let signals = ChecksumAnalysis.analyze(&ctx);
        let mismatch = signals.iter().find(|s| s.id == "P-CHECKSUM-MISMATCH").unwrap();
        assert_eq!(mismatch.points, 25);
        assert!(mismatch.description.contains("checksum count mismatch"));
    }

    #[test]
    fn checksum_arch_specific_no_mismatch() {
        let ids = analyze("test-pkg", "source=('a.tar.gz' 'b.patch')\nsource_x86_64=('c.tar.gz')\nsha256sums=('hash1' 'hash2')\nsha256sums_x86_64=('hash3')\n");
        assert!(!has(&ids, "P-CHECKSUM-MISMATCH"), "Arch-specific arrays should not cause mismatch, got: {ids:?}");
    }

    #[test]
    fn checksum_arch_specific_real_mismatch() {
        let ids = analyze("test-pkg", "source=('a.tar.gz' 'b.patch')\nsha256sums=('hash1')\n");
        assert!(has(&ids, "P-CHECKSUM-MISMATCH"));
    }

    #[test]
    fn arch_only_checksums_no_false_no_checksums() {
        // Package with only arch-specific checksum arrays should NOT fire P-NO-CHECKSUMS
        let ids = analyze("test-bin", "source_x86_64=('a.tar.gz')\nsha256sums_x86_64=('hash1')\n");
        assert!(!has(&ids, "P-NO-CHECKSUMS"), "arch-specific checksums should count, got: {ids:?}");
    }

    #[test]
    fn dynamic_source_array_no_mismatch() {
        // source uses bash array expansion — static counting is unreliable, skip mismatch
        let ids = analyze("test-pkg", "source=(\"$_iso\"\n  \"${_fonts[@]/#/file://}\"\n  file://license.rtf)\nsha256sums=('hash1' 'hash2' 'hash3')\n");
        assert!(!has(&ids, "P-CHECKSUM-MISMATCH"), "dynamic source array should not trigger mismatch, got: {ids:?}");
    }

    #[test]
    fn dynamic_checksum_array_no_mismatch() {
        // sha256sums uses command substitution — static counting is unreliable, skip mismatch
        let ids = analyze("test-pkg", "source=('a.tar.gz' 'b.tar.gz')\nsha256sums=($(awk \"BEGIN{for(c=0;c<2;c++) printf \\\"SKIP\\n\\\"}\"))\n");
        assert!(!has(&ids, "P-CHECKSUM-MISMATCH"), "dynamic checksum array should not trigger mismatch, got: {ids:?}");
    }

    #[test]
    fn mismatch_emits_only_one_signal() {
        // Multiple arch suffixes with mismatches should only emit one P-CHECKSUM-MISMATCH
        let ctx = PackageContext {
            name: "test-bin".into(),
            metadata: None,
            pkgbuild_content: Some("source_x86_64=('a' 'b' 'c')\nsha256sums_x86_64=('h1')\nsource_aarch64=('d' 'e' 'f')\nsha256sums_aarch64=('h2')\n".into()),
            install_script_content: None,
            prior_pkgbuild_content: None,
            git_log: vec![],
            maintainer_packages: vec![],
            github_stars: None,
            github_not_found: false,
            aur_comments: vec![],
            local_sources: vec![],
            source_path: None,
            ..Default::default()
        };
        let signals = ChecksumAnalysis.analyze(&ctx);
        let mismatch_count = signals.iter().filter(|s| s.id == "P-CHECKSUM-MISMATCH").count();
        assert_eq!(mismatch_count, 1, "should emit exactly one mismatch signal, got {mismatch_count}");
    }
}

#[cfg(test)]
mod word_count_tests {
    use super::*;

    #[test]
    fn counts_plain_quoted_entries() {
        assert_eq!(count_bash_array_words("'a.tar.gz' 'b.patch' 'SKIP'"), 3);
        assert_eq!(count_bash_array_words("\"a\" \"b\""), 2);
    }

    #[test]
    fn counts_unquoted_entries() {
        assert_eq!(count_bash_array_words("a.tar.gz b.patch"), 2);
    }

    #[test]
    fn name_url_spec_is_one_entry() {
        // flutter-bin: source=("$_pkgsrc.$_pkgext"::"$_url_dl/...")
        assert_eq!(count_bash_array_words(r#""file.tar.xz"::"https://x/f.tar.xz""#), 1);
        assert_eq!(count_bash_array_words("file.tar.xz::https://x/f.tar.xz"), 1);
        assert_eq!(count_bash_array_words(r#"a::b 'c'::"d""#), 2);
    }

    #[test]
    fn flutter_bin_shape_no_mismatch() {
        let content = "pkgname=flutter-bin\nsource=(\"$_pkgsrc.$_pkgext\"::\"$_url_dl/flutter_linux_$pkgver-stable.$_pkgext\")\nmd5sums=('241d6028501954c409ec66afed158def')\n";
        let ctx = PackageContext {
            name: "flutter-bin".into(),
            metadata: None,
            pkgbuild_content: Some(content.into()),
            install_script_content: None,
            prior_pkgbuild_content: None,
            git_log: vec![],
            maintainer_packages: vec![],
            github_stars: None,
            github_not_found: false,
            aur_comments: vec![],
            local_sources: vec![],
            source_path: None,
            ..Default::default()
        };
        let ids: Vec<String> = ChecksumAnalysis.analyze(&ctx).iter().map(|s| s.id.clone()).collect();
        assert!(
            !ids.iter().any(|s| s == "P-CHECKSUM-MISMATCH"),
            "name::url source must count as one entry, got: {ids:?}"
        );
    }
}

