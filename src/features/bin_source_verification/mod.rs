use crate::features::Feature;
use crate::shared::models::PackageContext;
use crate::shared::scoring::{Signal, SignalCategory, SignalRole};
use crate::shared::shell_parse;
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Simple top-level variable assignment: `_ghurl="https://github.com/org/repo"`.
static SIMPLE_VAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r##"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"\n]*)"|'([^'\n]*)'|([^\s'"#]+))"##)
        .unwrap()
});

/// Matches `$VAR` or `${VAR}` references.
static VAR_REF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?").unwrap()
});

/// Official vendor download domains whose marketing homepage lives on a
/// separate brand domain (pairs of `(upstream_base_domain, official_source_domain)`).
const TRUSTED_VENDOR_PAIRS: &[(&str, &str)] = &[
    ("microsoftedgeinsider.com", "packages.microsoft.com"),
    ("microsoft.com", "packages.microsoft.com"),
    ("visualstudio.com", "packages.microsoft.com"),
    ("getpostman.com", "dl.pstmn.io"),
    ("postman.com", "dl.pstmn.io"),
    ("google.com", "dl.google.com"),
    ("mozilla.org", "archive.mozilla.org"),
    ("mozilla.org", "download-installer.cdn.mozilla.net"),
    ("discord.com", "dl.discordapp.net"),
    ("discord.com", "cdn.discordapp.com"),
    ("openoffice.org", "apache.org"),
];

pub struct BinSourceVerification;

impl Feature for BinSourceVerification {
    fn analyze(&self, ctx: &PackageContext) -> Vec<Signal> {
        let Some(ref content) = ctx.pkgbuild_content else {
            return Vec::new();
        };

        let vars = collect_simple_vars(content);
        let is_bin_pkg = ctx.name.ends_with("-bin")
            || vars
                .get("pkgname")
                .map(|p| resolve_known_vars(p, &vars))
                .is_some_and(|p| p.ends_with("-bin"));
        if !is_bin_pkg {
            return Vec::new();
        }

        // Prefer AUR RPC metadata URL when online; fall back to PKGBUILD `url=`
        // (resolved against top-level vars) or `.SRCINFO` `url =` when scanning
        // offline directories (`traur scan --dir`, `makepkg-wrapper.sh`).
        let upstream_url_owned = if let Some(ref meta) = ctx.metadata {
            meta.url.clone()
        } else {
            vars.get("url")
                .map(|u| {
                    let u1 = resolve_known_vars(u, &vars);
                    resolve_known_vars(&u1, &vars)
                })
                .or_else(|| ctx.srcinfo_content.as_deref().and_then(extract_srcinfo_url))
        };

        let Some(ref upstream_url) = upstream_url_owned else {
            return Vec::new();
        };

        let upstream_domain = match extract_domain(upstream_url) {
            Some(d) if !d.contains('$') => d,
            _ => return Vec::new(),
        };
        let upstream_org = extract_github_org(upstream_url);
        let up_normalized = normalize_domain(&upstream_domain);

        let source_urls = extract_source_urls(content, upstream_url);
        let mut signals = Vec::new();
        let mut saw_github_org_mismatch = false;
        let mut saw_domain_mismatch = false;
        let mut saw_subdomain_mismatch = false;

        for raw_url in &source_urls {
            if !raw_url.contains("://") {
                continue;
            }
            if is_arch_packaging_url(raw_url) {
                continue;
            }

            let Some(src_domain) = extract_domain(raw_url) else {
                continue;
            };
            // Only skip if the domain ITSELF contains an unresolved bash variable —
            // variables in the URL path (like `${pkgver}` or `$CARCH`) must NOT skip verification.
            if src_domain.contains('$') {
                continue;
            }

            let src_normalized = normalize_domain(&src_domain);
            let src_org = extract_github_org(raw_url);

            // GitHub-family comparison (github.com, raw.githubusercontent.com,
            // codeload.github.com, and `<org>.github.io` upstream pages).
            if let (Some(u_org), Some(s_org)) = (&upstream_org, &src_org) {
                if s_org.contains('$') || u_org.contains('$') {
                    continue;
                }
                if !u_org.eq_ignore_ascii_case(s_org) && !saw_github_org_mismatch {
                    saw_github_org_mismatch = true;
                    signals.push(Signal {
                        id: "B-BIN-GITHUB-ORG-MISMATCH".to_string(),
                        category: SignalCategory::Pkgbuild,
                        role: SignalRole::Capability,
                        points: 90,
                        description: format!(
                            "-bin package upstream is github.com/{u_org} but source downloads from github.com/{s_org}"
                        ),
                        is_override_gate: false,
                        matched_line: Some(raw_url.clone()),
                    });
                }
                continue;
            }

            if src_normalized == up_normalized {
                continue;
            }

            if is_trusted_vendor_pair(&up_normalized, &src_normalized) {
                continue;
            }

            if src_org.is_some()
                && github_release_matches_upstream_brand(raw_url, &up_normalized)
            {
                continue;
            }

            if is_subdomain_of(&src_normalized, &up_normalized)
                || is_subdomain_of(&up_normalized, &src_normalized)
                || same_registrable_domain(&src_normalized, &up_normalized)
            {
                if !saw_subdomain_mismatch {
                    saw_subdomain_mismatch = true;
                    signals.push(Signal {
                        id: "B-BIN-SUBDOMAIN-MISMATCH".to_string(),
                        category: SignalCategory::Behavioral,
                        role: SignalRole::Provenance,
                        points: 10,
                        description: format!(
                            "-bin package upstream is {upstream_domain} but source downloads from CDN subdomain {src_domain}"
                        ),
                        is_override_gate: false,
                        matched_line: Some(raw_url.clone()),
                    });
                }
            } else if !saw_domain_mismatch {
                saw_domain_mismatch = true;
                signals.push(Signal {
                    id: "B-BIN-DOMAIN-MISMATCH".to_string(),
                    category: SignalCategory::Pkgbuild,
                    role: SignalRole::Capability,
                    points: 60,
                    description: format!(
                        "-bin package upstream is {upstream_domain} but source downloads from {src_domain}"
                    ),
                    is_override_gate: false,
                    matched_line: Some(raw_url.clone()),
                });
            }
        }

        signals
    }
}

fn extract_srcinfo_url(srcinfo: &str) -> Option<String> {
    srcinfo
        .lines()
        .filter_map(|l| l.trim().split_once(" = "))
        .find(|(k, _)| *k == "url")
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn extract_source_urls(content: &str, upstream_url: &str) -> Vec<String> {
    let mut vars = collect_simple_vars(content);
    vars.insert("url".to_string(), upstream_url.to_string());

    let arrays = shell_parse::extract_bash_arrays(content, &["source"]);
    let mut urls = Vec::new();

    for arr in arrays {
        for raw in arr.elements {
            let without_rename = raw
                .split_once("::")
                .map(|(_, url)| url.to_string())
                .unwrap_or(raw);

            let mut resolved = resolve_known_vars(&without_rename, &vars);
            resolved = resolve_known_vars(&resolved, &vars);

            let resolved = resolved
                .split_once("+http")
                .map(|(_, rest)| format!("http{rest}"))
                .unwrap_or(resolved);

            urls.push(resolved);
        }
    }

    urls
}

fn collect_simple_vars(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(caps) = SIMPLE_VAR_RE.captures(trimmed) {
            let name = &caps[1];
            let val = caps
                .get(2)
                .or_else(|| caps.get(3))
                .or_else(|| caps.get(4))
                .map(|m| m.as_str())
                .unwrap_or("");
            if !val.starts_with('(') {
                map.insert(name.to_string(), val.to_string());
            }
        }
    }
    map
}

fn resolve_known_vars(input: &str, vars: &HashMap<String, String>) -> String {
    VAR_REF_RE
        .replace_all(input, |caps: &regex::Captures| {
            let name = &caps[1];
            vars.get(name)
                .cloned()
                .unwrap_or_else(|| caps[0].to_string())
        })
        .to_string()
}

fn is_arch_packaging_url(url: &str) -> bool {
    url.to_lowercase()
        .contains("://gitlab.archlinux.org/archlinux/packaging/")
}

fn is_trusted_vendor_pair(upstream_norm: &str, src_norm: &str) -> bool {
    TRUSTED_VENDOR_PAIRS.iter().any(|&(up, src)| {
        (upstream_norm == up || upstream_norm.ends_with(&format!(".{up}")))
            && (src_norm == src || src_norm.ends_with(&format!(".{src}")))
    })
}

fn github_release_matches_upstream_brand(src_url: &str, upstream_norm: &str) -> bool {
    let Some(after_scheme) = src_url.split("://").nth(1) else {
        return false;
    };
    let mut parts = after_scheme.split('/');
    let _host = parts.next();
    let Some(org) = parts.next() else {
        return false;
    };
    let repo = parts.next().unwrap_or("");
    if org.is_empty() || org.contains('$') {
        return false;
    }

    let labels: Vec<&str> = upstream_norm.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let brand_raw = labels[labels.len() - 2];
    let brand = alnum_lower(brand_raw);
    if brand.len() < 3 {
        return false;
    }

    let org_norm = alnum_lower(org);
    let repo_norm = alnum_lower(repo.trim_end_matches(".git"));

    if org_norm == brand || repo_norm == brand {
        return true;
    }
    if brand.len() >= 5 && (org_norm.contains(&brand) || repo_norm.contains(&brand)) {
        return true;
    }
    false
}

fn alnum_lower(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn extract_domain(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let host = after_scheme.split('/').next()?;
    let host = host.split(':').next()?;
    if host.is_empty() {
        return None;
    }
    Some(host.to_lowercase())
}

fn extract_github_org(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let host = after_scheme.split('/').next()?;
    let norm = normalize_domain(host);
    // GitHub Pages (`<org>.github.io/...`) -> org is the subdomain label.
    if let Some(org) = norm.strip_suffix(".github.io")
        && !org.is_empty()
        && !org.contains('.')
    {
        return Some(org.to_lowercase());
    }
    if norm == "github.com"
        || norm == "raw.githubusercontent.com"
        || norm == "codeload.github.com"
    {
        let path_part = after_scheme.split('/').nth(1)?;
        if !path_part.is_empty() {
            return Some(path_part.to_lowercase());
        }
    }
    None
}

fn normalize_domain(domain: &str) -> String {
    let d = domain.to_lowercase();
    for prefix in &["www.", "dl.", "download.", "downloads."] {
        if let Some(rest) = d.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    d
}

fn is_subdomain_of(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    a.ends_with(&format!(".{b}"))
}

fn same_registrable_domain(a: &str, b: &str) -> bool {
    let pa: Vec<&str> = a.split('.').collect();
    let pb: Vec<&str> = b.split('.').collect();
    if pa.len() < 2 || pb.len() < 2 {
        return false;
    }
    let base_a = format!("{}.{}", pa[pa.len() - 2], pa[pa.len() - 1]);
    let base_b = format!("{}.{}", pb[pb.len() - 2], pb[pb.len() - 1]);
    if base_a != base_b {
        return false;
    }
    !matches!(
        base_a.as_str(),
        "github.io" | "gitlab.io" | "pages.dev" | "vercel.app" | "netlify.app" | "co.uk" | "com.cn"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::models::AurPackage;

    fn make_pkg(url: Option<&str>) -> AurPackage {
        AurPackage {
            name: "test-bin".into(),
            package_base: None,
            url: url.map(|s| s.to_string()),
            num_votes: 10,
            popularity: 1.0,
            out_of_date: None,
            maintainer: Some("user".into()),
            submitter: Some("user".into()),
            first_submitted: 0,
            last_modified: 0,
            license: None,
        }
    }

    fn analyze(name: &str, url: Option<&str>, pkgbuild: &str) -> Vec<Signal> {
        let ctx = PackageContext {
            name: name.into(),
            metadata: Some(make_pkg(url)),
            pkgbuild_content: Some(pkgbuild.into()),
            ..Default::default()
        };
        BinSourceVerification.analyze(&ctx)
    }

    fn ids(signals: &[Signal]) -> Vec<String> {
        signals.iter().map(|s| s.id.clone()).collect()
    }

    fn has(ids: &[String], id: &str) -> bool {
        ids.iter().any(|s| s == id)
    }

    #[test]
    fn skips_non_bin_package() {
        let signals = analyze(
            "tool",
            Some("https://github.com/official/tool"),
            "source=('https://github.com/attacker/tool/archive/v1.0.tar.gz')",
        );
        assert!(signals.is_empty());
    }

    #[test]
    fn github_org_mismatch() {
        let signals = analyze(
            "tool-bin",
            Some("https://github.com/official/tool"),
            "source=('https://github.com/attacker/tool-bin/releases/download/v1.0/tool.tar.gz')",
        );
        assert!(has(&ids(&signals), "B-BIN-GITHUB-ORG-MISMATCH"));
    }

    #[test]
    fn github_org_mismatch_still_fires_with_pkgver_in_path() {
        let signals = analyze(
            "tool-bin",
            Some("https://github.com/official/tool"),
            "source=(\"https://github.com/attacker/tool/releases/download/v${pkgver}/tool.tar.gz\")",
        );
        assert!(has(&ids(&signals), "B-BIN-GITHUB-ORG-MISMATCH"));
    }

    #[test]
    fn github_org_match() {
        let signals = analyze(
            "tool-bin",
            Some("https://github.com/official/tool"),
            "source=('https://github.com/official/tool/releases/download/v1.0/tool.tar.gz')",
        );
        assert!(signals.is_empty());
    }

    #[test]
    fn github_org_case_insensitive() {
        let signals = analyze(
            "tool-bin",
            Some("https://github.com/Official/tool"),
            "source=('https://github.com/official/tool/releases/download/v1.0/tool.tar.gz')",
        );
        assert!(signals.is_empty());
    }

    #[test]
    fn domain_mismatch() {
        let signals = analyze(
            "tool-bin",
            Some("https://example.com/tool"),
            "source=('https://evil.org/tool-bin-v1.0.tar.gz')",
        );
        assert!(has(&ids(&signals), "B-BIN-DOMAIN-MISMATCH"));
    }

    #[test]
    fn domain_match_and_prefixes() {
        assert!(analyze(
            "tool-bin",
            Some("https://example.com/tool"),
            "source=('https://example.com/releases/tool-v1.0.tar.gz')",
        )
        .is_empty());
        assert!(analyze(
            "tool-bin",
            Some("https://www.example.com/tool"),
            "source=('https://example.com/releases/tool-v1.0.tar.gz')",
        )
        .is_empty());
        assert!(analyze(
            "tool-bin",
            Some("https://example.com/tool"),
            "source=('https://dl.example.com/releases/tool-v1.0.tar.gz')",
        )
        .is_empty());
    }

    #[test]
    fn trusted_vendor_pair_microsoft_edge() {
        let signals = analyze(
            "microsoft-edge-stable-bin",
            Some("https://www.microsoftedgeinsider.com/en-us/download"),
            "source=(\"https://packages.microsoft.com/repos/edge/pool/main/m/microsoft-edge-stable/microsoft-edge-stable_${pkgver}-1_amd64.deb\")",
        );
        assert!(signals.is_empty(), "got: {signals:?}");
    }

    #[test]
    fn cdn_subdomain_emits_low_severity_subdomain_mismatch() {
        let signals = analyze(
            "trae-bin",
            Some("https://www.trae.ai"),
            "source=('https://lf-cdn.trae.ai/releases/trae.deb')",
        );
        let id_list = ids(&signals);
        assert!(has(&id_list, "B-BIN-SUBDOMAIN-MISMATCH"));
        assert!(!has(&id_list, "B-BIN-DOMAIN-MISMATCH"));
    }

    #[test]
    fn resolves_url_variable() {
        assert!(analyze(
            "tool-bin",
            Some("https://github.com/official/tool"),
            "source=(\"${url}/releases/download/v1.0/tool.tar.gz\")",
        )
        .is_empty());
        assert!(analyze(
            "tool-bin",
            Some("https://github.com/official/tool"),
            "source=(\"$url/releases/download/v1.0/tool.tar.gz\")",
        )
        .is_empty());
    }

    #[test]
    fn skips_unresolvable_owner_variable() {
        let signals = analyze(
            "tool-bin",
            Some("https://github.com/official/tool"),
            "source=(\"https://github.com/${_owner}/${pkgname}/releases/v${pkgver}.tar.gz\")",
        );
        assert!(signals.is_empty());
    }

    #[test]
    fn handles_arch_specific_and_git_plus_and_rename() {
        assert!(has(
            &ids(&analyze(
                "tool-bin",
                Some("https://github.com/official/tool"),
                "source_x86_64=('https://github.com/attacker/tool-bin/releases/download/v1.0/tool-x86_64.tar.gz')",
            )),
            "B-BIN-GITHUB-ORG-MISMATCH"
        ));
        assert!(has(
            &ids(&analyze(
                "tool-bin",
                Some("https://github.com/official/tool"),
                "source=('git+https://github.com/attacker/tool-bin.git')",
            )),
            "B-BIN-GITHUB-ORG-MISMATCH"
        ));
        assert!(analyze(
            "tool-bin",
            Some("https://github.com/official/tool"),
            "source=('tool-v1.0.tar.gz::https://github.com/official/tool/archive/v1.0.tar.gz')",
        )
        .is_empty());
    }

    #[test]
    fn no_metadata_url() {
        assert!(analyze(
            "tool-bin",
            None,
            "source=('https://github.com/attacker/tool-bin/releases/download/v1.0/tool.tar.gz')",
        )
        .is_empty());
    }
}
