use crate::features;
use crate::shared::models::PackageContext;
use crate::shared::output;
use crate::shared::scoring::{self, ScanResult, Tier};

/// Scan a package by name, printing results. Returns the computed tier.
pub fn scan_package(package_name: &str, json: bool, verbose: bool) -> Result<Tier, String> {
    let ctx = build_context(package_name)?;
    let result = run_analysis(&ctx);

    if json {
        output::print_json(&result);
    } else {
        output::print_text(&result, verbose);
    }

    Ok(result.tier)
}

/// Build a PackageContext by fetching all data needed for analysis.
pub fn build_context(package_name: &str) -> Result<PackageContext, String> {
    use crate::shared::{aur_comments, aur_git, aur_rpc, cache, github, local_scan, npm};

    let metadata = aur_rpc::fetch_package_info(package_name)?;

    // Determine package base (for split packages)
    let package_base = metadata
        .package_base
        .as_deref()
        .unwrap_or(package_name);

    // Clone/pull the AUR git repo
    let git_cache = cache::git_cache_dir();
    let cache_str = git_cache.to_str().unwrap_or("/tmp/traur-git");

    let repo_path = aur_git::ensure_repo(package_base, cache_str)?;

    let mut incomplete: Vec<String> = Vec::new();
    let pkgbuild_content = match aur_git::read_pkgbuild(&repo_path) {
        Ok(c) => Some(c),
        Err(e) => {
            // No PKGBUILD means nothing was analysed. This must not become a
            // clean verdict.
            incomplete.push(format!("PKGBUILD unreadable: {e}"));
            None
        }
    };
    let (install_script_content, loaded_install_names) = pkgbuild_content
        .as_deref()
        .map(|content| aur_git::read_install_scripts_with_paths(&repo_path, content))
        .unwrap_or_else(|| (None, std::collections::HashSet::new()));
    let srcinfo_content = aur_git::read_srcinfo(&repo_path);
    let repo_files = aur_git::collect_repo_files(&repo_path, &loaded_install_names);
    let local_sources = pkgbuild_content
        .as_deref()
        .map(|content| local_scan::read_committed_local_sources(&repo_path, content))
        .unwrap_or_default();

    let mut git_log = aur_git::read_git_log(&repo_path, 20);

    // Attach diff to the latest commit
    if let Some(first) = git_log.first_mut() {
        first.diff = aur_git::get_latest_diff(&repo_path);
    }

    // Read prior PKGBUILD for diff comparison
    let prior_pkgbuild_content = if git_log.len() >= 2 {
        aur_git::read_pkgbuild_at_revision(&repo_path, "HEAD~1")
    } else {
        None
    };

    // Fetch maintainer's other packages for reputation analysis
    let maintainer_packages = metadata
        .maintainer
        .as_deref()
        .and_then(|m| aur_rpc::fetch_maintainer_packages(m).ok())
        .unwrap_or_default();

    // Fetch GitHub stars if upstream URL points to GitHub
    let (github_stars, github_not_found) = metadata
        .url
        .as_deref()
        .and_then(|url| github::fetch_github_stars(url))
        .map(|info| (if info.found { Some(info.stars) } else { None }, !info.found))
        .unwrap_or((None, false));

    // Fetch recent AUR comments
    let aur_comments = aur_comments::fetch_recent_comments(package_base);

    // Inspect referenced external npm/bun/yarn/pnpm packages (if any)
    let npm_info = pkgbuild_content
        .as_deref()
        .and_then(|pb| npm::fetch_npm_info_from_sources(pb, install_script_content.as_deref()));

    Ok(PackageContext {
        name: package_name.to_string(),
        metadata: Some(metadata),
        pkgbuild_content,
        install_script_content,
        prior_pkgbuild_content,
        srcinfo_content,
        repo_files,
        git_log,
        maintainer_packages,
        github_stars,
        github_not_found,
        aur_comments,
        local_sources,
        npm_info,
        source_path: Some(repo_path.clone()),
        incomplete,
    })
}

/// Build context using pre-fetched metadata. Only the git clone hits the network.
/// Returns Err if git clone fails — no PKGBUILD means no meaningful analysis.
pub fn build_context_prefetched(
    package_name: &str,
    metadata: crate::shared::models::AurPackage,
    maintainer_packages: Vec<crate::shared::models::AurPackage>,
) -> Result<PackageContext, String> {
    use crate::shared::{aur_comments, aur_git, cache, github, local_scan, npm};

    let package_base = metadata
        .package_base
        .as_deref()
        .unwrap_or(package_name);

    let git_cache = cache::git_cache_dir();
    let cache_str = git_cache.to_str().unwrap_or("/tmp/traur-git");

    let repo_path = aur_git::ensure_repo(package_base, cache_str)?;

    let mut incomplete: Vec<String> = Vec::new();
    let pkgbuild = match aur_git::read_pkgbuild(&repo_path) {
        Ok(c) => Some(c),
        Err(e) => {
            incomplete.push(format!("PKGBUILD unreadable: {e}"));
            None
        }
    };
    let (install, loaded_install_names) = pkgbuild
        .as_deref()
        .map(|content| aur_git::read_install_scripts_with_paths(&repo_path, content))
        .unwrap_or_else(|| (None, std::collections::HashSet::new()));
    let srcinfo_content = aur_git::read_srcinfo(&repo_path);
    let repo_files = aur_git::collect_repo_files(&repo_path, &loaded_install_names);
    let local_sources = pkgbuild
        .as_deref()
        .map(|content| local_scan::read_committed_local_sources(&repo_path, content))
        .unwrap_or_default();

    let mut log = aur_git::read_git_log(&repo_path, 20);

    if let Some(first) = log.first_mut() {
        first.diff = aur_git::get_latest_diff(&repo_path);
    }

    let prior = if log.len() >= 2 {
        aur_git::read_pkgbuild_at_revision(&repo_path, "HEAD~1")
    } else {
        None
    };

    let (gh_stars, gh_not_found) = metadata
        .url
        .as_deref()
        .and_then(|url| github::fetch_github_stars(url))
        .map(|info| (if info.found { Some(info.stars) } else { None }, !info.found))
        .unwrap_or((None, false));

    let comments = aur_comments::fetch_recent_comments(package_base);
    let npm_info = pkgbuild
        .as_deref()
        .and_then(|pb| npm::fetch_npm_info_from_sources(pb, install.as_deref()));

    Ok(PackageContext {
        name: package_name.to_string(),
        metadata: Some(metadata),
        pkgbuild_content: pkgbuild,
        install_script_content: install,
        prior_pkgbuild_content: prior,
        srcinfo_content,
        repo_files,
        git_log: log,
        maintainer_packages,
        github_stars: gh_stars,
        github_not_found: gh_not_found,
        aur_comments: comments,
        local_sources,
        npm_info,
        source_path: Some(repo_path.clone()),
        incomplete,
    })
}

/// Scan a local PKGBUILD string without network access.
#[allow(dead_code)]
pub fn scan_pkgbuild(name: &str, pkgbuild_content: &str) -> ScanResult {
    let ctx = PackageContext {
        name: name.to_string(),
        pkgbuild_content: Some(pkgbuild_content.to_string()),
        ..Default::default()
    };
    run_analysis(&ctx)
}

/// Analyse one committed `source=()` file by treating it as a script.
///
/// A local source is executed by makepkg at least as readily as the PKGBUILD:
/// the build function can `source` it, or an interpreter can run it. The same
/// engines therefore run over it, with an `LS-` prefix so reports say where the
/// finding came from. A `.install`-shape file is not special-cased: the region
/// scanner follows function bodies and the whole-file fallback covers the rest.
fn analyze_local_source(source: &crate::shared::local_scan::LocalSource) -> Vec<crate::shared::scoring::Signal> {
    use crate::shared::scoring::SignalCategory;

    let mut signals = Vec::new();
    let content = &source.content;
    let view = crate::shared::normalize::NormalizedView::new(content);
    let code_only = crate::features::pkgbuild_analysis::strip_print_only_lines(
        &crate::shared::shell_parse::prepare_script_for_matching(content),
    );
    let code_only_plain = crate::shared::shell_normalize::strip_quotes(&code_only);

    for pat in crate::features::pkgbuild_analysis::patterns::compiled_patterns() {
        let is_code_only =
            crate::features::pkgbuild_analysis::CODE_ONLY_PATTERNS.contains(&pat.id.as_str());
        let hit = if is_code_only {
            pat.regex.is_match(&code_only) || pat.regex.is_match(&code_only_plain)
        } else {
            pat.regex.is_match(view.masked()) || pat.regex.is_match(view.plain())
        };
        if hit {
            let mut signal = crate::shared::scoring::Signal::new(
                &format!("LS-{}", pat.id),
                SignalCategory::Pkgbuild,
                pat.points,
            )
            .with_description(format!(
                "{} (in local source file {})",
                pat.description, source.name
            ));
            signal.is_override_gate = pat.override_gate;
            signal.matched_line = view.first_matching_line(&pat.regex).or_else(|| {
                code_only
                    .lines()
                    .find(|l| pat.regex.is_match(l))
                    .map(|l| l.trim().to_string())
            });
            signals.push(signal);
        }
    }

    if !signals.iter().any(|s| s.id == "LS-P-FORK-BOMB")
        && let Some(matched) = crate::shared::shell_parse::detect_named_fork_bomb(&code_only)
            .or_else(|| crate::shared::shell_parse::detect_named_fork_bomb(&code_only_plain))
    {
        signals.push(
            crate::shared::scoring::Signal::new("LS-P-FORK-BOMB", SignalCategory::Pkgbuild, 95)
                .with_description(format!(
                    "Fork bomb / process-exhaustion denial-of-service payload (in local source file {})",
                    source.name
                ))
                .with_line(matched)
                .as_gate(),
        );
    }
    if !signals.iter().any(|s| s.id == "LS-P-DISK-FILL")
        && let Some(matched) =
            crate::shared::shell_parse::detect_unbounded_disk_fill(&code_only).or_else(|| {
                crate::shared::shell_parse::detect_unbounded_disk_fill(&code_only_plain)
            })
    {
        signals.push(
            crate::shared::scoring::Signal::new("LS-P-DISK-FILL", SignalCategory::Pkgbuild, 90)
                .with_description(format!(
                    "Unbounded disk-fill bomb (in local source file {})",
                    source.name
                ))
                .with_line(matched)
                .as_gate(),
        );
    }

    // Composition engines treat the file as its own script. The content goes in
    // *both* slots because a local source may be sourced directly (top-level
    // statements, no function) or define `.install`-style hooks; the region
    // scanner's whole-file fallback covers the first case.
    let inner = crate::shared::models::PackageContext {
        name: format!("local:{}", source.name),
        install_script_content: Some(content.clone()),
        pkgbuild_content: Some(content.clone()),
        ..Default::default()
    };
    let composed: [Box<dyn crate::features::Feature>; 2] = [
        Box::new(crate::features::eval_analysis::EvalAnalysis),
        Box::new(crate::features::pipe_chain_analysis::PipeChainAnalysis),
    ];
    for feature in composed.iter() {
        for mut sig in feature.analyze(&inner) {
            if sig.id.starts_with("IS-") {
                sig.id = format!("LS-{}", sig.id.trim_start_matches("IS-"));
            } else {
                sig.id = format!("LS-{}", sig.id);
            }
            sig.description = format!("{} (in local source file {})", sig.description, source.name);
            signals.push(sig);
        }
    }

    signals
}

/// Run all registered features against the context and compute a score.
pub fn run_analysis(ctx: &PackageContext) -> ScanResult {
    let config = crate::shared::config::load_config();
    run_analysis_with_config(ctx, &config)
}

/// Run analysis with a pre-loaded config (avoids reloading per package in bulk scans).
pub fn run_analysis_with_config(
    ctx: &PackageContext,
    config: &crate::shared::config::Config,
) -> ScanResult {
    let all_features = features::all_features();

    let mut all_signals = Vec::new();
    for feature in &all_features {
        let signals = feature.analyze(ctx);
        all_signals.extend(signals);
    }

    for source in &ctx.local_sources {
        all_signals.extend(analyze_local_source(source));
    }

    // A declaration in the PKGBUILD can turn a lifecycle capability into a
    // fact (npm listed in makedepends). Runs before scoring and can only
    // lower roles, never raise them.
    crate::shared::contextual_facts::apply(ctx, &mut all_signals);

    if !config.ignored.signals.is_empty() || !config.ignored.categories.is_empty() {
        all_signals
            .retain(|s| !crate::shared::config::is_signal_ignored(config, &s.id, &s.category));
    }

    // Missing inputs make the scan inconclusive. Enforcement lives here, at
    // the single place every caller goes through, so no path can emit a
    // verdict from an incompletely analysed package.
    let mut result = if !ctx.incomplete.is_empty() {
        scoring::compute_score_with_status(
            &ctx.name,
            &all_signals,
            scoring::ScanStatus::Incomplete,
            Some(ctx.incomplete.join("; ")),
        )
    } else {
        scoring::compute_score(&ctx.name, &all_signals)
    };
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for content in [&ctx.pkgbuild_content, &ctx.install_script_content] {
        match content {
            Some(text) => { digest.update([1]); digest.update((text.len() as u64).to_be_bytes()); digest.update(text.as_bytes()); }
            None => digest.update([0]),
        }
    }
    result.provenance.insert("scanned_recipe_sha256".into(), serde_json::json!(format!("{:x}", digest.finalize())));
    let installed = std::process::Command::new("pacman").args(["-Q", &ctx.name]).output().ok()
        .filter(|o| o.status.success()).and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split_whitespace().nth(1).map(str::to_owned));
    result.provenance.insert("installed_version".into(), serde_json::json!(installed));
    let mut commit = None;
    let mut version = None;
    if let Some(path) = &ctx.source_path {
        commit = std::process::Command::new("git").args(["rev-parse", "HEAD"]).current_dir(path).output().ok()
            .filter(|o| o.status.success()).and_then(|o| String::from_utf8(o.stdout).ok()).map(|s| s.trim().to_owned());
        if let Ok(info) = std::fs::read_to_string(path.join(".SRCINFO")) {
            let field = |key: &str| info.lines().filter_map(|l| l.trim().split_once(" = ")).find(|(k,_)| *k == key).map(|(_,v)| v.to_owned());
            if let (Some(v), Some(r)) = (field("pkgver"), field("pkgrel")) {
                version = Some(format!("{}{}-{}", field("epoch").filter(|e| e != "0").map(|e| format!("{e}:")).unwrap_or_default(), v, r));
            }
        }
    }
    result.provenance.insert("scanned_version".into(), serde_json::json!(version));
    result.provenance.insert("scanned_commit".into(), serde_json::json!(commit));
    result
}
