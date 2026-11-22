use crate::shared::local_scan::LocalSource;
use serde::Deserialize;

/// Metadata for an external NPM/Bun/Yarn/Pnpm package referenced by a PKGBUILD
/// or `.install` script.
#[derive(Debug, Clone, Default)]
pub struct NpmPackageInfo {
    pub package_name: String,
    pub scripts: NpmScripts,
    /// Age of the npm package in days (from `time.created`).
    pub maintainer_account_age: u32,
    /// Number of maintainers listed on the npm package.
    pub maintainer_package_count: u32,
    pub github_repo_exists: bool,
    pub github_stars: u32,
    /// Days since the linked GitHub repo's last push.
    pub github_commit_freshness: u32,
    pub github_forks: u32,
    pub github_closed_issues: u32,
    pub github_readme_bytes: u32,
    /// True if the linked GitHub repo's root `package.json` contradicts the npm
    /// package name (or is missing on a repo whose own name does not match).
    pub repo_spoofed: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct NpmScripts {
    #[serde(default)]
    pub preinstall: String,
    #[serde(default)]
    pub install: String,
    #[serde(default)]
    pub postinstall: String,
}

/// A single AUR comment, optionally carrying its parsed UTC Unix timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentEntry {
    /// Unix timestamp parsed from AUR comment header (e.g. "2025-08-04 15:08 (UTC)").
    /// `None` when parsed from a headerless HTML fragment or constructed without a date.
    pub timestamp: Option<i64>,
    /// Comment text with HTML tags stripped and whitespace collapsed.
    pub text: String,
}

impl CommentEntry {
    #[allow(dead_code)]
    pub fn new(timestamp: Option<i64>, text: impl Into<String>) -> Self {
        Self {
            timestamp,
            text: text.into(),
        }
    }
}

impl From<String> for CommentEntry {
    fn from(text: String) -> Self {
        Self {
            timestamp: None,
            text,
        }
    }
}

impl From<&str> for CommentEntry {
    fn from(text: &str) -> Self {
        Self {
            timestamp: None,
            text: text.to_string(),
        }
    }
}

/// A companion file inside the AUR git repository (outside PKGBUILD / .SRCINFO).
#[derive(Debug, Clone)]
pub struct RepoFile {
    /// Path relative to the package directory (e.g. `helper.sh`, `fix.patch`, `validator`).
    pub rel_path: String,
    /// True if the file begins with Linux ELF magic bytes (`\x7fELF`).
    pub is_elf_binary: bool,
    /// UTF-8 text content for scripts, patches, desktop/service/hook files (bounded in size).
    pub text_content: Option<String>,
}

/// All data a feature needs to run its analysis.
#[derive(Debug, Default)]
pub struct PackageContext {
    pub name: String,
    pub metadata: Option<AurPackage>,
    pub pkgbuild_content: Option<String>,
    pub install_script_content: Option<String>,
    pub prior_pkgbuild_content: Option<String>,
    /// Contents of `.SRCINFO` if present in the AUR repo or local directory.
    pub srcinfo_content: Option<String>,
    /// Companion files committed alongside PKGBUILD (ELF binaries, patches, helper scripts).
    pub repo_files: Vec<RepoFile>,
    pub git_log: Vec<GitCommit>,
    pub maintainer_packages: Vec<AurPackage>,
    pub github_stars: Option<u32>,
    pub github_not_found: bool,
    pub aur_comments: Vec<CommentEntry>,
    /// Committed `source=()` files, read from disk when scanning a directory or repo.
    pub local_sources: Vec<LocalSource>,
    /// Deep inspection metadata for the highest-risk external npm/bun package referenced.
    pub npm_info: Option<NpmPackageInfo>,
    /// Directory the PKGBUILD was read from, for provenance in reports.
    pub source_path: Option<std::path::PathBuf>,
    /// Why the inputs are incomplete, if they are. When non-empty the scan
    /// reports `Unknown` rather than a verdict: an unreadable PKGBUILD or a
    /// missing install script means nothing was verified.
    pub incomplete: Vec<String>,
}

/// Package metadata from AUR RPC API v5.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AurPackage {
    pub name: String,
    pub package_base: Option<String>,
    #[serde(rename = "URL")]
    pub url: Option<String>,
    pub num_votes: u32,
    pub popularity: f64,
    pub out_of_date: Option<u64>,
    pub maintainer: Option<String>,
    pub submitter: Option<String>,
    pub first_submitted: u64,
    #[allow(dead_code)]
    pub last_modified: u64,
    pub license: Option<Vec<String>>,
}

/// Lightweight entry from the AUR metadata dump (packages-meta-v1.json.gz).
#[derive(Debug, Deserialize)]
pub struct MetaDumpPackage {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "LastModified")]
    pub last_modified: u64,
    #[serde(rename = "PackageBase")]
    pub package_base: String,
}

/// A single git commit from the AUR package repo.
#[derive(Debug, Clone, Default)]
pub struct GitCommit {
    pub author: String,
    /// Author email (`%ae`), used preferentially for identity comparison.
    pub author_email: String,
    /// GPG signature status from `%G?` (`"G"` = verified good signature, `"N"` = unsigned).
    pub signature: String,
    pub timestamp: u64,
    pub diff: Option<String>,
}

impl GitCommit {
    /// Whether this commit carries a cryptographically verified GPG signature.
    pub fn is_signed_verified(&self) -> bool {
        self.signature == "G"
    }
}
