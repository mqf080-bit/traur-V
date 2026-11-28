use crate::shared::models::{GitCommit, RepoFile};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

static FETCH_GATE: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);

fn pace_fetch() {
    let mut last = FETCH_GATE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(previous) = *last {
        std::thread::sleep(Duration::from_secs(1).saturating_sub(previous.elapsed()));
    }
    *last = Some(Instant::now());
}

const AUR_GIT_BASE: &str = "https://aur.archlinux.org";
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of companion repo files to inspect (bounds I/O on huge repos).
const MAX_REPO_FILES: usize = 100;
/// Maximum size of a companion text file to load into memory (128 KiB).
const MAX_TEXT_FILE_BYTES: u64 = 128 * 1024;
/// Maximum directory recursion depth when walking companion repo files.
const MAX_WALK_DEPTH: usize = 4;

/// File extensions in AUR repos that can carry executable code, build hooks, or patches.
const INSPECTABLE_TEXT_EXTS: &[&str] = &[
    "sh", "bash", "zsh", "py", "pl", "rb", "js", "mjs", "cjs", "ts", "patch", "diff", "service",
    "timer", "socket", "hook", "desktop",
];

/// Clone or update the AUR git repo for a package. Returns the local path.
pub fn ensure_repo(package_base: &str, cache_dir: &str) -> Result<PathBuf, String> {
    if package_base.is_empty()
        || !package_base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '@'))
        || package_base.contains("..")
    {
        return Err(format!("invalid package name: {package_base}"));
    }

    pace_fetch();
    let repo_path = PathBuf::from(cache_dir).join(package_base);

    if repo_path.join(".git").exists() {
        // Pull latest — if it fails, use the cached version rather than erroring out
        let _ = run_with_timeout(
            Command::new("git")
                .args(["pull", "--ff-only"])
                .current_dir(&repo_path),
        );
    } else {
        // Shallow clone
        let url = format!("{AUR_GIT_BASE}/{package_base}.git");
        let output = run_with_timeout(
            Command::new("git")
                .args(["clone", "--depth=50", &url, repo_path.to_str().unwrap()]),
        )?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("git clone failed: {stderr}"));
        }
    }

    Ok(repo_path)
}

/// Run a command with a timeout. Kills the process if it exceeds GIT_TIMEOUT.
fn run_with_timeout(cmd: &mut Command) -> Result<Output, String> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn git: {e}"))?;

    let start = Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|e| format!("git failed: {e}"));
            }
            Ok(None) => {
                if start.elapsed() > GIT_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "git operation timed out after {}s",
                        GIT_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(format!("failed to wait for git: {e}")),
        }
    }
}

/// Read PKGBUILD content from a cloned repo.
pub fn read_pkgbuild(repo_path: &Path) -> Result<String, String> {
    std::fs::read_to_string(repo_path.join("PKGBUILD"))
        .map_err(|e| format!("Failed to read PKGBUILD: {e}"))
}

/// Read `.SRCINFO` from a package directory if present.
pub fn read_srcinfo(repo_path: &Path) -> Option<String> {
    std::fs::read_to_string(repo_path.join(".SRCINFO")).ok()
}

/// Read `.install` script(s) if present in a cloned repo.
#[allow(dead_code)]
pub fn read_install_script(repo_path: &Path, pkgbuild_content: &str) -> Option<String> {
    read_install_scripts_with_paths(repo_path, pkgbuild_content).0
}

/// Read `.install` script(s) from a package directory, returning both the
/// concatenated content and the set of relative filenames loaded (so companion
/// repo-file inspection does not double-scan them).
///
/// Handles `install=foo.install`, `install = foo.install`, variable expansion
/// (`$pkgname`, `${pkgname}`, `$pkgbase`, `${pkgbase}`, `$_pkgname`, `${_pkgname}`),
/// split packages with multiple `install=` lines, and fallback to root `*.install`
/// / `install` files, while confining reads inside `repo_path`.
pub fn read_install_scripts_with_paths(
    repo_path: &Path,
    pkgbuild_content: &str,
) -> (Option<String>, HashSet<String>) {
    let mut loaded_names: HashSet<String> = HashSet::new();
    let mut contents: Vec<String> = Vec::new();

    let Ok(canonical_root) = repo_path.canonicalize() else {
        return (None, loaded_names);
    };

    let pkgname = extract_simple_var(pkgbuild_content, "pkgname");
    let pkgbase = extract_simple_var(pkgbuild_content, "pkgbase").or_else(|| pkgname.clone());
    let _pkgname = extract_simple_var(pkgbuild_content, "_pkgname");

    for line in pkgbuild_content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("install") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        let raw = strip_inline_comment(after_eq).trim().trim_end_matches(';');
        let unquoted = raw.trim_matches(|c| c == '\'' || c == '"').trim();
        if unquoted.is_empty() {
            continue;
        }

        let mut resolved = unquoted.to_string();
        if let Some(ref pn) = pkgname {
            resolved = resolved
                .replace("${pkgname}", pn)
                .replace("$pkgname", pn);
        }
        if let Some(ref pb) = pkgbase {
            resolved = resolved
                .replace("${pkgbase}", pb)
                .replace("$pkgbase", pb);
        }
        if let Some(ref upn) = _pkgname {
            resolved = resolved
                .replace("${_pkgname}", upn)
                .replace("$_pkgname", upn);
        }
        if resolved.contains("..") || Path::new(&resolved).is_absolute() {
            continue;
        }

        if let Some(text) = read_confined_text(&canonical_root, &resolved)
            && loaded_names.insert(resolved)
        {
            contents.push(text);
        }
    }

    // Fallback: any root `*.install` or `install` file (catches dynamic paths & split packages).
    if let Ok(entries) = std::fs::read_dir(&canonical_root) {
        let mut extra_files: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                if !ft.is_file() {
                    return None;
                }
                let name = e.file_name().into_string().ok()?;
                if name.ends_with(".install") || name == "install" {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();
        extra_files.sort();
        for name in extra_files {
            if !loaded_names.contains(&name)
                && let Some(text) = read_confined_text(&canonical_root, &name)
            {
                loaded_names.insert(name);
                contents.push(text);
            }
        }
    }

    if contents.is_empty() {
        (None, loaded_names)
    } else {
        (Some(contents.join("\n")), loaded_names)
    }
}

/// Walk companion files in a package directory (excluding `.git/`, `PKGBUILD`,
/// `.SRCINFO`, `CASE`, `NOTICE`, and filenames in `skip_names`).
///
/// Always checks Linux ELF magic (`\x7fELF`) on every regular file (catching
/// committed binaries like the July 2026 `openconnect-sso` `validator` payload)
/// and loads bounded UTF-8 text for inspectable scripts, patches, and shebang files.
///
/// When `repo_path` is a Git repository (e.g., an AUR helper cache like
/// `~/.cache/yay/<pkg>` or a `traur` clone), only Git-tracked files are
/// inspected so untracked `makepkg` build artifacts (`src/`, `pkg/`, downloaded
/// upstream binaries/AppImages/tarballs, bare `-git` clones, `*.pkg.tar.*`)
/// never cause false positives during a second `makepkg -e` pass after
/// `makepkg -o` extraction — while a malicious ELF committed anywhere in the
/// repo (even under `src/`) is still caught.
pub fn collect_repo_files(repo_path: &Path, skip_names: &HashSet<String>) -> Vec<RepoFile> {
    let Ok(canonical_root) = repo_path.canonicalize() else {
        return Vec::new();
    };
    let mut files = Vec::new();

    if canonical_root.join(".git").exists()
        && let Some(tracked) = git_tracked_files(&canonical_root)
        && !tracked.is_empty()
    {
        for rel in tracked.into_iter().take(4096) {
            if files.len() >= MAX_REPO_FILES {
                break;
            }
            let path = canonical_root.join(rel);
            inspect_repo_file(&canonical_root, &path, skip_names, &mut files);
        }
        return files;
    }

    walk_repo_dir(
        &canonical_root,
        &canonical_root,
        0,
        skip_names,
        &mut files,
    );
    files
}

/// List tracked file paths in a Git repository using `git ls-files -z`.
/// Disables `core.fsmonitor` and hooks so scanning an untrusted directory
/// cannot execute repository-configured commands, and allows cross-owner repos
/// (e.g., `traur-hook` running as root over a user-owned cache).
fn git_tracked_files(canonical_root: &Path) -> Option<Vec<PathBuf>> {
    let output = run_with_timeout(
        Command::new("git")
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "safe.directory=*",
                "ls-files",
                "-z",
            ])
            .current_dir(canonical_root),
    )
    .ok()?;

    if !output.status.success() {
        return None;
    }

    let mut paths: Vec<PathBuf> = output
        .stdout
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .map(bytes_to_pathbuf)
        .collect();
    paths.sort();
    Some(paths)
}

#[cfg(unix)]
fn bytes_to_pathbuf(bytes: &[u8]) -> PathBuf {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_pathbuf(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

fn is_built_pkg_archive(file_name: &str) -> bool {
    file_name.contains(".pkg.tar") || file_name.contains(".src.tar")
}

fn inspect_repo_file(
    root: &Path,
    path: &Path,
    skip_names: &HashSet<String>,
    out: &mut Vec<RepoFile>,
) {
    let Ok(sym_meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return;
    }
    let Ok(canonical_file) = path.canonicalize() else {
        return;
    };
    if !canonical_file.starts_with(root) {
        return;
    }

    let Ok(rel) = canonical_file.strip_prefix(root) else {
        return;
    };
    let rel_path = rel.to_string_lossy().replace('\\', "/");
    if matches!(
        rel_path.as_str(),
        "PKGBUILD" | ".SRCINFO" | "CASE" | "NOTICE"
    ) || skip_names.contains(&rel_path)
    {
        return;
    }
    if let Some(name) = canonical_file.file_name().and_then(|n| n.to_str())
        && is_built_pkg_archive(name)
    {
        return;
    }

    // Read first 4 bytes for ELF magic (`\x7fELF`) or shebang (`#!`).
    let mut head = [0u8; 4];
    let head_len = std::fs::File::open(&canonical_file)
        .and_then(|mut f| f.read(&mut head))
        .unwrap_or(0);

    if head_len >= 4 && &head[..4] == b"\x7fELF" {
        out.push(RepoFile {
            rel_path,
            is_elf_binary: true,
            text_content: None,
        });
        return;
    }

    let ext = canonical_file
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let has_shebang = head_len >= 2 && &head[..2] == b"#!";

    if (INSPECTABLE_TEXT_EXTS.contains(&ext.as_str()) || has_shebang)
        && sym_meta.len() <= MAX_TEXT_FILE_BYTES
        && let Ok(text) = std::fs::read_to_string(&canonical_file)
    {
        out.push(RepoFile {
            rel_path,
            is_elf_binary: false,
            text_content: Some(text),
        });
    }
}

fn walk_repo_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    skip_names: &HashSet<String>,
    out: &mut Vec<RepoFile>,
) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_REPO_FILES {
        return;
    }

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if out.len() >= MAX_REPO_FILES {
            break;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if file_name == ".git" {
            continue;
        }
        // In non-git package directories, top-level `src/` and `pkg/` are
        // makepkg's extracted source and packaging trees, never AUR companion files.
        if depth == 0 && matches!(file_name, "src" | "pkg") {
            continue;
        }
        let Ok(sym_meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if sym_meta.file_type().is_symlink() {
            // Never follow symlinks escaping the package directory.
            continue;
        }
        if sym_meta.is_dir() {
            walk_repo_dir(root, &path, depth + 1, skip_names, out);
            continue;
        }
        if !sym_meta.is_file() {
            continue;
        }

        inspect_repo_file(root, &path, skip_names, out);
    }
}

fn read_confined_text(canonical_root: &Path, rel_name: &str) -> Option<String> {
    let resolved = canonical_root.join(rel_name).canonicalize().ok()?;
    if !resolved.starts_with(canonical_root) {
        return None;
    }
    let meta = std::fs::metadata(&resolved).ok()?;
    if !meta.is_file() || meta.len() > MAX_TEXT_FILE_BYTES {
        return None;
    }
    std::fs::read_to_string(&resolved).ok()
}

fn extract_simple_var(pkgbuild: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for line in pkgbuild.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix(&prefix) {
            let val = strip_inline_comment(val).trim();
            // Handle array form `pkgname=('foo' 'bar')` -> first element
            let first = val.trim_start_matches('(').split_whitespace().next()?;
            let cleaned = first.trim_matches(|c| c == '\'' || c == '"' || c == ')');
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn strip_inline_comment(s: &str) -> &str {
    let mut quote: Option<char> = None;
    for (idx, c) in s.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\'' | '"' => quote = Some(c),
                '#' => return &s[..idx],
                _ => {}
            },
        }
    }
    s
}

/// Parse git log into structured commits (including author email `%ae` and GPG
/// signature verification status `%G?`).
pub fn read_git_log(repo_path: &Path, max_commits: usize) -> Vec<GitCommit> {
    let output = Command::new("git")
        .args([
            "log",
            &format!("-{max_commits}"),
            "--format=%H%n%an%n%ae%n%G?%n%at%n%s%n---END---",
        ])
        .current_dir(repo_path)
        .output();

    let Ok(output) = output else {
        return Vec::new();
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut commits = Vec::new();

    let mut lines = stdout.lines().peekable();
    while lines.peek().is_some() {
        // hash
        match lines.next() {
            Some(h) if !h.is_empty() => {}
            _ => break,
        };
        let author = lines.next().unwrap_or("").to_string();
        let author_email = lines.next().unwrap_or("").to_string();
        let signature = lines.next().unwrap_or("N").to_string();
        let timestamp: u64 = lines.next().unwrap_or("0").parse().unwrap_or(0);
        // subject
        let _ = lines.next();

        while let Some(line) = lines.peek() {
            if *line == "---END---" {
                lines.next();
                break;
            }
            lines.next();
        }

        commits.push(GitCommit {
            author,
            author_email,
            signature,
            timestamp,
            diff: None,
        });
    }

    commits
}

/// Read the PKGBUILD content at a specific git revision (e.g., "HEAD~1").
pub fn read_pkgbuild_at_revision(repo_path: &Path, revision: &str) -> Option<String> {
    let output = Command::new("git")
        .args(["show", &format!("{revision}:PKGBUILD")])
        .current_dir(repo_path)
        .output()
        .ok()?;

    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        None
    }
}

/// Get the diff of the most recent commit.
pub fn get_latest_diff(repo_path: &Path) -> Option<String> {
    let output = Command::new("git")
        .args(["diff", "HEAD~1..HEAD"])
        .current_dir(repo_path)
        .output()
        .ok()?;

    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal() {
        assert!(ensure_repo("../../etc/shadow", "/tmp").is_err());
    }

    #[test]
    fn rejects_slash() {
        assert!(ensure_repo("foo/bar", "/tmp").is_err());
    }

    #[test]
    fn rejects_empty() {
        assert!(ensure_repo("", "/tmp").is_err());
    }

    #[test]
    fn accepts_valid_package_name() {
        if let Err(e) = ensure_repo("yay", "/tmp/traur-test-nonexistent") {
            assert!(!e.contains("invalid package name"), "valid name rejected: {e}");
        }
    }

    #[test]
    fn accepts_complex_valid_name() {
        if let Err(e) = ensure_repo("lib32-mesa+utils", "/tmp/traur-test-nonexistent") {
            assert!(!e.contains("invalid package name"), "valid name rejected: {e}");
        }
    }

    #[test]
    fn collects_elf_and_companion_scripts_safely() {
        let dir = std::env::temp_dir().join(format!("traur-aurgit-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("PKGBUILD"), "pkgname=test\n").unwrap();
        std::fs::write(dir.join("validator"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(dir.join("helper.sh"), "#!/bin/sh\necho hi\n").unwrap();
        std::fs::write(dir.join("README.md"), "# docs\n").unwrap();

        let files = collect_repo_files(&dir, &HashSet::new());
        let _ = std::fs::remove_dir_all(&dir);

        assert!(files.iter().any(|f| f.rel_path == "validator" && f.is_elf_binary));
        assert!(files.iter().any(|f| f.rel_path == "helper.sh" && f.text_content.is_some()));
        assert!(!files.iter().any(|f| f.rel_path == "README.md"));
    }

    #[test]
    fn non_git_dir_skips_top_level_src_and_pkg_dirs() {
        let dir = std::env::temp_dir().join(format!("traur-aurgit-srcpkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src/app")).unwrap();
        std::fs::create_dir_all(dir.join("pkg/app/usr/bin")).unwrap();
        std::fs::write(dir.join("PKGBUILD"), "pkgname=test\n").unwrap();
        // Extracted upstream binaries in src/ and pkg/ must NOT trigger P-REPO-ELF-BINARY
        std::fs::write(dir.join("src/app/upstream-bin"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(dir.join("pkg/app/usr/bin/app"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        // Committed root ELF binary MUST still be caught
        std::fs::write(dir.join("validator"), b"\x7fELF\x02\x01\x01\x00").unwrap();

        let files = collect_repo_files(&dir, &HashSet::new());
        let _ = std::fs::remove_dir_all(&dir);

        assert!(files.iter().any(|f| f.rel_path == "validator" && f.is_elf_binary));
        assert!(!files.iter().any(|f| f.rel_path.starts_with("src/")));
        assert!(!files.iter().any(|f| f.rel_path.starts_with("pkg/")));
    }

    #[test]
    fn git_repo_ignores_untracked_makepkg_artifacts_but_catches_committed_elfs() {
        let dir = std::env::temp_dir().join(format!("traur-aurgit-tracked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("PKGBUILD"), "pkgname=app-bin\npkgver=1.0\npkgrel=1\n").unwrap();

        assert!(Command::new("git").args(["init", "-q"]).current_dir(&dir).status().unwrap().success());
        assert!(Command::new("git").args(["add", "PKGBUILD"]).current_dir(&dir).status().unwrap().success());

        // Simulate makepkg --verifysource & makepkg -o leaving untracked downloads and src/ + pkg/
        std::fs::create_dir_all(dir.join("src/app")).unwrap();
        std::fs::create_dir_all(dir.join("pkg/app")).unwrap();
        std::fs::write(dir.join("src/app/chrome-sandbox"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(dir.join("pkg/app/app"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::write(dir.join("App-1.0.AppImage"), b"\x7fELF\x02\x01\x01\x00").unwrap();

        let clean_files = collect_repo_files(&dir, &HashSet::new());
        assert!(
            clean_files.is_empty(),
            "untracked src/, pkg/, and downloaded AppImage must be ignored: {clean_files:?}"
        );

        // Now simulate a malicious maintainer who actually committed an ELF even under src/
        std::fs::write(dir.join("src/validator"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        assert!(Command::new("git").args(["add", "src/validator"]).current_dir(&dir).status().unwrap().success());

        let poisoned_files = collect_repo_files(&dir, &HashSet::new());
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            poisoned_files
                .iter()
                .any(|f| f.rel_path == "src/validator" && f.is_elf_binary),
            "git-tracked ELF binary must still be caught even under src/: {poisoned_files:?}"
        );
    }
}
