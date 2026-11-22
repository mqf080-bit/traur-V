# traur-V

**Hardened fork of [Sohimaster/traur](https://github.com/Sohimaster/traur)** (rebased on `v0.6.3`). Pre-install trust scoring for AUR packages, written in Rust. Analyzes PKGBUILDs, `.install` scripts, companion repo files, source URLs, npm/bun dependencies, AUR metadata, comments, and git history before you build or install.

## What `traur-V` adds on top of upstream `traur`

- **Companion repo & patch inspection (`RepoFilesAnalysis`)**: catches committed Linux ELF binaries (`P-REPO-ELF-BINARY`, July 2026 `openconnect-sso` `validator` vector), malicious `.patch`/`.diff` build/source backdoors (shell, Rust `Command::new`, C `system`/`popen`, raw-IP socket + credential reads), unreferenced companion scripts/desktop files, and `.SRCINFO` vs `PKGBUILD` `install=` hiding (`P-SRCINFO-MISMATCH`).
- **Deep NPM / Bun / Yarn / Pnpm registry audit (`NpmAnalysis`)**: inspects up to 5 named external packages across `PKGBUILD` and `.install` against `registry.npmjs.org` (`versions[latest].scripts`) and GitHub (stars/forks/closed issues/README + root `package.json` repo spoofing check, rate-limit safe), and keeps unverified named external packages scored in offline `--dir` mode even when `npm` is in `makedepends`.
- **Hardened pre-build wrapper & ALPM hook**: `hook/makepkg-wrapper.sh` resolves `pkgbase` **purely statically** (never `source`s `PKGBUILD` before scanning!), also scans `-o`/`--nobuild` (`prepare()`), and `traur-hook` hard-blocks locally confirmed `MALICIOUS` clones even if offline approval is requested.
- **Anti-obfuscation & evasion hardening**: combined variable-concatenation + quote-splitting resolution, Trojan Source Unicode Bidi / bare `\r` spoofing (`SA-TROJAN-UNICODE`), brace/glob/top-level execution (`SA-BRACE-EXEC`, `SA-GLOB-EXEC`, `SA-TOPLEVEL-EXEC`), `DLAGENTS`/`INTEGRITY_CHECK` hijack (`P-MAKEPKG-HIJACK`), `memfd_create`, `/etc/ld.so.preload`, `sudo` in builds, and `exec(b64decode(urlopen(...)))` Python RCE.
- **Stateful Bash array parsing & offline `-bin` source verification**: handles `source_x86_64=()`, `+=`, `{,.sig}`, quoted `)` filenames, `${pkgver}` path variables, `raw.githubusercontent.com` / `<org>.github.io`, and verifies `-bin` download domains/GitHub orgs in offline `--dir` mode too.
- **Account takeover & social-engineering signals**: time-aware AUR comment security evaluation (age decay + mitigation phrases), GPG signature regression (`T-SIGNATURE-REGRESSION`), email-first git identity comparison, mass orphan adoption (`B-MAINTAINER-MASS-ADOPT`), newly added `.install` (`T-DIFF-INSTALL-ADDED`), and removed `validpgpkeys` (`T-DIFF-PGP-REMOVED`).
- **Offline mainstream red-team regression suite** (`tests/mainstream_redteam.rs`, `tests/wrapper_tests.rs`): tests both unmodified mainstream AUR packages (0 false positives across 46 benign packages) and 17 realistic supply-chain attack mutations.

## Installation (Arch Linux)

Builds and installs the `traur-v` package (provides and cleanly replaces `traur` / `traur-bin`; CLI commands remain `traur` and `traur-hook`):

```bash
git clone https://github.com/mqf080-bit/traur-V.git
cd traur-V/pkg
makepkg -si
```

Enable pre-build interception (scans **before** `makepkg` executes `prepare()`/`build()` inside `yay`/`paru`/`pikaur`/`trizen` caches):

```bash
sudo install -Dm755 /usr/share/traur/makepkg-wrapper.sh /usr/local/bin/makepkg
```

Optional daily background scan of installed AUR packages:

```bash
sudo systemctl enable --now traur-scan.timer
```

## Usage

```bash
traur scan                  # scan all installed AUR packages
traur scan <package>        # scan a package from AUR
traur scan --dir <path>     # offline full-directory scan (PKGBUILD + .install + repo files)
traur scan --flagged-only   # show only SKETCHY and worse
traur allow <package>       # whitelist a package
traur clean [package]       # remove cached git clones
traur signals               # list all signal definitions
```

## How it works

20 independent features emit scored signals per package. Each signal carries an evidence **role** (`Fact`, `Capability`, `Composition`, `Provenance`, `OverrideGate`):

- **Fact** — normal AUR packaging conventions (shipping a systemd unit, pacman hook, `chrome-sandbox` `4755`, bare `npm ci` when `npm` is in `makedepends`). Reported with `--`, zero risk points.
- **Capability** — code capabilities or high-confidence anomalies (unverified external packages, cross-org `-bin` source mismatch, GPG signature loss).
- **Composition / OverrideGate** — confirmed malicious chains (download/decode-to-shell, credential exfiltration, committed ELF binaries, malicious `.patch` injections, spoofed npm repos, Trojan Unicode) that force `MALICIOUS`.

When inputs are missing (e.g. AUR unreachable), `traur` reports `UNSAFE-TO-CONCLUDE` (`"tier": "Unknown"`) rather than silently treating the package as `TRUSTED`.

## Testing

```bash
cargo test --locked
```

Runs 100% offline:
- `tests/corpus_cases.rs`: 46 real benign AUR packages (false-positive budget: `0` at `SKETCHY+`) + 7 incident samples.
- `tests/mainstream_redteam.rs`: unmodified mainstream packages (`<= OK`) + 17 poisoned mainstream mutations.
- `tests/wrapper_tests.rs`: verifies `makepkg-wrapper.sh` never `source`s `PKGBUILD` before scanning.
- `tests/bypass_regressions.rs`, `tests/feature_tests.rs`, `tests/quote_split_bypass.rs`, `tests/output_tests.rs`, `tests/release_regressions.rs`.

## Upstream & License

Forked from [Sohimaster/traur](https://github.com/Sohimaster/traur). Licensed under the [MIT License](LICENSE).
