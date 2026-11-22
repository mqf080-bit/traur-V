use crate::shared::models::CommentEntry;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

static HEADER_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<h4\b([^>]*)>([\s\S]*?)</h4>"#).unwrap()
});

static CONTENT_DIV_OPEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<div\b([^>]*)>"#).unwrap()
});

static ATTR_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bid\s*=\s*["']([^"']+)["']"#).unwrap()
});

static ATTR_CLASS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bclass\s*=\s*["']([^"']+)["']"#).unwrap()
});

static DATE_LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<a\b[^>]*\bclass\s*=\s*["'][^"']*\bdate\b[^"']*["'][^>]*>([\s\S]*?)</a>"#)
        .unwrap()
});

static HTML_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").unwrap());

/// Fetch recent comments from an AUR package page.
/// Returns comment entries (with parsed timestamps when available). Empty vec on error.
pub fn fetch_recent_comments(pkgbase: &str) -> Vec<CommentEntry> {
    let url = format!("https://aur.archlinux.org/packages/{pkgbase}");

    let resp = match reqwest::blocking::Client::new()
        .get(&url)
        .header("User-Agent", "traur")
        .timeout(std::time::Duration::from_secs(10))
        .send()
    {
        Ok(r) if r.status().is_success() => r,
        _ => return Vec::new(),
    };

    let html = match resp.text() {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };

    extract_comments(&html)
}

/// Extract comment entries (optional timestamp + cleaned text) from AUR HTML.
///
/// Handles arbitrary attribute ordering (`id` before/after `class`), deeply
/// nested `<div>` elements inside comment bodies (balanced `<div>` scanning),
/// and pairs `<h4 id="comment-<id>" class="comment-header">` timestamps with
/// `<div id="comment-<id>-content" class="article-content">` bodies.
pub fn extract_comments(html: &str) -> Vec<CommentEntry> {
    // 1. Collect timestamps by comment ID from header rows.
    let mut dates: BTreeMap<u64, i64> = BTreeMap::new();
    for caps in HEADER_TAG_RE.captures_iter(html) {
        let attrs = &caps[1];
        let inner = &caps[2];
        if !has_class(attrs, "comment-header") {
            continue;
        }
        let Some(id) = extract_attr_id(attrs)
            .and_then(|s| s.strip_prefix("comment-"))
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let Some(date_caps) = DATE_LINK_RE.captures(inner) else {
            continue;
        };
        let date_str = HTML_TAG_RE.replace_all(&date_caps[1], " ");
        if let Some(ts) = parse_comment_date(date_str.trim()) {
            dates.insert(id, ts);
        }
    }

    // 2. Scan for `<div ... class="article-content" ...>` with balanced div nesting.
    let mut entries: Vec<CommentEntry> = Vec::new();
    let mut search_from = 0usize;

    while search_from < html.len() {
        let Some(m) = CONTENT_DIV_OPEN_RE.find_at(html, search_from) else {
            break;
        };
        let open_tag = m.as_str();
        let inner_start = m.end();

        // Extract attributes from inside `<div ...>`
        let attrs = &open_tag[4..open_tag.len().saturating_sub(1)];
        if !has_class(attrs, "article-content") {
            search_from = inner_start;
            continue;
        }

        let (body_end, next_pos) = find_matching_div_close(html, inner_start);
        search_from = next_pos;

        let raw_body = &html[inner_start..body_end];
        let text = HTML_TAG_RE.replace_all(raw_body, " ");
        let text = html_entities_decode(&text);
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if text.is_empty() {
            continue;
        }

        let comment_id = extract_attr_id(attrs).and_then(comment_id_from_content_attr);
        let timestamp = comment_id.and_then(|id| dates.get(&id).copied());

        // If the page had comment headers with dates, skip orphan content divs that
        // have a mismatched numeric ID; otherwise preserve headerless snippets too.
        if !dates.is_empty() && comment_id.is_some() && timestamp.is_none() {
            continue;
        }

        entries.push(CommentEntry { timestamp, text });
    }

    // Sort newest-first when timestamps are present, preserving original order otherwise.
    if entries.iter().any(|e| e.timestamp.is_some()) {
        entries.sort_by_key(|e| std::cmp::Reverse(e.timestamp.unwrap_or(i64::MIN)));
    }
    entries.truncate(10);
    entries
}

/// Find the byte index of the matching `</div>` for a `<div ...>` whose body
/// begins at `inner_start`, accounting for nested `<div>` blocks.
/// Returns `(body_end_offset, offset_after_close_tag)`.
fn find_matching_div_close(html: &str, inner_start: usize) -> (usize, usize) {
    let mut depth = 1usize;
    let mut cursor = inner_start;
    let bytes = html.as_bytes();

    while cursor < bytes.len() {
        let Some(rel_lt) = html[cursor..].find('<') else {
            break;
        };
        let tag_start = cursor + rel_lt;
        let Some(rel_gt) = html[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + rel_gt + 1;
        let tag = &html[tag_start..tag_end];
        let lower = tag.to_ascii_lowercase();

        if lower.starts_with("</div")
            && lower
                .as_bytes()
                .get(5)
                .is_some_and(|b| *b == b'>' || b.is_ascii_whitespace())
        {
            depth -= 1;
            if depth == 0 {
                return (tag_start, tag_end);
            }
        } else if lower.starts_with("<div")
            && lower
                .as_bytes()
                .get(4)
                .is_some_and(|b| *b == b'>' || b.is_ascii_whitespace() || *b == b'/')
            && !lower.ends_with("/>")
        {
            depth += 1;
        }

        cursor = tag_end;
    }

    (html.len(), html.len())
}

fn has_class(attrs: &str, expected: &str) -> bool {
    ATTR_CLASS_RE
        .captures(attrs)
        .is_some_and(|c| c[1].split_whitespace().any(|cls| cls == expected))
}

fn extract_attr_id(attrs: &str) -> Option<&str> {
    ATTR_ID_RE
        .captures(attrs)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
}

fn comment_id_from_content_attr(attr: &str) -> Option<u64> {
    attr.strip_prefix("comment-")?
        .strip_suffix("-content")?
        .parse()
        .ok()
}

/// Parse an AUR comment date like `"2025-08-04 15:08 (UTC)"` into a Unix timestamp.
pub fn parse_comment_date(date_str: &str) -> Option<i64> {
    let date_str = date_str.strip_suffix(" (UTC)")?;
    let parts: Vec<&str> = date_str.split(&['-', ' ', ':'][..]).collect();
    if parts.len() != 5 {
        return None;
    }
    let year: i32 = parts[0].parse().ok()?;
    let month: u32 = parts[1].parse().ok()?;
    let day: u32 = parts[2].parse().ok()?;
    let hour: i64 = parts[3].parse().ok()?;
    let minute: i64 = parts[4].parse().ok()?;

    let days = days_from_civil(year, month, day)?;
    Some(days * 86400 + hour * 3600 + minute * 60)
}

/// Convert a Gregorian date to days since Unix epoch (1970-01-01).
fn days_from_civil(y: i32, m: u32, d: u32) -> Option<i64> {
    if m == 0 || m > 12 || d == 0 || d > 31 {
        return None;
    }
    let y = y as i64;
    let m = m as i64;
    let d = d as i64;

    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = (y - era * 400) as u32;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = (yoe as i64) * 365 + (yoe as i64) / 4 - (yoe as i64) / 100 + doy;
    let epoch_days = era * 146097 + doe - 719468;
    Some(epoch_days)
}

/// Decode common HTML entities.
fn html_entities_decode(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_comments_from_html() {
        let html = r#"
        <div class="comment-header">User commented</div>
        <div class="article-content">This package works great!</div>
        <div class="comment-header">Another user</div>
        <div class="article-content">Found a <b>bug</b> in v2.</div>
        "#;
        let comments = extract_comments(html);
        assert_eq!(comments.len(), 2);
        assert!(comments[0].text.contains("works great"));
        assert!(comments[1].text.contains("Found a bug"));
    }

    #[test]
    fn handles_empty_html() {
        assert!(extract_comments("").is_empty());
    }

    #[test]
    fn extracts_comments_when_id_precedes_class() {
        let html = r#"
        <div id="comment-12345-content" class="article-content">
            <div>
                <p>This package contains malware!</p>
            </div>
        </div>
        "#;
        let comments = extract_comments(html);
        assert_eq!(comments.len(), 1);
        assert!(comments[0].text.contains("malware"));
    }

    #[test]
    fn decodes_html_entities() {
        let html = r#"<div class="article-content">&amp; &lt;test&gt;</div>"#;
        let comments = extract_comments(html);
        assert_eq!(comments[0].text, "& <test>");
    }

    #[test]
    fn extracts_comments_with_dates_and_reordered_attrs() {
        let html = r##"
        <h4 class="comment-header" id="comment-1034958">
            Larvey commented on <a class="date" href="#comment-1034958">2025-08-04 15:08 (UTC)</a>
        </h4>
        <div class="article-content" id="comment-1034958-content">
            <div><div><p>This package works great!</p></div></div>
        </div>
        <h4 id="comment-1032785" class="comment-header">
            Markil3 commented on <a href="#comment-1032785" class="date">2025-07-18 20:16 (UTC)</a>
        </h4>
        <div id="comment-1032785-content" class="article-content">
            <div><p>Found a <b>bug</b> in v2.</p></div>
        </div>
        "##;
        let comments = extract_comments(html);
        assert_eq!(comments.len(), 2);
        assert_eq!(comments[0].text, "This package works great!");
        assert_eq!(comments[0].timestamp, Some(1754320080));
        assert_eq!(comments[1].text, "Found a bug in v2.");
        assert!(comments[0].timestamp > comments[1].timestamp);
    }

    #[test]
    fn skips_orphan_content_when_headers_present() {
        let html = r##"
        <h4 id="comment-1" class="comment-header">
            User commented on <a href="#comment-1" class="date">2025-06-01 12:00 (UTC)</a>
        </h4>
        <div id="comment-1-content" class="article-content"><div>text1</div></div>
        <div id="comment-999-content" class="article-content"><div>orphan text</div></div>
        "##;
        let comments = extract_comments(html);
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].text, "text1");
    }
}
