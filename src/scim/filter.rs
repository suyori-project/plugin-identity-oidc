//! SCIM 2.0 path normalization, RFC 7644 query parsing, filtering, pagination, and patch helpers.

use serde_json::Value;

/// Parsed RFC 7644 query parameters (`filter`, `startIndex`, `count`).
#[derive(Debug, Clone, Default)]
pub struct ScimQuery {
    pub filter: Option<EqFilter>,
    pub start_index: usize,
    pub count: Option<usize>,
}

/// Simple RFC 7644 equality filter (`<attribute> eq "<value>"`).
#[derive(Debug, Clone)]
pub struct EqFilter {
    pub attr: String,
    pub value: String,
}

/// Split path prefix (`/scim/v2` or `/v2`), resource path, and combined query string.
///
/// Honors query parameters supplied either in `HandleScimRequest.query_string` or embedded
/// inside `raw_path` (combining both when present).
pub fn split_path_and_query<'a>(
    raw_path: &'a str,
    query_string: &str,
) -> (&'a str, &'a str, Option<String>) {
    let (path, inline_query) = match raw_path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_path, None),
    };

    let (prefix, trimmed) = if let Some(rest) = path.strip_prefix("/scim/v2") {
        ("/scim/v2", rest)
    } else if let Some(rest) = path.strip_prefix("/v2") {
        ("/v2", rest)
    } else {
        ("", path)
    };

    let extra = query_string.trim().trim_start_matches('?');
    let merged_query = match (
        inline_query.map(str::trim).filter(|q| !q.is_empty()),
        (!extra.is_empty()).then_some(extra),
    ) {
        (Some(a), Some(b)) => Some(format!("{a}&{b}")),
        (Some(a), None) => Some(a.to_owned()),
        (None, Some(b)) => Some(b.to_owned()),
        (None, None) => None,
    };

    (prefix, trimmed, merged_query)
}

/// Parse RFC 7644 `filter`, `startIndex`, and `count` query parameters.
pub fn parse_scim_query(query: Option<&str>) -> ScimQuery {
    let mut parsed = ScimQuery {
        filter: None,
        start_index: 1,
        count: None,
    };
    let Some(raw) = query else {
        return parsed;
    };

    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        if k.eq_ignore_ascii_case("filter") {
            if let Some(filter) = parse_eq_expr(&v) {
                parsed.filter = Some(filter);
            }
        } else if k.eq_ignore_ascii_case("startindex") {
            if let Ok(idx) = v.trim().parse::<usize>() {
                parsed.start_index = idx.max(1);
            }
        } else if k.eq_ignore_ascii_case("count")
            && let Ok(cnt) = v.trim().parse::<usize>()
        {
            parsed.count = Some(cnt);
        }
    }

    parsed
}

/// Apply RFC 7644 1-based `startIndex` and optional `count` pagination to matched resources.
///
/// Returns `(total_results, start_index, page_items)`.
pub fn paginate<T>(
    items: Vec<T>,
    start_index: usize,
    count: Option<usize>,
) -> (usize, usize, Vec<T>) {
    let total = items.len();
    let effective_start = start_index.max(1);
    let offset = effective_start.saturating_sub(1);
    let page: Vec<T> = match count {
        Some(limit) => items.into_iter().skip(offset).take(limit).collect(),
        None => items.into_iter().skip(offset).collect(),
    };
    (total, effective_start, page)
}

fn parse_eq_expr(expr: &str) -> Option<EqFilter> {
    let trimmed = expr.trim();
    let parts: Vec<&str> = trimmed.splitn(3, ' ').collect();
    if parts.len() == 3 && parts[1].eq_ignore_ascii_case("eq") {
        let attr = parts[0].trim().to_ascii_lowercase();
        let val = parts[2].trim().trim_matches('"').to_owned();
        return Some(EqFilter { attr, value: val });
    }
    None
}

/// Extract member user IDs from a SCIM PATCH `members` operation value.
pub fn extract_member_ids(value: Option<Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .into_iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s),
                Value::Object(map) => map
                    .get("value")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                _ => None,
            })
            .filter(|s| !s.trim().is_empty())
            .collect(),
        Some(Value::Object(map)) => map
            .get("value")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| vec![s.to_owned()])
            .unwrap_or_default(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s],
        _ => Vec::new(),
    }
}

/// Extract the target member ID from a SCIM PATCH path filter like `members[value eq "<id>"]`.
pub fn extract_member_filter_id(path: &str) -> Option<String> {
    let start = path.find('[')?;
    let end = path.rfind(']')?;
    if end <= start {
        return None;
    }
    let expr = &path[start + 1..end];
    let parts: Vec<&str> = expr.splitn(3, ' ').collect();
    if parts.len() == 3
        && parts[0].eq_ignore_ascii_case("value")
        && parts[1].eq_ignore_ascii_case("eq")
    {
        return Some(parts[2].trim().trim_matches('"').to_owned());
    }
    None
}
