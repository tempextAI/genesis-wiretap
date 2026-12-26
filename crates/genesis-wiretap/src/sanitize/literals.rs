//! Configured literal values and their placeholders.

use super::*;

pub(super) fn ensure_no_forbidden_literals(
    bytes: &[u8],
    rules: &[Rule],
    deadline: Instant,
    cancellation: &SanitizeCancellation,
) -> Result<(), SanitizeError> {
    for rule in rules {
        for (position, window) in bytes.windows(rule.selector.len()).enumerate() {
            if position & 0x0fff == 0 {
                check_deadline(deadline, cancellation)?;
            }
            if window == rule.selector.as_bytes() {
                return Err(SanitizeError::InvalidArgument(
                    "sanitized artifact still contains configured literal material".to_string(),
                ));
            }
        }
    }
    Ok(())
}

const LITERAL_SCAN_CHUNK: usize = 64 * 1024;

fn next_char_boundary(value: &str, index: usize) -> usize {
    let mut cursor = index.min(value.len());
    for _ in 0..4 {
        if cursor >= value.len() || value.is_char_boundary(cursor) {
            break;
        }
        cursor += 1;
    }
    cursor
}

fn find_first_str_match(
    value: &str,
    rules: &[Rule],
    counters: &Counters,
) -> Result<Option<usize>, SanitizeError> {
    let max_len = rules
        .iter()
        .map(|rule| rule.selector.len())
        .max()
        .unwrap_or(0);
    if max_len == 0 {
        return Ok(None);
    }
    let mut start = 0usize;
    while start < value.len() {
        counters.check_deadline()?;
        let chunk_end = next_char_boundary(value, start.saturating_add(LITERAL_SCAN_CHUNK));
        let window_end = next_char_boundary(value, chunk_end.saturating_add(max_len));
        let slice = &value[start..window_end];
        let mut earliest: Option<usize> = None;
        for rule in rules {
            if rule.selector.is_empty() {
                continue;
            }
            if let Some(rel) = slice.find(&rule.selector) {
                let abs = start + rel;
                if abs < chunk_end {
                    earliest = Some(earliest.map_or(abs, |current| current.min(abs)));
                }
            }
        }
        if earliest.is_some() {
            return Ok(earliest);
        }
        start = chunk_end;
    }
    Ok(None)
}

fn find_first_bytes_match(
    value: &[u8],
    rules: &[Rule],
    counters: &Counters,
) -> Result<Option<usize>, SanitizeError> {
    let max_len = rules
        .iter()
        .map(|rule| rule.selector.len())
        .max()
        .unwrap_or(0);
    if max_len == 0 {
        return Ok(None);
    }
    let mut start = 0usize;
    while start < value.len() {
        counters.check_deadline()?;
        let chunk_end = start.saturating_add(LITERAL_SCAN_CHUNK).min(value.len());
        let window_end = chunk_end
            .saturating_add(max_len.saturating_sub(1))
            .min(value.len());
        let slice = &value[start..window_end];
        let mut earliest: Option<usize> = None;
        for rule in rules {
            let needle = rule.selector.as_bytes();
            if needle.is_empty() {
                continue;
            }
            if let Some(rel) = slice.windows(needle.len()).position(|w| w == needle) {
                let abs = start + rel;
                if abs < chunk_end {
                    earliest = Some(earliest.map_or(abs, |current| current.min(abs)));
                }
            }
        }
        if earliest.is_some() {
            return Ok(earliest);
        }
        start = chunk_end;
    }
    Ok(None)
}

pub(super) fn redact_literals<'a>(
    value: &'a str,
    rules: &[Rule],
    counters: &mut Counters,
) -> Result<(Cow<'a, str>, bool), SanitizeError> {
    if rules.is_empty() || value.is_empty() {
        return Ok((Cow::Borrowed(value), false));
    }
    let Some(first_match) = find_first_str_match(value, rules, counters)? else {
        return Ok((Cow::Borrowed(value), false));
    };
    let mut output = String::with_capacity(value.len());
    output.push_str(&value[..first_match]);
    let mut position = first_match;
    while position < value.len() {
        counters.check_deadline()?;
        let matching = rules
            .iter()
            .filter(|rule| {
                !rule.selector.is_empty() && value[position..].starts_with(&rule.selector)
            })
            .max_by(|left, right| {
                left.selector
                    .len()
                    .cmp(&right.selector.len())
                    .then_with(|| right.id.cmp(&left.id))
            });
        if let Some(rule) = matching {
            let id = rule.id.as_str();
            let selector_len = rule.selector.len();
            counters.increment(id)?;
            output.push_str(&placeholder(id));
            position += selector_len;
        } else if let Some(rel) = find_first_str_match(&value[position..], rules, counters)? {
            let next_pos = position + rel;
            output.push_str(&value[position..next_pos]);
            position = next_pos;
        } else {
            output.push_str(&value[position..]);
            break;
        }
    }
    Ok((Cow::Owned(output), true))
}

pub(super) fn redact_literal_bytes<'a>(
    value: &'a [u8],
    rules: &[Rule],
    counters: &mut Counters,
) -> Result<(Cow<'a, [u8]>, bool), SanitizeError> {
    if rules.is_empty() || value.is_empty() {
        return Ok((Cow::Borrowed(value), false));
    }
    let Some(first_match) = find_first_bytes_match(value, rules, counters)? else {
        return Ok((Cow::Borrowed(value), false));
    };
    let mut output = Vec::with_capacity(value.len());
    output.extend_from_slice(&value[..first_match]);
    let mut position = first_match;
    while position < value.len() {
        counters.check_deadline()?;
        let matching = rules
            .iter()
            .filter(|rule| {
                !rule.selector.is_empty() && value[position..].starts_with(rule.selector.as_bytes())
            })
            .max_by(|left, right| {
                left.selector
                    .len()
                    .cmp(&right.selector.len())
                    .then_with(|| right.id.cmp(&left.id))
            });
        if let Some(rule) = matching {
            let id = rule.id.as_str();
            let selector_len = rule.selector.len();
            counters.increment(id)?;
            output.extend_from_slice(placeholder(id).as_bytes());
            position += selector_len;
        } else if let Some(rel) = find_first_bytes_match(&value[position..], rules, counters)? {
            let next_pos = position + rel;
            output.extend_from_slice(&value[position..next_pos]);
            position = next_pos;
        } else {
            output.extend_from_slice(&value[position..]);
            break;
        }
    }
    Ok((Cow::Owned(output), true))
}

pub(super) fn placeholder(rule_id: &str) -> String {
    format!("__WIRETAP_REDACTED_V1_{rule_id}__")
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn unchanged_literals_borrow_without_allocating_and_cross_chunk_matches_redact() -> TestResult {
        let mut policy = policy_rules(None)?;
        policy.literals.push(Rule {
            id: "policy.literal.short".to_string(),
            kind: RuleKind::Literal,
            selector: "SECRET".to_string(),
            case_insensitive: false,
        });
        policy.literals.push(Rule {
            id: "policy.literal.long".to_string(),
            kind: RuleKind::Literal,
            selector: "SECRET_LONG".to_string(),
            case_insensitive: false,
        });
        let mut counters = Counters::new(
            &policy,
            Instant::now() + WORKER_TIMEOUT,
            SanitizeCancellation::default(),
            MAX_OUTPUT_BYTES,
        );

        let clean = "a".repeat(LITERAL_SCAN_CHUNK + 128);
        let (out_str, changed_str) = redact_literals(&clean, &policy.literals, &mut counters)?;
        assert!(!changed_str);
        assert!(matches!(out_str, Cow::Borrowed(_)));
        assert!(std::ptr::eq(out_str.as_ptr(), clean.as_ptr()));

        let (out_bytes, changed_bytes) =
            redact_literal_bytes(clean.as_bytes(), &policy.literals, &mut counters)?;
        assert!(!changed_bytes);
        assert!(matches!(out_bytes, Cow::Borrowed(_)));
        assert!(std::ptr::eq(out_bytes.as_ptr(), clean.as_ptr()));

        // Place a literal right across the 64 KiB scan-chunk boundary.
        let mut straddling = "b".repeat(LITERAL_SCAN_CHUNK - 3);
        straddling.push_str("SECRET_LONG");
        straddling.push_str("tail");
        let (redacted_str, changed) =
            redact_literals(&straddling, &policy.literals, &mut counters)?;
        assert!(changed);
        assert!(!redacted_str.contains("SECRET"));
        assert!(redacted_str.contains(&placeholder("policy.literal.long")));
        assert!(redacted_str.ends_with("tail"));

        let (redacted_bytes, changed_b) =
            redact_literal_bytes(straddling.as_bytes(), &policy.literals, &mut counters)?;
        assert!(changed_b);
        assert_eq!(redacted_bytes.as_ref(), redacted_str.as_bytes());
        Ok(())
    }
}
