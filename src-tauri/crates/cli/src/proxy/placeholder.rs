//! Placeholders in a request: found as written or percent-encoded, and
//! replaced by their values written for where they land.

use http::header::{HeaderMap, CONTENT_TYPE};
use percent_encoding::percent_decode_str;
use rowel_broker::reference::{Reference, SCHEME};
use zeroize::Zeroizing;

use crate::redact::{form_encoded, json_escaped};

/// Whether `text` holds a placeholder, as written or percent-encoded.
pub(super) fn carries_placeholder(text: &str) -> bool {
    text.contains(SCHEME)
        || percent_decode_str(text)
            .decode_utf8_lossy()
            .contains(SCHEME)
}

/// The references among `found`, each once, in the order first found.
pub(super) fn distinct(found: &[Found]) -> Vec<Reference> {
    found.iter().fold(Vec::new(), |mut all, found| {
        if !all.contains(&found.reference) {
            all.push(found.reference.clone());
        }
        all
    })
}

/// Where a value lands, which decides how it is written: a header takes it
/// as is; a JSON document always holds a placeholder inside a string, so
/// the value goes in JSON-escaped and the string is the one the author
/// wrote with the value in it; a form field takes it form-encoded, whether
/// the placeholder was written plain or percent-encoded, so an `&` or `=`
/// in a value cannot add a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Placement {
    Header,
    Json,
    Form,
}

/// The body's placement from its content type, decided once per request;
/// `None` for a body placeholders are not swapped in.
pub(super) fn placement_of(headers: &HeaderMap) -> Option<Placement> {
    let kind = headers
        .get(CONTENT_TYPE)?
        .to_str()
        .ok()?
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match kind.as_str() {
        "application/json" => Some(Placement::Json),
        "application/x-www-form-urlencoded" => Some(Placement::Form),
        _ => None,
    }
}

/// A placeholder found in text: where, what, and whether it was
/// percent-encoded (a form body), in which case its value goes in encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Found {
    start: usize,
    end: usize,
    reference: Reference,
    encoded: bool,
}

/// Every placeholder in `text`, as written (`rowel://…` up to the first
/// character a placeholder cannot hold) or percent-encoded
/// (`rowel%3A%2F%2F…`, with `%XX` runs decoded before parsing). A span that
/// does not parse as a placeholder is left for what it is.
pub(super) fn placeholders_in(text: &str) -> Vec<Found> {
    const ENCODED: &str = "rowel%3A%2F%2F";
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let plain = text[at..].find(SCHEME).map(|i| (at + i, false));
        let encoded = find_ignore_case(&text[at..], ENCODED).map(|i| (at + i, true));
        let Some((start, is_encoded)) = [plain, encoded].into_iter().flatten().min() else {
            break;
        };
        let prefix = if is_encoded {
            ENCODED.len()
        } else {
            SCHEME.len()
        };
        let end = start + prefix + span_len(&text[start + prefix..], is_encoded);
        let span = &text[start..end];
        let decoded = if is_encoded {
            percent_decode_str(span).decode_utf8_lossy().into_owned()
        } else {
            span.to_string()
        };
        if let Some(reference) = Reference::parse(&decoded) {
            found.push(Found {
                start,
                end,
                reference,
                encoded: is_encoded,
            });
        }
        at = end.max(start + 1);
    }
    found
}

fn find_ignore_case(text: &str, needle: &str) -> Option<usize> {
    let (text, needle) = (text.as_bytes(), needle.as_bytes());
    (0..text.len().saturating_sub(needle.len() - 1))
        .find(|&i| text[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

/// How many bytes from the start of `text` — the part after the scheme —
/// could be one placeholder: the characters a slug, an id or a field name
/// holds, `/` between segments, and in the encoded form `%XX` triples in
/// their place.
fn span_len(text: &str, encoded: bool) -> usize {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_alphanumeric() || b"-._~".contains(&c) || (!encoded && c == b'/') {
            i += 1;
        } else if encoded
            && c == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            i += 3;
        } else {
            break;
        }
    }
    i
}

/// `text` with every placeholder among `values` replaced by its value,
/// written for `placement`. How the placeholder was found decides nothing:
/// a form field is form-encoded whether its author wrote it plain or
/// percent-encoded.
pub(super) fn replaced(
    text: &str,
    values: &[(String, Zeroizing<String>)],
    placement: Placement,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for found in placeholders_in(text) {
        let Some((_, value)) = values
            .iter()
            .find(|(placeholder, _)| *placeholder == found.reference.to_string())
        else {
            continue;
        };
        out.push_str(&text[at..found.start]);
        match placement {
            Placement::Header => out.push_str(value),
            Placement::Json => out.push_str(&json_escaped(value)),
            Placement::Form => out.push_str(&form_encoded(value)),
        }
        at = found.end;
    }
    out.push_str(&text[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_found_as_written_and_percent_encoded() {
        let text = "Bearer rowel://lb/stripe/apiKey, key=rowel%3a%2f%2Flb%2Fgh%2Fpassword&x=rowel://lb/bad plain";
        let found = placeholders_in(text);
        let refs: Vec<(String, bool)> = found
            .iter()
            .map(|f| (f.reference.to_string(), f.encoded))
            .collect();
        assert_eq!(
            refs,
            [
                ("rowel://lb/stripe/apiKey".to_string(), false),
                ("rowel://lb/gh/password".to_string(), true),
            ]
        );
        assert_eq!(
            &text[found[0].start..found[0].end],
            "rowel://lb/stripe/apiKey"
        );
        assert_eq!(
            &text[found[1].start..found[1].end],
            "rowel%3a%2f%2Flb%2Fgh%2Fpassword"
        );

        let values = vec![
            (
                "rowel://lb/stripe/apiKey".to_string(),
                Zeroizing::new("sk_live/1+2".to_string()),
            ),
            (
                "rowel://lb/gh/password".to_string(),
                Zeroizing::new("p w".to_string()),
            ),
        ];
        assert_eq!(
            replaced(text, &values, Placement::Header),
            "Bearer sk_live/1+2, key=p w&x=rowel://lb/bad plain"
        );
        assert_eq!(
            replaced(text, &values, Placement::Form),
            "Bearer sk_live%2F1%2B2, key=p+w&x=rowel://lb/bad plain"
        );
        assert_eq!(
            replaced("nothing here", &values, Placement::Json),
            "nothing here"
        );
    }

    #[test]
    fn a_json_value_is_escaped_so_the_document_still_parses() {
        // Quotes inside, at the start, at the end, and nothing but quotes:
        // only the one pair wrapping the JSON string is not the value's.
        for (case, secret) in [
            "sk\"live\\\nend\ttab",
            "ends\"",
            "\"starts",
            "\"both\"",
            "\"\"",
            "\\\"",
        ]
        .into_iter()
        .enumerate()
        {
            let values = vec![(
                "rowel://lb/stripe/apiKey".to_string(),
                Zeroizing::new(secret.to_string()),
            )];
            let document = replaced(
                r#"{"key": "rowel://lb/stripe/apiKey", "n": 1}"#,
                &values,
                Placement::Json,
            );
            let parsed: serde_json::Value = serde_json::from_str(&document).unwrap();
            assert_eq!(parsed["key"], secret, "case {case}");
            assert_eq!(parsed["n"], 1);
            assert_eq!(parsed.as_object().unwrap().len(), 2);
        }
    }

    #[test]
    fn a_form_value_is_encoded_so_no_field_is_added() {
        let secret = "a&b=c+d%e f";
        let values = vec![(
            "rowel://lb/stripe/apiKey".to_string(),
            Zeroizing::new(secret.to_string()),
        )];
        for body in [
            "key=rowel://lb/stripe/apiKey&n=1",
            "key=rowel%3A%2F%2Flb%2Fstripe%2FapiKey&n=1",
        ] {
            let sent = replaced(body, &values, Placement::Form);
            let pairs: Vec<(String, String)> = form_urlencoded::parse(sent.as_bytes())
                .into_owned()
                .collect();
            assert_eq!(
                pairs,
                [
                    ("key".to_string(), secret.to_string()),
                    ("n".to_string(), "1".to_string())
                ],
                "{body}"
            );
        }
    }

    #[test]
    fn the_placement_follows_the_content_type() {
        let with = |kind: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, http::HeaderValue::from_str(kind).unwrap());
            headers
        };
        assert_eq!(
            placement_of(&with("application/json; charset=utf-8")),
            Some(Placement::Json)
        );
        assert_eq!(
            placement_of(&with("Application/X-WWW-Form-Urlencoded")),
            Some(Placement::Form)
        );
        assert_eq!(placement_of(&with("text/plain")), None);
        assert_eq!(placement_of(&HeaderMap::new()), None);
    }
}
