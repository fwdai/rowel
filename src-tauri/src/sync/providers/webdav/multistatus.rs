//! The `207 Multi-Status` body a `PROPFIND` answers with (RFC 4918 §14.16),
//! read as untrusted input.
//!
//! Only what the store asks for is taken: each `<response>`'s `<href>`, and
//! from a `<propstat>` whose status is 2xx the resource type, `getetag`,
//! `getcontentlength` and `getlastmodified`. Elements outside the `DAV:`
//! namespace are skipped.
//!
//! A status says one of three things ([`Said`]), of a resource or of the
//! properties asked for: here it is, there is none (`404`), or anything else,
//! which is the server not telling. Only the second is absence. The third is
//! kept on the resource ([`Resource::withheld`]) for whoever reads the
//! listing to refuse: a pack the server would not describe is not a pack
//! that is not there.
//!
//! Refused outright: a body that is not UTF-8, whose root is not
//! `DAV:multistatus`, that declares a document type (where entity expansion
//! would live), that names an entity other than XML's five, that carries a
//! status that is not one, or that runs past [`MAX_RESPONSES`] resources,
//! [`MAX_DEPTH`] levels or [`MAX_FIELD`] bytes in one value. Which of the
//! resources are inside the folder that was asked about is
//! [`super::client`]'s to settle.

use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::NsReader;
use reqwest::StatusCode;

use crate::error::{Error, Result};

const DAV: &str = "DAV:";

/// More resources than a packs folder will ever hold.
const MAX_RESPONSES: usize = 10_000;
/// The deepest nesting the elements read here need is five; this leaves room
/// for a server's own extensions without letting a body nest without end.
const MAX_DEPTH: usize = 32;
/// The longest `href`, ETag, length or date taken.
const MAX_FIELD: usize = 8 * 1024;

/// One `<response>`, as far as the store needs it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Resource {
    /// The `href` as the server wrote it, entities resolved, still
    /// percent-encoded.
    pub href: String,
    /// The status the server gave instead of the resource, or of a property
    /// asked for, when it was neither a success nor a `404`: what follows
    /// does not describe the resource, and its absence least of all.
    pub withheld: Option<StatusCode>,
    pub collection: bool,
    /// The entity-tag, exactly as the server spelled it (`"…"` or `W/"…"`);
    /// `None` when there was none, or one that is not an entity-tag.
    pub etag: Option<String>,
    pub length: Option<u64>,
    /// RFC 3339 UTC with milliseconds; empty when the server gave no date it
    /// could be read from.
    pub modified: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    Multistatus,
    Response,
    Href,
    Propstat,
    Prop,
    Status,
    ResourceType,
    Collection,
    GetEtag,
    GetContentLength,
    GetLastModified,
    Other,
}

fn tag(ns: &ResolveResult<'_>, local: &str) -> Tag {
    if !matches!(ns, ResolveResult::Bound(Namespace(DAV))) {
        return Tag::Other;
    }
    match local {
        "multistatus" => Tag::Multistatus,
        "response" => Tag::Response,
        "href" => Tag::Href,
        "propstat" => Tag::Propstat,
        "prop" => Tag::Prop,
        "status" => Tag::Status,
        "resourcetype" => Tag::ResourceType,
        "collection" => Tag::Collection,
        "getetag" => Tag::GetEtag,
        "getcontentlength" => Tag::GetContentLength,
        "getlastmodified" => Tag::GetLastModified,
        _ => Tag::Other,
    }
}

/// What a `<status>` says of the resource, or of the properties, it stands
/// beside.
enum Said {
    Given,
    /// `404`: there is none.
    Absent,
    /// Anything else: the server did not say.
    Withheld(StatusCode),
}

/// `HTTP/1.1 200 OK` and the like, by the code in the second word.
fn said(status: &str) -> Result<Said> {
    let code: StatusCode = status
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| unreadable("it carries a status that is not one"))?;
    Ok(match code {
        code if code.is_success() => Said::Given,
        StatusCode::NOT_FOUND => Said::Absent,
        code => Said::Withheld(code),
    })
}

/// The values one `<propstat>` carries, and what its status says of them.
#[derive(Default)]
struct Props {
    collection: bool,
    etag: Option<String>,
    length: Option<u64>,
    modified: String,
    said: Option<Said>,
}

/// One `<response>` while it is being read.
#[derive(Default)]
struct Draft {
    /// One, or several that share a response-level `<status>`.
    hrefs: Vec<String>,
    resource: Resource,
    /// A response-level `<status>` of `404`: the resources are not there.
    absent: bool,
}

fn unreadable(why: impl std::fmt::Display) -> Error {
    Error::Other(format!(
        "the WebDAV server's answer could not be read: {why}"
    ))
}

/// Every resource `body` describes, in the order it lists them.
pub(super) fn parse(body: &[u8]) -> Result<Vec<Resource>> {
    let text = std::str::from_utf8(body).map_err(|_| unreadable("it is not UTF-8"))?;
    let mut reader = NsReader::from_str(text);
    reader.config_mut().expand_empty_elements = true;

    let mut stack: Vec<Tag> = Vec::new();
    let mut rooted = false;
    let mut resources = Vec::new();
    let mut draft: Option<Draft> = None;
    let mut props: Option<Props> = None;
    let mut field = String::new();

    loop {
        let (ns, event) = reader.read_resolved_event().map_err(unreadable)?;
        match event {
            Event::Start(start) => {
                let tag = tag(&ns, start.local_name().as_ref());
                let parent = stack.last().copied();
                if stack.len() >= MAX_DEPTH {
                    return Err(unreadable("it nests too deeply"));
                }
                match (parent, tag) {
                    (None, Tag::Multistatus) if !rooted => rooted = true,
                    (None, _) => return Err(unreadable("it is not a multistatus")),
                    (Some(Tag::Multistatus), Tag::Response) => draft = Some(Draft::default()),
                    (Some(Tag::Response), Tag::Propstat) => props = Some(Props::default()),
                    (Some(Tag::ResourceType), Tag::Collection) => {
                        if let Some(props) = props.as_mut() {
                            props.collection = true;
                        }
                    }
                    _ => {}
                }
                field.clear();
                stack.push(tag);
            }
            Event::End(_) => {
                let tag = stack.pop();
                let parent = stack.last().copied();
                let value = std::mem::take(&mut field);
                let value = value.trim();
                match (parent, tag) {
                    (Some(Tag::Response), Some(Tag::Href)) => {
                        if let Some(draft) = draft.as_mut() {
                            draft.hrefs.push(value.to_string());
                        }
                    }
                    (Some(Tag::Response), Some(Tag::Status)) => {
                        if let Some(draft) = draft.as_mut() {
                            match said(value)? {
                                Said::Given => {}
                                Said::Absent => draft.absent = true,
                                Said::Withheld(status) => draft.resource.withheld = Some(status),
                            }
                        }
                    }
                    (Some(Tag::Propstat), Some(Tag::Status)) => {
                        if let Some(props) = props.as_mut() {
                            props.said = Some(said(value)?);
                        }
                    }
                    (Some(Tag::Prop), Some(Tag::GetEtag)) => {
                        if let Some(props) = props.as_mut() {
                            props.etag = entity_tag(value);
                        }
                    }
                    (Some(Tag::Prop), Some(Tag::GetContentLength)) => {
                        if let Some(props) = props.as_mut() {
                            props.length = value.parse().ok();
                        }
                    }
                    (Some(Tag::Prop), Some(Tag::GetLastModified)) => {
                        if let Some(props) = props.as_mut() {
                            props.modified = rfc3339(value);
                        }
                    }
                    (Some(Tag::Response), Some(Tag::Propstat)) => {
                        if let (Some(draft), Some(props)) = (draft.as_mut(), props.take()) {
                            let resource = &mut draft.resource;
                            match props.said {
                                Some(Said::Given) => {
                                    resource.collection |= props.collection;
                                    resource.etag = props.etag.or(resource.etag.take());
                                    resource.length = props.length.or(resource.length);
                                    if !props.modified.is_empty() {
                                        resource.modified = props.modified;
                                    }
                                }
                                // Properties the resource does not have.
                                Some(Said::Absent) => {}
                                Some(Said::Withheld(status)) => {
                                    resource.withheld.get_or_insert(status);
                                }
                                None => {
                                    return Err(unreadable("it carries no status for a property"))
                                }
                            }
                        }
                    }
                    (Some(Tag::Multistatus), Some(Tag::Response)) => {
                        let Draft {
                            hrefs,
                            resource,
                            absent,
                        } = draft.take().unwrap_or_default();
                        if !absent {
                            if resources.len() + hrefs.len() > MAX_RESPONSES {
                                return Err(unreadable("it lists too many resources"));
                            }
                            resources.extend(hrefs.into_iter().map(|href| Resource {
                                href,
                                ..resource.clone()
                            }));
                        }
                    }
                    _ => {}
                }
            }
            Event::Text(text) => {
                if captures(&stack) {
                    push(&mut field, &text.xml10_content())?;
                }
            }
            Event::CData(data) => {
                if captures(&stack) {
                    push(&mut field, &data.xml10_content())?;
                }
            }
            // Character references, and the five entities XML predefines. Any
            // other name would need a declaration, and none is read.
            Event::GeneralRef(reference) => {
                let resolved = match reference.resolve_char_ref().map_err(unreadable)? {
                    Some(c) => c.to_string(),
                    None => {
                        let name = reference.into_inner();
                        resolve_predefined_entity(&name)
                            .ok_or_else(|| unreadable(format!("it names the entity &{name};")))?
                            .to_string()
                    }
                };
                if captures(&stack) {
                    push(&mut field, &resolved)?;
                }
            }
            Event::DocType(_) => return Err(unreadable("it declares a document type")),
            Event::Eof => break,
            Event::Empty(_) | Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
    }
    if !rooted {
        return Err(unreadable("it is not a multistatus"));
    }
    if !stack.is_empty() {
        return Err(unreadable("it ends early"));
    }
    Ok(resources)
}

/// Whether the element being read is one whose text is a value taken here.
fn captures(stack: &[Tag]) -> bool {
    matches!(
        stack.last(),
        Some(Tag::Href | Tag::Status | Tag::GetEtag | Tag::GetContentLength | Tag::GetLastModified)
    )
}

fn push(field: &mut String, text: &str) -> Result<()> {
    if field.len() + text.len() > MAX_FIELD {
        return Err(unreadable("one of its values is too long"));
    }
    field.push_str(text);
    Ok(())
}

/// `value` if it is an entity-tag (RFC 9110 §8.8.3): optionally `W/`, then
/// a quoted string of visible ASCII with no quote inside. Anything else is no
/// tag at all: it is going back to the server in an `If-Match`.
pub(super) fn entity_tag(value: &str) -> Option<String> {
    let opaque = value.strip_prefix("W/").unwrap_or(value);
    let inner = opaque.strip_prefix('"')?.strip_suffix('"')?;
    let visible = inner
        .bytes()
        .all(|b| b == b'!' || (b'#'..=b'~').contains(&b));
    (visible && value.len() <= 256).then(|| value.to_string())
}

/// An HTTP date (`Tue, 15 Nov 1994 12:45:26 GMT`) as RFC 3339 UTC, the form
/// the probe orders by; empty when it is not one.
fn rfc3339(value: &str) -> String {
    chrono::DateTime::parse_from_rfc2822(value)
        .map(|date| {
            date.with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn multistatus(responses: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">{responses}</d:multistatus>"#
        )
    }

    // What Nextcloud answers for a folder and a file in it, other prefixes
    // and a 404 propstat for a property it does not have included.
    #[test]
    fn a_listing_yields_each_resource_with_its_type_tag_size_and_time() {
        let body = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:oc="http://owncloud.org/ns">
 <d:response>
  <d:href>/remote.php/dav/files/alex/Rowel/Vaults/</d:href>
  <d:propstat>
   <d:prop><d:resourcetype><d:collection/></d:resourcetype><d:getetag>&quot;65f1&quot;</d:getetag></d:prop>
   <d:status>HTTP/1.1 200 OK</d:status>
  </d:propstat>
  <d:propstat>
   <d:prop><d:getcontentlength/></d:prop>
   <d:status>HTTP/1.1 404 Not Found</d:status>
  </d:propstat>
 </d:response>
 <d:response>
  <d:href>/remote.php/dav/files/alex/Rowel/Vaults/a1b2.rowel</d:href>
  <d:propstat>
   <d:prop>
    <d:resourcetype/>
    <d:getetag>"9c0e&#x34;"</d:getetag>
    <d:getcontentlength>2048</d:getcontentlength>
    <d:getlastmodified>Wed, 09 Dec 2026 10:15:00 GMT</d:getlastmodified>
    <oc:fileid>42</oc:fileid>
   </d:prop>
   <d:status>HTTP/1.1 200 OK</d:status>
  </d:propstat>
 </d:response>
</d:multistatus>"#;
        let resources = parse(body.as_bytes()).unwrap();
        assert_eq!(
            resources,
            vec![
                Resource {
                    href: "/remote.php/dav/files/alex/Rowel/Vaults/".into(),
                    withheld: None,
                    collection: true,
                    etag: Some("\"65f1\"".into()),
                    length: None,
                    modified: String::new(),
                },
                Resource {
                    href: "/remote.php/dav/files/alex/Rowel/Vaults/a1b2.rowel".into(),
                    withheld: None,
                    collection: false,
                    etag: Some("\"9c0e4\"".into()),
                    length: Some(2048),
                    modified: "2026-12-09T10:15:00.000Z".into(),
                },
            ]
        );
    }

    // The namespace decides, not the prefix: a default namespace is DAV: as
    // much as `d:` is, and a `collection` in another namespace is not one.
    #[test]
    fn elements_are_matched_by_namespace() {
        let body = r#"<multistatus xmlns="DAV:" xmlns:x="urn:other"><response><href>/a/</href>
            <propstat><prop><resourcetype><x:collection/></resourcetype></prop>
            <status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#;
        let resources = parse(body.as_bytes()).unwrap();
        assert_eq!(resources.len(), 1);
        assert!(!resources[0].collection);

        let foreign = r#"<x:multistatus xmlns:x="urn:other"><x:response/></x:multistatus>"#;
        assert!(parse(foreign.as_bytes()).is_err());
    }

    // A resource the server reports as missing, or with no href, is not one.
    #[test]
    fn a_missing_or_nameless_response_is_left_out() {
        let body = multistatus(
            r#"<d:response><d:href>/gone</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>
               <d:response><d:propstat><d:prop/><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
               <d:response><d:href>/kept</d:href></d:response>"#,
        );
        let hrefs: Vec<String> = parse(body.as_bytes())
            .unwrap()
            .into_iter()
            .map(|r| r.href)
            .collect();
        assert_eq!(hrefs, ["/kept"]);
    }

    // A propstat that is not 2xx contributes nothing, whatever it holds. A
    // `404` is properties the resource does not have; any other status is
    // the server not saying, and the resource carries it.
    #[test]
    fn only_a_successful_propstat_is_read() {
        let propstat = |status: &str| {
            let body = multistatus(&format!(
                r#"<d:response><d:href>/f</d:href><d:propstat><d:prop><d:getetag>"x"</d:getetag>
                   <d:resourcetype><d:collection/></d:resourcetype></d:prop>
                   <d:status>HTTP/1.1 {status}</d:status></d:propstat></d:response>"#
            ));
            parse(body.as_bytes()).unwrap().remove(0)
        };
        for status in ["404 Not Found", "403 Forbidden"] {
            let resource = propstat(status);
            assert_eq!(resource.etag, None, "{status}");
            assert!(!resource.collection, "{status}");
        }
        assert_eq!(propstat("404 Not Found").withheld, None);
        assert_eq!(
            propstat("403 Forbidden").withheld,
            Some(StatusCode::FORBIDDEN)
        );
    }

    // Only a `404` says a resource is not there. Any other failure stays in
    // the listing, marked, under every `href` it was given for: left out, a
    // pack the server would not show would read as a pack that is gone.
    #[test]
    fn a_resource_the_server_would_not_describe_is_kept_and_marked() {
        let body = multistatus(
            r#"<d:response><d:href>/a</d:href><d:href>/b</d:href><d:status>HTTP/1.1 403 Forbidden</d:status></d:response>
               <d:response><d:href>/c</d:href><d:status>HTTP/1.1 423 Locked</d:status></d:response>
               <d:response><d:href>/d</d:href><d:href>/e</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>
               <d:response><d:href>/f</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>"#,
        );
        let said: Vec<(String, Option<u16>)> = parse(body.as_bytes())
            .unwrap()
            .into_iter()
            .map(|r| (r.href, r.withheld.map(|status| status.as_u16())))
            .collect();
        assert_eq!(
            said,
            [
                ("/a".to_string(), Some(403)),
                ("/b".to_string(), Some(403)),
                ("/c".to_string(), Some(423)),
                ("/f".to_string(), None),
            ]
        );
    }

    // A status that cannot be read, or a propstat with none, could be either
    // answer, so the body is refused rather than guessed at.
    #[test]
    fn a_status_that_is_not_one_is_refused() {
        for bad in [
            r#"<d:response><d:href>/a</d:href><d:status>gone</d:status></d:response>"#,
            r#"<d:response><d:href>/a</d:href><d:status>HTTP/1.1 OK</d:status></d:response>"#,
            r#"<d:response><d:href>/a</d:href><d:propstat><d:prop/><d:status/></d:propstat></d:response>"#,
            r#"<d:response><d:href>/a</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response>"#,
        ] {
            assert!(parse(multistatus(bad).as_bytes()).is_err(), "{bad}");
        }
    }

    // The classic expansion attack and an external entity: the document type
    // that would declare them is refused, and so is an undeclared name.
    #[test]
    fn entity_declarations_and_unknown_entities_are_refused() {
        let laughs = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]>
            <d:multistatus xmlns:d="DAV:"><d:response><d:href>&lol2;</d:href></d:response></d:multistatus>"#;
        assert!(parse(laughs.as_bytes()).is_err());

        let external = r#"<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]>
            <d:multistatus xmlns:d="DAV:"><d:response><d:href>&x;</d:href></d:response></d:multistatus>"#;
        assert!(parse(external.as_bytes()).is_err());

        let undeclared = multistatus("<d:response><d:href>/a&nbsp;b</d:href></d:response>");
        assert!(parse(undeclared.as_bytes()).is_err());
    }

    #[test]
    fn a_body_that_is_not_a_whole_multistatus_is_refused() {
        for bad in [
            &b"<html><body>Login</body></html>"[..],
            b"",
            b"not xml at all",
            b"\xff\xfe<d:multistatus xmlns:d=\"DAV:\"/>",
            br#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href>"#,
            br#"<d:multistatus xmlns:d="DAV:"><d:response></d:propstat></d:multistatus>"#,
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn an_empty_multistatus_is_no_resources() {
        assert!(parse(multistatus("").as_bytes()).unwrap().is_empty());
        assert!(parse(br#"<d:multistatus xmlns:d="DAV:"/>"#)
            .unwrap()
            .is_empty());
    }

    // Bounded in every direction a hostile server could push.
    #[test]
    fn a_body_past_the_limits_is_refused() {
        let x = MAX_DEPTH + 1;
        let deep = multistatus(&format!("{}{}", "<d:x>".repeat(x), "</d:x>".repeat(x)));
        assert!(parse(deep.as_bytes()).is_err());

        let long = multistatus(&format!(
            "<d:response><d:href>/{}</d:href></d:response>",
            "a".repeat(MAX_FIELD + 1)
        ));
        assert!(parse(long.as_bytes()).is_err());

        let many =
            multistatus(&"<d:response><d:href>/a</d:href></d:response>".repeat(MAX_RESPONSES + 1));
        assert!(parse(many.as_bytes()).is_err());
    }

    // A size that is not a number a file can have is no size; the read is
    // capped on its own whatever a listing said.
    #[test]
    fn an_absurd_size_is_no_size() {
        for length in ["-1", "99999999999999999999999", "12kB", ""] {
            let body = multistatus(&format!(
                r#"<d:response><d:href>/f</d:href><d:propstat><d:prop>
                   <d:getcontentlength>{length}</d:getcontentlength></d:prop>
                   <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"#
            ));
            assert_eq!(parse(body.as_bytes()).unwrap()[0].length, None, "{length}");
        }
    }

    #[test]
    fn only_an_entity_tag_is_a_tag() {
        assert_eq!(entity_tag("\"abc\"").as_deref(), Some("\"abc\""));
        assert_eq!(entity_tag("W/\"abc\"").as_deref(), Some("W/\"abc\""));
        assert_eq!(entity_tag("\"\"").as_deref(), Some("\"\""));
        for bad in [
            "abc",
            "\"abc",
            "w/\"abc\"",
            "\"a\"b\"",
            "\"a b\"",
            "\"a\r\nX-Evil: 1\"",
        ] {
            assert_eq!(entity_tag(bad), None, "{bad:?}");
        }
        assert_eq!(entity_tag(&format!("\"{}\"", "a".repeat(300))), None);
    }
}
