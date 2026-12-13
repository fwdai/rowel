use super::export::{
    sanitize_cell, to_bitwarden_json, to_cxf_json, to_generic_csv, unsanitize_cell, CSV_VERSION,
};
use super::{detect, EntryKind, Format, ImportedEntry, ImportedPasskey, Importer};
use crate::models::{
    ExtraField, Website, FIELD_DATE, FIELD_EMAIL, FIELD_MULTILINE, FIELD_PHONE, FIELD_SECRET,
    FIELD_TEXT, FIELD_URL, MATCH_EXACT, MATCH_NEVER, MATCH_SITE,
};

fn parse(fmt: Format, bytes: &[u8]) -> super::ImportResult {
    fmt.importer().parse(bytes)
}

fn typed(label: &str, value: &str, field_type: &str) -> ExtraField {
    ExtraField::typed(label, value, field_type)
}

fn site(url: &str) -> Website {
    Website::new(url, MATCH_SITE)
}

fn field(label: &str, value: &str) -> ExtraField {
    ExtraField {
        label: label.into(),
        value: value.into(),
        secret: false,
        ..Default::default()
    }
}

fn concealed(label: &str, value: &str) -> ExtraField {
    ExtraField {
        secret: true,
        ..field(label, value)
    }
}

// An item's fields as (key, label, value, type, concealed), in order.
fn rows(extra: &[ExtraField]) -> Vec<(Option<&str>, &str, &str, &str, bool)> {
    extra
        .iter()
        .map(|f| {
            (
                f.key.as_deref(),
                f.label.as_str(),
                f.value.as_str(),
                f.field_type(),
                f.secret,
            )
        })
        .collect()
}

// Bitwarden's history is a member of the item, `null` when there is none, and
// an entry without a password in it says nothing worth keeping.
#[test]
fn bitwarden_reads_a_login_s_password_history() {
    let json = br#"{"items":[
      {"type":1,"name":"GitHub","login":{"password":"now"},"passwordHistory":[
        {"lastUsedDate":"2026-02-01T00:00:00.000Z","password":"before"},
        {"lastUsedDate":null,"password":""},
        {"lastUsedDate":"2026-01-01T00:00:00.000Z","password":"long-ago"}]},
      {"type":1,"name":"GitLab","login":{"password":"pw"},"passwordHistory":null}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert!(r.errors.is_empty());

    let history = &r.entries[0].password_history;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].password, "before");
    assert_eq!(history[0].replaced_at, "2026-02-01T00:00:00.000Z");
    assert_eq!(history[1].password, "long-ago");
    assert!(r.entries[1].password_history.is_empty());
}

#[test]
fn bitwarden_maps_every_item_type_and_flags_unsupported() {
    let json = br#"{"items":[
      {"type":1,"name":"GitHub","notes":"n","login":{"username":"octo","password":"pw","totp":"OTP","uris":[{"uri":"https://github.com"}]}},
      {"type":2,"name":"Secret","notes":"body"},
      {"type":3,"name":"Visa","card":{"cardholderName":"A B","number":"4111","expMonth":"01","expYear":"30","code":"123"}},
      {"type":4,"name":"Passport","identity":{"firstName":"Ada","lastName":"Lovelace","country":"GBR","passportNumber":"X1234567"}},
      {"type":9,"name":"Whatever"}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert_eq!(r.entries.len(), 4);
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].row, 5);

    let login = &r.entries[0];
    assert_eq!(login.kind, EntryKind::Login);
    assert_eq!(login.title, "GitHub");
    assert_eq!(login.username.as_deref(), Some("octo"));
    assert_eq!(login.url.as_deref(), Some("https://github.com"));
    assert_eq!(login.otp.as_deref(), Some("OTP"));

    assert_eq!(r.entries[1].kind, EntryKind::Note);
    let card = &r.entries[2];
    assert_eq!(card.kind, EntryKind::Card);
    assert_eq!(card.card_number.as_deref(), Some("4111"));
    assert_eq!(card.cardholder.as_deref(), Some("A B"));

    let identity = &r.entries[3];
    assert_eq!(identity.kind, EntryKind::Identity);
    assert_eq!(identity.doc_type.as_deref(), Some("passport"));
    assert_eq!(identity.doc_number.as_deref(), Some("X1234567"));
    assert_eq!(identity.doc_country.as_deref(), Some("GBR"));
    assert_eq!(identity.holder_name.as_deref(), Some("Ada Lovelace"));
}

// The per-row error contract covers the item type itself: an unknown number and
// a missing member each cost their own row, not the file. A type written as a
// string is still a type — Bitwarden-shaped exports come from many producers.
#[test]
fn bitwarden_reports_an_odd_item_type_per_row() {
    let json = br#"{"items":[
      {"type":1,"name":"GitHub","login":{"username":"octo"}},
      {"type":300,"name":"Odd"},
      {"name":"Typeless"},
      {"type":"2","name":"Stringly"}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert_eq!(r.entries.len(), 2);
    assert_eq!(r.entries[0].title, "GitHub");
    assert_eq!(r.entries[1].kind, EntryKind::Note);
    assert_eq!(r.entries[1].title, "Stringly");
    assert_eq!(r.errors.len(), 2);
    assert_eq!(r.errors[0].row, 2);
    assert!(r.errors[0].message.contains("300"));
    assert_eq!(r.errors[1].row, 3);
}

// A licence number is the only thing in a Bitwarden identity that says what the
// document is, so it also decides the type.
#[test]
fn bitwarden_reads_a_licence_number_as_a_driver_licence() {
    let json = br#"{"items":[
      {"type":4,"name":"Licence","identity":{"firstName":"Ada","middleName":"King","lastName":"Lovelace","licenseNumber":"D-99"}}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert!(r.errors.is_empty());
    let identity = &r.entries[0];
    assert_eq!(identity.doc_type.as_deref(), Some("driver_license"));
    assert_eq!(identity.doc_number.as_deref(), Some("D-99"));
    assert_eq!(identity.holder_name.as_deref(), Some("Ada King Lovelace"));
}

// The identity is written into Bitwarden's own members, so it comes back as the
// same document — bar the first/last split, which the full name absorbs again.
#[test]
fn round_trip_bitwarden_identity() {
    let entries = vec![
        ImportedEntry {
            kind: EntryKind::Identity,
            title: "Passport".into(),
            doc_type: Some("passport".into()),
            doc_number: Some("X1234567".into()),
            doc_country: Some("GBR".into()),
            holder_name: Some("ADA LOVELACE".into()),
            ..Default::default()
        },
        ImportedEntry {
            kind: EntryKind::Identity,
            title: "Licence".into(),
            doc_type: Some("driver_license".into()),
            doc_number: Some("D-99".into()),
            holder_name: Some("Mononym".into()),
            doc_categories: Some("AM, B".into()),
            ..Default::default()
        },
    ];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(out["items"][0]["type"], 4);
    assert_eq!(out["items"][0]["identity"]["passportNumber"], "X1234567");
    assert_eq!(out["items"][1]["identity"]["licenseNumber"], "D-99");

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// Bitwarden's custom fields are the extras: text and hidden are values a person
// typed (a hidden one stays concealed), boolean and linked are its own
// machinery and have nothing to carry.
#[test]
fn bitwarden_reads_text_and_hidden_fields_as_extras() {
    let json = br#"{"items":[
      {"type":4,"name":"Licence","identity":{"licenseNumber":"D-99"},"fields":[
        {"name":"Endorsements","value":"B, BE","type":0},
        {"name":"Restrictions","value":"01","type":1},
        {"name":"Favourite","value":"true","type":2},
        {"name":"Linked","value":"3","type":3},
        {"name":"","value":"","type":0},
        {"name":"Issuer note"}
      ]}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(
        r.entries[0].extra,
        vec![
            field("Endorsements", "B, BE"),
            concealed("Restrictions", "01"),
            // No type at all reads as text, and a value-less field is still a
            // label the user wrote.
            field("Issuer note", ""),
        ]
    );
}

// "Categories" is a licence's row and anyone's word. A licence gives a field of
// that name up to its categories; a login, or a passport — which has no such
// row to show it in — keeps it as the custom field it was.
#[test]
fn bitwarden_claims_categories_only_from_a_licence() {
    let json = br#"{"items":[
      {"type":1,"name":"Blog","login":{"username":"ada"},"fields":[
        {"name":"Categories","value":"news, essays","type":0}]},
      {"type":4,"name":"Passport","identity":{"passportNumber":"X1"},"fields":[
        {"name":"Categories","value":"ordinary","type":0}]},
      {"type":4,"name":"Licence","identity":{"licenseNumber":"D-99"},"fields":[
        {"name":"Categories","value":"AM, B","type":0}]}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);

    assert_eq!(
        r.entries[0].extra,
        vec![field("Categories", "news, essays")]
    );
    assert_eq!(r.entries[0].doc_categories, None);
    assert_eq!(r.entries[1].extra, vec![field("Categories", "ordinary")]);
    assert_eq!(r.entries[1].doc_categories, None);
    assert_eq!(r.entries[2].doc_categories.as_deref(), Some("AM, B"));
    assert!(r.entries[2].extra.is_empty());

    // And a login's own "Categories" survives our export and the way back.
    let back = parse(Format::Bitwarden, &to_bitwarden_json(&r.entries).unwrap());
    assert_eq!(back.entries, r.entries);
}

// Extras belong to no kind, so a login keeps them too — and comes back with the
// same pairs in the same order, a concealed one as a hidden field.
#[test]
fn round_trip_bitwarden_extras() {
    let entries = vec![ImportedEntry {
        kind: EntryKind::Login,
        title: "Acme".into(),
        username: Some("alice".into()),
        extra: vec![field("Account ID", "42"), concealed("Recovery PIN", "0000")],
        ..Default::default()
    }];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(out["items"][0]["fields"][0]["name"], "Account ID");
    assert_eq!(out["items"][0]["fields"][0]["type"], 0);
    assert_eq!(out["items"][0]["fields"][1]["value"], "0000");
    assert_eq!(out["items"][0]["fields"][1]["type"], 1);

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// An export of a vault with no extras never mentions custom fields.
#[test]
fn bitwarden_export_omits_fields_without_extras() {
    let entries = vec![ImportedEntry {
        kind: EntryKind::Note,
        title: "Wifi".into(),
        notes: Some("on the router".into()),
        ..Default::default()
    }];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(out["items"][0].get("fields").is_none());
}

#[test]
fn bitwarden_maps_fido2_credentials_onto_passkeys() {
    let json = br#"{"items":[
      {"type":1,"name":"Acme","login":{"username":"alice","fido2Credentials":[
        {"credentialId":"Y3JlZDE","keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256",
         "keyValue":"cGsx","rpId":"acme.test","rpName":"Acme","userHandle":"dWgx","userName":"alice",
         "userDisplayName":"Alice","counter":"7","discoverable":"true",
         "creationDate":"2024-01-01T00:00:00.000Z"},
        {"credentialId":"Y3JlZDI","keyValue":"cGsy","rpId":"other.test","userHandle":"dWgy",
         "userName":"bob","userDisplayName":"Bob"}
      ]}}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert!(r.errors.is_empty());
    let passkeys = &r.entries[0].passkeys;
    assert_eq!(passkeys.len(), 2);
    assert_eq!(
        passkeys[0],
        ImportedPasskey {
            credential_id: "Y3JlZDE".into(),
            rp_id: "acme.test".into(),
            rp_name: Some("Acme".into()),
            user_handle: "dWgx".into(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            private_key: "cGsx".into(),
            counter: 7,
            created_at: Some("2024-01-01T00:00:00.000Z".into()),
        }
    );
    // Optional fields absent: no rpName/creationDate, counter defaults to 0.
    assert_eq!(passkeys[1].credential_id, "Y3JlZDI");
    assert_eq!(passkeys[1].private_key, "cGsy");
    assert_eq!(passkeys[1].rp_name, None);
    assert_eq!(passkeys[1].created_at, None);
    assert_eq!(passkeys[1].counter, 0);
}

// An unusable credential — wrong algorithm, or missing its id / rp / key — is
// dropped on its own, one warning each; the login and its good passkey import,
// so the row is not an error.
#[test]
fn bitwarden_drops_unsupported_or_incomplete_passkeys() {
    let json = br#"{"items":[
      {"type":1,"name":"Acme","login":{"username":"alice","fido2Credentials":[
        {"credentialId":"a","keyAlgorithm":"RSA","keyValue":"k","rpId":"acme.test"},
        {"credentialId":"b","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"k","rpId":"acme.test"},
        {"credentialId":"c","rpId":"acme.test"},
        {"credentialId":"","keyValue":"k","rpId":"acme.test"},
        {"credentialId":"d","keyValue":"k"}
      ]}}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].username.as_deref(), Some("alice"));
    assert_eq!(r.entries[0].passkeys.len(), 1);
    assert_eq!(r.entries[0].passkeys[0].credential_id, "b");
    assert!(r.errors.is_empty());
    assert_eq!(r.warnings.len(), 4);
    assert!(r
        .warnings
        .iter()
        .all(|e| e.row == 1 && e.message.contains("passkey")));
}

// Bitwarden writes `counter` as a string; a numeric one is taken as-is rather
// than failing the whole file.
#[test]
fn bitwarden_accepts_a_numeric_passkey_counter() {
    let json = br#"{"items":[
      {"type":1,"name":"Acme","login":{"fido2Credentials":[
        {"credentialId":"a","keyValue":"k","rpId":"acme.test","counter":3}
      ]}}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert!(r.errors.is_empty());
    assert_eq!(r.entries[0].passkeys[0].counter, 3);
}

#[test]
fn bitwarden_login_without_fido2_credentials_has_no_passkeys() {
    let json = br#"{"items":[{"type":1,"name":"Acme","login":{"username":"alice"}}]}"#;
    let r = parse(Format::Bitwarden, json);
    assert!(r.errors.is_empty());
    assert!(r.entries[0].passkeys.is_empty());
}

#[test]
fn generic_csv_maps_by_header_aliases() {
    let csv = b"name,url,username,password,note\nGitHub,https://github.com,octo,pw,hello\n";
    let r = parse(Format::GenericCsv, csv);
    assert_eq!(r.entries.len(), 1);
    assert!(r.errors.is_empty());
    let e = &r.entries[0];
    assert_eq!(e.title, "GitHub");
    assert_eq!(e.username.as_deref(), Some("octo"));
    assert_eq!(e.password.as_deref(), Some("pw"));
    assert_eq!(e.notes.as_deref(), Some("hello"));
}

#[test]
fn browser_csv_maps_safari_headers() {
    let csv = b"Title,URL,Username,Password,Notes,OTPAuth\nMail,https://mail.com,me,secret,,SEED\n";
    let r = parse(Format::BrowserCsv, csv);
    assert_eq!(r.entries.len(), 1);
    let e = &r.entries[0];
    assert_eq!(e.title, "Mail");
    assert_eq!(e.url.as_deref(), Some("https://mail.com"));
    assert_eq!(e.otp.as_deref(), Some("SEED"));
}

// Apple's Passwords app writes the header above; its tile names it `apple`.
#[test]
fn from_name_resolves_apple_to_browser_csv() {
    assert_eq!(Format::from_name("apple"), Some(Format::BrowserCsv));
    assert_eq!(Format::from_name("Apple"), Some(Format::BrowserCsv));
}

#[test]
fn lastpass_csv_splits_logins_and_secure_notes() {
    let csv = b"url,username,password,totp,extra,name,grouping,fav\n\
        https://site.com,user,pw,SEED,,My Site,Personal,0\n\
        http://sn,,,,note body,My Note,Personal,0\n";
    let r = parse(Format::LastpassCsv, csv);
    assert_eq!(r.entries.len(), 2);
    assert_eq!(r.entries[0].kind, EntryKind::Login);
    assert_eq!(r.entries[0].tags, vec!["Personal".to_string()]);
    assert_eq!(r.entries[0].otp.as_deref(), Some("SEED"));
    assert_eq!(r.entries[1].kind, EntryKind::Note);
    assert_eq!(r.entries[1].notes.as_deref(), Some("note body"));
}

#[test]
fn keepass_csv_maps_group_to_tag() {
    let csv = b"Group,Title,Username,Password,URL,Notes,TOTP\n\
        Root/Web,GitHub,octo,pw,https://github.com,note,SEED\n";
    let r = parse(Format::KeepassCsv, csv);
    assert_eq!(r.entries.len(), 1);
    let e = &r.entries[0];
    assert_eq!(e.title, "GitHub");
    assert_eq!(e.tags, vec!["Web".to_string()]);
    assert_eq!(e.otp.as_deref(), Some("SEED"));
}

// A malformed/empty row is reported but never aborts the batch.
#[test]
fn malformed_row_does_not_abort_batch() {
    let csv = b"name,url,username,password\n\
        Good,https://a.com,u,p\n\
        ,,,\n\
        Also,https://b.com,u2,p2\n";
    let r = parse(Format::GenericCsv, csv);
    assert_eq!(r.entries.len(), 2);
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].row, 3); // the empty middle row
    assert_eq!(r.entries[0].title, "Good");
    assert_eq!(r.entries[1].title, "Also");
}

// Dry-run reports the would-be count and every row error without any side effect
// (the parser itself never writes — the command just skips the store on dry_run).
#[test]
fn dry_run_counts_match_parse() {
    let json = br#"{"items":[
      {"type":1,"name":"A","login":{"username":"a"}},
      {"type":9,"name":"bad"},
      {"type":1,"name":"B","login":{"username":"b"}}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert_eq!(r.entries.len(), 2); // imported_would_be
    assert_eq!(r.errors.len(), 1);
}

#[test]
fn sanitize_neutralizes_formula_cells() {
    assert_eq!(sanitize_cell("=cmd|'/c calc'"), "'=cmd|'/c calc'");
    assert_eq!(sanitize_cell("+1"), "'+1");
    assert_eq!(sanitize_cell("-1"), "'-1");
    assert_eq!(sanitize_cell("@x"), "'@x");
    assert_eq!(sanitize_cell("\treally"), "'\treally");
    assert_eq!(sanitize_cell("'literal"), "''literal");
    assert_eq!(sanitize_cell("safe"), "safe");
    assert_eq!(sanitize_cell(""), "");
    for cell in ["=x", "+x", "-x", "@x", "\tx", "\rx", "'=x", "''x"] {
        assert_eq!(unsanitize_cell(&sanitize_cell(cell)), cell);
    }
}

#[test]
fn csv_export_sanitizes_injection() {
    let entries = vec![ImportedEntry {
        kind: EntryKind::Login,
        title: "=HYPERLINK(\"http://evil\")".into(),
        username: Some("+44".into()),
        ..Default::default()
    }];
    let out = String::from_utf8(to_generic_csv(&entries).unwrap()).unwrap();
    assert!(out.contains("'=HYPERLINK"));
    assert!(out.contains("'+44"));
}

// Export -> import round-trips logins through both formats.
#[test]
fn round_trip_generic_csv() {
    let entries = vec![ImportedEntry {
        kind: EntryKind::Login,
        title: "=Acme".into(),
        username: Some("+neo".into()),
        password: Some("'=trinity".into()),
        url: Some("https://acme.test".into()),
        notes: Some("'@hi".into()),
        otp: Some("-SEED".into()),
        ..Default::default()
    }];
    let bytes = to_generic_csv(&entries).unwrap();
    let back = super::csv::GenericCsv.parse(&bytes);
    assert!(back.errors.is_empty());
    assert_eq!(back.entries.len(), 1);
    let e = &back.entries[0];
    assert_eq!(e.title, "=Acme");
    assert_eq!(e.username.as_deref(), Some("+neo"));
    assert_eq!(e.password.as_deref(), Some("'=trinity"));
    assert_eq!(e.notes.as_deref(), Some("'@hi"));
    assert_eq!(e.otp.as_deref(), Some("-SEED"));
}

#[test]
fn round_trip_bitwarden_json() {
    let entries = vec![
        ImportedEntry {
            kind: EntryKind::Login,
            title: "Acme".into(),
            username: Some("neo".into()),
            password: Some("trinity".into()),
            url: Some("https://acme.test".into()),
            otp: Some("SEED".into()),
            ..Default::default()
        },
        ImportedEntry {
            kind: EntryKind::Card,
            title: "Visa".into(),
            card_number: Some("4111".into()),
            card_cvc: Some("123".into()),
            cardholder: Some("Neo".into()),
            ..Default::default()
        },
    ];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let back = super::bitwarden::Bitwarden.parse(&bytes);
    assert!(back.errors.is_empty());
    assert_eq!(back.entries.len(), 2);
    assert_eq!(back.entries[0].username.as_deref(), Some("neo"));
    assert_eq!(back.entries[1].card_number.as_deref(), Some("4111"));
}

fn passkey() -> ImportedPasskey {
    ImportedPasskey {
        credential_id: "Y3JlZDE".into(),
        rp_id: "acme.test".into(),
        rp_name: Some("Acme".into()),
        user_handle: "dWgx".into(),
        user_name: "alice".into(),
        user_display_name: "Alice".into(),
        private_key: "cGsx".into(),
        counter: 42,
        created_at: Some("2024-01-01T00:00:00.000Z".into()),
    }
}

fn login_with_passkeys() -> Vec<ImportedEntry> {
    vec![ImportedEntry {
        kind: EntryKind::Login,
        title: "Acme".into(),
        username: Some("alice".into()),
        passkeys: vec![passkey()],
        ..Default::default()
    }]
}

#[test]
fn bitwarden_export_writes_fido2_credentials_with_the_supported_constants() {
    let bytes = to_bitwarden_json(&login_with_passkeys()).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let cred = &out["items"][0]["login"]["fido2Credentials"][0];
    assert_eq!(cred["keyType"], "public-key");
    assert_eq!(cred["keyAlgorithm"], "ECDSA");
    assert_eq!(cred["keyCurve"], "P-256");
    assert_eq!(cred["keyValue"], "cGsx");
    assert_eq!(cred["counter"], "42"); // a string, as Bitwarden writes it
    assert_eq!(cred["discoverable"], "true");
    assert_eq!(cred["creationDate"], "2024-01-01T00:00:00.000Z");
}

// No passkeys means no key at all, so a pre-passkey export is byte-identical.
#[test]
fn bitwarden_export_omits_fido2_credentials_without_passkeys() {
    let entries = vec![ImportedEntry {
        kind: EntryKind::Login,
        title: "Acme".into(),
        ..Default::default()
    }];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(out["items"][0]["login"].get("fido2Credentials").is_none());
    assert!(!String::from_utf8(bytes).unwrap().contains("fido2"));
}

#[test]
fn round_trip_bitwarden_passkeys() {
    let entries = login_with_passkeys();
    let bytes = to_bitwarden_json(&entries).unwrap();
    let back = super::bitwarden::Bitwarden.parse(&bytes);
    assert!(back.errors.is_empty());
    assert_eq!(back.entries[0].passkeys, entries[0].passkeys);
}

// A CXF item carries a list of credentials, so all five types can share one
// item. `creationAt` (Unix seconds) dates the passkeys on it.
#[test]
fn cxf_maps_every_credential_type_on_one_item() {
    let json = br#"{
      "version": {"major": 1, "minor": 0},
      "exporterRpId": "example.com", "exporterDisplayName": "Example", "timestamp": 1700000000,
      "accounts": [{"id": "YWNjdA", "username": "", "email": "", "collections": [], "items": [
        {"id": "aXRlbTE", "creationAt": 1700000000, "modifiedAt": 1700000000,
         "title": "GitHub", "favorite": false, "tags": ["Work"],
         "scope": {"urls": ["https://github.com"], "androidApps": []},
         "credentials": [
           {"type": "basic-auth",
            "username": {"fieldType": "string", "value": "octo"},
            "password": {"fieldType": "concealed-string", "value": "pw"}},
           {"type": "passkey", "credentialId": "Y3JlZDE", "rpId": "github.com",
            "username": "octo", "userDisplayName": "Octo", "userHandle": "dWgx",
            "key": "cGsx", "fido2Extensions": {}},
           {"type": "totp", "secret": "SEED", "period": 30, "digits": 6,
            "algorithm": "sha1", "issuer": "GitHub", "username": "octo"},
           {"type": "note", "content": {"fieldType": "string", "value": "body"}},
           {"type": "future-thing", "whatever": 1}
         ]},
        {"id": "aXRlbTI", "title": "Visa", "credentials": [
           {"type": "credit-card",
            "number": {"fieldType": "concealed-string", "value": "4111111111111111"},
            "fullName": {"fieldType": "string", "value": "A B"},
            "cardType": {"fieldType": "string", "value": "Visa"},
            "verificationNumber": {"fieldType": "concealed-string", "value": "123"},
            "expiryDate": {"fieldType": "year-month", "value": "2030-01"},
            "pin": {"fieldType": "concealed-string", "value": "1234"}}
         ]}
      ]}]
    }"#;
    let r = parse(Format::Cxf, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries.len(), 2);

    let login = &r.entries[0];
    assert_eq!(login.kind, EntryKind::Login);
    assert_eq!(login.title, "GitHub");
    assert_eq!(login.username.as_deref(), Some("octo"));
    assert_eq!(login.password.as_deref(), Some("pw"));
    assert_eq!(login.url.as_deref(), Some("https://github.com"));
    assert_eq!(login.otp.as_deref(), Some("SEED"));
    assert_eq!(login.notes.as_deref(), Some("body"));
    assert_eq!(login.tags, vec!["Work".to_string()]);
    assert_eq!(
        login.passkeys,
        vec![ImportedPasskey {
            credential_id: "Y3JlZDE".into(),
            rp_id: "github.com".into(),
            rp_name: None,
            user_handle: "dWgx".into(),
            user_name: "octo".into(),
            user_display_name: "Octo".into(),
            private_key: "cGsx".into(),
            counter: 0,
            // 1700000000 seconds, as the item dates it.
            created_at: Some("2023-11-14T22:13:20+00:00".into()),
        }]
    );

    let card = &r.entries[1];
    assert_eq!(card.kind, EntryKind::Card);
    assert_eq!(card.card_number.as_deref(), Some("4111111111111111"));
    assert_eq!(card.cardholder.as_deref(), Some("A B"));
    assert_eq!(card.card_month.as_deref(), Some("01"));
    assert_eq!(card.card_year.as_deref(), Some("2030"));
    assert_eq!(card.card_cvc.as_deref(), Some("123"));
}

// Nothing but passkeys: still a login, named after the credential since there
// is no basic-auth to name it.
// The shape Apple's Passwords hands over through credential exchange: the
// star is the item's own member, and the dates are Unix seconds.
#[test]
fn cxf_reads_the_items_own_favorite_flag() {
    let json = br#"{
      "version": {"major": 1, "minor": 0},
      "exporterRpId": "apple.com", "exporterDisplayName": "Apple Passwords", "timestamp": 1700000000,
      "accounts": [{"id": "Bw", "username": "me", "email": "me@example.com", "collections": [], "items": [
        {"id": "AQ", "creationAt": 1700000000, "modifiedAt": 1700000000, "title": "Starred", "favorite": true,
         "scope": {"urls": ["https://a.example"], "androidApps": []}, "tags": [],
         "credentials": [{"type": "basic-auth",
            "username": {"fieldType": "string", "value": "me"},
            "password": {"id": "cA", "fieldType": "concealed-string", "value": "pw"}}]},
        {"id": "Ag", "title": "Plain", "favorite": false,
         "credentials": [{"type": "note", "content": {"fieldType": "string", "value": "n"}}]},
        {"id": "Aw", "title": "Odd", "favorite": "yes",
         "credentials": [{"type": "note", "content": {"fieldType": "string", "value": "n"}}]}
      ]}]}"#;
    let r = parse(Format::Cxf, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let starred: Vec<(&str, bool)> = r
        .entries
        .iter()
        .map(|e| (e.title.as_str(), e.favorite))
        .collect();
    // Anything that is not a plain yes reads as no rather than failing the file.
    assert_eq!(
        starred,
        [("Starred", true), ("Plain", false), ("Odd", false)]
    );
    assert_eq!(r.entries[0].password.as_deref(), Some("pw"));
    assert_eq!(
        r.entries[0].created_at.as_deref(),
        Some("2023-11-14T22:13:20+00:00")
    );
}

#[test]
fn cxf_passkey_only_item_becomes_a_passkey_only_login() {
    let json = br#"{"version":{"major":1,"minor":0},"accounts":[{"items":[
      {"id":"aQ","title":"Acme","credentials":[
        {"type":"passkey","credentialId":"Y3JlZDE","rpId":"acme.test","username":"alice",
         "userDisplayName":"Alice","userHandle":"dWgx","key":"cGsx"}
      ]}
    ]}]}"#;
    let r = parse(Format::Cxf, json);
    assert!(r.errors.is_empty());
    let e = &r.entries[0];
    assert_eq!(e.kind, EntryKind::Login);
    assert_eq!(e.username.as_deref(), Some("alice"));
    assert_eq!(e.password, None);
    assert_eq!(e.passkeys.len(), 1);
    assert_eq!(e.passkeys[0].created_at, None); // no creationAt on the item
}

// An item whose only credential is a note is a note; an item with nothing we
// can map — an unknown type, or an `ssh-key` with no key in it — is a row
// error, numbered across accounts.
#[test]
fn cxf_maps_note_only_items_and_flags_unmappable_ones() {
    let json = br#"{"version":{"major":1,"minor":0},"accounts":[
      {"items":[{"id":"aQ","title":"Secret","credentials":[
        {"type":"note","content":{"fieldType":"string","value":"body"}}]}]},
      {"items":[{"id":"aQ","title":"Mystery","credentials":[{"type":"wifi"},{"type":"ssh-key"}]}]}
    ]}"#;
    let r = parse(Format::Cxf, json);
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].kind, EntryKind::Note);
    assert_eq!(r.entries[0].notes.as_deref(), Some("body"));
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].row, 2); // second item overall
}

// An item whose only credential is a passkey that cannot sign has nothing to
// import: one error for the row, and no warning left over to list it as
// imported as well.
#[test]
fn cxf_rejects_an_item_whose_only_passkey_is_incomplete_without_a_warning() {
    let json = br#"{"version":{"major":1,"minor":0},"accounts":[{"items":[
      {"id":"aQ","title":"Acme","credentials":[
        {"type":"passkey","rpId":"acme.test","username":"alice","key":"cGsx"}
      ]}
    ]}]}"#;
    let r = parse(Format::Cxf, json);
    assert!(r.entries.is_empty());
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].row, 1);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

// A passkey without an id, relying party or key cannot sign; it is dropped on
// its own and the item still imports.
#[test]
fn cxf_skips_a_bad_passkey_but_imports_the_item() {
    let json = br#"{"version":{"major":1,"minor":0},"accounts":[{"items":[
      {"id":"aQ","title":"Acme","credentials":[
        {"type":"basic-auth","username":{"fieldType":"string","value":"alice"}},
        {"type":"passkey","rpId":"acme.test","username":"alice","key":"cGsx"},
        {"type":"passkey","credentialId":"Y3JlZDI","rpId":"acme.test","key":"cGsy"}
      ]}
    ]}]}"#;
    let r = parse(Format::Cxf, json);
    assert_eq!(r.entries.len(), 1);
    assert_eq!(r.entries[0].username.as_deref(), Some("alice"));
    assert_eq!(r.entries[0].passkeys.len(), 1);
    assert_eq!(r.entries[0].passkeys[0].credential_id, "Y3JlZDI");
    assert!(r.errors.is_empty());
    assert_eq!(r.warnings.len(), 1);
    assert_eq!(r.warnings[0].row, 1);
    assert!(r.warnings[0].message.contains("passkey"));
}

// `creationAt` reaches us from JavaScript exporters as `1.5e9` — a whole number
// in exponent form. Reading it is the point; failing the document over it is not.
#[test]
fn cxf_reads_a_float_creation_date() {
    let json = br#"{"version":{"major":1,"minor":0},"accounts":[{"items":[
      {"id":"aQ","title":"Acme","creationAt":1.5e9,"credentials":[
        {"type":"passkey","credentialId":"Y3JlZDE","rpId":"acme.test","key":"cGsx"}
      ]}
    ]}]}"#;
    let r = parse(Format::Cxf, json);
    assert!(r.errors.is_empty());
    assert_eq!(r.entries.len(), 1);
    assert!(r.entries[0].passkeys[0]
        .created_at
        .as_deref()
        .is_some_and(|d| d.starts_with("2017-")));
}

// Older drafts wrote bare strings where 1.0 wraps values in an EditableField,
// and kept `urls` on the item rather than under `scope`.
#[test]
fn cxf_accepts_bare_field_values_and_item_level_urls() {
    let json = br#"{"version":{"major":1,"minor":0},"accounts":[{"items":[
      {"id":"aQ","title":"Acme","urls":["https://acme.test"],"credentials":[
        {"type":"basic-auth","username":"alice","password":"pw"}
      ]}
    ]}]}"#;
    let r = parse(Format::Cxf, json);
    assert!(r.errors.is_empty());
    assert_eq!(r.entries[0].username.as_deref(), Some("alice"));
    assert_eq!(r.entries[0].password.as_deref(), Some("pw"));
    assert_eq!(r.entries[0].url.as_deref(), Some("https://acme.test"));
}

#[test]
fn cxf_export_writes_a_version_1_0_document() {
    let bytes = to_cxf_json(&login_with_passkeys()).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(out["version"]["major"], 1);
    assert_eq!(out["version"]["minor"], 0);
    assert_eq!(out["exporterDisplayName"], crate::app::APP_NAME);
    assert_eq!(out["exporterRpId"], super::export::EXPORTER_RP_ID);
    assert!(out["timestamp"].is_i64());

    let creds = &out["accounts"][0]["items"][0]["credentials"];
    assert_eq!(creds[0]["type"], "basic-auth");
    // An absent value is an absent member, not an empty one.
    assert!(creds[0].get("password").is_none());
    assert_eq!(creds[1]["type"], "passkey");
    assert_eq!(creds[1]["credentialId"], "Y3JlZDE");
    assert_eq!(creds[1]["key"], "cGsx");
    assert_eq!(creds[1]["userHandle"], "dWgx");
}

// Export -> import round-trips everything CXF can carry. `counter` and
// `rp_name` have no home in the format, so they come back at their defaults.
#[test]
fn round_trip_cxf() {
    let entries = vec![
        ImportedEntry {
            kind: EntryKind::Login,
            title: "Acme".into(),
            username: Some("neo".into()),
            password: Some("trinity".into()),
            url: Some("https://acme.test".into()),
            notes: Some("hi".into()),
            otp: Some("SEED".into()),
            tags: vec!["Work".into()],
            passkeys: vec![passkey()],
            // CXF dates the item, and the passkeys on it with it — so the entry
            // needs a date of its own for there to be one to inherit.
            created_at: Some("2024-01-02T03:04:05+00:00".into()),
            ..Default::default()
        },
        ImportedEntry {
            kind: EntryKind::Card,
            title: "Visa".into(),
            notes: Some("spare".into()),
            card_number: Some("4111".into()),
            card_month: Some("01".into()),
            card_year: Some("2030".into()),
            card_cvc: Some("123".into()),
            cardholder: Some("Neo".into()),
            ..Default::default()
        },
        ImportedEntry {
            kind: EntryKind::Note,
            title: "Secret".into(),
            notes: Some("body".into()),
            ..Default::default()
        },
    ];
    let bytes = to_cxf_json(&entries).unwrap();
    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries.len(), 3);

    let expected: Vec<ImportedEntry> = entries
        .iter()
        .cloned()
        .map(|mut e| {
            for p in &mut e.passkeys {
                p.rp_name = None;
                p.counter = 0;
                // The passkey takes the item's date, which is the entry's.
                p.created_at = None;
            }
            e
        })
        .collect();
    let actual: Vec<ImportedEntry> = back
        .entries
        .into_iter()
        .map(|mut e| {
            for p in &mut e.passkeys {
                assert!(p.created_at.is_some());
                p.created_at = None;
            }
            e
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn from_name_resolves_cxf() {
    assert_eq!(Format::from_name("cxf"), Some(Format::Cxf));
    assert_eq!(Format::from_name("CXF"), Some(Format::Cxf));
    assert_eq!(Format::from_name("fido"), Some(Format::Cxf));
    assert_eq!(Format::from_name("nope"), None);
}

// Both formats are JSON objects, so the sniff has to look inside: CXF declares
// a `version` object and an `accounts` array, Bitwarden neither.
#[test]
fn detect_tells_cxf_from_bitwarden_json() {
    let cxf = br#"{"version":{"major":1,"minor":0},"accounts":[]}"#;
    assert_eq!(detect("export.json", cxf), Some(Format::Cxf));
    assert_eq!(detect("noext", cxf), Some(Format::Cxf));
    assert_eq!(
        detect("bw.json", br#"{"encrypted":false,"items":[]}"#),
        Some(Format::Bitwarden)
    );
    // `accounts` alone (or an unparseable file) is not enough.
    assert_eq!(
        detect("x.json", br#"{"accounts":[]}"#),
        Some(Format::Bitwarden)
    );
    assert_eq!(detect("broken.json", b"{not json"), Some(Format::Bitwarden));
}

// Enpass and Bitwarden both write `items` and `folders`; an Enpass item is told
// by the `category` (or `template_type`) it names, which no Bitwarden item has.
#[test]
fn detect_tells_enpass_from_bitwarden_json() {
    let enpass = br#"{"folders":[],"items":[{"category":"login","title":"x","fields":[]}]}"#;
    assert_eq!(detect("export.json", enpass), Some(Format::Enpass));
    assert_eq!(detect("noext", enpass), Some(Format::Enpass));
    let templated = br#"{"items":[{"template_type":"login.default","title":"x"}]}"#;
    assert_eq!(detect("export.json", templated), Some(Format::Enpass));
    assert_eq!(
        detect("bw.json", br#"{"items":[{"type":1,"name":"x"}]}"#),
        Some(Format::Bitwarden)
    );
    assert_eq!(Format::from_name("enpass"), Some(Format::Enpass));
    assert_eq!(Format::from_name("Enpass"), Some(Format::Enpass));
}

// The authenticator apps' files: Aegis by its `header` and `db`, 2FAS by its
// name or its `services`, and Google's transfer by the links themselves.
#[test]
fn detect_tells_the_authenticator_exports_apart() {
    let aegis = br#"{"version":1,"header":{"slots":null},"db":{"entries":[]}}"#;
    assert_eq!(detect("aegis-export.json", aegis), Some(Format::Aegis));
    let sealed = br#"{"version":1,"header":{"slots":[]},"db":"AAAA"}"#;
    assert_eq!(detect("aegis.json", sealed), Some(Format::Aegis));
    let twofas = br#"{"services":[],"schemaVersion":4}"#;
    assert_eq!(detect("backup.json", twofas), Some(Format::TwoFas));
    assert_eq!(detect("2fas-backup.2fas", b"{}"), Some(Format::TwoFas));
    assert_eq!(
        detect("codes.txt", b"otpauth-migration://offline?data=AA"),
        Some(Format::GoogleAuthenticator)
    );
    assert_eq!(
        Format::from_name("google"),
        Some(Format::GoogleAuthenticator)
    );
    assert_eq!(Format::from_name("2fas"), Some(Format::TwoFas));
    assert_eq!(Format::from_name("Aegis"), Some(Format::Aegis));
    assert!(Format::Aegis.attaches_codes());
    assert!(!Format::Bitwarden.attaches_codes());
}

// A password's spaces are the password: no CSV dialect trims them, and one
// made of spaces alone is still a password. Only an empty cell is absent.
#[test]
fn csv_passwords_keep_their_spaces() {
    let generic = b"name,username,password\nA, octo , secret \nB,octo,   \nC,octo,\n";
    for fmt in [Format::GenericCsv, Format::BrowserCsv] {
        let r = parse(fmt, generic);
        assert_eq!(r.entries.len(), 3, "{fmt:?}");
        assert_eq!(r.entries[0].username.as_deref(), Some("octo"), "{fmt:?}");
        assert_eq!(
            r.entries[0].password.as_deref(),
            Some(" secret "),
            "{fmt:?}"
        );
        assert_eq!(r.entries[1].password.as_deref(), Some("   "), "{fmt:?}");
        assert_eq!(r.entries[2].password, None, "{fmt:?}");
    }

    let onepassword = b"Title,Url,Username,Password\nA,, octo , secret \nB,,octo,   \nC,,octo,\n";
    let r = parse(Format::OnepasswordCsv, onepassword);
    assert_eq!(r.entries.len(), 3);
    assert_eq!(r.entries[0].username.as_deref(), Some("octo"));
    assert_eq!(r.entries[0].password.as_deref(), Some(" secret "));
    assert_eq!(r.entries[1].password.as_deref(), Some("   "));
    assert_eq!(r.entries[2].password, None);

    let lastpass = b"url,username,password,totp,extra,name,grouping,fav\n\
https://a.example,octo, secret ,,,A,,0\n";
    let r = parse(Format::LastpassCsv, lastpass);
    assert_eq!(r.entries[0].password.as_deref(), Some(" secret "));

    let keepass = b"Group,Title,Username,Password,URL,Notes\nRoot,A,octo, secret ,,\n";
    let r = parse(Format::KeepassCsv, keepass);
    assert_eq!(r.entries[0].password.as_deref(), Some(" secret "));

    // Rowel's own sheet, through the export and back.
    let entries = vec![
        ImportedEntry {
            kind: EntryKind::Login,
            title: "A".into(),
            password: Some(" secret ".into()),
            ..Default::default()
        },
        ImportedEntry {
            kind: EntryKind::Ssh,
            title: "K".into(),
            ssh_private_key: Some("KEY".into()),
            ssh_passphrase: Some(" pass ".into()),
            ..Default::default()
        },
    ];
    let r = parse(Format::GenericCsv, &to_generic_csv(&entries).unwrap());
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries[0].password.as_deref(), Some(" secret "));
    assert_eq!(r.entries[1].ssh_passphrase.as_deref(), Some(" pass "));
}

// 1Password's sheet is logins only; the star and the tags it carries are read,
// which the generic mapper would have dropped. An archived item is a live one.
#[test]
fn onepassword_csv_reads_logins_with_tags_and_the_star() {
    let csv = b"Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
GitHub,https://github.com,octo,pw,otpauth://totp/GitHub?secret=ABC,true,,\"dev, work\",hello\n\
Old,https://old.example,octo,pw2,,,true,,\n\
,https://untitled.example,,pw3,,false,,one;two,\n";
    // The tile's one format takes the CSV as well as the archive, and a
    // dropped sheet is told by the column only 1Password writes.
    assert_eq!(Format::from_name("1password"), Some(Format::Onepassword));
    assert_eq!(detect("export.csv", csv), Some(Format::OnepasswordCsv));
    assert_eq!(
        parse(Format::Onepassword, csv),
        parse(Format::OnepasswordCsv, csv)
    );
    let r = parse(Format::OnepasswordCsv, csv);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries.len(), 3);
    let e = &r.entries[0];
    assert_eq!(e.kind, EntryKind::Login);
    assert_eq!(e.title, "GitHub");
    assert_eq!(e.username.as_deref(), Some("octo"));
    assert_eq!(e.password.as_deref(), Some("pw"));
    assert_eq!(e.url.as_deref(), Some("https://github.com"));
    assert_eq!(e.otp.as_deref(), Some("otpauth://totp/GitHub?secret=ABC"));
    assert_eq!(e.notes.as_deref(), Some("hello"));
    assert!(e.favorite);
    assert_eq!(e.tags, vec!["dev".to_string(), "work".to_string()]);

    assert_eq!(r.entries[1].title, "Old");
    assert!(!r.entries[1].favorite);
    assert!(r.entries[1].tags.is_empty());

    let untitled = &r.entries[2];
    assert_eq!(untitled.title, "https://untitled.example");
    assert!(!untitled.favorite);
    assert_eq!(untitled.tags, vec!["one".to_string(), "two".to_string()]);
}

// Slots are filled by field type, never by label — Enpass labels are in the
// user's language. What has no slot stays as an extra, concealed when Enpass
// flagged it; sections and app associations are machinery and are dropped.
#[test]
fn enpass_maps_a_login_by_field_type() {
    let json = r#"{"folders":[],"items":[
      {"archived":0,"category":"login","createdAt":1577093622,"favorite":1,
       "fields":[
         {"label":"Nom d'utilisateur","type":"username","value":"octo","sensitive":0,"deleted":0},
         {"label":"E-mail","type":"email","value":"octo@example.com"},
         {"label":"Mot de passe","type":"password","value":"now","sensitive":1,
          "value_updated_at":1700000000,
          "history":[{"updated_at":1600000000,"value":"older"},{"updated_at":1650000000,"value":"old"},{"updated_at":1,"value":""}]},
         {"label":"Site web","type":"url","value":"https://github.com"},
         {"label":"Autre site","type":"url","value":"https://gist.github.com"},
         {"label":"Code à usage unique","type":"totp","value":"JBSWY3DPEHPK3PXP"},
         {"label":"Sécurité","type":"section","value":""},
         {"label":"Question","type":"text","value":"First pet?"},
         {"label":"Réponse","type":"password","value":"rex","sensitive":1},
         {"label":"Vide","type":"text","value":""},
         {"label":"Supprimé","type":"text","value":"gone","deleted":1},
         {"label":"Android","type":".Android#","value":"com.github.android"}
       ],
       "folders":[],"note":"the note","template_type":"login.default","title":"GitHub",
       "trashed":0,"updated_at":1700000001,"uuid":"a"}
    ]}"#
    .as_bytes();
    let r = parse(Format::Enpass, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries.len(), 1);
    let e = &r.entries[0];
    assert_eq!(e.kind, EntryKind::Login);
    assert_eq!(e.title, "GitHub");
    assert_eq!(e.username.as_deref(), Some("octo"));
    assert_eq!(e.email.as_deref(), Some("octo@example.com"));
    assert_eq!(e.password.as_deref(), Some("now"));
    assert_eq!(e.url.as_deref(), Some("https://github.com"));
    assert_eq!(e.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(e.notes.as_deref(), Some("the note"));
    assert!(e.favorite);
    assert_eq!(e.created_at.as_deref(), Some("2019-12-23T09:33:42+00:00"));
    assert_eq!(e.updated_at.as_deref(), Some("2023-11-14T22:13:21+00:00"));
    assert_eq!(
        e.password_updated_at.as_deref(),
        Some("2023-11-14T22:13:20+00:00")
    );
    // Newest first, the blank one dropped.
    assert_eq!(e.password_history.len(), 2);
    assert_eq!(e.password_history[0].password, "old");
    assert_eq!(
        e.password_history[0].replaced_at,
        "2022-04-15T05:20:00+00:00"
    );
    assert_eq!(e.password_history[1].password, "older");
    // Every website is the login's, the first one first.
    assert_eq!(
        e.websites,
        vec![site("https://github.com"), site("https://gist.github.com")]
    );
    assert_eq!(
        e.extra,
        vec![field("Question", "First pet?"), concealed("Réponse", "rex")]
    );
}

#[test]
fn enpass_maps_cards_notes_and_folders() {
    let json = br#"{
      "folders":[
        {"title":"Work","uuid":"f1","parent_uuid":""},
        {"title":"Banks","uuid":"f2","parent_uuid":"f1"},
        {"title":"Orphan","uuid":"f3","parent_uuid":"ghost"},
        {"title":"Ping","uuid":"f4","parent_uuid":"f5"},
        {"title":"Pong","uuid":"f5","parent_uuid":"f4"}
      ],
      "items":[
        {"category":"creditcard","title":"Visa","folders":["f2","missing"],"fields":[
          {"label":"Cardholder","type":"ccName","value":"Ada Lovelace"},
          {"label":"Type","type":"ccType","value":"Visa"},
          {"label":"Number","type":"ccNumber","value":"4111111111111111","sensitive":1},
          {"label":"CVC","type":"ccCvc","value":"123","sensitive":1},
          {"label":"PIN","type":"ccPin","value":"9876","sensitive":1},
          {"label":"Expiry date","type":"ccExpiry","value":"09/28"},
          {"label":"Valid from","type":"ccValidfrom","value":"09/23"},
          {"label":"Bank","type":"ccBankname","value":"Lloyds"}
        ]},
        {"category":"note","title":"Wifi","note":"body","folders":["f1","f3","f4"],"fields":[
          {"label":"SSID","type":"text","value":"home"},
          {"label":"Key","type":"password","value":"hunter2","sensitive":1}
        ]},
        {"category":"creditcard","title":"Odd","fields":[
          {"label":"Expiry date","type":"ccExpiry","value":"sometime"}
        ]}
      ]}"#;
    let r = parse(Format::Enpass, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries.len(), 3);

    let card = &r.entries[0];
    assert_eq!(card.kind, EntryKind::Card);
    assert_eq!(card.cardholder.as_deref(), Some("Ada Lovelace"));
    assert_eq!(card.card_number.as_deref(), Some("4111111111111111"));
    assert_eq!(card.card_cvc.as_deref(), Some("123"));
    assert_eq!(card.card_pin.as_deref(), Some("9876"));
    assert_eq!(card.card_month.as_deref(), Some("09"));
    assert_eq!(card.card_year.as_deref(), Some("2028"));
    assert_eq!(card.tags, vec!["Work/Banks".to_string()]);
    assert_eq!(
        card.extra,
        vec![
            field("Type", "Visa"),
            field("Valid from", "09/23"),
            field("Bank", "Lloyds"),
        ]
    );

    let note = &r.entries[1];
    assert_eq!(note.kind, EntryKind::Note);
    assert_eq!(note.notes.as_deref(), Some("body"));
    // A parent the file never lists ends the path, and so does one already on
    // it (a two-folder cycle): the child keeps its name either way.
    assert_eq!(
        note.tags,
        vec![
            "Work".to_string(),
            "Orphan".to_string(),
            "Pong/Ping".to_string()
        ]
    );
    assert_eq!(
        note.extra,
        vec![field("SSID", "home"), concealed("Key", "hunter2")]
    );

    // An expiry that does not split stays as the labelled text it was.
    let odd = &r.entries[2];
    assert!(odd.card_month.is_none());
    assert_eq!(odd.extra, vec![field("Expiry date", "sometime")]);
}

// An item's files are not brought over; the item is, and its row carries a
// warning — not an error, which would count it as skipped — so the user keeps
// the export rather than trusting a clean-looking import.
#[test]
fn enpass_reports_an_item_whose_attachments_are_left_behind() {
    let json = br#"{"items":[
      {"category":"note","title":"Scan","note":"body","attachments":[
        {"name":"passport.pdf","data":"AAAA","size":3},
        {"name":"back.jpg","data":"BBBB","size":3}]},
      {"category":"note","title":"Plain","note":"body","attachments":[]},
      {"category":"note","title":"Nulled","note":"body","attachments":null}
    ]}"#;
    let r = parse(Format::Enpass, json);
    assert_eq!(r.entries.len(), 3);
    assert_eq!(r.entries[0].title, "Scan");
    assert!(r.errors.is_empty());
    assert_eq!(r.warnings.len(), 1);
    assert_eq!(r.warnings[0].row, 1);
    assert!(r.warnings[0]
        .message
        .starts_with("2 attachment(s) not imported"));
}

// Enpass migration tooling writes `null` where a list is empty — `fields`,
// an item's `folders`, a password's `history`, even the top-level `folders`.
// One such member reads as empty; it never costs the other items.
#[test]
fn enpass_reads_a_null_list_as_empty() {
    let json = br#"{"folders":null,"items":[
      {"category":"login","title":"GitHub","folders":null,"fields":[
        {"label":"Username","type":"username","value":"octo"},
        {"label":"Password","type":"password","value":"pw","history":null}]},
      {"category":"note","title":"Blank","note":"body","fields":null},
      {"category":"login","title":"Also fine","fields":[
        {"label":"Password","type":"password","value":"pw2"}]}
    ]}"#;
    let r = parse(Format::Enpass, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries.len(), 3);
    assert_eq!(r.entries[0].username.as_deref(), Some("octo"));
    assert!(r.entries[0].password_history.is_empty());
    assert_eq!(r.entries[1].kind, EntryKind::Note);
    assert!(r.entries[1].extra.is_empty());
    assert_eq!(r.entries[2].password.as_deref(), Some("pw2"));
    assert_eq!(parse(Format::Enpass, br#"{"items":null}"#).entries.len(), 0);
}

// Enpass writes a document date in the user's own pattern. It is stored only
// when the order is beyond doubt; a date that reads two ways is left alone.
#[test]
fn enpass_reads_a_document_date_only_when_its_order_is_plain() {
    use super::enpass::iso_date;
    assert_eq!(iso_date("1987-06-25").as_deref(), Some("1987-06-25"));
    assert_eq!(iso_date("1987/6/5").as_deref(), Some("1987-06-05"));
    assert_eq!(iso_date("25/06/1987").as_deref(), Some("1987-06-25"));
    assert_eq!(iso_date("06/25/1987").as_deref(), Some("1987-06-25"));
    assert_eq!(iso_date("25.06.1987").as_deref(), Some("1987-06-25"));
    assert_eq!(iso_date(" 3/3/2021 ").as_deref(), Some("2021-03-03"));
    assert_eq!(iso_date("01/06/1987"), None);
    assert_eq!(iso_date("25/06/87"), None);
    assert_eq!(iso_date("32/01/1987"), None);
    assert_eq!(iso_date("1987-13-01"), None);
    assert_eq!(iso_date("sometime"), None);
}

// The shape of the file Enpass 6 actually writes (no `folders` member at all,
// every template field present whether filled or not): a driving licence is
// the app's identity kind, filled by the template's English labels, with the
// fields the app has no slot for kept as extras; Enpass's own "identity" (a
// person, not a document) has no password and stays a note.
#[test]
fn enpass_reads_a_driving_licence_as_an_identity() {
    let json = br#"{"items":[
      {"archived":0,"auto_submit":1,"category":"license","category_name":"License",
       "createdAt":1791803738,"favorite":0,"field_updated_at":1791803738,
       "icon":{"fav":"","image":{"file":"misc/license"},"type":1,"uuid":""},
       "note":"","subtitle":"345675454","template_type":"license.driving","title":"Driving license",
       "trashed":0,"updated_at":1791803738,"uuid":"l1","fields":[
        {"deleted":0,"label":"Number","order":1,"sensitive":0,"type":"numeric","uid":0,"updated_at":1791803738,"value":"345675454","value_updated_at":1791803738},
        {"label":"Name","order":2,"sensitive":0,"type":"text","value":"Ada Lovelace"},
        {"label":"Gender","order":3,"sensitive":0,"type":"text","value":"Female"},
        {"label":"Birth date","order":4,"sensitive":0,"type":"date","value":"25/06/1987"},
        {"label":"Address","order":5,"sensitive":0,"type":"text","value":"1 Main St"},
        {"label":"Height","order":6,"sensitive":0,"type":"text","value":""},
        {"label":"Class","order":7,"sensitive":0,"type":"text","value":"B"},
        {"label":"Restrictions","order":8,"sensitive":0,"type":"text","value":""},
        {"label":"State","order":9,"sensitive":0,"type":"text","value":""},
        {"label":"Country","order":10,"sensitive":0,"type":"text","value":"GB"},
        {"label":"Expiry date","order":11,"sensitive":0,"type":"date","value":""},
        {"label":"Issued on","order":12,"sensitive":0,"type":"date","value":"01/06/2020"},
        {"label":"If lost, call","order":13,"sensitive":0,"type":"phone","value":""}]},
      {"category":"identity","template_type":"identity.default","title":"Me","fields":[
        {"label":"First name","type":"text","value":"Ada"},
        {"label":"Last name","type":"text","value":"Lovelace"},
        {"label":"HOME ADDRESS","type":"section","value":""},
        {"label":"Street","type":"text","value":""}]}
    ]}"#;
    let r = parse(Format::Enpass, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries.len(), 2);

    let licence = &r.entries[0];
    assert_eq!(licence.kind, EntryKind::Identity);
    assert_eq!(licence.doc_type.as_deref(), Some("driver_license"));
    assert_eq!(licence.doc_number.as_deref(), Some("345675454"));
    assert_eq!(licence.holder_name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(licence.doc_sex.as_deref(), Some("Female"));
    assert_eq!(licence.doc_birth_date.as_deref(), Some("1987-06-25"));
    assert_eq!(licence.doc_country.as_deref(), Some("GB"));
    assert_eq!(licence.doc_categories.as_deref(), Some("B"));
    // `01/06/2020` could be June or January: it stays a labelled extra rather
    // than a date the expiry warning would misread.
    assert!(licence.doc_issue_date.is_none());
    assert!(licence.doc_expiry_date.is_none());
    assert_eq!(
        licence.extra,
        vec![
            field("Address", "1 Main St"),
            field("Issued on", "01/06/2020"),
        ]
    );

    let me = &r.entries[1];
    assert_eq!(me.kind, EntryKind::Note);
    assert_eq!(
        me.extra,
        vec![field("First name", "Ada"), field("Last name", "Lovelace")]
    );
}

// A template the app has no kind for is a login when it holds a password and a
// note otherwise; a `password` item is a login; a passport is an identity; the
// trash stays in the trash; an item with nothing to call it by is one bad row.
#[test]
fn enpass_sorts_other_templates_and_skips_the_trash() {
    let json = br#"{"items":[
      {"category":"password","title":"Door code","fields":[
        {"label":"Password","type":"password","value":"1234"}]},
      {"category":"computer","template_type":"computer.ftp","title":"FTP","fields":[
        {"label":"Server","type":"text","value":"ftp.example"},
        {"label":"Password","type":"password","value":"hunter2"},
        {"label":"URL","type":"url","value":"ftp://ftp.example"}]},
      {"category":"travel","template_type":"travel.passport","title":"Passport","fields":[
        {"label":"Number","type":"text","value":"X1234567"},
        {"label":"Nationality","type":"text","value":"British"},
        {"label":"Place of issue","type":"text","value":"London"},
        {"label":"Expiry date","type":"date","value":"2030-01-01"}]},
      {"category":"license","template_type":"license.hunting","title":"Hunting","fields":[
        {"label":"Permit","type":"text","value":"HP-7"}]},
      {"category":"login","title":"Gone","trashed":1,"fields":[
        {"label":"Password","type":"password","value":"pw"}]},
      {"category":"login","title":"","fields":[
        {"label":"Website","type":"url","value":"https://untitled.example"}]},
      {"category":"note","title":"","fields":[]}
    ]}"#;
    let r = parse(Format::Enpass, json);
    assert_eq!(r.entries.len(), 5);
    assert_eq!(r.entries[0].kind, EntryKind::Login);
    assert_eq!(r.entries[0].password.as_deref(), Some("1234"));

    let ftp = &r.entries[1];
    assert_eq!(ftp.kind, EntryKind::Login);
    assert_eq!(ftp.password.as_deref(), Some("hunter2"));
    assert_eq!(ftp.url.as_deref(), Some("ftp://ftp.example"));
    assert_eq!(ftp.extra, vec![field("Server", "ftp.example")]);

    let passport = &r.entries[2];
    assert_eq!(passport.kind, EntryKind::Identity);
    assert_eq!(passport.doc_type.as_deref(), Some("passport"));
    assert_eq!(passport.doc_number.as_deref(), Some("X1234567"));
    assert_eq!(passport.doc_nationality.as_deref(), Some("British"));
    assert_eq!(passport.doc_authority.as_deref(), Some("London"));
    assert_eq!(passport.doc_expiry_date.as_deref(), Some("2030-01-01"));
    assert!(passport.extra.is_empty());

    // A licence that is not a driving one is not an ID document.
    let hunting = &r.entries[3];
    assert_eq!(hunting.kind, EntryKind::Note);
    assert_eq!(hunting.extra, vec![field("Permit", "HP-7")]);

    // A login with no title is called after its site.
    assert_eq!(r.entries[4].title, "https://untitled.example");
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].row, 7);
}

// A template that is one of the app's is that template's item: its keys are
// filled by a field's type or English label, in the template's order and of
// its types, under Enpass's labels; a field Enpass concealed stays concealed,
// a date is a day, and every other filled-in field follows as it would on a
// note. A template with no equivalent is still a note.
#[test]
fn enpass_reads_the_templates_the_app_has_as_its_items() {
    let json = br#"{"items":[
      {"category":"finance","template_type":"finance.bankaccount","title":"Lloyds","note":"joint",
       "favorite":1,"createdAt":1650000000,"fields":[
        {"label":"Bank name","type":"text","value":"Lloyds"},
        {"label":"Account holder","type":"text","value":"Ada Lovelace"},
        {"label":"Account type","type":"text","value":"Savings"},
        {"label":"Account number","type":"numeric","value":"12345678"},
        {"label":"IBAN","type":"text","value":"GB33BUKB20201555555555","sensitive":1},
        {"label":"SWIFT","type":"text","value":"LOYDGB2L"},
        {"label":"Routing number","type":"text","value":""},
        {"label":"PIN","type":"pin","value":"1234","sensitive":1},
        {"label":"Login","type":"username","value":"ada"},
        {"label":"Password","type":"password","value":"pw","sensitive":1},
        {"label":"Website","type":"url","value":"https://lloyds.example"},
        {"label":"Branch phone","type":"phone","value":"+44 20 7626 1500"}]},
      {"category":"computer","template_type":"computer.wifi","title":"Home","fields":[
        {"label":"SSID","type":"text","value":"home"},
        {"label":"Password","type":"password","value":"hunter2","sensitive":1},
        {"label":"Security","type":"text","value":"WPA2"},
        {"label":"Admin URL","type":"url","value":"http://192.168.0.1"}]},
      {"category":"license","template_type":"license.software","title":"IDE","fields":[
        {"label":"Version","type":"text","value":"2024.1"},
        {"label":"License key","type":"text","value":"ABCD-EFGH"},
        {"label":"Licensed to","type":"text","value":"Ada"},
        {"label":"Email","type":"email","value":"ada@example.com"},
        {"label":"Purchase date","type":"date","value":"25/06/2020"},
        {"label":"Order number","type":"text","value":"42"}]},
      {"category":"computer","template_type":"computer.database","title":"Prod DB","fields":[
        {"label":"Type","type":"text","value":"PostgreSQL"},
        {"label":"Server","type":"text","value":"db.example"},
        {"label":"Port","type":"numeric","value":"5432"},
        {"label":"Database","type":"text","value":"app"},
        {"label":"Username","type":"username","value":"app"},
        {"label":"Password","type":"password","value":"s3cret"},
        {"label":"SID","type":"text","value":"ORCL"}]},
      {"category":"finance","template_type":"finance.insurance","title":"Policy","fields":[
        {"label":"Policy number","type":"text","value":"P-1"}]}
    ]}"#;
    let r = parse(Format::Enpass, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries.len(), 5);

    let bank = &r.entries[0];
    assert_eq!(bank.kind, EntryKind::Custom);
    assert_eq!(bank.template.as_deref(), Some("bank_account"));
    assert_eq!(bank.title, "Lloyds");
    assert_eq!(bank.notes.as_deref(), Some("joint"));
    assert!(bank.favorite);
    assert_eq!(
        bank.created_at.as_deref(),
        Some("2022-04-15T05:20:00+00:00")
    );
    assert_eq!(
        rows(&bank.extra),
        [
            (Some("bank_name"), "Bank name", "Lloyds", FIELD_TEXT, false),
            (
                Some("account_holder"),
                "Account holder",
                "Ada Lovelace",
                FIELD_TEXT,
                false
            ),
            (
                Some("account_number"),
                "Account number",
                "12345678",
                FIELD_SECRET,
                true
            ),
            (
                Some("iban"),
                "IBAN",
                "GB33BUKB20201555555555",
                FIELD_SECRET,
                true
            ),
            (Some("swift"), "SWIFT", "LOYDGB2L", FIELD_TEXT, false),
            (Some("pin"), "PIN", "1234", FIELD_SECRET, true),
            (
                Some("phone"),
                "Branch phone",
                "+44 20 7626 1500",
                FIELD_PHONE,
                false
            ),
            (
                Some("website"),
                "Website",
                "https://lloyds.example",
                FIELD_URL,
                false
            ),
            (None, "Account type", "Savings", FIELD_TEXT, false),
            (None, "Login", "ada", FIELD_TEXT, false),
            (None, "Password", "pw", FIELD_SECRET, true),
        ]
    );

    let wifi = &r.entries[1];
    assert_eq!(wifi.kind, EntryKind::Custom);
    assert_eq!(wifi.template.as_deref(), Some("wifi"));
    assert_eq!(
        rows(&wifi.extra),
        [
            (Some("ssid"), "SSID", "home", FIELD_TEXT, false),
            (Some("password"), "Password", "hunter2", FIELD_SECRET, true),
            (Some("security"), "Security", "WPA2", FIELD_TEXT, false),
            (None, "Admin URL", "http://192.168.0.1", FIELD_URL, false),
        ]
    );

    let licence = &r.entries[2];
    assert_eq!(licence.kind, EntryKind::Custom);
    assert_eq!(licence.template.as_deref(), Some("software_license"));
    assert_eq!(
        rows(&licence.extra),
        [
            (
                Some("license_key"),
                "License key",
                "ABCD-EFGH",
                FIELD_SECRET,
                true
            ),
            (Some("licensed_to"), "Licensed to", "Ada", FIELD_TEXT, false),
            (
                Some("email"),
                "Email",
                "ada@example.com",
                FIELD_EMAIL,
                false
            ),
            (
                Some("purchase_date"),
                "Purchase date",
                "2020-06-25",
                FIELD_DATE,
                false
            ),
            (Some("version"), "Version", "2024.1", FIELD_TEXT, false),
            (None, "Order number", "42", FIELD_TEXT, false),
        ]
    );

    let db = &r.entries[3];
    assert_eq!(db.kind, EntryKind::Custom);
    assert_eq!(db.template.as_deref(), Some("database"));
    assert_eq!(
        rows(&db.extra),
        [
            (Some("db_type"), "Type", "PostgreSQL", FIELD_TEXT, false),
            (Some("host"), "Server", "db.example", FIELD_TEXT, false),
            (Some("port"), "Port", "5432", FIELD_TEXT, false),
            (Some("database"), "Database", "app", FIELD_TEXT, false),
            (Some("username"), "Username", "app", FIELD_TEXT, false),
            (Some("password"), "Password", "s3cret", FIELD_SECRET, true),
            (None, "SID", "ORCL", FIELD_TEXT, false),
        ]
    );

    let policy = &r.entries[4];
    assert_eq!(policy.kind, EntryKind::Note);
    assert_eq!(policy.template, None);
    assert_eq!(policy.extra, vec![field("Policy number", "P-1")]);
}

#[test]
fn detect_by_extension_and_content() {
    assert_eq!(detect("export.json", b"{}"), Some(Format::Bitwarden));
    assert_eq!(
        detect(
            "lp.csv",
            b"url,username,password,totp,extra,name,grouping,fav\n"
        ),
        Some(Format::LastpassCsv)
    );
    assert_eq!(
        detect("kp.csv", b"Group,Title,Username,Password,URL\n"),
        Some(Format::KeepassCsv)
    );
    assert_eq!(
        detect("x.csv", b"name,url,username,password\n"),
        Some(Format::GenericCsv)
    );
    // An `otpauth` column alone is not 1Password's sheet: the rest of this
    // header only the generic aliases read.
    assert_eq!(
        detect("x.csv", b"name,website,login,pass,otpauth\n"),
        Some(Format::GenericCsv)
    );
    // Nor is `title` with `otpauth`: the 1Password reader wants 1Password's
    // exact `url`, `username` and `password`, and would drop these columns.
    assert_eq!(
        detect("x.csv", b"title,website,login,pass,otpauth\n"),
        Some(Format::GenericCsv)
    );
    // The five columns 1Password names, in any order and case, are its sheet.
    assert_eq!(
        detect("x.csv", b"OTPAuth,Password,Username,Url,Title\n"),
        Some(Format::OnepasswordCsv)
    );
    assert_eq!(
        detect("noext", b"  {\"items\":[]}"),
        Some(Format::Bitwarden)
    );
}

fn ssh_entry() -> ImportedEntry {
    ImportedEntry {
        kind: EntryKind::Ssh,
        title: "Deploy key".into(),
        notes: Some("prod".into()),
        tags: vec!["infra".into()],
        ssh_private_key: Some(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0\n-----END OPENSSH PRIVATE KEY-----\n"
                .into(),
        ),
        ssh_public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI alice@laptop".into()),
        ssh_fingerprint: Some("SHA256:abc".into()),
        ssh_passphrase: Some("hunter2".into()),
        ..Default::default()
    }
}

// An SSH key is Bitwarden's own item type 5, so it comes back as the same key.
// The passphrase has no member there and rides as a hidden custom field — and
// is taken back out of the extras on the way in.
#[test]
fn round_trip_bitwarden_ssh_key() {
    let entries = vec![ssh_entry()];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(out["items"][0]["type"], 5);
    assert_eq!(out["items"][0]["sshKey"]["keyFingerprint"], "SHA256:abc");
    assert_eq!(out["items"][0]["fields"][0]["name"], "Passphrase");
    assert_eq!(out["items"][0]["fields"][0]["type"], 1);
    assert!(out["items"][0].get("login").is_none());

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    let mut expected = ssh_entry();
    expected.tags.clear(); // Bitwarden items carry no tags
    assert_eq!(back.entries, vec![expected]);
}

// CXF's `ssh-key` carries the private key; the public line, fingerprint and
// passphrase travel in a custom-fields credential and are read back by label.
#[test]
fn round_trip_cxf_ssh_key() {
    let entries = vec![ssh_entry()];
    let bytes = to_cxf_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let creds = &out["accounts"][0]["items"][0]["credentials"];
    assert_eq!(creds[0]["type"], "ssh-key");
    assert_eq!(creds[0]["keyType"], "ssh-ed25519");
    assert_eq!(creds[0]["keyComment"]["value"], "alice@laptop");
    assert_eq!(creds[0]["privateKey"]["fieldType"], "concealed-string");
    assert_eq!(creds[1]["type"], "custom-fields");
    assert_eq!(creds[1]["fields"][2]["label"], "Passphrase");
    assert_eq!(creds[2]["type"], "note");

    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// A pasted key with no public line still exports: the key type falls back to
// the only algorithm the app generates, and no comment is written.
#[test]
fn cxf_ssh_key_without_public_line() {
    let entries = vec![ImportedEntry {
        ssh_public_key: None,
        ssh_fingerprint: None,
        ssh_passphrase: None,
        ..ssh_entry()
    }];
    let bytes = to_cxf_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let creds = &out["accounts"][0]["items"][0]["credentials"];
    assert_eq!(creds[0]["keyType"], "ssh-ed25519");
    assert!(creds[0].get("keyComment").is_none());
    // Nothing to put in custom fields, so there is no such credential.
    assert_eq!(creds[1]["type"], "note");
}

// The generic CSV carries every SSH field in a column of its own.
#[test]
fn generic_csv_carries_ssh_fields() {
    let out = String::from_utf8(to_generic_csv(&[ssh_entry()]).unwrap()).unwrap();
    let mut lines = out.lines();
    let header = lines.next().unwrap();
    assert!(header.contains("ssh_private_key,ssh_public_key,ssh_fingerprint,ssh_passphrase"));
    let row = lines.collect::<Vec<_>>().join("\n");
    assert!(row.starts_with("ssh,Deploy key,"));
    assert!(row.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(row.contains("SHA256:abc"));
    assert!(row.contains("hunter2"));
}

fn apikey_entry() -> ImportedEntry {
    ImportedEntry {
        kind: EntryKind::ApiKey,
        title: "Coupler.io".into(),
        notes: Some("billing".into()),
        url: Some("https://api.coupler.io/v1".into()),
        api_key: Some("cpl_live_4f9a0b3c".into()),
        api_environment: Some("production".into()),
        api_scopes: Some("read:data write:data".into()),
        api_expires: Some("2027-01-01".into()),
        ..Default::default()
    }
}

// The generic CSV is our own, so every API key field has a column and the row
// comes back as the key it was — told apart from a login by the `type` column.
#[test]
fn round_trip_generic_csv_apikey() {
    let bytes = to_generic_csv(&[apikey_entry()]).unwrap();
    let out = String::from_utf8(bytes.clone()).unwrap();
    let header = out.lines().next().unwrap();
    assert!(header.contains("ssh_passphrase,api_key,environment,scopes,expires,body"));
    assert!(out.contains("\napikey,Coupler.io,"));
    assert!(out.contains("cpl_live_4f9a0b3c"));

    let back = super::csv::GenericCsv.parse(&bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, vec![apikey_entry()]);
}

// CXF's `api-key` carries the token, the URL and the expiry; environment and
// scopes travel in a custom-fields credential and are read back by label.
#[test]
fn round_trip_cxf_api_key() {
    let entries = vec![apikey_entry()];
    let bytes = to_cxf_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let creds = &out["accounts"][0]["items"][0]["credentials"];
    assert_eq!(creds[0]["type"], "api-key");
    assert_eq!(creds[0]["key"]["fieldType"], "concealed-string");
    assert_eq!(creds[0]["key"]["value"], "cpl_live_4f9a0b3c");
    assert_eq!(creds[0]["url"]["value"], "https://api.coupler.io/v1");
    assert_eq!(creds[0]["expiryDate"]["fieldType"], "date");
    assert_eq!(creds[0]["expiryDate"]["value"], "2027-01-01");
    assert_eq!(creds[1]["type"], "custom-fields");
    assert_eq!(creds[1]["fields"][0]["label"], "Environment");
    assert_eq!(creds[1]["fields"][1]["label"], "Scopes");
    assert_eq!(creds[2]["type"], "note");

    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// A token with nothing else known about it is still a key: no URL, no expiry,
// and no custom-fields credential to carry nothing in.
#[test]
fn cxf_api_key_alone() {
    let entries = vec![ImportedEntry {
        url: None,
        api_environment: None,
        api_scopes: None,
        api_expires: None,
        notes: None,
        ..apikey_entry()
    }];
    let bytes = to_cxf_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let creds = &out["accounts"][0]["items"][0]["credentials"];
    assert_eq!(creds.as_array().unwrap().len(), 1);
    assert!(creds[0].get("url").is_none());
    assert!(creds[0].get("expiryDate").is_none());

    let back = parse(Format::Cxf, &bytes);
    assert_eq!(back.entries, entries);
}

// An environment the switch has no segment for is neither dropped nor hidden:
// it comes back as a custom field, in sight. A known one is taken in any case.
#[test]
fn imported_environment_lands_on_the_switch_or_in_the_extras() {
    let mut staging = apikey_entry();
    staging.api_environment = Some("staging".into());
    let back = parse(Format::Cxf, &to_cxf_json(&[staging]).unwrap());
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries[0].api_environment, None);
    assert_eq!(back.entries[0].extra, vec![field("Environment", "staging")]);

    let bytes = b"type,title,api_key,environment\napikey,Coupler.io,cpl_live_abc,Production\n";
    let back = super::csv::GenericCsv.parse(bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(
        back.entries[0].api_environment.as_deref(),
        Some("production")
    );
    assert!(back.entries[0].extra.is_empty());
}

// Bitwarden has no item for an API key, so one goes out as a login with the
// token for a password and the base URL for a site; the rest ride as custom
// fields. One-way: it comes back as the login it looks like, token intact.
#[test]
fn bitwarden_exports_apikey_as_a_login() {
    let bytes = to_bitwarden_json(&[apikey_entry()]).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let item = &out["items"][0];
    assert_eq!(item["type"], 1);
    assert_eq!(item["login"]["password"], "cpl_live_4f9a0b3c");
    assert_eq!(item["login"]["uris"][0]["uri"], "https://api.coupler.io/v1");
    assert_eq!(item["fields"][0]["name"], "Environment");
    assert_eq!(item["fields"][0]["value"], "production");
    assert_eq!(item["fields"][1]["name"], "Scopes");
    assert_eq!(item["fields"][2]["name"], "Expires");
    assert_eq!(item["fields"][2]["value"], "2027-01-01");

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries[0].kind, EntryKind::Login);
    assert_eq!(
        back.entries[0].password.as_deref(),
        Some("cpl_live_4f9a0b3c")
    );
    assert_eq!(
        back.entries[0].url.as_deref(),
        Some("https://api.coupler.io/v1")
    );
}

// A file with everything a CSV cell could trip on: a comment, an indented line,
// a blank line, a quoted value spanning a newline, one CRLF line ending, and a
// trailing newline that trimming would eat.
const ENV_BODY: &str =
    "# api\n  export API_KEY='abc' # inline\n\nCERT=\"line one\nline two\"\r\nURL=${HOST}/v1\n";

fn env_entry() -> ImportedEntry {
    ImportedEntry {
        kind: EntryKind::Env,
        title: "api · production".into(),
        notes: Some("rotated quarterly".into()),
        env_body: Some(ENV_BODY.into()),
        env_file_name: Some(".env.production".into()),
        ..Default::default()
    }
}

// The generic CSV is our own, so the file goes in a column of its own and comes
// back byte for byte — the writer quotes a cell with newlines in it, and the
// reader gives it back untrimmed.
#[test]
fn round_trip_generic_csv_env() {
    let bytes = to_generic_csv(&[env_entry()]).unwrap();
    let out = String::from_utf8(bytes.clone()).unwrap();
    let header = out.lines().next().unwrap();
    assert!(header.contains(",body,file_name,tags"));
    assert!(header.ends_with("_rowel_csv_version"));
    assert!(out.trim_end().ends_with(CSV_VERSION));
    assert!(out.contains("\nenv,api · production,"));
    assert!(
        out.contains("\"# api\n"),
        "body is quoted, not split across rows"
    );

    let back = super::csv::GenericCsv.parse(&bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, vec![env_entry()]);
    assert_eq!(back.entries[0].env_body.as_deref(), Some(ENV_BODY));
}

// Formula-looking bodies are guarded and genuine apostrophes are escaped, so
// every ambiguous prefix round-trips under the versioned Rowel dialect.
#[test]
fn round_trip_generic_csv_env_with_a_formula_looking_first_line() {
    for body in [
        "=A\n",
        "+A\n",
        "-A\n",
        "@A\n",
        "\tA=1\n",
        "\rA=1\n",
        "'=A\n",
        "'+A\n",
        "'-A\n",
        "'@A\n",
        "'\tA\n",
        "'\rA\n",
        "''quoted\n",
    ] {
        let mut e = env_entry();
        e.env_body = Some(body.into());
        let bytes = to_generic_csv(&[e.clone()]).unwrap();
        let back = super::csv::GenericCsv.parse(&bytes);
        assert_eq!(back.entries, vec![e], "{body:?}");
    }
}

// A generic sheet has no provenance marker, so an apostrophe that resembles
// Rowel's spreadsheet guard remains literal rather than being guessed away.
#[test]
fn unversioned_generic_csv_keeps_a_literal_apostrophe_in_an_env_body() {
    let bytes = b"type,title,body,file_name\nenv,Literal,\"'=VALUE\nA=1\",.env\n";
    let back = super::csv::GenericCsv.parse(bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries[0].env_body.as_deref(), Some("'=VALUE\nA=1"));
}

// Bitwarden has no item for a file, so an env entry goes out as a secure note
// whose text is the file; the name and the entry's own note ride as custom
// fields. One-way: it comes back as the note it looks like.
#[test]
fn bitwarden_exports_env_as_a_secure_note() {
    let bytes = to_bitwarden_json(&[env_entry()]).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let item = &out["items"][0];
    assert_eq!(item["type"], 2);
    assert_eq!(item["name"], "api · production");
    assert_eq!(item["notes"], ENV_BODY);
    assert!(item.get("login").is_none());
    assert_eq!(item["fields"][0]["name"], "Note");
    assert_eq!(item["fields"][0]["value"], "rotated quarterly");
    assert_eq!(item["fields"][1]["name"], "file_name");
    assert_eq!(item["fields"][1]["value"], ".env.production");
    assert_eq!(item["fields"][1]["type"], 0);

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries[0].kind, EntryKind::Note);
    assert_eq!(back.entries[0].notes.as_deref(), Some(ENV_BODY));
}

// CXF likewise: the file is the item's first `note` credential, the name a
// custom field beside it, the entry's own note after. Read back, it is a note.
#[test]
fn cxf_exports_env_as_a_note() {
    let bytes = to_cxf_json(&[env_entry()]).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let creds = &out["accounts"][0]["items"][0]["credentials"];
    assert_eq!(creds[0]["type"], "note");
    assert_eq!(creds[0]["content"]["value"], ENV_BODY);
    assert_eq!(creds[1]["type"], "custom-fields");
    assert_eq!(creds[1]["fields"][0]["label"], "file_name");
    assert_eq!(creds[1]["fields"][0]["value"], ".env.production");
    assert_eq!(creds[2]["type"], "note");
    assert_eq!(creds[2]["content"]["value"], "rotated quarterly");
    assert!(creds.as_array().unwrap().len() == 3);

    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries[0].kind, EntryKind::Note);
    assert_eq!(back.entries[0].notes.as_deref(), Some(ENV_BODY));
}

// The bug this guards against: an unknown kind used to fall through to "login"
// and export as an empty one, taking the file with it.
#[test]
fn env_never_exports_as_a_login() {
    let entries = [env_entry()];
    let csv = String::from_utf8(to_generic_csv(&entries).unwrap()).unwrap();
    assert!(!csv.contains("\nlogin,"));

    let bw: serde_json::Value =
        serde_json::from_slice(&to_bitwarden_json(&entries).unwrap()).unwrap();
    assert_ne!(bw["items"][0]["type"], 1);

    let cxf: serde_json::Value = serde_json::from_slice(&to_cxf_json(&entries).unwrap()).unwrap();
    let kinds: Vec<&str> = cxf["accounts"][0]["items"][0]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["type"].as_str().unwrap())
        .collect();
    assert!(!kinds.contains(&"basic-auth"), "{kinds:?}");
}

// The bug this guards against: a seed's digits, period and algorithm were
// exported as the defaults and ignored on the way back in, so a re-imported
// 8-digit SHA-256 enrolment generated codes its site would refuse.
#[test]
fn cxf_round_trips_non_default_totp_parameters() {
    let stored = "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256";
    let entries = [ImportedEntry {
        kind: EntryKind::Login,
        title: "Acme".into(),
        password: Some("pw".into()),
        otp: Some(stored.into()),
        ..Default::default()
    }];
    let bytes = to_cxf_json(&entries).unwrap();

    // CXF spells the parameters out beside the seed rather than in a URI.
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let totp = doc["accounts"][0]["items"][0]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "totp")
        .unwrap()
        .clone();
    assert_eq!(totp["secret"], "JBSWY3DPEHPK3PXP");
    assert_eq!(totp["digits"], 8);
    assert_eq!(totp["period"], 60);
    assert_eq!(totp["algorithm"], "sha256");

    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries[0].otp.as_deref(), Some(stored));
}

fn cxf_login_with_totp(totp_members: &str) -> Vec<u8> {
    format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"items":[
          {{"id":"aQ","title":"Acme","credentials":[
            {{"type":"basic-auth","username":{{"fieldType":"string","value":"alice"}}}},
            {{"type":"totp","secret":"JBSWY3DPEHPK3PXP"{totp_members}}}
          ]}}
        ]}}]}}"#
    )
    .into_bytes()
}

// The bug this guards against: a `totp` whose `algorithm`, `period` or
// `digits` we could not generate for was imported with the defaults in their
// place — a seed that produces plausible codes the site refuses. CXF has the
// importer ignore a TOTP with an algorithm it does not know; an unreadable or
// out-of-range period or digit count is treated the same. The credential is
// skipped and reported, and the rest of the item still imports.
#[test]
fn cxf_skips_a_totp_with_parameters_it_cannot_generate_for() {
    for (what, member) in [
        ("algorithm", r#","algorithm":"md5""#),
        ("algorithm", r#","algorithm":1"#),
        ("period", r#","period":301"#),
        ("period", r#","period":"0""#),
        ("period", r#","period":true"#),
        ("digits", r#","digits":4"#),
        ("digits", r#","digits":"eight""#),
        ("digits", r#","digits":[8]"#),
    ] {
        let r = parse(Format::Cxf, &cxf_login_with_totp(member));
        assert_eq!(r.entries.len(), 1, "{member}");
        assert_eq!(r.entries[0].username.as_deref(), Some("alice"), "{member}");
        assert_eq!(r.entries[0].otp, None, "{member}");
        // The login imports without its seed: a warning on the row, not a
        // row lost.
        assert!(r.errors.is_empty(), "{member}: {:?}", r.errors);
        assert_eq!(r.warnings.len(), 1, "{member}: {:?}", r.warnings);
        assert_eq!(r.warnings[0].row, 1);
        let message = &r.warnings[0].message;
        assert!(message.contains("totp"), "{message}");
        assert!(message.contains(what), "{message}");
    }
}

// Absence is a different matter: the spec gives each parameter a default, and
// a seed with none spelled out is the bare seed. A readable string number is
// as good as a number.
#[test]
fn cxf_totp_parameters_default_only_when_absent() {
    let r = parse(Format::Cxf, &cxf_login_with_totp(""));
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries[0].otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));

    let r = parse(
        Format::Cxf,
        &cxf_login_with_totp(r#","digits":"8","period":"60","algorithm":"SHA512""#),
    );
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(
        r.entries[0].otp.as_deref(),
        Some("otpauth://totp/?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA512")
    );
}

// --- every field, every kind, through our own CSV ----------------------------

// What a Rowel row carries whatever its kind is. Every entry below starts from
// this, so a column that belongs to no kind is proven on all seven.
fn shared() -> ImportedEntry {
    ImportedEntry {
        notes: Some("what it is for".into()),
        tags: vec!["Work".into(), "2FA".into()],
        favorite: true,
        created_at: Some("2024-01-02T03:04:05+00:00".into()),
        updated_at: Some("2025-06-07T08:09:10+00:00".into()),
        ..Default::default()
    }
}

// One entry per kind, with every column that kind owns filled in.
fn one_of_every_kind() -> Vec<ImportedEntry> {
    vec![
        ImportedEntry {
            kind: EntryKind::Login,
            title: "Acme".into(),
            username: Some("neo".into()),
            password: Some("trinity".into()),
            url: Some("https://acme.test".into()),
            otp: Some("SEED".into()),
            email: Some("neo@acme.test".into()),
            password_updated_at: Some("2025-05-04T03:02:01+00:00".into()),
            ..shared()
        },
        ImportedEntry {
            kind: EntryKind::Note,
            title: "Wifi".into(),
            ..shared()
        },
        ImportedEntry {
            kind: EntryKind::Card,
            title: "Visa".into(),
            card_number: Some("4111111111111111".into()),
            card_month: Some("01".into()),
            card_year: Some("2030".into()),
            card_cvc: Some("123".into()),
            cardholder: Some("NEO ANDERSON".into()),
            card_pin: Some("4321".into()),
            ..shared()
        },
        ImportedEntry {
            kind: EntryKind::Identity,
            title: "Passport".into(),
            doc_type: Some("passport".into()),
            doc_number: Some("X1234567".into()),
            doc_country: Some("GBR".into()),
            holder_name: Some("ADA LOVELACE".into()),
            doc_nationality: Some("British".into()),
            doc_birth_date: Some("1815-12-10".into()),
            doc_sex: Some("F".into()),
            doc_issue_date: Some("2020-03-04".into()),
            doc_expiry_date: Some("2030-03-04".into()),
            doc_authority: Some("HMPO".into()),
            doc_personal_number: Some("PN-42".into()),
            doc_categories: Some("AM, B".into()),
            doc_color: Some("green".into()),
            ..shared()
        },
        ImportedEntry {
            kind: EntryKind::Ssh,
            title: "Deploy key".into(),
            // No trailing newline: every column but the file body is trimmed on
            // the way in, as it has always been.
            ssh_private_key: Some("-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0".into()),
            ssh_public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 alice@laptop".into()),
            ssh_fingerprint: Some("SHA256:abc".into()),
            ssh_passphrase: Some("hunter2".into()),
            ..shared()
        },
        ImportedEntry {
            kind: EntryKind::Env,
            title: "api · production".into(),
            env_body: Some(ENV_BODY.into()),
            env_file_name: Some(".env.production".into()),
            ..shared()
        },
        ImportedEntry {
            kind: EntryKind::ApiKey,
            title: "Coupler.io".into(),
            url: Some("https://api.coupler.io/v1".into()),
            api_key: Some("cpl_live_4f9a0b3c".into()),
            api_environment: Some("production".into()),
            api_scopes: Some("read:data write:data".into()),
            api_expires: Some("2027-01-01".into()),
            ..shared()
        },
    ]
}

// The acceptance test for the whole export: our own sheet names every row's
// kind and has a column for every field, so every kind comes back as itself
// with nothing dropped. A card used to come back as a login with no number.
#[test]
fn round_trip_generic_csv_every_kind() {
    let entries = one_of_every_kind();
    let bytes = to_generic_csv(&entries).unwrap();
    let back = super::csv::GenericCsv.parse(&bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// A row of ours naming a kind we do not have is reported rather than quietly
// filed as a login — guessing is only for a sheet that is not ours.
#[test]
fn generic_csv_rejects_an_unknown_kind_on_a_rowel_row() {
    let bytes = format!(
        "type,title,{}\nwidget,Thing,3\n",
        super::export::CSV_VERSION_HEADER
    );
    let back = super::csv::GenericCsv.parse(bytes.as_bytes());
    assert!(back.entries.is_empty());
    assert_eq!(back.errors.len(), 1);
    assert_eq!(back.errors[0].row, 2);
}

// Version 3 only appended columns, so a version-2 sheet — any marked sheet —
// still comes back as what it was, the columns it never had reading as absent.
#[test]
fn generic_csv_version_2_still_round_trips() {
    let bytes =
        b"type,title,username,password,url,notes,otp,body,file_name,tags,_rowel_csv_version\n\
login,Acme,neo,trinity,https://acme.test,hi,SEED,,,Work,2\n\
env,api,,,,rotated,,\"A=1\n\",.env,,2\n";
    let back = super::csv::GenericCsv.parse(bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries.len(), 2);

    let login = &back.entries[0];
    assert_eq!(login.kind, EntryKind::Login);
    assert_eq!(login.username.as_deref(), Some("neo"));
    assert_eq!(login.otp.as_deref(), Some("SEED"));
    assert_eq!(login.tags, vec!["Work".to_string()]);
    // Absent, not empty: version 2 had no column for any of these.
    assert_eq!(login.email, None);
    assert_eq!(login.created_at, None);
    assert!(!login.favorite);

    let env = &back.entries[1];
    assert_eq!(env.kind, EntryKind::Env);
    assert_eq!(env.env_body.as_deref(), Some("A=1\n"));
    assert_eq!(env.env_file_name.as_deref(), Some(".env"));
}

// --- the star, the dates and the labelled fields -----------------------------

fn starred_login() -> ImportedEntry {
    ImportedEntry {
        kind: EntryKind::Login,
        title: "Acme".into(),
        username: Some("neo".into()),
        password: Some("trinity".into()),
        email: Some("neo@acme.test".into()),
        favorite: true,
        created_at: Some("2024-01-02T03:04:05+00:00".into()),
        updated_at: Some("2025-06-07T08:09:10+00:00".into()),
        ..Default::default()
    }
}

// Bitwarden has members for the star and both dates; the email has none there,
// so it rides as a labelled custom field and is taken back out of the extras.
#[test]
fn round_trip_bitwarden_favorite_dates_and_a_labelled_field() {
    let entries = vec![starred_login()];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let item = &out["items"][0];
    assert_eq!(item["favorite"], true);
    assert_eq!(item["creationDate"], "2024-01-02T03:04:05+00:00");
    assert_eq!(item["revisionDate"], "2025-06-07T08:09:10+00:00");
    assert_eq!(item["fields"][0]["name"], "Email");
    assert_eq!(item["fields"][0]["value"], "neo@acme.test");

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
    // The label was ours, so it did not also stay on as a custom field.
    assert!(back.entries[0].extra.is_empty());
}

// A user may well have named a custom field "Email" themselves. Ours is written
// first, so the importer's first match is ours and theirs stays a custom field.
#[test]
fn a_users_own_field_sharing_our_label_survives_a_bitwarden_round_trip() {
    let mut login = starred_login();
    login.extra = vec![field("Email", "the user's own note")];
    let entries = vec![login];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(out["items"][0]["fields"][0]["value"], "neo@acme.test");
    assert_eq!(out["items"][0]["fields"][1]["value"], "the user's own note");

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// The same, when we have nothing of our own to write under the label: with the
// email unset and the star off, the user's "Email" and "Favorite" fields used to
// be the first — and so the only — match, and were moved into our slots. An
// empty field of ours now goes ahead of each, so theirs come back as theirs.
#[test]
fn a_users_own_field_sharing_a_label_we_did_not_write_survives_a_bitwarden_round_trip() {
    let mut login = starred_login();
    login.email = None;
    login.favorite = false;
    login.extra = vec![
        field("Email", "the user's own note"),
        field("favorite", "yes, very"),
    ];
    let entries = vec![login];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let fields: Vec<(&str, &str)> = out["items"][0]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["name"].as_str().unwrap(), f["value"].as_str().unwrap()))
        .collect();
    assert_eq!(
        fields,
        vec![
            ("Favorite", ""),
            ("Email", ""),
            ("Email", "the user's own note"),
            ("favorite", "yes, very"),
        ]
    );

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// A CXF `modifiedAt` written as a float or a string is read like `creationAt`
// is, rather than failing the document.
#[test]
fn cxf_reads_a_lenient_modified_at() {
    let json = br#"{"version":{"major":1,"minor":0},"accounts":[{"items":[
      {"id":"aQ","title":"Acme","creationAt":1.7e9,"modifiedAt":"1700000001","credentials":[
        {"type":"basic-auth","username":"neo","password":"trinity"}
      ]}
    ]}]}"#;
    let back = parse(Format::Cxf, json);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(
        back.entries[0].updated_at.as_deref(),
        Some("2023-11-14T22:13:21+00:00")
    );
}

// The rest of a document: Bitwarden's `ssn` carries the personal number and the
// dates, authority, nationality and sex travel as labelled fields.
#[test]
fn round_trip_bitwarden_whole_identity() {
    let entries = vec![ImportedEntry {
        kind: EntryKind::Identity,
        title: "Passport".into(),
        doc_type: Some("passport".into()),
        doc_number: Some("X1234567".into()),
        doc_country: Some("GBR".into()),
        holder_name: Some("ADA LOVELACE".into()),
        doc_nationality: Some("British".into()),
        doc_birth_date: Some("1815-12-10".into()),
        doc_sex: Some("F".into()),
        doc_issue_date: Some("2020-03-04".into()),
        doc_expiry_date: Some("2030-03-04".into()),
        doc_authority: Some("HMPO".into()),
        doc_personal_number: Some("PN-42".into()),
        ..Default::default()
    }];
    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(out["items"][0]["identity"]["ssn"], "PN-42");

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// CXF dates the item itself, in Unix seconds; the star and the email have no
// member there and travel in the same kind of custom-fields credential the SSH
// key's extra parts use.
#[test]
fn round_trip_cxf_favorite_dates_and_a_labelled_field() {
    let entries = vec![starred_login()];
    let bytes = to_cxf_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let item = &out["accounts"][0]["items"][0];
    assert_eq!(item["creationAt"], 1_704_164_645_i64);
    assert_eq!(item["modifiedAt"], 1_749_283_750_i64);
    let labels: Vec<&str> = item["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["type"] == "custom-fields")
        .flat_map(|c| c["fields"].as_array().unwrap())
        .map(|f| f["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels, vec!["Email", "Favorite"]);

    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// --- custom fields in CXF ----------------------------------------------------

// Another exporter's `custom-fields` credential is the user's own fields: a
// `concealed-string` stays concealed, anything else is shown as its text, and a
// field with neither a label nor a value is not carried.
#[test]
fn cxf_reads_custom_fields_as_extras() {
    let json = br#"{"version":{"major":1,"minor":0},"accounts":[{"items":[
      {"id":"aQ","title":"Acme","credentials":[
        {"type":"basic-auth","username":{"fieldType":"string","value":"neo"}},
        {"type":"custom-fields","label":"More","fields":[
          {"fieldType":"string","label":"Account ID","value":"42"},
          {"fieldType":"concealed-string","label":"Recovery PIN","value":"0000"},
          {"fieldType":"boolean","label":"Business","value":"true"},
          {"fieldType":"string","label":"","value":""}
        ]}
      ]}
    ]}]}"#;
    let back = parse(Format::Cxf, json);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(
        back.entries[0].extra,
        vec![
            field("Account ID", "42"),
            concealed("Recovery PIN", "0000"),
            field("Business", "true"),
        ]
    );
}

// The user's extras travel in a custom-fields credential of their own, after
// ours, with their concealment — and one wearing a label of ours that we had
// nothing to write under comes back as theirs, as in Bitwarden.
#[test]
fn round_trip_cxf_extras() {
    let mut login = starred_login();
    login.email = None;
    login.extra = vec![
        field("Account ID", "42"),
        concealed("Recovery PIN", "0000"),
        field("Email", "the user's own note"),
    ];
    let entries = vec![login];
    let bytes = to_cxf_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let custom: Vec<&serde_json::Value> = out["accounts"][0]["items"][0]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["type"] == "custom-fields")
        .collect();
    let types: Vec<(&str, &str)> = custom.last().unwrap()["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["label"].as_str().unwrap(),
                f["fieldType"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        types,
        vec![
            ("Account ID", "string"),
            ("Recovery PIN", "concealed-string"),
            ("Email", "string"),
        ]
    );

    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, entries);
}

// An export of a vault with no extras writes no credential for them.
#[test]
fn cxf_export_omits_custom_fields_without_extras() {
    let entries = vec![ImportedEntry {
        kind: EntryKind::Note,
        title: "Wifi".into(),
        notes: Some("on the router".into()),
        ..Default::default()
    }];
    let bytes = to_cxf_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let credentials = out["accounts"][0]["items"][0]["credentials"]
        .as_array()
        .unwrap();
    assert!(credentials.iter().all(|c| c["type"] != "custom-fields"));
}

// --- a user's field wearing a label of ours ----------------------------------

// The SSH and API-key labels are claimed by their kind, not by the shared table,
// and a user's field wearing one — with or without a value of ours under it —
// still comes back as theirs, concealment and all, in both formats.
#[test]
fn a_users_field_sharing_a_kind_label_survives_a_round_trip() {
    let bare_key = ImportedEntry {
        ssh_passphrase: None,
        extra: vec![concealed("Passphrase", "the user's own")],
        ..ssh_entry()
    };
    let locked_key = ImportedEntry {
        extra: vec![concealed("passphrase", "the user's own")],
        ..ssh_entry()
    };
    let api_key = ImportedEntry {
        api_scopes: None,
        extra: vec![
            concealed("Scopes", "the user's own"),
            field("Environment", "theirs too"),
        ],
        ..apikey_entry()
    };

    let cxf = vec![bare_key.clone(), locked_key.clone(), api_key];
    let back = parse(Format::Cxf, &to_cxf_json(&cxf).unwrap());
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, cxf);

    // Bitwarden carries no tags, and an API key goes out one-way as a login.
    let bitwarden: Vec<ImportedEntry> = [bare_key, locked_key]
        .into_iter()
        .map(|e| ImportedEntry { tags: vec![], ..e })
        .collect();
    let back = parse(Format::Bitwarden, &to_bitwarden_json(&bitwarden).unwrap());
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, bitwarden);
}

// Another exporter's custom fields are the user's whatever they are called: a
// label of ours there is not ours, so nothing is claimed from them — not the
// star, not a document's part, not an SSH key's — and every value stays put.
#[test]
fn a_third_party_cxf_field_sharing_our_label_stays_the_users() {
    let json = br#"{"version":{"major":1,"minor":0},"exporterRpId":"example.com","accounts":[{"items":[
      {"id":"aQ","title":"Acme","credentials":[
        {"type":"basic-auth","username":{"fieldType":"string","value":"neo"}},
        {"type":"custom-fields","label":"More","fields":[
          {"fieldType":"string","label":"Favorite","value":"yes, very"},
          {"fieldType":"string","label":"Nationality","value":"French"},
          {"fieldType":"concealed-string","label":"PIN","value":"1234"}
        ]}
      ]},
      {"id":"aR","title":"Deploy","credentials":[
        {"type":"ssh-key","keyType":"ssh-ed25519","privateKey":{"fieldType":"concealed-string","value":"KEY"}},
        {"type":"custom-fields","label":"SSH key","fields":[
          {"fieldType":"concealed-string","label":"Passphrase","value":"hunter2"}
        ]}
      ]}
    ]}]}"#;
    let back = parse(Format::Cxf, json);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    let login = &back.entries[0];
    assert!(!login.favorite);
    assert_eq!(login.doc_nationality, None);
    assert_eq!(login.card_pin, None);
    assert_eq!(
        login.extra,
        vec![
            field("Favorite", "yes, very"),
            field("Nationality", "French"),
            concealed("PIN", "1234"),
        ]
    );
    let key = &back.entries[1];
    assert_eq!(key.ssh_passphrase, None);
    assert_eq!(key.extra, vec![concealed("Passphrase", "hunter2")]);
}

// A `.1pux` as 1Password writes one: `export.data` beside its attributes file
// and the attachments folder, all deflated.
fn onepux(export_data: &str) -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let deflated = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    zip.start_file("export.attributes", deflated).unwrap();
    zip.write_all(br#"{"version":3,"description":"1Password Unencrypted Export"}"#)
        .unwrap();
    zip.start_file("export.data", deflated).unwrap();
    zip.write_all(export_data.as_bytes()).unwrap();
    zip.start_file("files/photo.png", deflated).unwrap();
    zip.write_all(b"not a png").unwrap();
    zip.finish().unwrap().into_inner()
}

fn one_vault(items: &str) -> String {
    format!(
        r#"{{"accounts":[{{"attrs":{{"name":"Me"}},"vaults":[{{"attrs":{{"name":"Personal"}},"items":[{}]}}]}}]}}"#,
        items
    )
}

// The archive is told by its name or its signature, whatever the extension;
// the tile's format reads it or the CSV by content; an archive without the
// export in it, or a file that is no archive, is one error for the file.
#[test]
fn detect_tells_a_1pux_by_its_name_or_its_signature() {
    let file = onepux(&one_vault(""));
    assert_eq!(detect("Export.1pux", b"{}"), Some(Format::Onepux));
    assert_eq!(detect("export.zip", &file), Some(Format::Onepux));
    assert_eq!(detect("noext", &file), Some(Format::Onepux));
    assert_eq!(Format::from_name("1pux"), Some(Format::Onepux));

    let r = parse(Format::Onepassword, &file);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.entries.is_empty());

    // `export.data` on its own, as the command hands it over after taking it
    // out of the file on disk, reads the same under either format.
    let data = one_vault(r#"{"categoryUuid":"003","overview":{"title":"Bare"},"details":{}}"#);
    let r = parse(Format::Onepux, data.as_bytes());
    assert_eq!(r.entries[0].title, "Bare");
    assert_eq!(parse(Format::Onepassword, data.as_bytes()), r);

    // Neither an archive nor its JSON: one error for the file.
    let r = parse(Format::Onepux, b"Title,Url,Username,Password\nA,,u,p\n");
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].row, 0);
    assert!(r.errors[0].message.starts_with("invalid 1Password export"));

    let mut empty = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    empty
        .start_file(
            "export.attributes",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
    let empty = empty.finish().unwrap().into_inner();
    let r = parse(Format::Onepux, &empty);
    assert_eq!(
        r.errors[0].message,
        "not a 1Password export: no export.data in the archive"
    );

    let r = parse(Format::Onepux, &onepux("[1,2"));
    assert!(r.errors[0].message.starts_with("invalid 1Password export"));

    // A codec this build does not read is named as such, not as a missing
    // file. The writer cannot produce one, so a plain entry is relabelled as
    // bzip2 (method 12) in its local header and in the central directory.
    let mut odd = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let method =
        |m: zip::CompressionMethod| zip::write::SimpleFileOptions::default().compression_method(m);
    odd.start_file("export.data", method(zip::CompressionMethod::Stored))
        .unwrap();
    std::io::Write::write_all(&mut odd, b"{}").unwrap();
    let mut odd = odd.finish().unwrap().into_inner();
    for (signature, at) in [(b"PK\x03\x04", 8), (b"PK\x01\x02", 10)] {
        let start = odd.windows(4).position(|w| w == signature).unwrap();
        odd[start + at..start + at + 2].copy_from_slice(&12u16.to_le_bytes());
    }
    let r = parse(Format::Onepux, &odd);
    assert!(
        r.errors[0].message.contains("ompression"),
        "{}",
        r.errors[0].message
    );
    let mut stored = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    stored
        .start_file("export.data", method(zip::CompressionMethod::Stored))
        .unwrap();
    std::io::Write::write_all(
        &mut stored,
        one_vault(r#"{"categoryUuid":"003","overview":{"title":"Plain"},"details":{}}"#).as_bytes(),
    )
    .unwrap();
    let r = parse(Format::Onepux, &stored.finish().unwrap().into_inner());
    assert_eq!(r.entries[0].title, "Plain");
}

// A login signs in with its designated form fields; the sections hold the
// one-time code, a mail address and whatever else, each by its kind.
#[test]
fn onepux_maps_a_login_by_designation_and_field_kind() {
    let file = onepux(&one_vault(
        r#"{"uuid":"a","favIndex":1,"createdAt":1650000000,"updatedAt":1660000000,"state":"active",
            "categoryUuid":"001",
            "details":{
              "loginFields":[
                {"value":"octo","name":"login","fieldType":"T","designation":"username"},
                {"value":"pw","name":"pass","fieldType":"P","designation":"password"},
                {"value":"✓","name":"remember","fieldType":"C","designation":""},
                {"value":"42","name":"tenant","fieldType":"T","designation":""},
                {"value":"","name":"terms","fieldType":"C","designation":""},
                {"value":"","name":"","fieldType":"C","designation":""}],
              "notesPlain":"hello",
              "sections":[{"title":"","fields":[
                {"title":"one-time password","id":"TOTP_x","value":{"totp":"otpauth://totp/GitHub?secret=ABC"}},
                {"title":"E-Mail","id":"mail","value":{"email":{"email_address":"octo@example.com","provider":"gmail"}}},
                {"title":"security question","id":"q1","value":{"concealed":"blue"}},
                {"title":"blank","id":"b","value":{"string":""}},
                {"title":"linked","id":"l","value":{"reference":"some-uuid"}}]}],
              "passwordHistory":[{"value":"old","time":1600000000},{"value":"older","time":1500000000},{"value":"","time":1400000000}]},
            "overview":{"title":"GitHub","url":"https://github.com",
              "urls":[{"label":"website","url":"https://github.com"},{"label":"API","url":"https://api.github.com"}],
              "tags":["dev","work/oss"]}}"#,
    ));
    let r = parse(Format::Onepux, &file);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    // The link to another item cannot come along, and the row says so.
    assert_eq!(r.warnings.len(), 1);
    assert_eq!(r.warnings[0].row, 1);
    assert_eq!(
        r.warnings[0].message,
        "1 link(s) to other items not imported; keep the export"
    );
    assert_eq!(r.entries.len(), 1);
    let e = &r.entries[0];
    assert_eq!(e.kind, EntryKind::Login);
    assert_eq!(e.title, "GitHub");
    assert_eq!(e.username.as_deref(), Some("octo"));
    assert_eq!(e.password.as_deref(), Some("pw"));
    assert_eq!(e.url.as_deref(), Some("https://github.com"));
    assert_eq!(e.otp.as_deref(), Some("otpauth://totp/GitHub?secret=ABC"));
    assert_eq!(e.email.as_deref(), Some("octo@example.com"));
    assert_eq!(e.notes.as_deref(), Some("hello"));
    assert!(e.favorite);
    assert_eq!(e.tags, vec!["dev".to_string(), "work/oss".to_string()]);
    assert_eq!(e.created_at.as_deref(), Some("2022-04-15T05:20:00+00:00"));
    assert_eq!(e.updated_at.as_deref(), Some("2022-08-08T23:06:40+00:00"));
    // The listed sites are the login's websites, the one in `url` once.
    assert_eq!(
        e.websites,
        vec![site("https://github.com"), site("https://api.github.com")]
    );
    assert_eq!(
        e.extra,
        vec![
            field("remember", "true"),
            field("tenant", "42"),
            field("terms", "false"),
            concealed("security question", "blue"),
            field("E-Mail provider", "gmail"),
        ]
    );
    let history: Vec<&str> = e
        .password_history
        .iter()
        .map(|h| h.password.as_str())
        .collect();
    assert_eq!(history, ["old", "older"]);
    assert_eq!(
        e.password_history[0].replaced_at,
        "2020-09-13T12:26:40+00:00"
    );
}

// Every category the app has a kind for lands in it, by the fixed field ids
// 1Password writes whatever the UI language; dates become the day the slots
// hold, and a month alone stays the labelled extra it was.
#[test]
fn onepux_maps_cards_documents_keys_and_notes() {
    let file = onepux(&one_vault(
        r#"{"categoryUuid":"002","overview":{"title":"Visa"},"details":{"sections":[{"fields":[
            {"title":"Karteninhaber","id":"cardholder","value":{"string":"Octo Cat"}},
            {"title":"Typ","id":"type","value":{"creditCardType":"visa"}},
            {"title":"Nummer","id":"ccnum","value":{"creditCardNumber":"4111 1111 1111 1111"}},
            {"title":"CVV","id":"cvv","value":{"concealed":"123"}},
            {"title":"Ablauf","id":"expiry","value":{"monthYear":202605}},
            {"title":"PIN","id":"pin","value":{"concealed":"9876"}},
            {"title":"Bank","id":"bank","value":{"string":""}}]}]}},
          {"categoryUuid":"106","overview":{"title":"Passport"},"details":{"sections":[{"fields":[
            {"title":"type","id":"type","value":{"string":"P"}},
            {"title":"issuing country","id":"issuing_country","value":{"string":"Sweden"}},
            {"title":"number","id":"number","value":{"string":"X123"}},
            {"title":"full name","id":"fullname","value":{"string":"Octo Cat"}},
            {"title":"sex","id":"sex","value":{"gender":"female"}},
            {"title":"nationality","id":"nationality","value":{"string":"Swedish"}},
            {"title":"date of birth","id":"birthdate","value":{"date":551577600}},
            {"title":"place of birth","id":"birthplace","value":{"string":"Lund"}},
            {"title":"issued on","id":"issue_date","value":{"date":1590969600}},
            {"title":"expiry date","id":"expiry_date","value":{"date":1906588800}},
            {"title":"issuing authority","id":"issuing_authority","value":{"string":"Polisen"}}]}]}},
          {"categoryUuid":"103","overview":{"title":"Licence"},"details":{"sections":[{"fields":[
            {"title":"full name","id":"fullname","value":{"string":"Octo Cat"}},
            {"title":"address","id":"address","value":{"address":{"street":"1 Main St","city":"Lund","country":"se","zip":"","state":""}}},
            {"title":"date of birth","id":"birthdate","value":{"date":-86400}},
            {"title":"number","id":"number","value":{"string":"DL-9"}},
            {"title":"license class","id":"class","value":{"string":"AM, B"}},
            {"title":"country","id":"country","value":{"string":"Sweden"}},
            {"title":"expiry date","id":"expiry_date","value":{"monthYear":203005}}]}]}},
          {"categoryUuid":"114","overview":{"title":"Deploy key"},"details":{"sections":[{"fields":[
            {"title":"private key","id":"private_key","value":{"sshKey":{"privateKey":"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIFYAdBe0wA2kXej4h4SX8AGsC/kjI4TKWEcivS/EC8Rb\n-----END PRIVATE KEY-----\n",
              "metadata":{"privateKey":"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIFYAdBe0wA2kXej4h4SX8AGsC/kjI4TKWEcivS/EC8Rb\n-----END PRIVATE KEY-----\n","publicKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJWRyIiw75kU1Wo8Pmls6ZtTKfHn58UsSI84WIrPiVNB octo","fingerprint":"SHA256:NVYSMnDilri+HeSJWIVb9W6V043z6EzNZcY3Tp0hVQo","keyType":"ed25519"}}}},
            {"title":"spare","id":"spare","value":{"sshKey":{"privateKey":"-----BEGIN PRIVATE KEY-----\nonly\n-----END PRIVATE KEY-----\n"}}}]}]}},
          {"categoryUuid":"114","overview":{"title":"Odd key"},"details":{"sections":[{"fields":[
            {"title":"private key","id":"private_key","value":{"sshKey":{"privateKey":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}}}]}]}},
          {"categoryUuid":"112","overview":{"title":"Stripe","url":"https://api.stripe.com"},"details":{"sections":[{"fields":[
            {"title":"username","id":"username","value":{"string":"octo"}},
            {"title":"credential","id":"credential","value":{"concealed":"sk_live_1"}},
            {"title":"type","id":"type","value":{"menu":"bearer"}},
            {"title":"valid from","id":"validFrom","value":{"date":1590969600}},
            {"title":"expires","id":"expires","value":{"date":1906588800}},
            {"title":"hostname","id":"hostname","value":{"string":""}}]}]}},
          {"categoryUuid":"005","overview":{"title":"Wifi"},"details":{"password":"hunter2"}},
          {"categoryUuid":"110","overview":{"title":"Box","url":"ssh://box"},"details":{"sections":[{"fields":[
            {"title":"URL","id":"url","value":{"url":"https://box.example"}},
            {"title":"username","id":"username","value":{"string":"root"}},
            {"title":"password","id":"password","value":{"concealed":"toor"}}]}]}},
          {"categoryUuid":"004","overview":{"title":"Octo Cat","url":"https://octo.example",
            "urls":[{"label":"blog","url":"https://blog.octo.example"},{"label":"","url":"https://octo.example"}]},"details":{"sections":[{"fields":[
            {"title":"first name","id":"firstname","value":{"string":"Octo"}},
            {"title":"birth date","id":"birthdate","value":{"date":551577600}}]}]}},
          {"categoryUuid":"003","overview":{"title":"Note"},"details":{"notesPlain":"body","sections":[{"fields":[
            {"title":"code","id":"c","value":{"concealed":"1234"}},
            {"title":"key","id":"k","value":{"sshKey":{"privateKey":"-----BEGIN KEY-----"}}},
            {"title":"card","id":"n","value":{"creditCardNumber":"4111"}}]}]}}"#,
    ));
    let r = parse(Format::Onepux, &file);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.entries.len(), 10);

    let card = &r.entries[0];
    assert_eq!(card.kind, EntryKind::Card);
    assert_eq!(card.cardholder.as_deref(), Some("Octo Cat"));
    assert_eq!(card.card_number.as_deref(), Some("4111 1111 1111 1111"));
    assert_eq!(card.card_cvc.as_deref(), Some("123"));
    assert_eq!(card.card_pin.as_deref(), Some("9876"));
    assert_eq!(card.card_month.as_deref(), Some("05"));
    assert_eq!(card.card_year.as_deref(), Some("2026"));
    assert_eq!(card.extra, vec![field("Typ", "visa")]);

    let passport = &r.entries[1];
    assert_eq!(passport.kind, EntryKind::Identity);
    assert_eq!(passport.doc_type.as_deref(), Some("passport"));
    assert_eq!(passport.doc_number.as_deref(), Some("X123"));
    assert_eq!(passport.holder_name.as_deref(), Some("Octo Cat"));
    assert_eq!(passport.doc_sex.as_deref(), Some("female"));
    assert_eq!(passport.doc_nationality.as_deref(), Some("Swedish"));
    assert_eq!(passport.doc_country.as_deref(), Some("Sweden"));
    assert_eq!(passport.doc_birth_date.as_deref(), Some("1987-06-25"));
    assert_eq!(passport.doc_issue_date.as_deref(), Some("2020-06-01"));
    assert_eq!(passport.doc_expiry_date.as_deref(), Some("2030-06-02"));
    assert_eq!(passport.doc_authority.as_deref(), Some("Polisen"));
    assert_eq!(
        passport.extra,
        vec![field("type", "P"), field("place of birth", "Lund")]
    );

    let licence = &r.entries[2];
    assert_eq!(licence.doc_type.as_deref(), Some("driver_license"));
    assert_eq!(licence.doc_birth_date.as_deref(), Some("1969-12-31"));
    assert_eq!(licence.doc_number.as_deref(), Some("DL-9"));
    assert_eq!(licence.doc_categories.as_deref(), Some("AM, B"));
    assert_eq!(licence.doc_expiry_date, None);
    assert_eq!(
        licence.extra,
        vec![
            field("address", "1 Main St, Lund, se"),
            field("expiry date", "2030-05"),
        ]
    );

    let key = &r.entries[3];
    assert_eq!(key.kind, EntryKind::Ssh);
    assert!(key
        .ssh_private_key
        .as_deref()
        .unwrap()
        .starts_with("-----BEGIN OPENSSH"));
    assert_eq!(
        key.ssh_public_key.as_deref(),
        Some(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJWRyIiw75kU1Wo8Pmls6ZtTKfHn58UsSI84WIrPiVNB octo"
        )
    );
    assert_eq!(
        key.ssh_fingerprint.as_deref(),
        Some("SHA256:NVYSMnDilri+HeSJWIVb9W6V043z6EzNZcY3Tp0hVQo")
    );
    // 1Password writes the key in PKCS#8, which OpenSSH will not read for an
    // Ed25519 key: it comes in as the OpenSSH block the kind holds, the same
    // key (its public line is the one 1Password wrote beside it), and the
    // public line and fingerprint are 1Password's own where it gave them. A
    // second key on the item is an extra and stays as it came.
    let block = key.ssh_private_key.as_deref().unwrap();
    assert!(
        block.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "{block}"
    );
    assert_eq!(
        key.ssh_public_key.as_deref(),
        Some(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJWRyIiw75kU1Wo8Pmls6ZtTKfHn58UsSI84WIrPiVNB octo"
        )
    );
    assert_eq!(
        key.ssh_fingerprint.as_deref(),
        Some("SHA256:NVYSMnDilri+HeSJWIVb9W6V043z6EzNZcY3Tp0hVQo")
    );
    assert_eq!(
        key.extra,
        vec![
            field("Key type", "ed25519"),
            concealed(
                "spare",
                "-----BEGIN PRIVATE KEY-----\nonly\n-----END PRIVATE KEY-----\n"
            ),
        ]
    );
    // A PKCS#8 block with no key OpenSSH names inside is kept as it came,
    // and the row says so; the public line is then not made up either.
    let odd = &r.entries[4];
    assert_eq!(odd.kind, EntryKind::Ssh);
    assert_eq!(
        odd.ssh_private_key.as_deref(),
        Some("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    );
    assert_eq!(odd.ssh_public_key, None);
    assert_eq!(r.warnings.len(), 1);
    assert_eq!(r.warnings[0].row, 5);
    assert_eq!(
        r.warnings[0].message,
        "private key kept in PKCS#8 form: not a PKCS#8 key"
    );

    let api = &r.entries[5];
    assert_eq!(api.kind, EntryKind::ApiKey);
    assert_eq!(api.api_key.as_deref(), Some("sk_live_1"));
    assert_eq!(api.url.as_deref(), Some("https://api.stripe.com"));
    assert_eq!(api.api_expires.as_deref(), Some("2030-06-02"));
    assert_eq!(
        api.extra,
        vec![
            field("username", "octo"),
            field("type", "bearer"),
            typed("valid from", "2020-06-01", FIELD_DATE),
        ]
    );

    let wifi = &r.entries[6];
    assert_eq!(wifi.kind, EntryKind::Login);
    assert_eq!(wifi.password.as_deref(), Some("hunter2"));

    // A Server is the app's server template; the site the item names has no
    // key there and is kept after the template's fields.
    let server = &r.entries[7];
    assert_eq!(server.kind, EntryKind::Custom);
    assert_eq!(server.template.as_deref(), Some("server"));
    assert_eq!(server.url, None);
    assert_eq!(
        rows(&server.extra),
        [
            (
                Some("host"),
                "URL",
                "https://box.example",
                FIELD_TEXT,
                false
            ),
            (Some("username"), "username", "root", FIELD_TEXT, false),
            (Some("password"), "password", "toor", FIELD_SECRET, true),
            (None, "website", "ssh://box", FIELD_TEXT, false),
        ]
    );

    let person = &r.entries[8];
    assert_eq!(person.kind, EntryKind::Note);
    // A note has no slot for a site, so every one the item named is kept.
    assert_eq!(
        person.extra,
        vec![
            field("first name", "Octo"),
            typed("birth date", "1987-06-25", FIELD_DATE),
            field("blog", "https://blog.octo.example"),
            field("website", "https://octo.example"),
        ]
    );

    let note = &r.entries[9];
    assert_eq!(note.kind, EntryKind::Note);
    assert_eq!(note.notes.as_deref(), Some("body"));
    // A private key or a card number is a secret on a note as well.
    assert_eq!(
        note.extra,
        vec![
            concealed("code", "1234"),
            concealed("key", "-----BEGIN KEY-----"),
            concealed("card", "4111"),
        ]
    );
}

// A category that is one of the app's templates is that template's item: its
// keys are filled by field id, in the template's order and of its types, under
// 1Password's titles (the template's label for an untitled one). A field
// 1Password concealed stays concealed; a date is a day, and a month stays
// text. Every other field, and the sites the item names, follow as on a note.
// A category with no equivalent is still a note.
#[test]
fn onepux_reads_the_categories_a_template_has_as_its_items() {
    let file = onepux(&one_vault(
        r#"{"categoryUuid":"101","favIndex":1,"createdAt":1650000000,
            "overview":{"title":"Lloyds","url":"https://lloyds.example","tags":["money"]},
            "details":{"notesPlain":"joint","sections":[
              {"fields":[
                {"title":"bank name","id":"bankName","value":{"string":"Lloyds"}},
                {"title":"name on account","id":"owner","value":{"string":"Octo Cat"}},
                {"title":"type","id":"accountType","value":{"menu":"checking"}},
                {"title":"routing number","id":"routingNo","value":{"string":"021000021"}},
                {"title":"account number","id":"accountNo","value":{"string":"12345678"}},
                {"title":"SWIFT","id":"swift","value":{"string":"LOYDGB2L"}},
                {"title":"IBAN","id":"iban","value":{"concealed":"GB33BUKB20201555555555"}},
                {"title":"PIN","id":"telephonePin","value":{"concealed":"1234"}}]},
              {"title":"Branch Information","fields":[
                {"title":"phone","id":"branchPhone","value":{"phone":"+44 20 7626 1500"}},
                {"title":"address","id":"branchAddress","value":{"string":"25 Gresham St"}}]}]}},
          {"categoryUuid":"109","overview":{"title":"Home router"},"details":{"sections":[{"fields":[
            {"title":"base station name","id":"name","value":{"string":"AirPort"}},
            {"title":"base station password","id":"password","value":{"concealed":"admin1"}},
            {"title":"server / IP address","id":"server","value":{"string":"10.0.1.1"}},
            {"title":"AirPort ID","id":"airport_id","value":{"string":""}},
            {"title":"network name","id":"network_name","value":{"string":"home"}},
            {"title":"wireless security","id":"wireless_security","value":{"menu":"wpa2p"}},
            {"title":"wireless network password","id":"wireless_password","value":{"concealed":"hunter2"}},
            {"title":"attached storage password","id":"disk_password","value":{"concealed":""}}]}]}},
          {"categoryUuid":"100","overview":{"title":"IDE"},"details":{"sections":[
            {"fields":[
              {"title":"version","id":"product_version","value":{"string":"2024.1"}},
              {"title":"license key","id":"reg_code","value":{"string":"ABCD-EFGH"},"multiline":true}]},
            {"title":"Customer","fields":[
              {"title":"licensed to","id":"reg_name","value":{"string":"Octo Cat"}},
              {"title":"registered email","id":"reg_email","value":{"email":{"email_address":"octo@example.com","provider":"gmail"}}},
              {"title":"company","id":"company","value":{"string":"Octo Inc"}}]},
            {"title":"Publisher","fields":[
              {"title":"download page","id":"download_link","value":{"url":"https://ide.example/download"}},
              {"title":"publisher","id":"publisher_name","value":{"string":"IDE Co"}},
              {"title":"website","id":"publisher_website","value":{"url":"https://ide.example"}}]},
            {"title":"Order","fields":[
              {"title":"purchase date","id":"order_date","value":{"date":1590969600}},
              {"title":"order number","id":"order_number","value":{"string":"42"}}]}]}},
          {"categoryUuid":"115","overview":{"title":"Ledger"},"details":{"sections":[{"fields":[
            {"title":"recovery phrase","id":"recoveryPhrase","value":{"concealed":"abandon ability able"}},
            {"title":"password","id":"password","value":{"concealed":"pw"}},
            {"title":"wallet address","id":"walletAddress","value":{"string":"bc1qxy"}}]}]}},
          {"categoryUuid":"105","overview":{"title":"Gym"},"details":{"sections":[{"fields":[
            {"title":"group","id":"org_name","value":{"string":"Gym Co"}},
            {"title":"website","id":"website","value":{"url":"https://gym.example"}},
            {"title":"telephone","id":"phone","value":{"phone":"+1 555 0100"}},
            {"title":"member name","id":"member_name","value":{"string":"Octo Cat"}},
            {"title":"member since","id":"member_since","value":{"monthYear":202001}},
            {"title":"expiry date","id":"expiry_date","value":{"monthYear":202705}},
            {"title":"member ID","id":"membership_no","value":{"string":"M-9"}},
            {"title":"PIN","id":"pin","value":{"concealed":"4321"}}]}]}},
          {"categoryUuid":"110","overview":{"title":"Box"},"details":{"sections":[
            {"fields":[
              {"title":"URL","id":"url","value":{"url":"box.example"}},
              {"title":"username","id":"username","value":{"string":"root"}},
              {"title":"password","id":"password","value":{"concealed":"toor"}}]},
            {"title":"Admin Console","fields":[
              {"title":"admin console URL","id":"admin_console_url","value":{"url":"https://box.example:8443"}},
              {"title":"admin console username","id":"admin_console_username","value":{"string":"admin"}},
              {"title":"console password","id":"admin_console_password","value":{"concealed":"adminpw"}}]},
            {"title":"Hosting Provider","fields":[
              {"title":"name","id":"name","value":{"string":"Hetzner"}}]}]}},
          {"categoryUuid":"102","overview":{"title":"Prod DB"},"details":{"sections":[{"fields":[
            {"title":"type","id":"database_type","value":{"menu":"postgresql"}},
            {"title":"server","id":"hostname","value":{"string":"db.example"}},
            {"title":"port","id":"port","value":{"string":"5432"}},
            {"title":"database","id":"database","value":{"string":"app"}},
            {"title":"username","id":"username","value":{"string":"app"}},
            {"title":"","id":"password","value":{"concealed":"s3cret"}},
            {"title":"SID","id":"sid","value":{"string":""}},
            {"title":"alias","id":"alias","value":{"string":"prod"}},
            {"title":"connection options","id":"options","value":{"string":"sslmode=require"}}]}]}},
          {"categoryUuid":"107","overview":{"title":"Miles"},"details":{"sections":[{"fields":[
            {"title":"member ID","id":"membership_no","value":{"string":"FF-1"}},
            {"title":"PIN","id":"pin","value":{"concealed":"0000"}}]}]}}"#,
    ));
    let r = parse(Format::Onepux, &file);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(r.entries.len(), 8);

    let bank = &r.entries[0];
    assert_eq!(bank.kind, EntryKind::Custom);
    assert_eq!(bank.template.as_deref(), Some("bank_account"));
    assert_eq!(bank.title, "Lloyds");
    assert_eq!(bank.notes.as_deref(), Some("joint"));
    assert_eq!(bank.tags, vec!["money".to_string()]);
    assert!(bank.favorite);
    assert_eq!(
        bank.created_at.as_deref(),
        Some("2022-04-15T05:20:00+00:00")
    );
    assert_eq!(
        rows(&bank.extra),
        [
            (Some("bank_name"), "bank name", "Lloyds", FIELD_TEXT, false),
            (
                Some("account_holder"),
                "name on account",
                "Octo Cat",
                FIELD_TEXT,
                false
            ),
            (
                Some("account_number"),
                "account number",
                "12345678",
                FIELD_SECRET,
                true
            ),
            (
                Some("iban"),
                "IBAN",
                "GB33BUKB20201555555555",
                FIELD_SECRET,
                true
            ),
            (Some("swift"), "SWIFT", "LOYDGB2L", FIELD_TEXT, false),
            (
                Some("routing_number"),
                "routing number",
                "021000021",
                FIELD_TEXT,
                false
            ),
            (Some("pin"), "PIN", "1234", FIELD_SECRET, true),
            (
                Some("phone"),
                "phone",
                "+44 20 7626 1500",
                FIELD_PHONE,
                false
            ),
            (None, "type", "checking", FIELD_TEXT, false),
            (None, "address", "25 Gresham St", FIELD_TEXT, false),
            (None, "website", "https://lloyds.example", FIELD_TEXT, false),
        ]
    );

    // The network is the template's; the base station is kept beside it.
    let wifi = &r.entries[1];
    assert_eq!(wifi.kind, EntryKind::Custom);
    assert_eq!(wifi.template.as_deref(), Some("wifi"));
    assert_eq!(
        rows(&wifi.extra),
        [
            (Some("ssid"), "network name", "home", FIELD_TEXT, false),
            (
                Some("password"),
                "wireless network password",
                "hunter2",
                FIELD_SECRET,
                true
            ),
            (
                Some("security"),
                "wireless security",
                "wpa2p",
                FIELD_TEXT,
                false
            ),
            (None, "base station name", "AirPort", FIELD_TEXT, false),
            (None, "base station password", "admin1", FIELD_SECRET, true),
            (None, "server / IP address", "10.0.1.1", FIELD_TEXT, false),
        ]
    );

    let licence = &r.entries[2];
    assert_eq!(licence.kind, EntryKind::Custom);
    assert_eq!(licence.template.as_deref(), Some("software_license"));
    assert_eq!(
        rows(&licence.extra),
        [
            (
                Some("license_key"),
                "license key",
                "ABCD-EFGH",
                FIELD_SECRET,
                true
            ),
            (
                Some("licensed_to"),
                "licensed to",
                "Octo Cat",
                FIELD_TEXT,
                false
            ),
            (
                Some("email"),
                "registered email",
                "octo@example.com",
                FIELD_EMAIL,
                false
            ),
            (
                Some("purchase_date"),
                "purchase date",
                "2020-06-01",
                FIELD_DATE,
                false
            ),
            (Some("version"), "version", "2024.1", FIELD_TEXT, false),
            (
                Some("website"),
                "website",
                "https://ide.example",
                FIELD_URL,
                false
            ),
            (None, "company", "Octo Inc", FIELD_TEXT, false),
            (
                None,
                "download page",
                "https://ide.example/download",
                FIELD_URL,
                false
            ),
            (None, "publisher", "IDE Co", FIELD_TEXT, false),
            (None, "order number", "42", FIELD_TEXT, false),
            (
                None,
                "registered email provider",
                "gmail",
                FIELD_TEXT,
                false
            ),
        ]
    );

    let wallet = &r.entries[3];
    assert_eq!(wallet.kind, EntryKind::Custom);
    assert_eq!(wallet.template.as_deref(), Some("crypto_wallet"));
    assert_eq!(
        rows(&wallet.extra),
        [
            (
                Some("recovery_phrase"),
                "recovery phrase",
                "abandon ability able",
                FIELD_SECRET,
                true
            ),
            (
                Some("address"),
                "wallet address",
                "bc1qxy",
                FIELD_TEXT,
                false
            ),
            (Some("pin"), "password", "pw", FIELD_SECRET, true),
        ]
    );

    // A membership's expiry is a month, not a day: it fills its key as text.
    let gym = &r.entries[4];
    assert_eq!(gym.kind, EntryKind::Custom);
    assert_eq!(gym.template.as_deref(), Some("membership"));
    assert_eq!(
        rows(&gym.extra),
        [
            (Some("organization"), "group", "Gym Co", FIELD_TEXT, false),
            (Some("member_number"), "member ID", "M-9", FIELD_TEXT, false),
            (
                Some("member_name"),
                "member name",
                "Octo Cat",
                FIELD_TEXT,
                false
            ),
            (
                Some("expiry_date"),
                "expiry date",
                "2027-05",
                FIELD_TEXT,
                false
            ),
            (
                Some("phone"),
                "telephone",
                "+1 555 0100",
                FIELD_PHONE,
                false
            ),
            (
                Some("website"),
                "website",
                "https://gym.example",
                FIELD_URL,
                false
            ),
            (None, "member since", "2020-01", FIELD_TEXT, false),
            (None, "PIN", "4321", FIELD_SECRET, true),
        ]
    );

    let server = &r.entries[5];
    assert_eq!(server.kind, EntryKind::Custom);
    assert_eq!(server.template.as_deref(), Some("server"));
    assert_eq!(
        rows(&server.extra),
        [
            (Some("host"), "URL", "box.example", FIELD_TEXT, false),
            (Some("username"), "username", "root", FIELD_TEXT, false),
            (Some("password"), "password", "toor", FIELD_SECRET, true),
            (
                Some("admin_url"),
                "admin console URL",
                "https://box.example:8443",
                FIELD_URL,
                false
            ),
            (None, "admin console username", "admin", FIELD_TEXT, false),
            (None, "console password", "adminpw", FIELD_SECRET, true),
            (None, "name", "Hetzner", FIELD_TEXT, false),
        ]
    );

    let db = &r.entries[6];
    assert_eq!(db.kind, EntryKind::Custom);
    assert_eq!(db.template.as_deref(), Some("database"));
    assert_eq!(
        rows(&db.extra),
        [
            (Some("db_type"), "type", "postgresql", FIELD_TEXT, false),
            (Some("host"), "server", "db.example", FIELD_TEXT, false),
            (Some("port"), "port", "5432", FIELD_TEXT, false),
            (Some("database"), "database", "app", FIELD_TEXT, false),
            (Some("username"), "username", "app", FIELD_TEXT, false),
            (Some("password"), "Password", "s3cret", FIELD_SECRET, true),
            (None, "alias", "prod", FIELD_TEXT, false),
            (
                None,
                "connection options",
                "sslmode=require",
                FIELD_TEXT,
                false
            ),
        ]
    );

    // A Reward Program has no template: a note, every field kept.
    let miles = &r.entries[7];
    assert_eq!(miles.kind, EntryKind::Note);
    assert_eq!(miles.template, None);
    assert_eq!(
        miles.extra,
        vec![field("member ID", "FF-1"), concealed("PIN", "0000")]
    );
}

// Across vaults the rows keep counting and each item wears its vault's name;
// the trash stays behind, the archive comes in, and an item with files says
// so without reading as skipped. A null list is an empty one, and a null
// object (a vault without attributes, an item without details) is a blank one.
#[test]
fn onepux_reads_several_vaults_the_archive_and_the_files_left_behind() {
    let file = onepux(
        r#"{"accounts":[{"vaults":[
          {"attrs":{"name":"Personal"},"items":[
            {"categoryUuid":"001","state":"trashed","overview":{"title":"Gone"},"details":{"loginFields":[{"value":"p","designation":"password"}]}},
            {"categoryUuid":"001","state":"archived","overview":{"title":"Kept","tags":null,"urls":null},
              "details":{"loginFields":null,"sections":null,"passwordHistory":null,"password":"p"}}]},
          {"attrs":{"name":"Work"},"items":[
            {"categoryUuid":"006","overview":{"title":"Scan"},"details":{"documentAttributes":{"fileName":"scan.pdf","documentId":"d","decryptedSize":10},
              "sections":[{"fields":[{"title":"photo","id":"f","value":{"file":{"fileName":"photo.png","documentId":"p","decryptedSize":5}}}]}]}},
            {"categoryUuid":"001","overview":{"title":""},"details":{}}]},
          {"attrs":null,"items":[{"categoryUuid":"003","overview":{"title":"Bare"},"details":null}]}]},
          {"vaults":null}]}"#,
    );
    let r = parse(Format::Onepux, &file);
    assert_eq!(r.entries.len(), 3);
    assert_eq!(r.entries[0].title, "Kept");
    assert_eq!(r.entries[0].password.as_deref(), Some("p"));
    assert_eq!(r.entries[0].tags, vec!["Personal".to_string()]);
    assert_eq!(r.entries[1].title, "Scan");
    assert_eq!(r.entries[1].kind, EntryKind::Note);
    assert_eq!(r.entries[1].tags, vec!["Work".to_string()]);
    assert!(r.entries[1].extra.is_empty());
    assert_eq!(r.entries[2].title, "Bare");
    assert!(r.entries[2].tags.is_empty());
    assert_eq!(r.warnings.len(), 1);
    assert_eq!(r.warnings[0].row, 3);
    assert_eq!(
        r.warnings[0].message,
        "2 attachment(s) not imported; keep the export"
    );
    assert_eq!(r.errors.len(), 1);
    assert_eq!(r.errors[0].row, 4);
    assert_eq!(r.errors[0].message, "item has no title");

    // One vault: its name says nothing and is not a tag.
    let r = parse(
        Format::Onepux,
        &onepux(&one_vault(
            r#"{"categoryUuid":"003","overview":{"title":"N"},"details":{}}"#,
        )),
    );
    assert!(r.entries[0].tags.is_empty());
}

// A login's sites are its websites, the one in `url` first and each once, all
// under the `site` rule: `overview.urls` has no member for a rule. A section's
// fields take the type their kind says — concealed is a secret; a date, an
// email address, a URL and a phone number are those — and a string 1Password
// shows over several lines is multi-line text. Anything else is text.
#[test]
fn onepux_keeps_every_site_of_a_login_and_types_its_fields() {
    let file = onepux(&one_vault(
        r#"{"categoryUuid":"001","overview":{"title":"Acme","url":"https://b.example",
            "urls":[{"label":"","url":"https://a.example"},{"label":"login","url":"https://b.example"},
                    {"label":"","url":""},{"label":"old","url":"https://c.example"}]},
          "details":{"loginFields":[{"value":"neo","name":"user","designation":"username"}],
            "sections":[{"fields":[
              {"title":"pin","id":"p","value":{"concealed":"0000"}},
              {"title":"renewal","id":"r","value":{"date":1906588800}},
              {"title":"e-mail","id":"m","value":{"email":{"email_address":"neo@a.example"}}},
              {"title":"billing","id":"b","value":{"email":{"email_address":"billing@a.example"}}},
              {"title":"portal","id":"u","value":{"url":"https://portal.a.example"}},
              {"title":"support","id":"s","value":{"phone":"+1 555 0100"}},
              {"title":"address","id":"a","value":{"string":"1 Main St\nSpringfield"},"multiline":true},
              {"title":"code","id":"c","value":{"string":"A1"},"multiline":false},
              {"title":"expiry","id":"x","value":{"monthYear":203005}}]}]}}"#,
    ));
    let r = parse(Format::Onepux, &file);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let e = &r.entries[0];
    assert_eq!(e.kind, EntryKind::Login);
    assert_eq!(e.url.as_deref(), Some("https://b.example"));
    assert_eq!(
        e.websites,
        vec![
            site("https://b.example"),
            site("https://a.example"),
            site("https://c.example"),
        ]
    );
    // The first address fills the slot; the second is an email field.
    assert_eq!(e.email.as_deref(), Some("neo@a.example"));
    assert_eq!(
        e.extra,
        vec![
            typed("pin", "0000", FIELD_SECRET),
            typed("renewal", "2030-06-02", FIELD_DATE),
            typed("billing", "billing@a.example", FIELD_EMAIL),
            typed("portal", "https://portal.a.example", FIELD_URL),
            typed("support", "+1 555 0100", FIELD_PHONE),
            typed("address", "1 Main St\nSpringfield", FIELD_MULTILINE),
            typed("code", "A1", FIELD_TEXT),
            typed("expiry", "2030-05", FIELD_TEXT),
        ]
    );
}

// --- websites, field types and custom items ----------------------------------

// The one form a login's websites are kept in: blank URLs dropped, the first
// as `url`, and the list only when it says more than `url` alone — so a login
// on one site reads the same however it was built.
#[test]
fn set_websites_keeps_a_list_only_when_it_says_more_than_url() {
    let mut e = ImportedEntry::default();
    e.set_websites(vec![site(""), site("https://a.example"), site("  ")]);
    assert_eq!(e.url.as_deref(), Some("https://a.example"));
    assert!(e.websites.is_empty());
    assert_eq!(e.all_websites(), vec![site("https://a.example")]);

    let exact = Website::new("https://a.example", MATCH_EXACT);
    e.set_websites(vec![exact.clone()]);
    assert_eq!(e.url.as_deref(), Some("https://a.example"));
    assert_eq!(e.websites, vec![exact]);

    e.set_websites(vec![site("https://a.example"), site("https://b.example")]);
    assert_eq!(e.websites.len(), 2);
    assert_eq!(e.all_websites(), e.websites);

    e.set_websites(Vec::new());
    assert_eq!(e.url, None);
    assert!(e.websites.is_empty());
    assert!(e.all_websites().is_empty());
}

// Every URI is one of the login's websites, its `match` read as the rule the
// app has for it: the base domain, the default and a code we do not know are
// the `site` rule, host and exact are `exact`, never is `never`. A prefix or a
// whole address says more than a rule can: it is kept as written, matched on
// its host alone, and the row says so once for each. A regular expression is
// no address at all: it is kept as a custom field, and the row says so. A
// login on one site is `url` alone.
#[test]
fn bitwarden_reads_every_uri_with_its_match() {
    let json = br#"{"items":[
      {"type":1,"name":"Acme","login":{"username":"neo","uris":[
        {"uri":"https://acme.test","match":null},
        {"uri":"https://base.acme.test","match":0},
        {"uri":"https://host.acme.test","match":1},
        {"uri":"https://acme.test/login","match":2},
        {"uri":"https://exact.acme.test/","match":3},
        {"uri":"^https://.*\\.acme\\.test$","match":4},
        {"uri":"https://never.acme.test","match":5},
        {"uri":"https://odd.acme.test","match":9},
        {"uri":"https://text.acme.test","match":"1"},
        {"uri":"","match":2},
        {"uri":"https://bare.acme.test"}]}},
      {"type":1,"name":"Plain","login":{"uris":[{"uri":"https://plain.test","match":null}]}}
    ]}"#;
    let r = parse(Format::Bitwarden, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let acme = &r.entries[0];
    assert_eq!(acme.url.as_deref(), Some("https://acme.test"));
    assert_eq!(
        acme.websites,
        vec![
            site("https://acme.test"),
            site("https://base.acme.test"),
            Website::new("https://host.acme.test", MATCH_EXACT),
            Website::new("https://acme.test/login", MATCH_EXACT),
            Website::new("https://exact.acme.test/", MATCH_EXACT),
            Website::new("https://never.acme.test", MATCH_NEVER),
            site("https://odd.acme.test"),
            Website::new("https://text.acme.test", MATCH_EXACT),
            site("https://bare.acme.test"),
        ]
    );
    let warnings: Vec<(usize, &str)> = r
        .warnings
        .iter()
        .map(|w| (w.row, w.message.as_str()))
        .collect();
    assert_eq!(
        warnings,
        [
            (
                1,
                "a website's \"starts with\" match was imported as its host only"
            ),
            (
                1,
                "a website's \"exact\" match was imported as its host only"
            ),
            (
                1,
                "a website's regular expression was imported as a custom field"
            ),
        ]
    );
    assert_eq!(
        acme.extra,
        vec![typed(
            "Website (regular expression)",
            "^https://.*\\.acme\\.test$",
            FIELD_TEXT
        )]
    );

    let plain = &r.entries[1];
    assert_eq!(plain.url.as_deref(), Some("https://plain.test"));
    assert!(plain.websites.is_empty());
}

// A login on three websites, one under each rule, with a field of each type.
fn websites_and_fields() -> ImportedEntry {
    let mut login = ImportedEntry {
        kind: EntryKind::Login,
        title: "Acme".into(),
        username: Some("neo".into()),
        password: Some("trinity".into()),
        extra: vec![
            typed("Account ID", "42", FIELD_TEXT),
            typed("Recovery PIN", "0000", FIELD_SECRET),
            typed("Address", "1 Main St\nSpringfield", FIELD_MULTILINE),
            typed("Renewal", "2027-01-31", FIELD_DATE),
            typed("Portal", "https://portal.acme.test", FIELD_URL),
            typed("Billing", "billing@acme.test", FIELD_EMAIL),
            typed("Support", "+1 555 0100", FIELD_PHONE),
        ],
        ..Default::default()
    };
    login.set_websites(vec![
        site("https://acme.test"),
        Website::new("https://login.acme.test", MATCH_EXACT),
        Website::new("https://old.acme.test", MATCH_NEVER),
    ]);
    login
}

// The fields as a format that keeps only the types in `kept` brings them back:
// every other type as the text it holds.
fn as_text_unless(extra: &[ExtraField], kept: &[&str]) -> Vec<ExtraField> {
    extra
        .iter()
        .map(|f| {
            if kept.contains(&f.field_type()) {
                f.clone()
            } else {
                typed(&f.label, &f.value, FIELD_TEXT)
            }
        })
        .collect()
}

// Bitwarden's `uris` carry every website and its rule, each said outright —
// base domain for `site`, host for `exact`, never for `never` — so none is
// left to the default of the account that reads the file.
// Its fields are hidden for a secret and text for every other type, which is
// all it has for a value a person typed, so only those two types come back.
#[test]
fn round_trip_bitwarden_websites_and_field_types() {
    let login = websites_and_fields();
    let bytes = to_bitwarden_json(std::slice::from_ref(&login)).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let item = &out["items"][0];
    assert_eq!(
        item["login"]["uris"],
        serde_json::json!([
            { "uri": "https://acme.test", "match": 0 },
            { "uri": "https://login.acme.test", "match": 1 },
            { "uri": "https://old.acme.test", "match": 5 },
        ])
    );
    let types: Vec<u64> = item["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["type"].as_u64().unwrap())
        .collect();
    assert_eq!(types, [0, 1, 0, 0, 0, 0, 0]);

    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert!(back.warnings.is_empty(), "{:?}", back.warnings);
    let expected = ImportedEntry {
        extra: as_text_unless(&login.extra, &[FIELD_TEXT, FIELD_SECRET]),
        ..login
    };
    assert_eq!(back.entries, vec![expected]);
}

// A rule is a website's own: Bitwarden may list one URI twice, never matched
// and matched by its base domain, and both come in, stay apart and go back
// out as they were.
#[test]
fn round_trip_bitwarden_one_uri_under_two_matches() {
    let json = br#"{"items":[{"type":1,"name":"Acme","login":{"uris":[
        {"uri":"https://acme.test","match":5},
        {"uri":"https://acme.test","match":0}]}}]}"#;
    let read = parse(Format::Bitwarden, json);
    assert_eq!(
        read.entries[0].websites,
        vec![
            Website::new("https://acme.test", MATCH_NEVER),
            site("https://acme.test"),
        ]
    );
    let bytes = to_bitwarden_json(&read.entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        out["items"][0]["login"]["uris"],
        serde_json::json!([
            { "uri": "https://acme.test", "match": 5 },
            { "uri": "https://acme.test", "match": 0 },
        ])
    );
    assert_eq!(parse(Format::Bitwarden, &bytes).entries, read.entries);
}

// CXF's `scope.urls` carries every website's URL but has no member for a rule,
// so each comes back under `site`. A secret, an email address and a date have
// a `fieldType` of their own there and come back as themselves; every other
// type is a string, and comes back as text.
#[test]
fn round_trip_cxf_websites_and_field_types() {
    let login = websites_and_fields();
    let bytes = to_cxf_json(std::slice::from_ref(&login)).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let item = &out["accounts"][0]["items"][0];
    assert_eq!(
        item["scope"]["urls"],
        serde_json::json!([
            "https://acme.test",
            "https://login.acme.test",
            "https://old.acme.test"
        ])
    );
    let theirs = item["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["label"] == super::export::EXTRA_LABEL)
        .unwrap();
    let types: Vec<&str> = theirs["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["fieldType"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "string",
            "concealed-string",
            "string",
            "date",
            "string",
            "email",
            "string"
        ]
    );

    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    let mut expected = ImportedEntry {
        extra: as_text_unless(
            &login.extra,
            &[FIELD_TEXT, FIELD_SECRET, FIELD_EMAIL, FIELD_DATE],
        ),
        ..login.clone()
    };
    expected.set_websites(login.websites.iter().map(|w| site(&w.url)));
    assert_eq!(back.entries, vec![expected]);
}

// A login on one website under the `site` rule is written exactly as it always
// was — one `uri` with no `match`, one scope URL — and reads back as `url`
// alone, with no list.
#[test]
fn a_login_on_one_website_exports_and_imports_as_before() {
    let login = ImportedEntry {
        kind: EntryKind::Login,
        title: "Acme".into(),
        username: Some("neo".into()),
        url: Some("https://acme.test".into()),
        ..Default::default()
    };
    let entries = vec![login];

    let bytes = to_bitwarden_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        out["items"][0]["login"]["uris"],
        serde_json::json!([{ "uri": "https://acme.test", "match": 0 }])
    );
    assert_eq!(parse(Format::Bitwarden, &bytes).entries, entries);

    let bytes = to_cxf_json(&entries).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        out["accounts"][0]["items"][0]["scope"],
        serde_json::json!({ "urls": ["https://acme.test"], "androidApps": [] })
    );
    assert_eq!(parse(Format::Cxf, &bytes).entries, entries);

    let bytes = to_generic_csv(&entries).unwrap();
    assert_eq!(super::csv::GenericCsv.parse(&bytes).entries, entries);
}

// Another exporter's login on several sites keeps every one, in order, each
// under the `site` rule; its custom fields keep the types CXF names — a
// secret, an email address, a date — and any other is text.
#[test]
fn cxf_reads_every_scope_url_and_typed_custom_fields() {
    let json =
        br#"{"version":{"major":1,"minor":0},"exporterRpId":"example.com","accounts":[{"items":[
      {"id":"aQ","title":"Acme",
       "scope":{"urls":["https://a.example","","https://b.example"],"androidApps":[]},
       "credentials":[
        {"type":"basic-auth","username":{"fieldType":"string","value":"neo"}},
        {"type":"custom-fields","label":"More","fields":[
          {"fieldType":"concealed-string","label":"PIN","value":"0000"},
          {"fieldType":"email","label":"Billing","value":"billing@a.example"},
          {"fieldType":"date","label":"Renewal","value":"2027-01-31"},
          {"fieldType":"number","label":"Seats","value":"3"},
          {"fieldType":"string","label":"Plan","value":"Pro"}
        ]}
      ]}
    ]}]}"#;
    let r = parse(Format::Cxf, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let e = &r.entries[0];
    assert_eq!(e.url.as_deref(), Some("https://a.example"));
    assert_eq!(
        e.websites,
        vec![site("https://a.example"), site("https://b.example")]
    );
    assert_eq!(
        e.extra,
        vec![
            typed("PIN", "0000", FIELD_SECRET),
            typed("Billing", "billing@a.example", FIELD_EMAIL),
            typed("Renewal", "2027-01-31", FIELD_DATE),
            typed("Seats", "3", FIELD_TEXT),
            typed("Plan", "Pro", FIELD_TEXT),
        ]
    );
}

// Every URL field of a login is one of its websites, the first one first. An
// extra takes the type Enpass gave its field: sensitive is a secret, and an
// email, a URL, a phone number and multi-line text are those; a date is a
// date once it reads as a day (see `iso_date`) and the text it was otherwise.
#[test]
fn enpass_keeps_every_website_and_types_its_extras() {
    let json = br#"{"items":[
      {"category":"login","title":"Acme","fields":[
        {"label":"Username","type":"username","value":"neo"},
        {"label":"E-mail","type":"email","value":"neo@a.example"},
        {"label":"Password","type":"password","value":"pw"},
        {"label":"Website","type":"url","value":"https://a.example"},
        {"label":"Other","type":"url","value":"https://b.example"},
        {"label":"Blank","type":"url","value":""},
        {"label":"Old","type":"url","value":"https://c.example"},
        {"label":"Recovery","type":"email","value":"backup@a.example"},
        {"label":"Phone","type":"phone","value":"+1 555 0100"},
        {"label":"Address","type":"multiline","value":"1 Main St\nSpringfield"},
        {"label":"Renewal","type":"date","value":"31/01/2027"},
        {"label":"Joined","type":"date","value":"01/06/2020"},
        {"label":"Secret","type":"text","value":"s3","sensitive":1},
        {"label":"Seats","type":"numeric","value":"3"}]},
      {"category":"note","title":"Router","fields":[
        {"label":"Admin","type":"url","value":"http://192.168.0.1"}]}
    ]}"#;
    let r = parse(Format::Enpass, json);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    let login = &r.entries[0];
    assert_eq!(login.url.as_deref(), Some("https://a.example"));
    assert_eq!(
        login.websites,
        vec![
            site("https://a.example"),
            site("https://b.example"),
            site("https://c.example"),
        ]
    );
    assert_eq!(login.email.as_deref(), Some("neo@a.example"));
    assert_eq!(
        login.extra,
        vec![
            typed("Recovery", "backup@a.example", FIELD_EMAIL),
            typed("Phone", "+1 555 0100", FIELD_PHONE),
            typed("Address", "1 Main St\nSpringfield", FIELD_MULTILINE),
            typed("Renewal", "2027-01-31", FIELD_DATE),
            typed("Joined", "01/06/2020", FIELD_TEXT),
            typed("Secret", "s3", FIELD_SECRET),
            typed("Seats", "3", FIELD_TEXT),
        ]
    );
    // A note has no websites: its URL is a URL field.
    assert_eq!(
        r.entries[1].extra,
        vec![typed("Admin", "http://192.168.0.1", FIELD_URL)]
    );
}

fn custom_item() -> ImportedEntry {
    ImportedEntry {
        kind: EntryKind::Custom,
        title: "Bank".into(),
        notes: Some("joint account".into()),
        template: Some("bank_account".into()),
        extra: vec![
            typed("IBAN", "GB33BUKB20201555555555", FIELD_TEXT),
            typed("Online PIN", "4321", FIELD_SECRET),
        ],
        ..Default::default()
    }
}

// A custom item is its title, its note and its fields. Bitwarden has no item
// for one, so it goes out as a secure note carrying all three, and CXF writes
// the three as it would a note's. One-way in both: it comes back as a note —
// with or without a note of its own — and the template it was made from stays
// behind. Our CSV has no column for the fields, so it writes no row for one.
#[test]
fn a_custom_item_exports_as_a_note_and_not_at_all_to_csv() {
    let item = custom_item();
    let as_note = ImportedEntry {
        kind: EntryKind::Note,
        template: None,
        ..item.clone()
    };

    let bytes = to_bitwarden_json(std::slice::from_ref(&item)).unwrap();
    let out: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(out["items"][0]["type"], 2);
    assert_eq!(out["items"][0]["notes"], "joint account");
    assert!(!String::from_utf8_lossy(&bytes).contains("bank_account"));
    let back = parse(Format::Bitwarden, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, vec![as_note.clone()]);

    let bytes = to_cxf_json(std::slice::from_ref(&item)).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("bank_account"));
    let back = parse(Format::Cxf, &bytes);
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(back.entries, vec![as_note.clone()]);

    let bare = ImportedEntry {
        notes: None,
        ..item.clone()
    };
    let back = parse(Format::Cxf, &to_cxf_json(&[bare]).unwrap());
    assert!(back.errors.is_empty(), "{:?}", back.errors);
    assert_eq!(
        back.entries,
        vec![ImportedEntry {
            notes: None,
            ..as_note
        }]
    );

    let login = ImportedEntry {
        kind: EntryKind::Login,
        title: "Acme".into(),
        ..Default::default()
    };
    let bytes = to_generic_csv(&[item, login.clone()]).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("Bank"));
    assert_eq!(super::csv::GenericCsv.parse(&bytes).entries, vec![login]);
}
