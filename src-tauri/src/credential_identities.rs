//! The credential identities iOS offers above the keyboard (QuickType) for the
//! AutoFill extension, `app.rowel.mobile.autofill`: one per website under the
//! site rule of a login with a username, and one per passkey, in the open
//! lockbox and in every lockbox that fills beside it (`aside::filling`). An
//! identity is only a name for an account — a domain and a username, or a
//! relying party and a credential id — and never a secret; tapping one is what
//! makes the extension ask for the unlock and read the row the identity's
//! record id names, in the lockbox it names.
//!
//! The whole list is replaced on every change rather than patched, and it stays
//! published while the vault is locked, as 1Password's and Bitwarden's do: a
//! lock does not change which accounts there are.
//!
//! iOS only. Everywhere else [`publish`] and [`clear`] are empty, so the call
//! sites need no `cfg` of their own.

use tauri::AppHandle;

/// Replace what iOS holds with the open vault's identities. Returns at once:
/// the work happens on a thread of its own, so no command waits on the vault
/// read or on iOS. A locked vault publishes nothing and leaves what is there.
pub fn publish(app: &AppHandle) {
    #[cfg(target_os = "ios")]
    ios::publish(app);
    #[cfg(not(target_os = "ios"))]
    let _ = app;
}

/// Remove every identity: the vault they named is gone.
pub fn clear() {
    #[cfg(target_os = "ios")]
    ios::clear();
}

/// One identity, in plain data, before it becomes an AuthenticationServices
/// object. `record` is `"<workspace id>/<entry id>"`: what the extension looks
/// the row up by once the vault is open.
#[cfg(any(target_os = "ios", test))]
#[derive(Debug, PartialEq)]
enum Identity {
    Password {
        record: String,
        host: String,
        user: String,
    },
    Passkey {
        record: String,
        rp_id: String,
        user_name: String,
        credential_id: Vec<u8>,
        user_handle: Vec<u8>,
    },
}

/// The identities for one workspace's logins, each unsealed: which websites
/// are published is under each website's rule, and the rules are sealed.
///
/// A password identity needs a name to sign in with (`Entry::login_name`, the
/// rule the browser extension fills by) and a password, and is published once
/// for each host the login has a website under the site rule on
/// (`host::published_hosts`): none for a `never` website, and none for an
/// `exact` one, which iOS would offer and fill on a subdomain. A login
/// with no password — the passkey-only kind an import brings — gets none: a
/// suggestion that fills an empty password is not one. A passkey whose id or
/// handle will not decode is skipped rather than published as bytes that
/// name no credential.
#[cfg(any(target_os = "ios", test))]
fn identities(
    workspace: &str,
    logins: impl IntoIterator<Item = crate::models::Entry>,
) -> Vec<Identity> {
    use rowel_core::passkey::key::{decode_credential_id, decode_user_handle};

    let mut out = Vec::new();
    for login in logins.into_iter().filter(|login| login.kind == "login") {
        let record = format!("{workspace}/{}", login.id);
        let user = login.login_name().map(str::trim).filter(|u| !u.is_empty());
        if let Some(user) = user.filter(|_| login.has_password()) {
            for host in rowel_core::host::published_hosts(&login) {
                out.push(Identity::Password {
                    record: record.clone(),
                    host,
                    user: user.to_string(),
                });
            }
        }
        for passkey in login
            .passkeys
            .iter()
            .flatten()
            .filter(|p| !p.rp_id.is_empty())
        {
            let decoded = decode_credential_id(&passkey.credential_id)
                .and_then(|id| Ok((id, decode_user_handle(&passkey.user_handle)?)));
            match decoded {
                Ok((credential_id, user_handle)) => out.push(Identity::Passkey {
                    record: record.clone(),
                    rp_id: passkey.rp_id.clone(),
                    user_name: passkey.user_name.clone(),
                    credential_id,
                    user_handle,
                }),
                Err(e) => log::warn!("a passkey on entry {} is not published: {e}", login.id),
            }
        }
    }
    out
}

/// The logins among `records`, unsealed with `cipher` one at a time as they
/// are asked for, so [`identities`] drops each before the next is opened. A row
/// that will not unseal is left out: it could not be filled either.
#[cfg(any(target_os = "ios", test))]
fn logins_of<'a>(
    cipher: &'a crate::crypto::PayloadCipher,
    records: &'a [crate::store::Record],
) -> impl Iterator<Item = crate::models::Entry> + 'a {
    records
        .iter()
        .filter(|record| record.kind == "login")
        .filter_map(|record| cipher.unseal(&record.id, &record.payload).ok())
}

/// The identities of `held`, a lockbox beside the open one, read from its
/// own database with its own key. For a caller holding the run claim.
#[cfg(any(target_os = "ios", test))]
fn identities_beside(held: &crate::aside::Held) -> crate::error::Result<Vec<Identity>> {
    let (key, store) = crate::aside::open_lockbox(&held.dir, held.material.clone())?;
    let records = crate::session::live_records(&store)?;
    Ok(identities(
        &held.id,
        logins_of(&key.payload_cipher(), &records),
    ))
}

#[cfg(target_os = "ios")]
mod ios {
    use std::ptr::NonNull;
    use std::sync::{mpsc, Mutex, PoisonError};
    use std::time::Duration;

    use block2::{DynBlock, RcBlock};
    use objc2::rc::Retained;
    use objc2::runtime::{Bool, ProtocolObject};
    use objc2::AllocAnyThread;
    use objc2_authentication_services::{
        ASCredentialIdentity, ASCredentialIdentityStore, ASCredentialIdentityStoreState,
        ASCredentialServiceIdentifier, ASCredentialServiceIdentifierType,
        ASPasskeyCredentialIdentity, ASPasswordCredentialIdentity,
    };
    use objc2_foundation::{
        NSArray, NSData, NSError, NSOperatingSystemVersion, NSProcessInfo, NSString,
    };
    use tauri::{AppHandle, Manager};

    use super::Identity;
    use crate::state::AppState;

    // One publish or clear at a time, each reading the vault when its turn
    // comes: whichever runs last read it after every change that asked for
    // one, so iOS ends up holding the newest list rather than whichever
    // finished last.
    static TURN: Mutex<()> = Mutex::new(());

    // iOS answers on a queue of its own; a store that never answers must not
    // park the thread for good.
    const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

    pub(super) fn publish(app: &AppHandle) {
        let app = app.clone();
        std::thread::spawn(move || {
            let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(identities) = collect(&app) else {
                return;
            };
            if let Err(e) = replace(&identities) {
                log::warn!("could not publish credential identities to iOS: {e}");
            }
        });
    }

    pub(super) fn clear() {
        std::thread::spawn(|| {
            let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
            let store = unsafe { ASCredentialIdentityStore::sharedStore() };
            let removed = enabled(&store).and_then(|enabled| {
                if !enabled {
                    return Ok(());
                }
                wait(|done| unsafe {
                    store.removeAllCredentialIdentitiesWithCompletion(Some(done))
                })
            });
            if let Err(e) = removed {
                log::warn!("could not remove the credential identities from iOS: {e}");
            }
        });
    }

    // The open vault's logins, read under the session lock and unsealed after
    // it is let go, as the audit reads them, and then those of the lockboxes
    // beside it. `None` when no vault is open. The workspace id is read before
    // the lock, the order every other reader of the two takes.
    fn collect(app: &AppHandle) -> Option<Vec<Identity>> {
        let workspace = crate::workspace::active_id(app);
        let state = app.state::<AppState>();
        let (epoch, cipher, records) = {
            let session = state.session.lock();
            let records = crate::session::live_records(session.store().ok()?)
                .map_err(|e| log::warn!("credential identities: could not read the vault: {e}"))
                .ok()?;
            (session.epoch(), session.payload_cipher().ok()?, records)
        };
        let mut identities = super::identities(&workspace, super::logins_of(&cipher, &records));
        identities.extend(beside(app, epoch)?);
        Some(identities)
    }

    // The identities of the lockboxes that fill beside the open one, read
    // under the run claim, waited for as a move between lockboxes waits.
    // `None` when the claim was not had or the session ended meanwhile: what
    // iOS holds then stays as it was, rather than losing their suggestions to
    // a run in flight. A lockbox that will not open is left out.
    fn beside(app: &AppHandle, epoch: crate::session::Epoch) -> Option<Vec<Identity>> {
        let lockboxes = crate::aside::filling(app, epoch).ok()?.beside;
        if lockboxes.is_empty() {
            return Some(Vec::new());
        }
        let _claim = crate::commands::sync::wait_aside(app).ok()?;
        let mut identities = Vec::new();
        for (_, held) in &lockboxes {
            match super::identities_beside(held) {
                Ok(found) => identities.extend(found),
                Err(e) => log::info!("lockbox {} is left out of iOS's suggestions: {e}", held.id),
            }
        }
        crate::commands::same_session(&app.state::<AppState>(), epoch).ok()?;
        Some(identities)
    }

    // Replace the store's identities with `identities`. Nothing is written
    // while Rowel is not the AutoFill provider the user chose in Settings —
    // iOS refuses the write then, and drops what it held when the user turned
    // the provider off.
    //
    // Passkey identities, and the call that takes both kinds, are iOS 17; the
    // app runs from 16, where the password-only call is what there is.
    fn replace(identities: &[Identity]) -> Result<(), String> {
        let store = unsafe { ASCredentialIdentityStore::sharedStore() };
        if !enabled(&store)? {
            // Said, not just skipped: a suggestion that never appears looks
            // the same as one that was refused, and this is the one place
            // that knows which.
            log::info!(
                "credential identities: Rowel is not an enabled AutoFill provider in iOS Settings; {} not published",
                identities.len()
            );
            return Ok(());
        }
        let (passwords, passkeys) =
            identities
                .iter()
                .fold((0, 0), |(p, k), identity| match identity {
                    Identity::Password { .. } => (p + 1, k),
                    Identity::Passkey { .. } => (p, k + 1),
                });
        let ios_17 = NSProcessInfo::processInfo().isOperatingSystemAtLeastVersion(
            NSOperatingSystemVersion {
                majorVersion: 17,
                minorVersion: 0,
                patchVersion: 0,
            },
        );
        if ios_17 {
            log::info!(
                "credential identities: publishing {passwords} passwords and {passkeys} passkeys to iOS"
            );
            let all: Vec<Retained<ProtocolObject<dyn ASCredentialIdentity>>> = identities
                .iter()
                .map(|identity| match identity {
                    Identity::Password { record, host, user } => {
                        ProtocolObject::from_retained(password(record, host, user))
                    }
                    Identity::Passkey {
                        record,
                        rp_id,
                        user_name,
                        credential_id,
                        user_handle,
                    } => ProtocolObject::from_retained(unsafe {
                        ASPasskeyCredentialIdentity::identityWithRelyingPartyIdentifier_userName_credentialID_userHandle_recordIdentifier(
                            &NSString::from_str(rp_id),
                            &NSString::from_str(user_name),
                            &NSData::with_bytes(credential_id),
                            &NSData::with_bytes(user_handle),
                            Some(&NSString::from_str(record)),
                        )
                    }),
                })
                .collect();
            let all = NSArray::from_retained_slice(&all);
            wait(|done| unsafe {
                store.replaceCredentialIdentityEntries_completion(&all, Some(done))
            })
        } else {
            log::info!(
                "credential identities: publishing {passwords} passwords to iOS ({passkeys} passkeys not sent: iOS 16 takes passwords only)"
            );
            let passwords: Vec<_> = identities
                .iter()
                .filter_map(|identity| match identity {
                    Identity::Password { record, host, user } => Some(password(record, host, user)),
                    Identity::Passkey { .. } => None,
                })
                .collect();
            let passwords = NSArray::from_retained_slice(&passwords);
            // Deprecated in iOS 17 for the call above, and the only one on 16.
            #[allow(deprecated)]
            wait(|done| unsafe {
                store.replaceCredentialIdentitiesWithIdentities_completion(&passwords, Some(done))
            })
        }
    }

    fn password(record: &str, host: &str, user: &str) -> Retained<ASPasswordCredentialIdentity> {
        unsafe {
            let service = ASCredentialServiceIdentifier::initWithIdentifier_type(
                ASCredentialServiceIdentifier::alloc(),
                &NSString::from_str(host),
                ASCredentialServiceIdentifierType::Domain,
            );
            ASPasswordCredentialIdentity::identityWithServiceIdentifier_user_recordIdentifier(
                &service,
                &NSString::from_str(user),
                Some(&NSString::from_str(record)),
            )
        }
    }

    // Whether Rowel is an enabled AutoFill provider.
    fn enabled(store: &ASCredentialIdentityStore) -> Result<bool, String> {
        let (tx, rx) = mpsc::channel();
        let answer = RcBlock::new(move |state: NonNull<ASCredentialIdentityStoreState>| {
            let _ = tx.send(unsafe { state.as_ref().isEnabled() });
        });
        unsafe { store.getCredentialIdentityStoreStateWithCompletion(&answer) };
        rx.recv_timeout(ANSWER_TIMEOUT)
            .map_err(|_| "the credential identity store did not answer".to_string())
    }

    // Make one store call and wait for its completion handler, reading the
    // error out inside it: the pointer is only good for the call.
    fn wait(call: impl FnOnce(&DynBlock<dyn Fn(Bool, *mut NSError)>)) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        let done = RcBlock::new(move |ok: Bool, error: *mut NSError| {
            let outcome = if ok.as_bool() {
                Ok(())
            } else {
                Err(unsafe { error.as_ref() }
                    .map(|e| e.localizedDescription().to_string())
                    .unwrap_or_else(|| "the credential identity store refused".into()))
            };
            let _ = tx.send(outcome);
        });
        call(&done);
        rx.recv_timeout(ANSWER_TIMEOUT)
            .map_err(|_| "the credential identity store did not answer".to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Entry, Passkey};

    fn login(id: &str, website: &str, username: &str, password: &str) -> Entry {
        let mut entry = Entry::default();
        entry.id = id.into();
        entry.kind = "login".into();
        entry.title = id.into();
        entry.website = Some(website.into());
        entry.username = Some(username.into());
        entry.password = Some(password.into());
        entry
    }

    fn passkey(credential_id: &str, user_handle: &str) -> Passkey {
        Passkey {
            credential_id: credential_id.into(),
            rp_id: "acme.test".into(),
            rp_name: None,
            user_handle: user_handle.into(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            private_key: String::new(),
            counter: 0,
            created_at: None,
        }
    }

    fn password(record: &str, host: &str, user: &str) -> Identity {
        Identity::Password {
            record: record.into(),
            host: host.into(),
            user: user.into(),
        }
    }

    // The common case: one website and a username, published under the
    // website's host, the record naming the workspace and the row.
    #[test]
    fn a_login_with_a_host_and_a_username_is_one_password_identity() {
        assert_eq!(
            identities(
                "default",
                [login("e1", "https://acme.test/login", "alice", "pw")]
            ),
            [password("default/e1", "acme.test", "alice")]
        );
    }

    // One identity for each website under the site rule, under its host, a
    // host two websites share once. None for a never website, and none for
    // an exact one: iOS would offer it on a subdomain and the tap would not
    // say so.
    #[test]
    fn a_login_is_published_once_for_each_website_under_the_site_rule() {
        let entry: Entry = serde_json::from_value(serde_json::json!({
            "id": "e1", "type": "login", "title": "Acme",
            "username": "alice", "password": "pw",
            "website": "https://acme.test",
            "websites": [
                {"url": "https://acme.test", "match": "site"},
                {"url": "https://portal.corp.test:8443", "match": "exact"},
                {"url": "https://partner.test", "match": "never"},
                {"url": "http://acme.test/other", "match": "site"},
                {"url": "https://sso.acme.test", "match": "site"}
            ]
        }))
        .unwrap();
        assert_eq!(
            identities("default", [entry]),
            [
                password("default/e1", "acme.test", "alice"),
                password("default/e1", "sso.acme.test", "alice"),
            ]
        );

        for rule in ["exact", "never"] {
            let only: Entry = serde_json::from_value(serde_json::json!({
                "id": "e2", "type": "login", "title": "Partner",
                "username": "alice", "password": "pw",
                "website": "https://partner.test",
                "websites": [{"url": "https://partner.test", "match": rule}]
            }))
            .unwrap();
            assert!(identities("default", [only]).is_empty(), "{rule}");
        }
    }

    // No site, nothing for iOS to match a page or an app against.
    #[test]
    fn a_login_with_no_host_is_not_published() {
        assert!(identities("default", [login("e1", "", "alice", "pw")]).is_empty());
    }

    // A blank username goes by the email that stands in for it — the same
    // name the browser extension fills.
    #[test]
    fn a_login_with_no_username_goes_by_its_email() {
        let entry = {
            let mut entry = login("e1", "acme.test", "", "pw");
            entry.email = Some("alice@acme.test".into());
            entry
        };
        assert_eq!(
            identities("w2", [entry]),
            [password("w2/e1", "acme.test", "alice@acme.test")]
        );
    }

    // Neither a username nor an email: no name to suggest. No password:
    // nothing to fill.
    #[test]
    fn a_login_with_no_name_or_no_password_is_not_published() {
        assert!(identities("default", [login("e1", "acme.test", "", "pw")]).is_empty());
        assert!(identities("default", [login("e2", "acme.test", "bob", "")]).is_empty());
    }

    // A Bitwarden passkey carries its credential id as a GUID; what iOS gets
    // is the 16 raw bytes the site knows it by, and the handle's raw bytes.
    // It has no password, so it is published as a passkey alone.
    #[test]
    fn a_passkey_with_a_guid_id_is_published_as_its_raw_bytes() {
        let entry = {
            let mut entry = Entry::default();
            entry.id = "e1".into();
            entry.kind = "login".into();
            entry.username = Some("alice".into());
            entry.passkeys = Some(vec![passkey(
                "0f8e2a3b-1c4d-4e5f-8a9b-0c1d2e3f4a5b",
                "dWgx",
            )]);
            entry
        };
        assert_eq!(
            identities("default", [entry]),
            [Identity::Passkey {
                record: "default/e1".into(),
                rp_id: "acme.test".into(),
                user_name: "alice".into(),
                credential_id: hex::decode("0f8e2a3b1c4d4e5f8a9b0c1d2e3f4a5b").unwrap(),
                user_handle: b"uh1".to_vec(),
            }]
        );
    }

    // A login with both: a password suggestion, under the passkey's rpId
    // when it has no website of its own, and a passkey one.
    #[test]
    fn a_login_with_a_password_and_a_passkey_is_both() {
        let entry = {
            let mut entry = login("e1", "", "alice", "pw");
            entry.passkeys = Some(vec![passkey("Y3JlZA", "dWgx")]);
            entry
        };
        let out = identities("default", [entry]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], password("default/e1", "acme.test", "alice"));
        assert!(
            matches!(&out[1], Identity::Passkey { credential_id, .. } if credential_id == b"cred")
        );
    }

    // Bytes that name no credential are not published; the rest of the vault is.
    #[test]
    fn a_passkey_that_will_not_decode_is_skipped() {
        let broken = {
            let mut entry = Entry::default();
            entry.id = "e1".into();
            entry.kind = "login".into();
            entry.passkeys = Some(vec![passkey("not base64url!", "dWgx")]);
            entry
        };
        let fine = login("e2", "other.test", "bob", "pw");
        assert_eq!(
            identities("default", [broken, fine]),
            [password("default/e2", "other.test", "bob")]
        );
    }

    // A lockbox beside the open one is published from its own database with
    // its own key, under records that name it, its archive left out; one that
    // does not open with the key the ring holds publishes nothing.
    #[test]
    fn a_lockbox_beside_the_open_one_is_published_under_records_naming_it() {
        use crate::crypto::{KdfParams, VaultKey};
        use crate::store::{migrate, SqliteStore, VaultStore};
        use zeroize::Zeroizing;

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(crate::storage::KDF_SIDECAR_FILE),
            KdfParams::default_argon2id().to_json().unwrap(),
        )
        .unwrap();
        let key = VaultKey::from_material(Zeroizing::new(vec![2; 32]), true);
        let store = SqliteStore::open(
            &dir.path().join(crate::storage::DB_FILE),
            &*key.sqlcipher_key(),
        )
        .unwrap();
        for entry in [
            login("e1", "https://acme.test/login", "alice", "pw"),
            login("old", "https://old.test", "bob", "pw"),
        ] {
            let payload = key.payload_cipher().seal(&entry).unwrap();
            store
                .upsert(&migrate::build_record(&entry, payload).unwrap())
                .unwrap();
        }
        store.delete("old").unwrap();
        drop(store);
        let held = |byte: u8| crate::aside::Held {
            id: "w2".into(),
            dir: dir.path().to_path_buf(),
            material: Zeroizing::new(vec![byte; 32]),
        };

        assert_eq!(
            identities_beside(&held(2)).unwrap(),
            [password("w2/e1", "acme.test", "alice")]
        );
        assert!(identities_beside(&held(3)).is_err());
    }

    // Only logins: a card or a note is never an account to sign in to.
    #[test]
    fn only_logins_are_published() {
        let card = {
            let mut entry = login("c1", "acme.test", "alice", "pw");
            entry.kind = "card".into();
            entry
        };
        assert!(identities("default", [card]).is_empty());
    }
}
