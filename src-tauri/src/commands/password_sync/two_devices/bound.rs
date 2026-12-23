//! Lockboxes on a bound key: what a device makes of a pack whose header was
//! written by someone who holds an old recovery code and can write the account.

use serde_json::{json, Value};

use super::*;
use crate::crypto::Succession;
use crate::sync::restore::Secret;

fn bound(salt: u8, gen: u32, lockbox: &str) -> String {
    edited(&params(salt, gen), |header| {
        header["algo"] = json!("argon2id-bound");
        header["gen"] = json!(gen);
        header["lockbox"] = json!(lockbox);
        header["nonce"] = json!("n0");
    })
}

fn edited(header: &str, edit: impl FnOnce(&mut Value)) -> String {
    let mut header = serde_json::from_str(header).unwrap();
    edit(&mut header);
    let params: KdfParams = serde_json::from_value(header).unwrap();
    params.to_json().unwrap()
}

fn relabelled(bytes: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let pack = pack::unpack(bytes).unwrap();
    let header = edited(&pack.kdf_params_json, edit);
    pack::pack(&header, pack.recovery.as_ref(), &pack.snapshot)
}

fn opens(bytes: &[u8], password: &str) -> bool {
    let pack = pack::unpack(bytes).unwrap();
    let key = derive(password, &pack.kdf_params_json);
    let scratch = tempfile::tempdir().unwrap();
    engine::records_from_snapshot(&pack.snapshot, &*key.sqlcipher_key(), scratch.path()).is_ok()
}

fn pack_of(account: &FakeStore, vault: &str) -> Vec<u8> {
    account.bytes(&layout::vault_file_name(vault)).unwrap()
}

fn put(account: &FakeStore, vault: &str, bytes: &[u8]) {
    account.put(&layout::vault_file_name(vault), bytes);
}

fn bind(device: &mut Device) {
    let next = KdfParams::from_json(&device.sidecar())
        .unwrap()
        .bind(&device.vault)
        .unwrap();
    let master = crypto::bind_master(device.key.biometric_material(), &next).unwrap();
    device.rekey(VaultKey::Argon2 { master }, &next.to_json().unwrap());
}

/// A device two re-keys on, with the pack from before its key was bound and the
/// one from its first bound key.
fn moved_on(account: &FakeStore) -> (Device, Vec<u8>, Vec<u8>) {
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    a.sync(account).unwrap();
    let unbound = pack_of(account, "v1");
    bind(&mut a);
    a.sync(account).unwrap();
    let replaced = pack_of(account, "v1");
    let current = bound(2, 2, "v1");
    a.rekey(derive(OLD, &current), &current);
    a.sync(account).unwrap();
    assert_eq!(header(account, "v1"), current);
    (a, unbound, replaced)
}

fn assert_never_followed(device: &Device, account: &FakeStore, planted: &[u8]) -> Error {
    put(account, &device.vault, planted);
    let (sidecar, digest) = (device.sidecar(), device.digest());
    let refused = device.sync(account).unwrap_err();
    assert!(
        !matches!(refused, Error::PasswordChangedRemotely),
        "asked for a password"
    );
    assert!(device.key_for_account(account, OLD).unwrap().is_none());
    assert_eq!((device.sidecar(), device.digest()), (sidecar, digest));
    assert_eq!(pack_of(account, &device.vault), planted, "nothing pushed");
    refused
}

#[test]
fn an_old_unbound_pack_under_a_later_generation_is_not_followed() {
    let account = FakeStore::default();
    let (a, unbound, _) = moved_on(&account);
    let planted = relabelled(&unbound, |header| header["gen"] = json!(9));
    assert!(opens(&planted, OLD));
    let refused = assert_never_followed(&a, &account, &planted);
    assert!(matches!(refused, Error::VaultUnderRetiredPassword));
}

#[test]
fn an_old_bound_pack_under_another_lockbox_id_is_not_followed() {
    let account = FakeStore::default();
    let (a, _, replaced) = moved_on(&account);
    let planted = relabelled(&replaced, |header| {
        header["lockbox"] = json!("v2");
        header["gen"] = json!(9);
    });
    let refused = assert_never_followed(&a, &account, &planted);
    assert!(matches!(refused, Error::Other(_)));
}

#[test]
fn an_old_bound_pack_under_a_later_generation_opens_with_no_password() {
    let account = FakeStore::default();
    let (a, _, replaced) = moved_on(&account);
    assert!(opens(&replaced, OLD));
    let (sidecar, digest) = (a.sidecar(), a.digest());
    for gen in [2, 3, 9] {
        let planted = relabelled(&replaced, |header| header["gen"] = json!(gen));
        put(&account, "v1", &planted);
        let refused = a.sync(&account).unwrap_err();
        let adopt = a.key_for_account(&account, OLD);
        if gen > a.gen() {
            assert!(matches!(refused, Error::PasswordChangedRemotely));
            assert!(matches!(adopt, Err(Error::InvalidPassword)));
        }
        assert!(!matches!(adopt, Ok(Some(_))));
        assert_eq!((a.sidecar(), a.digest()), (sidecar.clone(), digest));
        assert_eq!(pack_of(&account, "v1"), planted, "nothing pushed");
    }
}

#[test]
fn a_rekey_of_a_bound_lockbox_is_followed() {
    let account = FakeStore::default();
    let first = bound(1, 1, "v1");
    let mut a = Device::create("a", "v1", OLD, &first);
    a.write("1", "first");
    a.sync(&account).unwrap();
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();
    b.write("2", "made on b");

    let next = bound(2, 2, "v1");
    a.rekey(derive(NEW, &next), &next);
    assert!(a.sync(&account).unwrap().rekeyed_remote);

    assert!(matches!(
        b.sync(&account),
        Err(Error::PasswordChangedRemotely)
    ));
    assert!(matches!(
        b.key_for_account(&account, OLD),
        Err(Error::InvalidPassword)
    ));
    let (header, key) = b.key_for_account(&account, NEW).unwrap().unwrap();
    assert_eq!(header, next);
    b.rekey(key, &header);
    assert!(b.sync(&account).unwrap().pushed);
    a.sync(&account).unwrap();
    assert_eq!(a.digest(), b.digest());
    assert_eq!(a.title("2").as_deref(), Some("made on b"));
}

#[test]
fn a_device_on_an_unbound_key_follows_the_lockbox_being_bound() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &params(1, 3));
    a.write("1", "first");
    a.sync(&account).unwrap();
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();
    bind(&mut a);
    assert!(a.sync(&account).unwrap().rekeyed_remote);
    let bound = KdfParams::from_json(&header(&account, "v1")).unwrap();
    assert_eq!((bound.lockbox(), bound.gen()), (Some("v1"), 1));

    assert!(matches!(
        b.sync(&account),
        Err(Error::PasswordChangedRemotely)
    ));
    let (header, key) = b.key_for_account(&account, OLD).unwrap().unwrap();
    b.rekey(key, &header);
    assert_eq!(b.sidecar(), a.sidecar());
    b.sync(&account).unwrap();
    a.sync(&account).unwrap();
    assert_eq!(a.digest(), b.digest());
}

#[test]
fn a_bound_pack_of_one_lockbox_is_foreign_to_another() {
    let account = FakeStore::default();
    let theirs = Device::create("a", "v1", OLD, &bound(1, 5, "v1"));
    theirs.write("1", "theirs");
    theirs.sync(&account).unwrap();
    let planted = pack_of(&account, "v1");
    assert!(opens(&planted, OLD));

    for ours in [params(2, 0), params(2, 3), bound(2, 3, "v2")] {
        let other = Device::create("b", "v2", OLD, &ours);
        other.write("2", "ours");
        let refused = assert_never_followed(&other, &account, &planted);
        assert!(matches!(refused, Error::Other(_)), "{ours}");
    }
}

#[test]
fn a_bound_pack_filed_as_another_lockbox_is_not_restored() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &bound(1, 1, "v1"));
    let code = a.make_kit(NOW);
    a.sync(&account).unwrap();
    let bytes = pack_of(&account, "v1");

    for secret in [Secret::Password(OLD), Secret::Code(&code)] {
        let restored = |filed_as| {
            let dir = tempfile::tempdir().unwrap();
            let restored = restore::restore_with(
                &dir.path().join(storage::DB_FILE),
                &dir.path().join(storage::KDF_SIDECAR_FILE),
                &bytes,
                secret,
                filed_as,
            );
            let left = fs::read_dir(dir.path()).unwrap().count();
            (
                restored.map(|(_, store)| identity::vault_id(&store).unwrap()),
                left,
            )
        };
        let (refused, left) = restored(Some("v2"));
        assert!(matches!(refused, Err(Error::Other(_))));
        assert_eq!(left, 0, "nothing is written");
        for filed_as in [Some("v1"), None] {
            assert_eq!(restored(filed_as).0.unwrap().as_deref(), Some("v1"));
        }
    }
}

fn respaced(bytes: &[u8]) -> Vec<u8> {
    let pack = pack::unpack(bytes).unwrap();
    let header = pack.kdf_params_json.replacen('{', "{ ", 1);
    pack::pack(&header, pack.recovery.as_ref(), &pack.snapshot)
}

fn stolen(bytes: &[u8], code: &RecoveryCode) -> VaultKey {
    let slot = pack::unpack(bytes).unwrap().recovery.unwrap();
    VaultKey::from_material(slot.open_with_code(code).unwrap(), true)
}

fn reads(bytes: &[u8], key: &VaultKey) -> bool {
    let snapshot = pack::unpack(bytes).unwrap().snapshot;
    let scratch = tempfile::tempdir().unwrap();
    engine::records_from_snapshot(&snapshot, &*key.sqlcipher_key(), scratch.path()).is_ok()
}

fn code_read_with(bytes: &[u8], key: &VaultKey) -> Option<RecoveryCode> {
    let slot = pack::unpack(bytes).unwrap().recovery?;
    slot.read(key).ok().map(|(_, code)| code)
}

fn follow(device: &mut Device, account: &FakeStore) {
    assert!(matches!(
        device.sync(account),
        Err(Error::PasswordChangedRemotely)
    ));
    let (header, key) = device.key_for_account(account, OLD).unwrap().unwrap();
    device.rekey(key, &header);
    device.sync(account).unwrap();
}

fn replace_kit(device: &mut Device, at_ms: i64) -> RecoveryCode {
    let next = device.next_params();
    device.rekey(derive(OLD, &next), &next);
    device.make_kit(at_ms)
}

fn descriptor(device: &Device) -> KdfParams {
    KdfParams::from_json(&device.sidecar()).unwrap()
}

#[test]
fn an_ended_code_and_the_account_reach_nothing_current() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    let old_code = a.make_kit(NOW);
    a.sync(&account).unwrap();
    let old_pack = pack_of(&account, "v1");
    let attacker = stolen(&old_pack, &old_code);

    let new_code = replace_kit(&mut a, NOW + 10);
    assert!(a.sync(&account).unwrap().rekeyed_remote);
    a.write("2", "written after the replace");
    a.sync(&account).unwrap();
    let current = pack_of(&account, "v1");

    assert!(reads(&old_pack, &attacker) && !reads(&current, &attacker));
    let kit = pack::unpack(&current).unwrap().recovery.unwrap();
    assert!(kit.open_with_code(&old_code).is_err());
    assert_eq!(code_read_with(&current, &attacker), None);
    assert!(kit.open_with_code(&new_code).is_ok());

    let (sidecar, digest) = (a.sidecar(), a.digest());
    for planted in [
        old_pack.clone(),
        respaced(&old_pack),
        relabelled(&old_pack, |header| header["gen"] = json!(9)),
        relabelled(&old_pack, |header| {
            header["algo"] = json!("argon2id");
            header["gen"] = json!(9);
            header.as_object_mut().unwrap().remove("lockbox");
            header.as_object_mut().unwrap().remove("nonce");
        }),
    ] {
        put(&account, "v1", &planted);
        assert!(a.sync(&account).is_err());
        assert!(!matches!(a.key_for_account(&account, OLD), Ok(Some(_))));
        assert_eq!((a.sidecar(), a.digest()), (sidecar.clone(), digest));
        assert_eq!(pack_of(&account, "v1"), planted, "nothing pushed");
    }

    let old = pack::unpack(&old_pack).unwrap();
    let refiled = pack::pack(&old.kdf_params_json, None, &old.snapshot);
    put(&account, "v9", &refiled);
    assert!(Device::restore("x", "v9", &account, OLD).is_err());
}

#[test]
fn a_generation_run_to_its_end_beforehand_brings_no_ended_key_back() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    a.sync(&account).unwrap();
    let inflated = relabelled(&pack_of(&account, "v1"), |header| {
        header["gen"] = json!(u32::MAX);
    });
    put(&account, "v1", &inflated);
    follow(&mut a, &account);
    assert_eq!(a.gen(), u32::MAX);

    let old_code = a.make_kit(NOW);
    assert_eq!(a.gen(), 1);
    a.sync(&account).unwrap();
    let old_pack = pack_of(&account, "v1");
    let attacker = stolen(&old_pack, &old_code);
    replace_kit(&mut a, NOW + 10);
    a.sync(&account).unwrap();
    assert_eq!(a.gen(), 2);
    let current = pack_of(&account, "v1");

    for planted in [old_pack.clone(), respaced(&old_pack)] {
        let refused = assert_never_followed(&a, &account, &planted);
        assert!(matches!(refused, Error::VaultUnderRetiredPassword));
    }
    put(&account, "v1", &current);
    a.write("2", "after the replace");
    a.sync(&account).unwrap();
    assert!(!reads(&pack_of(&account, "v1"), &attacker));
}

#[test]
fn two_kits_replaced_at_once_settle_on_one_key_for_good() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    a.make_kit(NOW);
    a.sync(&account).unwrap();
    let base = pack_of(&account, "v1");
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();

    let code_a = replace_kit(&mut a, NOW + 10);
    a.sync(&account).unwrap();
    let from_a = pack_of(&account, "v1");
    // B has not seen it: the account as it was.
    put(&account, "v1", &base);
    let code_b = replace_kit(&mut b, NOW + 20);
    b.sync(&account).unwrap();
    let from_b = pack_of(&account, "v1");
    assert_eq!((a.gen(), b.gen()), (2, 2));

    let ahead_of = |x: &Device, y: &Device| descriptor(x).succession(Some("v1"), &descriptor(y));
    let b_leads = ahead_of(&a, &b) == Succession::Successor;
    assert_eq!(ahead_of(&b, &a) == Succession::Earlier, b_leads);
    let (leader, follower, leading, lost, lost_code) = if b_leads {
        (&mut b, &mut a, from_b, from_a, code_a)
    } else {
        (&mut a, &mut b, from_a, from_b, code_b)
    };
    let attacker = stolen(&lost, &lost_code);

    put(&account, "v1", &leading);
    follow(follower, &account);
    leader.sync(&account).unwrap();
    assert_eq!(leader.sidecar(), follower.sidecar());
    let level = pack_of(&account, "v1");

    for device in [&*leader, &*follower] {
        for planted in [lost.clone(), respaced(&lost)] {
            let refused = assert_never_followed(device, &account, &planted);
            assert!(matches!(refused, Error::VaultUnderRetiredPassword));
        }
        put(&account, "v1", &level);
        device.write(device.id, "after the two settled");
        device.sync(&account).unwrap();
        assert!(!reads(&pack_of(&account, "v1"), &attacker));
    }
}

#[test]
fn a_first_kit_on_a_device_that_never_followed_is_on_a_key_of_its_own() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    a.sync(&account).unwrap();
    let before_kit = pack_of(&account, "v1");
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();

    let ended = a.make_kit(NOW);
    a.sync(&account).unwrap();
    let attacker = stolen(&pack_of(&account, "v1"), &ended);
    // Removed: a re-key, and no kit after it.
    let next = a.next_params();
    a.rekey(derive(OLD, &next), &next);
    a.sync(&account).unwrap();

    put(&account, "v1", &before_kit);
    let new_code = b.make_kit(NOW + 50);
    b.write("2", "after the new kit");
    b.sync(&account).unwrap();
    let pushed = pack_of(&account, "v1");
    assert!(!reads(&pushed, &attacker));
    assert_eq!(code_read_with(&pushed, &attacker), None);
    assert!(code_read_with(&pushed, &b.key) == Some(new_code));
}

#[test]
fn a_device_set_up_from_the_copy_before_any_kit_makes_a_kit_no_ended_code_reads() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    a.sync(&account).unwrap();
    let before_kit = pack_of(&account, "v1");
    let ended = a.make_kit(NOW);
    a.sync(&account).unwrap();
    let attacker = stolen(&pack_of(&account, "v1"), &ended);
    replace_kit(&mut a, NOW + 10);
    a.sync(&account).unwrap();

    put(&account, "v1", &before_kit);
    let mut fresh = Device::restore("n", "v1", &account, OLD).unwrap();
    assert!(!reads(&before_kit, &attacker));
    let new_code = fresh.make_kit(NOW + 50);
    fresh.write("2", "after the new kit");
    fresh.sync(&account).unwrap();
    let pushed = pack_of(&account, "v1");
    assert!(!reads(&pushed, &attacker));
    assert_eq!(code_read_with(&pushed, &attacker), None);
    assert!(code_read_with(&pushed, &fresh.key) == Some(new_code));
}

#[test]
fn an_unbound_device_follows_the_kit_from_whatever_generation_it_is_on() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    a.sync(&account).unwrap();
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();
    let real = pack_of(&account, "v1");
    put(
        &account,
        "v1",
        &relabelled(&real, |header| header["gen"] = json!(9)),
    );
    follow(&mut b, &account);
    assert_eq!(b.gen(), 9);

    put(&account, "v1", &real);
    a.make_kit(NOW);
    a.sync(&account).unwrap();
    follow(&mut b, &account);
    assert_eq!(b.sidecar(), a.sidecar());
    let unbound = relabelled(&real, |header| header["gen"] = json!(u32::MAX));
    let refused = assert_never_followed(&a, &account, &unbound);
    assert!(matches!(refused, Error::VaultUnderRetiredPassword));
}

/// Two devices that each re-keyed before seeing the other's: the one whose key
/// leads, then the other.
fn forked(account: &FakeStore, with_kit: bool, fork: impl Fn(&mut Device)) -> (Device, Device) {
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    if with_kit {
        a.make_kit(NOW);
    }
    a.sync(account).unwrap();
    let mut b = Device::restore("b", "v1", account, OLD).unwrap();
    fork(&mut a);
    fork(&mut b);
    if descriptor(&a).succession(Some("v1"), &descriptor(&b)) == Succession::Successor {
        (b, a)
    } else {
        (a, b)
    }
}

#[test]
fn the_key_that_lost_in_the_account_first_waits_on_a_replace_from_the_one_that_leads() {
    for with_kit in [false, true] {
        let account = FakeStore::default();
        let (ahead, mut behind) = forked(&account, with_kit, |device| {
            if with_kit {
                replace_kit(device, NOW + 9);
            } else {
                device.make_kit(NOW + 9);
            }
        });
        behind.write("b", "on the one behind");
        behind.sync(&account).unwrap();
        let lost = pack_of(&account, "v1");
        ahead.write("a", "on the one ahead");

        let stopped = ahead.sync(&account).unwrap_err();
        assert!(matches!(stopped, Error::VaultUnderRetiredPassword));
        assert!(ahead.key_for_account(&account, OLD).unwrap().is_none());
        behind.sync(&account).unwrap();
        assert_eq!(pack_of(&account, "v1"), lost);

        engine::replace(&ahead.remote(&account), &ahead, NOW).unwrap();
        follow(&mut behind, &account);
        ahead.sync(&account).unwrap();
        assert_eq!(ahead.sidecar(), behind.sidecar());
        assert_eq!(ahead.digest(), behind.digest());
        assert!(ahead.title("b").is_some() && behind.title("a").is_some());
    }
}

#[test]
fn a_header_spelled_another_way_is_read_as_the_key_it_names() {
    let account = FakeStore::default();
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    a.write("1", "first");
    a.make_kit(NOW);
    a.sync(&account).unwrap();
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();

    b.write("left", "under the key about to be left");
    b.sync(&account).unwrap();
    put(&account, "v1", &respaced(&pack_of(&account, "v1")));
    let next = a.next_params();
    a.rekey(derive(OLD, &next), &next);
    a.sync(&account).unwrap();
    assert!(a.title("left").is_some());
    assert_eq!(header(&account, "v1"), a.sidecar());

    follow(&mut b, &account);
    b.write("own", "under the key both are on");
    b.sync(&account).unwrap();
    put(&account, "v1", &respaced(&pack_of(&account, "v1")));
    a.sync(&account).unwrap();
    assert!(a.title("own").is_some());

    let unbound = Device::create("u", "v2", OLD, &params(2, 1));
    unbound.sync(&account).unwrap();
    put(&account, "v2", &respaced(&pack_of(&account, "v2")));
    assert!(unbound.key_for_account(&account, OLD).unwrap().is_none());
    unbound.sync(&account).unwrap();
}
