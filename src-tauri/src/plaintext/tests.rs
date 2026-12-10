use std::fs;

use rowel_broker::lockbox::{env_var, field_value, item_by_name};
use rowel_broker::reference::Reference;

use super::*;
use crate::crypto::VaultKey;
use crate::session::Session;

const ENV: &str = "# Database\nDATABASE_URL=postgres://u:hunter2@db/app\nexport PORT=3000 # dev\n";

// Throwaway keys `ssh-keygen` wrote for rowel-core's tests (`ssh.rs`): one
// with no passphrase, and one protected with a passphrase nothing here knows.
const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCMsBkG+92FeO1IQ4QRB95kBxqhxtJBCCMO5vK3bPfY0QAAAJAWWxCmFlsQ
pgAAAAtzc2gtZWQyNTUxOQAAACCMsBkG+92FeO1IQ4QRB95kBxqhxtJBCCMO5vK3bPfY0Q
AAAECsxtAPvmVXd9tYi9tmkGVfy+u9tAH5TC3ZeXz9Ic6g4IywGQb73YV47UhDhBEH3mQH
GqHG0kEIIw7m8rds99jRAAAAC3BsYWluQHJvd2VsAQI=
-----END OPENSSH PRIVATE KEY-----
";
const LOCKED_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCDtOmhQu
Z7zkATqwvAOzmTAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIBaV7k4YmJ+7kTHZ
/Ih8Noc5QrKCu+Aw+iN38JvW4tIkAAAAkFcAXXyZXaIBk+QtQ6/iRSFXcE/M9rDFHwOCmW
oy0ozpOVx5fHWZN+W2j0eW3OT3SYIYIPZ+sHUwDScXS7GgFEij+d7zZ6MoW9Q4nv37miHY
Ysz9hhTh42lCoXwZ9ScbKbP2LVAKfXe7uKvFlCVDIeIcN7eU2NEJ9xB6cWmXtV9DZtqB5k
47NekuCCdEOaAIcw==
-----END OPENSSH PRIVATE KEY-----
";

fn write(root: &Path, path: &str, text: &str) -> PathBuf {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, text).unwrap();
    path
}

fn vault(dir: &Path) -> (SqliteStore, PayloadCipher) {
    let key = VaultKey::legacy_from_password("pw");
    let store = SqliteStore::open(&dir.join("vault.db"), key.sqlcipher_key().as_slice()).unwrap();
    (store, key.payload_cipher())
}

fn run(
    home: &Path,
    folders: &[PathBuf],
    metas: &[EntryMeta],
) -> (Vec<Finding>, HashMap<PathBuf, Seen>) {
    check(&Scope {
        home,
        folders,
        lockbox: "work",
        metas,
        keys: &HashSet::new(),
    })
}

fn unsealed(store: &SqliteStore, cipher: &PayloadCipher, id: &str) -> Entry {
    let record = store.get(id).unwrap().unwrap();
    cipher.unseal(&record.id, &record.payload).unwrap()
}

#[test]
fn a_check_finds_each_kind_and_tells_no_value() {
    let home = tempfile::tempdir().unwrap();
    let code = home.path().join("code");
    write(&code, "api/.env", ENV);
    write(
        &code,
        "api/.env.example",
        "DATABASE_URL=postgres://example\n",
    );
    write(&code, "done/.env", "A=rowel://work/done/body.A\n");
    write(home.path(), ".ssh/id_ed25519", KEY);
    write(home.path(), ".ssh/id_locked", LOCKED_KEY);
    write(home.path(), ".ssh/config", "Host *\n");
    write(
        home.path(),
        ".aws/credentials",
        "[default]\naws_secret_access_key = wJalrSECRET\n",
    );
    write(
        home.path(),
        ".npmrc",
        "registry=https://registry.npmjs.org/\n",
    );
    write(
        home.path(),
        ".netrc",
        "machine h login me password n3tSECRET\n",
    );

    let (findings, files) = run(home.path(), std::slice::from_ref(&code), &[]);

    let env = &findings[0];
    assert_eq!(env.kind, Kind::Env);
    assert_eq!(env.path, code.join("api/.env").to_string_lossy());
    assert_eq!(env.names, ["DATABASE_URL", "PORT"]);
    assert_eq!(
        env.placeholders,
        [
            "DATABASE_URL=rowel://work/api/body.DATABASE_URL",
            "PORT=rowel://work/api/body.PORT"
        ]
    );
    assert_eq!(env.title.as_deref(), Some("api"));
    let rest: Vec<_> = findings[1..]
        .iter()
        .map(|f| {
            (
                f.kind,
                f.path
                    .strip_prefix(&*home.path().to_string_lossy())
                    .unwrap()
                    .to_string(),
            )
        })
        .collect();
    let sep = std::path::MAIN_SEPARATOR;
    assert_eq!(
        rest,
        [
            (Kind::Ssh, format!("{sep}.ssh{sep}id_ed25519")),
            (Kind::Aws, format!("{sep}.aws/credentials")),
            (Kind::Netrc, format!("{sep}.netrc")),
        ]
    );
    assert_eq!(files.len(), findings.len());

    let told = serde_json::to_string(&findings).unwrap();
    for secret in [
        "hunter2",
        "3000",
        "wJalrSECRET",
        "n3tSECRET",
        "OPENSSH",
        "# dev",
    ] {
        assert!(!told.contains(secret), "{secret} reached the webview");
    }
}

// The placeholders name the item by its title's slug while that is free in
// the lockbox, and by the id the item will take once it is not.
#[test]
fn a_title_another_item_answers_to_is_named_by_id() {
    let home = tempfile::tempdir().unwrap();
    write(home.path(), "code/api/.env", "A=1\n");
    let taken = EntryMeta {
        id: "e1".into(),
        kind: "env".into(),
        title: "API".into(),
        tags: String::new(),
        url_host: String::new(),
        created_at: 0,
        updated_at: 0,
        deleted_at: None,
        card_brand: None,
        favorite: false,
        has_passkey: false,
        file_name: None,
        var_count: None,
        username: None,
        doc_type: None,
        doc_country: None,
    };

    let (findings, files) = run(home.path(), &[home.path().join("code")], &[taken]);

    let id = &files.values().next().unwrap().item_id;
    assert_eq!(
        findings[0].placeholders,
        [format!("A=rowel://work/{id}/body.A")]
    );
}

#[test]
fn a_file_that_cannot_be_rewritten_is_found_with_no_placeholders() {
    let home = tempfile::tempdir().unwrap();
    write(
        home.path(),
        "code/api/.env",
        "KEY=\"-----BEGIN\nMIIE\n-----END\"\n",
    );
    let (findings, _) = run(home.path(), &[home.path().join("code")], &[]);
    assert_eq!(findings[0].names, ["KEY"]);
    assert!(findings[0].placeholders.is_empty());
}

#[test]
fn moving_a_file_keeps_its_text_in_an_item_and_leaves_placeholders_that_resolve() {
    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), "code/api/.env.production", ENV);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let (_, files) = run(home.path(), &[home.path().join("code")], &[]);
    let (store, cipher) = vault(home.path());

    let id = move_env(&path, &files[&path], "work", &store, &cipher).unwrap();

    let item = unsealed(&store, &cipher, &id);
    assert_eq!(item.kind, "env");
    assert_eq!(item.title, "api · production");
    assert_eq!(item.file_name.as_deref(), Some(".env.production"));
    assert_eq!(item.body.as_deref(), Some(ENV));

    let rewritten = fs::read_to_string(&path).unwrap();
    assert_eq!(
        rewritten,
        "# Database\n\
         DATABASE_URL=rowel://work/api-production/body.DATABASE_URL\n\
         # dev\n\
         export PORT=rowel://work/api-production/body.PORT\n"
    );
    // What the broker does with the file under `rowel run`: each placeholder
    // names this item, and its field is the value the file held.
    let metas = store.list().unwrap();
    for (name, value) in [
        ("DATABASE_URL", "postgres://u:hunter2@db/app"),
        ("PORT", "3000"),
    ] {
        let reference = Reference::parse(&env_var(&rewritten, name).unwrap()).unwrap();
        assert_eq!(item_by_name(&metas, &reference.item).unwrap().id, id);
        let field = field_value(&item, &reference.field).unwrap();
        assert_eq!(field.as_str(), value);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }
}

#[test]
fn a_file_changed_since_the_check_is_not_moved() {
    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), "code/api/.env", ENV);
    let (_, files) = run(home.path(), &[home.path().join("code")], &[]);
    fs::write(&path, "DATABASE_URL=postgres://rotated\n").unwrap();
    let (store, cipher) = vault(home.path());

    assert!(matches!(
        move_env(&path, &files[&path], "work", &store, &cipher),
        Err(Error::Unsupported(_))
    ));
    assert!(store.list().unwrap().is_empty());
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "DATABASE_URL=postgres://rotated\n"
    );
}

#[test]
fn a_file_that_cannot_be_rewritten_is_not_moved() {
    let home = tempfile::tempdir().unwrap();
    let text = "KEY=\"-----BEGIN\nMIIE\n-----END\"\n";
    let path = write(home.path(), "code/api/.env", text);
    let (_, files) = run(home.path(), &[home.path().join("code")], &[]);
    let (store, cipher) = vault(home.path());

    assert!(move_env(&path, &files[&path], "work", &store, &cipher).is_err());
    assert!(store.list().unwrap().is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
}

// The folder will not take the rewrite (no new file can be made in it), so
// the item written a moment before is taken out again and the file is as it
// was.
#[cfg(unix)]
#[test]
fn a_rewrite_that_fails_takes_the_item_out_again() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), "code/api/.env", ENV);
    let folder = path.parent().unwrap().to_path_buf();
    let (_, files) = run(home.path(), &[home.path().join("code")], &[]);
    let (store, cipher) = vault(home.path());
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).unwrap();

    let moved = move_env(&path, &files[&path], "work", &store, &cipher);

    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(moved.is_err());
    assert!(store.list().unwrap().is_empty());
    assert!(store.list_deleted().unwrap().is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), ENV);
}

#[test]
fn an_imported_key_becomes_an_ssh_item_and_the_file_stays() {
    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), ".ssh/id_ed25519", KEY);
    let (_, files) = run(home.path(), &[], &[]);
    let (store, cipher) = vault(home.path());

    let id = import_ssh(&path, &files[&path], &store, &cipher).unwrap();

    let item = unsealed(&store, &cipher, &id);
    assert_eq!(item.kind, "ssh");
    assert_eq!(item.title, "id_ed25519");
    assert_eq!(item.private_key.as_deref(), Some(KEY));
    assert_eq!(
        item.public_key.as_deref(),
        Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIywGQb73YV47UhDhBEH3mQHGqHG0kEIIw7m8rds99jR plain@rowel")
    );
    assert_eq!(
        item.fingerprint.as_deref(),
        Some("SHA256:MvV+b7yWsyADqckWJezjL66WS1klaUagTWUU4Svymg4")
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), KEY);
}

// The next check knows the key by its fingerprint and does not offer it
// again, whatever the item it went into is called.
#[test]
fn a_key_already_in_the_lockbox_is_not_found_again() {
    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), ".ssh/id_ed25519", KEY);
    let (_, files) = run(home.path(), &[], &[]);
    let (store, cipher) = vault(home.path());
    import_ssh(&path, &files[&path], &store, &cipher).unwrap();
    write(home.path(), ".ssh/copy_of_it", KEY);

    let metas = store.list().unwrap();
    let keys = ssh_fingerprints(&store, &cipher, &metas);
    assert_eq!(
        keys,
        HashSet::from(["SHA256:MvV+b7yWsyADqckWJezjL66WS1klaUagTWUU4Svymg4".to_string()])
    );
    let (findings, _) = check(&Scope {
        home: home.path(),
        folders: &[],
        lockbox: "work",
        metas: &metas,
        keys: &keys,
    });
    assert!(findings.is_empty());
}

// An action names a file by path, and only one the last check of the same
// session found, as the kind the action is for, is taken.
#[test]
fn only_a_file_the_last_check_of_this_session_found_is_acted_on() {
    let home = tempfile::tempdir().unwrap();
    let env = write(home.path(), "code/api/.env", ENV);
    let key = write(home.path(), ".ssh/id_ed25519", KEY);
    let (_, files) = run(home.path(), &[home.path().join("code")], &[]);
    let mut session = Session::default();
    let epoch = session.epoch();
    let findings = Findings::default();
    findings.keep(epoch, files);

    assert!(findings.seen(epoch, &env, &[Kind::Env]).is_ok());
    assert!(findings.seen(epoch, &env, &[Kind::Ssh]).is_err());
    assert!(findings.seen(epoch, &key, &[Kind::Ssh]).is_ok());
    assert!(findings
        .seen(epoch, &home.path().join("elsewhere/.env"), &[Kind::Env])
        .is_err());

    findings.forget(&env);
    assert!(findings.seen(epoch, &env, &[Kind::Env]).is_err());

    session.clear_for_test();
    assert!(findings.seen(session.epoch(), &key, &[Kind::Ssh]).is_err());
}

#[test]
fn the_home_folder_and_those_above_it_are_not_checked() {
    let home = Path::new("/home/me");
    assert!(checkable(Path::new("/home/me/code"), home));
    assert!(checkable(Path::new("/srv/projects"), home));
    assert!(!checkable(Path::new("/home/me"), home));
    assert!(!checkable(Path::new("/home"), home));
    assert!(!checkable(Path::new("/"), home));
}

#[test]
fn a_lockbox_is_named_by_its_slug_or_its_id() {
    assert_eq!(lockbox_segment("primary", Some("Work (2026)")), "work-2026");
    assert_eq!(lockbox_segment("primary", Some("***")), "primary");
    assert_eq!(lockbox_segment("b3c9", None), "b3c9");
}
