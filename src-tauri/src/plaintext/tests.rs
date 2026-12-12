use std::fs;

use rowel_broker::lockbox::{env_var, field_value, item_by_name};
use rowel_broker::reference::Reference;

use super::*;
use crate::crypto::VaultKey;
use crate::models::Entry;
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

fn run(home: &Path, folders: &[PathBuf]) -> (Vec<Finding>, HashMap<PathBuf, Seen>) {
    check(home, folders)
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

    let (findings, files) = run(home.path(), std::slice::from_ref(&code));

    assert_eq!(
        findings,
        [
            Finding {
                path: code.join("api/.env").to_string_lossy().into_owned(),
                kind: Kind::Env,
                names: vec!["DATABASE_URL".into(), "PORT".into()],
                movable: true,
                title: Some("api".into()),
            },
            Finding {
                path: home
                    .path()
                    .join(".ssh/id_ed25519")
                    .to_string_lossy()
                    .into_owned(),
                kind: Kind::Ssh,
                names: Vec::new(),
                movable: false,
                title: None,
            },
        ]
    );
    assert_eq!(files.len(), findings.len());

    let told = serde_json::to_string(&findings).unwrap();
    for secret in ["hunter2", "3000", "OPENSSH", "# dev"] {
        assert!(!told.contains(secret), "{secret} reached the webview");
    }
}

#[test]
fn a_file_with_a_value_over_several_lines_is_found_and_cannot_be_moved() {
    let home = tempfile::tempdir().unwrap();
    let text = "KEY=\"-----BEGIN\nMIIE\n-----END\"\n";
    let path = write(home.path(), "code/api/.env", text);
    let (findings, files) = run(home.path(), &[home.path().join("code")]);
    assert_eq!(findings[0].names, ["KEY"]);
    assert!(!findings[0].movable);
    let (store, cipher) = vault(home.path());

    assert!(move_env(&path, &files[&path], "work", &store, &cipher).is_err());
    assert!(store.list().unwrap().is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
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
    let (_, files) = run(home.path(), &[home.path().join("code")]);
    let (store, cipher) = vault(home.path());

    let id = move_env(&path, &files[&path], "work", &store, &cipher).unwrap();

    let item = unsealed(&store, &cipher, &id);
    assert_eq!(item.kind, "env");
    assert_eq!(item.title, "api · production");
    assert_eq!(item.file_name.as_deref(), Some(".env.production"));
    assert_eq!(item.body.as_deref(), Some(ENV));

    // One line for each variable, and nothing else of the file: its
    // comments are in the item.
    let rewritten = fs::read_to_string(&path).unwrap();
    assert_eq!(
        rewritten,
        format!(
            "DATABASE_URL=rowel://work/{id}/body.DATABASE_URL\n\
             PORT=rowel://work/{id}/body.PORT\n"
        )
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
        // The owner's alone, whoever could read the file it replaces.
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

// Two projects each keep a `.env` in a folder called `api`, so their items
// take the same title. A placeholder names its item by id, so the second
// move leaves the first file's placeholders resolving, where a title's slug
// would by then name neither item.
#[test]
fn files_whose_items_share_a_title_each_resolve_after_both_move() {
    let home = tempfile::tempdir().unwrap();
    let one = write(home.path(), "code/one/api/.env", "A=first\n");
    let two = write(home.path(), "code/two/api/.env", "A=second\n");
    let (_, files) = run(home.path(), &[home.path().join("code")]);
    let (store, cipher) = vault(home.path());

    for path in [&one, &two] {
        move_env(path, &files[path], "work", &store, &cipher).unwrap();
    }

    let metas = store.list().unwrap();
    assert!(metas.iter().all(|meta| meta.title == "api"));
    for (path, value) in [(&one, "first"), (&two, "second")] {
        let rewritten = fs::read_to_string(path).unwrap();
        let reference = Reference::parse(&env_var(&rewritten, "A").unwrap()).unwrap();
        let meta = item_by_name(&metas, &reference.item).unwrap();
        let item = unsealed(&store, &cipher, &meta.id);
        let field = field_value(&item, &reference.field).unwrap();
        assert_eq!(field.as_str(), value);
    }
}

// The broker does not read past a byte order mark, so the item is kept
// without the one the file came with, and the first variable resolves like
// the rest.
#[test]
fn a_file_with_a_byte_order_mark_moves_without_it() {
    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), "code/api/.env", "\u{feff}A=first\nB=second\n");
    let (findings, files) = run(home.path(), &[home.path().join("code")]);
    assert_eq!(findings[0].names, ["A", "B"]);
    let (store, cipher) = vault(home.path());

    let id = move_env(&path, &files[&path], "work", &store, &cipher).unwrap();

    let item = unsealed(&store, &cipher, &id);
    assert_eq!(item.body.as_deref(), Some("A=first\nB=second\n"));
    let rewritten = fs::read_to_string(&path).unwrap();
    assert_eq!(
        rewritten,
        format!("A=rowel://work/{id}/body.A\nB=rowel://work/{id}/body.B\n")
    );
    let reference = Reference::parse(&env_var(&rewritten, "A").unwrap()).unwrap();
    let field = field_value(&item, &reference.field).unwrap();
    assert_eq!(field.as_str(), "first");
}

// A value a later line empties or replaces is in the file in plain text all
// the same: the file is found on that value alone, and the move takes it
// out of the file and keeps it in the item.
#[test]
fn a_file_whose_only_value_is_shadowed_is_still_found_and_moved() {
    for (text, written) in [
        ("A=secret\nA=\n", ""),
        (
            "A=secret\nA=rowel://work/other/apiKey\n",
            "A=rowel://work/other/apiKey\n",
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let path = write(home.path(), "code/api/.env", text);
        let (findings, files) = run(home.path(), &[home.path().join("code")]);
        assert_eq!(findings.len(), 1, "{text}");
        assert_eq!(findings[0].names, ["A"]);
        let (store, cipher) = vault(home.path());

        let id = move_env(&path, &files[&path], "work", &store, &cipher).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), written);
        assert_eq!(unsealed(&store, &cipher, &id).body.as_deref(), Some(text));
        let (findings, _) = run(home.path(), &[home.path().join("code")]);
        assert!(findings.is_empty(), "{text}");
    }
}

// The vault id stays with the lockbox's data through a rename and a
// promotion to primary, so it is what a placeholder names the lockbox by;
// the slot stands in for a vault that has none yet.
#[test]
fn a_lockbox_is_named_by_its_vault_id_or_else_its_slot() {
    let home = tempfile::tempdir().unwrap();
    let (store, cipher) = vault(home.path());
    assert_eq!(lockbox_segment(&store, "b3c9").unwrap(), "b3c9");

    let vault_id = identity::assign_vault_id(&store).unwrap();
    assert_eq!(lockbox_segment(&store, "b3c9").unwrap(), vault_id);
    assert_eq!(lockbox_segment(&store, "default").unwrap(), vault_id);

    let path = write(home.path(), "code/api/.env", "A=1\n");
    let (_, files) = run(home.path(), &[home.path().join("code")]);
    let id = move_env(&path, &files[&path], "b3c9", &store, &cipher).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        format!("A=rowel://{vault_id}/{id}/body.A\n")
    );
}

#[test]
fn a_file_changed_since_the_check_is_not_moved() {
    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), "code/api/.env", ENV);
    let (_, files) = run(home.path(), &[home.path().join("code")]);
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

// The folder will not take the new file (none can be made in it), so the
// item written a moment before is taken out again and the file is as it was.
// Nothing of the check is spent: the same move goes through once the folder
// takes it.
#[cfg(unix)]
#[test]
fn a_rewrite_that_fails_takes_the_item_out_again() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), "code/api/.env", ENV);
    let folder = path.parent().unwrap().to_path_buf();
    let (_, files) = run(home.path(), &[home.path().join("code")]);
    let (store, cipher) = vault(home.path());
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).unwrap();

    let moved = move_env(&path, &files[&path], "work", &store, &cipher);

    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(moved.is_err());
    assert!(store.list().unwrap().is_empty());
    assert!(store.list_deleted().unwrap().is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), ENV);

    move_env(&path, &files[&path], "work", &store, &cipher).unwrap();
    assert_eq!(store.list().unwrap().len(), 1);
}

// An action names a file by path, and only one the last check of the same
// session found, as the kind the action is for, is taken.
#[test]
fn only_a_file_the_last_check_of_this_session_found_is_acted_on() {
    let home = tempfile::tempdir().unwrap();
    let env = write(home.path(), "code/api/.env", ENV);
    let key = write(home.path(), ".ssh/id_ed25519", KEY);
    let (_, files) = run(home.path(), &[home.path().join("code")]);
    let mut session = Session::default();
    let epoch = session.epoch();
    let findings = Findings::default();
    findings.keep(findings.begin(), epoch, files);

    assert!(findings.seen(epoch, &env, Some(Kind::Env)).is_ok());
    assert!(findings.seen(epoch, &key, Some(Kind::Env)).is_err());
    assert!(findings.seen(epoch, &key, None).is_ok());
    assert!(findings
        .seen(epoch, &home.path().join("elsewhere/.env"), None)
        .is_err());

    findings.forget(&env);
    assert!(findings.seen(epoch, &env, None).is_err());

    session.clear_for_test();
    assert!(findings.seen(session.epoch(), &key, None).is_err());
}

// The webview shows the answer to the check it asked for last, so that
// check's files are the ones kept, whichever of two finishes first.
#[test]
fn of_two_checks_at_once_the_one_begun_last_is_kept() {
    let home = tempfile::tempdir().unwrap();
    let env = write(home.path(), "code/api/.env", ENV);
    let key = write(home.path(), ".ssh/id_ed25519", KEY);
    let epoch = Session::default().epoch();
    let (_, with_env) = run(home.path(), &[home.path().join("code")]);
    let (_, without_env) = run(home.path(), &[]);

    // The older one finishes last.
    let findings = Findings::default();
    let (older, newer) = (findings.begin(), findings.begin());
    findings.keep(newer, epoch, with_env.clone());
    findings.keep(older, epoch, without_env.clone());
    assert!(findings.seen(epoch, &env, Some(Kind::Env)).is_ok());

    // The older one finishes first.
    let findings = Findings::default();
    let (older, newer) = (findings.begin(), findings.begin());
    findings.keep(older, epoch, with_env);
    assert!(findings.seen(epoch, &key, None).is_err());
    findings.keep(newer, epoch, without_env);
    assert!(findings.seen(epoch, &key, None).is_ok());
    assert!(findings.seen(epoch, &env, Some(Kind::Env)).is_err());
}

#[test]
fn the_home_folder_and_those_above_it_are_not_checked() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home/me");
    fs::create_dir_all(home.join("code")).unwrap();
    fs::create_dir_all(root.path().join("srv/projects")).unwrap();

    assert!(checkable(&home.join("code"), &home).is_ok());
    assert!(checkable(&root.path().join("srv/projects"), &home).is_ok());
    assert!(checkable(&home, &home).is_err());
    assert!(checkable(&root.path().join("home"), &home).is_err());
    assert!(checkable(root.path(), &home).is_err());
    assert!(checkable(&home.join("gone"), &home).is_err());
}

// A walk goes through no link, so a link is no folder to check, and a path
// that reaches the home folder through one is the home folder all the same.
#[cfg(unix)]
#[test]
fn a_link_is_not_a_folder_to_check_and_hides_no_home_folder() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home/me");
    fs::create_dir_all(home.join("code")).unwrap();
    symlink(home.join("code"), root.path().join("to-code")).unwrap();
    symlink(root.path().join("home"), root.path().join("to-home")).unwrap();

    assert!(checkable(&root.path().join("to-code"), &home).is_err());
    assert!(checkable(&root.path().join("to-home"), &home).is_err());
    assert!(checkable(&root.path().join("to-home/me"), &home).is_err());
    assert!(checkable(&root.path().join("to-home/me/code"), &home).is_ok());
}

// A listed folder that has since been replaced by a link is not gone
// through, whatever the link leads to.
#[cfg(unix)]
#[test]
fn a_listed_folder_that_became_a_link_is_not_walked() {
    let home = tempfile::tempdir().unwrap();
    write(home.path(), "code/api/.env", ENV);
    let listed = home.path().join("projects");
    std::os::unix::fs::symlink(home.path().join("code"), &listed).unwrap();

    let (findings, _) = run(home.path(), &[listed]);
    assert!(findings.is_empty());
}
