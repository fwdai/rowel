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

// An RSA key `openssl genpkey` wrote (rowel-core's `ssh.rs` tests): PKCS#8,
// which is kept as it came and has no fingerprint to give here.
const RSA_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBAJjWyAx6sX12daFL
RdPfZCYH4DnByVLTbve5qhH5Z52mbv2nZEu2/XLRZNTrEBkVvZi9BBAlV7l+BtBd
QriVh81f3doF7d6RLrf2SRXYL0BsUb0kpVtlVPbFI7PNK21KdriVTrWQGe0dxF4l
9Vy3kAEuvwCWtnkslGchDAZWAN+XAgMBAAECgYBvliBoPAvp9drb8AEDN03/FjD2
+izqc8PIyZ0JknW7/A980gG/5dIVShu7+ALAzcanBRk6UIlDvGdtKSnVahbDEhyd
W3N8fBZhDyuJgrj0UlxAVpTSe+tUs/LpdWFUAdmn2KF4PEM9APopd4QUQ6ziTRLt
f3PeAYkP0WtFPcB2wQJBAMoFDZ8zMgcZW5VdKVGRe+WuqDjUrDTTJufI/0aggWgr
iM50SRxDXS91X526oemWpi/It1MTFnJvWP1We/uyzV0CQQDBrZIwn2jJKJgkwofS
UfhXd0fXMx+rcltnWccDuWWumeQMJJhhM1nDd9CCw4xSnKgdc7nHSl7jihqf3KBD
E12DAkByZ64xLBL2xjuBOML/eH5Lsj99/6KOP83WkZNPcfIXBiBxmpUUtml9SOEf
N+Qdnrz6bpazKyoZIEmrHmEUR0vZAkEAhhmpDBOD2SxLU8CBjGWHHwCO9HkIZ4wx
r3ig7Ho05lTVanb4Lu0ALPBLpg7BnP2tBV94dX2P/9pCnweCy46gAwJBAI8CygC3
KKHGU8sI153PXI7ddt0GyRP0r2++3QRexVOVmO9jkD3BZpBDN46BObl5F8JZCeQf
qpISp+duEkL5pHQ=
-----END PRIVATE KEY-----
";

fn run(home: &Path, folders: &[PathBuf]) -> (Vec<Finding>, HashMap<PathBuf, Seen>) {
    check(&Scope {
        home,
        folders,
        lockbox: "work",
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

    let (findings, files) = run(home.path(), std::slice::from_ref(&code));

    let env = &findings[0];
    assert_eq!(env.kind, Kind::Env);
    assert_eq!(env.path, code.join("api/.env").to_string_lossy());
    assert_eq!(env.names, ["DATABASE_URL", "PORT"]);
    let id = &files[&code.join("api/.env")].item_id;
    assert_eq!(
        env.placeholders,
        [
            format!("DATABASE_URL=rowel://work/{id}/body.DATABASE_URL"),
            format!("PORT=rowel://work/{id}/body.PORT")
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

#[test]
fn a_file_that_cannot_be_rewritten_is_found_with_no_placeholders() {
    let home = tempfile::tempdir().unwrap();
    write(
        home.path(),
        "code/api/.env",
        "KEY=\"-----BEGIN\nMIIE\n-----END\"\n",
    );
    let (findings, _) = run(home.path(), &[home.path().join("code")]);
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
    let (_, files) = run(home.path(), &[home.path().join("code")]);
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
        format!(
            "# Database\n\
             DATABASE_URL=rowel://work/{id}/body.DATABASE_URL\n\
             # dev\n\
             export PORT=rowel://work/{id}/body.PORT\n"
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

// Neither `rowel run` nor the broker reads past a byte order mark, so the
// item and the file are both left without the one the file came with, and
// the first variable resolves like the rest.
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
// out of the file and keeps it in the item. What the finding shows for the
// variable is its last assignment, the one `rowel run` reads.
#[test]
fn a_file_whose_only_value_is_shadowed_is_still_found_and_moved() {
    for (text, shown) in [
        ("A=secret\nA=\n", "# A="),
        (
            "A=secret\nA=rowel://work/other/apiKey\n",
            "A=rowel://work/other/apiKey",
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let path = write(home.path(), "code/api/.env", text);
        let (findings, files) = run(home.path(), &[home.path().join("code")]);
        assert_eq!(findings.len(), 1, "{text}");
        assert_eq!(findings[0].names, ["A"]);
        assert_eq!(findings[0].placeholders, [shown]);
        let (store, cipher) = vault(home.path());

        let id = move_env(&path, &files[&path], "work", &store, &cipher).unwrap();

        assert!(!fs::read_to_string(&path).unwrap().contains("secret"));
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

#[test]
fn a_file_that_cannot_be_rewritten_is_not_moved() {
    let home = tempfile::tempdir().unwrap();
    let text = "KEY=\"-----BEGIN\nMIIE\n-----END\"\n";
    let path = write(home.path(), "code/api/.env", text);
    let (_, files) = run(home.path(), &[home.path().join("code")]);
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
    let (_, files) = run(home.path(), &[home.path().join("code")]);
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
    let (_, files) = run(home.path(), &[]);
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
    let (_, files) = run(home.path(), &[]);
    let (store, cipher) = vault(home.path());
    import_ssh(&path, &files[&path], &store, &cipher).unwrap();
    write(home.path(), ".ssh/copy_of_it", KEY);

    let keys = known_keys(&store, &cipher, &store.list().unwrap());
    assert!(keys.contains("SHA256:MvV+b7yWsyADqckWJezjL66WS1klaUagTWUU4Svymg4"));
    let (findings, _) = check(&Scope {
        home: home.path(),
        folders: &[],
        lockbox: "work",
        keys: &keys,
    });
    assert!(findings.is_empty());
}

// An RSA key in PKCS#8 has no fingerprint to be known by here, so it is
// known by its text: once imported it is not offered again, and another
// key of the kind still is.
#[test]
fn an_imported_key_with_no_fingerprint_is_not_found_again() {
    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), ".ssh/id_rsa", RSA_KEY);
    let (findings, files) = run(home.path(), &[]);
    assert_eq!(findings.len(), 1);
    let (store, cipher) = vault(home.path());
    let id = import_ssh(&path, &files[&path], &store, &cipher).unwrap();
    assert_eq!(unsealed(&store, &cipher, &id).fingerprint, None);

    let keys = known_keys(&store, &cipher, &store.list().unwrap());
    let again = |home: &Path| {
        check(&Scope {
            home,
            folders: &[],
            lockbox: "work",
            keys: &keys,
        })
        .0
    };
    assert!(again(home.path()).is_empty());

    let other = RSA_KEY.replace("qpISp+duEkL5pHQ=", "qpISp+duEkL5pHA=");
    write(home.path(), ".ssh/id_other", &other);
    assert_eq!(again(home.path()).len(), 1);
}

// A throwaway key `ssh-keygen -m PEM` wrote (rowel-core's `ssh.rs` tests):
// the form an old `~/.ssh/id_rsa` is in.
const LEGACY_RSA_KEY: &str = "-----BEGIN RSA PRIVATE KEY-----
MIICXgIBAAKBgQDPNbJnrj0N2H4uSpeJyYBZ8P0kc6eTdEeB1Il8bhtItYhQjEFC
D4V1u6EqAPBpGx7ruiYeYCBgEty6i+IxlYMI5TmhytsuDMrE2QJL8cQVjkfeUZ+I
RH2rbkHC3kX0duQu3YJjAnTcqFfKImNj4uSNPcDqXcwsASYhX/IAXrSLxQIDAQAB
AoGANzaQtk3YWPMiFEWuAXoe6Fhtq6PhuEnYsACpLe3M+V/d1dC5ptep8Ugw1pdv
eCJQ5/EvLRLiLZd5F4Akop+7TU2n7AaWM2tUGZBoLvV3FvVnqHySHqOYeLUZZDtT
GKEFS+X3SAXql/xaZcolcI+58fmufczAIpeN0TKN8WlQhJUCQQDvwAd5esSDiVGA
GanrGn5BnOV3+F7DyugzSvBgaAcvvlPmZGGY23bcwI9V9GQoooa6GbfFQgjAYcy2
XGctmPcbAkEA3UENBYKRptD/pYX3+u8hOV3oh99+6d1JG5dasqa0eGt1y7jmDgqK
pnPTIf+EaKuFImjMqhLKBlexO24qKBBWnwJBAOBC2PsKGn4L2d+goe/YFVfcok0J
V+N/jppEM/uJ84b2Wta8+QoZ5+JwgONfOr1D4hB8dAkhTrxd/zZp0t21IxcCQQCS
l+0mv3H9kvAvHWpGSnY66iuNCtmt3b34l/mx8J4WQyzTA/j5SKbAznEPT5rNNweI
2uLvtG9CcIuvEri/vsOFAkEA5VkWn7WiTIlEsm5c/qAxi9dyDPwl6Xz1g53CAFnI
9ZKXZ5ny0sLPFUOo1hmQhP/3/pZuHLWKCzx745xZP21vUg==
-----END RSA PRIVATE KEY-----
";

// A key in the PEM form older `ssh-keygen`s wrote is a key with no
// passphrase like any other: found, kept as it came, and known again by its
// text, having no fingerprint to give here.
#[test]
fn a_key_in_an_older_pem_form_is_found_and_imported_as_it_came() {
    let home = tempfile::tempdir().unwrap();
    let path = write(home.path(), ".ssh/id_rsa", LEGACY_RSA_KEY);
    let (findings, files) = run(home.path(), &[]);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, Kind::Ssh);

    let (store, cipher) = vault(home.path());
    let id = import_ssh(&path, &files[&path], &store, &cipher).unwrap();
    let item = unsealed(&store, &cipher, &id);
    assert_eq!(item.private_key.as_deref(), Some(LEGACY_RSA_KEY));

    let keys = known_keys(&store, &cipher, &store.list().unwrap());
    let (again, _) = check(&Scope {
        home: home.path(),
        folders: &[],
        lockbox: "work",
        keys: &keys,
    });
    assert!(again.is_empty());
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
    assert!(findings.seen(epoch, &env, &[Kind::Env]).is_ok());

    // The older one finishes first.
    let findings = Findings::default();
    let (older, newer) = (findings.begin(), findings.begin());
    findings.keep(older, epoch, with_env);
    assert!(findings.seen(epoch, &key, &[Kind::Ssh]).is_err());
    findings.keep(newer, epoch, without_env);
    assert!(findings.seen(epoch, &key, &[Kind::Ssh]).is_ok());
    assert!(findings.seen(epoch, &env, &[Kind::Env]).is_err());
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
