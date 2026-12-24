//! Which cloud account a workspace syncs through.
//!
//! The one name every provider-shaped decision hangs off: the token file a
//! workspace keeps, the OAuth client it signs in with, the adapter its runs
//! address and the words its errors use. Adding a provider is adding a variant
//! here; the compiler then points at every `match` that has to learn it.

use serde::{Deserialize, Serialize};

use super::account::OAuthConfig;
use super::providers::{dropbox, gdrive, icloud};
use crate::storage;

#[derive(Debug, Default, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Provider {
    /// The default because it was the only one: a token file sealed before
    /// providers existed carries no name, and it is Google's.
    #[default]
    GoogleDrive,
    Dropbox,
    /// The device's own iCloud account, through CloudKit. No sign-in of its
    /// own: Apple devices only, and only a build signed with the iCloud
    /// entitlements ([`Provider::supported`]).
    ICloud,
    /// A company's Rowel Server, holding an org lockbox's pack and the key
    /// that opens it. No sign-in of the workspace's own either: the member
    /// signs in to the server once per install (`org::connections`), and the
    /// token file only names which server the lockbox came from.
    RowelServer,
    /// A folder on this computer the user picked, which something else may
    /// carry further (Syncthing, a network share, a USB stick, a cloud
    /// drive's desktop client). No sign-in: the folder's path is the account.
    /// Desktop only ([`Provider::supported`]).
    Folder,
    /// A folder on a WebDAV server (Nextcloud, ownCloud, a Synology, ...),
    /// named by its URL and signed in to with a user name and password.
    WebDav,
}

impl Provider {
    /// Every provider, in the order a workspace's token files are looked for
    /// and the order the pickers offer them.
    pub const ALL: [Provider; 6] = [
        Provider::GoogleDrive,
        Provider::Dropbox,
        Provider::ICloud,
        Provider::WebDav,
        Provider::Folder,
        Provider::RowelServer,
    ];

    /// The providers this build can connect from the account pickers: every
    /// one but those the platform rules out ([`Provider::supported`]), and
    /// never one that holds its lockboxes' keys ([`Provider::holds_keys`]) —
    /// an org lockbox is connected from Settings › Lockboxes › Rowel Server,
    /// where the member signs in and picks the lockboxes the server offers.
    /// What `app_status` tells the frontend to offer.
    pub fn available() -> Vec<Provider> {
        Self::ALL
            .into_iter()
            .filter(|p| p.supported() && !p.holds_keys())
            .collect()
    }

    /// Whether the provider holds the key of every lockbox it carries: a
    /// company's Rowel Server, which mints an org lockbox's master and keeps a
    /// copy. Every other provider is storage of the user's own, holding packs
    /// it cannot open.
    ///
    /// The two never mix, in either direction, and that is this one fact
    /// asked of both sides: a provider carries a lockbox only when it holds
    /// keys and the lockbox's key is server-held, or neither
    /// ([`Provider::carries`]). So a server is never an account a lockbox of
    /// the user's own is given, and an org lockbox never syncs anywhere but
    /// its server.
    pub fn holds_keys(self) -> bool {
        match self {
            Provider::RowelServer => true,
            Provider::GoogleDrive
            | Provider::Dropbox
            | Provider::ICloud
            | Provider::Folder
            | Provider::WebDav => false,
        }
    }

    /// Whether the provider may carry a lockbox whose key is, or is not,
    /// held by a server (`workspace::is_server_held`, the KDF sidecar's say).
    pub fn carries(self, server_held: bool) -> bool {
        self.holds_keys() == server_held
    }

    /// Whether this build can sync through the provider at all. Google,
    /// Dropbox, WebDAV and the Rowel Server are HTTP and work everywhere;
    /// iCloud needs Apple's CloudKit and a binary signed for it. A folder is
    /// picked in the desktop's folder dialog, which a phone does not have.
    pub fn supported(self) -> bool {
        match self {
            Provider::GoogleDrive
            | Provider::Dropbox
            | Provider::WebDav
            | Provider::RowelServer => true,
            Provider::ICloud => icloud::supported(),
            Provider::Folder => cfg!(desktop),
        }
    }

    /// Whether the account is something the user named, worth showing beside
    /// the provider: a folder's path, a WebDAV folder's URL. A grant, the
    /// device's iCloud account or a server an org lockbox came from is not.
    pub fn names_its_account(self) -> bool {
        match self {
            Provider::Folder | Provider::WebDav => true,
            Provider::GoogleDrive
            | Provider::Dropbox
            | Provider::ICloud
            | Provider::RowelServer => false,
        }
    }

    /// Whether the pack's revision is sure to change whenever its bytes do, so
    /// that an unmoved one stands in for a download
    /// (`engine::Remote::still_at`). WebDAV's is whatever entity-tag the
    /// server makes: a weak one promises nothing, and a strong one is often
    /// the file's time and size, which two quick writes of one size share.
    pub fn revision_tracks_bytes(self) -> bool {
        match self {
            Provider::WebDav => false,
            Provider::GoogleDrive
            | Provider::Dropbox
            | Provider::ICloud
            | Provider::RowelServer
            | Provider::Folder => true,
        }
    }

    /// Whether connecting means an OAuth consent in the browser. iCloud is the
    /// one that does not: its account is the device's, and a connect only
    /// checks that there is one.
    pub fn signs_in_with_oauth(self) -> bool {
        self.oauth().is_some()
    }

    /// The product, as the user knows it: "Google Drive sync is not
    /// available…". A folder is no product, and is named in lower case, as
    /// it sits in a sentence.
    pub fn display_name(self) -> &'static str {
        match self {
            Provider::GoogleDrive => "Google Drive",
            Provider::Dropbox => "Dropbox",
            Provider::ICloud => "iCloud",
            Provider::RowelServer => "Rowel Server",
            Provider::Folder => "folder",
            Provider::WebDav => "WebDAV",
        }
    }

    /// The provider as the subject of a sentence: "Google Drive holds…". A
    /// folder is no product, so it takes its article: "the sync folder holds…".
    pub fn subject(self) -> &'static str {
        match self {
            Provider::Folder => "the sync folder",
            Provider::GoogleDrive
            | Provider::Dropbox
            | Provider::ICloud
            | Provider::RowelServer
            | Provider::WebDav => self.display_name(),
        }
    }

    /// The account, as a sentence names it: "this Google account…". Not
    /// [`Provider::display_name`]: a Google sign-in is to a Google account, of
    /// which Drive is one service, and the existing copy says so. A Rowel
    /// Server is both the product and the account.
    pub fn account_name(self) -> &'static str {
        match self {
            Provider::GoogleDrive => "Google",
            Provider::Dropbox => "Dropbox",
            Provider::ICloud => "iCloud",
            Provider::RowelServer => "Rowel Server",
            Provider::Folder => "folder",
            Provider::WebDav => "WebDAV",
        }
    }

    /// The account as the noun a sentence points at: "this Google account…".
    /// A folder is no account, so it is named as what it is: "this sync
    /// folder…".
    pub fn account_phrase(self) -> String {
        match self {
            Provider::Folder => "sync folder".into(),
            Provider::GoogleDrive
            | Provider::Dropbox
            | Provider::ICloud
            | Provider::RowelServer
            | Provider::WebDav => format!("{} account", self.account_name()),
        }
    }

    /// Rowel's folder as the user sees it in the account, for copy that names
    /// a path inside it: `Rowel` on Drive, `Apps/Rowel` in Dropbox, where an
    /// App folder app lives under `Apps/`. iCloud has no folder the user can
    /// open — the packs are CloudKit records — so its adapter never looks a
    /// packs folder up and no copy names one; the root's name stands in. A
    /// Rowel Server has no folders at all — a pack is a resource under its
    /// lockbox — and the same stand-in applies. In a folder, local or on a
    /// WebDAV server, it is the `Rowel` folder inside the one chosen.
    pub fn packs_root_label(self) -> &'static str {
        match self {
            Provider::GoogleDrive
            | Provider::ICloud
            | Provider::RowelServer
            | Provider::Folder
            | Provider::WebDav => super::layout::ROOT_FOLDER,
            Provider::Dropbox => dropbox::APP_FOLDER,
        }
    }

    /// The sealed token file, relative to a workspace directory. At most one of
    /// these exists per workspace, so the file's name alone says which provider
    /// a *locked* workspace syncs through.
    ///
    /// iCloud's holds no token — the device's account is the credential — but
    /// the file is still what says "this workspace syncs through iCloud", and
    /// every rule about connecting, disconnecting and re-sealing reads it. The
    /// Rowel Server's holds the server's URL and no token, for the same reason.
    pub fn token_file_name(self) -> &'static str {
        match self {
            Provider::GoogleDrive => storage::GDRIVE_FILE,
            Provider::Dropbox => storage::DROPBOX_FILE,
            Provider::ICloud => storage::ICLOUD_FILE,
            Provider::RowelServer => storage::ROWEL_SERVER_FILE,
            Provider::Folder => storage::FOLDER_FILE,
            Provider::WebDav => storage::WEBDAV_FILE,
        }
    }

    /// The OAuth client the provider's sign-in and token refresh talk to, or
    /// `None` for a provider whose workspaces have no OAuth sign-in of their
    /// own: iCloud, the Rowel Server, whose sign-in is the install's
    /// (`org::client`), not a workspace's, a folder, which is picked, and a
    /// WebDAV server, whose user name and password are typed.
    pub fn oauth(self) -> Option<&'static OAuthConfig> {
        match self {
            Provider::GoogleDrive => Some(&gdrive::OAUTH),
            Provider::Dropbox => Some(&dropbox::OAUTH),
            Provider::ICloud | Provider::RowelServer | Provider::Folder | Provider::WebDav => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The serialized names are the frontend's contract, and the token file's.
    #[test]
    fn providers_serialize_in_camel_case() {
        assert_eq!(
            serde_json::to_value(Provider::GoogleDrive).unwrap(),
            "googleDrive"
        );
        assert_eq!(serde_json::to_value(Provider::Dropbox).unwrap(), "dropbox");
        assert_eq!(serde_json::to_value(Provider::ICloud).unwrap(), "iCloud");
        assert_eq!(
            serde_json::to_value(Provider::RowelServer).unwrap(),
            "rowelServer"
        );
        assert_eq!(serde_json::to_value(Provider::Folder).unwrap(), "folder");
        assert_eq!(serde_json::to_value(Provider::WebDav).unwrap(), "webDav");
    }

    // Google's file keeps the name it had before there was a choice, so an
    // existing install is still connected after the update.
    #[test]
    fn googles_token_file_keeps_its_name() {
        assert_eq!(Provider::GoogleDrive.token_file_name(), "auth/gdrive.swftx");
        assert_eq!(Provider::Dropbox.token_file_name(), "auth/dropbox.swftx");
        assert_eq!(Provider::ICloud.token_file_name(), "auth/icloud.swftx");
        assert_eq!(
            Provider::RowelServer.token_file_name(),
            "auth/rowel-server.swftx"
        );
        assert_eq!(Provider::Folder.token_file_name(), "auth/folder.swftx");
        assert_eq!(Provider::WebDav.token_file_name(), "auth/webdav.swftx");
    }

    #[test]
    fn every_oauth_provider_has_its_own_client() {
        for provider in Provider::ALL {
            match provider.oauth() {
                Some(config) => assert_eq!(config.provider, provider),
                None => assert!(matches!(
                    provider,
                    Provider::ICloud | Provider::RowelServer | Provider::Folder | Provider::WebDav
                )),
            }
        }
    }

    // WebDAV is HTTP like the clouds, so every platform offers it, a phone
    // included; its account is the folder's URL, which Settings shows.
    #[test]
    fn webdav_is_offered_everywhere_and_names_its_account() {
        assert!(!Provider::WebDav.signs_in_with_oauth());
        assert!(Provider::WebDav.supported());
        assert!(Provider::available().contains(&Provider::WebDav));
        assert!(Provider::WebDav.names_its_account());
        assert_eq!(Provider::WebDav.packs_root_label(), "Rowel");
    }

    // iCloud and the Rowel Server are the providers without a browser sign-in
    // of the workspace's own; the HTTP ones work on every platform.
    #[test]
    fn only_icloud_and_the_server_skip_oauth() {
        assert!(Provider::GoogleDrive.signs_in_with_oauth());
        assert!(Provider::Dropbox.signs_in_with_oauth());
        assert!(!Provider::ICloud.signs_in_with_oauth());
        assert!(!Provider::RowelServer.signs_in_with_oauth());
        assert!(Provider::GoogleDrive.supported());
        assert!(Provider::Dropbox.supported());
        assert!(Provider::RowelServer.supported());
        let available = Provider::available();
        assert!(available.starts_with(&[Provider::GoogleDrive, Provider::Dropbox]));
        assert_eq!(
            available.contains(&Provider::ICloud),
            Provider::ICloud.supported()
        );
    }

    // The server is a provider for every rule that reads a token file, and
    // never one the account pickers offer: an org lockbox is connected from
    // its own Settings section, not pushed into like a drive.
    // A folder is picked in the desktop's folder dialog: offered there, after
    // the clouds, and nowhere a phone looks.
    #[test]
    fn a_folder_is_offered_on_the_desktop_alone() {
        assert!(!Provider::Folder.signs_in_with_oauth());
        assert_eq!(Provider::Folder.supported(), cfg!(desktop));
        assert_eq!(
            Provider::available().contains(&Provider::Folder),
            cfg!(desktop)
        );
        assert!(Provider::Folder.names_its_account());
        assert!(!Provider::GoogleDrive.names_its_account());
    }

    // A sentence about a cloud names a product and an account; one about a
    // folder names neither, and still has to read as a sentence.
    #[test]
    fn a_folder_is_named_as_a_folder_where_a_cloud_is_named_as_an_account() {
        assert_eq!(Provider::GoogleDrive.account_phrase(), "Google account");
        assert_eq!(Provider::Dropbox.account_phrase(), "Dropbox account");
        assert_eq!(Provider::Folder.account_phrase(), "sync folder");
        assert_eq!(Provider::GoogleDrive.subject(), "Google Drive");
        assert_eq!(Provider::Folder.subject(), "the sync folder");
    }

    #[test]
    fn the_server_is_looked_up_but_never_offered() {
        assert!(Provider::ALL.contains(&Provider::RowelServer));
        assert!(!Provider::available().contains(&Provider::RowelServer));
    }

    // The server carries the lockboxes whose key it holds and no other, and
    // every other provider carries the rest and none of the server's.
    #[test]
    fn a_provider_carries_only_the_lockboxes_whose_key_holder_it_matches() {
        for provider in Provider::ALL {
            let server = provider == Provider::RowelServer;
            assert_eq!(provider.holds_keys(), server);
            assert_eq!(provider.carries(true), server);
            assert_eq!(provider.carries(false), !server);
        }
    }
}
