//! What the authenticator apps' exports have in common (Google Authenticator,
//! Aegis, 2FAS): each account is a seed and who it is for. Each lands as a
//! login — onto one the lockbox already has when exactly one fits it
//! ([`places`]), and as a new login titled with the issuer otherwise.

use super::{non_empty, EntryKind, ImportedEntry};
use crate::otp::{self, OtpParams};

/// Why a counter-based account is not imported. The generator is time-based
/// only (`otp`), and a counter's seed run through the clock gives codes that
/// look right and are refused.
pub(crate) const HOTP_REFUSED: &str = "counter-based (HOTP) codes are not supported";

/// The login an account becomes: titled with its issuer, or with the account
/// when there is none, signed in to as the account.
pub(crate) fn account_entry(
    issuer: Option<String>,
    account: Option<String>,
    params: OtpParams,
) -> Result<ImportedEntry, String> {
    let params = otp::validated(params).map_err(|e| e.to_string())?;
    let issuer = non_empty(issuer.map(|s| s.trim().to_string()));
    let account = non_empty(account.map(|s| s.trim().to_string()));
    Ok(ImportedEntry {
        kind: EntryKind::Login,
        title: issuer.or_else(|| account.clone()).unwrap_or_default(),
        username: account,
        otp: Some(otp::to_stored(&params)),
        ..Default::default()
    })
}

/// A login already in the lockbox, as the rule below weighs it: its title,
/// the host of its website (the `url_host` column), its username and e-mail,
/// and its one-time code ("" for none).
#[derive(Debug, Clone, Copy, Default)]
pub struct Login<'a> {
    pub title: &'a str,
    pub host: &'a str,
    pub username: &'a str,
    pub email: &'a str,
    pub otp: &'a str,
}

/// Where an account goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A new login.
    New,
    /// Already there: a login that fits holds this very code.
    Held,
    /// Onto the login at this index, the one that fits and has no code yet.
    Onto(usize),
}

/// A name as an issuer, a title and a host are compared: case aside, and a
/// leading `www.` aside.
pub fn site_key(name: &str) -> String {
    let name = name.trim().to_lowercase();
    match name.strip_prefix("www.") {
        Some(rest) => rest.to_string(),
        None => name,
    }
}

fn same_site(issuer: &str, login: &Login<'_>) -> bool {
    let issuer = site_key(issuer);
    !issuer.is_empty() && (site_key(login.title) == issuer || site_key(login.host) == issuer)
}

fn same_account(account: &str, login: &Login<'_>) -> bool {
    let account = account.trim();
    !account.is_empty()
        && [login.username, login.email]
            .iter()
            .any(|own| own.trim().eq_ignore_ascii_case(account))
}

/// Where each of the accounts `entries` (as [`account_entry`] made them) goes,
/// among the lockbox's `logins`, in order: a login an earlier account was put
/// onto has that code from then on.
pub fn places(entries: &[ImportedEntry], logins: &[Login<'_>]) -> Vec<Place> {
    let mut logins = logins.to_vec();
    entries
        .iter()
        .map(|entry| {
            let at = place(entry, &logins);
            if let Place::Onto(i) = at {
                logins[i].otp = entry.otp.as_deref().unwrap_or_default();
            }
            at
        })
        .collect()
}

/// Where one account goes. A login fits when the issuer is its title or its
/// website's host and the account is its username or e-mail. The code goes
/// onto the one login that fits and has none yet; with none such, or with
/// several and no telling which, it becomes a new login. A login that fits
/// and already generates this very code means the account is there already.
fn place(entry: &ImportedEntry, logins: &[Login<'_>]) -> Place {
    let (Some(account), Some(code)) = (entry.username.as_deref(), entry.otp.as_deref()) else {
        return Place::New;
    };
    // Titled with its account, it had no issuer, and so nothing to fit by.
    if entry.title == account {
        return Place::New;
    }
    let code = otp::parse(code).ok();
    let fits: Vec<usize> = (0..logins.len())
        .filter(|&i| same_site(&entry.title, &logins[i]) && same_account(account, &logins[i]))
        .collect();
    if code.is_some() && fits.iter().any(|&i| otp::parse(logins[i].otp).ok() == code) {
        return Place::Held;
    }
    match fits
        .iter()
        .filter(|&&i| logins[i].otp.trim().is_empty())
        .collect::<Vec<_>>()[..]
    {
        [&only] => Place::Onto(only),
        _ => Place::New,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "JBSWY3DPEHPK3PXP";

    fn account(issuer: &str, name: &str) -> ImportedEntry {
        account_entry(
            Some(issuer.into()),
            Some(name.into()),
            OtpParams {
                secret: SEED.into(),
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn login<'a>(title: &'a str, host: &'a str, username: &'a str) -> Login<'a> {
        Login {
            title,
            host,
            username,
            ..Default::default()
        }
    }

    #[test]
    fn an_account_becomes_a_login_titled_with_its_issuer() {
        let entry = account(" GitHub ", "octocat");
        assert_eq!(entry.kind, EntryKind::Login);
        assert_eq!(entry.title, "GitHub");
        assert_eq!(entry.username.as_deref(), Some("octocat"));
        assert_eq!(entry.otp.as_deref(), Some(SEED));

        let bare = account_entry(None, Some("alice@acme.io".into()), Default::default());
        assert!(bare.is_err(), "no seed, no code");
        let nameless = account_entry(
            Some("  ".into()),
            Some("alice@acme.io".into()),
            OtpParams {
                secret: SEED.into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(nameless.title, "alice@acme.io");
    }

    #[test]
    fn the_code_goes_onto_the_one_login_that_fits_and_has_none() {
        let logins = [
            login("Acme", "", "bob"),
            login("GitHub", "github.com", "octocat"),
            login("Mail", "", "octocat"),
        ];
        assert_eq!(
            place(&account("GitHub", "octocat"), &logins),
            Place::Onto(1)
        );
        // By the website's host, `www.` and case aside, and by the e-mail.
        let by_host = [Login {
            title: "Work code",
            host: "www.GitHub.com",
            username: "",
            email: "Octo@Example.com",
            otp: "",
        }];
        assert_eq!(
            place(&account("github.com", "octo@example.com"), &by_host),
            Place::Onto(0)
        );
    }

    #[test]
    fn it_takes_both_the_site_and_the_account_to_fit() {
        let logins = [
            login("GitHub", "", "someone-else"),
            login("GitLab", "", "octocat"),
        ];
        assert_eq!(place(&account("GitHub", "octocat"), &logins), Place::New);
        assert_eq!(
            place(&account("", "octocat"), &[login("", "", "octocat")]),
            Place::New
        );
    }

    #[test]
    fn a_login_with_a_code_of_its_own_is_left_alone() {
        let other = "otpauth://totp/?secret=GEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1";
        let logins = [Login {
            otp: other,
            ..login("GitHub", "", "octocat")
        }];
        assert_eq!(place(&account("GitHub", "octocat"), &logins), Place::New);
    }

    #[test]
    fn two_logins_that_fit_are_no_answer() {
        let logins = [
            login("github.com", "", "octocat"),
            login("Work", "github.com", "octocat"),
        ];
        assert_eq!(
            place(&account("github.com", "octocat"), &logins),
            Place::New
        );
        // One of them already has a code: the other is the one.
        let logins = [
            Login {
                otp: "GEZDGNBVGY3TQOJQ",
                ..login("github.com", "", "octocat")
            },
            login("Work", "github.com", "octocat"),
        ];
        assert_eq!(
            place(&account("github.com", "octocat"), &logins),
            Place::Onto(1)
        );
    }

    #[test]
    fn a_login_already_holding_this_code_means_the_account_is_there() {
        let logins = [
            Login {
                otp: "jbsw y3dp ehpk 3pxp",
                ..login("GitHub", "", "octocat")
            },
            login("GitHub", "", "octocat"),
        ];
        assert_eq!(place(&account("GitHub", "octocat"), &logins), Place::Held);
    }

    #[test]
    fn a_login_takes_one_code_however_many_accounts_fit_it() {
        let mut other = account("GitHub", "octocat");
        other.otp = Some("GEZDGNBVGY3TQOJQ".into());
        let logins = [login("GitHub", "", "octocat")];
        assert_eq!(
            places(
                &[
                    account("GitHub", "octocat"),
                    other,
                    account("GitHub", "octocat")
                ],
                &logins
            ),
            [Place::Onto(0), Place::New, Place::Held]
        );
    }

    #[test]
    fn an_account_with_no_name_or_no_issuer_fits_nothing() {
        let mut entry = account("GitHub", "octocat");
        entry.username = None;
        assert_eq!(place(&entry, &[login("GitHub", "", "")]), Place::New);
        let nameless = account("", "octocat");
        assert_eq!(
            place(&nameless, &[login("octocat", "", "octocat")]),
            Place::New
        );
    }
}
