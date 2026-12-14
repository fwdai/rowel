//! On Windows, gives `rowel-cli.exe` a version resource naming the product
//! and the app's version: what File Explorer shows for the file, and what the
//! service that signs a release requires of every executable
//! (`docs/releasing.md`). The tool ships beside the app under the app's
//! version, not this crate's, so both are read from the app's
//! `tauri.conf.json`, where a release sets them.

use std::{env, fs};

use tauri_winres::{VersionInfo, WindowsResource};

const APP_CONFIG: &str = "../../tauri.conf.json";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={APP_CONFIG}");
    if env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }

    let config = fs::read_to_string(APP_CONFIG).expect("the app's tauri.conf.json is readable");
    let config: serde_json::Value =
        serde_json::from_str(&config).expect("the app's tauri.conf.json is JSON");
    let product = config["productName"]
        .as_str()
        .expect("tauri.conf.json has a productName");
    let version = config["version"]
        .as_str()
        .expect("tauri.conf.json has a version");
    let description = format!("{product} command line tool");
    let numeric = numeric_version(version);

    let mut resource = WindowsResource::new();
    resource
        .set("ProductName", product)
        .set("FileDescription", &description)
        .set("ProductVersion", version)
        .set("FileVersion", version)
        .set_version_info(VersionInfo::PRODUCTVERSION, numeric)
        .set_version_info(VersionInfo::FILEVERSION, numeric);
    resource
        .compile_for(&["rowel-cli"])
        .expect("the version resource compiles");
}

/// `major.minor.patch` as the resource's fixed version holds it, sixteen bits
/// each. A pre-release or build suffix has no place there and is left to the
/// string fields.
fn numeric_version(version: &str) -> u64 {
    let mut parts = version
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .split('.')
        .map(|part| part.parse::<u16>().map_or(0, u64::from));
    let mut next = || parts.next().unwrap_or(0);
    (next() << 48) | (next() << 32) | (next() << 16)
}
