//! The CLI's TLS provider: aws-lc-rs, whose key exchange offers the hybrid
//! X25519MLKEM768 first (`prefer-post-quantum`) and the classical groups
//! after it for a peer without it.
//!
//! Everything in the CLI that speaks TLS — the proxy's upstream, a workload
//! token's fetch, the WebSocket to a broker on another machine — runs on this
//! one provider. reqwest is built without one of its own, so whichever of
//! them runs first installs it before it builds a client.

/// Install the provider as the process's default. Idempotent: a second call
/// finds it installed and changes nothing.
pub(crate) fn install_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[cfg(test)]
mod tests {
    use rustls::crypto::CryptoProvider;
    use rustls::NamedGroup;

    // What the CLI's own manifest builds, whatever else is in the workspace:
    // without `prefer-post-quantum` the hybrid is still offered, but last.
    #[test]
    fn the_hybrid_key_exchange_is_offered_first() {
        super::install_provider();
        let provider = CryptoProvider::get_default().unwrap();
        assert_eq!(
            provider.kx_groups[0].name(),
            NamedGroup::X25519MLKEM768,
            "{:?}",
            provider.kx_groups
        );
    }
}
