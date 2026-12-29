//! Separate test process: deliberately install a classical-only provider first.
use fenrir_encrypted_upstream::Error as TlsError;
use fenrir_gravity::{Downloader, Error};
use rustls::{NamedGroup, crypto::aws_lc_rs};

#[test]
fn incompatible_preinstalled_provider_is_an_error_not_silent_downgrade() {
    let mut provider = aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|g| g.name() == NamedGroup::X25519);
    assert!(provider.install_default().is_ok());
    assert!(matches!(
        Downloader::new(1024, tokio::sync::mpsc::channel(1).0),
        Err(Error::Tls(TlsError::TlsProvider))
    ));
}
