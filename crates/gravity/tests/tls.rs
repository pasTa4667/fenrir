//! Authenticated handshakes with public test-only fixtures, no network or external tools.
use fenrir_gravity::Downloader;
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, SupportedProtocolVersion,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use std::{
    io::{self, Cursor},
    sync::Arc,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn peers(
    group: NamedGroup,
    version: &'static SupportedProtocolVersion,
    host: &'static str,
    trust: bool,
) -> Result<(ClientConnection, ServerConnection)> {
    Downloader::new(1024, tokio::sync::mpsc::channel(1).0)?;
    let provider = CryptoProvider::get_default()
        .ok_or("no TLS provider installed")?
        .clone();
    let mut server_provider = (*provider).clone();
    server_provider.kx_groups.retain(|g| g.name() == group);
    let mut roots = RootCertStore::empty();
    if trust {
        roots.add(CertificateDer::from(
            include_bytes!("fixtures/ca.der").to_vec(),
        ))?;
    }
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("fixtures/server-key.der").to_vec(),
    ));
    let server = ServerConfig::builder_with_provider(Arc::new(server_provider))
        .with_protocol_versions(&[version])?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(
                include_bytes!("fixtures/server.der").to_vec(),
            )],
            key,
        )?;
    Ok((
        ClientConnection::new(Arc::new(client), host.try_into()?)?,
        ServerConnection::new(Arc::new(server))?,
    ))
}

fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<()> {
    for _ in 0..10 {
        let mut bytes = Vec::new();
        c.write_tls(&mut bytes)?;
        s.read_tls(&mut Cursor::new(bytes))?;
        s.process_new_packets()?;
        let mut bytes = Vec::new();
        s.write_tls(&mut bytes)?;
        c.read_tls(&mut Cursor::new(bytes))?;
        c.process_new_packets()?;
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    Err(io::Error::other("handshake did not complete").into())
}

#[test]
fn hybrid_tls13_negotiates_post_quantum() -> Result<()> {
    let (mut c, mut s) = peers(
        NamedGroup::X25519MLKEM768,
        &rustls::version::TLS13,
        "localhost",
        true,
    )?;
    handshake(&mut c, &mut s)?;
    assert_eq!(
        c.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    Ok(())
}

#[test]
fn classical_only_tls13_and_tls12_remain_supported() -> Result<()> {
    for (group, version, expected) in [
        (
            NamedGroup::X25519,
            &rustls::version::TLS13,
            ProtocolVersion::TLSv1_3,
        ),
        (
            NamedGroup::secp256r1,
            &rustls::version::TLS12,
            ProtocolVersion::TLSv1_2,
        ),
    ] {
        let (mut c, mut s) = peers(group, version, "localhost", true)?;
        handshake(&mut c, &mut s)?;
        assert_eq!(
            c.negotiated_key_exchange_group().map(|g| g.name()),
            Some(group)
        );
        assert_eq!(c.protocol_version(), Some(expected));
    }
    Ok(())
}

#[test]
fn wrong_hostname_and_untrusted_certificate_are_rejected() -> Result<()> {
    for (host, trust) in [("wrong.test", true), ("localhost", false)] {
        let (mut c, mut s) = peers(NamedGroup::X25519, &rustls::version::TLS13, host, trust)?;
        assert!(handshake(&mut c, &mut s).is_err());
    }
    Ok(())
}

#[test]
fn no_shared_group_is_not_retried_insecurely() -> Result<()> {
    let (_, mut s) = peers(
        NamedGroup::X25519,
        &rustls::version::TLS13,
        "localhost",
        true,
    )?;
    // Replace the client with an authenticated P-256-only client; server accepts X25519 only.
    let mut provider = CryptoProvider::get_default()
        .ok_or("missing provider")?
        .as_ref()
        .clone();
    provider
        .kx_groups
        .retain(|g| g.name() == NamedGroup::secp256r1);
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(
        include_bytes!("fixtures/ca.der").to_vec(),
    ))?;
    let mut c = ClientConnection::new(
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ),
        "localhost".try_into()?,
    )?;
    assert!(handshake(&mut c, &mut s).is_err());
    Ok(())
}
