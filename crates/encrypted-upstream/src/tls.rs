//! The process-wide TLS provider (ADR-006), and what a failed handshake means for humans.

use std::error::Error as StdError;
use std::io;

use fenrir_upstream::UpstreamError;
use rustls::CertificateError as Cert;
use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, aws_lc_rs};

use crate::Error;

/// Installs the AWS-LC provider, unless there is one, and checks that hybrid post-quantum and
/// classical key exchanges are both available. Every TLS client needs this first.
pub fn tls_provider() -> Result<(), Error> {
    let _ = aws_lc_rs::default_provider().install_default();
    // A preinstalled incompatible provider must not silently remove PQ or classical KX.
    let provider = CryptoProvider::get_default().ok_or(Error::TlsProvider)?;
    let supports = |group| provider.kx_groups.iter().any(|g| g.name() == group);
    let needed = [
        NamedGroup::X25519MLKEM768,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
    ];
    if needed.into_iter().all(supports) {
        Ok(())
    } else {
        Err(Error::TlsProvider)
    }
}

/// Finds the cause of a failed request: TLS, the connection, or time.
pub(crate) fn classify(error: &reqwest::Error) -> UpstreamError {
    if error.is_timeout() {
        return UpstreamError::Timeout;
    }
    let mut kind = io::ErrorKind::ConnectionAborted;
    let mut cause: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(error) = cause {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return UpstreamError::Tls(reason(tls));
        }
        cause = match error.downcast_ref::<io::Error>() {
            // An I/O error's `source` skips the error it wraps, and that's the TLS error here.
            Some(error) => {
                kind = error.kind();
                error.get_ref().map(|e| e as _)
            }
            None => error.source(),
        };
    }
    UpstreamError::Io(kind)
}

fn reason(error: &rustls::Error) -> &'static str {
    let rustls::Error::InvalidCertificate(error) = error else {
        return "the handshake failed; is this an HTTPS server?";
    };
    match error {
        Cert::NotValidYet | Cert::NotValidYetContext { .. } => {
            "the certificate isn't valid yet; check this machine's clock"
        }
        Cert::Expired | Cert::ExpiredContext { .. } => {
            "the certificate has expired, or this machine's clock is wrong"
        }
        Cert::NotValidForName | Cert::NotValidForNameContext { .. } => {
            "the certificate is for another name"
        }
        Cert::UnknownIssuer => "the certificate's issuer isn't trusted",
        _ => "the certificate is invalid",
    }
}
