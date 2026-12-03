//! Post-quantum key exchange for every TLS handshake this node makes or takes.
//!
//! aws-lc-rs with ML-KEM-1024 first (CNSA 2.0), then the X25519MLKEM768
//! hybrid (what Apple's OS 26 stacks and browsers send), then classical groups
//! so a peer that has not moved yet still connects. Used by the HTTPS listener
//! ([`crate::tls`]), the iroh endpoint (QUIC, relay and DNS connections) and,
//! installed as the process default in `main`, reqwest and the AWS SDK's peers.

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};

/// Key-exchange groups, most preferred first.
pub const KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::MLKEM1024,
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP384R1,
    aws_lc_rs::kx_group::SECP256R1,
];

/// The aws-lc-rs provider with [`KX_GROUPS`].
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn mlkem1024_leads_then_the_hybrid() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names[..2],
            [NamedGroup::MLKEM1024, NamedGroup::X25519MLKEM768]
        );
    }
}
