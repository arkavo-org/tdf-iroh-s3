//! Post-quantum key exchange for every TLS handshake this node makes or takes.
//!
//! Two orders of the same aws-lc-rs groups:
//!
//! - [`provider`] leads with ML-KEM-1024 (CNSA 2.0), then the X25519MLKEM768
//!   hybrid (what Apple's OS 26 stacks and browsers send), then classical
//!   groups so a peer that has not moved yet still connects. Used by the HTTPS
//!   listener ([`crate::tls`]) and the iroh endpoint, so Arkavo nodes and
//!   clients that offer ML-KEM-1024 get it.
//! - [`client_default_provider`] leads with the hybrid. Installed as the
//!   process default in `main`, it is what reqwest and the AWS SDK use to
//!   reach S3, STS and other third-party servers. A rustls client sends a key
//!   share only for its first group, so leading with ML-KEM-1024 there would
//!   cost a HelloRetryRequest with every server that lacks it.
//!
//! iroh uses one provider for its own QUIC links and for the HTTPS connections
//! it makes to relays and pkarr servers, so those HTTPS connections take one
//! extra round trip when the server lacks ML-KEM-1024. They are few and
//! long-lived; keeping ML-KEM-1024 on the node's own links is worth it.

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};

/// Key-exchange groups for listeners and the iroh endpoint, most preferred first.
pub const KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::MLKEM1024,
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP384R1,
    aws_lc_rs::kx_group::SECP256R1,
];

/// Key-exchange groups for outbound clients to third-party servers: the
/// hybrid first, so no HelloRetryRequest.
pub const CLIENT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::MLKEM1024,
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

/// The aws-lc-rs provider with [`CLIENT_KX_GROUPS`], for the process default.
pub fn client_default_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: CLIENT_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    fn names(provider: &CryptoProvider) -> Vec<NamedGroup> {
        provider.kx_groups.iter().map(|g| g.name()).collect()
    }

    #[test]
    fn mlkem1024_leads_then_the_hybrid() {
        assert_eq!(
            names(&provider())[..2],
            [NamedGroup::MLKEM1024, NamedGroup::X25519MLKEM768]
        );
    }

    #[test]
    fn client_default_leads_with_the_hybrid() {
        assert_eq!(
            names(&client_default_provider())[..2],
            [NamedGroup::X25519MLKEM768, NamedGroup::MLKEM1024]
        );
    }

    #[test]
    fn both_orders_offer_the_same_groups() {
        let mut server = names(&provider());
        let mut client = names(&client_default_provider());
        server.sort_by_key(|g| u16::from(*g));
        client.sort_by_key(|g| u16::from(*g));
        assert_eq!(server, client);
    }
}
