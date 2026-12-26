//! Shaping the `ClientHello` to resemble another TLS implementation.
//!
//! By default, rustls emits only the extensions and cipher suites it needs.
//! Callers that need wire-level compatibility with browser `ClientHello`
//! profiles (GREASE, cipher/signature ordering, deterministic extension
//! ordering, GREASE ECH, and verbatim extensions such as ALPS or SCT) can
//! configure [`ClientHelloProfile`] on [`crate::ClientConfig`].
//!
//! Adapted from `oxi-proxy/rustls` (`ClientHelloProfile`, Apache-2.0/MIT).

use alloc::vec;
use alloc::vec::Vec;

use crate::crypto::SecureRandom;
use crate::msgs::base::PayloadU16;
use crate::msgs::enums::{HpkeAead, HpkeKdf};
use crate::msgs::handshake::{
    EncryptedClientHello, EncryptedClientHelloOuter, HpkeSymmetricCipherSuite, RawExtension,
};
use crate::{Error, SignatureScheme};

/// The sixteen values RFC 8701 reserves for GREASE.
pub(crate) const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// The ALPS (`application_settings_new`) extension, which needs an encrypted
/// acknowledgement if the server negotiates it.
pub(crate) const APPLICATION_SETTINGS: u16 = 0x44cd;

/// How the `ClientHello` should look on the wire.
///
/// The default sends what rustls has always sent. None of these fields weaken
/// cryptographic verification or enable protocol versions/cipher suites the
/// `ClientConfig` does not actually support.
#[derive(Clone, Debug, Default)]
pub struct ClientHelloProfile {
    /// Advertise GREASE values (RFC 8701).
    ///
    /// When set, a reserved value is prepended to the cipher suite list,
    /// supported groups list, key share list, signature algorithms list, and
    /// supported versions list, and two distinct GREASE extensions bracket the
    /// extension list (leading empty body, trailing single zero byte, before
    /// any `pre_shared_key` offer).
    pub grease: bool,

    /// Send a GREASE `encrypted_client_hello` extension sized like BoringSSL's.
    ///
    /// Unlike [`EchMode::Grease`][crate::client::EchMode::Grease], this needs
    /// no HPKE provider and does not disable TLS 1.2. It has no effect if the
    /// config already has an ECH mode.
    pub grease_ech: bool,

    /// Advertise TLS 1.2 (`0x0303`) in `supported_versions` and an empty
    /// `session_ticket` extension on TCP even when `ClientConfig` only accepts
    /// TLS 1.3 (for example REALITY). Ignored on QUIC, where RFC 9001 forbids
    /// TLS 1.2. Does not permit the server to negotiate TLS 1.2.
    pub advertise_tls12: bool,

    /// Verbatim extensions to send besides the ones rustls generates.
    ///
    /// Any extension whose wire type rustls already emits is skipped so
    /// duplicate extensions are never placed on the wire.
    pub extensions: Vec<RawExtension>,

    /// Optional deterministic extension ordering (wire extension type IDs).
    ///
    /// When `None`, extensions are shuffled per connection as Chrome does
    /// (with GREASE extensions pinned first and last when `grease` is set).
    /// When `Some`, present extensions matching this list are emitted in this
    /// exact order, followed by any remaining non-PSK extensions; `PreSharedKey`
    /// always stays strictly last per RFC 8446 §4.2.11.
    pub extension_order: Option<Vec<u16>>,

    /// The cipher suite list to put on the wire, in this exact order.
    ///
    /// When set, rustls does not append `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`
    /// automatically; callers imitating browsers that use extension `0xff01`
    /// (`renegotiation_info`) instead should include it in `extensions`.
    pub cipher_suites: Option<Vec<u16>>,

    /// The signature algorithms to put on the wire, in this exact order.
    pub signature_schemes: Option<Vec<SignatureScheme>>,
}

/// GREASE values chosen once per connection so a `HelloRetryRequest` keeps
/// consistent values across both `ClientHello` flights.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Grease {
    pub(crate) cipher_suite: u16,
    pub(crate) named_group: u16,
    pub(crate) version: u16,
    pub(crate) signature_scheme: u16,
    pub(crate) first_extension: u16,
    pub(crate) last_extension: u16,
}

impl Grease {
    /// Single-byte GREASE key share payload matching BoringSSL.
    pub(crate) const KEY_SHARE_PAYLOAD: [u8; 1] = [0x00];

    /// Trailing GREASE extension payload matching BoringSSL (leading is empty).
    pub(crate) const LAST_EXTENSION_PAYLOAD: [u8; 1] = [0x00];

    pub(crate) fn new(random: &'static dyn SecureRandom) -> Result<Self, Error> {
        let mut seed = [0u8; 6];
        random.fill(&mut seed)?;

        let pick = |byte: u8| GREASE_VALUES[usize::from(byte & 0x0f)];

        // The two extension placeholders must differ (RFC 8446 forbids duplicate
        // extension types within one ClientHello).
        let first_extension = pick(seed[3]);
        let mut last_extension = pick(seed[4]);
        if last_extension == first_extension {
            last_extension = GREASE_VALUES[usize::from(seed[4].wrapping_add(1) & 0x0f)];
        }

        Ok(Self {
            cipher_suite: pick(seed[0]),
            named_group: pick(seed[1]),
            version: pick(seed[2]),
            signature_scheme: pick(seed[5]),
            first_extension,
            last_extension,
        })
    }
}

/// BoringSSL-sized GREASE ECH outer extension (`144`, `176`, `208`, or `240`
/// byte payload with HKDF-SHA256 / AES-128-GCM).
pub(crate) fn grease_ech(random: &'static dyn SecureRandom) -> Result<EncryptedClientHello, Error> {
    let mut seed = [0u8; 2];
    random.fill(&mut seed)?;
    let [config_id, size] = seed;
    let mut enc = [0u8; 32];
    random.fill(&mut enc)?;
    let mut payload = vec![0; 32 * (4 + usize::from(size % 4)) + 16];
    random.fill(&mut payload)?;

    Ok(EncryptedClientHello::Outer(EncryptedClientHelloOuter {
        cipher_suite: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id: HpkeAead::AES_128_GCM,
        },
        config_id,
        enc: PayloadU16::new(enc.to_vec()),
        payload: PayloadU16::new(payload),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_values_are_the_reserved_ones() {
        for value in GREASE_VALUES {
            let [high, low] = value.to_be_bytes();
            assert_eq!(high, low);
            assert_eq!(low & 0x0f, 0x0a);
        }
    }
}
