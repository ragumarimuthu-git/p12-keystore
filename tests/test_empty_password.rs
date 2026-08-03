use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};

// A PKCS#12 container protected with an empty password where the password is
// encoded as a zero-length byte string rather than the two-byte BMPString NUL
// terminator. RFC 7292 Appendix B.1 permits both encodings for an empty
// password; producers such as Windows/Azure Key Vault emit the zero-length
// form. Both the MAC and the PBES1 (pbeWithSHA1And3-KeyTripleDES-CBC) content
// encryption in this asset use that encoding. Parsing it therefore only
// succeeds when the empty-password fallback is applied.
const EMPTY_PASSWORD_ZERO_LENGTH: &[u8] = include_bytes!("assets/empty-password-zero-length.p12");

/// An empty-password container that uses the zero-length password encoding must
/// be importable with an empty password.
#[test]
fn test_empty_password_zero_length_encoding() {
    let keystore = KeyStore::from_pkcs12(EMPTY_PASSWORD_ZERO_LENGTH, "", Pkcs12ImportPolicy::Strict)
        .expect("empty-password (zero-length encoding) keystore should parse");

    assert!(keystore.entries_len() > 0, "keystore should contain entries");

    let mut has_key_chain = false;
    for (_, entry) in keystore.entries() {
        if let KeyStoreEntry::PrivateKeyChain(chain) = entry {
            has_key_chain = true;
            assert!(
                !chain.certs().is_empty(),
                "private key chain should have its certificate"
            );
        }
    }
    assert!(has_key_chain, "keystore should contain a private key chain");
}

/// The empty-password fallback must not weaken verification: a non-empty, wrong
/// password must still be rejected.
#[test]
fn test_empty_password_fallback_rejects_wrong_password() {
    let result = KeyStore::from_pkcs12(EMPTY_PASSWORD_ZERO_LENGTH, "wrong-password", Pkcs12ImportPolicy::Strict);
    assert!(result.is_err(), "a wrong non-empty password must be rejected");
}
