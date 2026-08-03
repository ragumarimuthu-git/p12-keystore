use cbc::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit,
    block_padding::Pkcs7,
};
use der::oid::ObjectIdentifier;
use des::TdesEde3;
use pkcs12::kdf;
use rc2::Rc2;
use sha1::Sha1;

use crate::{Result, error::Error, oid};

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum PbeMode {
    Encrypt,
    Decrypt,
}

pub struct Pbes1<'a> {
    alg_oid: ObjectIdentifier,
    salt: &'a [u8],
    iterations: i32,
    mode: PbeMode,
}

impl<'a> Pbes1<'a> {
    pub fn new(alg_oid: ObjectIdentifier, salt: &'a [u8], iterations: i32, mode: PbeMode) -> Self {
        Self {
            alg_oid,
            salt,
            iterations,
            mode,
        }
    }

    fn cbc<T>(&self, data: &[u8], password: &str, size: usize) -> Result<Vec<u8>>
    where
        T: KeyInit + BlockCipherDecrypt + BlockCipherEncrypt,
    {
        let result = self.cbc_with::<T>(data, password, size, false);

        // For an empty password RFC 7292 Appendix B.1 is ambiguous: it may be
        // encoded either as the two-byte BMPString NUL terminator or as a
        // zero-length byte string. Producers such as Windows/Azure Key Vault use
        // the zero-length form. When decrypting fails with the standard encoding,
        // retry with the zero-length encoding before giving up.
        if self.mode == PbeMode::Decrypt && password.is_empty() && result.is_err() {
            return self.cbc_with::<T>(data, password, size, true);
        }

        result
    }

    fn cbc_with<T>(&self, data: &[u8], password: &str, size: usize, empty_password: bool) -> Result<Vec<u8>>
    where
        T: KeyInit + BlockCipherDecrypt + BlockCipherEncrypt,
    {
        let (key, iv) = if empty_password {
            (
                kdf::derive_key::<Sha1>(&[], self.salt, kdf::Pkcs12KeyType::EncryptionKey, self.iterations, size),
                kdf::derive_key::<Sha1>(&[], self.salt, kdf::Pkcs12KeyType::Iv, self.iterations, 8),
            )
        } else {
            (
                kdf::derive_key_utf8::<Sha1>(
                    password,
                    self.salt,
                    kdf::Pkcs12KeyType::EncryptionKey,
                    self.iterations,
                    size,
                )?,
                kdf::derive_key_utf8::<Sha1>(password, self.salt, kdf::Pkcs12KeyType::Iv, self.iterations as _, 8)?,
            )
        };

        if self.mode == PbeMode::Encrypt {
            let cipher = cbc::Encryptor::<T>::new_from_slices(&key, &iv).map_err(|_| Error::InvalidLength)?;
            Ok(cipher.encrypt_padded_vec::<Pkcs7>(data))
        } else {
            let cipher = cbc::Decryptor::<T>::new_from_slices(&key, &iv).map_err(|_| Error::InvalidLength)?;
            Ok(cipher
                .decrypt_padded_vec::<Pkcs7>(data)
                .map_err(|_| Error::UnpadError)?)
        }
    }

    pub fn encrypt_decrypt(&self, data: &[u8], password: &str) -> Result<Vec<u8>> {
        match self.alg_oid {
            oid::PBE_WITH_SHA_AND3_KEY_TRIPLE_DES_CBC_OID => self.cbc::<TdesEde3>(data, password, 24),
            oid::PBE_WITH_SHA_AND_40BIT_RC2_CBC_OID => self.cbc::<Rc2>(data, password, 5),
            _ => Err(Error::UnsupportedEncryptionScheme),
        }
    }
}
