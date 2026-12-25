use std::io::{Read, Write};

use age::{DecryptError, Decryptor, Encryptor, scrypt, secrecy::SecretString};
use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    files::MAX_VAULT_BYTES,
    ipc::Secret,
};

/// The highest scrypt cost accepted: about 4 GiB of memory.
const MAX_WORK_FACTOR: u8 = 22;

pub fn seal(plain: &[u8], password: &Secret) -> Result<Vec<u8>> {
    let encryptor = Encryptor::with_user_passphrase(passphrase(password));
    let mut sealed = Vec::new();
    let mut writer = encryptor.wrap_output(&mut sealed)?;
    writer.write_all(plain)?;
    writer.finish()?;
    if sealed.len() > MAX_VAULT_BYTES {
        return Err(Error::needs_fix("the vault would be larger than 16 MiB"));
    }
    Ok(sealed)
}

pub fn unseal(sealed: &[u8], password: &Secret) -> Result<Zeroizing<Vec<u8>>> {
    let decryptor = Decryptor::new_buffered(sealed).map_err(explain)?;
    if !decryptor.is_scrypt() {
        return Err(damaged());
    }
    let mut identity = scrypt::Identity::new(passphrase(password));
    identity.set_max_work_factor(MAX_WORK_FACTOR);
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(explain)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(sealed.len()));
    reader.read_to_end(&mut plain).map_err(|_| damaged())?;
    Ok(plain)
}

pub fn damaged() -> Error {
    Error::needs_fix("the file is damaged or is not an envault vault")
}

fn explain(error: DecryptError) -> Error {
    match error {
        DecryptError::DecryptionFailed
        | DecryptError::KeyDecryptionFailed
        | DecryptError::NoMatchingKeys => Error::wrong_password(
            "wrong password. If you are sure it is right, the start of the file is damaged.",
        ),
        DecryptError::ExcessiveWork { .. } => {
            Error::needs_fix("the file asks for too much memory to open")
        }
        _ => damaged(),
    }
}

fn passphrase(password: &Secret) -> SecretString {
    SecretString::from(password.as_str())
}
