// Unlocking the vault with Windows Hello or Touch ID.
//
// The vault's data key is sealed a second time under a 32-byte key that only the operating system can give back, and only after a
// fingerprint, face or PIN (vault.rs keeps that second copy; the master password still opens the vault; changing it makes a new data key and turns this off).
//
//   Windows: the key is made from Windows Hello's signature over a fixed challenge. The TPM holds the signing key and signs only after
//            Hello, and the signature is the same every time (RSA PKCS#1 v1.5), so nothing secret is stored anywhere.
//   macOS:   a random key lives in the Keychain behind an access control that needs Touch ID. This needs a signed app.
//
// enroll() turns it on, fetch() asks the person again and returns the key, forget() turns it off. All three block until the
// person answers, so callers run them off the async threads.
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

/// What to call it in the window.
pub const KIND: &str = if cfg!(windows) { "Windows Hello" } else { "Touch ID" };

#[cfg(windows)]
mod os {
    use super::*;
    use sha2::{Digest, Sha256};
    use windows::core::HSTRING;
    use windows::Security::Credentials::{KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Storage::Streams::{DataReader, DataWriter, IBuffer};

    const NAME: &str = "SmartSshConsoleVault";
    const CHALLENGE: &[u8] = b"smart-ssh-console vault unlock, challenge 1";

    fn err(e: windows::core::Error) -> String {
        format!("Windows Hello: {}", e.message())
    }
    fn status(s: KeyCredentialStatus) -> Result<(), String> {
        match s {
            KeyCredentialStatus::Success => Ok(()),
            KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => Err("Cancelled.".into()),
            KeyCredentialStatus::NotFound => Err("Windows Hello is not turned on for the vault on this computer. Use the master password.".into()),
            KeyCredentialStatus::SecurityDeviceLocked => Err("The security device is locked. Use the master password.".into()),
            _ => Err("Windows Hello could not be used. Is it set up in Windows Settings > Accounts > Sign-in options?".into()),
        }
    }
    fn buffer(bytes: &[u8]) -> Result<IBuffer, String> {
        let w = DataWriter::new().map_err(err)?;
        w.WriteBytes(bytes).map_err(err)?;
        w.DetachBuffer().map_err(err)
    }
    fn key_from(cred: &KeyCredential) -> Result<Key, String> {
        let signed = cred.RequestSignAsync(&buffer(CHALLENGE)?).map_err(err)?.join().map_err(err)?;
        status(signed.Status().map_err(err)?)?;
        let buf = signed.Result().map_err(err)?;
        let reader = DataReader::FromBuffer(&buf).map_err(err)?;
        let mut sig = Zeroizing::new(vec![0u8; reader.UnconsumedBufferLength().map_err(err)? as usize]);
        reader.ReadBytes(&mut sig).map_err(err)?;
        let mut h = Sha256::new();
        h.update(b"smart-ssh-console vault key|");
        h.update(&*sig);
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&h.finalize());
        Ok(key)
    }

    pub fn available() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|a| a.join()).unwrap_or(false)
    }
    pub fn enroll() -> Result<Key, String> {
        let made = KeyCredentialManager::RequestCreateAsync(&HSTRING::from(NAME), KeyCredentialCreationOption::ReplaceExisting).map_err(err)?.join().map_err(err)?;
        status(made.Status().map_err(err)?)?;
        key_from(&made.Credential().map_err(err)?)
    }
    pub fn fetch() -> Result<Key, String> {
        let found = KeyCredentialManager::OpenAsync(&HSTRING::from(NAME)).map_err(err)?.join().map_err(err)?;
        status(found.Status().map_err(err)?)?;
        key_from(&found.Credential().map_err(err)?)
    }
    pub fn forget() {
        let _ = KeyCredentialManager::DeleteAsync(&HSTRING::from(NAME)).and_then(|a| a.join());
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;
    use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
    use security_framework::passwords::{delete_generic_password_options, generic_password, set_generic_password_options, PasswordOptions};
    use security_framework::passwords_options::AccessControlOptions;

    const SERVICE: &str = "Smart SSH Console vault";
    const ACCOUNT: &str = "biometric unlock";

    fn plain() -> PasswordOptions {
        let mut o = PasswordOptions::new_generic_password(SERVICE, ACCOUNT);
        o.use_protected_keychain(); // the data-protection keychain is the one that can require Touch ID
        o
    }
    fn err(e: security_framework::base::Error) -> String {
        match e.code() {
            -128 | -25293 => "Cancelled.".into(), // user cancelled, or authentication failed
            -34018 => "macOS refused the Keychain item: Touch ID unlock needs the signed release of the app.".into(),
            _ => format!("Touch ID: {e}"),
        }
    }

    pub fn available() -> bool {
        true // there is no cheap check from here; enroll() says plainly when this Mac cannot do it
    }
    pub fn enroll() -> Result<Key, String> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut key[..]);
        let _ = delete_generic_password_options(plain());
        let mut o = plain();
        o.set_access_control_options(AccessControlOptions::BIOMETRY_ANY);
        set_generic_password_options(&key[..], o).map_err(err)?;
        Ok(key)
    }
    pub fn fetch() -> Result<Key, String> {
        let bytes = Zeroizing::new(generic_password(plain()).map_err(err)?);
        if bytes.len() != 32 {
            return Err("The stored key is damaged. Use the master password and turn Touch ID on again.".into());
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bytes);
        Ok(key)
    }
    pub fn forget() {
        let _ = delete_generic_password_options(plain());
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod os {
    use super::*;
    pub fn available() -> bool { false }
    pub fn enroll() -> Result<Key, String> { Err("Biometric unlock is only available on Windows and macOS.".into()) }
    pub fn fetch() -> Result<Key, String> { enroll() }
    pub fn forget() {}
}

pub use os::{available, enroll, fetch, forget};
