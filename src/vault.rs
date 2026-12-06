use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError},
    io::{self, BufReader, ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const MAGIC: &[u8; 4] = b"PMGR";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = MAGIC.len() + 1 + SALT_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;

#[derive(Clone, Deserialize, Serialize, ZeroizeOnDrop)]
pub struct PasswordEntry {
    pub service: String,
    pub email: String,
    pub username: String,
    pub password: String,
}

impl PasswordEntry {
    pub fn is_legacy_header(&self) -> bool {
        self.service == "Service"
            && self.email == "Email"
            && self.username == "Username"
            && self.password == "Password"
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct VaultData {
    pub entries: Vec<PasswordEntry>,
    pub legacy_imported: bool,
}

pub struct VaultDirectory {
    path: PathBuf,
    _lock: File,
}

impl VaultDirectory {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_dir() {
            return Err(io::Error::other(
                "The vault directory must be a real directory.",
            ));
        }
        if metadata.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(&path, Permissions::from_mode(0o700))?;
        }

        let lock_path = path.join("vault.lock");
        regular_file_exists(&lock_path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)?;
        match lock.try_lock() {
            Ok(()) => Ok(Self { path, _lock: lock }),
            Err(TryLockError::WouldBlock) => Err(io::Error::new(
                ErrorKind::WouldBlock,
                "The vault is already open.",
            )),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    pub fn read_encrypted(&self) -> io::Result<Option<EncryptedVault>> {
        let path = self.path.join("vault.enc");
        if !regular_file_exists(&path)? {
            return Ok(None);
        }
        EncryptedVault::parse(fs::read(path)?).map(Some)
    }

    pub fn read_legacy(&self) -> io::Result<Option<Vec<PasswordEntry>>> {
        let path = self.path.join("passwords.json");
        if !regular_file_exists(&path)? {
            return Ok(None);
        }
        let file = File::open(path)?;
        serde_json::from_reader(BufReader::new(file))
            .map(Some)
            .map_err(|error| {
                if let Some(kind) = error.io_error_kind() {
                    return io::Error::new(kind, "Could not read passwords.json.");
                }
                invalid_data("passwords.json does not contain a valid legacy vault.")
            })
    }

    pub fn legacy_exists(&self) -> io::Result<bool> {
        regular_file_exists(&self.path.join("passwords.json"))
    }

    fn write_encrypted(
        &self,
        header: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        create: bool,
    ) -> io::Result<SaveStatus> {
        let destination = self.path.join("vault.enc");
        let parent = File::open(&self.path)?;
        let mut temporary = NamedTempFile::new_in(&self.path)?;
        temporary
            .as_file()
            .set_permissions(Permissions::from_mode(0o600))?;
        temporary.write_all(header)?;
        temporary.write_all(ciphertext)?;
        temporary.write_all(tag)?;
        temporary.as_file().sync_all()?;

        if create {
            temporary.persist_noclobber(destination)?;
        } else {
            temporary.persist(destination)?;
        }
        // The replacement is visible even if syncing the directory fails.
        Ok(match parent.sync_all() {
            Ok(()) => SaveStatus::Synced,
            Err(error) => SaveStatus::DirectorySyncFailed(error),
        })
    }
}

fn regular_file_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(io::Error::other(format!(
            "{} must be a regular file.",
            path.display()
        ))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub enum SaveStatus {
    Synced,
    DirectorySyncFailed(io::Error),
}

pub struct EncryptedVault(Vec<u8>);

impl EncryptedVault {
    fn parse(bytes: Vec<u8>) -> io::Result<Self> {
        if !bytes.starts_with(MAGIC) || bytes.len() < HEADER_LEN + TAG_LEN {
            return Err(invalid_data("The encrypted vault is damaged or invalid."));
        }
        if bytes[MAGIC.len()] != VERSION {
            return Err(invalid_data("This vault format version is unsupported."));
        }
        Ok(Self(bytes))
    }

    pub fn unlock(&self, passphrase: &str) -> io::Result<Vault> {
        let (header, ciphertext) = self.0.split_at(HEADER_LEN);
        let (salt, nonce) = header[MAGIC.len() + 1..].split_at(SALT_LEN);
        let salt = <[u8; SALT_LEN]>::try_from(salt).expect("validated salt length");
        let key = derive_key(passphrase, &salt)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        cipher
            .decrypt_in_place(XNonce::from_slice(nonce), header, &mut *plaintext)
            .map_err(|_| invalid_data("Incorrect passphrase or damaged encrypted vault."))?;
        let data = serde_json::from_slice(&plaintext)
            .map_err(|_| invalid_data("The encrypted vault contains invalid data."))?;
        Ok(Vault { salt, key, data })
    }
}

pub struct Vault {
    salt: [u8; SALT_LEN],
    key: Zeroizing<[u8; 32]>,
    data: VaultData,
}

impl Vault {
    pub fn create(directory: &VaultDirectory, passphrase: &str) -> io::Result<(Self, SaveStatus)> {
        let mut salt = [0; SALT_LEN];
        random_bytes(&mut salt)?;
        let vault = Self {
            salt,
            key: derive_key(passphrase, &salt)?,
            data: VaultData::default(),
        };
        let status = vault.write(directory, &vault.data, true)?;
        Ok((vault, status))
    }

    pub fn data(&self) -> &VaultData {
        &self.data
    }

    pub fn commit(
        &mut self,
        directory: &VaultDirectory,
        data: VaultData,
    ) -> io::Result<SaveStatus> {
        let status = self.write(directory, &data, false)?;
        self.data = data;
        Ok(status)
    }

    fn write(
        &self,
        directory: &VaultDirectory,
        data: &VaultData,
        create: bool,
    ) -> io::Result<SaveStatus> {
        let mut nonce = [0; NONCE_LEN];
        random_bytes(&mut nonce)?;
        let mut header = [0; HEADER_LEN];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        header[MAGIC.len()] = VERSION;
        header[MAGIC.len() + 1..HEADER_LEN - NONCE_LEN].copy_from_slice(&self.salt);
        header[HEADER_LEN - NONCE_LEN..].copy_from_slice(&nonce);

        let mut plaintext = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *plaintext, data).map_err(io::Error::other)?;
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &header, &mut plaintext)
            .map_err(|_| io::Error::other("Could not encrypt the vault."))?;
        directory.write_encrypted(&header, &plaintext, &tag, create)
    }
}

fn derive_key(passphrase: &str, salt: &[u8; SALT_LEN]) -> io::Result<Zeroizing<[u8; 32]>> {
    // RFC 9106's 64 MiB Argon2id profile. The parameters are fixed for format v1.
    let params =
        Params::new(64 * 1024, 3, 4, Some(32)).expect("the Argon2id profile has valid parameters");
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(passphrase.as_bytes(), salt, &mut *key, &mut *memory)
        .map_err(|_| io::Error::other("Could not derive the vault key."))?;
    Ok(key)
}

fn random_bytes(buffer: &mut [u8]) -> io::Result<()> {
    OsRng
        .try_fill_bytes(buffer)
        .map_err(|_| io::Error::other("Could not obtain randomness from the operating system."))
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &str = "synthetic vault passphrase";
    const PASSWORD: &str = "  dummy-πίστη\npassword  ";

    fn sample_entry() -> PasswordEntry {
        PasswordEntry {
            service: "Δοκιμή".into(),
            email: "example@example.test".into(),
            username: "ユーザー".into(),
            password: PASSWORD.into(),
        }
    }

    #[test]
    fn creates_private_vault_and_reopens_authenticated_entries() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let path = home.path().join(".password_manager");
        let directory = VaultDirectory::open(path.clone())?;
        let file = path.join("vault.enc");
        assert!(directory.read_encrypted()?.is_none());
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o700);

        let (mut vault, _) = Vault::create(&directory, PASSPHRASE)?;
        let before = fs::read(&file)?;
        vault.commit(
            &directory,
            VaultData {
                entries: vec![sample_entry()],
                legacy_imported: true,
            },
        )?;
        let after = fs::read(&file)?;
        assert_ne!(
            &before[HEADER_LEN - NONCE_LEN..HEADER_LEN],
            &after[HEADER_LEN - NONCE_LEN..HEADER_LEN]
        );
        assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
        for secret in [PASSWORD, PASSPHRASE, "example@example.test"] {
            assert!(!after
                .windows(secret.len())
                .any(|bytes| bytes == secret.as_bytes()));
        }

        let encrypted = directory.read_encrypted()?.expect("encrypted vault");
        assert!(encrypted.unlock("incorrect passphrase").is_err());
        let reopened = encrypted.unlock(PASSPHRASE)?;
        assert!(reopened.data().legacy_imported);
        let entry = &reopened.data().entries[0];
        assert_eq!(entry.service, "Δοκιμή");
        assert_eq!(entry.username, "ユーザー");
        assert_eq!(entry.password, PASSWORD);

        let mut damaged = after;
        *damaged.last_mut().expect("authentication tag") ^= 1;
        fs::write(&file, &damaged)?;
        assert!(directory
            .read_encrypted()?
            .expect("encrypted vault")
            .unlock(PASSPHRASE)
            .is_err());
        assert_eq!(fs::read(&file)?, damaged);
        Ok(())
    }

    #[test]
    fn failed_save_leaves_committed_data_unchanged() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let path = home.path().join(".password_manager");
        let directory = VaultDirectory::open(path.clone())?;
        let (mut vault, _) = Vault::create(&directory, PASSPHRASE)?;
        let file = path.join("vault.enc");
        let committed = fs::read(&file)?;
        let moved = home.path().join("moved");
        fs::rename(&path, &moved)?;
        let candidate = VaultData {
            entries: vec![sample_entry()],
            legacy_imported: false,
        };
        assert!(vault.commit(&directory, candidate).is_err());
        assert!(vault.data().entries.is_empty());
        fs::rename(moved, path)?;
        assert_eq!(fs::read(file)?, committed);
        Ok(())
    }

    #[test]
    fn distinguishes_invalid_files_and_never_rewrites_them_on_read() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let path = home.path().join(".password_manager");
        let directory = VaultDirectory::open(path.clone())?;
        assert!(directory.read_encrypted()?.is_none());
        assert!(directory.read_legacy()?.is_none());

        let encrypted = path.join("vault.enc");
        let legacy = path.join("passwords.json");
        let malformed = b"synthetic malformed vault";
        fs::write(&encrypted, malformed)?;
        fs::write(&legacy, malformed)?;

        assert!(
            matches!(directory.read_encrypted(), Err(error) if error.kind() == ErrorKind::InvalidData)
        );
        assert!(
            matches!(directory.read_legacy(), Err(error) if error.kind() == ErrorKind::InvalidData)
        );
        assert_eq!(fs::read(encrypted)?, malformed);
        assert_eq!(fs::read(legacy)?, malformed);
        Ok(())
    }
}
