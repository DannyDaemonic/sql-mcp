//! The KEK/DEK wrapping model protecting database credentials at rest.
//!
//! Each OAuth session gets a random DEK that encrypts its database
//! credentials once. The DEK is then wrapped (encrypted) under KEKs derived
//! from the tokens the client holds: the authorization code first, then the
//! access and refresh tokens. The store keeps only ciphertexts and token
//! *hashes*, so a store dump alone decrypts nothing (the KEKs derive from
//! token material only the client holds), and a stolen token alone decrypts
//! nothing (the ciphertexts live only in the store). Refresh rotation rewraps
//! the same DEK under new KEKs without ever re-encrypting the credentials.

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::Credentials;

/// Argon2's default allocator drops the work blocks without clearing them.
/// Supply our own workspace while keeping the PHC parser and constant-time
/// PasswordVerifier implementation from password-hash.
pub(crate) struct WipingArgon2;

impl argon2::PasswordHasher for WipingArgon2 {
    type Params = argon2::Params;

    fn hash_password_customized<'a>(
        &self,
        password: &[u8],
        algorithm: Option<argon2::password_hash::Ident<'a>>,
        version: Option<argon2::password_hash::Decimal>,
        params: Self::Params,
        salt: impl Into<argon2::password_hash::Salt<'a>>,
    ) -> argon2::password_hash::Result<argon2::password_hash::PasswordHash<'a>> {
        use argon2::password_hash::{Output, ParamsString, PasswordHash, Salt};
        use argon2::{Algorithm, Argon2, Block, Params, Version};
        let algorithm = algorithm
            .map(Algorithm::try_from)
            .transpose()?
            .unwrap_or_default();
        let version = version
            .map(Version::try_from)
            .transpose()?
            .unwrap_or_default();
        let salt = salt.into();
        let mut decoded = [0; Salt::MAX_LENGTH];
        let salt_bytes = salt.decode_b64(&mut decoded)?;
        let len = params.output_len().unwrap_or(Params::DEFAULT_OUTPUT_LEN);
        let engine = Argon2::new(algorithm, version, params);
        let hash = Output::init_with(len, |output| {
            let mut blocks = Zeroizing::new(vec![Block::default(); engine.params().block_count()]);
            Ok(engine.hash_password_into_with_memory(
                password,
                salt_bytes,
                output,
                blocks.as_mut_slice(),
            )?)
        })?;
        Ok(PasswordHash {
            algorithm: algorithm.ident(),
            version: Some(version.into()),
            params: ParamsString::try_from(engine.params())?,
            salt: Some(salt),
            hash: Some(hash),
        })
    }
}

const NONCE_LEN: usize = 12;
const DEK_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
const PKCE_VERIFIER_MIN_LEN: usize = 43;
const PKCE_VERIFIER_MAX_LEN: usize = 128;

/// What a derived KEK protects. Distinct HKDF info labels guarantee the code,
/// access, and refresh wraps never share a key even for one session.
#[derive(Clone, Copy)]
pub enum KekPurpose {
    Code,
    Access,
    Refresh,
    ApiKey,
}

impl KekPurpose {
    fn info(self) -> &'static [u8] {
        match self {
            KekPurpose::Code => b"sql-mcp oauth code wrap v1",
            KekPurpose::Access => b"sql-mcp oauth access wrap v1",
            KekPurpose::ApiKey => b"sql-mcp api key credentials v1",
            KekPurpose::Refresh => b"sql-mcp oauth refresh wrap v1",
        }
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    // A failing OS RNG is unrecoverable; minting a predictable token would be
    // strictly worse than dying.
    getrandom::fill(&mut bytes).expect("operating system RNG failed");
    bytes
}

/// 256 bits of OS entropy, base64url.
///
/// Bearer secrets built from it - authorization codes, access tokens, the secret
/// half of a refresh token - are stored only as their SHA-256 (`token_hash`).
/// The same generator also supplies internal identifiers that need to be
/// unguessable but are held in the clear: a session's `principal_id`, the store
/// instance, and a remembered browser's id.
pub fn new_token() -> String {
    URL_SAFE_NO_PAD.encode(Zeroizing::new(random_bytes::<32>()))
}

pub fn new_dek() -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(vec![0; DEK_LEN]);
    getrandom::fill(&mut key).expect("operating system RNG failed");
    key
}

/// A refresh token is `<family>.<secret>`: the family names the chain of
/// rotations descended from one sign-in and never changes, the secret is fresh
/// on every rotation. Storing just the family hash and current token hash is
/// then enough to tell three cases apart forever - a token that is current, one
/// that belonged to this chain and has been rotated away (a replay, however
/// many rotations ago), and one from nowhere - with no per-rotation history to
/// keep or prune.
pub fn new_refresh_token(family: &str) -> String {
    format!("{family}.{}", Zeroizing::new(new_token()).as_str())
}

/// The family half of a presented refresh token; `None` when it is not shaped
/// like one at all, which callers treat the same as an unknown token.
pub fn refresh_family(token: &str) -> Option<&str> {
    let (family, secret) = token.split_once('.')?;
    (!family.is_empty() && !secret.is_empty()).then_some(family)
}

pub fn new_refresh_family() -> String {
    URL_SAFE_NO_PAD.encode(Zeroizing::new(random_bytes::<16>()))
}

/// Client ids are identifiers, not secrets (public clients, no client
/// secret), but random ids keep them unguessable and collision-free.
pub fn new_client_id() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<16>())
}

pub fn new_salt() -> Vec<u8> {
    random_bytes::<SALT_LEN>().to_vec()
}

/// The stored lookup key for a token: tokens are 256-bit random values, so a
/// plain hash is one-way without any salting or stretching.
pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Derive the key-encryption key a token unlocks. The token string itself is
/// the input keying material; the per-record random salt makes each session's
/// KEKs independent even if a token ever repeated.
fn derive_kek(token: &str, salt: &[u8], purpose: KekPurpose) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), token.as_bytes());
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf.expand(purpose.info(), &mut *kek)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    kek
}

fn seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = random_bytes::<NONCE_LEN>();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .expect("ChaCha20-Poly1305 encryption is infallible for in-memory data");
    let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    blob
}

fn open(key: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_LEN {
        bail!("ciphertext is too short to contain a nonce");
    }
    let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place(Nonce::from_slice(nonce), b"", &mut *plaintext)
        .map_err(|_| anyhow!("decryption failed: wrong key or tampered ciphertext"))?;
    Ok(plaintext)
}

/// Wrap a DEK under the KEK a token derives. Stored in the oauth store; only
/// a client presenting the token can unwrap it.
pub fn wrap_dek(token: &str, salt: &[u8], purpose: KekPurpose, dek: &[u8]) -> Vec<u8> {
    seal(&derive_kek(token, salt, purpose), dek)
}

pub fn unwrap_dek(
    token: &str,
    salt: &[u8],
    purpose: KekPurpose,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let dek = open(&derive_kek(token, salt, purpose), blob).context("unwrapping session DEK")?;
    if dek.len() != DEK_LEN {
        bail!("unwrapped DEK has the wrong length");
    }
    Ok(dek)
}

/// Signs small payloads the browser holds for us, so they need no server-side
/// record. A signature stops changes, not reading: sign only what the holder
/// may see.
pub struct SigningKey(Zeroizing<[u8; 32]>);

impl SigningKey {
    /// A key that lasts as long as this process.
    pub fn ephemeral() -> Self {
        Self(Zeroizing::new(random_bytes()))
    }

    /// The key for remembered-browser cookies, which must outlive a restart.
    pub fn for_browsers(store_instance: &str) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, store_instance.as_bytes())
            .expand(b"sql-mcp oauth remembered browser v1", &mut *key)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        Self(key)
    }

    fn mac(&self, payload: &str) -> Hmac<Sha256> {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&*self.0).expect("HMAC accepts any key length");
        mac.update(payload.as_bytes());
        mac
    }

    /// Names a user without revealing who: short, stable for this key, and safe
    /// in a cookie name. Keyed, so it cannot be matched against a list of names.
    pub fn user_tag(&self, username: &str) -> String {
        // `:` is not base64url, so this can never be a signature over a payload.
        let tag = self.mac(&format!("user:{username}")).finalize();
        URL_SAFE_NO_PAD.encode(&tag.into_bytes()[..16])
    }

    /// `<payload>.<signature>`, both base64url.
    pub fn sign(&self, payload: &impl Serialize) -> Result<String> {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload)?);
        let signature = URL_SAFE_NO_PAD.encode(self.mac(&payload).finalize().into_bytes());
        Ok(format!("{payload}.{signature}"))
    }

    /// The payload, if this key signed it. Expiry is the caller's to check.
    pub fn verify<T: DeserializeOwned>(&self, token: &str) -> Option<T> {
        let (payload, signature) = token.split_once('.')?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        // Constant-time, and before anything parses the payload.
        self.mac(payload).verify_slice(&signature).ok()?;
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
    }
}

/// Encrypt database credentials under a session DEK. Done once per session;
/// refresh rotation rewraps the DEK, never this blob.
pub fn encrypt_credentials(dek: &[u8], credentials: &Credentials) -> Result<Vec<u8>> {
    let dek: &[u8; 32] = dek.try_into().context("DEK has the wrong length")?;
    #[derive(Serialize)]
    struct Login<'a> {
        user: &'a str,
        password: &'a str,
    }
    let login = Login {
        user: &credentials.user,
        password: credentials.password.expose_secret(),
    };
    // Even control bytes expand to at most six bytes in JSON. Avoid
    // reallocating a partially serialized password.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(
        32 + 6 * (login.user.len() + login.password.len()),
    ));
    serde_json::to_writer(&mut *plaintext, &login)?;
    Ok(seal(dek, &plaintext))
}

fn decrypt_credentials(dek: &[u8], blob: &[u8]) -> Result<Credentials> {
    let dek: &[u8; 32] = dek.try_into().context("DEK has the wrong length")?;
    let plaintext = open(dek, blob).context("decrypting session credentials")?;
    serde_json::from_slice(&plaintext).map_err(|_| anyhow!("invalid encrypted credentials"))
}

/// Only an authenticated request owns both pieces. Opening consumes the key.
pub(crate) struct SealedLogin {
    key: Zeroizing<Vec<u8>>,
    blob: std::sync::Arc<[u8]>,
    expected_user: Option<String>,
}

impl SealedLogin {
    pub fn oauth(key: Zeroizing<Vec<u8>>, blob: Vec<u8>, username: String) -> Self {
        Self {
            key,
            blob: blob.into(),
            expected_user: Some(username),
        }
    }

    pub fn open(self) -> Result<Credentials> {
        let credentials = decrypt_credentials(&self.key, &self.blob)?;
        anyhow::ensure!(
            self.expected_user
                .is_none_or(|name| name == credentials.user),
            "credential owner mismatch"
        );
        Ok(credentials)
    }
}

/// The lookup hash cannot derive this key. Only the presented API key can.
pub(crate) struct ApiLogin {
    salt: Vec<u8>,
    blob: std::sync::Arc<[u8]>,
}

impl ApiLogin {
    pub fn seal(token: &str, credentials: &Credentials) -> Result<Self> {
        let salt = new_salt();
        let key = derive_kek(token, &salt, KekPurpose::ApiKey);
        let blob = encrypt_credentials(&*key, credentials)?.into();
        Ok(Self { salt, blob })
    }

    pub fn for_request(&self, token: &str) -> SealedLogin {
        let key = derive_kek(token, &self.salt, KekPurpose::ApiKey);
        SealedLogin {
            key: Zeroizing::new(key.to_vec()),
            blob: self.blob.clone(),
            expected_user: None,
        }
    }
}

/// Bind a SQLite grant to the configured entry. A literal password and
/// an Argon2 hash with the same text must never authorize each other's grants.
fn fingerprint(prefix: &[u8], value: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(
        Sha256::new()
            .chain_update(prefix)
            .chain_update(value.as_bytes())
            .finalize()
            .into(),
    )
}

/// Only the encrypted grant needs a stable fingerprint. For a plaintext
/// config entry keep a process-local keyed verifier in memory instead.
pub enum SqliteVerifier {
    Password {
        key: SigningKey,
        tag: Zeroizing<[u8; 32]>,
    },
    PasswordHash(SecretString),
}

impl std::fmt::Debug for SqliteVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SqliteVerifier(<redacted>)")
    }
}

impl SqliteVerifier {
    pub fn from_password(password: &str) -> Self {
        let key = SigningKey::ephemeral();
        let mut mac = key.mac("sqlite password v1");
        mac.update(&*fingerprint(b"password:", password));
        Self::Password {
            key,
            tag: Zeroizing::new(mac.finalize().into_bytes().into()),
        }
    }

    /// Verify once at sign-in and return the fingerprint to seal in the grant.
    pub fn verify(&self, password: &str) -> Option<Zeroizing<[u8; 32]>> {
        use argon2::{PasswordVerifier, password_hash::PasswordHash};
        match self {
            Self::Password { .. } => {
                let candidate = fingerprint(b"password:", password);
                self.matches(&*candidate).then_some(candidate)
            }
            Self::PasswordHash(hash) => {
                let parsed = PasswordHash::new(hash.expose_secret()).ok()?;
                WipingArgon2
                    .verify_password(password.as_bytes(), &parsed)
                    .ok()?;
                Some(fingerprint(b"password_hash:", hash.expose_secret()))
            }
        }
    }

    /// Check a grant against the current configuration without another Argon2 run.
    fn matches(&self, stored: &[u8]) -> bool {
        match self {
            Self::Password { key, tag } => {
                let mut mac = key.mac("sqlite password v1");
                mac.update(stored);
                mac.verify_slice(&**tag).is_ok()
            }
            Self::PasswordHash(hash) => {
                bool::from(stored.ct_eq(&*fingerprint(b"password_hash:", hash.expose_secret())))
            }
        }
    }

    pub fn accepts_grant(&self, dek: &[u8], blob: &[u8]) -> Result<bool> {
        let dek = dek.try_into().context("DEK has the wrong length")?;
        let stored = open(dek, blob).context("decrypting the password fingerprint")?;
        Ok(self.matches(&stored))
    }
}

/// Seal a fingerprint of the password a login was made with, for a backend with
/// no credentials to replay. Sealed because the fingerprint is a fast hash,
/// which a stolen store would otherwise let someone guess against.
pub fn encrypt_fingerprint(dek: &[u8], fingerprint: &[u8; 32]) -> Result<Vec<u8>> {
    let dek: &[u8; 32] = dek.try_into().context("DEK has the wrong length")?;
    Ok(seal(dek, fingerprint))
}

pub fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    bool::from(computed.as_bytes().ct_eq(challenge.as_bytes()))
}

/// RFC 7636 section 4.1: `code_verifier` is 43-128 chars from the unreserved
/// URI set. This is syntax, not proof that the client used good randomness,
/// but it refuses trivially short verifiers.
pub fn valid_pkce_verifier(verifier: &str) -> bool {
    (PKCE_VERIFIER_MIN_LEN..=PKCE_VERIFIER_MAX_LEN).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// An S256 challenge must be the canonical unpadded encoding of 32 bytes.
pub fn valid_s256_challenge(challenge: &str) -> bool {
    matches!(
        URL_SAFE_NO_PAD.decode_slice(challenge, &mut [0; 32]),
        Ok(32)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wiping_workspace_preserves_imported_phc_settings() {
        use argon2::password_hash::SaltString;
        use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
        let salt = SaltString::encode_b64(b"salt-test").unwrap();
        let original = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x10,
            Params::new(64, 3, 2, Some(24)).unwrap(),
        );
        let hash = original.hash_password(b"correct", &salt).unwrap();
        assert!(WipingArgon2.verify_password(b"correct", &hash).is_ok());
        assert!(WipingArgon2.verify_password(b"wrong", &hash).is_err());
    }

    #[test]
    fn tokens_are_long_random_and_hash_stably() {
        let a = new_token();
        let b = new_token();
        assert_ne!(a, b);
        // 32 bytes -> 43 base64url chars, no padding.
        assert_eq!(a.len(), 43);
        assert!(!a.contains('='));
        assert_eq!(token_hash(&a), token_hash(&a));
        assert_ne!(token_hash(&a), token_hash(&b));
    }

    #[test]
    fn pkce_syntax_rules_match_rfc7636() {
        let verifier = "abcdefghijklmnopqrstuvwxyz0123456789-._~abc";
        assert_eq!(verifier.len(), 43);
        assert!(valid_pkce_verifier(verifier));
        assert!(valid_pkce_verifier(&"a".repeat(128)));
        assert!(!valid_pkce_verifier(&"a".repeat(42)));
        assert!(!valid_pkce_verifier(&"a".repeat(129)));
        assert!(!valid_pkce_verifier(
            "abc/defabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM"
        ));

        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge.len(), 43);
        assert!(valid_s256_challenge(&challenge));
        assert!(!valid_s256_challenge(&format!("{challenge}=")));
        assert!(!valid_s256_challenge(&challenge[..42]));
        // The unused bits in the last character must be zero for a
        // verifier to ever produce this exact base64url representation.
        assert!(!valid_s256_challenge(&format!("{}B", &challenge[..42])));
        assert!(!valid_s256_challenge(
            "abc/defabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM"
        ));
    }

    #[test]
    fn keks_differ_by_purpose_salt_and_token() {
        let token = new_token();
        let salt = new_salt();
        let code = derive_kek(&token, &salt, KekPurpose::Code);
        let access = derive_kek(&token, &salt, KekPurpose::Access);
        let refresh = derive_kek(&token, &salt, KekPurpose::Refresh);
        assert_ne!(code, access);
        assert_ne!(access, refresh);
        assert_ne!(derive_kek(&token, &salt, KekPurpose::ApiKey), access);
        assert_ne!(derive_kek(&token, &new_salt(), KekPurpose::Access), access);
        assert_ne!(derive_kek(&new_token(), &salt, KekPurpose::Access), access);
    }

    #[test]
    fn dek_wraps_round_trip_and_fail_closed() {
        let token = new_token();
        let salt = new_salt();
        let dek = new_dek();

        let wrapped = wrap_dek(&token, &salt, KekPurpose::Access, &dek);
        let unwrapped = unwrap_dek(&token, &salt, KekPurpose::Access, &wrapped).unwrap();
        assert_eq!(unwrapped, dek);

        // Wrong token, wrong salt, wrong purpose, tampered blob: all refused.
        assert!(unwrap_dek(&new_token(), &salt, KekPurpose::Access, &wrapped).is_err());
        assert!(unwrap_dek(&token, &new_salt(), KekPurpose::Access, &wrapped).is_err());
        assert!(unwrap_dek(&token, &salt, KekPurpose::Refresh, &wrapped).is_err());
        let mut tampered = wrapped.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(unwrap_dek(&token, &salt, KekPurpose::Access, &tampered).is_err());
        assert!(unwrap_dek(&token, &salt, KekPurpose::Access, &wrapped[..8]).is_err());
    }

    #[test]
    fn signed_payloads_refuse_changes_and_other_keys() {
        let key = SigningKey::for_browsers("instance");
        let token = key.sign(&("alice", 1)).unwrap();
        let read = |key: &SigningKey, token: &str| key.verify::<(String, i32)>(token);
        assert_eq!(read(&key, &token), Some(("alice".into(), 1)));
        // The same store yields the same key after a restart; others do not.
        assert!(read(&SigningKey::for_browsers("instance"), &token).is_some());
        assert!(read(&SigningKey::for_browsers("other"), &token).is_none());
        assert!(read(&SigningKey::ephemeral(), &token).is_none());

        let (payload, signature) = token.split_once('.').unwrap();
        let forged = URL_SAFE_NO_PAD.encode(br#"["admin",1]"#);
        for bad in [
            format!("{forged}.{signature}"),
            format!("{payload}."),
            format!("{payload}.{}", &signature[..20]),
            payload.to_string(),
            String::new(),
        ] {
            assert!(read(&key, &bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn user_tags_are_keyed_and_safe_in_a_cookie_name() {
        let key = SigningKey::for_browsers("instance");
        let tag = key.user_tag("al ice=;é");
        assert_eq!(tag, key.user_tag("al ice=;é"));
        assert_ne!(tag, key.user_tag("alice"));
        assert_ne!(tag, SigningKey::for_browsers("other").user_tag("al ice=;é"));
        assert!(
            tag.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        );
    }

    #[test]
    fn sqlite_grant_survives_restart_but_not_a_password_change() {
        let dek = new_dek();
        let verifier = SqliteVerifier::from_password("hunter22");
        assert!(verifier.verify("hunter2").is_none());
        let blob = encrypt_fingerprint(&dek, &verifier.verify("hunter22").unwrap()).unwrap();
        let restarted = SqliteVerifier::from_password("hunter22");
        assert!(restarted.accepts_grant(&dek, &blob).unwrap());
        assert!(
            !SqliteVerifier::from_password("changed")
                .accepts_grant(&dek, &blob)
                .unwrap()
        );
        assert!(restarted.accepts_grant(&new_dek(), &blob).is_err());
    }

    #[test]
    fn sqlite_grant_tracks_the_exact_argon2_entry() {
        use argon2::password_hash::{PasswordHasher, SaltString, rand_core::OsRng};
        let hash = || {
            WipingArgon2
                .hash_password(b"correct", &SaltString::generate(&mut OsRng))
                .unwrap()
                .to_string()
        };
        let entry = hash();
        let verifier = SqliteVerifier::PasswordHash(entry.clone().into());
        assert!(verifier.verify("wrong").is_none());
        let stored = verifier.verify("correct").unwrap();
        assert!(verifier.matches(&*stored));
        assert!(!SqliteVerifier::PasswordHash(hash().into()).matches(&*stored));
        assert!(!SqliteVerifier::from_password(&entry).matches(&*stored));
        assert!(
            SqliteVerifier::PasswordHash("$argon2id$garbage".into())
                .verify("anything")
                .is_none()
        );
    }

    #[test]
    fn credentials_round_trip_under_the_dek() {
        let dek = new_dek();
        let credentials = Credentials {
            user: "alice".into(),
            password: "s3cret \u{2603}\n\"".into(),
        };
        let blob = encrypt_credentials(&dek, &credentials).unwrap();
        // The ciphertext must not leak the plaintext.
        assert!(!blob.windows(6).any(|w| w == b"s3cret"));
        let wrong_owner = SealedLogin::oauth(dek.clone(), blob.clone(), "bob".into());
        assert!(wrong_owner.open().is_err());
        assert!(decrypt_credentials(&new_dek(), &blob).is_err());
        let decrypted = SealedLogin::oauth(dek, blob, "alice".into())
            .open()
            .unwrap();
        assert_eq!(decrypted.user, credentials.user);
        assert_eq!(
            decrypted.password.expose_secret(),
            credentials.password.expose_secret()
        );
    }

    #[test]
    fn rotation_rewraps_the_same_dek() {
        // The refresh flow: unwrap with the old refresh token, rewrap with new
        // tokens and a new salt; the credentials blob decrypts unchanged.
        let dek = new_dek();
        let credentials = Credentials {
            user: "alice".into(),
            password: "pw".into(),
        };
        let blob = encrypt_credentials(&dek, &credentials).unwrap();

        let old_refresh = new_token();
        let old_salt = new_salt();
        let old_wrap = wrap_dek(&old_refresh, &old_salt, KekPurpose::Refresh, &dek);

        let unwrapped =
            unwrap_dek(&old_refresh, &old_salt, KekPurpose::Refresh, &old_wrap).unwrap();
        let new_refresh = new_token();
        let new_salt_value = new_salt();
        let new_wrap = wrap_dek(
            &new_refresh,
            &new_salt_value,
            KekPurpose::Refresh,
            &unwrapped,
        );

        let final_dek = unwrap_dek(
            &new_refresh,
            &new_salt_value,
            KekPurpose::Refresh,
            &new_wrap,
        )
        .unwrap();
        assert_eq!(
            decrypt_credentials(&final_dek, &blob).unwrap().user,
            "alice"
        );
    }

    #[test]
    fn pkce_s256_matches_the_rfc_7636_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(pkce_matches(verifier, challenge));
        assert!(!pkce_matches(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"
        ));
        assert!(!pkce_matches("wrong-verifier", challenge));
    }
}
