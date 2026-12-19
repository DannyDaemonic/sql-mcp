//! The OAuth 2.1 authorization server + resource server glue, hand-rolled on
//! hyper (no router dependency): RFC 8414 / 9728 metadata, RFC 7591 open
//! dynamic client registration (public clients, PKCE S256 mandatory), the
//! sign-in form flow, and the token endpoint (authorization_code + refresh).
//!
//! Absolute URLs are built only from the configured issuer, never from the
//! Host header, so a spoofed Host can never poison metadata or redirects.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use anyhow::{Context, Result};
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::config::{Credentials, MAX_USERNAME_BYTES, OAuthConfig, OAuthUsers, SqliteOAuthUser};
use crate::driver::{ConnectionPool, DriverFactory, OAuthLoginError};
use crate::oauth::crypto::{self, KekPurpose, SigningKey, SqliteVerifier};
use crate::oauth::form::{
    self, Allowance, BROWSER_TTL_SECS, PendingAuthorize, RateLimiter, ReadOnlyControl,
    RememberedBrowser, SignInForm,
};
use crate::oauth::store::{
    CODE_TTL_SECS, ClientRegistryFull, CodeRecord, GrantInactive, NewSession, RotateOutcome,
    Rotation, Store, now_secs,
};
use crate::oauth::url::{
    authority_host, is_header_value_safe, is_loopback_host, root_origin, valid_authority_port,
};

pub type HttpResponse = Response<BoxBody<Bytes, Infallible>>;

const AS_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
const RS_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";

/// Bodies we parse ourselves (registration JSON, form posts) are small; cap
/// them so the OAuth surface cannot be used to buffer arbitrary data.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// The same idea for the one GET that takes a query. Hyper will accept a request
/// head far larger than any real authorize URL, and the sign-in form has to carry
/// part of it back to us inside `MAX_BODY_BYTES`.
const MAX_AUTHORIZE_QUERY_BYTES: usize = 4 * 1024;
/// `state` is a client nonce it wants handed back; RFC 6749 sets no ceiling, but
/// real clients use tens of bytes.
const MAX_STATE_BYTES: usize = 512;
/// Followed by a tag for the user, so one browser can remember several accounts
/// without its cookies naming any of them.
const BROWSER_COOKIE_PREFIX: &str = "sql_mcp_browser_";
/// Small padding for failed sign-ins so unknown-user paths do not return
/// immediately while known users do database or Argon2 work.
const SIGN_IN_FAILURE_FLOOR: Duration = Duration::from_millis(250);

const NETWORK_SIGN_IN_TIMEOUT: Duration = Duration::from_secs(3);

/// Shown for every authentication failure on the sign-in form - whitelist
/// miss, wrong password, unreachable database - so the form is not an oracle
/// for which usernames exist here. Details go to stderr for the operator.
const GENERIC_SIGN_IN_ERROR: &str =
    "Your sign-in failed. Check your username and password or try again later.";

/// Everything the OAuth endpoints need at runtime.
pub struct OAuthRuntime {
    config: OAuthConfig,
    store: Arc<Store>,
    factory: Arc<DriverFactory>,
    /// The [database] read-only floor; the sign-in checkbox can only tighten.
    floor: bool,
    /// sqlite `:memory:`: per-session read-only is unsupported, hide the box.
    memory_db: bool,
    /// Signs sign-in forms. Never stored: a restart expires the open ones.
    form_key: SigningKey,
    /// Signs remembered-browser cookies.
    browser_key: SigningKey,
    /// `browser_key` tags of the configured users.
    user_tags: HashSet<String>,
    limiter: StdMutex<RateLimiter>,
    password_hashing: Arc<Semaphore>,
    pool: Arc<ConnectionPool>,
}

/// The continuing authority for a SQL connection. Only the grant identity
/// survives refresh, so queued SQL must not depend on the old token hash.
pub(crate) struct SessionGrant {
    pub(crate) principal_id: String,
    pub(crate) read_only: bool,
    pub(crate) store: Arc<Store>,
}

impl SessionGrant {
    pub(crate) fn check(&self) -> Result<()> {
        let active = self
            .store
            .grant_is_live(&self.principal_id, self.read_only)
            .context("could not check OAuth access; this statement was not executed")?;
        anyhow::ensure!(
            active,
            "OAuth grant retired; this statement was not executed"
        );
        Ok(())
    }
}

/// What a valid access token resolves to; http.rs turns this into the
/// request identity.
pub struct OAuthPrincipal {
    /// Opaque and never reused, unlike the session's rowid: see the store schema.
    pub principal_id: String,
    pub login: Option<crypto::SealedLogin>,
    pub read_only: bool,
}

enum SignIn {
    Allowed {
        dek: Zeroizing<Vec<u8>>,
        cred_ciphertext: Vec<u8>,
    },
    /// The credentials were checked and rejected; counts toward the
    /// failure allowance the attempt drew on.
    Refused(String),
    /// Refused without judging the password (server busy or misconfigured),
    /// or after confirming it (a policy refusal whose message already says
    /// so). Not charged to the username: the user did nothing wrong, and an
    /// attacker learns nothing they did not already know.
    ///
    /// Only use this where the outcome cannot depend on whether the username
    /// is whitelisted or the password is right. Otherwise the lockout would
    /// become the oracle the uniform error and timing work to avoid.
    Declined(String),
}

/// Which request paths this module owns; everything else is the MCP endpoint.
pub fn handles(path: &str) -> bool {
    matches!(
        path,
        AS_METADATA_PATH | RS_METADATA_PATH | "/register" | "/authorize" | "/token"
    )
}

impl OAuthRuntime {
    pub fn new(
        config: OAuthConfig,
        factory: Arc<DriverFactory>,
        pool: Arc<ConnectionPool>,
        floor: bool,
    ) -> Result<Self> {
        let memory_db = factory.requires_lifetime_keeper();
        let target = factory.oauth_target()?;
        let binding = serde_json::to_string(&(&config.issuer, target))?;
        let store = Arc::new(Store::open(
            &config.store,
            crate::oauth::store::StoreLimits {
                clients: config.limits.clients,
                sign_ins: config.max_sign_ins,
                sign_ins_per_user: config.max_sign_ins_per_user,
            },
            &binding,
            factory.sqlite_config(),
            config
                .session_lifetime
                .map(|duration| duration.as_secs() as i64),
        )?);
        // Built before `config` moves into the struct.
        let limiter = RateLimiter::new(form::RateLimits {
            sign_in_failures: config.limits.sign_in_failures,
            sign_in_per_peer: config.limits.sign_in_per_peer,
            sign_in_global: config.limits.sign_in_global,
            register_per_peer: config.limits.register_per_peer,
            register_global: config.limits.register_global,
            authorize_per_peer: config.limits.authorize_per_peer,
            authorize_global: config.limits.authorize_global,
            token_per_peer: config.limits.token_per_peer,
            token_global: config.limits.token_global,
        });
        let password_hashing = Arc::new(Semaphore::new(config.limits.password_hashes));
        let browser_key = SigningKey::for_browsers(store.instance());
        let user_tags = match &config.users {
            OAuthUsers::Network(users) => users
                .iter()
                .map(|name| browser_key.user_tag(name))
                .collect(),
            OAuthUsers::Sqlite(users) => {
                if users
                    .iter()
                    .any(|user| matches!(*user.verifier, SqliteVerifier::Password { .. }))
                {
                    eprintln!(
                        "[sql-mcp] WARNING: The config contains plaintext SQLite OAuth passwords. \
                         Run `sql-mcp hash-password` and replace password with password_hash for each affected user."
                    );
                }
                users
                    .iter()
                    .map(|user| browser_key.user_tag(&user.name))
                    .collect()
            }
        };
        Ok(Self {
            config,
            store,
            factory,
            floor,
            memory_db,
            form_key: SigningKey::ephemeral(),
            browser_key,
            user_tags,
            limiter: StdMutex::new(limiter),
            password_hashing,
            pool,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.config.issuer
    }

    /// Every account this browser is remembered for. A cookie that is expired,
    /// made up, or for a removed user is the same as no cookie at all: an
    /// allowance of its own would mean unlimited guesses.
    fn remembered_browsers(&self, headers: &http::HeaderMap) -> Vec<RememberedBrowser> {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|cookie| cookie.trim().split_once('='))
            .filter(|(name, _)| name.starts_with(BROWSER_COOKIE_PREFIX))
            // The signed payload says whose it is; the name is not signed.
            .filter_map(|(_, value)| self.browser_key.verify::<RememberedBrowser>(value))
            .filter(|browser| {
                now_secs() < browser.expires_at && self.user_tags.contains(&browser.user)
            })
            .collect()
    }

    fn browser_cookie(&self, browser: &RememberedBrowser) -> Result<http::HeaderValue> {
        // Loopback development is the only plain-http issuer.
        let secure = if self.config.issuer.starts_with("https://") {
            "; Secure"
        } else {
            ""
        };
        // Lax, not Strict: the MCP client's link to the form is cross-site, and
        // opening the form is rate-limited too.
        http::HeaderValue::from_str(&format!(
            "{BROWSER_COOKIE_PREFIX}{}={}; Path=/authorize; Max-Age={BROWSER_TTL_SECS}; HttpOnly; \
             SameSite=Lax{secure}",
            browser.user,
            self.browser_key.sign(browser)?
        ))
        .context("building the remembered-browser cookie")
    }

    pub(crate) fn session_grant(&self, principal_id: String, read_only: bool) -> Arc<SessionGrant> {
        Arc::new(SessionGrant {
            principal_id,
            read_only,
            store: Arc::clone(&self.store),
        })
    }

    pub fn grants_changed(&self) -> &tokio::sync::Notify {
        self.store.grants_changed()
    }

    pub async fn live_grants(&self, ids: Vec<String>) -> Result<HashMap<String, bool>> {
        self.with_store(move |store| store.live_grants(&ids)).await
    }

    /// Check a sign-in secret off the async runtime (argon2 is deliberately
    /// slow) under the configured password_hashes limit.
    ///
    /// The permit is owned by the blocking task, not by this future. Blocking
    /// work cannot be cancelled once it starts, so a permit held out here would
    /// be released the moment a client disconnected while its hash was still
    /// running - and a stream of abandoned requests would then run as many
    /// concurrent hashes as it liked.
    async fn verify_secret(
        &self,
        users: &[SqliteOAuthUser],
        user: Option<&SqliteOAuthUser>,
        password: SecretString,
    ) -> Result<Option<Zeroizing<[u8; 32]>>> {
        // Queue one job for every account, including an unknown one. Do
        // exactly one hash verification if this deployment uses hashes,
        // using the configured work factors even for a plaintext account.
        let verifier = user.map(|user| Arc::clone(&user.verifier));
        let dummy = if matches!(verifier.as_deref(), Some(SqliteVerifier::PasswordHash(_))) {
            None
        } else {
            users
                .iter()
                .find(|user| matches!(*user.verifier, SqliteVerifier::PasswordHash(_)))
                .map(|user| Arc::clone(&user.verifier))
        };
        let permit = Arc::clone(&self.password_hashing)
            .acquire_owned()
            .await
            .context("password hashing semaphore closed")?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if let Some(dummy) = dummy {
                let _ = dummy.verify(password.expose_secret());
            }
            verifier?.verify(password.expose_secret())
        })
        .await
        .context("password verification task failed")
    }

    /// The store is synchronous rusqlite; run its calls off the async
    /// runtime, like the sqlite driver does for queries.
    async fn with_store<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || operation(&store))
            .await
            .context("oauth store task failed")?
    }
}

pub async fn handle(
    runtime: &Arc<OAuthRuntime>,
    request: Request<Incoming>,
    peer: String,
) -> HttpResponse {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let result = match (method.as_str(), path.as_str()) {
        ("GET", AS_METADATA_PATH) => Ok(authorization_server_metadata(runtime)),
        ("GET", RS_METADATA_PATH) => Ok(protected_resource_metadata(runtime)),
        ("POST", "/register") => register(runtime, request, &peer).await,
        ("GET", "/authorize") => authorize_form(runtime, &request, &peer).await,
        ("POST", "/authorize") => sign_in(runtime, request, &peer).await,
        ("POST", "/token") => token(runtime, request, &peer).await,
        (_, AS_METADATA_PATH | RS_METADATA_PATH) => Ok(method_not_allowed("GET")),
        (_, "/authorize") => Ok(method_not_allowed("GET, POST")),
        (_, "/register" | "/token") => Ok(method_not_allowed("POST")),
        _ => unreachable!("routed here by handles()"),
    };
    result.unwrap_or_else(|error| {
        eprintln!("[sql-mcp] oauth internal error on {method} {path}: {error:#}");
        plain(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error; details are on the server log",
        )
    })
}

fn authorization_server_metadata(runtime: &OAuthRuntime) -> HttpResponse {
    let issuer = runtime.issuer();
    json(
        StatusCode::OK,
        &serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "registration_endpoint": format!("{issuer}/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            // RFC 8707 / RFC 8414: tells a client its `resource` will be honored.
            "resource_indicators_supported": true,
            "token_endpoint_auth_methods_supported": ["none"],
        }),
    )
}

fn protected_resource_metadata(runtime: &OAuthRuntime) -> HttpResponse {
    let issuer = runtime.issuer();
    json(
        StatusCode::OK,
        &serde_json::json!({
            "resource": issuer,
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
        }),
    )
}

/// RFC 7591 open registration, public clients only: no secret is issued, so
/// a registration grants nothing by itself - PKCE plus the sign-in form (and
/// its whitelist) remain the actual gates.
async fn register(
    runtime: &Arc<OAuthRuntime>,
    request: Request<Incoming>,
    peer: &str,
) -> Result<HttpResponse> {
    if !runtime
        .limiter
        .lock()
        .unwrap()
        .allow_registration_attempt(peer)
    {
        return Ok(plain(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests; retry in a minute",
        ));
    }
    let body = match read_body(request).await {
        Ok(body) => body,
        Err(response) => return Ok(response),
    };
    let metadata: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => return Ok(registration_error(&format!("body is not JSON: {error}"))),
    };

    let Some(redirect_uris) = metadata["redirect_uris"].as_array() else {
        return Ok(registration_error("redirect_uris is required"));
    };
    let mut validated: Vec<String> = Vec::new();
    for uri in redirect_uris {
        let Some(uri) = uri.as_str() else {
            return Ok(registration_error("redirect_uris entries must be strings"));
        };
        if let Err(reason) = validate_redirect_uri(uri, RedirectUse::Registration) {
            return Ok(registration_error(&format!(
                "redirect_uri {uri:?}: {reason}"
            )));
        }
        validated.push(uri.to_string());
    }
    if validated.is_empty() {
        return Ok(registration_error("redirect_uris must not be empty"));
    }

    if let Some(auth_method) = metadata.get("token_endpoint_auth_method")
        && auth_method.as_str() != Some("none")
    {
        return Ok(registration_error(
            "only public clients are supported: token_endpoint_auth_method must be \"none\"",
        ));
    }
    const GRANTS: &[&str] = &["authorization_code", "refresh_token"];
    const RESPONSES: &[&str] = &["code"];
    for (field, supported) in [("grant_types", GRANTS), ("response_types", RESPONSES)] {
        if let Some(value) = metadata.get(field) {
            let Some(entries) = value.as_array() else {
                return Ok(registration_error(&format!("{field} must be an array")));
            };
            if entries
                .iter()
                .any(|entry| !entry.as_str().is_some_and(|name| supported.contains(&name)))
            {
                return Ok(registration_error(&format!(
                    "{field} can only include {}",
                    supported.join(", ")
                )));
            }
        }
    }

    let client_id = crypto::new_client_id();
    let client_name = match metadata.get("client_name") {
        None => None,
        Some(serde_json::Value::String(name)) => Some(name.clone()),
        Some(_) => return Ok(registration_error("client_name must be a string")),
    };
    {
        let client_id = client_id.clone();
        let client_name = client_name.clone();
        let uris = validated.clone();
        if let Err(error) = runtime
            .with_store(move |store| {
                store.register_client(&client_id, client_name.as_deref(), &uris)
            })
            .await
        {
            return register_store_error(error);
        }
    }

    let mut response = serde_json::json!({
        "client_id": client_id,
        "redirect_uris": validated,
        "token_endpoint_auth_method": "none",
        "grant_types": GRANTS,
        "response_types": RESPONSES,
    });
    if let Some(name) = client_name {
        response["client_name"] = name.into();
    }
    Ok(json(StatusCode::CREATED, &response))
}

enum RedirectUse {
    Registration,
    Authorization,
}

/// Redirect targets a public client may register: https anywhere, plain http
/// only back to this machine (RFC 8252 loopback), or a private-use scheme
/// (reverse-DNS, e.g. `com.example.app:/callback`) for native apps.
fn validate_redirect_uri(uri: &str, usage: RedirectUse) -> std::result::Result<(), &'static str> {
    if !is_header_value_safe(uri) {
        return Err("redirect URIs must contain only visible ASCII and no spaces");
    }
    // RFC 6749 section 3.1.2: the redirection endpoint URI must not include a
    // fragment. Ours would also break delivery: sign_in appends `?code=...`
    // to the raw URI, and anything after `#` never reaches the server.
    if uri.contains('#') {
        return Err("redirect URIs must not contain a fragment");
    }
    if uri.starts_with("https://") || uri.starts_with("http://") {
        let parsed: http::Uri = uri.parse().map_err(|_| "not a valid URI")?;
        let scheme = parsed.scheme_str();
        let authority = parsed.authority().map(|authority| authority.as_str());
        let Some(authority) = authority else {
            return Err("missing host");
        };
        let host = authority_host(authority);
        if host.is_empty() {
            return Err("missing host");
        }
        if !valid_authority_port(authority) {
            return Err("port must be a valid 1-65535 decimal TCP port");
        }
        let browser_url = url::Url::parse(uri).map_err(|_| "not a valid browser URL")?;
        // A native app can register a placeholder before binding a free
        // loopback port. The authorization response needs the real port.
        if browser_url.port() == Some(0)
            && (scheme == Some("https") || matches!(usage, RedirectUse::Authorization))
        {
            return Err("redirect port must be nonzero");
        }
        if scheme == Some("https") {
            return Ok(());
        }
        if !is_loopback_host(host) {
            return Err("plain http is allowed only for loopback redirect URIs");
        }
        return Ok(());
    }
    match uri.split_once(':') {
        Some((scheme, rest)) if valid_private_scheme(scheme) && !rest.is_empty() => Ok(()),
        _ => Err("must be https, loopback http, or a private-use (reverse-DNS) scheme"),
    }
}

fn valid_private_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && scheme.contains('.')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

/// Pin the registration only after admitting the form. A request that
/// exceeds a pending quota must not reserve a client slot. Include the
/// verification deadline and one second for whole-second store timestamps.
async fn protect_form(runtime: &OAuthRuntime, client_id: String) -> Result<bool> {
    let ttl = runtime
        .config
        .limits
        .pending_ttl
        .as_secs()
        .saturating_add(NETWORK_SIGN_IN_TIMEOUT.as_secs() + 1);
    runtime
        .with_store(move |store| store.hold_client(&client_id, ttl))
        .await
}

async fn authorize_form(
    runtime: &Arc<OAuthRuntime>,
    request: &Request<Incoming>,
    peer: &str,
) -> Result<HttpResponse> {
    let peer = runtime
        .remembered_browsers(request.headers())
        .first()
        .map_or_else(|| peer.to_string(), |browser| browser.peer());
    if !runtime
        .limiter
        .lock()
        .unwrap()
        .allow_authorize_attempt(&peer)
    {
        return Ok(plain(
            StatusCode::TOO_MANY_REQUESTS,
            "too many authorization requests; retry in a minute",
        ));
    }
    // Cap the query before parsing it: `state` and `redirect_uri` are echoed
    // into the form, which has to fit in a sign-in body on the way back.
    let query = request.uri().query().unwrap_or("");
    if query.len() > MAX_AUTHORIZE_QUERY_BYTES {
        return Ok(plain(
            StatusCode::URI_TOO_LONG,
            "authorization request is too long",
        ));
    }
    let params = RequestParameters::parse(
        &mut query.as_bytes().to_vec(),
        &[
            "client_id",
            "redirect_uri",
            "state",
            "response_type",
            "scope",
            "code_challenge",
            "code_challenge_method",
        ],
    );

    // client_id and redirect_uri must validate before anything else; on
    // failure answer with a page, never a redirect to an unvetted target.
    let Some(client_id) = params.get("client_id") else {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            "a single client_id is required",
        ));
    };
    let Some(redirect_uri) = params.get("redirect_uri") else {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            "a single redirect_uri is required",
        ));
    };
    let client = {
        let client_id = client_id.clone();
        runtime
            .with_store(move |store| store.client(&client_id))
            .await?
    };
    let Some(client) = client else {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            "unknown client_id; register the client first (POST /register)",
        ));
    };
    if !client
        .redirect_uris
        .iter()
        .any(|registered| redirect_matches(registered, redirect_uri))
    {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            "redirect_uri does not match any registered redirect URI for this client",
        ));
    }
    if let Err(reason) = validate_redirect_uri(redirect_uri, RedirectUse::Authorization) {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            &format!("redirect_uri is not usable: {reason}"),
        ));
    }

    // The redirect target is vetted; protocol errors go back to the client.
    let state = params.get("state").cloned();
    // Refused with a page rather than a redirect: an over-long state cannot be
    // echoed back, and echoing is the only thing state is for.
    if state
        .as_ref()
        .is_some_and(|state| state.len() > MAX_STATE_BYTES)
    {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            "state is too long; it is returned verbatim, so keep it to a nonce",
        ));
    }
    if let Err((error, reason)) = params.check_grant_request(runtime) {
        return Ok(error_redirect(
            redirect_uri,
            error,
            &reason,
            state.as_deref(),
        ));
    }
    if params.get("response_type").map(String::as_str) != Some("code") {
        return Ok(error_redirect(
            redirect_uri,
            "unsupported_response_type",
            "only response_type=code is supported",
            state.as_deref(),
        ));
    }
    let challenge = match (
        params.get("code_challenge"),
        params.get("code_challenge_method").map(String::as_str),
    ) {
        (Some(challenge), Some("S256")) if crypto::valid_s256_challenge(challenge) => {
            challenge.clone()
        }
        (Some(_), Some("S256")) => {
            return Ok(error_redirect(
                redirect_uri,
                "invalid_request",
                "code_challenge must be a base64url SHA-256 value",
                state.as_deref(),
            ));
        }
        _ => {
            return Ok(error_redirect(
                redirect_uri,
                "invalid_request",
                "PKCE with code_challenge_method=S256 is required",
                state.as_deref(),
            ));
        }
    };

    let ttl = i64::try_from(runtime.config.limits.pending_ttl.as_secs()).unwrap_or(i64::MAX);
    let pending = PendingAuthorize {
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        state,
        pkce_challenge: challenge,
        expires_at: now_secs().saturating_add(ttl),
    };
    if !protect_form(runtime, client.client_id.clone()).await? {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            "client registration expired; register again",
        ));
    }
    sign_in_page(
        runtime,
        &pending,
        client.client_name.as_deref().unwrap_or(&client.client_id),
        StatusCode::OK,
        None,
        false,
    )
}

async fn sign_in(
    runtime: &Arc<OAuthRuntime>,
    request: Request<Incoming>,
    peer: &str,
) -> Result<HttpResponse> {
    let browsers = runtime.remembered_browsers(request.headers());
    let mut body = match read_body(request).await {
        Ok(body) => body,
        Err(response) => return Ok(response),
    };
    let mut fields =
        RequestParameters::parse(&mut body, &["csrf", "username", "password", "read_only"]);
    drop(body);
    if fields.duplicate().is_some() {
        return Ok(plain(StatusCode::BAD_REQUEST, "duplicate sign-in field"));
    }

    let Some(pending) = fields
        .get("csrf")
        .and_then(|csrf| runtime.form_key.verify::<PendingAuthorize>(csrf))
        .filter(|pending| now_secs() < pending.expires_at)
    else {
        return Ok(expired_form());
    };
    let username = fields.get("username").cloned().unwrap_or_default();
    let password = fields.take_secret("password");
    // Refused before the limiter sees it, because the limiter would hold this
    // string for the failure window. Not an oracle: nothing this long is an
    // account name, so the answer does not depend on which users exist.
    if username.len() > MAX_USERNAME_BYTES {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            "username is too long to be an account name",
        ));
    }
    let checkbox = fields.get("read_only").is_some_and(|value| value == "1");
    if runtime.memory_db && checkbox {
        return Ok(plain(
            StatusCode::BAD_REQUEST,
            "read-only sign-in is not yet supported for in-memory databases",
        ));
    }
    let started = Instant::now();

    // To an account it is not remembered for, this browser is a stranger.
    let user_tag = runtime.browser_key.user_tag(&username);
    let browser = browsers
        .into_iter()
        .find(|browser| browser.user == user_tag);
    let peer = browser
        .as_ref()
        .map_or_else(|| peer.to_string(), RememberedBrowser::peer);
    let allowance = Allowance::new(&username, browser.as_ref());
    if !runtime
        .limiter
        .lock()
        .unwrap()
        .allow_sign_in_attempt(&peer, &allowance)
    {
        return retry_sign_in(
            runtime,
            &pending,
            StatusCode::TOO_MANY_REQUESTS,
            "too many sign-in attempts; retry in a few minutes",
            checkbox,
        )
        .await;
    }

    let attempt = SignInAttempt::new(runtime, allowance);
    let deadline = tokio::time::Instant::from_std(started + NETWORK_SIGN_IN_TIMEOUT);
    let verification = verify_sign_in(runtime, &username, password, checkbox);
    let network = matches!(runtime.config.users, OAuthUsers::Network(_));
    let (sign_in, failure_deadline) = if network {
        let result = match tokio::time::timeout_at(deadline, verification).await {
            Ok(result) => result,
            // Counted, even though a slow database is not the user's fault:
            // only whitelisted names reach the database, so exempting
            // timeouts would let lockout behaviour enumerate the whitelist
            // whenever the database is slow.
            Err(_) => Ok(SignIn::Refused(GENERIC_SIGN_IN_ERROR.into())),
        };
        (result, deadline)
    } else {
        (verification.await, (started + SIGN_IN_FAILURE_FLOOR).into())
    };
    let sign_in = match sign_in {
        Ok(sign_in) => sign_in,
        Err(error) => {
            attempt.finish(false);
            return Err(error);
        }
    };
    let failed = matches!(sign_in, SignIn::Refused(_));
    match sign_in {
        SignIn::Refused(message) | SignIn::Declined(message) => {
            attempt.finish(failed);
            tokio::time::sleep_until(failure_deadline).await;
            retry_sign_in(runtime, &pending, StatusCode::OK, &message, checkbox).await
        }
        SignIn::Allowed {
            dek,
            cred_ciphertext,
        } => {
            attempt.finish(false);
            let code = Zeroizing::new(crypto::new_token());
            let code_hash = crypto::token_hash(&code);
            let wrap_salt = crypto::new_salt();
            let dek_wrap_code = crypto::wrap_dek(&code, &wrap_salt, KekPurpose::Code, &dek);
            drop(dek);
            let signed_in_at = now_secs();
            let record = CodeRecord {
                signed_in_at,
                deadline: runtime
                    .config
                    .session_lifetime
                    .map(|limit| signed_in_at.saturating_add(limit.as_secs() as i64)),
                client_id: pending.client_id,
                redirect_uri: pending.redirect_uri.clone(),
                pkce_challenge: pending.pkce_challenge,
                username,
                // The user's own choice. The config's rules are applied live, so
                // undoing one later gives access back.
                read_only: checkbox,
                cred_ciphertext,
                dek_wrap_code,
                wrap_salt,
                expires_at: signed_in_at + CODE_TTL_SECS,
            };
            if let Err(error) = runtime
                .with_store(move |store| store.insert_code(&code_hash, &record))
                .await
            {
                if error.is::<GrantInactive>() {
                    return Ok(plain(
                        StatusCode::BAD_REQUEST,
                        "this sign-in is no longer active; restart authorization from your MCP client",
                    ));
                }
                return Err(error);
            }

            // Serialize directly into the final Location buffer. Reserve for
            // worst-case percent encoding before writing the code.
            let mut location = pending.redirect_uri;
            location.reserve(16 + code.len() + 3 * pending.state.as_ref().map_or(0, String::len));
            location.push(if location.contains('?') { '&' } else { '?' });
            let start = location.len();
            let mut query = form_urlencoded::Serializer::for_suffix(location, start);
            query.append_pair("code", &code);
            drop(code);
            if let Some(state) = &pending.state {
                query.append_pair("state", state);
            }
            let mut response = redirect(query.finish());
            let browser = match browser {
                Some(browser) => browser.renewed(signed_in_at),
                None => RememberedBrowser::new(user_tag, signed_in_at),
            };
            response
                .headers_mut()
                .insert(header::SET_COOKIE, runtime.browser_cookie(&browser)?);
            Ok(response)
        }
    }
}

struct SignInAttempt {
    runtime: Arc<OAuthRuntime>,
    allowance: Allowance,
    active: bool,
}

impl SignInAttempt {
    fn new(runtime: &Arc<OAuthRuntime>, allowance: Allowance) -> Self {
        Self {
            runtime: Arc::clone(runtime),
            allowance,
            active: true,
        }
    }

    fn finish(mut self, failed: bool) {
        self.release(failed);
        self.active = false;
    }

    fn release(&self, failed: bool) {
        self.runtime
            .limiter
            .lock()
            .unwrap()
            .finish_sign_in_attempt(&self.allowance, failed);
    }
}

impl Drop for SignInAttempt {
    fn drop(&mut self) {
        if self.active {
            // Disconnecting before verification completes consumes an attempt.
            self.release(true);
        }
    }
}

/// Validate a sign-in against the password authority: the database itself for
/// network drivers, the config for sqlite. Failures are uniform (see
/// `GENERIC_SIGN_IN_ERROR`) except the read-only assertion, which the
/// now-authenticated user is entitled to see in full.
async fn verify_sign_in(
    runtime: &Arc<OAuthRuntime>,
    username: &str,
    password: SecretString,
    checkbox: bool,
) -> Result<SignIn> {
    // A hash imported from another tool may represent an empty password.
    if password.expose_secret().is_empty() {
        return Ok(SignIn::Refused(GENERIC_SIGN_IN_ERROR.into()));
    }
    match &runtime.config.users {
        OAuthUsers::Network(allowed) => {
            let read_only = runtime.floor || checkbox;
            // Reserve before the whitelist check so a full pool declines every
            // name alike: a whitelisted name must not be the only kind that
            // escapes the failure count.
            let Some(_permit) = runtime.pool.try_reserve_verification().await else {
                return Ok(SignIn::Declined(GENERIC_SIGN_IN_ERROR.into()));
            };
            // Check the whitelist before touching the database. Authenticating
            // first would turn this form into a password-guessing proxy against
            // any account the database knows, with real lockout risk; the
            // uniform error and network deadline keep the whitelist from
            // becoming a timing oracle.
            if !allowed.iter().any(|name| name == username) {
                return Ok(SignIn::Refused(GENERIC_SIGN_IN_ERROR.into()));
            }
            let credentials = Credentials {
                user: username.to_string(),
                password,
            };
            match runtime
                .factory
                .verify_oauth_login(&credentials, read_only)
                .await
            {
                Ok(()) => {}
                Err(OAuthLoginError::Authentication(error)) => {
                    eprintln!("[sql-mcp] oauth sign-in for {username:?} failed: {error:#}");
                    return Ok(SignIn::Refused(GENERIC_SIGN_IN_ERROR.into()));
                }
                // The password was right, and the message says as much.
                Err(OAuthLoginError::ReadOnly(error)) => {
                    return Ok(SignIn::Declined(format!(
                        "read-only was required, but this account can mutate: {error:#}"
                    )));
                }
            }
            let dek = crypto::new_dek();
            Ok(SignIn::Allowed {
                cred_ciphertext: crypto::encrypt_credentials(&dek, &credentials)?,
                dek,
            })
        }
        OAuthUsers::Sqlite(users) => {
            let user = users.iter().find(|user| user.name == username);
            let fingerprint = runtime.verify_secret(users, user, password).await?;
            let Some((user, fingerprint)) = user.zip(fingerprint) else {
                eprintln!("[sql-mcp] oauth sign-in refused for {username:?}");
                return Ok(SignIn::Refused(GENERIC_SIGN_IN_ERROR.into()));
            };
            let read_only = runtime.floor || checkbox || user.read_only;

            // SQLite has no database credentials. Verify the configured file
            // still opens in the effective mode before minting a code.
            // Counted although the password was right: the message is
            // generic, so exempting it would confirm the password through the
            // lockout instead.
            match runtime.factory.connect_as(None, read_only).await {
                Ok(driver) => driver.shutdown().await,
                Err(error) => {
                    eprintln!(
                        "[sql-mcp] oauth sign-in for sqlite user {username:?} failed: {error:#}"
                    );
                    return Ok(SignIn::Refused(GENERIC_SIGN_IN_ERROR.into()));
                }
            }
            let dek = crypto::new_dek();
            Ok(SignIn::Allowed {
                cred_ciphertext: crypto::encrypt_fingerprint(&dek, &fingerprint)?,
                dek,
            })
        }
    }
}

async fn token(
    runtime: &Arc<OAuthRuntime>,
    request: Request<Incoming>,
    peer: &str,
) -> Result<HttpResponse> {
    if !runtime.limiter.lock().unwrap().allow_token_attempt(peer) {
        return Ok(token_error(
            "invalid_request",
            "too many token requests; retry in a minute",
        ));
    }
    let mut body = match read_body(request).await {
        Ok(body) => body,
        Err(response) => return Ok(response),
    };
    let mut fields = RequestParameters::parse(
        &mut body,
        &[
            "grant_type",
            "code",
            "client_id",
            "redirect_uri",
            "code_verifier",
            "refresh_token",
            "scope",
        ],
    );
    drop(body);
    // Validate the requested grant before consuming a code or rotating a token.
    if let Err((error, reason)) = fields.check_grant_request(runtime) {
        return Ok(token_error(error, &reason));
    }

    match fields.get("grant_type").map(String::as_str) {
        Some("authorization_code") => code_grant(runtime, &fields).await,
        Some("refresh_token") => refresh_grant(runtime, &mut fields).await,
        Some(_) => Ok(token_error(
            "unsupported_grant_type",
            "supported grant types: authorization_code, refresh_token",
        )),
        None => Ok(token_error("invalid_request", "grant_type is required")),
    }
}

async fn code_grant(
    runtime: &Arc<OAuthRuntime>,
    fields: &RequestParameters,
) -> Result<HttpResponse> {
    let (Some(code), Some(client_id), Some(verifier)) = (
        fields.get("code"),
        fields.get("client_id"),
        fields.get("code_verifier"),
    ) else {
        return Ok(token_error(
            "invalid_request",
            "code, client_id, and code_verifier are required",
        ));
    };
    if !crypto::valid_pkce_verifier(verifier) {
        return Ok(token_error(
            "invalid_request",
            "code_verifier must be 43-128 unreserved characters",
        ));
    }

    let code_hash = crypto::token_hash(code);
    let record = runtime
        .with_store(move |store| store.take_code(&code_hash))
        .await?;
    // The code is spent now even if a check below fails: a code that ever
    // reached a failed exchange must never work later.
    let Some(record) = record else {
        return Ok(token_error(
            "invalid_grant",
            "unknown, used, or expired code",
        ));
    };
    if record.client_id != *client_id
        || fields
            .get("redirect_uri")
            .is_some_and(|uri| uri != &record.redirect_uri)
        || !crypto::pkce_matches(verifier, &record.pkce_challenge)
    {
        return Ok(token_error(
            "invalid_grant",
            "client_id, redirect_uri, or PKCE verifier does not match this code",
        ));
    }

    // Unwrap the DEK with the code, rewrap under the fresh tokens. A wrap
    // that will not open despite a matching code hash means store corruption;
    // failing the grant (not 500) keeps the failure in-protocol.
    let dek = match crypto::unwrap_dek(
        code,
        &record.wrap_salt,
        KekPurpose::Code,
        &record.dek_wrap_code,
    ) {
        Ok(dek) => dek,
        Err(error) => {
            eprintln!("[sql-mcp] oauth code exchange failed to unwrap DEK: {error:#}");
            return Ok(token_error("invalid_grant", "code is not usable"));
        }
    };
    if check_login(
        runtime,
        &record.username,
        record.read_only,
        &dek,
        &record.cred_ciphertext,
    )?
    .is_none()
    {
        return Ok(token_error(
            "invalid_grant",
            "account is no longer permitted",
        ));
    }

    // A sign-in starts a new rotation chain. Only its hash is stored.
    let refresh_family = Zeroizing::new(crypto::new_refresh_family());
    let refresh_family_hash = crypto::token_hash(&refresh_family);
    let issued = issue_token_pair(&refresh_family, &dek);
    drop(refresh_family);
    drop(dek);
    let access = issued.access;
    let refresh = issued.refresh;

    let access_ttl = runtime.config.access_token_ttl.as_secs() as i64;
    let refresh_ttl = runtime.config.refresh_token_ttl.as_secs() as i64;
    let access_hash = crypto::token_hash(&access);
    let refresh_hash = crypto::token_hash(&refresh);
    let result = runtime
        .with_store(move |store| {
            store.create_session(NewSession {
                signed_in_at: record.signed_in_at,
                deadline: record.deadline,
                client_id: &record.client_id,
                username: &record.username,
                read_only: record.read_only,
                access_hash: &access_hash,
                refresh_family_hash: &refresh_family_hash,
                refresh_hash: &refresh_hash,
                wrap_salt: &issued.wrap_salt,
                dek_wrap_access: &issued.dek_wrap_access,
                dek_wrap_refresh: &issued.dek_wrap_refresh,
                cred_ciphertext: &record.cred_ciphertext,
                access_ttl,
                refresh_ttl,
            })
        })
        .await;
    let (_, expires_at) = match result {
        Ok(issued) => issued,
        Err(error) if error.downcast_ref::<GrantInactive>().is_some() => {
            return Ok(token_error(
                "invalid_grant",
                "the sign-in has expired or is no longer permitted",
            ));
        }
        Err(error) => return Err(error),
    };

    Ok(token_response(
        &access,
        &refresh,
        (expires_at - now_secs()).max(0),
    ))
}

async fn refresh_grant(
    runtime: &Arc<OAuthRuntime>,
    fields: &mut RequestParameters,
) -> Result<HttpResponse> {
    let Some(refresh_token) = fields.get("refresh_token") else {
        return Ok(token_error("invalid_request", "refresh_token is required"));
    };

    // The family says which rotation chain the token claims to be from; the hash
    // says whether it is that chain's *current* token. A family we know with a
    // hash we do not is a token that was rotated away from - a replay, however
    // many rotations back, with no per-rotation history needed to notice.
    let refresh_hash = crypto::token_hash(refresh_token);
    let Some(family) = crypto::refresh_family(refresh_token) else {
        return Ok(token_error("invalid_grant", "malformed refresh token"));
    };
    let family_hash = crypto::token_hash(family);
    let family = Zeroizing::new(family.to_owned());
    let refresh_token = fields.take_secret("refresh_token");
    // Required for public clients (OAuth 2.1 §4.3.1), but checked in the
    // closure rather than up front: a replayed token must still revoke its
    // family even when the request omits client_id.
    let client_id = fields.get("client_id").cloned();
    let missing_client_id = client_id.is_none();
    let policy = Arc::clone(runtime);
    let outcome = runtime
        .with_store(move |store| {
            store.rotate(&family_hash, &refresh_hash, |record| {
                if client_id.as_deref() != Some(record.client_id.as_str()) {
                    return None;
                }
                let dek = crypto::unwrap_dek(
                    refresh_token.expose_secret(),
                    &record.wrap_salt,
                    KekPurpose::Refresh,
                    &record.dek_wrap_refresh,
                )
                .and_then(|dek| {
                    let login = check_login(
                        &policy,
                        &record.username,
                        record.read_only,
                        &dek,
                        &record.cred_ciphertext,
                    )?;
                    Ok(login.map(|_| dek))
                })
                .inspect_err(|error| {
                    eprintln!("[sql-mcp] oauth refresh failed to open the login: {error:#}")
                })
                .ok()??;
                let issued = issue_token_pair(&family, &dek);
                let rotation = Rotation {
                    access_hash: crypto::token_hash(&issued.access),
                    refresh_hash: crypto::token_hash(&issued.refresh),
                    wrap_salt: issued.wrap_salt,
                    dek_wrap_access: issued.dek_wrap_access,
                    dek_wrap_refresh: issued.dek_wrap_refresh,
                    access_ttl: policy.config.access_token_ttl.as_secs() as i64,
                    refresh_ttl: policy.config.refresh_token_ttl.as_secs() as i64,
                };
                Some((rotation, (issued.access, issued.refresh)))
            })
        })
        .await?;
    Ok(match outcome {
        RotateOutcome::Rotated {
            access_expires_at,
            tokens: (access, refresh),
        } => token_response(&access, &refresh, (access_expires_at - now_secs()).max(0)),
        RotateOutcome::Replay => {
            eprintln!("[sql-mcp] oauth grant revoked after refresh token reuse");
            token_error(
                "invalid_grant",
                "this refresh token was already rotated; the session has been revoked, start authorization again",
            )
        }
        RotateOutcome::Invalid if missing_client_id => {
            token_error("invalid_request", "client_id is required")
        }
        RotateOutcome::Invalid => token_error(
            "invalid_grant",
            "invalid or expired refresh token for this client",
        ),
    })
}

struct IssuedTokenPair {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    wrap_salt: Vec<u8>,
    dek_wrap_access: Vec<u8>,
    dek_wrap_refresh: Vec<u8>,
}

fn issue_token_pair(family: &str, dek: &[u8]) -> IssuedTokenPair {
    let access = Zeroizing::new(crypto::new_token());
    let refresh = Zeroizing::new(crypto::new_refresh_token(family));
    let wrap_salt = crypto::new_salt();
    IssuedTokenPair {
        dek_wrap_access: crypto::wrap_dek(&access, &wrap_salt, KekPurpose::Access, dek),
        dek_wrap_refresh: crypto::wrap_dek(&refresh, &wrap_salt, KekPurpose::Refresh, dek),
        access,
        refresh,
        wrap_salt,
    }
}

/// Authenticate the grant without opening a network password. Only a
/// post-upload check needs to hand off a one-use key.
pub async fn resolve_access(
    runtime: &Arc<OAuthRuntime>,
    token: &str,
    for_dispatch: bool,
) -> Result<Option<OAuthPrincipal>> {
    let access_hash = crypto::token_hash(token);
    let Some(record) = runtime
        .with_store(move |store| store.lookup_access(&access_hash))
        .await?
    else {
        return Ok(None);
    };

    let dek = crypto::unwrap_dek(
        token,
        &record.wrap_salt,
        KekPurpose::Access,
        &record.dek_wrap_access,
    )
    .context("opening the OAuth access token's key")?;
    let login = check_login(
        runtime,
        &record.username,
        record.read_only,
        &dek,
        &record.cred_ciphertext,
    )?;
    Ok(login.map(|login| OAuthPrincipal {
        principal_id: record.principal_id,
        login: (for_dispatch && matches!(runtime.config.users, OAuthUsers::Network(_)))
            .then(|| crypto::SealedLogin::oauth(dek, record.cred_ciphertext, record.username)),
        read_only: login.read_only,
    }))
}

/// An issued login the live config still allows.
struct Login {
    read_only: bool,
}

/// Check an issued login against the live config: `None` if its user is no
/// longer listed or, for SQLite, their password entry has changed. A network
/// database does the latter itself on every connection.
///
/// Nothing is deleted on `None`, so putting the user back restores the login
/// until it expires. Likewise read-only combines what the user chose with what
/// the config says now, not what it said at sign-in.
fn check_login(
    runtime: &OAuthRuntime,
    username: &str,
    chose_read_only: bool,
    dek: &[u8],
    cred_ciphertext: &[u8],
) -> Result<Option<Login>> {
    let configured_read_only = match &runtime.config.users {
        OAuthUsers::Network(allowed) => {
            if !allowed.iter().any(|name| name == username) {
                return Ok(None);
            }
            false
        }
        OAuthUsers::Sqlite(users) => {
            let Some(user) = users.iter().find(|user| user.name == username) else {
                return Ok(None);
            };
            if !user.verifier.accepts_grant(dek, cred_ciphertext)? {
                return Ok(None);
            }
            user.read_only
        }
    };
    Ok(Some(Login {
        read_only: runtime.floor || chose_read_only || configured_read_only,
    }))
}

impl OAuthRuntime {
    fn sign_in_form(&self, checked: bool) -> SignInForm {
        let control = if self.floor {
            ReadOnlyControl::Forced
        } else if self.memory_db {
            ReadOnlyControl::Hidden
        } else {
            ReadOnlyControl::Optional { checked }
        };
        match self.config.users {
            OAuthUsers::Network(_) => SignInForm::Database(control),
            OAuthUsers::Sqlite(_) => SignInForm::Sqlite(control),
        }
    }
}

fn expired_form() -> HttpResponse {
    plain(
        StatusCode::BAD_REQUEST,
        "this sign-in form has expired; restart the authorization from your MCP client",
    )
}

/// Fetch display metadata only when redrawing the form. The signed request
/// and its original expiry stay unchanged, including on throttled retries.
async fn retry_sign_in(
    runtime: &OAuthRuntime,
    pending: &PendingAuthorize,
    status: StatusCode,
    message: &str,
    checkbox: bool,
) -> Result<HttpResponse> {
    let id = pending.client_id.clone();
    let Some(label) = runtime
        .with_store(move |store| store.client_label(&id))
        .await?
    else {
        return Ok(expired_form());
    };
    sign_in_page(runtime, pending, &label, status, Some(message), checkbox)
}

fn sign_in_page(
    runtime: &OAuthRuntime,
    pending: &PendingAuthorize,
    label: &str,
    status: StatusCode,
    message: Option<&str>,
    checkbox: bool,
) -> Result<HttpResponse> {
    if now_secs() >= pending.expires_at {
        return Ok(expired_form());
    }
    let page = form::render_sign_in(
        &runtime.form_key.sign(pending)?,
        label,
        &redirect_display_host(&pending.redirect_uri),
        runtime.sign_in_form(checkbox),
        message,
    );
    Ok(html(status, page))
}

// ---------------------------------------------------------------------------
// Small pure helpers.
// ---------------------------------------------------------------------------

struct RequestParameters {
    // None marks a repeated singleton. In particular an ambiguous client_id
    // or redirect_uri must never be used to construct an error redirect.
    fields: HashMap<String, Option<Zeroizing<String>>>,
    resources: Vec<String>,
}

impl RequestParameters {
    fn parse(bytes: &mut [u8], singletons: &[&str]) -> Self {
        use std::collections::hash_map::Entry;
        // application/x-www-form-urlencoded: replace raw pluses *before*
        // decoding escapes. Avoid growing ordinary temporary vectors that
        // contain partial passwords. Split before decoding %26 and %3D.
        for byte in bytes.iter_mut() {
            if *byte == b'+' {
                *byte = b' ';
            }
        }
        let decode = |raw: &[u8]| {
            let mut decoded = Zeroizing::new(Vec::with_capacity(raw.len()));
            decoded.extend(percent_encoding::percent_decode(raw));
            String::from_utf8_lossy(&decoded).into_owned()
        };
        let mut fields = HashMap::new();
        let mut resources = Vec::new();
        for pair in bytes.split(|&b| b == b'&').filter(|pair| !pair.is_empty()) {
            let mut parts = pair.splitn(2, |&b| b == b'=');
            let key = decode(parts.next().unwrap());
            let value = parts.next().unwrap_or_default();
            if key == "resource" {
                resources.push(decode(value));
            } else if singletons.contains(&key.as_str()) {
                let value = Zeroizing::new(decode(value));
                match fields.entry(key) {
                    Entry::Vacant(slot) => {
                        slot.insert(Some(value));
                    }
                    Entry::Occupied(mut slot) => {
                        slot.insert(None);
                    }
                }
            }
        }
        Self { fields, resources }
    }

    fn get(&self, key: &str) -> Option<&String> {
        self.fields.get(key)?.as_deref()
    }

    fn take_secret(&mut self, key: &str) -> SecretString {
        self.fields
            .remove(key)
            .flatten()
            .map(|mut value| std::mem::take(&mut *value).into())
            .unwrap_or_default()
    }

    fn duplicate(&self) -> Option<&str> {
        self.fields
            .iter()
            .find_map(|(key, value)| value.is_none().then_some(key.as_str()))
    }

    fn check_grant_request(&self, runtime: &OAuthRuntime) -> Result<(), (&'static str, String)> {
        if let Some(key) = self.duplicate() {
            return Err(("invalid_request", format!("duplicate parameter: {key}")));
        }
        if self.get("scope").is_some_and(|scope| !scope.is_empty()) {
            return Err((
                "invalid_scope",
                "this server does not support scopes".into(),
            ));
        }
        if self.resources.is_empty() && runtime.config.require_resource {
            return Err(("invalid_target", "resource is required".into()));
        }
        // RFC 8707 permits repeated indicators. Every value must identify the
        // root URL advertised by this server's protected-resource metadata.
        let issuer = runtime.issuer();
        if self
            .resources
            .iter()
            .any(|resource| root_origin(resource).ok().as_deref() != Some(issuer))
        {
            return Err((
                "invalid_target",
                format!("this server issues tokens only for {issuer:?}"),
            ));
        }
        Ok(())
    }
}

/// RFC 8252 section 7.3: loopback redirect URIs match regardless of port,
/// because native clients bind whatever port is free. Everything else is an
/// exact string match.
fn redirect_matches(registered: &str, presented: &str) -> bool {
    if registered == presented {
        return true;
    }
    let (Some(registered), Some(presented)) = (
        registered.strip_prefix("http://"),
        presented.strip_prefix("http://"),
    ) else {
        return false;
    };
    // The authority ends at the first of `/`, `?`, or `#`; everything after
    // it (path, query, and fragment) must match exactly, or a presented URI
    // could smuggle a different query under the port-agnostic rule.
    let split = |rest: &str| -> (String, String) {
        let (authority, tail) = match rest.find(['/', '?', '#']) {
            Some(index) => rest.split_at(index),
            None => (rest, ""),
        };
        (authority_host(authority).to_string(), tail.to_string())
    };
    let (registered_host, registered_tail) = split(registered);
    let (presented_host, presented_tail) = split(presented);
    is_loopback_host(&registered_host)
        && registered_host == presented_host
        && registered_tail == presented_tail
}

fn redirect_display_host(redirect_uri: &str) -> String {
    for scheme in ["https://", "http://"] {
        if let Some(rest) = redirect_uri.strip_prefix(scheme) {
            return authority_host(rest).to_string();
        }
    }
    redirect_uri
        .split_once(':')
        .map(|(scheme, _)| scheme.to_string())
        .unwrap_or_else(|| redirect_uri.to_string())
}

async fn read_body(
    request: Request<Incoming>,
) -> std::result::Result<Zeroizing<Vec<u8>>, HttpResponse> {
    let body = crate::http::collect_body(
        request.into_body(),
        MAX_BODY_BYTES,
        crate::http::SHORT_BODY_TIMEOUT,
    )
    .await?;
    // Avoid an intermediate coalesced Bytes allocation for segmented forms.
    use bytes::Buf;
    let mut buf = body.aggregate();
    let mut bytes = Zeroizing::new(vec![0; buf.remaining()]);
    buf.copy_to_slice(&mut bytes);
    Ok(bytes)
}

fn body_of(text: String) -> BoxBody<Bytes, Infallible> {
    Full::new(Bytes::from(text))
        .map_err(|never| match never {})
        .boxed()
}

fn json(status: StatusCode, value: &serde_json::Value) -> HttpResponse {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(body_of(value.to_string()))
        .expect("static response")
}

fn html(status: StatusCode, page: String) -> HttpResponse {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-frame-options", "DENY")
        .body(body_of(page))
        .expect("static response")
}

fn plain(status: StatusCode, message: &str) -> HttpResponse {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(body_of(message.to_string()))
        .expect("static response")
}

fn redirect(location: String) -> HttpResponse {
    let location = Zeroizing::new(location);
    if !is_header_value_safe(&location) {
        return plain(
            StatusCode::BAD_REQUEST,
            "redirect location contains characters unsafe for an HTTP header",
        );
    }
    let mut location = http::HeaderValue::from_maybe_shared(Bytes::from_owner(location))
        .expect("validated redirect location");
    location.set_sensitive(true);
    Response::builder()
        // RFC 9700 §4.12. The browser must follow with GET and leave the
        // password-bearing POST body behind.
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location)
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::CACHE_CONTROL, "no-store")
        .body(body_of(String::new()))
        .expect("static response")
}

fn error_redirect(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> HttpResponse {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair("error", error);
    query.append_pair("error_description", description);
    if let Some(state) = state {
        query.append_pair("state", state);
    }
    redirect(format!(
        "{redirect_uri}{}{}",
        if redirect_uri.contains('?') { "&" } else { "?" },
        query.finish(),
    ))
}

fn registration_error(description: &str) -> HttpResponse {
    json(
        StatusCode::BAD_REQUEST,
        &serde_json::json!({
            "error": "invalid_client_metadata",
            "error_description": description,
        }),
    )
}

fn register_store_error(error: anyhow::Error) -> Result<HttpResponse> {
    if error.downcast_ref::<ClientRegistryFull>().is_some() {
        return Ok(plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "client registry is full; retry after existing clients expire or are removed",
        ));
    }
    Err(error)
}

fn token_error(error: &str, description: &str) -> HttpResponse {
    json(
        StatusCode::BAD_REQUEST,
        &serde_json::json!({ "error": error, "error_description": description }),
    )
}

fn token_response(access: &str, refresh: &str, expires_in: i64) -> HttpResponse {
    #[derive(serde::Serialize)]
    struct Tokens<'a> {
        access_token: &'a str,
        token_type: &'static str,
        expires_in: i64,
        refresh_token: &'a str,
    }
    let mut body = Zeroizing::new(Vec::with_capacity(128 + access.len() + refresh.len()));
    serde_json::to_writer(
        &mut *body,
        &Tokens {
            access_token: access,
            token_type: "Bearer",
            expires_in,
            refresh_token: refresh,
        },
    )
    .expect("token response is serializable");
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from_owner(body)).boxed())
        .expect("static response")
}

fn method_not_allowed(allow: &'static str) -> HttpResponse {
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(header::ALLOW, allow)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(body_of("method not allowed".to_string()))
        .expect("static response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_matching_is_exact_except_loopback_ports() {
        assert!(redirect_matches(
            "https://app.example/cb",
            "https://app.example/cb"
        ));
        assert!(!redirect_matches(
            "https://app.example/cb",
            "https://app.example/cb2"
        ));
        // https never gets the port-agnostic rule.
        assert!(!redirect_matches(
            "https://app.example:1/cb",
            "https://app.example:2/cb"
        ));
        // Loopback http matches across ports (RFC 8252 section 7.3)...
        assert!(redirect_matches(
            "http://127.0.0.1:7777/cb",
            "http://127.0.0.1:49152/cb"
        ));
        assert!(redirect_matches(
            "http://localhost/cb",
            "http://localhost:8080/cb"
        ));
        // ...but only with the same host and path, and only on loopback.
        assert!(!redirect_matches(
            "http://127.0.0.1:7777/cb",
            "http://localhost:7777/cb"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1:7777/cb",
            "http://127.0.0.1:7777/other"
        ));
        assert!(!redirect_matches(
            "http://app.example:1/cb",
            "http://app.example:2/cb"
        ));
        // Userinfo must not let a non-loopback host masquerade as loopback:
        // `127.0.0.1:7777@evil.example` is authority userinfo `127.0.0.1:7777`
        // in front of host `evil.example`, which a browser delivers to
        // `evil.example`. It must never match the registered loopback URI.
        assert!(!redirect_matches(
            "http://127.0.0.1:7777/cb",
            "http://127.0.0.1:7777@evil.example/cb"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1/cb",
            "http://127.0.0.1@evil.example/cb"
        ));
        // A literal `@` in the path (not the authority) is a normal path and
        // still matches on loopback.
        assert!(redirect_matches(
            "http://127.0.0.1:7777/cb@x",
            "http://127.0.0.1:9999/cb@x"
        ));
        // The authority ends at `?` or `#` even with no path, so a query or
        // fragment mismatch is rejected under the port-agnostic rule.
        assert!(!redirect_matches(
            "http://127.0.0.1:7777?client=legit",
            "http://127.0.0.1:49152?client=evil"
        ));
        assert!(redirect_matches(
            "http://127.0.0.1:7777?client=legit",
            "http://127.0.0.1:49152?client=legit"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1:7777/cb",
            "http://127.0.0.1:49152/cb?extra=1"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1:7777#frag",
            "http://127.0.0.1:49152#other"
        ));
    }

    #[test]
    fn redirect_uri_registration_rules() {
        let register = |uri| validate_redirect_uri(uri, RedirectUse::Registration);
        assert!(register("https://app.example/cb").is_ok());
        assert!(register("http://127.0.0.1:7777/cb").is_ok());
        assert!(register("http://[::1]:7777/cb").is_ok());
        assert!(register("http://localhost/cb").is_ok());
        assert!(register("com.example.app:/callback").is_ok());
        assert!(register("com.example.app:callback").is_ok());
        assert!(register("http://evil.example/cb").is_err());
        assert!(register("ftp://x/cb").is_err());
        assert!(register("not-a-uri").is_err());
        assert!(register("https://").is_err());
        assert!(register("1.example.app:/callback").is_err());
        assert!(register("com.example.app:").is_err());
        assert!(register("https://app.example/cb\r\nX-Bad: y").is_err());
        assert!(register("https://app.example/cb with-space").is_err());
        assert!(register("https://app.example/cb%0d%0a").is_ok());
        assert!(register("http://127.0.0.1:/cb").is_err());
        assert!(register("http://127.0.0.1:99999/cb").is_err());
        assert!(register("http://[::1]:/cb").is_err());
        // A loopback-looking authority carrying userinfo is not loopback.
        assert!(register("http://127.0.0.1@evil.example/cb").is_err());
        assert!(register("http://127.0.0.1:7777@evil.example/cb").is_err());
        assert!(register("http://localhost@evil.example/cb").is_err());
        // Fragments are forbidden (RFC 6749 section 3.1.2) in every form.
        assert!(register("https://app.example/cb#frag").is_err());
        assert!(register("http://127.0.0.1:7777/cb#frag").is_err());
        assert!(register("http://127.0.0.1:7777#frag").is_err());
        assert!(register("com.example.app:/callback#frag").is_err());
    }

    #[test]
    fn register_capacity_is_not_internal_error() {
        let response = register_store_error(ClientRegistryFull.into()).unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        let error = register_store_error(anyhow::anyhow!("disk is on fire")).unwrap_err();
        assert_eq!(error.to_string(), "disk is on fire");
    }

    #[test]
    fn secret_form_decoding_matches_urlencoded() {
        for sample in [
            "a+b%2Bc",
            "%26%3D=a",
            "utf8%F0%9F%8D%8E",
            "%zz%2",
            "%ff",
            "",
        ] {
            let mut bytes = format!("&pass%77ord={sample}&").into_bytes();
            let expected = form_urlencoded::parse(&bytes)
                .next()
                .unwrap()
                .1
                .into_owned();
            let mut parsed = RequestParameters::parse(&mut bytes, &["password"]);
            assert_eq!(parsed.take_secret("password").expose_secret(), expected);
        }
        let mut bytes = b"password=a&pass%77ord=b".to_vec();
        assert_eq!(
            RequestParameters::parse(&mut bytes, &["password"]).duplicate(),
            Some("password")
        );
    }
}
