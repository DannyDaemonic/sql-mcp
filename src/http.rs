mod sessions;

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Collected, Full, LengthLimitError, Limited};
use hyper::body::{Body, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rmcp::model::{ClientJsonRpcMessage, ClientRequest};
use rmcp::transport::streamable_http_server::StreamableHttpServerConfig;
use rmcp::transport::streamable_http_server::tower::StreamableHttpService;
use subtle::ConstantTimeEq;
use tower_service::Service;

use self::sessions::{OwnedSessions, OwnerCheck};
use crate::SqlServerFactory;
use crate::config::{ApiKey, HttpConfig};
use crate::oauth::crypto::{ApiLogin, SealedLogin, token_hash};
use crate::oauth::endpoints::{self, OAuthRuntime};
use secrecy::ExposeSecret;

/// The header rmcp keys MCP sessions on: presented by follow-up requests,
/// returned on the initialize response.
const SESSION_ID_HEADER: &str = "mcp-session-id";
const JSON_MIME_TYPE: &str = "application/json";
const EVENT_STREAM_MIME_TYPE: &str = "text/event-stream";
const MAX_NO_SESSION_POST_BYTES: usize = 64 * 1024;
pub(crate) const SHORT_BODY_TIMEOUT: Duration = Duration::from_secs(30);
const X_FORWARDED_FOR: &str = "x-forwarded-for";
const X_REAL_IP: &str = "x-real-ip";

/// How long a connection may take to send its request head. Hyper defaults to
/// 30s but only when a timer is installed; this makes both explicit.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) use sessions::current_session;

/// Everything a new MCP session needs to know about who it serves.
#[derive(Clone)]
pub struct Identity {
    pub read_only: bool,
    pub principal: PrincipalKey,
}

/// Stable key identifying a principal across requests, used to pin an MCP
/// session to the credential that created it. Refresh rotation keeps the OAuth
/// session's `principal_id`, so a refreshed access token continues its session;
/// that id is random rather than the session's rowid, which sqlite would hand
/// out again to a later, different user.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PrincipalKey {
    ApiKey(String),
    OAuthSession(String),
}

/// rmcp clones its context. All copies must lose access to the key as
/// soon as the SQL handler consumes or discards it.
#[derive(Clone)]
pub(crate) struct RequestLogin {
    owner: PrincipalKey,
    login: Arc<std::sync::Mutex<Option<SealedLogin>>>,
}

impl RequestLogin {
    pub(crate) fn new(owner: PrincipalKey, login: SealedLogin) -> Self {
        Self {
            owner,
            login: Arc::new(std::sync::Mutex::new(Some(login))),
        }
    }

    pub(crate) fn take_for(&self, owner: &PrincipalKey) -> Result<SealedLogin> {
        anyhow::ensure!(
            *owner == self.owner,
            "request login belongs to another principal"
        );
        self.login
            .lock()
            .unwrap()
            .take()
            .context("request login already consumed")
    }
}

struct ApiAccount {
    name: String,
    verifier: [u8; 32],
    login: Option<ApiLogin>,
    read_only: bool,
}

impl ApiAccount {
    fn prepare(entry: ApiKey) -> Result<Self> {
        let key = entry.key.expose_secret();
        Ok(Self {
            name: entry.name,
            verifier: token_hash(key),
            login: entry
                .credentials
                .as_ref()
                .map(|creds| ApiLogin::seal(key, creds))
                .transpose()?,
            read_only: entry.read_only,
        })
    }
}

struct AuthState {
    /// Lowercased header name the api key arrives in.
    header: String,
    /// True when the header is `authorization`, which carries the standard
    /// `Bearer <key>` scheme; any other header carries the raw key.
    bearer: bool,
    api_keys: Vec<ApiAccount>,
    origins: Vec<String>,
}

impl AuthState {
    fn strip_credentials(&self, headers: &mut http::HeaderMap) {
        headers.remove(header::AUTHORIZATION);
        if !self.bearer {
            headers.remove(self.header.as_str());
        }
    }

    fn accepts_origin(&self, headers: &http::HeaderMap) -> bool {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        let Some(origin) = origins.next() else {
            return true; // Native clients generally omit Origin.
        };
        origins.next().is_none()
            && self
                .origins
                .iter()
                .any(|allowed| origin.as_bytes().eq_ignore_ascii_case(allowed.as_bytes()))
    }
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    servers: SqlServerFactory,
    http: HttpConfig,
    oauth: Option<Arc<OAuthRuntime>>,
) -> Result<()> {
    let local = listener.local_addr().context("resolve bound address")?;
    // Compare browser origins to trusted configuration, independent of Host
    // and forwarded headers. URL serialization normalizes default ports.
    let origins = match &oauth {
        Some(runtime) => vec![runtime.issuer().to_owned()],
        None => {
            let mut allowed = vec![
                url::Url::parse(&format!("http://{local}"))?
                    .origin()
                    .ascii_serialization(),
            ];
            if local.ip().is_loopback() {
                allowed.push(
                    url::Url::parse(&format!("http://localhost:{}", local.port()))?
                        .origin()
                        .ascii_serialization(),
                );
            }
            allowed
        }
    };
    let trusted_proxy_headers = http.trusted_proxy_headers;
    let auth = Arc::new(AuthState {
        bearer: http.api_header == "authorization",
        header: http.api_header,
        api_keys: http
            .api_keys
            .into_iter()
            .map(ApiAccount::prepare)
            .collect::<Result<_>>()?,
        origins,
    });
    // RFC 9728: the 401 challenge points clients at the metadata that names
    // the authorization server (us).
    let challenge: Arc<str> = match &oauth {
        Some(runtime) => format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            runtime.issuer()
        )
        .into(),
        None => "Bearer".into(),
    };

    let sessions = Arc::new(OwnedSessions::new(
        http.session_idle_timeout,
        http.max_sessions,
    ));
    let session_oauth = oauth.clone();
    let max_request_bytes = servers.limits.request_byte_limit();
    let request_body_timeout = http.request_body_timeout;
    let service = StreamableHttpService::new(
        move || servers.new_session(session_oauth.as_deref()),
        Arc::clone(&sessions),
        // rmcp has one cap for both phases. The HTTP reader enforces each
        // phase's own limit, even if a session cap is smaller than 64 KiB.
        StreamableHttpServerConfig::default()
            .disable_allowed_hosts()
            .with_max_request_body_bytes(max_request_bytes.max(MAX_NO_SESSION_POST_BYTES)),
    );

    if let Some(runtime) = &oauth {
        tokio::spawn(Arc::clone(&sessions).monitor_grants(Arc::clone(runtime)));
    }
    eprintln!(
        "[sql-mcp] http listening on http://{local} ({} api key{}{}; {} database \
         sessions; {}s request body timeout; {} MCP idle timeout; {} eviction grace).",
        auth.api_keys.len(),
        if auth.api_keys.len() == 1 { "" } else { "s" },
        if oauth.is_some() {
            ", oauth sign-in at /authorize"
        } else {
            ""
        },
        http.max_sessions,
        request_body_timeout.as_secs(),
        http.session_idle_timeout
            .map(|duration| format!("{}s", duration.as_secs()))
            .unwrap_or_else(|| "unlimited".to_string()),
        http.eviction_grace
            .map(|duration| format!("{}s", duration.as_secs()))
            .unwrap_or_else(|| "disabled".to_string()),
    );

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            // Never fatal: the common failures here are transient and often
            // caused by load (EMFILE when the fd limit is reached, ECONNABORTED
            // when a client goes away mid-handshake). Exiting the process would
            // turn a resource spike into an outage, so log and keep serving.
            Err(error) => {
                eprintln!("[sql-mcp] accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let io = TokioIo::new(stream);
        let service = service.clone();
        let auth = Arc::clone(&auth);
        let sessions = Arc::clone(&sessions);
        let oauth = oauth.clone();
        let challenge = Arc::clone(&challenge);
        tokio::spawn(async move {
            let hyper_service = service_fn(move |mut request: Request<Incoming>| {
                let mut service = service.clone();
                let auth = Arc::clone(&auth);
                let sessions = Arc::clone(&sessions);
                let oauth = oauth.clone();
                let challenge = Arc::clone(&challenge);
                let rate_limit_peer =
                    rate_limit_peer(request.headers(), peer, trusted_proxy_headers);
                async move {
                    let path = request.uri().path();
                    let oauth_endpoint = oauth.is_some() && endpoints::handles(path);
                    let sign_in = path == "/authorize" && request.method() == Method::POST;
                    if (!oauth_endpoint || sign_in) && !auth.accepts_origin(request.headers()) {
                        return Ok::<_, Infallible>(forbidden("untrusted browser origin"));
                    }
                    // The OAuth endpoints (metadata, registration, sign-in,
                    // token) are the unauthenticated surface; everything else
                    // is the MCP endpoint and requires a principal.
                    if let Some(runtime) = &oauth
                        && oauth_endpoint
                    {
                        return Ok::<_, Infallible>(
                            endpoints::handle(runtime, request, rate_limit_peer).await,
                        );
                    }

                    let mut identity = resolve_principal(request.headers(), &auth);
                    if identity.is_none()
                        && let Some(runtime) = &oauth
                        && let Some(token) = bearer_token(request.headers())
                    {
                        match endpoints::resolve_access(runtime, token, false).await {
                            Ok(principal) => {
                                identity = principal.map(|principal| Identity {
                                    read_only: principal.read_only,
                                    principal: PrincipalKey::OAuthSession(principal.principal_id),
                                });
                            }
                            Err(error) => return Ok(authentication_error(error)),
                        }
                    }
                    let Some(identity) = identity else {
                        return Ok(unauthorized(&challenge));
                    };
                    let session_id = request
                        .headers()
                        .get(SESSION_ID_HEADER)
                        .and_then(|value| value.to_str().ok());
                    if let Some(id) = session_id {
                        match sessions.owner_check(id, &identity.principal) {
                            OwnerCheck::Match => {}
                            OwnerCheck::Mismatch => {
                                return Ok(forbidden(
                                    "this MCP session belongs to a different credential",
                                ));
                            }
                            OwnerCheck::Unknown => return Ok(session_not_found()),
                        }
                    }

                    if request.method() != Method::POST {
                        auth.strip_credentials(request.headers_mut());
                        return service.call(request).await;
                    }

                    let initializing = session_id.is_none();
                    let mut request = match receive_mcp_post(
                        request,
                        initializing,
                        max_request_bytes,
                        request_body_timeout,
                    )
                    .await
                    {
                        Ok(request) => request,
                        Err(response) => return Ok(response),
                    };
                    // The first check keeps unauthenticated requests out of
                    // the body buffer. Rotation or expiry during upload must
                    // also invalidate the request before rmcp dispatches it.
                    let login = match &identity.principal {
                        PrincipalKey::OAuthSession(grant) => {
                            let Some((runtime, token)) =
                                oauth.as_ref().zip(bearer_token(request.headers()))
                            else {
                                return Ok(unauthorized(&challenge));
                            };
                            match endpoints::resolve_access(runtime, token, !initializing).await {
                                Ok(Some(current))
                                    if current.principal_id == *grant
                                        && current.read_only == identity.read_only =>
                                {
                                    current.login
                                }
                                Ok(_) => return Ok(unauthorized(&challenge)),
                                Err(error) => return Ok(authentication_error(error)),
                            }
                        }
                        PrincipalKey::ApiKey(name) if !initializing => {
                            let Some((account, token)) = api_account(request.headers(), &auth)
                            else {
                                return Ok(unauthorized(&challenge));
                            };
                            if account.name != *name {
                                return Ok(unauthorized(&challenge));
                            }
                            account.login.as_ref().map(|login| login.for_request(token))
                        }
                        _ => None,
                    };
                    auth.strip_credentials(request.headers_mut());
                    if !initializing {
                        if let Some(login) = login {
                            request
                                .extensions_mut()
                                .insert(RequestLogin::new(identity.principal, login));
                        }
                        return service.call(request).await;
                    }

                    let Some((response, init)) =
                        sessions.admit(identity, service.call(request)).await
                    else {
                        return Ok(plain_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "MCP session limit reached",
                        ));
                    };
                    let response = response?;
                    if !response.headers().contains_key(SESSION_ID_HEADER) {
                        return Ok(response);
                    }
                    if let (Some(runtime), PrincipalKey::OAuthSession(grant)) =
                        (oauth.as_deref(), init.principal())
                    {
                        // Cover revocation while rmcp set up the worker. It is
                        // now bound, so later retirements reach it via the monitor.
                        match runtime.live_grants(vec![grant.clone()]).await {
                            Ok(live)
                                if live.get(grant).is_some_and(|&stored_read_only| {
                                    init.read_only() || !stored_read_only
                                }) => {}
                            Ok(_) => return Ok(unauthorized(&challenge)),
                            Err(error) => return Ok(authentication_error(error)),
                        }
                    }
                    init.commit();
                    Ok(response)
                }
            });
            // Without a timer hyper cannot arm its header-read timeout, and it
            // says so only through `tracing`, which nothing here subscribes to.
            // Unarmed, a connection that dribbles one header byte at a time
            // holds a task and an fd indefinitely.
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(io, hyper_service)
                .await
            {
                eprintln!("[sql-mcp] http connection error: {e}");
            }
        });
    }
}

/// The `Authorization: Bearer` value, used by OAuth access tokens regardless
/// of which header the api keys are configured on (the spec fixes it).
fn bearer_token(headers: &http::HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, value) = value.split_once(' ')?;
    let token = value.trim_start_matches(' ');
    (scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty()).then_some(token)
}

fn api_account<'a>(
    headers: &'a http::HeaderMap,
    auth: &'a AuthState,
) -> Option<(&'a ApiAccount, &'a str)> {
    if auth.api_keys.is_empty() {
        return None;
    }
    let presented = if auth.bearer {
        bearer_token(headers)?
    } else {
        headers.get(auth.header.as_str())?.to_str().ok()?
    };
    let verifier = token_hash(presented);
    let entry = auth
        .api_keys
        .iter()
        .find(|entry| bool::from(verifier.ct_eq(&entry.verifier)))?;
    Some((entry, presented))
}

fn resolve_principal(headers: &http::HeaderMap, auth: &AuthState) -> Option<Identity> {
    let (entry, _) = api_account(headers, auth)?;
    Some(Identity {
        read_only: entry.read_only,
        principal: PrincipalKey::ApiKey(entry.name.clone()),
    })
}

fn rate_limit_peer(
    headers: &http::HeaderMap,
    peer: SocketAddr,
    trusted_proxy_headers: bool,
) -> String {
    if trusted_proxy_headers {
        if let Some(ip) = forwarded_for(headers) {
            return ip.to_string();
        }
        if let Some(ip) = real_ip(headers) {
            return ip.to_string();
        }
    }
    peer.ip().to_string()
}

/// Only the very last element is trustworthy: a proxy appends the peer it
/// observed, so anything else - an earlier header instance, an earlier
/// comma-separated element, whatever precedes an empty or non-UTF-8 tail - was
/// written by the client and can be forged to evade a per-peer limit or to burn
/// a victim's budget.
///
/// So this never searches backwards. It takes the last header instance, then
/// that instance's last element, and parses only that. If any of those steps
/// fails the answer is `None`, and the caller falls back to `X-Real-IP` or the
/// TCP peer - never to an address the client supplied.
fn forwarded_for(headers: &http::HeaderMap) -> Option<IpAddr> {
    let last_instance = headers.get_all(X_FORWARDED_FOR).iter().next_back()?;
    let last_element = last_instance.to_str().ok()?.rsplit(',').next()?;
    last_element.trim().parse().ok()
}

fn real_ip(headers: &http::HeaderMap) -> Option<IpAddr> {
    headers.get(X_REAL_IP)?.to_str().ok()?.parse().ok()
}

pub(crate) async fn collect_body(
    body: Incoming,
    limit: usize,
    timeout: Duration,
) -> Result<Collected<Bytes>, endpoints::HttpResponse> {
    // Reject a known oversize body before polling it triggers 100 Continue.
    // Limited also checks each frame for clients using chunked transfer.
    if body.size_hint().lower() > limit as u64 {
        return Err(plain_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        ));
    }
    let read = Limited::new(body, limit).collect();
    match tokio::time::timeout(timeout, read).await {
        Err(_) => Err(plain_error(
            StatusCode::REQUEST_TIMEOUT,
            "request body timed out",
        )),
        Ok(Err(error)) if error.is::<LengthLimitError>() => Err(plain_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        )),
        Ok(Err(_)) => Err(plain_error(
            StatusCode::BAD_REQUEST,
            "failed to read request body",
        )),
        Ok(Ok(body)) => Ok(body),
    }
}

async fn receive_mcp_post(
    request: Request<Incoming>,
    initializing: bool,
    max_request_bytes: usize,
    request_body_timeout: Duration,
) -> Result<Request<BoxBody<Bytes, Infallible>>, endpoints::HttpResponse> {
    // Match rmcp's POST checks before polling Incoming. Polling would
    // invite an Expect: 100-continue client to upload even a rejected body.
    let headers = request.headers();
    if !headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.contains(JSON_MIME_TYPE) && value.contains(EVENT_STREAM_MIME_TYPE)
        })
    {
        return Err(plain_error(
            StatusCode::NOT_ACCEPTABLE,
            "client must accept both application/json and text/event-stream",
        ));
    }
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with(JSON_MIME_TYPE))
    {
        return Err(plain_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        ));
    }
    let (parts, body) = request.into_parts();
    // Keep the existing initialization cap separate from SQL payloads.
    let (limit, timeout) = if initializing {
        (MAX_NO_SESSION_POST_BYTES, SHORT_BODY_TIMEOUT)
    } else {
        (max_request_bytes, request_body_timeout)
    };
    let body = collect_body(body, limit, timeout).await?;
    if !initializing {
        return Ok(Request::from_parts(parts, body.boxed()));
    }
    let body = body.to_bytes();
    match serde_json::from_slice::<ClientJsonRpcMessage>(&body) {
        Ok(ClientJsonRpcMessage::Request(request))
            if matches!(request.request, ClientRequest::InitializeRequest(_)) => {}
        Ok(_) => return Err(unexpected_initialize_request()),
        Err(error) => return Err(json_deserialize_failed(&error.to_string())),
    }

    Ok(Request::from_parts(
        parts,
        Full::new(body).map_err(|never| match never {}).boxed(),
    ))
}

fn plain_error(status: StatusCode, message: &'static str) -> endpoints::HttpResponse {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Full::new(Bytes::from_static(message.as_bytes())).boxed())
        .expect("static response")
}

fn unauthorized(challenge: &str) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, challenge)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(
            Full::new(Bytes::from_static(b"missing or invalid credential"))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("static response")
}

fn authentication_error(error: anyhow::Error) -> endpoints::HttpResponse {
    eprintln!("[sql-mcp] OAuth grant lookup failed: {error:#}");
    Response::builder()
        .status(StatusCode::INTERNAL_SERVER_ERROR)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from_static(b"unable to check OAuth grant")).boxed())
        .expect("static response")
}

fn forbidden(message: &'static str) -> endpoints::HttpResponse {
    plain_error(StatusCode::FORBIDDEN, message)
}

fn session_not_found() -> endpoints::HttpResponse {
    plain_error(StatusCode::NOT_FOUND, "unknown MCP session")
}

fn unexpected_initialize_request() -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(StatusCode::UNPROCESSABLE_ENTITY)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(
            Full::new(Bytes::from_static(
                b"Unexpected message, expect initialize request",
            ))
            .map_err(|never| match never {})
            .boxed(),
        )
        .expect("static response")
}

fn json_deserialize_failed(error: &str) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(
            Full::new(Bytes::from(format!(
                "fail to deserialize request body {error}"
            )))
            .map_err(|never| match never {})
            .boxed(),
        )
        .expect("static response")
}

#[cfg(test)]
mod tests {
    use super::{AuthState, PrincipalKey, rate_limit_peer, resolve_principal};
    use crate::config::{ApiKey, Credentials};
    use http::{HeaderMap, HeaderName, HeaderValue};
    use std::net::SocketAddr;

    fn headers(name: &str, value: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(value) = value {
            headers.insert(
                http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    fn auth(header: &str, keys: &[(&str, &str, bool)]) -> AuthState {
        AuthState {
            origins: vec!["https://db.example".into()],
            header: header.to_string(),
            bearer: header == "authorization",
            api_keys: keys
                .iter()
                .map(|(name, key, read_only)| ApiKey {
                    name: name.to_string(),
                    key: key.to_string().into(),
                    credentials: Some(Credentials {
                        user: format!("user-{name}"),
                        password: "sensitive-value".into(),
                    }),
                    read_only: *read_only,
                })
                .map(|key| super::ApiAccount::prepare(key).unwrap())
                .collect(),
        }
    }

    #[test]
    fn browser_origins_match_the_configured_authority_and_port() {
        let auth = auth("authorization", &[]);
        assert!(auth.accepts_origin(&HeaderMap::new()));
        let mut valid = headers("origin", Some("https://db.example"));
        assert!(auth.accepts_origin(&valid));
        for value in [
            "https://db.example:8443",
            "https://other.example",
            "http://db.example",
            "null",
        ] {
            assert!(!auth.accepts_origin(&headers("origin", Some(value))));
        }
        valid.append("origin", HeaderValue::from_static("https://other.example"));
        assert!(!auth.accepts_origin(&valid));
    }

    #[test]
    fn bearer_key_matrix() {
        let auth = auth(
            "authorization",
            &[
                ("a", "correct-horse-battery", true),
                ("b", "second-agent-token", false),
            ],
        );
        let resolve =
            |value: Option<&str>| resolve_principal(&headers("authorization", value), &auth);

        let identity = resolve(Some("Bearer correct-horse-battery")).unwrap();
        assert_eq!(identity.principal, PrincipalKey::ApiKey("a".into()));
        assert!(identity.read_only);
        let login = auth.api_keys[0].login.as_ref().unwrap();
        assert!(login.for_request("wrong").open().is_err());
        let request = super::RequestLogin::new(
            identity.principal.clone(),
            login.for_request("correct-horse-battery"),
        );
        let copy = request.clone();
        assert!(copy.take_for(&PrincipalKey::ApiKey("b".into())).is_err());
        let credentials = request
            .take_for(&identity.principal)
            .unwrap()
            .open()
            .unwrap();
        assert_eq!(credentials.user, "user-a");
        assert!(!format!("{credentials:?}").contains("sensitive-value"));
        assert!(copy.take_for(&identity.principal).is_err());

        let identity = resolve(Some("Bearer second-agent-token")).unwrap();
        assert_eq!(identity.principal, PrincipalKey::ApiKey("b".into()));
        assert!(!identity.read_only);

        assert!(resolve(None).is_none());
        assert!(resolve(Some("Bearer wrong")).is_none());
        // One byte short, then one byte too long: the compare is exact, never a prefix.
        assert!(resolve(Some("Bearer correct-horse-batter")).is_none());
        assert!(resolve(Some("Bearer correct-horse-battery2")).is_none());
        // No "Bearer " scheme prefix.
        assert!(resolve(Some("correct-horse-battery")).is_none());
        assert!(resolve(Some("Basic correct-horse-battery")).is_none());
        // RFC 9110 §11.1 and RFC 6750 §2.1. Only the scheme ignores case.
        assert!(resolve(Some("bearer  correct-horse-battery")).is_some());
        assert!(resolve(Some("Bearer CORRECT-HORSE-BATTERY")).is_none());
    }

    #[test]
    fn dispatch_removes_both_authentication_headers() {
        let auth = auth("x-api-key", &[]);
        let mut headers = headers("x-api-key", Some("first"));
        headers.append("x-api-key", HeaderValue::from_static("second"));
        headers.insert("authorization", HeaderValue::from_static("Bearer token"));
        headers.insert("mcp-session-id", HeaderValue::from_static("session"));
        auth.strip_credentials(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["mcp-session-id"], "session");
    }

    #[test]
    fn custom_header_takes_the_raw_key() {
        let auth = auth("x-api-key", &[("a", "correct-horse-battery", false)]);

        let identity =
            resolve_principal(&headers("x-api-key", Some("correct-horse-battery")), &auth).unwrap();
        assert_eq!(identity.principal, PrincipalKey::ApiKey("a".into()));

        // No Bearer scheme on a custom header.
        assert!(
            resolve_principal(
                &headers("x-api-key", Some("Bearer correct-horse-battery")),
                &auth,
            )
            .is_none()
        );
        // The key in the wrong header is not found.
        assert!(
            resolve_principal(
                &headers("authorization", Some("correct-horse-battery")),
                &auth,
            )
            .is_none()
        );
        // Header names match case-insensitively.
        assert!(
            resolve_principal(&headers("X-Api-Key", Some("correct-horse-battery")), &auth,)
                .is_some()
        );
    }

    #[test]
    fn trusted_proxy_headers_shape_rate_limit_peer_only_when_enabled() {
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("203.0.113.9, 10.0.0.5"),
        );
        headers.insert(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_static("203.0.113.10"),
        );

        assert_eq!(rate_limit_peer(&headers, peer, false), "127.0.0.1");
        // The appending proxy's own observation is last; the entry ahead of it
        // came from the client and must not be able to stand in for the peer.
        assert_eq!(rate_limit_peer(&headers, peer, true), "10.0.0.5");

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("not an ip"),
        );
        headers.insert(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_static("203.0.113.10"),
        );
        assert_eq!(rate_limit_peer(&headers, peer, true), "203.0.113.10");

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_static("not an ip"),
        );
        assert_eq!(rate_limit_peer(&headers, peer, true), "127.0.0.1");

        // A client that sends its own X-Forwarded-For gets a second header
        // instance once the proxy appends; the proxy's is the later one.
        let mut headers = HeaderMap::new();
        headers.append(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("198.51.100.7"),
        );
        headers.append(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("10.0.0.5"),
        );
        assert_eq!(rate_limit_peer(&headers, peer, true), "10.0.0.5");

        // An unparseable final element must not push the lookup back onto a
        // client-supplied address: fall through to the TCP peer instead. A port
        // suffix counts as unparseable - some proxies emit one, and guessing
        // where the address ends is how the earlier entries get trusted again.
        for trailing in [
            "not an ip",
            "10.0.0.5:8080",
            "_hidden",
            "[10.0.0.5]",
            // An empty trailing element is the same trap: searching back past it
            // lands on whatever the client wrote.
            "",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("x-forwarded-for"),
                HeaderValue::from_str(&format!("198.51.100.7, {trailing}")).unwrap(),
            );
            assert_eq!(
                rate_limit_peer(&headers, peer, true),
                "127.0.0.1",
                "trailing {trailing:?} must not fall back to the client's entry"
            );
        }

        // The last header instance decides, even when an earlier instance is
        // perfectly parseable: the proxy appended to the last one.
        let mut headers = HeaderMap::new();
        headers.append(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("198.51.100.7"),
        );
        headers.append(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("garbage"),
        );
        assert_eq!(
            rate_limit_peer(&headers, peer, true),
            "127.0.0.1",
            "an unusable last instance must not fall back to an earlier one"
        );

        // With X-Real-IP present it wins over the unusable forwarded list.
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("198.51.100.7, not an ip"),
        );
        headers.insert(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_static("203.0.113.10"),
        );
        assert_eq!(rate_limit_peer(&headers, peer, true), "203.0.113.10");
    }
}
