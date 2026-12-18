use std::cell::{Cell, OnceCell};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use futures_util::Stream;
use rmcp::RoleServer;
use rmcp::model::{ClientJsonRpcMessage, ClientRequest, GetExtensions, ServerJsonRpcMessage};
use rmcp::transport::Transport;
use rmcp::transport::streamable_http_server::session::local::{
    LocalSessionManager, SessionError, SessionTransport,
};
use rmcp::transport::streamable_http_server::session::{
    ServerSseMessage, SessionId, SessionManager,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use super::{Identity, PrincipalKey};
use crate::oauth::endpoints::OAuthRuntime;

/// A binding owns its rmcp transport's cancellation token. Removing a binding
/// stops that worker and cancels queued calls. Statements already sent to the
/// database may finish before the connection is released.
struct Binding {
    principal: PrincipalKey,
    read_only: bool,
    transport: CancellationToken,
    sql: CancellationToken,
    _slot: OwnedSemaphorePermit,
}

impl Binding {
    // A worker may already be gone while rmcp drains its last handler.
    // Both the HTTP gate and rmcp must see that session as closed.
    fn active_owner(&self) -> Option<&PrincipalKey> {
        (!self.transport.is_cancelled()).then_some(&self.principal)
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        self.sql.cancel();
        self.transport.cancel();
    }
}

/// rmcp starts an independent worker before we can return the session ID.
/// If the request ends early, cancel that worker so it releases its permit.
pub(super) struct Initialization {
    identity: Identity,
    slot: Cell<Option<OwnedSemaphorePermit>>,
    cancel: OnceCell<CancellationToken>,
    sql: CancellationToken,
}

impl Initialization {
    pub(super) fn principal(&self) -> &PrincipalKey {
        &self.identity.principal
    }

    pub(super) fn read_only(&self) -> bool {
        self.identity.read_only
    }

    pub(super) fn commit(mut self) {
        self.cancel.take();
    }
}

impl Drop for Initialization {
    fn drop(&mut self) {
        if let Some(token) = self.cancel.get() {
            self.sql.cancel();
            token.cancel();
        }
    }
}

tokio::task_local! {
    // rmcp calls the SQL service factory before creating the transport.
    // Reserve SQL cancellation up front and bind it to the worker below.
    static INITIALIZING: Initialization;
}

pub(crate) fn current_session() -> Option<(Identity, CancellationToken)> {
    INITIALIZING
        .try_with(|init| (init.identity.clone(), init.sql.clone()))
        .ok()
}

pub(super) enum OwnerCheck {
    Match,
    Mismatch,
    Unknown,
}

pub(super) struct OwnedSessions {
    local: LocalSessionManager,
    bindings: Mutex<HashMap<SessionId, Binding>>,
    slots: Arc<Semaphore>,
}

impl OwnedSessions {
    pub(super) fn new(keep_alive: Option<Duration>, max_connections: usize) -> Self {
        let mut local = LocalSessionManager::default();
        local.session_config.keep_alive = keep_alive;
        Self {
            local,
            bindings: Mutex::default(),
            // Most MCP sessions have no checked-out connection. Keep the
            // backstop separate from the limit on physical database sessions.
            slots: Arc::new(Semaphore::new(
                max_connections
                    .saturating_mul(64)
                    .clamp(4096, Semaphore::MAX_PERMITS),
            )),
        }
    }

    /// Reserve before handing the request to rmcp. A failed initialization
    /// releases its permit, and an existing session never loses its worker
    /// or transaction just because a new client wants to initialize.
    pub(super) async fn admit<T>(
        &self,
        identity: Identity,
        request: impl Future<Output = T>,
    ) -> Option<(T, Initialization)> {
        let slot = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        let init = Initialization {
            identity,
            slot: Cell::new(Some(slot)),
            cancel: OnceCell::new(),
            sql: CancellationToken::new(),
        };
        // Keep cancellation armed through the caller's final grant check.
        let mut scoped = std::pin::pin!(INITIALIZING.scope(init, request));
        let result = scoped.as_mut().await;
        Some((
            result,
            scoped.take_value().expect("initialization in scope"),
        ))
    }

    pub(super) fn owner_check(&self, id: &str, principal: &PrincipalKey) -> OwnerCheck {
        let bindings = self.bindings.lock().unwrap();
        match bindings.get(id).and_then(Binding::active_owner) {
            Some(owner) if owner == principal => OwnerCheck::Match,
            Some(_) => OwnerCheck::Mismatch,
            None => OwnerCheck::Unknown,
        }
    }

    async fn retire_missing_grants(&self, runtime: &OAuthRuntime) -> Result<()> {
        let sessions: Vec<_> = self
            .bindings
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(id, binding)| match &binding.principal {
                PrincipalKey::OAuthSession(grant) => {
                    Some((id.clone(), grant.clone(), binding.read_only))
                }
                PrincipalKey::ApiKey(_) => None,
            })
            .collect();
        if sessions.is_empty() {
            return Ok(());
        }
        let grants: HashSet<_> = sessions.iter().map(|(_, grant, _)| grant.clone()).collect();
        let live = runtime.live_grants(grants.into_iter().collect()).await?;
        // Only consider the snapshot. Sessions created during the store read
        // validate their grant at initialization and on the next sweep.
        let mut bindings = self.bindings.lock().unwrap();
        for (id, grant, read_only) in sessions {
            if !live
                .get(&grant)
                .is_some_and(|&stored_read_only| read_only || !stored_read_only)
            {
                bindings.remove(&id);
            }
        }
        Ok(())
    }

    pub(super) async fn monitor_grants(self: Arc<Self>, runtime: Arc<OAuthRuntime>) {
        loop {
            // The timer also catches expiration and retirements committed by
            // another sql-mcp process sharing the OAuth store.
            tokio::select! {
                _ = runtime.grants_changed().notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(1)) => {},
            }
            if let Err(error) = self.retire_missing_grants(&runtime).await {
                eprintln!("[sql-mcp] checking MCP sessions for retired grants: {error:#}");
            }
        }
    }
}

/// rmcp can drain handlers for several seconds after its worker exits on
/// idle timeout, before calling close(). Retire SQL at EOF so no queued
/// call or later batch statement can start during that drain.
pub(super) struct OwnedTransport {
    worker: SessionTransport,
    idle_timeout: Option<Duration>,
    sql: CancellationToken,
}

impl Transport<RoleServer> for OwnedTransport {
    type Error = <SessionTransport as Transport<RoleServer>>::Error;

    fn send(
        &mut self,
        message: ServerJsonRpcMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.worker.send(message)
    }

    async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
        // rmcp 3 suspends its idle timer while a client awaits a response.
        // Keep enforcing our MCP inactivity limit during blocked SQL as well.
        let message = match self.idle_timeout {
            Some(limit) => tokio::time::timeout(limit, self.worker.receive())
                .await
                .ok()
                .flatten(),
            None => self.worker.receive().await,
        };
        if message.is_none() {
            self.sql.cancel();
            self.worker.cancel_token().cancel();
        }
        message
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        self.worker.close().await
    }
}

/// Hyper may slice the URI, ordinary headers and authentication header
/// from one allocation. Drop the entire head before queueing an MCP message.
/// Only a tool call needs the one-use login from the request extensions.
fn detach_http_head(mut msg: ClientJsonRpcMessage) -> ClientJsonRpcMessage {
    match &mut msg {
        ClientJsonRpcMessage::Request(req) => {
            let parts = req
                .request
                .extensions_mut()
                .remove::<http::request::Parts>();
            if let ClientRequest::CallToolRequest(call) = &mut req.request
                && let Some(login) =
                    parts.and_then(|mut p| p.extensions.remove::<super::RequestLogin>())
            {
                call.extensions_mut().insert(login);
            }
        }
        ClientJsonRpcMessage::Notification(notification) => {
            notification
                .notification
                .extensions_mut()
                .remove::<http::request::Parts>();
        }
        _ => {}
    }
    msg
}

impl SessionManager for OwnedSessions {
    type Error = <LocalSessionManager as SessionManager>::Error;
    type Transport = OwnedTransport;

    async fn create_session(&self) -> Result<(SessionId, Self::Transport), Self::Error> {
        let (principal, read_only, slot) = INITIALIZING
            .try_with(|init| {
                Some((
                    init.identity.principal.clone(),
                    init.identity.read_only,
                    init.slot.take()?,
                ))
            })
            .ok()
            .flatten()
            .ok_or_else(|| {
                SessionError::Io(std::io::Error::other("missing MCP session reservation"))
            })?;
        let (id, transport) = self.local.create_session().await?;
        let sql = INITIALIZING.with(|init| {
            init.cancel.get_or_init(|| transport.cancel_token());
            init.sql.clone()
        });
        self.bindings.lock().unwrap().insert(
            id.clone(),
            Binding {
                principal,
                read_only,
                transport: transport.cancel_token(),
                sql: sql.clone(),
                _slot: slot,
            },
        );
        Ok((
            id,
            OwnedTransport {
                worker: transport,
                idle_timeout: self.local.session_config.keep_alive,
                sql,
            },
        ))
    }

    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        // rmcp invokes this for explicit DELETE, initialization failure, and
        // worker exit (including idle timeout and cancellation).
        self.bindings.lock().unwrap().remove(id);
        self.local.close_session(id).await
    }

    async fn initialize_session(
        &self,
        id: &SessionId,
        msg: ClientJsonRpcMessage,
    ) -> Result<ServerJsonRpcMessage, Self::Error> {
        self.local
            .initialize_session(id, detach_http_head(msg))
            .await
    }

    async fn has_session(&self, id: &SessionId) -> Result<bool, Self::Error> {
        let bindings = self.bindings.lock().unwrap();
        Ok(bindings.get(id).and_then(Binding::active_owner).is_some())
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        msg: ClientJsonRpcMessage,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        self.local.create_stream(id, detach_http_head(msg)).await
    }

    async fn accept_message(
        &self,
        id: &SessionId,
        msg: ClientJsonRpcMessage,
    ) -> Result<(), Self::Error> {
        self.local.accept_message(id, detach_http_head(msg)).await
    }

    async fn create_standalone_stream(
        &self,
        id: &SessionId,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        self.local.create_standalone_stream(id).await
    }

    async fn resume(
        &self,
        id: &SessionId,
        last_event_id: String,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        self.local.resume(id, last_event_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_call_releases_shared_http_storage_before_dispatch() {
        use crate::http::RequestLogin;
        use crate::oauth::crypto::{SealedLogin, new_dek};
        use bytes::Bytes;
        let allocation: Arc<[u8]> = Arc::from(&b"session secret"[..]);
        let weak = Arc::downgrade(&allocation);
        let head = Bytes::from_owner(allocation);
        let mut request = http::Request::new(());
        request.headers_mut().insert(
            "mcp-session-id",
            http::HeaderValue::from_maybe_shared(head.slice(..7)).unwrap(),
        );
        drop(head);
        let owner = PrincipalKey::OAuthSession("owner".into());
        request.extensions_mut().insert(RequestLogin::new(
            owner.clone(),
            SealedLogin::oauth(new_dek(), vec![], "alice".into()),
        ));
        let mut msg: ClientJsonRpcMessage = serde_json::from_str(
            r#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"sql_exec"}}"#,
        )
        .unwrap();
        let ClientJsonRpcMessage::Request(req) = &mut msg else {
            panic!()
        };
        req.request.extensions_mut().insert(request.into_parts().0);
        assert!(weak.upgrade().is_some());
        let ClientJsonRpcMessage::Request(req) = detach_http_head(msg) else {
            panic!()
        };
        assert!(weak.upgrade().is_none());
        assert!(
            req.request
                .extensions()
                .get::<RequestLogin>()
                .unwrap()
                .take_for(&owner)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn abandoned_initialization_releases_the_worker_and_its_permit() {
        use crate::http::{SESSION_ID_HEADER, StreamableHttpServerConfig, StreamableHttpService};
        use bytes::Bytes;
        use http_body_util::Full;
        use tower_service::Service;

        struct Server;
        impl rmcp::ServerHandler for Server {}

        let mut sessions = OwnedSessions::new(None, 1);
        sessions.slots = Arc::new(Semaphore::new(1));
        let sessions = Arc::new(sessions);
        let mut service = StreamableHttpService::new(
            || Ok(Server),
            Arc::clone(&sessions),
            StreamableHttpServerConfig::default(),
        );
        let identity = Identity {
            principal: PrincipalKey::OAuthSession("test".into()),
            read_only: false,
        };
        let request = http::Request::post("http://localhost/")
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{
                "jsonrpc":"2.0","method":"initialize","id":1,
                "params":{"protocolVersion":"2025-06-18","capabilities":{},
                          "clientInfo":{"name":"test","version":"1"}}
            }"#,
            )))
            .unwrap();
        let pending = sessions
            .admit(identity, service.call(request))
            .await
            .unwrap();
        let response = pending.0.as_ref().unwrap();
        assert!(response.status().is_success(), "{}", response.status());
        let id = SessionId::from(response.headers()[SESSION_ID_HEADER].to_str().unwrap());
        assert!(sessions.has_session(&id).await.unwrap());
        // The client disconnects while the final grant check is pending.
        // The independently spawned rmcp worker has no idle timeout.
        let sql = pending.1.sql.clone();
        assert!(!sql.is_cancelled());
        drop(pending);
        assert!(sql.is_cancelled());
        let _slot = tokio::time::timeout(Duration::from_secs(2), sessions.slots.acquire())
            .await
            .expect("abandoned MCP session still owns the permit")
            .unwrap();
        assert!(!sessions.has_session(&id).await.unwrap());
    }

    #[tokio::test]
    async fn full_capacity_preserves_existing_sessions_until_close() {
        let mut sessions = OwnedSessions::new(None, 1);
        sessions.slots = Arc::new(Semaphore::new(1));
        let creator = PrincipalKey::ApiKey("first".into());
        let other = PrincipalKey::ApiKey("second".into());
        let identity = |principal| Identity {
            principal,
            read_only: false,
        };
        let (result, init) = sessions
            .admit(identity(creator.clone()), sessions.create_session())
            .await
            .unwrap();
        let (id, transport) = result.unwrap();
        init.commit();
        assert!(matches!(
            sessions.owner_check(&id, &creator),
            OwnerCheck::Match
        ));
        assert!(matches!(
            sessions.owner_check(&id, &other),
            OwnerCheck::Mismatch
        ));
        assert!(
            sessions
                .admit(identity(other.clone()), sessions.create_session())
                .await
                .is_none()
        );
        assert!(!transport.worker.cancel_token().is_cancelled());
        assert!(!transport.sql.is_cancelled());
        assert!(matches!(
            sessions.owner_check(&id, &creator),
            OwnerCheck::Match
        ));
        sessions.close_session(&id).await.unwrap();
        assert!(transport.worker.cancel_token().is_cancelled());
        assert!(transport.sql.is_cancelled());
        assert!(matches!(
            sessions.owner_check(&id, &creator),
            OwnerCheck::Unknown
        ));
        let (result, init) = sessions
            .admit(identity(other.clone()), sessions.create_session())
            .await
            .unwrap();
        let (next, next_transport) = result.unwrap();
        init.commit();
        assert!(matches!(
            sessions.owner_check(&next, &other),
            OwnerCheck::Match
        ));
        sessions.close_session(&next).await.unwrap();
        assert!(next_transport.worker.cancel_token().is_cancelled());
        assert!(sessions.bindings.lock().unwrap().is_empty());
    }
}
