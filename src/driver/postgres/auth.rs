//! Inspect the PostgreSQL authentication request before tokio-postgres
//! responds. The driver handles the exchange, including SCRAM verification.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Once};
use std::task::{Context, Poll};

use anyhow::{Context as _, Result, ensure};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_postgres::config::Host;
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Client, Connection};
use tokio_postgres_rustls::MakeRustlsConnect;

use super::ConnectionTask;
use crate::config::{Credentials, NetParams};
use crate::driver::OAuthLoginError;

const CLEARTEXT: u32 = 3;
const MD5: u32 = 5;
const SASL: u32 = 10;
const UNREAD: u32 = u32::MAX;

pub(in crate::driver) async fn verify_oauth(
    config: &NetParams,
    credentials: &Credentials,
    read_only: bool,
) -> Result<(), OAuthLoginError> {
    let (client, connection) = connect(config, credentials, true).await?;
    // Keep the temporary socket in this future so a timeout or browser
    // disconnect drops it, even during a privilege query.
    if read_only {
        tokio::select! {
            result = connection => {
                result.context("PostgreSQL sign-in connection failed")?;
                return Err(anyhow::anyhow!("PostgreSQL sign-in connection closed").into());
            }
            result = super::assert_read_only_client(&client) => {
                result.map_err(OAuthLoginError::ReadOnly)?;
            }
        }
    }
    Ok(())
}

/// Recheck the method on every socket, including new connections using OAuth.
pub(super) async fn connect(
    params: &NetParams,
    credentials: impl std::borrow::Borrow<Credentials>,
    oauth: bool,
) -> Result<(Client, ConnectionTask)> {
    let pg_config = super::connection_config(params, credentials.borrow());
    drop(credentials);
    let config = &pg_config;
    let auth = || {
        Arc::new(Authentication {
            oauth,
            require_scram: params.require_scram,
            method: AtomicU32::new(UNREAD),
        })
    };
    let tls = params.tls.then(|| super::build_tls(params)).transpose()?;
    let port = config.get_ports()[0];
    #[cfg(not(unix))]
    let Host::Tcp(host) = &config.get_hosts()[0];
    #[cfg(unix)]
    let host = match &config.get_hosts()[0] {
        Host::Tcp(host) => host,
        Host::Unix(dir) => {
            ensure!(tls.is_none(), "PostgreSQL TLS requires a hostname");
            let socket = tokio::net::UnixStream::connect(dir.join(format!(".s.PGSQL.{port}")))
                .await
                .context("connecting to the PostgreSQL database")?;
            return connect_plain(config, socket, auth()).await;
        }
    };
    // Preserve tokio-postgres address fallback for configured accounts.
    // For OAuth, only present a user's credentials to one connected peer.
    let addresses = tokio::net::lookup_host((host.as_str(), port))
        .await
        .context("resolving the PostgreSQL host")?;
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect(address).await {
            Err(error) => last_error = Some(error.into()),
            Ok(socket) => {
                let result = connect_tcp(config, host, socket, tls.as_ref(), auth()).await;
                match result {
                    Err(error) if !oauth => last_error = Some(error),
                    _ => return result,
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no PostgreSQL addresses found")))
        .context("failed to connect to the database")
}

async fn connect_tcp(
    config: &tokio_postgres::Config,
    host: &str,
    socket: TcpStream,
    tls: Option<&rustls::ClientConfig>,
    auth: Arc<Authentication>,
) -> Result<(Client, ConnectionTask)> {
    socket.set_nodelay(true).context("setting TCP_NODELAY")?;
    // connect_raw leaves the socket options to its caller.
    socket2::SockRef::from(&socket)
        .set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(config.get_keepalives_idle()))
        .context("enabling TCP keepalive")?;
    if let Some(tls) = tls {
        let connector = <MakeRustlsConnect as MakeTlsConnect<TcpStream>>::make_tls_connect(
            &mut MakeRustlsConnect::new(tls.clone()),
            host,
        )
        .context("building the PostgreSQL TLS connector")?;
        let (client, connection) = config
            .connect_raw(socket, ObservedTls(connector, Arc::clone(&auth)))
            .await
            .context("failed to connect to the database")?;
        verify_connected(config, client, connection, auth).await
    } else {
        connect_plain(config, socket, auth).await
    }
}

async fn connect_plain<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    config: &tokio_postgres::Config,
    socket: S,
    auth: Arc<Authentication>,
) -> Result<(Client, ConnectionTask)> {
    let (client, connection) = config
        .connect_raw(
            Observed::new(socket, Arc::clone(&auth)),
            tokio_postgres::NoTls,
        )
        .await
        .context("failed to connect to the database")?;
    verify_connected(config, client, connection, auth).await
}

async fn verify_connected<S, T>(
    config: &tokio_postgres::Config,
    client: Client,
    mut connection: Connection<S, T>,
    auth: Arc<Authentication>,
) -> Result<(Client, ConnectionTask)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let method = auth.method.load(Ordering::Relaxed);
    ensure!(
        !auth.require_scram || method == SASL,
        "PostgreSQL SCRAM authentication was not observed"
    );
    if !auth.oauth {
        return Ok((client, Box::pin(connection)));
    }
    // PostgreSQL can truncate a startup username to its identifier limit.
    // Check the login reported during startup, independent of any default
    // role, before binding this connection to the configured OAuth user.
    let username = config.get_user().context("missing OAuth user")?;
    ensure!(
        connection.parameter("session_authorization") == Some(username),
        "PostgreSQL did not confirm the configured OAuth login name"
    );
    match method {
        MD5 | SASL => {}
        CLEARTEXT => tokio::select! {
            result = &mut connection => {
                result.context("PostgreSQL authentication connection failed")?;
                anyhow::bail!("PostgreSQL authentication connection closed");
            }
            result = verify_cleartext_method(&client) => result?,
        },
        _ => anyhow::bail!("PostgreSQL did not request password authentication"),
    }
    Ok((client, Box::pin(connection)))
}

async fn verify_cleartext_method(client: &Client) -> Result<()> {
    // PAM and other methods can request a cleartext password without checking
    // it. SYSTEM_USER records the actual authentication method since PG 16.
    let row = client.query_one("SELECT SYSTEM_USER", &[]).await.context(
        "cleartext OAuth login needs PostgreSQL 16 or later to verify the authentication method",
    )?;
    let method: Option<String> = row.try_get(0)?;
    ensure!(
        method
            .as_deref()
            .and_then(|value| value.split_once(':'))
            .is_some_and(|(method, _)| method == "password"),
        "PostgreSQL did not use built-in password authentication"
    );
    Ok(())
}

struct Authentication {
    oauth: bool,
    require_scram: bool,
    method: AtomicU32,
}

impl Authentication {
    fn observe(&self, method: u32) -> io::Result<()> {
        if method == CLEARTEXT {
            static WARN: Once = Once::new();
            WARN.call_once(|| eprintln!(
                "[sql-mcp] WARNING: PostgreSQL requested cleartext password authentication. \
                 Even with TLS, tokio-postgres can retain the password in a connection buffer. \
                 Prefer SCRAM-SHA-256. See https://www.postgresql.org/docs/current/auth-password.html"
            ));
        }
        // tokio-postgres supports only SCRAM-SHA-256 and SCRAM-SHA-256-PLUS
        // for SASL. Reject other challenges before the driver can answer.
        if self.require_scram && method != SASL {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "require_scram is enabled but PostgreSQL did not request SCRAM authentication",
            ));
        }
        self.method.store(method, Ordering::Relaxed);
        Ok(())
    }
}

struct ObservedTls<T>(T, Arc<Authentication>);

impl<S, T> TlsConnect<S> for ObservedTls<T>
where
    S: Send + 'static,
    T: TlsConnect<S> + Send + 'static,
    T::Future: Send,
{
    type Stream = Observed<T::Stream>;
    type Error = T::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move { Ok(Observed::new(self.0.connect(stream).await?, self.1)) })
    }
}

struct Observed<S> {
    stream: S,
    auth: Arc<Authentication>,
    header: [u8; 9],
    filled: usize,
}

impl<S> Observed<S> {
    fn new(stream: S, auth: Arc<Authentication>) -> Self {
        Self {
            stream,
            auth,
            header: [0; 9],
            filled: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Observed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let previous_len = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        let data = &buf.filled()[previous_len..];
        let start = self.filled;
        let used = data.len().min(self.header.len() - start);
        if used > 0 {
            self.header[start..start + used].copy_from_slice(&data[..used]);
            self.filled += used;
            // AuthenticationRequest is 'R', then network-order message length
            // and authentication code. The driver validates the full message.
            if self.filled == self.header.len() && self.header[0] == b'R' {
                let method = u32::from_be_bytes(self.header[5..9].try_into().unwrap());
                if let Err(error) = self.auth.observe(method) {
                    buf.set_filled(previous_len);
                    return Poll::Ready(Err(error));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Observed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl<S: TlsStream + Unpin> TlsStream for Observed<S> {
    fn channel_binding(&self) -> ChannelBinding {
        self.stream.channel_binding()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn require_scram_refuses_other_challenges_before_any_reply() {
        for method in [0u32, CLEARTEXT, MD5] {
            let (mut server, client) = tokio::io::duplex(512);
            let auth = Arc::new(Authentication {
                oauth: false,
                require_scram: true,
                method: AtomicU32::new(UNREAD),
            });
            let mut config = tokio_postgres::Config::new();
            config
                .user("alice")
                .password("private")
                .ssl_mode(tokio_postgres::config::SslMode::Disable);
            let peer = async {
                let len = server.read_u32().await.unwrap();
                let mut startup = vec![0; len as usize - 4];
                server.read_exact(&mut startup).await.unwrap();
                server.write_u8(b'R').await.unwrap();
                server
                    .write_u32(if method == MD5 { 12 } else { 8 })
                    .await
                    .unwrap();
                // Split the header across reads.
                tokio::task::yield_now().await;
                server.write_u32(method).await.unwrap();
                if method == MD5 {
                    server.write_all(b"salt").await.unwrap();
                }
                server.shutdown().await.unwrap();
                let mut reply = Vec::new();
                server.read_to_end(&mut reply).await.unwrap();
                assert!(reply.is_empty());
            };
            let (result, ()) = tokio::join!(connect_plain(&config, client, auth), peer);
            let error = result.err().expect("non-SCRAM login was accepted");
            assert!(format!("{error:#}").contains("require_scram"), "{error:#}");
        }
    }

    #[tokio::test]
    async fn observes_authentication_code_even_when_the_header_is_split() {
        for method in [0u32, CLEARTEXT, MD5, SASL] {
            let (mut server, client) = tokio::io::duplex(9);
            let observed = Arc::new(Authentication {
                oauth: true,
                require_scram: false,
                method: AtomicU32::new(UNREAD),
            });
            let mut client = Observed::new(client, Arc::clone(&observed));
            server.write_all(&[b'R', 0, 0, 0, 8]).await.unwrap();
            let mut prefix = [0; 5];
            client.read_exact(&mut prefix).await.unwrap();
            assert_eq!(observed.method.load(Ordering::Relaxed), UNREAD);

            server.write_all(&method.to_be_bytes()).await.unwrap();
            let mut code = [0; 4];
            client.read_exact(&mut code).await.unwrap();
            assert_eq!(observed.method.load(Ordering::Relaxed), method);
        }
    }
}
