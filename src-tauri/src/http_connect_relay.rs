use crate::health::HealthState;
use crate::socks5::Socks5Endpoint;
use crate::socks5_transport::{Socks5ConnectError, Socks5Destination, connect_socks5};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout_at};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const MAX_ACTIVE_SESSIONS: usize = 64;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const PROXY_USERNAME: &str = "claudeenv";

pub struct HttpConnectRelay {
    local_addr: SocketAddr,
    access_token: Zeroizing<String>,
    shutdown_sender: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpConnectRelayError {
    InvalidTimeout,
    TokenGenerationFailed,
    BindFailed,
    ShutdownFailed,
}

impl fmt::Display for HttpConnectRelayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidTimeout => "HTTP 中继超时时间必须大于零。",
            Self::TokenGenerationFailed => "无法生成 HTTP 中继访问凭据。",
            Self::BindFailed => "无法启动本机 HTTP 中继。",
            Self::ShutdownFailed => "本机 HTTP 中继未能正常停止。",
        })
    }
}

impl std::error::Error for HttpConnectRelayError {}

impl HttpConnectRelay {
    pub async fn start(
        health: watch::Receiver<HealthState>,
        endpoint: Arc<Socks5Endpoint>,
        connect_timeout: Duration,
        header_timeout: Duration,
    ) -> Result<Self, HttpConnectRelayError> {
        if connect_timeout.is_zero() || header_timeout.is_zero() {
            return Err(HttpConnectRelayError::InvalidTimeout);
        }

        let mut random_bytes = Zeroizing::new([0_u8; 32]);
        getrandom::fill(random_bytes.as_mut())
            .map_err(|_| HttpConnectRelayError::TokenGenerationFailed)?;
        let access_token = Zeroizing::new(URL_SAFE_NO_PAD.encode(random_bytes.as_slice()));
        random_bytes.zeroize();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| HttpConnectRelayError::BindFailed)?;
        let local_addr = listener
            .local_addr()
            .map_err(|_| HttpConnectRelayError::BindFailed)?;
        let (shutdown_sender, shutdown_receiver) = oneshot::channel();
        let task = tokio::spawn(run_listener(
            listener,
            endpoint,
            Arc::new(access_token.clone()),
            connect_timeout,
            header_timeout,
            health,
            shutdown_receiver,
        ));

        Ok(Self {
            local_addr,
            access_token,
            shutdown_sender: Some(shutdown_sender),
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn proxy_url(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "http://{PROXY_USERNAME}:{}@{}",
            self.access_token.as_str(),
            self.local_addr
        ))
    }

    pub async fn shutdown(mut self) -> Result<(), HttpConnectRelayError> {
        self.signal_shutdown();
        if let Some(mut task) = self.task.take() {
            match tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut task).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(HttpConnectRelayError::ShutdownFailed),
                Err(_) => {
                    task.abort();
                    return Err(HttpConnectRelayError::ShutdownFailed);
                }
            }
        }
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    fn signal_shutdown(&mut self) {
        if let Some(sender) = self.shutdown_sender.take() {
            let _ = sender.send(());
        }
    }
}

impl Drop for HttpConnectRelay {
    fn drop(&mut self) {
        self.signal_shutdown();
    }
}

async fn run_listener(
    listener: TcpListener,
    endpoint: Arc<Socks5Endpoint>,
    access_token: Arc<Zeroizing<String>>,
    connect_timeout: Duration,
    header_timeout: Duration,
    mut health: watch::Receiver<HealthState>,
    mut shutdown_receiver: oneshot::Receiver<()>,
) {
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut shutdown_receiver => break,
            accepted = listener.accept() => {
                let Ok((client, peer_addr)) = accepted else {
                    break;
                };
                if !peer_addr.ip().is_loopback() {
                    drop(client);
                    continue;
                }
                if *health.borrow() != HealthState::Protected { drop(client); continue; }
                if sessions.len() >= MAX_ACTIVE_SESSIONS {
                    drop(client);
                    continue;
                }

                let endpoint = Arc::clone(&endpoint);
                let access_token = Arc::clone(&access_token);
                let session_health = health.clone();
                sessions.spawn(async move {
                    serve_client(client, endpoint, access_token, connect_timeout, header_timeout, session_health).await;
                });
            }
            _ = sessions.join_next(), if !sessions.is_empty() => {}
        }
    }

    sessions.abort_all();
    while sessions.join_next().await.is_some() {}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClientRequestError {
    Unauthorized,
    InvalidRequest,
    HeaderTimedOut,
}

async fn serve_client(
    mut client: TcpStream,
    endpoint: Arc<Socks5Endpoint>,
    access_token: Arc<Zeroizing<String>>,
    connect_timeout: Duration,
    header_timeout: Duration,
    mut health: watch::Receiver<HealthState>,
) {
    let header_deadline = Instant::now() + header_timeout;
    let header_result = tokio::select! { result = read_connect_headers(&mut client, header_deadline) => result, _ = wait_until_unprotected(&mut health) => return };
    if *health.borrow() != HealthState::Protected {
        return;
    }
    let (headers, prefetched) = match header_result {
        Ok(parsed) => parsed,
        Err(ClientRequestError::Unauthorized) => {
            write_client_error(&mut client, 407, "Proxy Authentication Required").await;
            return;
        }
        Err(ClientRequestError::HeaderTimedOut) => {
            write_client_error(&mut client, 408, "Request Timeout").await;
            return;
        }
        Err(ClientRequestError::InvalidRequest) => {
            write_client_error(&mut client, 400, "Bad Request").await;
            return;
        }
    };

    let destination = match parse_http_connect(&headers, access_token.as_str()) {
        Ok(destination) => destination,
        Err(ClientRequestError::Unauthorized) => {
            write_client_error(&mut client, 407, "Proxy Authentication Required").await;
            return;
        }
        Err(ClientRequestError::HeaderTimedOut) => unreachable!(),
        Err(ClientRequestError::InvalidRequest) => {
            write_client_error(&mut client, 400, "Bad Request").await;
            return;
        }
    };

    let upstream_result = tokio::select! { result = connect_socks5(&endpoint, destination, connect_timeout) => result, _ = wait_until_unprotected(&mut health) => return };
    if *health.borrow() != HealthState::Protected {
        return;
    }
    let mut upstream = match upstream_result {
        Ok(upstream) => upstream,
        Err(Socks5ConnectError::TimedOut) => {
            write_client_error(&mut client, 504, "Gateway Timeout").await;
            return;
        }
        Err(_) => {
            write_client_error(&mut client, 502, "Bad Gateway").await;
            return;
        }
    };

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    if !prefetched.is_empty() && upstream.write_all(&prefetched).await.is_err() {
        return;
    }

    tokio::select! { _ = copy_bidirectional(&mut client, &mut upstream) => {}, _ = wait_until_unprotected(&mut health) => {} }
}

async fn wait_until_unprotected(health: &mut watch::Receiver<HealthState>) {
    loop {
        if *health.borrow() != HealthState::Protected {
            return;
        }
        if health.changed().await.is_err() {
            return;
        }
    }
}

async fn read_connect_headers(
    client: &mut TcpStream,
    deadline: Instant,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), ClientRequestError> {
    let mut reader = BufReader::with_capacity(1024, client);
    let mut headers = Zeroizing::new(Vec::with_capacity(1024));

    loop {
        let available = timeout_at(deadline, reader.fill_buf())
            .await
            .map_err(|_| ClientRequestError::HeaderTimedOut)?
            .map_err(|_| ClientRequestError::InvalidRequest)?;
        if available.is_empty() {
            return Err(ClientRequestError::InvalidRequest);
        }

        let bytes_read = available.len();
        headers.extend_from_slice(available);
        reader.consume(bytes_read);

        if let Some(header_end) = find_header_end(&headers) {
            let header_end = header_end + 4;
            if header_end > MAX_HTTP_HEADER_BYTES {
                return Err(ClientRequestError::InvalidRequest);
            }
            let prefetched = headers[header_end..].to_vec();
            headers.truncate(header_end);
            return Ok((headers, prefetched));
        }

        if headers.len() > MAX_HTTP_HEADER_BYTES {
            return Err(ClientRequestError::InvalidRequest);
        }
    }
}

fn find_header_end(headers: &[u8]) -> Option<usize> {
    headers.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_http_connect(
    headers: &[u8],
    access_token: &str,
) -> Result<Socks5Destination, ClientRequestError> {
    let request = std::str::from_utf8(headers).map_err(|_| ClientRequestError::InvalidRequest)?;
    let request = request
        .strip_suffix("\r\n\r\n")
        .ok_or(ClientRequestError::InvalidRequest)?;
    let mut lines = request.split("\r\n");
    let request_line = lines.next().ok_or(ClientRequestError::InvalidRequest)?;
    let mut request_parts = request_line.split(' ');
    if request_parts.next() != Some("CONNECT") {
        return Err(ClientRequestError::InvalidRequest);
    }
    let authority = request_parts
        .next()
        .ok_or(ClientRequestError::InvalidRequest)?;
    let version = request_parts
        .next()
        .ok_or(ClientRequestError::InvalidRequest)?;
    if request_parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(ClientRequestError::InvalidRequest);
    }

    let mut proxy_authorization = None;
    let mut host_header = None;
    for line in lines {
        if line.is_empty() || line.starts_with([' ', '\t']) {
            return Err(ClientRequestError::InvalidRequest);
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(ClientRequestError::InvalidRequest)?;
        if name.is_empty()
            || name
                .chars()
                .any(|character| !character.is_ascii_alphanumeric() && character != '-')
            || value.chars().any(char::is_control)
        {
            return Err(ClientRequestError::InvalidRequest);
        }

        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(ClientRequestError::InvalidRequest);
        }
        if name.eq_ignore_ascii_case("proxy-authorization") {
            if proxy_authorization.is_some() {
                return Err(ClientRequestError::InvalidRequest);
            }
            proxy_authorization = Some(value.trim());
        }
        if name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err(ClientRequestError::InvalidRequest);
            }
            host_header = Some(value.trim());
        }
    }

    let authorization = proxy_authorization.ok_or(ClientRequestError::Unauthorized)?;
    validate_proxy_authorization(authorization, access_token)?;
    let destination = parse_connect_destination(authority)?;
    let Some(host_header) = host_header else {
        return if version == "HTTP/1.1" {
            Err(ClientRequestError::InvalidRequest)
        } else {
            Ok(destination)
        };
    };
    if parse_connect_destination(host_header)? != destination {
        return Err(ClientRequestError::InvalidRequest);
    }
    Ok(destination)
}

fn validate_proxy_authorization(
    authorization: &str,
    access_token: &str,
) -> Result<(), ClientRequestError> {
    let (scheme, encoded_credentials) = authorization
        .split_once(' ')
        .ok_or(ClientRequestError::Unauthorized)?;
    let encoded_credentials = encoded_credentials.trim_start_matches(' ');
    if !scheme.eq_ignore_ascii_case("basic") || encoded_credentials.is_empty() {
        return Err(ClientRequestError::Unauthorized);
    }

    let credentials = Zeroizing::new(
        STANDARD
            .decode(encoded_credentials)
            .map_err(|_| ClientRequestError::Unauthorized)?,
    );
    let expected = Zeroizing::new(format!("{PROXY_USERNAME}:{access_token}"));
    if !bool::from(credentials.as_slice().ct_eq(expected.as_bytes())) {
        return Err(ClientRequestError::Unauthorized);
    }

    Ok(())
}

fn parse_connect_destination(authority: &str) -> Result<Socks5Destination, ClientRequestError> {
    if authority.is_empty() || authority.chars().any(char::is_whitespace) || authority.contains('@')
    {
        return Err(ClientRequestError::InvalidRequest);
    }

    let url = Url::parse(&format!("socks5://{authority}"))
        .map_err(|_| ClientRequestError::InvalidRequest)?;
    if url.query().is_some() || url.fragment().is_some() || !url.path().is_empty() {
        return Err(ClientRequestError::InvalidRequest);
    }

    let port = url.port().ok_or(ClientRequestError::InvalidRequest)?;
    if port == 0 {
        return Err(ClientRequestError::InvalidRequest);
    }

    match url.host().ok_or(ClientRequestError::InvalidRequest)? {
        Host::Domain(host) => {
            match Host::parse(host).map_err(|_| ClientRequestError::InvalidRequest)? {
                Host::Domain(host) => Ok(Socks5Destination::Domain { host, port }),
                Host::Ipv4(address) => Ok(Socks5Destination::Ipv4 { address, port }),
                Host::Ipv6(address) => Ok(Socks5Destination::Ipv6 { address, port }),
            }
        }
        Host::Ipv4(address) => Ok(Socks5Destination::Ipv4 { address, port }),
        Host::Ipv6(address) => Ok(Socks5Destination::Ipv6 { address, port }),
    }
}

async fn write_client_error(client: &mut TcpStream, status: u16, reason: &str) {
    let response = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n\r\n");
    let _ = client.write_all(response.as_bytes()).await;
}
