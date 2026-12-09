use crate::socks5::{Socks5Endpoint, Socks5Host};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, timeout_at};
use url::Host;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Socks5Destination {
    Domain { host: String, port: u16 },
    Ipv4 { address: Ipv4Addr, port: u16 },
    Ipv6 { address: Ipv6Addr, port: u16 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Socks5ConnectError {
    InvalidDestination,
    ProxyDns,
    ProxyConnection,
    TimedOut,
    InvalidResponse,
    NoAcceptableMethods,
    AuthenticationMethodMismatch,
    AuthenticationRejected,
    ProxyRejected(u8),
}

impl fmt::Display for Socks5ConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDestination => formatter.write_str("目标地址无效。"),
            Self::ProxyDns => formatter.write_str("代理主机 DNS 查询失败。"),
            Self::ProxyConnection => formatter.write_str("无法连接到 SOCKS5 代理。"),
            Self::TimedOut => formatter.write_str("SOCKS5 连接超过时限。"),
            Self::InvalidResponse => formatter.write_str("SOCKS5 代理返回了无效响应。"),
            Self::NoAcceptableMethods => formatter.write_str("SOCKS5 代理没有接受可用的认证方式。"),
            Self::AuthenticationMethodMismatch => {
                formatter.write_str("SOCKS5 代理选择了与配置不符的认证方式。")
            }
            Self::AuthenticationRejected => formatter.write_str("SOCKS5 代理拒绝了用户名或密码。"),
            Self::ProxyRejected(code) => {
                write!(formatter, "SOCKS5 代理拒绝了目标连接，错误码 {code}。")
            }
        }
    }
}

impl std::error::Error for Socks5ConnectError {}

pub async fn connect_socks5(
    endpoint: &Socks5Endpoint,
    destination: Socks5Destination,
    timeout: Duration,
) -> Result<TcpStream, Socks5ConnectError> {
    validate_destination(&destination)?;
    if timeout.is_zero() {
        return Err(Socks5ConnectError::TimedOut);
    }

    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(Socks5ConnectError::TimedOut)?;
    timeout_at(
        deadline,
        connect_socks5_before_deadline(endpoint, destination, deadline),
    )
    .await
    .map_err(|_| Socks5ConnectError::TimedOut)?
}

async fn connect_socks5_before_deadline(
    endpoint: &Socks5Endpoint,
    destination: Socks5Destination,
    deadline: Instant,
) -> Result<TcpStream, Socks5ConnectError> {
    let mut stream = connect_to_proxy(endpoint, deadline).await?;
    negotiate_authentication(endpoint, &mut stream).await?;
    send_connect_request(destination, &mut stream).await?;
    read_connect_response(&mut stream).await?;
    Ok(stream)
}

async fn connect_to_proxy(
    endpoint: &Socks5Endpoint,
    deadline: Instant,
) -> Result<TcpStream, Socks5ConnectError> {
    let addresses = match endpoint.host() {
        Socks5Host::Domain(host) => {
            let resolved = timeout_at(deadline, lookup_host((host.as_str(), endpoint.port())))
                .await
                .map_err(|_| Socks5ConnectError::TimedOut)?
                .map_err(|_| Socks5ConnectError::ProxyDns)?
                .collect::<Vec<_>>();
            if resolved.is_empty() {
                return Err(Socks5ConnectError::ProxyDns);
            }
            resolved
        }
        Socks5Host::Ipv4(address) => {
            vec![SocketAddr::new(IpAddr::V4(*address), endpoint.port())]
        }
        Socks5Host::Ipv6(address) => {
            vec![SocketAddr::new(IpAddr::V6(*address), endpoint.port())]
        }
    };

    for (index, address) in addresses.iter().copied().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Socks5ConnectError::TimedOut);
        }

        let addresses_left = (addresses.len() - index) as u32;
        let attempt_timeout = remaining / addresses_left;
        match timeout_at(
            Instant::now() + attempt_timeout,
            TcpStream::connect(address),
        )
        .await
        {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(_)) if index + 1 < addresses.len() => continue,
            Ok(Err(_)) => return Err(Socks5ConnectError::ProxyConnection),
            Err(_) if index + 1 < addresses.len() => continue,
            Err(_) => return Err(Socks5ConnectError::TimedOut),
        }
    }

    Err(Socks5ConnectError::ProxyConnection)
}

async fn negotiate_authentication(
    endpoint: &Socks5Endpoint,
    stream: &mut TcpStream,
) -> Result<(), Socks5ConnectError> {
    let offered_method = if endpoint.has_authentication() {
        stream
            .write_all(&[5, 1, 2])
            .await
            .map_err(|_| Socks5ConnectError::ProxyConnection)?;
        2
    } else {
        stream
            .write_all(&[5, 1, 0])
            .await
            .map_err(|_| Socks5ConnectError::ProxyConnection)?;
        0
    };

    let mut method_response = [0_u8; 2];
    stream
        .read_exact(&mut method_response)
        .await
        .map_err(|_| Socks5ConnectError::InvalidResponse)?;
    if method_response[0] != 5 {
        return Err(Socks5ConnectError::InvalidResponse);
    }
    if method_response[1] == 0xff {
        return Err(Socks5ConnectError::NoAcceptableMethods);
    }
    if method_response[1] != offered_method {
        return Err(Socks5ConnectError::AuthenticationMethodMismatch);
    }

    if offered_method == 2 {
        send_user_password_authentication(endpoint, stream).await?;
    }

    Ok(())
}

async fn send_user_password_authentication(
    endpoint: &Socks5Endpoint,
    stream: &mut TcpStream,
) -> Result<(), Socks5ConnectError> {
    let username = endpoint
        .username()
        .ok_or(Socks5ConnectError::AuthenticationMethodMismatch)?;
    let password = endpoint
        .password()
        .ok_or(Socks5ConnectError::AuthenticationMethodMismatch)?;
    let username_length =
        u8::try_from(username.len()).map_err(|_| Socks5ConnectError::InvalidDestination)?;
    let password_length =
        u8::try_from(password.len()).map_err(|_| Socks5ConnectError::InvalidDestination)?;

    let mut request = Zeroizing::new(Vec::with_capacity(username.len() + password.len() + 3));
    request.push(1);
    request.push(username_length);
    request.extend_from_slice(username.as_bytes());
    request.push(password_length);
    request.extend_from_slice(password.as_bytes());
    stream
        .write_all(request.as_slice())
        .await
        .map_err(|_| Socks5ConnectError::ProxyConnection)?;

    let mut response = [0_u8; 2];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|_| Socks5ConnectError::InvalidResponse)?;
    if response[0] != 1 {
        return Err(Socks5ConnectError::InvalidResponse);
    }
    if response[1] != 0 {
        return Err(Socks5ConnectError::AuthenticationRejected);
    }

    Ok(())
}

async fn send_connect_request(
    destination: Socks5Destination,
    stream: &mut TcpStream,
) -> Result<(), Socks5ConnectError> {
    let mut request = Vec::with_capacity(4 + 1 + 255 + 2);
    request.extend_from_slice(&[5, 1, 0]);

    match destination {
        Socks5Destination::Domain { host, port } => {
            match Host::parse(&host).map_err(|_| Socks5ConnectError::InvalidDestination)? {
                Host::Domain(host) if host.len() <= u8::MAX.into() => {
                    request.push(3);
                    request.push(host.len() as u8);
                    request.extend_from_slice(host.as_bytes());
                    request.extend_from_slice(&port.to_be_bytes());
                }
                Host::Ipv4(address) => {
                    request.push(1);
                    request.extend_from_slice(&address.octets());
                    request.extend_from_slice(&port.to_be_bytes());
                }
                Host::Ipv6(address) => {
                    request.push(4);
                    request.extend_from_slice(&address.octets());
                    request.extend_from_slice(&port.to_be_bytes());
                }
                Host::Domain(_) => return Err(Socks5ConnectError::InvalidDestination),
            }
        }
        Socks5Destination::Ipv4 { address, port } => {
            request.push(1);
            request.extend_from_slice(&address.octets());
            request.extend_from_slice(&port.to_be_bytes());
        }
        Socks5Destination::Ipv6 { address, port } => {
            request.push(4);
            request.extend_from_slice(&address.octets());
            request.extend_from_slice(&port.to_be_bytes());
        }
    }

    stream
        .write_all(&request)
        .await
        .map_err(|_| Socks5ConnectError::ProxyConnection)
}

async fn read_connect_response(stream: &mut TcpStream) -> Result<(), Socks5ConnectError> {
    let mut response = [0_u8; 4];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|_| Socks5ConnectError::InvalidResponse)?;
    if response[0] != 5 || response[2] != 0 {
        return Err(Socks5ConnectError::InvalidResponse);
    }
    if response[1] != 0 {
        return Err(Socks5ConnectError::ProxyRejected(response[1]));
    }

    match response[3] {
        1 => discard_exact(stream, 4).await?,
        3 => {
            let mut length = [0_u8; 1];
            stream
                .read_exact(&mut length)
                .await
                .map_err(|_| Socks5ConnectError::InvalidResponse)?;
            discard_exact(stream, usize::from(length[0])).await?;
        }
        4 => discard_exact(stream, 16).await?,
        _ => return Err(Socks5ConnectError::InvalidResponse),
    }
    discard_exact(stream, 2).await
}

async fn discard_exact(stream: &mut TcpStream, length: usize) -> Result<(), Socks5ConnectError> {
    let mut ignored = vec![0_u8; length];
    stream
        .read_exact(&mut ignored)
        .await
        .map(|_| ())
        .map_err(|_| Socks5ConnectError::InvalidResponse)
}

fn validate_destination(destination: &Socks5Destination) -> Result<(), Socks5ConnectError> {
    let port = match destination {
        Socks5Destination::Domain { port, .. }
        | Socks5Destination::Ipv4 { port, .. }
        | Socks5Destination::Ipv6 { port, .. } => *port,
    };
    if port == 0 {
        return Err(Socks5ConnectError::InvalidDestination);
    }

    if let Socks5Destination::Domain { host, .. } = destination {
        match Host::parse(host).map_err(|_| Socks5ConnectError::InvalidDestination)? {
            Host::Domain(domain) if domain.len() <= u8::MAX.into() => {}
            Host::Ipv4(_) | Host::Ipv6(_) => {}
            Host::Domain(_) => return Err(Socks5ConnectError::InvalidDestination),
        }
    }

    Ok(())
}
