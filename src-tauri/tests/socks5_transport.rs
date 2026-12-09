use claudeenv_core::socks5::parse_socks5_endpoint;
use claudeenv_core::socks5_transport::{Socks5ConnectError, Socks5Destination, connect_socks5};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;
use tokio::io::AsyncReadExt;

fn mock_socks5_server(
    handler: impl FnOnce(TcpStream) + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        handler(stream);
    });
    (address, worker)
}

fn read_socks5_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(&header[..3], &[5, 1, 0]);

    let mut address_length_prefix = Vec::new();
    let address_length = match header[3] {
        1 => 4,
        3 => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).unwrap();
            address_length_prefix.push(length[0]);
            usize::from(length[0])
        }
        4 => 16,
        other => panic!("unexpected SOCKS5 address type {other}"),
    };
    let mut remaining = vec![0; address_length + 2];
    stream.read_exact(&mut remaining).unwrap();
    [header.to_vec(), address_length_prefix, remaining].concat()
}

fn read_domain_request(stream: &mut TcpStream) -> (String, u16) {
    let request = read_socks5_request(stream);
    assert_eq!(request[3], 3);
    let host_length = usize::from(request[4]);
    let host = String::from_utf8(request[5..5 + host_length].to_vec()).unwrap();
    let port = u16::from_be_bytes([request[5 + host_length], request[6 + host_length]]);
    (host, port)
}

fn accept_ipv4_connection(stream: &mut TcpStream) {
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
}

fn proxy_endpoint(
    address: SocketAddr,
    authenticated: bool,
) -> claudeenv_core::socks5::Socks5Endpoint {
    let credentials = if authenticated { "client:secret@" } else { "" };
    parse_socks5_endpoint(&format!("socks5://{credentials}{address}")).unwrap()
}

#[tokio::test]
async fn connects_with_rfc1929_auth_and_sends_destination_dns_to_the_proxy() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        stream.write_all(&[5, 2]).unwrap();

        let mut auth_header = [0_u8; 2];
        stream.read_exact(&mut auth_header).unwrap();
        assert_eq!(auth_header, [1, 6]);
        let mut auth_tail = [0_u8; 13];
        stream.read_exact(&mut auth_tail).unwrap();
        assert_eq!(&auth_tail[..6], b"client");
        assert_eq!(auth_tail[6], 6);
        assert_eq!(&auth_tail[7..], b"secret");
        stream.write_all(&[1, 0]).unwrap();

        assert_eq!(
            read_domain_request(&mut stream),
            ("api.anthropic.com".to_owned(), 443)
        );
        accept_ipv4_connection(&mut stream);
        stream.write_all(b"connected").unwrap();
    });

    let mut tunnel = connect_socks5(
        &proxy_endpoint(proxy_address, true),
        Socks5Destination::Domain {
            host: "api.anthropic.com".to_owned(),
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let mut response = [0_u8; 9];
    tunnel.read_exact(&mut response).await.unwrap();

    assert_eq!(&response, b"connected");
    server.join().unwrap();
}

#[tokio::test]
async fn decodes_percent_encoded_credentials_before_rfc1929_authentication() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        stream.write_all(&[5, 2]).unwrap();

        let mut auth_header = [0_u8; 2];
        stream.read_exact(&mut auth_header).unwrap();
        assert_eq!(auth_header, [1, 13]);
        let mut username = [0_u8; 13];
        stream.read_exact(&mut username).unwrap();
        assert_eq!(&username, b"client@region");
        let mut password_length = [0_u8; 1];
        stream.read_exact(&mut password_length).unwrap();
        assert_eq!(password_length, [10]);
        let mut password = [0_u8; 10];
        stream.read_exact(&mut password).unwrap();
        assert_eq!(&password, b"p:@ss%word");
        stream.write_all(&[1, 0]).unwrap();

        read_socks5_request(&mut stream);
        accept_ipv4_connection(&mut stream);
    });
    let endpoint = parse_socks5_endpoint(&format!(
        "socks5://client%40region:p%3A%40ss%25word@{proxy_address}"
    ))
    .unwrap();

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Domain {
            host: "api.anthropic.com".to_owned(),
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(result.is_ok());
    server.join().unwrap();
}

#[tokio::test]
async fn refuses_password_auth_when_the_proxy_does_not_select_it() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[5, 0]).unwrap();
    });

    let result = connect_socks5(
        &proxy_endpoint(proxy_address, true),
        Socks5Destination::Domain {
            host: "api.anthropic.com".to_owned(),
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(matches!(
        result,
        Err(Socks5ConnectError::AuthenticationMethodMismatch)
    ));
    server.join().unwrap();
}

#[tokio::test]
async fn reports_rejected_proxy_credentials_without_exposing_them() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[5, 2]).unwrap();

        let mut auth = [0_u8; 15];
        stream.read_exact(&mut auth).unwrap();
        stream.write_all(&[1, 1]).unwrap();
    });

    let result = connect_socks5(
        &proxy_endpoint(proxy_address, true),
        Socks5Destination::Domain {
            host: "api.anthropic.com".to_owned(),
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(matches!(
        result,
        Err(Socks5ConnectError::AuthenticationRejected)
    ));
    assert!(!format!("{result:?}").contains("secret"));
    server.join().unwrap();
}

#[tokio::test]
async fn keeps_an_unauthenticated_proxy_on_the_no_auth_method() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).unwrap();
        assert_eq!(read_socks5_request(&mut stream)[3], 1);
        accept_ipv4_connection(&mut stream);
    });
    let endpoint = proxy_endpoint(proxy_address, false);

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Ipv4 {
            address: Ipv4Addr::new(203, 0, 113, 25),
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(result.is_ok());
    server.join().unwrap();
}

#[tokio::test]
async fn sends_ipv6_destinations_to_the_proxy_without_local_resolution() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[5, 0]).unwrap();
        let request = read_socks5_request(&mut stream);
        let expected_address: Ipv6Addr = "2001:db8::53".parse().unwrap();
        assert_eq!(request[3], 4);
        assert_eq!(&request[4..20], &expected_address.octets());
        assert_eq!(&request[20..22], &[1, 187]);
        accept_ipv4_connection(&mut stream);
    });
    let endpoint = proxy_endpoint(proxy_address, false);
    let destination_address = "2001:db8::53".parse().unwrap();

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Ipv6 {
            address: destination_address,
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(result.is_ok());
    server.join().unwrap();
}

#[tokio::test]
async fn reports_the_proxy_reply_when_the_destination_cannot_be_reached() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[5, 0]).unwrap();
        read_socks5_request(&mut stream);
        stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    });
    let endpoint = proxy_endpoint(proxy_address, false);

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Ipv4 {
            address: Ipv4Addr::new(203, 0, 113, 25),
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(matches!(result, Err(Socks5ConnectError::ProxyRejected(5))));
    server.join().unwrap();
}

#[tokio::test]
async fn rejects_malformed_connect_reply_headers() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[5, 0]).unwrap();
        read_socks5_request(&mut stream);
        stream.write_all(&[5, 0, 1, 9]).unwrap();
    });
    let endpoint = proxy_endpoint(proxy_address, false);

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Ipv4 {
            address: Ipv4Addr::new(203, 0, 113, 25),
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(matches!(result, Err(Socks5ConnectError::InvalidResponse)));
    server.join().unwrap();
}

#[tokio::test]
async fn rejects_truncated_connect_reply_addresses() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[5, 0]).unwrap();
        read_socks5_request(&mut stream);
        stream.write_all(&[5, 0, 0, 1, 127, 0]).unwrap();
    });
    let endpoint = proxy_endpoint(proxy_address, false);

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Ipv4 {
            address: Ipv4Addr::new(203, 0, 113, 25),
            port: 443,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(matches!(result, Err(Socks5ConnectError::InvalidResponse)));
    server.join().unwrap();
}

#[tokio::test]
async fn closes_a_stalled_handshake_when_its_deadline_expires() {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        thread::sleep(Duration::from_millis(250));
        let _ = stream.write_all(&[5, 0]);
    });
    let endpoint = proxy_endpoint(proxy_address, false);

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Ipv4 {
            address: Ipv4Addr::new(203, 0, 113, 25),
            port: 443,
        },
        Duration::from_millis(50),
    )
    .await;

    assert!(matches!(result, Err(Socks5ConnectError::TimedOut)));
    server.join().unwrap();
}

#[tokio::test]
async fn fails_closed_when_the_proxy_hostname_cannot_be_resolved() {
    let endpoint = parse_socks5_endpoint(
        "socks5://client:secret@claudeenv-test-proxy-does-not-exist.invalid:1080",
    )
    .unwrap();

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Domain {
            host: "api.anthropic.com".to_owned(),
            port: 443,
        },
        Duration::from_millis(250),
    )
    .await;

    assert!(matches!(
        result,
        Err(Socks5ConnectError::ProxyDns)
            | Err(Socks5ConnectError::TimedOut)
            | Err(Socks5ConnectError::ProxyConnection)
    ));
}

#[tokio::test]
async fn rejects_zero_destination_ports_before_opening_a_proxy_connection() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = proxy_endpoint(listener.local_addr().unwrap(), true);

    let result = connect_socks5(
        &endpoint,
        Socks5Destination::Domain {
            host: "api.anthropic.com".to_owned(),
            port: 0,
        },
        Duration::from_secs(2),
    )
    .await;

    assert!(matches!(
        result,
        Err(Socks5ConnectError::InvalidDestination)
    ));
    assert!(listener.accept().is_err());
}
