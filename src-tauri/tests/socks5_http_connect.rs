use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use claudeenv_core::health::{
    HealthController, RouteEvidence, WitnessObservation, WitnessProvider,
};
use claudeenv_core::http_connect_relay::HttpConnectRelay;
use claudeenv_core::socks5::parse_socks5_endpoint;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn verified_health() -> HealthController {
    let health = HealthController::new(Duration::from_secs(30), None).unwrap();
    let token = health.begin_activation().unwrap();
    health
        .verify(
            token,
            RouteEvidence {
                socks5_connect: true,
                proxy_dns: true,
                witnesses: [
                    WitnessObservation {
                        provider: WitnessProvider::ProviderA,
                        https: true,
                        exit_ip: "203.0.113.1".parse().unwrap(),
                    },
                    WitnessObservation {
                        provider: WitnessProvider::ProviderB,
                        https: true,
                        exit_ip: "203.0.113.1".parse().unwrap(),
                    },
                ],
            },
        )
        .unwrap();
    health
}

fn verified_controller() -> (HealthController, claudeenv_core::health::VerificationToken) {
    let health = HealthController::new(Duration::from_secs(30), None).unwrap();
    let token = health.begin_activation().unwrap();
    health
        .verify(
            token,
            RouteEvidence {
                socks5_connect: true,
                proxy_dns: true,
                witnesses: [
                    WitnessObservation {
                        provider: WitnessProvider::ProviderA,
                        https: true,
                        exit_ip: "203.0.113.1".parse().unwrap(),
                    },
                    WitnessObservation {
                        provider: WitnessProvider::ProviderB,
                        https: true,
                        exit_ip: "203.0.113.1".parse().unwrap(),
                    },
                ],
            },
        )
        .unwrap();
    (health, token)
}

#[tokio::test]
async fn relay_rejects_connect_while_health_is_closed() {
    let health = HealthController::new(Duration::from_secs(10), None).unwrap();
    let relay = HttpConnectRelay::start(
        health.subscribe(),
        unauthenticated_endpoint("127.0.0.1:9".parse().unwrap()),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let mut client = tokio::net::TcpStream::connect(relay.local_addr())
        .await
        .unwrap();
    client
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut response = [0u8; 1];
    assert_eq!(client.read(&mut response).await.unwrap(), 0);
}

fn echo_socks_tunnel(mut stream: TcpStream) {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).unwrap();
    stream.write_all(&[5, 0]).unwrap();
    let mut request = [0; 4];
    stream.read_exact(&mut request).unwrap();
    assert_eq!(request, [5, 1, 0, 3]);
    let mut length = [0; 1];
    stream.read_exact(&mut length).unwrap();
    let mut target = vec![0; usize::from(length[0]) + 2];
    stream.read_exact(&mut target).unwrap();
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
    let mut buffer = [0; 64];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => stream.write_all(&buffer[..count]).unwrap(),
        }
    }
}

async fn open_echo_tunnel(
    controller: &HealthController,
    proxy_address: SocketAddr,
) -> (HttpConnectRelay, tokio::net::TcpStream) {
    let relay = HttpConnectRelay::start(
        controller.subscribe(),
        unauthenticated_endpoint(proxy_address),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let mut client = tokio::net::TcpStream::connect(relay.local_addr())
        .await
        .unwrap();
    let authorization = authorization_header(&relay);
    let request = format!(
        "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n{authorization}\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let response = read_http_response(&mut client).await;
    assert!(response.starts_with("HTTP/1.1 200 Connection Established\r\n"));
    (relay, client)
}

bounded_test! {
    renewal_keeps_an_active_connect_tunnel_open, {
        let (proxy_address, worker) = mock_socks5_server(echo_socks_tunnel);
        let (health, session) = verified_controller();
        let (_relay, mut client) = open_echo_tunnel(&health, proxy_address).await;
        client.write_all(b"before").await.unwrap();
        let mut first = [0; 6];
        client.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"before");
        health.renew(session, RouteEvidence {
            socks5_connect: true,
            proxy_dns: true,
            witnesses: [
                WitnessObservation { provider: WitnessProvider::ProviderA, https: true, exit_ip: "203.0.113.1".parse().unwrap() },
                WitnessObservation { provider: WitnessProvider::ProviderB, https: true, exit_ip: "203.0.113.1".parse().unwrap() },
            ],
        }).unwrap();
        client.write_all(b"after!").await.unwrap();
        let mut second = [0; 6];
        client.read_exact(&mut second).await.unwrap();
        assert_eq!(&second, b"after!");
        drop(client);
        worker.join().unwrap();
    }
}

bounded_test! {
    trip_closes_an_active_connect_tunnel, {
        let (proxy_address, worker) = mock_socks5_server(echo_socks_tunnel);
        let (health, _session) = verified_controller();
        let (_relay, mut client) = open_echo_tunnel(&health, proxy_address).await;
        client.write_all(b"ready").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ready");
        health.trip();
        let mut byte = [0; 1];
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte)).await.unwrap().unwrap(), 0);
        worker.join().unwrap();
    }
}

bounded_test! {
    rejected_runtime_renewal_closes_an_active_connect_tunnel, {
        let (proxy_address, worker) = mock_socks5_server(echo_socks_tunnel);
        let (health, session) = verified_controller();
        let (_relay, mut client) = open_echo_tunnel(&health, proxy_address).await;
        client.write_all(b"alive").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"alive");
        let failed = RouteEvidence {
            socks5_connect: true,
            proxy_dns: true,
            witnesses: [
                WitnessObservation { provider: WitnessProvider::ProviderA, https: true, exit_ip: "203.0.113.1".parse().unwrap() },
                WitnessObservation { provider: WitnessProvider::ProviderB, https: true, exit_ip: "203.0.113.2".parse().unwrap() },
            ],
        };
        assert!(health.renew(session, failed).is_err());
        let mut byte = [0; 1];
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte)).await.unwrap().unwrap(), 0);
        worker.join().unwrap();
    }
}
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use url::Url;

macro_rules! bounded_test {
    ($name:ident, $body:block) => {
        #[tokio::test]
        async fn $name() {
            tokio::time::timeout(Duration::from_secs(20), async $body)
                .await
                .expect(concat!(stringify!($name), " exceeded the test deadline"));
        }
    };
}

fn mock_socks5_server(
    handler: impl FnOnce(TcpStream) + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let worker = thread::spawn(move || {
        let accept_deadline = std::time::Instant::now() + Duration::from_secs(10);
        let (stream, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < accept_deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("mock SOCKS5 listener failed to accept: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        handler(stream);
    });
    (address, worker)
}

fn unauthenticated_endpoint(address: SocketAddr) -> Arc<claudeenv_core::socks5::Socks5Endpoint> {
    Arc::new(parse_socks5_endpoint(&format!("socks5://{address}")).unwrap())
}

fn authorization_header(relay: &HttpConnectRelay) -> String {
    let proxy_url = relay.proxy_url();
    let parsed = Url::parse(proxy_url.as_str()).unwrap();
    let credentials = format!("{}:{}", parsed.username(), parsed.password().unwrap());
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        STANDARD.encode(credentials)
    )
}

async fn read_http_response(stream: &mut tokio::net::TcpStream) -> String {
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        response.push_str(&line);
        if line == "\r\n" || line.is_empty() {
            return response;
        }
    }
}

bounded_test!(
    authenticates_a_loopback_connect_and_forwards_it_through_socks5,
    {
        let (proxy_address, server) = mock_socks5_server(|mut stream| {
            let mut greeting = [0_u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();

            let mut request_header = [0_u8; 4];
            stream.read_exact(&mut request_header).unwrap();
            assert_eq!(request_header, [5, 1, 0, 3]);
            let mut host_length = [0_u8; 1];
            stream.read_exact(&mut host_length).unwrap();
            let mut target = vec![0_u8; usize::from(host_length[0]) + 2];
            stream.read_exact(&mut target).unwrap();
            assert_eq!(&target[..usize::from(host_length[0])], b"api.anthropic.com");
            assert_eq!(&target[target.len() - 2..], &[1, 187]);
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();

            let mut request_payload = [0_u8; 4];
            stream.read_exact(&mut request_payload).unwrap();
            assert_eq!(&request_payload, b"ping");
            stream.write_all(b"pong").unwrap();
        });
        let health = verified_health();
        let relay = HttpConnectRelay::start(
            health.subscribe(),
            unauthenticated_endpoint(proxy_address),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(relay.local_addr().ip(), Ipv4Addr::LOCALHOST);

        let mut client = tokio::net::TcpStream::connect(relay.local_addr())
            .await
            .unwrap();
        let authorization = authorization_header(&relay).replace("Basic ", "basic    ");
        let request = format!(
            "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n{authorization}\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let response = read_http_response(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 200 Connection Established\r\n"));

        client.write_all(b"ping").await.unwrap();
        let mut reply = [0_u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        relay.shutdown().await.unwrap();
        server.join().unwrap();
    }
);

bounded_test!(rejects_clients_without_the_random_proxy_credential, {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = unauthenticated_endpoint(listener.local_addr().unwrap());
    let health = verified_health();
    let relay = HttpConnectRelay::start(
        health.subscribe(),
        endpoint,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();

    let mut client = tokio::net::TcpStream::connect(relay.local_addr())
        .await
        .unwrap();
    client
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .await
        .unwrap();
    let response = read_http_response(&mut client).await;

    assert!(response.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));
    assert!(listener.accept().is_err());
    relay.shutdown().await.unwrap();
});

bounded_test!(rejects_non_connect_requests_before_touching_the_upstream, {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = unauthenticated_endpoint(listener.local_addr().unwrap());
    let health = verified_health();
    let relay = HttpConnectRelay::start(
        health.subscribe(),
        endpoint,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();

    let mut client = tokio::net::TcpStream::connect(relay.local_addr())
        .await
        .unwrap();
    let request = format!("GET / HTTP/1.1\r\n{}\r\n", authorization_header(&relay));
    client.write_all(request.as_bytes()).await.unwrap();
    let response = read_http_response(&mut client).await;

    assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(listener.accept().is_err());
    relay.shutdown().await.unwrap();
});

bounded_test!(requires_one_host_header_matching_the_connect_authority, {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = unauthenticated_endpoint(listener.local_addr().unwrap());
    let health = verified_health();
    let relay = HttpConnectRelay::start(
        health.subscribe(),
        endpoint,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let authorization = authorization_header(&relay);

    for host_headers in [
        "",
        "Host: api.anthropic.com:443\r\nHost: api.anthropic.com:443\r\n",
        "Host: other.example:443\r\n",
        "Host: malformed authority\r\n",
        "Host: api.anthropic.com:443/path\r\n",
    ] {
        let mut client = tokio::net::TcpStream::connect(relay.local_addr())
            .await
            .unwrap();
        let request =
            format!("CONNECT api.anthropic.com:443 HTTP/1.1\r\n{host_headers}{authorization}\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let response = read_http_response(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }

    assert!(listener.accept().is_err());
    relay.shutdown().await.unwrap();
});

bounded_test!(
    treats_host_names_as_case_insensitive_when_matching_connect_authority,
    {
        let (proxy_address, server) = mock_socks5_server(|mut stream| {
            let mut greeting = [0_u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            stream.write_all(&[5, 0]).unwrap();
            let mut request_header = [0_u8; 4];
            stream.read_exact(&mut request_header).unwrap();
            assert_eq!(request_header, [5, 1, 0, 3]);
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).unwrap();
            let mut target = vec![0_u8; usize::from(length[0]) + 2];
            stream.read_exact(&mut target).unwrap();
            assert_eq!(&target[..usize::from(length[0])], b"api.anthropic.com");
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        });
        let health = verified_health();
        let relay = HttpConnectRelay::start(
            health.subscribe(),
            unauthenticated_endpoint(proxy_address),
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let mut client = tokio::net::TcpStream::connect(relay.local_addr())
            .await
            .unwrap();
        let request = format!(
            "CONNECT API.ANTHROPIC.COM:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n{}\r\n",
            authorization_header(&relay)
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let response = read_http_response(&mut client).await;

        assert!(response.starts_with("HTTP/1.1 200 Connection Established\r\n"));
        relay.shutdown().await.unwrap();
        server.join().unwrap();
    }
);

bounded_test!(shutdown_terminates_an_active_tunnel, {
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        stream.write_all(&[5, 0]).unwrap();
        let mut request_header = [0_u8; 4];
        stream.read_exact(&mut request_header).unwrap();
        assert_eq!(request_header, [5, 1, 0, 3]);
        let mut length = [0_u8; 1];
        stream.read_exact(&mut length).unwrap();
        let mut target = vec![0_u8; usize::from(length[0]) + 2];
        stream.read_exact(&mut target).unwrap();
        stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();

        let mut payload = [0_u8; 1];
        let _ = stream.read(&mut payload);
    });
    let health = verified_health();
    let relay = HttpConnectRelay::start(
        health.subscribe(),
        unauthenticated_endpoint(proxy_address),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let mut client = tokio::net::TcpStream::connect(relay.local_addr())
        .await
        .unwrap();
    let request = format!(
        "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n{}\r\n",
        authorization_header(&relay)
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let response = read_http_response(&mut client).await;
    assert!(response.starts_with("HTTP/1.1 200 Connection Established\r\n"));
    let shutdown_started = std::time::Instant::now();

    relay.shutdown().await.unwrap();

    assert!(shutdown_started.elapsed() < Duration::from_secs(1));
    let mut probe = [0_u8; 1];
    match client.read(&mut probe).await {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("expected the relay connection to close, received {result:?}"),
    }
    server.join().unwrap();
});

bounded_test!(shutdown_cancels_a_stalled_socks5_handshake, {
    let (handshake_started_sender, handshake_started_receiver) = tokio::sync::oneshot::channel();
    let (proxy_address, server) = mock_socks5_server(|mut stream| {
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        let _ = handshake_started_sender.send(());
        let mut response = [0_u8; 2];
        let _ = stream.read_exact(&mut response);
    });
    let health = verified_health();
    let relay = HttpConnectRelay::start(
        health.subscribe(),
        unauthenticated_endpoint(proxy_address),
        Duration::from_secs(10),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let mut client = tokio::net::TcpStream::connect(relay.local_addr())
        .await
        .unwrap();
    let request = format!(
        "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n{}\r\n",
        authorization_header(&relay)
    );
    client.write_all(request.as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), handshake_started_receiver)
        .await
        .expect("SOCKS5 handshake did not start")
        .expect("SOCKS5 test server exited before handshake");
    let shutdown_started = std::time::Instant::now();

    relay.shutdown().await.unwrap();

    assert!(shutdown_started.elapsed() < Duration::from_secs(1));
    let mut response = [0_u8; 1];
    match client.read(&mut response).await {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("expected the relay connection to close, received {result:?}"),
    }
    server.join().unwrap();
});

bounded_test!(closes_clients_that_do_not_finish_http_headers_in_time, {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = unauthenticated_endpoint(listener.local_addr().unwrap());
    let health = verified_health();
    let relay = HttpConnectRelay::start(
        health.subscribe(),
        endpoint,
        Duration::from_secs(2),
        Duration::from_millis(100),
    )
    .await
    .unwrap();

    let mut client = tokio::net::TcpStream::connect(relay.local_addr())
        .await
        .unwrap();
    client
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n")
        .await
        .unwrap();
    let response = read_http_response(&mut client).await;

    assert!(response.starts_with("HTTP/1.1 408 Request Timeout\r\n"));
    assert!(listener.accept().is_err());
    relay.shutdown().await.unwrap();
});

bounded_test!(
    rejects_oversized_http_headers_without_connecting_upstream,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = unauthenticated_endpoint(listener.local_addr().unwrap());
        let health = verified_health();
        let relay = HttpConnectRelay::start(
            health.subscribe(),
            endpoint,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let mut client = tokio::net::TcpStream::connect(relay.local_addr())
            .await
            .unwrap();
        let mut oversized_headers = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n".to_vec();
        oversized_headers.extend(std::iter::repeat_n(b'A', 9000));
        client.write_all(&oversized_headers).await.unwrap();
        let response = read_http_response(&mut client).await;

        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(listener.accept().is_err());
        relay.shutdown().await.unwrap();
    }
);

bounded_test!(one_click_shutdown_closes_the_loopback_listener, {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let endpoint = unauthenticated_endpoint(listener.local_addr().unwrap());
    let health = verified_health();
    let relay = HttpConnectRelay::start(
        health.subscribe(),
        endpoint,
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let local_addr = relay.local_addr();

    relay.shutdown().await.unwrap();

    assert!(tokio::net::TcpStream::connect(local_addr).await.is_err());
});
