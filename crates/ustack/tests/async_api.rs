//! The async socket API end to end: two stacks joined by an in-memory cable.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use ustack::iface::Config;
use ustack::impair::Impairment;
use ustack::{MemDevice, Stack, TcpListener, TcpStream};

const B_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const LIMIT: Duration = Duration::from_secs(30);

fn stacks_with(imp: Impairment) -> (Stack, Stack) {
    let (da, db) = MemDevice::pair();
    let a = Stack::with_impairment(da, Config::from_cidr("10.0.0.1/24", None).unwrap(), imp);
    let b = Stack::with_impairment(db, Config::from_cidr("10.0.0.2/24", None).unwrap(), imp);
    (a, b)
}

fn stacks() -> (Stack, Stack) {
    stacks_with(Impairment::default())
}

/// Echo server on `b`: every connection gets its bytes back, then EOF.
fn spawn_echo(b: &Stack, port: u16) -> TcpListener {
    TcpListener::bind(b, port).unwrap()
}

async fn serve_echo(listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(stream);
            tokio::io::copy(&mut r, &mut w).await.unwrap();
            w.shutdown().await.unwrap();
        });
    }
}

async fn echo_roundtrip(a: &Stack, port: u16, data: &[u8]) -> Vec<u8> {
    let stream = TcpStream::connect(a, SocketAddrV4::new(B_IP, port))
        .await
        .unwrap();
    let (mut r, mut w) = tokio::io::split(stream);
    let data = data.to_vec();
    let writer = tokio::spawn(async move {
        w.write_all(&data).await.unwrap();
        w.shutdown().await.unwrap();
        w // keep the write half alive until the read side is done
    });
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.unwrap();
    drop(writer.await.unwrap());
    got
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 251) as u8).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_small() {
    let (a, b) = stacks();
    tokio::spawn(serve_echo(spawn_echo(&b, 7)));
    let got = timeout(LIMIT, echo_roundtrip(&a, 7, b"hello ustack"))
        .await
        .unwrap();
    assert_eq!(got, b"hello ustack");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_transfer_exercises_backpressure() {
    // 8 MB is far more than the 1 MiB send buffer, so `poll_write` must
    // return Pending and be woken as ACKs free space.
    let (a, b) = stacks();
    let listener = TcpListener::bind(&b, 9000).unwrap();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        got
    });
    let data = pattern(8 << 20);
    let mut c = TcpStream::connect(&a, SocketAddrV4::new(B_IP, 9000))
        .await
        .unwrap();
    timeout(LIMIT, async {
        c.write_all(&data).await.unwrap();
        c.shutdown().await.unwrap();
    })
    .await
    .unwrap();
    let got = timeout(LIMIT, server).await.unwrap().unwrap();
    assert!(
        got == data,
        "received {} bytes, corrupted or short",
        got.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_concurrent_connections() {
    let (a, b) = stacks();
    tokio::spawn(serve_echo(spawn_echo(&b, 7)));
    let clients: Vec<_> = (0..50)
        .map(|i| {
            let a = a.clone();
            tokio::spawn(async move {
                let msg = pattern(10_000 + i);
                assert_eq!(echo_roundtrip(&a, 7, &msg).await, msg);
            })
        })
        .collect();
    timeout(LIMIT, async {
        for c in clients {
            c.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_to_closed_port_is_refused() {
    let (a, _b) = stacks();
    let err = timeout(LIMIT, TcpStream::connect(&a, SocketAddrV4::new(B_IP, 81)))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
}

#[tokio::test]
async fn abort_resets_the_peer() {
    let (a, b) = stacks();
    let listener = TcpListener::bind(&b, 80).unwrap();
    let server = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        s.abort();
    });
    let mut c = TcpStream::connect(&a, SocketAddrV4::new(B_IP, 80))
        .await
        .unwrap();
    server.await.unwrap();
    let mut buf = [0u8; 8];
    let err = timeout(LIMIT, c.read(&mut buf)).await.unwrap().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn dropping_a_stream_closes_it_gracefully() {
    let (a, b) = stacks();
    let listener = TcpListener::bind(&b, 80).unwrap();
    let mut c = TcpStream::connect(&a, SocketAddrV4::new(B_IP, 80))
        .await
        .unwrap();
    let (mut s, peer) = listener.accept().await.unwrap();
    assert_eq!(peer, c.local_addr().unwrap());
    assert_eq!(c.peer_addr().unwrap(), SocketAddrV4::new(B_IP, 80));

    c.write_all(b"last words").await.unwrap();
    drop(c);
    let mut got = Vec::new();
    timeout(LIMIT, s.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"last words");
}

#[tokio::test]
async fn accept_waits_and_dropping_listener_stops_accepting() {
    let (a, b) = stacks();
    let listener = TcpListener::bind(&b, 80).unwrap();
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "nothing to accept yet"
    );
    assert_eq!(
        TcpListener::bind(&b, 80).unwrap_err().kind(),
        ErrorKind::AddrInUse
    );

    drop(listener);
    let err = timeout(LIMIT, TcpStream::connect(&a, SocketAddrV4::new(B_IP, 80)))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
}

#[tokio::test]
async fn connect_without_route_fails_fast() {
    let (a, _b) = stacks();
    let err = TcpStream::connect(&a, SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::HostUnreachable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_over_a_lossy_link() {
    // Real timers: retransmissions take RTO_MIN (200 ms) or more.
    let imp = Impairment::parse("loss=0.03,delay=1ms,reorder=0.1,jitter=3ms,seed=9").unwrap();
    let (a, b) = stacks_with(imp);
    tokio::spawn(serve_echo(spawn_echo(&b, 7)));
    let data = pattern(300_000);
    let got = timeout(Duration::from_secs(120), echo_roundtrip(&a, 7, &data))
        .await
        .unwrap();
    assert!(got == data, "lossy echo returned {} bytes", got.len());
    assert!(a.stats().tx_frames > 0 && b.stats().rx_frames > 0);
}
