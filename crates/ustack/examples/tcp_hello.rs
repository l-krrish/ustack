//! TCP client on ustack (active open, half-close, read to EOF).
//!
//!   sudo scripts/setup-tap.sh
//!   printf 'hi from linux\n' | nc -l 10.0.0.1 9000 &
//!   cargo run --example tcp_hello -- tap0 10.0.0.2/24 10.0.0.1:9000 "hello from ustack"

use std::net::SocketAddrV4;
use std::ops::ControlFlow;
use std::time::Instant;

use ustack::iface::{Config, Interface, TcpError};
use ustack::tap::Tap;
use ustack::tcp::State;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dev = args.next().unwrap_or_else(|| "tap0".into());
    let cidr = args.next().unwrap_or_else(|| "10.0.0.2/24".into());
    let remote: SocketAddrV4 = args
        .next()
        .unwrap_or_else(|| "10.0.0.1:9000".into())
        .parse()?;
    let message = args.next().unwrap_or_else(|| "hello from ustack".into()) + "\n";

    let tap = Tap::open(&dev)?;
    let mut iface = Interface::new(Config::from_cidr(&cidr, None)?);
    let h = iface.tcp_connect(remote, Instant::now())?;
    let (local, _) = iface.tcp_endpoints(h).unwrap();
    println!("{local} -> {remote}: connecting");

    let mut sent = false;
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    let mut result: Result<(), TcpError> = Ok(());
    let impairment = ustack::impair::Impairment::from_env()?;
    if !impairment.is_none() {
        println!("link impairment: {impairment:?}");
    }
    ustack::run_impaired(&tap, &mut iface, impairment, |iface, now| {
        if !sent && iface.tcp_state(h) == Some(State::Established) {
            println!(
                "connected; sending {} bytes and closing our side",
                message.len()
            );
            iface.tcp_send(h, message.as_bytes(), now).unwrap();
            iface.tcp_close(h, now).unwrap();
            sent = true;
        }
        loop {
            match iface.tcp_recv(h, &mut buf, now) {
                Ok(0) => return ControlFlow::Continue(()),
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(TcpError::Finished) => break,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        iface.tcp_release(h, now);
        ControlFlow::Break(())
    })
    .await?;

    if !received.is_empty() {
        print!("received: {}", String::from_utf8_lossy(&received));
    }
    result?;
    println!("connection closed cleanly");
    Ok(())
}
