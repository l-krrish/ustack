//! TCP echo server on ustack (passive open, data both ways, passive close).
//!
//!   sudo scripts/setup-tap.sh
//!   cargo run --example tcp_echo -- tap0 10.0.0.2/24 7
//!   printf 'hello ustack\n' | nc -N 10.0.0.2 7

use std::collections::HashMap;
use std::ops::ControlFlow;

use ustack::iface::{Config, Interface, SocketHandle, TcpError};
use ustack::tap::Tap;

/// Per-connection state: bytes received but not yet echoed, and whether the
/// peer has finished sending.
#[derive(Default)]
struct Echo {
    pending: Vec<u8>,
    eof: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dev = args.next().unwrap_or_else(|| "tap0".into());
    let cidr = args.next().unwrap_or_else(|| "10.0.0.2/24".into());
    let port: u16 = args.next().map(|p| p.parse()).transpose()?.unwrap_or(7);

    let tap = Tap::open(&dev)?;
    let mut iface = Interface::new(Config::from_cidr(&cidr, None)?);
    iface.tcp_listen(port, 16)?;
    println!("echo server on {cidr} port {port} ({})", tap.name());

    let mut conns: HashMap<SocketHandle, Echo> = HashMap::new();
    let mut buf = vec![0u8; 16384];
    let impairment = ustack::impair::Impairment::from_env()?;
    if !impairment.is_none() {
        println!("link impairment: {impairment:?}");
    }
    ustack::run_impaired(&tap, &mut iface, impairment, |iface, now| {
        while let Some(h) = iface.tcp_accept(port) {
            let (_, remote) = iface.tcp_endpoints(h).unwrap();
            println!("{remote}: connected");
            conns.insert(h, Echo::default());
        }
        conns.retain(|&h, c| {
            let remote = iface
                .tcp_endpoints(h)
                .map(|(_, r)| r.to_string())
                .unwrap_or_default();
            while !c.eof {
                match iface.tcp_recv(h, &mut buf, now) {
                    Ok(0) => break,
                    Ok(n) => c.pending.extend_from_slice(&buf[..n]),
                    Err(TcpError::Finished) => c.eof = true,
                    Err(e) => {
                        println!("{remote}: {e}");
                        iface.tcp_release(h, now);
                        return false;
                    }
                }
            }
            if !c.pending.is_empty()
                && let Ok(n) = iface.tcp_send(h, &c.pending, now)
            {
                c.pending.drain(..n);
            }
            if c.eof && c.pending.is_empty() {
                println!("{remote}: closed by peer, closing");
                iface.tcp_release(h, now); // FIN after the echoed data
                return false;
            }
            true
        });
        ControlFlow::Continue(())
    })
    .await?;
    Ok(())
}
