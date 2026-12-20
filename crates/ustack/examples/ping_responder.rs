//! Run the M1 stack on a TAP device: it answers ARP and ping, refuses TCP
//! connections with RST, and sends ICMP port unreachable for UDP.
//!
//!   sudo scripts/setup-tap.sh                        # tap0 = 10.0.0.1/24
//!   cargo run --example ping_responder -- tap0 10.0.0.2/24
//!   ping 10.0.0.2                                    # replies
//!   nc -v 10.0.0.2 80                                # Connection refused

use std::net::Ipv4Addr;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use ustack::iface::{Config, Interface};
use ustack::tap::Tap;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dev = args.next().unwrap_or_else(|| "tap0".into());
    let cidr = args.next().unwrap_or_else(|| "10.0.0.2/24".into());
    let gateway: Option<Ipv4Addr> = args.next().map(|g| g.parse()).transpose()?;

    let tap = Tap::open(&dev)?;
    let cfg = Config::from_cidr(&cidr, gateway)?;
    let mut iface = Interface::new(cfg);
    println!("ustack on {}: {cidr} mac {}", tap.name(), cfg.mac);

    // Print stats at most every 5 s, after events (the driver is never cancelled).
    let mut last = Instant::now();
    ustack::run(&tap, &mut iface, |iface, now| {
        if now.duration_since(last) >= Duration::from_secs(5) {
            last = now;
            println!("{:?}", iface.stats());
        }
        ControlFlow::Continue(())
    })
    .await?;
    Ok(())
}
