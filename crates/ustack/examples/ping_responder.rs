//! Run the M1 stack on a TAP device: it answers ARP and ping, refuses TCP
//! connections with RST, and sends ICMP port unreachable for UDP.
//!
//!   sudo scripts/setup-tap.sh                        # tap0 = 10.0.0.1/24
//!   cargo run --example ping_responder -- tap0 10.0.0.2/24
//!   ping 10.0.0.2                                    # replies
//!   nc -v 10.0.0.2 80                                # Connection refused

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use ustack::iface::{Config, Interface};
use ustack::tap::Tap;
use ustack::wire::ethernet::MacAddr;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dev = args.next().unwrap_or_else(|| "tap0".into());
    let cidr = args.next().unwrap_or_else(|| "10.0.0.2/24".into());
    let gateway: Option<Ipv4Addr> = args.next().map(|g| g.parse()).transpose()?;

    let (ip, prefix) = cidr
        .split_once('/')
        .ok_or("address must be in CIDR form, e.g. 10.0.0.2/24")?;
    let ip: Ipv4Addr = ip.parse()?;
    let prefix_len: u8 = prefix.parse()?;
    // Locally administered unicast MAC derived from the IP, so it is stable.
    let o = ip.octets();
    let mac = MacAddr([0x02, 0x00, o[0], o[1], o[2], o[3]]);

    let tap = Tap::open(&dev)?;
    let mut iface = Interface::new(Config {
        mac,
        ip,
        prefix_len,
        gateway,
    });
    println!("ustack on {}: {ip}/{prefix_len} mac {mac}", tap.name());

    // Print stats at most every 5 s, after events (the driver is never cancelled).
    let mut last = Instant::now();
    ustack::run(&tap, &mut iface, |iface| {
        if last.elapsed() >= Duration::from_secs(5) {
            last = Instant::now();
            println!("{:?}", iface.stats());
        }
    })
    .await?;
    Ok(())
}
