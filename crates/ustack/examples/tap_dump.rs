//! Print every frame the kernel sends to a TAP device.
//!
//!   sudo scripts/setup-tap.sh            # creates tap0 = 10.0.0.1/24
//!   cargo run --example tap_dump -- tap0
//!   ping 10.0.0.2                         # watch the ARP requests arrive

use ustack::tap::Tap;
use ustack::wire::ethernet::Frame;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let name = std::env::args().nth(1).unwrap_or_else(|| "tap0".into());
    let tap = Tap::open(&name)?;
    println!("listening on {}", tap.name());
    let mut buf = vec![0u8; 65536];
    loop {
        let n = tap.recv(&mut buf).await?;
        match Frame::new_checked(&buf[..n]) {
            Ok(f) => println!("{} -> {} {:?} ({n} bytes)", f.src(), f.dst(), f.ethertype()),
            Err(e) => println!("bad frame: {e}"),
        }
    }
}
