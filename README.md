# ustack

An async TCP/IP stack written from scratch in Rust that runs in userspace on a Linux TAP
device. It handles Ethernet, ARP, IPv4, ICMP and TCP itself, with a sans-IO protocol core
and a Tokio driver.

> Status: **M2 done**. Full TCP connection management (all 11 states, both handshake
> directions, graceful close, TIME-WAIT, RFC 5961 checks) interoperating with the Linux
> kernel. Next: retransmission and reassembly (M3).

## Layout
| Crate | What |
|---|---|
| `crates/ustack-wire` | Zero-copy parse/emit for Ethernet, ARP, IPv4, ICMP, TCP; checksums; `SeqNum` wraparound arithmetic. No `unsafe`, no I/O. |
| `crates/ustack` | Async TAP device, ARP cache, the sans-IO `Interface` (ARP, IPv4 routing, ICMP, TCP sockets), the TCP state machine (`tcp.rs`), and the Tokio driver loop. |

## Try it
```sh
sudo scripts/setup-tap.sh                                  # tap0 = 10.0.0.1/24, owned by you

# TCP echo server on ustack
cargo run --example tcp_echo -- tap0 10.0.0.2/24 7
printf 'hello ustack\n' | nc -N 10.0.0.2 7                 # echoed back by ustack

# ustack as a TCP client
printf 'hi from linux\n' | nc -l 10.0.0.1 9000 &
cargo run --example tcp_hello -- tap0 10.0.0.2/24 10.0.0.1:9000 "hello from ustack"

# ping / RST / ICMP only
cargo run --example ping_responder -- tap0 10.0.0.2/24
```
`cargo run --example tap_dump -- tap0` prints raw frames.

## Develop
```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all
```
