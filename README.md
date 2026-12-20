# ustack

An async TCP/IP stack written from scratch in Rust that runs in userspace on a Linux TAP
device. It handles Ethernet, ARP, IPv4, ICMP and TCP itself, with a sans-IO protocol core
and a Tokio driver.

> Status: **M1 done**. The stack answers ARP and ping, refuses TCP with RST, and sends ICMP
> unreachable for UDP. Next: the TCP state machine (M2). See [PLAN.md](PLAN.md).

## Layout
| Crate | What |
|---|---|
| `crates/ustack-wire` | Zero-copy parse/emit for Ethernet, ARP, IPv4, ICMP, TCP; checksums; `SeqNum` wraparound arithmetic. No `unsafe`, no I/O. |
| `crates/ustack` | Async TAP device, ARP cache, the sans-IO `Interface` (ARP, IPv4 routing, ICMP, TCP RST), and the Tokio driver loop. TCP sockets next. |

## Try it
```sh
sudo scripts/setup-tap.sh                                # tap0 = 10.0.0.1/24, owned by you
cargo run --example ping_responder -- tap0 10.0.0.2/24
ping 10.0.0.2                                            # answered by ustack
nc -v 10.0.0.2 80                                        # Connection refused (our RST)
```
`cargo run --example tap_dump -- tap0` prints raw frames instead.

## Develop
```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all
```
