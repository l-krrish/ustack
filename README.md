# ustack

An async TCP/IP stack written from scratch in Rust that runs in userspace on a Linux TAP
device. It handles Ethernet, ARP, IPv4, ICMP and TCP itself, with a sans-IO protocol core
and a Tokio driver.

> Status: **M0 done** (wire formats + TAP device). See [PLAN.md](PLAN.md) for the roadmap.

## Layout
| Crate | What |
|---|---|
| `crates/ustack-wire` | Zero-copy parse/emit for Ethernet, ARP, IPv4, ICMP, TCP; checksums; `SeqNum` wraparound arithmetic. No `unsafe`, no I/O. |
| `crates/ustack` | Async TAP device, ARP cache, and soon the sans-IO interface, TCP and socket API. |

## Try it
```sh
sudo scripts/setup-tap.sh                 # tap0 = 10.0.0.1/24, owned by you
cargo run --example tap_dump -- tap0      # print frames the kernel sends us
ping 10.0.0.2                             # watch ARP requests arrive (no replies yet: M1)
```

## Develop
```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all
```
