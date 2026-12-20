# ustack

An async TCP/IP stack written from scratch in Rust that runs in userspace on a Linux TAP
device. It handles Ethernet, ARP, IPv4, ICMP and TCP itself, with a sans-IO protocol core
and a Tokio driver.

> Status: **M3 done**. Real TCP: all 11 states, RFC 6298 retransmission, out-of-order
> reassembly, zero-window probing, delayed ACKs and window scaling. Transfers stay
> byte-identical against the Linux kernel over a link with 5% loss, 20 ms delay and 10%
> reordering. Next: async `TcpStream` API (M4).

## Layout
| Crate | What |
|---|---|
| `crates/ustack-wire` | Zero-copy parse/emit for Ethernet, ARP, IPv4, ICMP, TCP; checksums; `SeqNum` wraparound arithmetic. No `unsafe`, no I/O. |
| `crates/ustack` | Async TAP device, ARP cache, the sans-IO `Interface` (ARP, IPv4 routing, ICMP, TCP sockets), the TCP state machine with retransmission and reassembly (`tcp.rs`), link impairment, and the Tokio driver loop. |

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

### Testing on a bad link
`tcp_echo` and `tcp_hello` read `USTACK_IMPAIR` and drop, delay and reorder frames in both
directions inside ustack:
```sh
USTACK_IMPAIR="loss=0.05,delay=20ms,reorder=0.1" cargo run --release --example tcp_echo -- tap0 10.0.0.2/24 7
head -c 10000000 /dev/urandom > in.bin
nc -N 10.0.0.2 7 < in.bin > out.bin && cmp in.bin out.bin && echo identical
```
Or impair the kernel's side with netem:
`sudo tc qdisc add dev tap0 root netem loss 5% delay 20ms reorder 10%`.

## Develop
```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all
```
