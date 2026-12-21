# ustack

An async TCP/IP stack written from scratch in Rust that runs in userspace on a Linux TAP
device. It handles Ethernet, ARP, IPv4, ICMP and TCP itself, with a sans-IO protocol core,
a Tokio driver, and async `TcpListener` / `TcpStream` types that work like `tokio::net`.

> Status: **M5 done**. Real TCP (all 11 states, RFC 6298 retransmission, reassembly,
> window scaling) with congestion control (Reno, CUBIC), SACK and SACK-based fast
> recovery, behind an async socket API. On the same lossy link, ustack's sender keeps
> pace with Linux running the same algorithm. Next: hardening, fuzzing and benchmarks (M6).

```rust
let stack = Stack::new(Tap::open("tap0")?, Config::from_cidr("10.0.0.2/24", None)?);
let listener = TcpListener::bind(&stack, 8080)?;
loop {
    let (mut stream, peer) = listener.accept().await?;   // stream: AsyncRead + AsyncWrite
    tokio::spawn(async move { /* ... */ });
}
```

## Layout
| Path | What |
|---|---|
| `crates/ustack-wire` | Zero-copy parse/emit for Ethernet, ARP, IPv4, ICMP, TCP; checksums; `SeqNum` wraparound arithmetic. No `unsafe`, no I/O. |
| `crates/ustack/src/iface*` | Sans-IO `Interface`: ARP, IPv4 routing, ICMP, the TCP socket table and readiness events. |
| `crates/ustack/src/tcp*` | The TCP state machine: handshakes, retransmission, reassembly, persist timer, delayed ACK, window scaling, SACK, fast recovery; `tcp/cc.rs` has Reno and CUBIC. |
| `crates/ustack/src/stack.rs`, `socket.rs` | `Stack` (core behind a mutex, background driver task, precise wakeups) and async `TcpListener` / `TcpStream`. |
| `crates/ustack/src/device.rs`, `tap.rs` | The `Device` trait: Linux TAP, or an in-memory pair for tests. |
| `crates/ustack/src/impair.rs` | Optional loss/delay/reordering in the driver (`USTACK_IMPAIR`). |

## Try it
```sh
sudo scripts/setup-tap.sh                                  # tap0 = 10.0.0.1/24, owned by you

# HTTP server on ustack's async API
cargo run --release --example http_server -- tap0 10.0.0.2/24 8080
curl http://10.0.0.2:8080/
wrk -c 50 -d 30s http://10.0.0.2:8080/

# TCP echo server / client (lower-level driver API)
cargo run --example tcp_echo -- tap0 10.0.0.2/24 7
printf 'hello ustack\n' | nc -N 10.0.0.2 7
printf 'hi from linux\n' | nc -l 10.0.0.1 9000 &
cargo run --example tcp_hello -- tap0 10.0.0.2/24 10.0.0.1:9000 "hello from ustack"

# ping / RST / ICMP only
cargo run --example ping_responder -- tap0 10.0.0.2/24
```
`cargo run --example tap_dump -- tap0` prints raw frames.

## Performance
`http_server` (one write per response, keep-alive), `wrk -t2 -c50 -d30s`, 2 vCPUs shared by
server and client, release build, both measured back to back:

| | ustack over TAP | Linux TCP over loopback |
|---|---|---|
| Requests/s | 39,800 | 143,900 |
| Latency p50 / p99 | 1.24 ms / 2.5 ms | 0.22 ms / 3.5 ms |
| Errors | 0 | 0 |
| 100 MB response | 0.38 s (~265 MB/s) | 0.15 s (~650 MB/s) |

The kernel's loopback path skips the TAP device entirely; every ustack frame crosses the
kernel/user boundary twice. The kernel server sets `TCP_NODELAY`, since ustack has no Nagle.
Absolute numbers vary a lot on this shared VM (the same ustack build measured 26–62k
requests/s at different times), so compare columns, not runs.

## Congestion control
ustack implements Reno (RFC 5681) and CUBIC (RFC 9438, the default) with a 10-segment initial
window, SACK (RFC 2018), SACK-based loss recovery (RFC 6675-style) with NewReno partial ACKs
(RFC 6582) for peers without SACK, and limited transmit (RFC 3042). Pick one with
`Stack::set_congestion_control` or `USTACK_CC=reno|cubic` in the examples.

![Throughput vs packet loss: ustack and Linux, CUBIC and Reno](docs/throughput-vs-loss.svg)

Bulk transfers over the TAP link with loss and 20 ms of delay injected in both directions
([data](docs/throughput-vs-loss.csv)). With the same algorithm, ustack's sender tracks the
Linux kernel's within ~10–20% at every loss rate. Linux's default here is BBR, which does not
treat random loss as congestion, so it stays fast; it is plotted for reference.

In the simulator's bottleneck test (10 Mbit/s, 20 ms RTT, 30-packet drop-tail queue), Reno
uses ~96% of the link and CUBIC ~82%, while a sender with no congestion control floods the
queue and collapses to ~2%.

SACK also helps Linux talking to ustack: over 5% loss, 20 ms delay and 10% reordering, a
100 MB upload from the kernel arrives intact in 16 s (it crawled at 25–55 KB/s before SACK).

## Testing on a bad link
`http_server`, `tcp_echo` and `tcp_hello` read `USTACK_IMPAIR` and drop, delay and reorder
frames in both directions inside ustack (`http_server` also reads `USTACK_CC`):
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
Tests run without root or TAP: unit tests per TCP transition and per congestion-control
mechanism, a seeded simulator on virtual time (random loss, duplication, reordering, and a
rate-limited bottleneck queue), and async API tests over in-memory devices.
