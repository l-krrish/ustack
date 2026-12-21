# ustack: An Async Userspace TCP/IP Stack in Rust

**Krrish Lala** · [github.com/l-krrish/ustack](https://github.com/l-krrish/ustack)

## Abstract

ustack is a TCP/IP stack written from scratch in Rust that runs entirely in userspace on a
Linux TAP device. It implements Ethernet, ARP, IPv4, ICMP and TCP, including all eleven
RFC 9293 states, RFC 6298 retransmission, out-of-order reassembly, window scaling, SACK,
SACK-based loss recovery, and Reno and CUBIC congestion control. It exposes async
`TcpListener` / `TcpStream` types that work like `tokio::net`. The protocol core is sans-IO:
it never touches a socket, clock or thread. This makes the whole stack testable on virtual
time without root, and lets it be fuzzed and model-checked directly.

On a lossy link, ustack's sender stays within roughly 10–20% of the Linux kernel running the
same congestion-control algorithm at every loss rate from 0.5% to 5%. In a simulated
bottleneck, Reno reaches about 96% link utilization and CUBIC about 82%. Coverage-guided
fuzzing and model-based property testing found four real protocol bugs, all now fixed.
Profiling doubled the stack's in-memory throughput, from 744 MiB/s to 1.71 GiB/s.

```rust
let stack = Stack::new(Tap::open("tap0")?, Config::from_cidr("10.0.0.2/24", None)?);
let listener = TcpListener::bind(&stack, 8080)?;
loop {
    let (mut stream, peer) = listener.accept().await?;   // stream: AsyncRead + AsyncWrite
    tokio::spawn(async move { /* ... */ });
}
```

## 1. Introduction

TCP is usually experienced through the kernel's socket API, which hides almost everything
interesting: handshakes, retransmission timers, reassembly, flow control and congestion
control. Building a stack in userspace exposes all of it, and lets each mechanism be
measured against the kernel on the same link.

This project has three goals:

1. **Correctness under adversity.** The stack should deliver data intact over links that
   drop, duplicate, delay and reorder packets, and should survive arbitrary input.
2. **Competitive loss recovery.** With the same congestion-control algorithm, ustack's sender
   should keep pace with Linux.
3. **Testability.** Every protocol decision should be reachable from deterministic tests,
   with no TAP device, root, or wall clock.

The contributions are a sans-IO TCP implementation with an async Tokio front end (§2–3), an
evaluation against the Linux kernel (§5), and a verification setup combining invariant
checking, coverage-guided fuzzing and model-based property testing (§6).

## 2. Architecture

```
 tokio tasks ──► TcpListener / TcpStream ──► Stack (driver task, wakeups)
                                                │
                                   ┌────────────┴────────────┐
                                   │  Interface  (sans-IO)   │  ARP, IPv4, ICMP,
                                   │  └─ TCP socket table    │  readiness events
                                   │     └─ Tcb × N          │  state machine, CC
                                   └────────────┬────────────┘
                                                │ frames
                                     Device: TAP  |  in-memory pair
```

The core takes frames and timestamps in and returns frames and events out. A background
driver task owns the device: it feeds received frames to the core, sleeps until the next
timer deadline, and wakes exactly the tasks whose sockets changed. The core sits behind a
`std::sync::Mutex` that is never held across an `.await`.

| Path | Role |
|---|---|
| `crates/ustack-wire` | Zero-copy parse/emit for Ethernet, ARP, IPv4, ICMP and TCP (including SACK); checksums; wraparound-safe `SeqNum`. No `unsafe`, no I/O. |
| `crates/ustack/src/iface*` | Sans-IO `Interface`: ARP, IPv4 routing, ICMP, the TCP socket table, readiness events. |
| `crates/ustack/src/tcp*` | The per-connection state machine (`Tcb`) and congestion control (`tcp/cc.rs`). |
| `crates/ustack/src/stack.rs`, `socket.rs` | `Stack` driver and async `TcpListener` / `TcpStream`. |
| `crates/ustack/src/device.rs`, `tap.rs` | `Device` trait: Linux TAP (`IFF_TAP \| IFF_NO_PI`) or an in-memory pair. |
| `crates/ustack/src/impair.rs` | Optional in-driver loss, delay and reordering (`USTACK_IMPAIR`). |
| `crates/ustack/benches`, `fuzz/` | Criterion benchmarks with pprof flamegraphs; libFuzzer targets. |

## 3. TCP Implementation

**Connection management.** All eleven RFC 9293 states, active, passive and simultaneous
open and close, and RFC 6528 initial sequence numbers. Following RFC 5961, an RST or SYN that
does not match exactly draws a challenge ACK instead of resetting the connection.

**Reliability.** The retransmission timer follows RFC 6298, with Karn's rule and exponential
backoff. Out-of-order data goes to a range-based reassembly buffer. The stack also has a
persist timer for zero windows, delayed ACKs, receiver-side silly-window avoidance, and
RFC 7323 window scaling with 1 MiB buffers.

**Congestion control and recovery.** Reno (RFC 5681) and CUBIC (RFC 9438, the default) with
a 10-segment initial window (RFC 6928). Loss recovery is SACK-based (RFC 2018 and
RFC 6675-style pipe accounting), with NewReno partial ACKs (RFC 6582) for peers without SACK
and limited transmit (RFC 3042). Like BSD, pure ACKs carry `snd_max`, so a sender that
rewinds after a timeout can't livelock on its own ACKs. PRR (RFC 6937) was also implemented
but measured worse on this testbed, so it was removed.

**Hardening.** Defenses added after the bugs in §6.3: the peer MSS is clamped to at least
88 bytes, the window-scale shift is capped at 14, and ACKs sent in reply to invalid
zero-length segments are limited to one per 500 ms per connection.

## 4. Methodology

Unless stated otherwise, measurements use a 2-vCPU Linux VM, release builds, and a TAP
device at 10.0.0.1/24, with ustack at 10.0.0.2. Client and server share the VM's CPUs.
Absolute numbers vary considerably on this shared machine (the same build measured 26–62k
requests/s at different times), so every comparison was run back to back, alternating
between configurations. Loss and delay are injected inside ustack's driver in both
directions, because the VM's kernel lacks netem.

## 5. Evaluation

### 5.1 Request/response latency and throughput

An HTTP/1.1 keep-alive server (`examples/http_server`, one write per response) was measured
with `wrk -t2 -c50 -d30s`. The comparison is the same server on Linux TCP over loopback,
with `TCP_NODELAY` set because ustack has no Nagle algorithm.

| | ustack over TAP | Linux over loopback |
|---|---|---|
| Requests/s | 39,800 | 143,900 |
| Latency p50 / p99 | 1.24 ms / 2.5 ms | 0.22 ms / 3.5 ms |
| Errors | 0 | 0 |
| 100 MB response | 0.38 s (~265 MB/s) | 0.15 s (~650 MB/s) |

ustack reaches about 28% of the kernel's request rate, with a lower p99. The comparison
favors the kernel: loopback skips the device entirely, while every ustack frame crosses the
user/kernel boundary twice.

### 5.2 Throughput under random loss

![Throughput vs packet loss: ustack and Linux, CUBIC and Reno](docs/throughput-vs-loss.svg)

*Figure 1. Bulk-transfer goodput against loss rate, with 20 ms of added delay and loss in
both directions ([data](docs/throughput-vs-loss.csv)).*

With the same algorithm, ustack's sender is within about 10–20% of Linux at every loss rate.
Linux BBR, the kernel's default on this VM, is shown for reference. It does not treat random
loss as a congestion signal, so it stays fast where loss-based algorithms cannot.

SACK matters in the other direction too. Over 5% loss, 20 ms delay and 10% reordering, a
100 MB upload from the Linux kernel to ustack arrives byte-identical in 16 s. Before ustack
supported SACK, the same transfer crawled at 25–55 KB/s.

### 5.3 Bottleneck utilization

The discrete-event simulator models a 10 Mbit/s link with a 20 ms RTT and a 30-packet
drop-tail queue.

| Sender | Link utilization | Notes |
|---|---|---|
| Reno | ~96% | no retransmission timeouts |
| CUBIC | ~82% | a few timeouts when retransmissions are themselves lost |
| No congestion control | ~2% | the queue overflows and goodput collapses |

### 5.4 CPU cost of the stack

A Criterion benchmark moves 4 MiB between two full stacks in memory, so it measures only
ustack's own work. pprof flamegraphs ([before](docs/flamegraphs/bulk-before.svg),
[after](docs/flamegraphs/bulk-after.svg)) showed two hot spots. The receive path copied out
of its ring buffer one byte at a time, and every frame was hashed with SipHash. The fix copies
with at most two `memcpy`s, and hashes the connection table, which is keyed by the stack's own
sequential handles, with a single multiply. The 4-tuple index keeps SipHash, because remote
peers choose those keys.

| | Before | After |
|---|---|---|
| In-memory bulk transfer (both stacks) | 744 MiB/s | 1.71 GiB/s |
| Server user CPU, 5 × 100 MB uploads over TAP | 1.17 s | 0.92 s |

Over TAP, wall-clock results don't change: request rates and transfer times are the same
within noise, because per-packet syscalls and the kernel's side of the link dominate. Most of
the remaining in-memory cost is checksums, `memcpy` and one allocation per segment.

## 6. Verification

### 6.1 Invariants

`Tcb::check_invariants` asserts the properties every connection must satisfy at every
instant:

- `snd_una ≤ snd_nxt ≤ snd_max`, and bytes in flight never exceed the bytes buffered.
- Buffers stay within capacity, and the advertised window never exceeds free buffer space.
- The FIN sits at the end of the send stream.
- The SACK scoreboard is sorted and lies within the send window.
- A retransmission or persist timer is armed whenever data is outstanding.
- TIME-WAIT always has its timer, and CLOSED never has one.

`Interface::tcp_check_invariants` adds consistency between the socket table and its 4-tuple
index. The simulator, the fuzzers and the property tests all call these after every event.

### 6.2 Fuzzing and property testing

| Target | Input | Release, 10 min |
|---|---|---|
| `wire_parse` | Arbitrary bytes to every parser; anything that parses must re-emit identically | 561M execs, clean |
| `tcb_ops` | One TCB driven by structured segments, sends, receives, closes and timer firings | 9.5M execs, clean |
| `iface_frames` | A whole `Interface` fed valid, checksummed frames, app calls and ticks | 1.7M execs, clean |

Each target also ran clean for 5 minutes with overflow checks enabled. The model-based
property test (`iface/sockets/proptests.rs`) runs two complete stacks against each other
under random interleavings of application calls (send, recv, close, abort) and network
events (deliver, drop, duplicate, reorder, time passing). After every event it checks the
invariants above, checks that each side has received only a prefix of what the other sent,
and checks that every state transition is legal under RFC 9293. Then the network heals.
Unless an endpoint aborted, every byte must then arrive in order, with a clean EOF on both
sides. 100,000 cases pass. On top of that, 3,000 seeded simulator runs at 25% loss delivered
byte-identical data in all but one case, which was a legitimate SYN give-up.

### 6.3 Bugs found

| # | Found by | Bug | Fix |
|---|---|---|---|
| 1 | Fuzzing | A peer MSS of 1 with SACK made `mss − sack_option_len` wrap, so ustack emitted a ~4 GB "segment". | Clamp the peer MSS to at least 88 bytes, as Linux does. |
| 2 | Fuzzing (CI, debug build) | A window-scale option above 14 overflowed a shift: a panic in debug builds, a garbage send window in release. | Cap the shift at 14 (RFC 7323 §2.3). |
| 3 | Property tests | After an abort, a duplicated SYN opened a new connection on the same 4-tuple. A later call on the old handle removed the new connection from the lookup table. | Unindex a 4-tuple only if the entry still belongs to the closing handle. |
| 4 | Property tests | A stale and a fresh connection on the same 4-tuple each found the other's ACKs invalid and answered them forever. | Rate-limit ACKs to invalid zero-length segments (Linux `tcp_invalid_ratelimit`, RFC 5961 §7). |

Each bug has a regression test. Earlier simulator runs had found three more: a post-timeout
spurious-recovery storm, fast retransmit blocked by the congestion window, and a pure-ACK
livelock after a timeout rewind.

## 7. Limitations and Future Work

- **Loss detection.** CUBIC trails Reno on a shallow bottleneck because a lost
  retransmission can only be recovered by a timeout. RACK-TLP (RFC 8985) and HyStart++
  (RFC 9406) would address this.
- **Random loss.** A model-based algorithm such as BBR would close the gap with Linux's
  default.
- **Missing features.** No Nagle algorithm, no TCP timestamps (RFC 7323 TSopt), no IP
  fragmentation, no UDP, no IPv6.
- **I/O path.** Each frame costs a syscall. Batched TAP I/O or AF_XDP is the next step for
  wall-clock performance.

## Appendix A. Reproducing

```sh
sudo scripts/setup-tap.sh                                  # tap0 = 10.0.0.1/24, owned by you

# HTTP server (async API)
cargo run --release --example http_server -- tap0 10.0.0.2/24 8080
curl http://10.0.0.2:8080/
wrk -c 50 -d 30s http://10.0.0.2:8080/

# Echo server and client (driver API)
cargo run --example tcp_echo -- tap0 10.0.0.2/24 7
printf 'hello ustack\n' | nc -N 10.0.0.2 7
printf 'hi from linux\n' | nc -l 10.0.0.1 9000 &
cargo run --example tcp_hello -- tap0 10.0.0.2/24 10.0.0.1:9000 "hello from ustack"

# ICMP and RST only; raw frame dump
cargo run --example ping_responder -- tap0 10.0.0.2/24
cargo run --example tap_dump -- tap0
```

**Impaired links.** `http_server`, `tcp_echo` and `tcp_hello` read `USTACK_IMPAIR`, and
`http_server` also reads `USTACK_CC=reno|cubic`:

```sh
USTACK_IMPAIR="loss=0.05,delay=20ms,reorder=0.1" cargo run --release --example tcp_echo -- tap0 10.0.0.2/24 7
head -c 10000000 /dev/urandom > in.bin
nc -N 10.0.0.2 7 < in.bin > out.bin && cmp in.bin out.bin && echo identical
```

On kernels with netem, the kernel's side can be impaired instead:
`sudo tc qdisc add dev tap0 root netem loss 5% delay 20ms reorder 10%`.

**Tests, fuzzing, benchmarks.** None of these need root or TAP.

```sh
cargo test
PROPTEST_CASES=100000 cargo test --release -p ustack --lib proptests
cd fuzz && cargo +nightly fuzz run tcb_ops
cargo bench -p ustack --bench stack -- --profile-time 10    # flamegraphs under target/criterion
```

CI runs formatting, clippy and the full test suite, 2,000 property cases in a debug build,
and 60 seconds of each fuzz target.

## References

RFC 793 / 9293 (TCP) · RFC 826 (ARP) · RFC 792, 1122 (ICMP, host requirements) ·
RFC 2018 (SACK) · RFC 3042 (limited transmit) · RFC 5681 (congestion control) ·
RFC 5961 (blind-attack mitigation) · RFC 6298 (retransmission timer) · RFC 6528 (ISNs) ·
RFC 6582 (NewReno) · RFC 6675 (SACK loss recovery) · RFC 6928 (initial window) ·
RFC 6937 (PRR) · RFC 7323 (window scaling) · RFC 8985 (RACK-TLP) · RFC 9406 (HyStart++) ·
RFC 9438 (CUBIC)
