# ustack plan

**Goal:** a TCP/IP stack written from scratch in Rust that runs in userspace on a Linux TAP
device. Done = `curl http://10.0.0.2:8080/` and `wrk` are served by an HTTP server running
on *our* TCP, transfers stay correct under injected loss/reordering, and the README has
benchmarks against the kernel stack.

## Architecture

```
examples/http_server     tiny HTTP/1.1 server (the demo)
─────────────────────────────────────────────────────────
ustack::socket           TcpListener / TcpStream (AsyncRead + AsyncWrite)
ustack driver            tokio task: select { tap readable, timer, socket wakeups }
ustack::iface (core)     sans-IO: ARP · IPv4 · ICMP · TCP sockets · timers
                         receive(frame, now) → poll_transmit() → poll_at()
ustack-wire              zero-copy parse/emit, checksums, SeqNum
─────────────────────────────────────────────────────────
Device                   Tap (now) · AF_XDP / io_uring (stretch)
```

### Design decisions
1. **TAP, not TUN.** TAP gives us Ethernet frames, so we have to do Ethernet + ARP ourselves.
2. **Sans-IO core.** The protocol core has no I/O and no clock. Callers pass `now`, get
   frames out, and ask `poll_at()` for the next timer deadline. Every TCP transition is
   deterministic and testable, and two cores can be wired together in memory with
   simulated loss.
3. **Single owner of state.** Core lives behind `Arc<Mutex<_>>`; sockets register `Waker`s
   in the core (smoltcp-style). No per-connection tasks or channels.
4. **Tokio first**, behind a `Device` abstraction so an io_uring backend can drop in later.
5. **`unsafe` only in `tap.rs`.** `ustack-wire` is `#![forbid(unsafe_code)]`.

## Milestones

- [x] **M0: Workspace + wire formats.** Ethernet, ARP, IPv4, ICMP, TCP (options, SeqNum
      serial arithmetic), RFC 1071 checksums. Async TAP device, ARP cache.
- [x] **M1: Link/network layer.** `iface.rs` sans-IO core + async driver.
      Done when `ping 10.0.0.2` works and `nc 10.0.0.2 80` gets *connection refused*.
      ✅ Verified against the Linux kernel: ~0.2 ms ping RTT, RST, ICMP port unreachable.
- [ ] **M2: TCP state machine.** TCB, all 11 states, RFC 6528 ISNs, RFC 9293 §3.10.7
      segment-acceptability checks, RST handling; passive open, then active open.
      Done when `nc` connects and closes cleanly and every transition has a test.
- [ ] **M3: Reliable delivery.** Send/recv ring buffers, flow control + window scaling,
      out-of-order reassembly, RTO per RFC 6298 (Karn's algorithm, backoff), delayed ACK.
      Done when 100 MB transfers checksum-equal under
      `tc qdisc add dev tap0 root netem loss 5% delay 20ms reorder 10%`.
- [ ] **M4: Async socket API.** `bind`/`accept`/`connect`, `AsyncRead`/`AsyncWrite`,
      backpressure, `shutdown`. Done when the HTTP server survives `curl` and `wrk`.
- [ ] **M5: Congestion control.** Reno, then CUBIC (RFC 9438); fast retransmit/recovery;
      optional SACK. Done when throughput-vs-loss is plotted.
- [ ] **M6: Hardening + perf.** `cargo-fuzz` the parsers, proptest TCP against a model,
      benchmarks vs the kernel, flamegraphs. Stretch: AF_XDP backend, IP reassembly, UDP.

## Testing layers
1. Unit tests in `ustack-wire`.
2. **Simulation:** two sans-IO cores talking in memory with a fake clock and seeded
   loss/dup/reorder. This is where most TCP bugs get caught.
3. **Integration:** real Linux kernel over TAP (+ netem). Linux is the reference peer.
4. Fuzzing.

---

## M1 spec (done)

Add `crates/ustack/src/iface.rs`:

```rust
pub struct Config { pub mac: MacAddr, pub ip: Ipv4Addr, pub prefix_len: u8, pub gateway: Option<Ipv4Addr> }

impl Interface {
    pub fn new(cfg: Config) -> Self;
    /// Process one received Ethernet frame. Never panics on any input.
    pub fn receive(&mut self, frame: &[u8], now: Instant);
    /// Next frame to put on the wire, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>>;
    /// Earliest time `poll(now)` has work (ARP retries for now; TCP timers later).
    pub fn poll_at(&self) -> Option<Instant>;
    /// Run timers.
    pub fn poll(&mut self, now: Instant);
    pub fn stats(&self) -> &Stats;
}
```

Behaviour:
- Drop frames not addressed to our MAC, broadcast, or (optionally) multicast.
- **ARP:** reply to requests for our IP. Use RFC 826's merge rule: learn the sender
  if we already know it *or* the request targets us. Flush parked packets on learn.
- **IPv4:** verify header, drop fragments (count them), drop packets not for our IP.
- **ICMP:** answer echo requests. Replies go out through a shared `send_ipv4()` that does
  next-hop selection (on-link vs gateway) and ARP resolve-or-park.
- **TCP to a closed port:** send RST per RFC 9293 §3.10.7.1. If the segment has an ACK:
  `<SEQ=SEG.ACK><CTL=RST>`, otherwise `<SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>`.
  Never RST a RST.
- **UDP:** ICMP port unreachable (rate-limit optional).
- `Stats` counters for every drop reason.

Driver (`lib.rs`): `run(tap, iface)` loops on `tokio::select!` over `tap.recv()` and
`sleep_until(poll_at)`, draining `poll_transmit()` after each event.

Example `examples/ping_responder.rs`, then:
```
sudo scripts/setup-tap.sh
cargo run --example ping_responder -- tap0 10.0.0.2/24
ping 10.0.0.2            # replies
nc -v 10.0.0.2 80        # Connection refused
```

Tests to write (sans-IO, no TAP needed):
- ARP request for us → correct reply; for someone else → nothing
- ping after ARP → echo reply with same ident/seq/data, correct checksums
- ping from unknown host → our ARP request first, then the reply once ARP resolves
- ARP retry fires after 1 s via `poll_at`/`poll`
- TCP SYN → RST|ACK with `ack = seq + 1`; TCP RST → nothing
- corrupted IPv4/ICMP checksum → dropped and counted
- random bytes never panic (a quick proptest/loop over random buffers)

## Workflow
One branch + PR per milestone (or per meaningful chunk). Claude reviews PRs.
