//! CPU cost of the stack itself, with no TAP device and no kernel in the way.
//!
//!     cargo bench -p ustack --bench stack
//!     cargo bench -p ustack --bench stack -- --profile-time 10   # + flamegraphs
//!
//! With `--profile-time`, pprof samples the benchmark (SIGPROF, no perf
//! needed) and writes `target/criterion/<bench>/profile/flamegraph.svg`.

use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use pprof::criterion::{Output, PProfProfiler};
use ustack::iface::{Config, Interface, SocketHandle};
use ustack::wire::ethernet::MacAddr;
use ustack::wire::{checksum, tcp::TcpRepr};

const A_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn iface(ip: Ipv4Addr) -> Interface {
    let o = ip.octets();
    Interface::new(Config {
        mac: MacAddr([0x02, 0, o[0], o[1], o[2], o[3]]),
        ip,
        prefix_len: 24,
        gateway: None,
    })
}

struct Pair {
    a: Interface,
    b: Interface,
    ha: SocketHandle,
    hb: SocketHandle,
    now: Instant,
}

impl Pair {
    fn connected() -> Pair {
        let (mut a, mut b) = (iface(A_IP), iface(B_IP));
        let now = Instant::now();
        b.tcp_listen(80, 1).unwrap();
        let ha = a.tcp_connect(SocketAddrV4::new(B_IP, 80), now).unwrap();
        for _ in 0..4 {
            while let Some(f) = a.poll_transmit() {
                b.receive(&f, now);
            }
            while let Some(f) = b.poll_transmit() {
                a.receive(&f, now);
            }
        }
        let hb = b.tcp_accept(80).unwrap();
        Pair { a, b, ha, hb, now }
    }

    fn pump(&mut self) -> bool {
        let mut moved = false;
        while let Some(f) = self.a.poll_transmit() {
            self.b.receive(&f, self.now);
            moved = true;
        }
        while let Some(f) = self.b.poll_transmit() {
            self.a.receive(&f, self.now);
            moved = true;
        }
        moved
    }

    /// Push `total` bytes from A to B through both stacks.
    fn transfer(&mut self, data: &[u8], total: usize, sink: &mut [u8]) {
        let (mut sent, mut got) = (0, 0);
        while got < total {
            if sent < total {
                let n = (total - sent).min(data.len());
                sent += self.a.tcp_send(self.ha, &data[..n], self.now).unwrap();
            }
            let moved = self.pump();
            while let Ok(n) = self.b.tcp_recv(self.hb, sink, self.now) {
                if n == 0 {
                    break;
                }
                got += n;
            }
            if !moved {
                // Only the delayed ACK can be holding things up.
                self.now += Duration::from_millis(50);
                self.a.poll(self.now);
                self.b.poll(self.now);
            }
        }
    }
}

fn bulk(c: &mut Criterion) {
    const TOTAL: usize = 4 << 20;
    let data = vec![0x5au8; 64 << 10];
    let mut sink = vec![0u8; 64 << 10];
    let mut g = c.benchmark_group("tcp");
    g.throughput(Throughput::Bytes(TOTAL as u64));
    g.sample_size(20);
    let mut pair = Pair::connected();
    g.bench_function("bulk_4MiB_in_memory", |b| {
        b.iter(|| pair.transfer(&data, TOTAL, &mut sink))
    });
    g.finish();
}

fn wire(c: &mut Criterion) {
    let mut g = c.benchmark_group("wire");
    let payload = vec![0xa5u8; 1460];
    g.throughput(Throughput::Bytes(payload.len() as u64));
    g.bench_function("checksum_1460", |b| {
        b.iter(|| checksum::checksum(black_box(&payload)))
    });

    // A real data segment, captured from the stack.
    let mut pair = Pair::connected();
    pair.a.tcp_send(pair.ha, &payload, pair.now).unwrap();
    let frame = pair.a.poll_transmit().unwrap();
    let tcp = &frame[14 + 20..];
    g.bench_function("tcp_parse_1460", |b| {
        b.iter(|| {
            TcpRepr::parse(black_box(tcp), A_IP, B_IP)
                .unwrap()
                .payload
                .len()
        })
    });
    g.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().with_profiler(PProfProfiler::new(997, Output::Flamegraph(None)));
    targets = bulk, wire
}
criterion_main!(benches);
