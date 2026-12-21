//! A small HTTP/1.1 server on ustack's async `TcpListener`.
//!
//!   sudo scripts/setup-tap.sh
//!   cargo run --release --example http_server -- tap0 10.0.0.2/24 8080
//!   curl http://10.0.0.2:8080/
//!   curl -o /dev/null http://10.0.0.2:8080/bytes/10000000
//!   wrk -c 50 -d 30s http://10.0.0.2:8080/
//!
//! The same handler can run on the kernel's TCP for comparison:
//!   cargo run --release --example http_server -- --kernel 127.0.0.1:8081
//!
//! Routes: `/` (a greeting), `/bytes/N` (N bytes), `/stats` (stack counters).
//! A request with a body (`curl --data-binary @file`) gets back the body's length
//! and FNV-1a hash, to check uploads arrived intact.
//! `USTACK_CC=reno|cubic|none` picks congestion control, `USTACK_IMPAIR` adds loss.
//! Supports keep-alive, `Content-Length` request bodies and `HEAD`.

use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use ustack::iface::Config;
use ustack::impair::Impairment;
use ustack::{Stack, TcpListener};

const MAX_HEADER_BYTES: usize = 16 * 1024;

struct Request {
    method: String,
    path: String,
    keep_alive: bool,
    /// Length and FNV-1a 64-bit hash of the request body, to verify uploads.
    body: Option<(usize, u64)>,
}

/// Read one request (line + headers, skipping any body). `None` at clean EOF.
async fn read_request<R: AsyncRead + Unpin>(
    r: &mut BufReader<R>,
) -> std::io::Result<Option<Request>> {
    let mut line = String::new();
    if r.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(path), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad request line",
        ));
    };
    let (method, path) = (method.to_string(), path.to_string());
    let mut keep_alive = version == "HTTP/1.1";
    let mut content_length = 0usize;
    let mut header_bytes = line.len();
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h).await?;
        header_bytes += n;
        if n == 0 || header_bytes > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "headers too long or truncated",
            ));
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((name, value)) = h.split_once(':') {
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => content_length = value.parse().unwrap_or(0),
                "connection" if value.eq_ignore_ascii_case("close") => keep_alive = false,
                "connection" if value.eq_ignore_ascii_case("keep-alive") => keep_alive = true,
                _ => {}
            }
        }
    }
    // Read the body, keeping only its length and FNV-1a hash.
    let body = if content_length > 0 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut left = content_length;
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let n = r.read(&mut buf[..left.min(64 * 1024)]).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "body truncated",
                ));
            }
            for &b in &buf[..n] {
                hash = (hash ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
            }
            left -= n;
        }
        Some((content_length, hash))
    } else {
        None
    };
    Ok(Some(Request {
        method,
        path,
        keep_alive,
        body,
    }))
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    stats: Arc<dyn Fn() -> String + Send + Sync>,
) -> std::io::Result<()> {
    let (r, mut w) = tokio::io::split(stream);
    let mut r = BufReader::new(r);
    while let Some(req) = read_request(&mut r).await? {
        let (status, body): (&str, Vec<u8>) = match req.path.as_str() {
            _ if req.body.is_some() => {
                let (len, hash) = req.body.unwrap();
                (
                    "200 OK",
                    format!("received {len} bytes, fnv1a64={hash:016x}\n").into_bytes(),
                )
            }
            "/" => ("200 OK", b"Hello from ustack!\n".to_vec()),
            "/stats" => ("200 OK", stats().into_bytes()),
            p => match p
                .strip_prefix("/bytes/")
                .and_then(|n| n.parse::<usize>().ok())
            {
                Some(n) if n <= 1 << 30 => ("200 OK", vec![b'x'; n]),
                _ => ("404 Not Found", b"not found\n".to_vec()),
            },
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: {}\r\n\r\n",
            body.len(),
            if req.keep_alive {
                "keep-alive"
            } else {
                "close"
            }
        );
        // One write per response: with the kernel's TCP, two small writes
        // would hit Nagle + delayed ACK and stall ~40 ms per request.
        let mut response = head.into_bytes();
        if req.method != "HEAD" {
            response.extend_from_slice(&body);
        }
        w.write_all(&response).await?;
        w.flush().await?;
        if !req.keep_alive {
            break;
        }
    }
    w.shutdown().await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.first().map(String::as_str) == Some("--kernel") {
        let addr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:8081");
        let listener = tokio::net::TcpListener::bind(addr).await?;
        println!("HTTP on the kernel's TCP at {addr}");
        let stats: Arc<dyn Fn() -> String + Send + Sync> =
            Arc::new(|| "kernel stack\n".to_string());
        loop {
            let (s, _) = listener.accept().await?;
            s.set_nodelay(true)?; // ustack has no Nagle; compare like with like
            let stats = stats.clone();
            tokio::spawn(async move {
                let _ = serve(s, stats).await;
            });
        }
    }

    let dev = args.first().cloned().unwrap_or_else(|| "tap0".into());
    let cidr = args.get(1).cloned().unwrap_or_else(|| "10.0.0.2/24".into());
    let port: u16 = args.get(2).map(|p| p.parse()).transpose()?.unwrap_or(8080);

    let impairment = Impairment::from_env()?;
    let stack = Stack::with_impairment(
        ustack::tap::Tap::open(&dev)?,
        Config::from_cidr(&cidr, None)?,
        impairment,
    );
    if let Ok(cc) = std::env::var("USTACK_CC") {
        stack.set_congestion_control(cc.parse()?);
    }
    let listener = TcpListener::bind(&stack, port)?;
    println!("HTTP on ustack at {} ({dev})", listener.local_addr());

    let stats: Arc<dyn Fn() -> String + Send + Sync> = {
        let stack = stack.clone();
        Arc::new(move || format!("{:#?}\n", stack.stats()))
    };
    loop {
        let (stream, peer) = listener.accept().await?;
        let stats = stats.clone();
        tokio::spawn(async move {
            if let Err(e) = serve(stream, stats).await {
                tracing::debug!("{peer}: {e}");
            }
        });
    }
}
