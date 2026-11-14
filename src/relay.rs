use crate::error::{Result, TallyError};
use crate::sync::compute_missing_ops;
use crate::types::{Frontier, OpId, RawOp, StreamId};
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Default)]
struct RelayStore {
    streams: BTreeMap<StreamId, Vec<RawOp>>,
    seen_ids: BTreeSet<OpId>,
}

/// Blind HTTP/1.1 relay (Layer 5) that stores and forwards signed operations
/// without inspecting or decrypting sensitive payloads.
pub struct BlindHttpRelay {
    addr: SocketAddr,
    shutdown_tx: Option<mpsc::Sender<()>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl BlindHttpRelay {
    /// Starts a lightweight blind HTTP relay server bound to `127.0.0.1:0` (ephemeral port).
    pub fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let store = Arc::new(Mutex::new(RelayStore::default()));
        let (tx, rx) = mpsc::channel::<()>();

        let handle = thread::spawn(move || {
            loop {
                if rx.try_recv().is_ok() {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&store);
                        let _ = stream.set_nonblocking(false);
                        let _ = handle_connection(stream, &st);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            shutdown_tx: Some(tx),
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Pushes operations for a stream to the blind HTTP relay over TCP/HTTP.
    pub fn push_ops(base_url: &str, stream: &StreamId, ops: &[RawOp]) -> Result<usize> {
        let body =
            bincode::serialize(ops).map_err(|e| TallyError::Serialization(e.to_string()))?;
        let path = format!("/streams/{}/ops", stream.as_str());
        let resp_body = http_post(base_url, &path, &body)?;
        let count: usize = bincode::deserialize(&resp_body)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        Ok(count)
    }

    /// Pulls missing operations for `remote_heads` from the blind HTTP relay over TCP/HTTP.
    pub fn pull_missing(
        base_url: &str,
        stream: &StreamId,
        remote_heads: &Frontier,
    ) -> Result<Vec<RawOp>> {
        let body = bincode::serialize(remote_heads)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        let path = format!("/streams/{}/missing", stream.as_str());
        let resp_body = http_post(base_url, &path, &body)?;
        let ops: Vec<RawOp> = bincode::deserialize(&resp_body)
            .map_err(|e| TallyError::Serialization(e.to_string()))?;
        Ok(ops)
    }
}

fn read_http_message<R: Read>(stream: R) -> Result<(String, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut first_line = String::new();
    reader.read_line(&mut first_line)?;
    let mut content_length = 0usize;

    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok((first_line, body))
}

fn write_http_response(mut tcp: TcpStream, status: &str, body: &[u8]) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        body.len()
    );
    tcp.write_all(header.as_bytes())?;
    tcp.write_all(body)?;
    tcp.flush()?;
    Ok(())
}

fn handle_connection(mut tcp: TcpStream, store: &Mutex<RelayStore>) -> Result<()> {
    let (request_line, body) = read_http_message(&mut tcp)?;
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_http_response(tcp, "400 Bad Request", b"bad request");
    }
    let method = parts[0];
    let path = parts[1];

    if method == "POST" {
        if let Some(rest) = path.strip_prefix("/streams/") {
            if let Some(stream_name) = rest.strip_suffix("/ops") {
                let ops: Vec<RawOp> = bincode::deserialize(&body)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                let stream_id = StreamId::new(stream_name);
                let mut guard = store.lock();
                let mut added = 0usize;
                for op in ops {
                    if guard.seen_ids.insert(op.header.id) {
                        guard.streams.entry(stream_id.clone()).or_default().push(op);
                        added += 1;
                    }
                }
                let resp = bincode::serialize(&added)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                return write_http_response(tcp, "200 OK", &resp);
            } else if let Some(stream_name) = rest.strip_suffix("/missing") {
                let remote_heads: Frontier = bincode::deserialize(&body)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                let stream_id = StreamId::new(stream_name);
                let guard = store.lock();
                let all_ops = guard.streams.get(&stream_id).map(|v| v.as_slice()).unwrap_or(&[]);
                let missing = compute_missing_ops(all_ops, &remote_heads);
                let resp = bincode::serialize(&missing)
                    .map_err(|e| TallyError::Serialization(e.to_string()))?;
                return write_http_response(tcp, "200 OK", &resp);
            }
        }
    }

    write_http_response(tcp, "404 Not Found", b"not found")
}

fn http_post(base_url: &str, path: &str, body: &[u8]) -> Result<Vec<u8>> {
    let host_port = base_url.strip_prefix("http://").unwrap_or(base_url);
    let mut tcp = TcpStream::connect(host_port)?;
    let req_head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        path,
        host_port,
        body.len()
    );
    tcp.write_all(req_head.as_bytes())?;
    tcp.write_all(body)?;
    tcp.flush()?;

    let (status_line, resp_body) = read_http_message(&mut tcp)?;
    if !status_line.contains("200") {
        return Err(TallyError::Storage(format!(
            "HTTP relay error: {}",
            status_line.trim()
        )));
    }
    Ok(resp_body)
}

impl Drop for BlindHttpRelay {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
