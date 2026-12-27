//! HTTP fetches for mods (through the host's `curl`). The Linux implementation encodes requests
//! into a fixed binary message and runs curl in a helper process with descriptor passing; the
//! Windows port keeps the request/answer types and performs the fetch through the system curl
//! executable with plain pipes.

use std::io;
use std::process::{Command, Stdio};

pub const MOST_BODY: u64 = 16 << 20;
pub const MOST_URL: usize = 8 << 10;
pub const MOST_HEADERS: usize = 16 << 10;
pub const MOST_TIMEOUT_MS: u32 = 120_000;
pub const CHUNK: usize = 64 << 10;
pub const TRUNCATED: u32 = 1 << 0;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Get {
    pub url: String,
    pub headers: String,
    pub timeout_ms: u32,
    pub connect_timeout_ms: u32,
    pub body_cap: u64,
}

pub fn new(url: &str, headers: &str, timeout_ms: u32, connect_timeout_ms: u32, body_cap: u64) -> Option<Get> {
    if url.is_empty() || url.len() > MOST_URL || headers.len() > MOST_HEADERS {
        return None;
    }
    if body_cap > MOST_BODY || timeout_ms > MOST_TIMEOUT_MS {
        return None;
    }
    Some(Get {
        url: url.to_owned(),
        headers: headers.to_owned(),
        timeout_ms,
        connect_timeout_ms,
        body_cap,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    pub error: i32,
    pub status: u32,
    pub flags: u32,
    pub body: Vec<u8>,
}

pub struct Curl {
    pub program: &'static str,
    pub protocols: &'static str,
}

pub const CURL: Curl = Curl {
    program: "curl",
    protocols: "=https",
};

/// Runs `curl` for `get`, capturing the body (up to its cap) and the HTTP status.
pub fn run(curl: &Curl, get: &Get, _cancel: Option<&std::fs::File>) -> Option<Answer> {
    let mut command = Command::new(curl.program);
    command
        .arg("-sS")
        .arg("--proto")
        .arg(curl.protocols)
        .arg("--max-time")
        .arg(format!("{:.3}", f64::from(get.timeout_ms) / 1000.0))
        .arg("--connect-timeout")
        .arg(format!("{:.3}", f64::from(get.connect_timeout_ms) / 1000.0))
        .arg("-w")
        .arg("\n%{http_code}")
        .arg(&get.url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if !get.headers.is_empty() {
        for line in get.headers.lines() {
            if !line.trim().is_empty() {
                command.arg("-H").arg(line);
            }
        }
    }
    let output = command.output().ok()?;
    if !output.status.success() {
        return Some(Answer {
            error: output.status.code().unwrap_or(-1),
            status: 0,
            flags: 0,
            body: Vec::new(),
        });
    }
    let stdout = output.stdout;
    let split = stdout.iter().rposition(|&b| b == b'\n').unwrap_or(stdout.len());
    let body = &stdout[..split];
    let status = std::str::from_utf8(&stdout[(split + 1).min(stdout.len())..])
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let mut flags = 0;
    let body = if body.len() as u64 > get.body_cap {
        flags |= TRUNCATED;
        &body[..get.body_cap as usize]
    } else {
        body
    };
    Some(Answer {
        error: 0,
        status,
        flags,
        body: body.to_vec(),
    })
}

pub fn is_request(_message: &[u8]) -> bool {
    false
}

pub fn encode(_get: &Get) -> Vec<u8> {
    Vec::new()
}

pub fn decode(_message: &[u8]) -> Option<Get> {
    None
}

pub fn send_answer(_socket: &mut std::fs::File, _answer: &Answer) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "descriptor passing is not available on Windows"))
}

pub fn receive_answer(_socket: &mut std::fs::File) -> io::Result<Answer> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "descriptor passing is not available on Windows"))
}
