use crate::models::ControlInfo;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 8192;

pub struct ControlServer {
    pub port: u16,
    stop_flag: Arc<AtomicBool>,
}

impl ControlServer {
    pub fn start(token: String, stop_flag: Arc<AtomicBool>) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Не удалось открыть локальный порт IPC: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Ошибка local_addr: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Ошибка set_nonblocking: {e}"))?;

        let flag_clone = Arc::clone(&stop_flag);
        std::thread::spawn(move || {
            while !flag_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let tok = token.clone();
                        let fl = Arc::clone(&flag_clone);
                        std::thread::spawn(move || {
                            handle_client(stream, port, &tok, &fl);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(60));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        });

        Ok(Self { port, stop_flag })
    }

    pub fn request_stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
    }
}

fn handle_client(mut stream: TcpStream, port: u16, expected_token: &str, stop_flag: &Arc<AtomicBool>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut reader = BufReader::new(&stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    if request_line.len() > 2048 {
        send_http(&mut stream, 431, r#"{"error":"request line too large"}"#);
        return;
    }

    let mut total_bytes = request_line.len();
    let mut headers = Vec::new();
    loop {
        if headers.len() >= MAX_HEADERS {
            send_http(&mut stream, 431, r#"{"error":"too many headers"}"#);
            return;
        }
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        total_bytes += line.len();
        if total_bytes > MAX_HEADER_BYTES {
            send_http(&mut stream, 431, r#"{"error":"headers too large"}"#);
            return;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    let header_val = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };

    // Strict DNS-rebinding & CSRF protection
    let expected_host_ip = format!("127.0.0.1:{port}");
    let expected_host_lh = format!("localhost:{port}");
    match header_val("host") {
        Some(h) if h.eq_ignore_ascii_case(&expected_host_ip) || h.eq_ignore_ascii_case(&expected_host_lh) => {}
        _ => {
            send_http(&mut stream, 403, r#"{"error":"forbidden host"}"#);
            return;
        }
    }

    if let Some(origin) = header_val("origin") {
        let ok_origin = origin.eq_ignore_ascii_case(&format!("http://{expected_host_ip}"))
            || origin.eq_ignore_ascii_case(&format!("http://{expected_host_lh}"));
        if !ok_origin {
            send_http(&mut stream, 403, r#"{"error":"forbidden origin"}"#);
            return;
        }
    }

    let expected_auth = format!("Bearer {expected_token}");
    match header_val("authorization") {
        Some(auth) if constant_time_eq(auth.as_bytes(), expected_auth.as_bytes()) => {}
        _ => {
            send_http(&mut stream, 401, r#"{"error":"unauthorized"}"#);
            return;
        }
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        send_http(&mut stream, 400, r#"{"error":"bad request"}"#);
        return;
    }
    let method = parts[0];
    let path = parts[1];

    match (method, path) {
        ("GET", "/health") => {
            send_http(&mut stream, 200, r#"{"status":"ok"}"#);
        }
        ("POST", "/stop") => {
            send_http(&mut stream, 200, r#"{"status":"stopping"}"#);
            stop_flag.store(true, Ordering::SeqCst);
        }
        _ => {
            send_http(&mut stream, 404, r#"{"error":"not found"}"#);
        }
    }
}

fn send_http(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn send_control_request(ctrl: &ControlInfo, method: &str, path: &str) -> Result<String, String> {
    let addr = format!("127.0.0.1:{}", ctrl.port);
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("{e}"))?,
        Duration::from_secs(2),
    )
    .map_err(|e| format!("Не удалось подключиться к контроллеру {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));

    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        ctrl.port, ctrl.token
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Ошибка отправки IPC-запроса: {e}"))?;

    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("Ошибка чтения ответа IPC: {e}"))?;

    if !resp.starts_with("HTTP/1.1 200") {
        return Err(format!("IPC вернул ошибку: {}", resp.lines().next().unwrap_or("")));
    }
    Ok(resp)
}
