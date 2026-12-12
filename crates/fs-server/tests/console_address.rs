//! A MinIO compose file's command line, run unchanged:
//! `server /data --console-address ":9001"`, with the image's
//! `FLASHSCRIBE_ADDRESS=:9000` (Dockerfile). The server must start, answer
//! the health check on the S3 port and serve the console on 9001.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One HTTP/1.1 GET: (status, headers, body).
fn get(port: u16, path: &str, headers: &str) -> std::io::Result<(u16, String, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{headers}Connection: close\r\n\r\n"
    )?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((status, head.to_ascii_lowercase(), body.to_string()))
}

#[test]
fn compose_command_line_serves_console_on_9001() {
    let dir = std::env::temp_dir().join(format!("fs-console-address-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home")).expect("temp dir");
    let data = dir.join("data");
    let log = std::fs::File::create(dir.join("server.log")).expect("log");
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_flashscribe"))
            .args(["server"])
            .arg(&data)
            .args(["--console-address", ":9001"])
            .env("FLASHSCRIBE_ADDRESS", ":9000")
            .env("HOME", dir.join("home"))
            .env("MINIO_ROOT_USER", "minioadmin")
            .env("MINIO_ROOT_PASSWORD", "minioadmin")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("start flashscribe"),
    );
    let started = Instant::now();
    loop {
        if let Some(status) = server.0.try_wait().expect("wait") {
            let log = std::fs::read_to_string(dir.join("server.log")).unwrap_or_default();
            panic!("flashscribe exited ({status}):\n{log}");
        }
        if let Ok((200, _, _)) = get(9000, "/minio/health/live", "") {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "no health check answer on :9000"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // The console port: `/` leads to the console, which is served there.
    let (status, head, _) = get(9001, "/", "").expect("console port");
    assert_eq!(status, 302, "{head}");
    assert!(head.contains("location: /flashscribe/console/"), "{head}");
    let (status, head, body) = get(9001, "/flashscribe/console/", "").expect("console");
    assert_eq!(status, 200, "{head}");
    assert!(head.contains("content-type: text/html"), "{head}");
    assert!(body.contains("app.js"), "{body}");
    let (status, _, _) = get(9001, "/flashscribe/console/app.js", "").expect("app.js");
    assert_eq!(status, 200);
    // The console calls the API on its own origin: it is the same endpoint.
    let (status, _, _) = get(9001, "/minio/health/live", "").expect("health on 9001");
    assert_eq!(status, 200);

    // The console stays on the S3 port, and unsigned S3 requests there are
    // still S3 requests.
    let (status, _, _) = get(9000, "/flashscribe/console/", "").expect("console on 9000");
    assert_eq!(status, 200);
    let (status, _, body) = get(9000, "/", "").expect("S3 port root");
    assert_eq!(status, 403, "{body}");

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
