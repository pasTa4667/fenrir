//! Real production subprocess, local-only queries, SIGTERM and SQLite reopen.
use fenrir::{Config, open_managed};
use fenrir_store::{Database, read_history};
use fenrir_testkit::QueryBuilder;
use std::{
    net::UdpSocket,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
fn production_shutdown_flushes_history_and_restart_preserves_state() {
    let dir =
        std::env::temp_dir().join(format!("fenrir-production-history-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let api = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let path = dir.join("fenrir.toml");
    std::fs::write(&path,format!("[server]\nlisten=['127.0.0.1:{port}']\nrate_count=1\n[api]\nport={api}\n[upstream]\nservers=['127.0.0.1:9']\n[storage]\ndata_dir='{}'\n[blocking]\ndeny=['history.test']\n[maintenance]\nflush_interval_secs=60\n",dir.display())).unwrap();
    for run in 0..2 {
        let mut process = Process(
            Command::new(env!("CARGO_BIN_EXE_fenrir"))
                .args(["serve", "--config"])
                .arg(&path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(("127.0.0.1", port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let query = QueryBuilder::new("history.test", 1).build();
        let mut reply = [0; 512];
        let mut received = false;
        for _ in 0..50 {
            socket.send(&query).unwrap();
            if socket.recv(&mut reply).is_ok() {
                received = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(received, "daemon did not start");
        assert_eq!(reply.get(3).unwrap() & 15, 0);
        socket.send(&query).unwrap();
        socket.recv(&mut reply).unwrap();
        assert_eq!(reply.get(3).unwrap() & 15, 5);
        assert!(
            Command::new("sh")
                .args([
                    "-c",
                    "kill -TERM \"$1\"",
                    "fenrir-test",
                    &process.0.id().to_string()
                ])
                .status()
                .unwrap()
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "shutdown timed out");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success());
        let rows = read_history(&Database::reader(&dir, true).unwrap(), 100).unwrap();
        assert_eq!(rows.len(), run + 1, "rate-limited query must not be logged");
        assert!(
            rows.iter()
                .all(|r| r.domain == "history.test" && r.status == 3)
        );
    }
    let startup = open_managed(&Config::load(&path).unwrap()).unwrap();
    assert_eq!(startup.state.domains[0].name, "history.test");
    startup.writer.shutdown().unwrap();
    drop(startup.lock);
    std::fs::remove_dir_all(dir).unwrap();
}
