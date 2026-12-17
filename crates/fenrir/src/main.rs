//! Fenrir: a network-wide DNS sinkhole for a Raspberry Pi.
//!
//! This binary will hold both the daemon (`fenrir serve`) and the CLI that talks to a running
//! daemon's HTTP API. The `serve` wiring arrives in M1.14 (see `tasks/todo.md`).

fn main() {
    println!("fenrir {}", env!("CARGO_PKG_VERSION"));
}
