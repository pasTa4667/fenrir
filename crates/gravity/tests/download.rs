use fenrir_gravity::{Cached, Downloader};
use std::io::{Read, Write};

/// Every URL here has an IP address, so nobody answers lookups.
fn downloader(limit: usize) -> Result<Downloader, fenrir_gravity::Error> {
    Downloader::new(limit, tokio::sync::mpsc::channel(1).0)
}

fn read_request(socket: &mut std::net::TcpStream) -> std::io::Result<String> {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        if request.len() >= 8192 {
            return Err(std::io::Error::other("oversized test request"));
        }
        let mut byte = [0];
        socket.read_exact(&mut byte)?;
        request.extend_from_slice(&byte);
    }
    String::from_utf8(request).map_err(std::io::Error::other)
}

#[tokio::test]
async fn conditional_requests_limits_and_bad_status() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/list", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for (i, response) in [
            "HTTP/1.1 200 OK\r\nETag: \"one\"\r\nContent-Length: 7\r\nConnection: close\r\n\r\na.test\n",
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
        ].into_iter().enumerate() {
            let (mut socket, _) = listener.accept().unwrap();
            let request = read_request(&mut socket).unwrap().to_ascii_lowercase();
            if i == 1 { assert!(request.contains("if-none-match: \"one\"")); }
            socket.write_all(response.as_bytes()).unwrap();
        }
    });
    let download = downloader(32).unwrap();
    let first = download.fetch(&url, None).await.unwrap();
    assert_eq!(first.body, "a.test\n");
    assert_eq!(download.fetch(&url, Some(&first)).await.unwrap(), first);
    assert!(download.fetch(&url, Some(&first)).await.is_err());
    assert!(download.fetch(&url, None).await.is_err());
    assert_eq!(first.body, "a.test\n");
    assert!(download.fetch("file:///etc/hosts", None).await.is_err());
    assert!(
        download
            .fetch("http://user:pass@127.0.0.1", None)
            .await
            .is_err()
    );
    server.join().unwrap();
}

#[tokio::test]
async fn truncated_chunked_utf8_and_uncached_304_are_bounded() {
    use fenrir_gravity::Error;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/list", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\na.test\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\n123456\r\n0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n\xff"[..],
            &b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\na.test\n"[..],
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            let request = read_request(&mut socket).unwrap();
            assert!(request.starts_with("GET /list "));
            socket.write_all(response).unwrap();
        }
    });
    let client = downloader(32).unwrap();
    assert!(matches!(
        client.fetch(&url, None).await,
        Err(Error::Http(_))
    ));
    assert!(matches!(
        downloader(5).unwrap().fetch(&url, None).await,
        Err(Error::Limit)
    ));
    assert!(matches!(
        client.fetch(&url, None).await,
        Err(Error::Utf8(_))
    ));
    assert_eq!(client.fetch(&url, None).await.unwrap().body, "a.test\n");
    server.join().unwrap();
}

#[test]
fn cache_codec_is_atomic_and_bounded() {
    let dir = std::env::temp_dir().join(format!("fenrir-gravity-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("0.cache");
    let cache = Cached {
        body: "a.test\n".into(),
        etag: Some("\"one\"".into()),
        modified: None,
    };
    cache.save(&path).unwrap();
    assert_eq!(Cached::load(&path).unwrap(), cache);
    assert!(
        Cached {
            etag: Some("bad\ninjection".into()),
            ..cache.clone()
        }
        .save(&path)
        .is_err()
    );
    assert_eq!(Cached::load(&path).unwrap(), cache);
    std::fs::write(&path, "broken").unwrap();
    assert!(Cached::load(&path).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
