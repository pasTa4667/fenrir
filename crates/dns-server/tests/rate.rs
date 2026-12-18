use fenrir_dns_server::{RateLimit, RateOptions};
use std::time::{Duration, Instant};
#[tokio::test(flavor = "local")]
async fn udp_and_tcp_share_limits_without_handler_calls() {
    use fenrir_dns_server::{Handler, Outcome, Request, Server, ServerOptions};
    use fenrir_testkit::QueryBuilder;
    use std::{cell::Cell, rc::Rc};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
    };
    struct Count(Rc<Cell<u32>>);
    impl Handler for Count {
        async fn handle(&self, req: &Request<'_>, out: &mut Vec<u8>) -> Outcome {
            self.0.set(self.0.get() + 1);
            fenrir_dns_wire::write_error_response(
                &req.query,
                fenrir_dns_wire::Rcode::ServFail,
                out,
            )
            .unwrap();
            Outcome::Reply
        }
    }
    let calls = Rc::new(Cell::new(0));
    let server = Server::new(
        Count(calls.clone()),
        ServerOptions {
            rate_limit: RateOptions {
                count: 1,
                ..RateOptions::default()
            },
            ..ServerOptions::default()
        },
    );
    let udp = server.bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = udp.local_addr();
    let tcp = server.bind_tcp(address).unwrap();
    let u = tokio::task::spawn_local(udp.run());
    let t = tokio::task::spawn_local(tcp.run());
    let packet = QueryBuilder::new("example.test", 1).build();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&packet, address).await.unwrap();
    let mut out = [0; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.get(3).unwrap() & 15, 2);
    assert!(n > 12);
    let mut tcp = TcpStream::connect(address).await.unwrap();
    for _ in 0..2 {
        tcp.write_all(&u16::try_from(packet.len()).unwrap().to_be_bytes())
            .await
            .unwrap();
        tcp.write_all(&packet).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), tcp.read_u16())
            .await
            .unwrap()
            .unwrap();
        let mut reply = vec![0; usize::from(n)];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply.get(3).unwrap() & 15, 5);
    }
    assert_eq!(calls.get(), 1);
    u.abort();
    t.abort();
}
#[test]
fn threshold_full_window_recovery_and_saturation() {
    let start = Instant::now();
    let a = "192.0.2.1".parse().unwrap();
    let b = "192.0.2.2".parse().unwrap();
    let mut rate = RateLimit::new(RateOptions {
        count: 2,
        interval: Duration::from_secs(10),
        clients: 1,
    })
    .unwrap();
    assert!(rate.allow(a, start));
    assert!(rate.allow(a, start));
    assert!(!rate.allow(a, start));
    assert!(!rate.allow(b, start));
    assert!(!rate.allow(a, start + Duration::from_secs(10)));
    assert!(rate.allow(a, start + Duration::from_secs(20)));
    assert!(rate.allow(b, start + Duration::from_secs(40)));
    assert!(
        RateLimit::new(RateOptions {
            interval: Duration::ZERO,
            ..RateOptions::default()
        })
        .is_err()
    );
}
