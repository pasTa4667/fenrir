//! Replies from the address a query arrived on (`IP_PKTINFO`, RFC 3542 §6 for IPv6).
//!
//! A socket bound to `0.0.0.0` or `[::]` receives on every local address. When it replies,
//! the kernel picks the source address by routing, which on a host with several addresses
//! may not be the one the client asked. The client then drops the reply: it came from a
//! stranger. So the socket asks the kernel to attach the datagram's destination address to
//! each receive (a *control message*), and each reply carries it back as its source.
//! Specific-address sockets use the same path, so there is only one.
//!
//! Both calls run inside tokio's readiness API, so the runtime thread never blocks.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};

use nix::libc;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrIn, SockaddrIn6, SockaddrLike,
    SockaddrStorage, recvmsg, sendmsg, setsockopt, sockopt,
};
use socket2::Socket;
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// Where a datagram arrived: its IP header's destination and the interface, as the kernel
/// reported them.
#[derive(Clone, Copy)]
pub(crate) enum Arrival {
    V4(libc::in_pktinfo),
    V6(libc::in6_pktinfo),
}

impl Arrival {
    /// The address the datagram was sent to.
    pub(crate) fn ip(&self) -> IpAddr {
        match self {
            Self::V4(info) => Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)).into(),
            Self::V6(info) => Ipv6Addr::from(info.ipi6_addr.s6_addr).into(),
        }
    }
}

/// Asks the kernel to report each datagram's destination address.
pub(crate) fn enable(socket: &Socket, v6: bool) -> io::Result<()> {
    let result = if v6 {
        setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)
    } else {
        setsockopt(socket, sockopt::Ipv4PacketInfo, &true)
    };
    result.map_err(io::Error::from)
}

/// A control-message buffer big enough for one pktinfo of either family.
pub(crate) fn control_buffer() -> Vec<u8> {
    nix::cmsg_space!(libc::in6_pktinfo, libc::in_pktinfo)
}

/// Receives one datagram into `buf`: its length, sender and arrival address.
pub(crate) async fn recv(
    socket: &UdpSocket,
    buf: &mut [u8],
    control: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<Arrival>)> {
    socket
        .async_io(Interest::READABLE, || recv_now(socket, buf, control))
        .await
}

fn recv_now(
    socket: &UdpSocket,
    buf: &mut [u8],
    control: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<Arrival>)> {
    let mut iov = [IoSliceMut::new(buf)];
    let msg = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        Some(control),
        MsgFlags::empty(),
    )?;
    let client = msg
        .address
        .as_ref()
        .and_then(socket_addr)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut arrival = None;
    // `Err` means the control buffer was too small; then the source is left to the kernel.
    if let Ok(cmsgs) = msg.cmsgs() {
        for cmsg in cmsgs {
            match cmsg {
                ControlMessageOwned::Ipv4PacketInfo(info) => arrival = Some(Arrival::V4(info)),
                ControlMessageOwned::Ipv6PacketInfo(info) => arrival = Some(Arrival::V6(info)),
                _ => {}
            }
        }
    }
    Ok((msg.bytes, client, arrival))
}

fn socket_addr(addr: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = addr.as_sockaddr_in() {
        return Some(SocketAddr::from(*v4));
    }
    addr.as_sockaddr_in6().map(|v6| SocketAddr::from(*v6))
}

/// Sends `bytes` to `client` from the arrival address, without waiting: fails with
/// `WouldBlock` if the socket buffer is full.
pub(crate) fn try_send(
    socket: &UdpSocket,
    bytes: &[u8],
    client: SocketAddr,
    arrival: Option<Arrival>,
) -> io::Result<usize> {
    socket.try_io(Interest::WRITABLE, || {
        send_now(socket, bytes, client, arrival)
    })
}

/// Sends `bytes` to `client` from the arrival address, waiting for buffer space.
pub(crate) async fn send(
    socket: &UdpSocket,
    bytes: &[u8],
    client: SocketAddr,
    arrival: Option<Arrival>,
) -> io::Result<usize> {
    socket
        .async_io(Interest::WRITABLE, || {
            send_now(socket, bytes, client, arrival)
        })
        .await
}

fn send_now(
    socket: &UdpSocket,
    bytes: &[u8],
    client: SocketAddr,
    arrival: Option<Arrival>,
) -> io::Result<usize> {
    let fd = socket.as_raw_fd();
    let iov = [IoSlice::new(bytes)];
    let sent = match (client, arrival) {
        (SocketAddr::V4(to), Some(Arrival::V4(rx))) if unicast_v4(&rx) => {
            // Source = the address the query was sent to. Interface 0: let routing choose,
            // which macOS needs for the source address to take effect.
            let info = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: rx.ipi_addr,
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            let cmsg = [ControlMessage::Ipv4PacketInfo(&info)];
            sendmsg(
                fd,
                &iov,
                &cmsg,
                MsgFlags::empty(),
                Some(&SockaddrIn::from(to)),
            )
        }
        (SocketAddr::V6(to), Some(Arrival::V6(rx))) if unicast_v6(&rx) => {
            // The interface matters for link-local addresses, so it is echoed too.
            let info = libc::in6_pktinfo {
                ipi6_addr: rx.ipi6_addr,
                ipi6_ifindex: rx.ipi6_ifindex,
            };
            let cmsg = [ControlMessage::Ipv6PacketInfo(&info)];
            sendmsg(
                fd,
                &iov,
                &cmsg,
                MsgFlags::empty(),
                Some(&SockaddrIn6::from(to)),
            )
        }
        // No (usable) arrival address: the kernel picks the source, as with `send_to`.
        (SocketAddr::V4(to), _) => send_plain(fd, &iov, &SockaddrIn::from(to)),
        (SocketAddr::V6(to), _) => send_plain(fd, &iov, &SockaddrIn6::from(to)),
    };
    sent.map_err(io::Error::from)
}

fn send_plain(fd: RawFd, iov: &[IoSlice<'_>], to: &impl SockaddrLike) -> nix::Result<usize> {
    sendmsg(fd, iov, &[], MsgFlags::empty(), Some(to))
}

/// A broadcast or multicast destination can't be a reply's source address.
fn unicast_v4(info: &libc::in_pktinfo) -> bool {
    let ip = Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr));
    !(ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified())
}

fn unicast_v6(info: &libc::in6_pktinfo) -> bool {
    let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
    !(ip.is_multicast() || ip.is_unspecified())
}
