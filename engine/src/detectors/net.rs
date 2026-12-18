//! TCP table: who listens / who is connected, with the owning process ID (IPv4 + IPv6).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_CLASS, TCP_TABLE_OWNER_PID_ALL,
    TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub const ESTABLISHED: u32 = 5;

#[derive(Clone, Debug)]
pub struct Conn {
    pub local: IpAddr,
    pub lport: u16,
    pub remote: IpAddr,
    pub rport: u16,
    pub state: u32,
    pub pid: u32,
    /// UDP socket (no connection state); false = TCP.
    pub udp: bool,
}

fn port(p: u32) -> u16 {
    u16::from_be((p & 0xFFFF) as u16)
}

fn table(af: u32, class: TCP_TABLE_CLASS) -> Vec<u8> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedTcpTable(None, &mut size, false, af, class, 0);
        for _ in 0..4 {
            size += 4096;
            let mut buf = vec![0u8; size as usize];
            if GetExtendedTcpTable(Some(buf.as_mut_ptr() as *mut _), &mut size, false, af, class, 0) == 0 {
                return buf;
            }
        }
    }
    vec![]
}

/// listeners = only listening sockets; otherwise every TCP socket.
pub fn tcp(listeners: bool) -> Vec<Conn> {
    let class = if listeners { TCP_TABLE_OWNER_PID_LISTENER } else { TCP_TABLE_OWNER_PID_ALL };
    let mut out = vec![];
    let b4 = table(AF_INET.0 as u32, class);
    if b4.len() >= 4 {
        let n = u32::from_ne_bytes(b4[..4].try_into().unwrap()) as usize;
        let rows = unsafe { std::slice::from_raw_parts(b4.as_ptr().add(4) as *const MIB_TCPROW_OWNER_PID, n.min((b4.len() - 4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>())) };
        for r in rows {
            out.push(Conn {
                local: IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwLocalAddr))),
                lport: port(r.dwLocalPort),
                remote: IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwRemoteAddr))),
                rport: port(r.dwRemotePort),
                state: r.dwState,
                pid: r.dwOwningPid,
                udp: false,
            });
        }
    }
    let b6 = table(AF_INET6.0 as u32, class);
    if b6.len() >= 4 {
        let n = u32::from_ne_bytes(b6[..4].try_into().unwrap()) as usize;
        let rows = unsafe { std::slice::from_raw_parts(b6.as_ptr().add(4) as *const MIB_TCP6ROW_OWNER_PID, n.min((b6.len() - 4) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>())) };
        for r in rows {
            out.push(Conn {
                local: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                lport: port(r.dwLocalPort),
                remote: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                rport: port(r.dwRemotePort),
                state: r.dwState,
                pid: r.dwOwningPid,
                udp: false,
            });
        }
    }
    out
}

fn udp_table(af: u32) -> Vec<u8> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedUdpTable(None, &mut size, false, af, UDP_TABLE_OWNER_PID, 0);
        for _ in 0..4 {
            size += 4096;
            let mut buf = vec![0u8; size as usize];
            if GetExtendedUdpTable(Some(buf.as_mut_ptr() as *mut _), &mut size, false, af, UDP_TABLE_OWNER_PID, 0) == 0 {
                return buf;
            }
        }
    }
    vec![]
}

/// UDP sockets bound by a program. A UDP socket has no "listening" state - being bound is enough to
/// receive from the network, the same open door a TCP listener is.
pub fn udp() -> Vec<Conn> {
    let mut out = vec![];
    let b4 = udp_table(AF_INET.0 as u32);
    if b4.len() >= 4 {
        let n = u32::from_ne_bytes(b4[..4].try_into().unwrap()) as usize;
        let rows = unsafe { std::slice::from_raw_parts(b4.as_ptr().add(4) as *const MIB_UDPROW_OWNER_PID, n.min((b4.len() - 4) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>())) };
        for r in rows {
            out.push(Conn {
                local: IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwLocalAddr))),
                lport: port(r.dwLocalPort),
                remote: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                rport: 0,
                state: 0,
                pid: r.dwOwningPid,
                udp: true,
            });
        }
    }
    let b6 = udp_table(AF_INET6.0 as u32);
    if b6.len() >= 4 {
        let n = u32::from_ne_bytes(b6[..4].try_into().unwrap()) as usize;
        let rows = unsafe { std::slice::from_raw_parts(b6.as_ptr().add(4) as *const MIB_UDP6ROW_OWNER_PID, n.min((b6.len() - 4) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>())) };
        for r in rows {
            out.push(Conn {
                local: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                lport: port(r.dwLocalPort),
                remote: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                rport: 0,
                state: 0,
                pid: r.dwOwningPid,
                udp: true,
            });
        }
    }
    out
}
