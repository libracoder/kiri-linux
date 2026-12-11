//! Pillar 5: pure-Rust RFC 2131 DHCPv4 client.
//!
//! The packet codec is portable and unit-tested on every platform. Acquisition (`acquire_lease`)
//! is Linux only: it brings the interface up through netlink, reads the MAC from sysfs, binds
//! `0.0.0.0:68` to the device with `SO_BINDTODEVICE`, and runs DISCOVER, OFFER, REQUEST, ACK.
//!
//! Replies are validated strictly. A reply must match our transaction id and client hardware
//! address, carry the BOOTP magic cookie, be well formed in every option, and include the options a
//! lease needs. Replies that fail validation are ignored, so stray or hostile traffic on the
//! broadcast domain cannot configure the interface.

use std::net::Ipv4Addr;
use std::time::Duration;

pub const CLIENT_PORT: u16 = 68;
pub const SERVER_PORT: u16 = 67;

const OP_BOOTREQUEST: u8 = 1;
const OP_BOOTREPLY: u8 = 2;
const HTYPE_ETHERNET: u8 = 1;
const HLEN_ETHERNET: u8 = 6;
/// Ask servers to reply by broadcast, so the reply reaches us before we hold an address.
const FLAG_BROADCAST: u16 = 0x8000;

const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Fixed BOOTP header length, up to and including the 128-byte `file` field.
const FIXED_LEN: usize = 236;
const OPTIONS_OFFSET: usize = FIXED_LEN + 4;
/// RFC 2131 section 2: messages are at least 300 octets.
const MIN_PACKET_LEN: usize = 300;

const OPT_PAD: u8 = 0;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_REQUEST: u8 = 55;
const OPT_END: u8 = 255;

const MSG_DISCOVER: u8 = 1;
const MSG_OFFER: u8 = 2;
const MSG_REQUEST: u8 = 3;
const MSG_ACK: u8 = 5;
const MSG_NAK: u8 = 6;

/// Parameters requested from the server: subnet mask, router, DNS.
const PARAM_REQUEST_LIST: [u8; 3] = [OPT_SUBNET_MASK, OPT_ROUTER, OPT_DNS];

/// How long to wait for a reply before retransmitting DISCOVER or REQUEST.
const RETRANSMIT_INTERVAL: Duration = Duration::from_secs(2);

/// A configured IPv4 lease, ready to be applied through netlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub lease_secs: u32,
    pub server_id: Ipv4Addr,
}

/// Kind of a server reply that this client accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    Offer,
    Ack,
    Nak,
}

/// A validated server reply with its options decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerReply {
    pub kind: ReplyKind,
    pub yiaddr: Ipv4Addr,
    pub server_id: Option<Ipv4Addr>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub lease_secs: Option<u32>,
}

impl ServerReply {
    /// Converts an OFFER or ACK into a lease. Fails when a required option is missing.
    pub fn into_lease(self) -> Result<DhcpLease, String> {
        if self.kind == ReplyKind::Nak {
            return Err("server sent DHCPNAK".to_string());
        }
        let server_id = self.server_id.ok_or("reply has no server identifier (option 54)")?;
        let subnet_mask = self.subnet_mask.ok_or("reply has no subnet mask (option 1)")?;
        let lease_secs = self.lease_secs.ok_or("reply has no lease time (option 51)")?;
        let prefix_len = mask_to_prefix(subnet_mask)?;
        Ok(DhcpLease {
            ip: self.yiaddr,
            subnet_mask,
            prefix_len,
            gateway: self.router,
            dns: self.dns,
            lease_secs,
            server_id,
        })
    }
}

/// Converts a dotted subnet mask to a prefix length. Non-contiguous masks are rejected.
pub fn mask_to_prefix(mask: Ipv4Addr) -> Result<u8, String> {
    let bits = u32::from(mask);
    let prefix = bits.leading_ones();
    let expected = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    if bits == expected {
        Ok(prefix as u8)
    } else {
        Err(format!("subnet mask {mask} is not contiguous"))
    }
}

/// Parses `aa:bb:cc:dd:ee:ff` (as found in `/sys/class/net/<iface>/address`).
pub fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split(':');
    for byte in &mut mac {
        let part = parts.next().ok_or_else(|| format!("MAC address '{}' has too few octets", text.trim()))?;
        if part.len() != 2 {
            return Err(format!("MAC address '{}' has a malformed octet", text.trim()));
        }
        *byte = u8::from_str_radix(part, 16).map_err(|_| format!("MAC address '{}' is not hexadecimal", text.trim()))?;
    }
    if parts.next().is_some() {
        return Err(format!("MAC address '{}' has too many octets", text.trim()));
    }
    Ok(mac)
}

// ---------------------------------------------------------------------------------------------
// Packet building
// ---------------------------------------------------------------------------------------------

fn build_packet(xid: u32, mac: [u8; 6], options: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; FIXED_LEN];
    pkt[0] = OP_BOOTREQUEST;
    pkt[1] = HTYPE_ETHERNET;
    pkt[2] = HLEN_ETHERNET;
    pkt[3] = 0; // hops
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    // secs (8..10) stays zero; flags (10..12) asks for a broadcast reply.
    pkt[10..12].copy_from_slice(&FLAG_BROADCAST.to_be_bytes());
    // ciaddr, yiaddr, siaddr, giaddr stay zero: we have no address yet.
    pkt[28..34].copy_from_slice(&mac);
    pkt.extend_from_slice(&MAGIC_COOKIE);
    pkt.extend_from_slice(options);
    pkt.push(OPT_END);
    while pkt.len() < MIN_PACKET_LEN {
        pkt.push(0);
    }
    pkt
}

fn push_option(out: &mut Vec<u8>, code: u8, data: &[u8]) {
    out.push(code);
    out.push(u8::try_from(data.len()).expect("DHCP option data fits in one octet length"));
    out.extend_from_slice(data);
}

/// Builds a `DHCPDISCOVER` for `mac` with transaction id `xid`.
pub fn build_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut options = Vec::new();
    push_option(&mut options, OPT_MESSAGE_TYPE, &[MSG_DISCOVER]);
    push_option(&mut options, OPT_PARAM_REQUEST, &PARAM_REQUEST_LIST);
    build_packet(xid, mac, &options)
}

/// Builds a `DHCPREQUEST` that selects the offer from `server_id` for `requested`.
pub fn build_request(xid: u32, mac: [u8; 6], requested: Ipv4Addr, server_id: Ipv4Addr) -> Vec<u8> {
    let mut options = Vec::new();
    push_option(&mut options, OPT_MESSAGE_TYPE, &[MSG_REQUEST]);
    push_option(&mut options, OPT_REQUESTED_IP, &requested.octets());
    push_option(&mut options, OPT_SERVER_ID, &server_id.octets());
    push_option(&mut options, OPT_PARAM_REQUEST, &PARAM_REQUEST_LIST);
    build_packet(xid, mac, &options)
}

// ---------------------------------------------------------------------------------------------
// Strict reply parsing
// ---------------------------------------------------------------------------------------------

fn ipv4_at(data: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(data[0], data[1], data[2], data[3])
}

/// Parses and validates a server reply for transaction `xid` addressed to client `mac`.
pub fn parse_reply(buf: &[u8], xid: u32, mac: [u8; 6]) -> Result<ServerReply, String> {
    if buf.len() < OPTIONS_OFFSET {
        return Err(format!("reply is {} bytes; at least {OPTIONS_OFFSET} are required", buf.len()));
    }
    if buf[0] != OP_BOOTREPLY {
        return Err(format!("BOOTP op {} is not BOOTREPLY", buf[0]));
    }
    if buf[1] != HTYPE_ETHERNET || buf[2] != HLEN_ETHERNET {
        return Err("reply is not Ethernet hardware (htype 1, hlen 6)".to_string());
    }
    let reply_xid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if reply_xid != xid {
        return Err(format!("transaction id {reply_xid:#010x} does not match {xid:#010x}"));
    }
    if buf[28..34] != mac {
        return Err("client hardware address does not match this interface".to_string());
    }
    if buf[FIXED_LEN..OPTIONS_OFFSET] != MAGIC_COOKIE {
        return Err("missing DHCP magic cookie".to_string());
    }
    let yiaddr = ipv4_at(&buf[16..20]);

    let mut kind = None;
    let mut server_id = None;
    let mut subnet_mask = None;
    let mut router = None;
    let mut dns = Vec::new();
    let mut lease_secs = None;

    let mut offset = OPTIONS_OFFSET;
    let mut saw_end = false;
    while offset < buf.len() {
        let code = buf[offset];
        if code == OPT_PAD {
            offset += 1;
            continue;
        }
        if code == OPT_END {
            saw_end = true;
            break;
        }
        let len = *buf.get(offset + 1).ok_or("option is missing its length octet")? as usize;
        let data = buf
            .get(offset + 2..offset + 2 + len)
            .ok_or_else(|| format!("option {code} length {len} runs past the end of the packet"))?;
        match code {
            OPT_MESSAGE_TYPE => {
                if len != 1 {
                    return Err("message type option must be 1 octet".to_string());
                }
                kind = Some(match data[0] {
                    MSG_OFFER => ReplyKind::Offer,
                    MSG_ACK => ReplyKind::Ack,
                    MSG_NAK => ReplyKind::Nak,
                    other => return Err(format!("unexpected DHCP message type {other}")),
                });
            }
            OPT_SERVER_ID => {
                if len != 4 {
                    return Err("server identifier must be 4 octets".to_string());
                }
                server_id = Some(ipv4_at(data));
            }
            OPT_SUBNET_MASK => {
                if len != 4 {
                    return Err("subnet mask must be 4 octets".to_string());
                }
                subnet_mask = Some(ipv4_at(data));
            }
            OPT_ROUTER => {
                if len < 4 || !len.is_multiple_of(4) {
                    return Err("router option must be a non-empty list of IPv4 addresses".to_string());
                }
                router = Some(ipv4_at(data));
            }
            OPT_DNS => {
                if len < 4 || !len.is_multiple_of(4) {
                    return Err("DNS option must be a non-empty list of IPv4 addresses".to_string());
                }
                let (addrs, _) = data.as_chunks::<4>();
                dns.extend(addrs.iter().map(|a| Ipv4Addr::from(*a)));
            }
            OPT_LEASE_TIME => {
                if len != 4 {
                    return Err("lease time must be 4 octets".to_string());
                }
                lease_secs = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
            }
            _ => {}
        }
        offset += 2 + len;
    }
    if !saw_end {
        return Err("options are not terminated by END".to_string());
    }

    let kind = kind.ok_or("reply has no DHCP message type (option 53)")?;
    if kind != ReplyKind::Nak && (yiaddr.is_unspecified() || yiaddr.is_broadcast()) {
        return Err(format!("offered address {yiaddr} is not a unicast address"));
    }

    Ok(ServerReply {
        kind,
        yiaddr,
        server_id,
        subnet_mask,
        router,
        dns,
        lease_secs,
    })
}

// ---------------------------------------------------------------------------------------------
// Linux acquisition
// ---------------------------------------------------------------------------------------------

/// Acquires an IPv4 lease on `iface`, giving up after `timeout`.
///
/// Brings the interface up, then runs DISCOVER, OFFER, REQUEST, ACK. A NAK restarts discovery.
/// The lease is returned for the caller to apply, so this function changes only the link state.
#[cfg(target_os = "linux")]
pub fn acquire_lease(iface: &str, timeout: Duration) -> Result<DhcpLease, String> {
    use std::time::Instant;

    crate::netlink::check_ifname(iface)?;
    crate::netlink::set_link_up(iface)?;
    let mac = read_mac(iface)?;
    let socket = linux::client_socket(iface)?;
    let deadline = Instant::now() + timeout;

    loop {
        let xid = linux::random_xid()?;
        let offer = discover_phase(&socket, xid, mac, deadline)?;
        let server_id = offer
            .server_id
            .ok_or_else(|| "DHCPOFFER has no server identifier (option 54)".to_string())?;
        let request = build_request(xid, mac, offer.yiaddr, server_id);
        socket.send_broadcast(&request)?;
        let until = (Instant::now() + RETRANSMIT_INTERVAL).min(deadline);
        // A NAK, or no reply before `until`, falls through to a fresh DISCOVER.
        if let Some(reply) = wait_for_reply(&socket, xid, mac, until, |r| matches!(r.kind, ReplyKind::Ack | ReplyKind::Nak))?
            && reply.kind == ReplyKind::Ack
        {
            return reply.into_lease();
        }
        if Instant::now() >= deadline {
            return Err(format!("no DHCPACK on {iface} within {timeout:?}"));
        }
    }
}

#[cfg(target_os = "linux")]
fn discover_phase(socket: &linux::ClientSocket, xid: u32, mac: [u8; 6], deadline: std::time::Instant) -> Result<ServerReply, String> {
    use std::time::Instant;
    loop {
        socket.send_broadcast(&build_discover(xid, mac))?;
        let until = (Instant::now() + RETRANSMIT_INTERVAL).min(deadline);
        if let Some(offer) = wait_for_reply(socket, xid, mac, until, |r| r.kind == ReplyKind::Offer)? {
            return Ok(offer);
        }
        if Instant::now() >= deadline {
            return Err("no DHCPOFFER before the timeout".to_string());
        }
    }
}

/// Receives until a reply that passes `accept` arrives or `until` passes. Malformed or unrelated
/// datagrams are skipped.
#[cfg(target_os = "linux")]
fn wait_for_reply(
    socket: &linux::ClientSocket,
    xid: u32,
    mac: [u8; 6],
    until: std::time::Instant,
    accept: impl Fn(&ServerReply) -> bool,
) -> Result<Option<ServerReply>, String> {
    use std::time::Instant;
    let mut buf = [0u8; 1500];
    while Instant::now() < until {
        let remaining = until.saturating_duration_since(Instant::now());
        match socket.recv(&mut buf, remaining)? {
            None => continue,
            Some(n) => {
                if let Ok(reply) = parse_reply(&buf[..n], xid, mac)
                    && accept(&reply)
                {
                    return Ok(Some(reply));
                }
            }
        }
    }
    Ok(None)
}

#[cfg(target_os = "linux")]
fn read_mac(iface: &str) -> Result<[u8; 6], String> {
    let path = format!("/sys/class/net/{iface}/address");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
    parse_mac(&text)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::io::Read;
    use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
    use std::os::fd::FromRawFd;
    use std::time::Duration;

    /// UDP socket bound to `0.0.0.0:68` on one device.
    pub struct ClientSocket {
        inner: UdpSocket,
    }

    impl std::fmt::Debug for ClientSocket {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ClientSocket").field("local", &self.inner.local_addr().ok()).finish()
        }
    }

    impl ClientSocket {
        pub fn send_broadcast(&self, packet: &[u8]) -> Result<(), String> {
            let dest = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, SERVER_PORT));
            self.inner.send_to(packet, dest).map(|_| ()).map_err(|e| format!("send DHCP packet: {e}"))
        }

        /// Returns `Ok(None)` on a timeout so callers can retransmit.
        pub fn recv(&self, buf: &mut [u8], timeout: Duration) -> Result<Option<usize>, String> {
            let wait = timeout.max(Duration::from_millis(1));
            self.inner.set_read_timeout(Some(wait)).map_err(|e| format!("set DHCP read timeout: {e}"))?;
            match self.inner.recv_from(buf) {
                Ok((n, _)) => Ok(Some(n)),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Ok(None),
                Err(e) => Err(format!("receive DHCP reply: {e}")),
            }
        }
    }

    pub fn client_socket(iface: &str) -> Result<ClientSocket, String> {
        // SAFETY: plain socket(2) with constant arguments; the result is checked below.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(format!("socket(AF_INET): {}", std::io::Error::last_os_error()));
        }
        // From here `inner` owns the descriptor, so any early return closes it.
        // SAFETY: `fd` is a fresh, owned UDP socket that nothing else references.
        let inner = unsafe { UdpSocket::from_raw_fd(fd) };
        let one: libc::c_int = 1;
        set_opt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
        set_opt(fd, libc::SOL_SOCKET, libc::SO_BROADCAST, &one)?;
        let mut name = iface.as_bytes().to_vec();
        name.push(0);
        // SAFETY: `name` is a live buffer and its length is passed exactly.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr() as *const libc::c_void,
                name.len() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!("SO_BINDTODEVICE {iface}: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: an all-zero sockaddr_in is valid; the fields we use are set below.
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = CLIENT_PORT.to_be();
        addr.sin_addr = libc::in_addr { s_addr: 0 };
        // SAFETY: `addr` is a live sockaddr_in and its exact size is passed.
        let rc = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!("bind 0.0.0.0:{CLIENT_PORT}: {}", std::io::Error::last_os_error()));
        }
        Ok(ClientSocket { inner })
    }

    fn set_opt<T>(fd: i32, level: libc::c_int, name: libc::c_int, value: &T) -> Result<(), String> {
        // SAFETY: `value` is a live `T` and its size is passed exactly.
        let rc = unsafe {
            libc::setsockopt(fd, level, name, value as *const T as *const libc::c_void, std::mem::size_of::<T>() as libc::socklen_t)
        };
        if rc < 0 {
            Err(format!("setsockopt: {}", std::io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }

    pub fn random_xid() -> Result<u32, String> {
        let mut bytes = [0u8; 4];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|e| format!("read /dev/urandom: {e}"))?;
        Ok(u32::from_ne_bytes(bytes))
    }
}

/// Non-Linux stand-in: acquisition needs AF_PACKET-era Linux sockets and sysfs.
#[cfg(not(target_os = "linux"))]
pub fn acquire_lease(iface: &str, _timeout: Duration) -> Result<DhcpLease, String> {
    Err(format!("DHCP acquisition on {iface} requires Linux"))
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x02, 0x42, 0xac, 0x11, 0x00, 0x02];
    const XID: u32 = 0xdead_beef;
    const SERVER: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 1);
    const OFFERED: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 11);

    /// Builds a BOOTREPLY with the given raw options (END appended by the helper).
    fn reply(op: u8, xid: u32, mac: [u8; 6], yiaddr: Ipv4Addr, options: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; FIXED_LEN];
        pkt[0] = op;
        pkt[1] = HTYPE_ETHERNET;
        pkt[2] = HLEN_ETHERNET;
        pkt[4..8].copy_from_slice(&xid.to_be_bytes());
        pkt[16..20].copy_from_slice(&yiaddr.octets());
        pkt[28..34].copy_from_slice(&mac);
        pkt.extend_from_slice(&MAGIC_COOKIE);
        pkt.extend_from_slice(options);
        pkt.push(OPT_END);
        pkt
    }

    fn typed(kind: u8) -> Vec<u8> {
        let mut o = Vec::new();
        push_option(&mut o, OPT_MESSAGE_TYPE, &[kind]);
        o
    }

    fn full_options(kind: u8) -> Vec<u8> {
        let mut o = typed(kind);
        push_option(&mut o, OPT_SERVER_ID, &SERVER.octets());
        push_option(&mut o, OPT_SUBNET_MASK, &[255, 255, 255, 0]);
        push_option(&mut o, OPT_ROUTER, &SERVER.octets());
        let mut dns = Vec::new();
        dns.extend_from_slice(&[10, 42, 0, 53]);
        dns.extend_from_slice(&[1, 1, 1, 1]);
        push_option(&mut o, OPT_DNS, &dns);
        push_option(&mut o, OPT_LEASE_TIME, &3600u32.to_be_bytes());
        o
    }

    fn offer() -> Vec<u8> {
        reply(OP_BOOTREPLY, XID, MAC, OFFERED, &full_options(MSG_OFFER))
    }

    fn ack() -> Vec<u8> {
        reply(OP_BOOTREPLY, XID, MAC, OFFERED, &full_options(MSG_ACK))
    }

    fn option_value(pkt: &[u8], code: u8) -> Option<Vec<u8>> {
        let mut off = OPTIONS_OFFSET;
        while off < pkt.len() {
            match pkt[off] {
                OPT_PAD => off += 1,
                OPT_END => return None,
                c => {
                    let len = pkt[off + 1] as usize;
                    if c == code {
                        return Some(pkt[off + 2..off + 2 + len].to_vec());
                    }
                    off += 2 + len;
                }
            }
        }
        None
    }

    #[test]
    fn discover_has_bootp_fixed_fields_and_broadcast_flag() {
        let pkt = build_discover(XID, MAC);
        assert_eq!(pkt.len(), MIN_PACKET_LEN, "padded to RFC 2131 minimum");
        assert_eq!(pkt[0], OP_BOOTREQUEST);
        assert_eq!(pkt[1], HTYPE_ETHERNET);
        assert_eq!(pkt[2], HLEN_ETHERNET);
        assert_eq!(&pkt[4..8], &XID.to_be_bytes());
        assert_eq!(&pkt[10..12], &[0x80, 0x00], "broadcast flag so replies work before we have an address");
        assert_eq!(&pkt[12..28], &[0u8; 16], "ciaddr and yiaddr are zero");
        assert_eq!(&pkt[28..34], &MAC);
        assert_eq!(&pkt[FIXED_LEN..OPTIONS_OFFSET], &MAGIC_COOKIE);
    }

    #[test]
    fn discover_options_request_type_and_parameter_list() {
        let pkt = build_discover(XID, MAC);
        assert_eq!(option_value(&pkt, OPT_MESSAGE_TYPE), Some(vec![MSG_DISCOVER]));
        assert_eq!(option_value(&pkt, OPT_PARAM_REQUEST), Some(vec![1, 3, 6]));
        assert_eq!(option_value(&pkt, OPT_REQUESTED_IP), None);
        assert_eq!(option_value(&pkt, OPT_SERVER_ID), None);
    }

    #[test]
    fn request_carries_requested_ip_and_server_id() {
        let pkt = build_request(XID, MAC, OFFERED, SERVER);
        assert_eq!(pkt.len(), MIN_PACKET_LEN);
        assert_eq!(option_value(&pkt, OPT_MESSAGE_TYPE), Some(vec![MSG_REQUEST]));
        assert_eq!(option_value(&pkt, OPT_REQUESTED_IP), Some(OFFERED.octets().to_vec()));
        assert_eq!(option_value(&pkt, OPT_SERVER_ID), Some(SERVER.octets().to_vec()));
        assert_eq!(option_value(&pkt, OPT_PARAM_REQUEST), Some(vec![1, 3, 6]));
        assert_eq!(&pkt[12..16], &[0u8; 4], "ciaddr stays zero while selecting");
        assert_eq!(&pkt[10..12], &[0x80, 0x00]);
    }

    #[test]
    fn request_and_discover_end_before_padding() {
        let pkt = build_request(XID, MAC, OFFERED, SERVER);
        let end = pkt.iter().skip(OPTIONS_OFFSET).position(|&b| b == OPT_END).map(|p| p + OPTIONS_OFFSET);
        assert!(end.is_some());
        assert!(pkt[end.unwrap() + 1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn parses_offer_into_lease_with_gateway_dns_and_prefix() {
        let reply = parse_reply(&offer(), XID, MAC).unwrap();
        assert_eq!(reply.kind, ReplyKind::Offer);
        let lease = reply.into_lease().unwrap();
        assert_eq!(
            lease,
            DhcpLease {
                ip: OFFERED,
                subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
                prefix_len: 24,
                gateway: Some(SERVER),
                dns: vec![Ipv4Addr::new(10, 42, 0, 53), Ipv4Addr::new(1, 1, 1, 1)],
                lease_secs: 3600,
                server_id: SERVER,
            }
        );
    }

    #[test]
    fn parses_ack_as_acknowledgement() {
        let reply = parse_reply(&ack(), XID, MAC).unwrap();
        assert_eq!(reply.kind, ReplyKind::Ack);
        assert_eq!(reply.into_lease().unwrap().ip, OFFERED);
    }

    #[test]
    fn nak_is_parsed_but_never_becomes_a_lease() {
        let nak = reply(OP_BOOTREPLY, XID, MAC, Ipv4Addr::UNSPECIFIED, &typed(MSG_NAK));
        let reply = parse_reply(&nak, XID, MAC).unwrap();
        assert_eq!(reply.kind, ReplyKind::Nak);
        assert!(reply.into_lease().unwrap_err().contains("NAK"));
    }

    #[test]
    fn optional_router_and_dns_may_be_absent() {
        let mut o = typed(MSG_OFFER);
        push_option(&mut o, OPT_SERVER_ID, &SERVER.octets());
        push_option(&mut o, OPT_SUBNET_MASK, &[255, 255, 0, 0]);
        push_option(&mut o, OPT_LEASE_TIME, &60u32.to_be_bytes());
        let lease = parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap().into_lease().unwrap();
        assert_eq!(lease.gateway, None);
        assert!(lease.dns.is_empty());
        assert_eq!(lease.prefix_len, 16);
    }

    #[test]
    fn unknown_options_and_pad_bytes_are_skipped() {
        let mut o = vec![OPT_PAD, OPT_PAD];
        push_option(&mut o, 119, &[1, 2, 3]); // domain search, not used here
        o.extend_from_slice(&full_options(MSG_OFFER));
        assert!(parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).is_ok());
    }

    #[test]
    fn rejects_reply_with_wrong_transaction_id() {
        let err = parse_reply(&offer(), XID + 1, MAC).unwrap_err();
        assert!(err.contains("transaction id"), "{err}");
    }

    #[test]
    fn rejects_reply_addressed_to_another_client() {
        let err = parse_reply(&offer(), XID, [0; 6]).unwrap_err();
        assert!(err.contains("hardware address"), "{err}");
    }

    #[test]
    fn rejects_bad_op_htype_and_hlen() {
        let mut pkt = offer();
        pkt[0] = OP_BOOTREQUEST;
        assert!(parse_reply(&pkt, XID, MAC).unwrap_err().contains("BOOTREPLY"));
        let mut pkt = offer();
        pkt[1] = 6;
        assert!(parse_reply(&pkt, XID, MAC).unwrap_err().contains("Ethernet"));
        let mut pkt = offer();
        pkt[2] = 8;
        assert!(parse_reply(&pkt, XID, MAC).unwrap_err().contains("Ethernet"));
    }

    #[test]
    fn rejects_missing_magic_cookie() {
        let mut pkt = offer();
        pkt[FIXED_LEN] = 0;
        assert!(parse_reply(&pkt, XID, MAC).unwrap_err().contains("magic cookie"));
    }

    #[test]
    fn rejects_short_packets() {
        assert!(parse_reply(&[0u8; 100], XID, MAC).unwrap_err().contains("at least"));
        assert!(parse_reply(&[], XID, MAC).is_err());
    }

    #[test]
    fn rejects_unspecified_or_broadcast_offered_address() {
        let zero = reply(OP_BOOTREPLY, XID, MAC, Ipv4Addr::UNSPECIFIED, &full_options(MSG_OFFER));
        assert!(parse_reply(&zero, XID, MAC).unwrap_err().contains("unicast"));
        let bcast = reply(OP_BOOTREPLY, XID, MAC, Ipv4Addr::BROADCAST, &full_options(MSG_ACK));
        assert!(parse_reply(&bcast, XID, MAC).unwrap_err().contains("unicast"));
    }

    #[test]
    fn rejects_truncated_option_that_runs_past_the_packet() {
        let mut pkt = reply(OP_BOOTREPLY, XID, MAC, OFFERED, &[]);
        pkt.pop(); // drop END
        pkt.extend_from_slice(&[OPT_SUBNET_MASK, 9, 255]);
        assert!(parse_reply(&pkt, XID, MAC).unwrap_err().contains("runs past the end"));
    }

    #[test]
    fn rejects_option_missing_its_length_octet() {
        let mut pkt = reply(OP_BOOTREPLY, XID, MAC, OFFERED, &[]);
        pkt.pop();
        pkt.push(OPT_DNS);
        assert!(parse_reply(&pkt, XID, MAC).unwrap_err().contains("length octet"));
    }

    #[test]
    fn rejects_wrong_length_for_fixed_options() {
        let mut o = typed(MSG_OFFER);
        push_option(&mut o, OPT_SERVER_ID, &[10, 0, 0]);
        assert!(parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap_err().contains("4 octets"));

        let mut o = typed(MSG_OFFER);
        push_option(&mut o, OPT_LEASE_TIME, &[0, 1]);
        assert!(parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap_err().contains("lease time"));

        let mut o = Vec::new();
        push_option(&mut o, OPT_MESSAGE_TYPE, &[MSG_OFFER, MSG_OFFER]);
        assert!(parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap_err().contains("1 octet"));
    }

    #[test]
    fn rejects_router_and_dns_lists_that_are_not_whole_addresses() {
        let mut o = typed(MSG_OFFER);
        push_option(&mut o, OPT_ROUTER, &[10, 0, 0]);
        assert!(parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap_err().contains("router"));

        let mut o = typed(MSG_OFFER);
        push_option(&mut o, OPT_DNS, &[]);
        assert!(parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap_err().contains("DNS"));
    }

    #[test]
    fn rejects_missing_end_marker_and_missing_message_type() {
        let mut pkt = reply(OP_BOOTREPLY, XID, MAC, OFFERED, &[]);
        pkt.pop();
        assert!(parse_reply(&pkt, XID, MAC).unwrap_err().contains("END"));

        let no_type = reply(OP_BOOTREPLY, XID, MAC, OFFERED, &[]);
        assert!(parse_reply(&no_type, XID, MAC).unwrap_err().contains("option 53"));
    }

    #[test]
    fn rejects_unknown_message_type() {
        let pkt = reply(OP_BOOTREPLY, XID, MAC, OFFERED, &typed(3));
        assert!(parse_reply(&pkt, XID, MAC).unwrap_err().contains("unexpected DHCP message type 3"));
    }

    #[test]
    fn lease_requires_server_id_subnet_and_lease_time() {
        let mut o = typed(MSG_ACK);
        push_option(&mut o, OPT_SUBNET_MASK, &[255, 255, 255, 0]);
        push_option(&mut o, OPT_LEASE_TIME, &60u32.to_be_bytes());
        let reply_no_server = parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap();
        assert!(reply_no_server.into_lease().unwrap_err().contains("option 54"));

        let mut o = typed(MSG_ACK);
        push_option(&mut o, OPT_SERVER_ID, &SERVER.octets());
        push_option(&mut o, OPT_LEASE_TIME, &60u32.to_be_bytes());
        let reply_no_mask = parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap();
        assert!(reply_no_mask.into_lease().unwrap_err().contains("option 1"));

        let mut o = typed(MSG_ACK);
        push_option(&mut o, OPT_SERVER_ID, &SERVER.octets());
        push_option(&mut o, OPT_SUBNET_MASK, &[255, 255, 255, 0]);
        let reply_no_time = parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap();
        assert!(reply_no_time.into_lease().unwrap_err().contains("option 51"));
    }

    #[test]
    fn subnet_mask_converts_to_prefix_length() {
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 0)), Ok(24));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 0, 0)), Ok(16));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 252)), Ok(30));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 254)), Ok(31));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 255)), Ok(32));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(128, 0, 0, 0)), Ok(1));
        assert_eq!(mask_to_prefix(Ipv4Addr::UNSPECIFIED), Ok(0));
    }

    #[test]
    fn non_contiguous_subnet_masks_are_rejected() {
        assert!(mask_to_prefix(Ipv4Addr::new(255, 0, 255, 0)).unwrap_err().contains("not contiguous"));
        assert!(mask_to_prefix(Ipv4Addr::new(0, 0, 0, 255)).is_err());
        assert!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 1)).is_err());
    }

    #[test]
    fn mac_text_from_sysfs_is_parsed_strictly() {
        assert_eq!(parse_mac("02:42:ac:11:00:02\n"), Ok(MAC));
        assert_eq!(parse_mac("AA:BB:CC:DD:EE:FF"), Ok([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]));
        assert!(parse_mac("02:42:ac:11:00").unwrap_err().contains("too few"));
        assert!(parse_mac("02:42:ac:11:00:02:03").unwrap_err().contains("too many"));
        assert!(parse_mac("02:42:ac:11:00:0").unwrap_err().contains("malformed"));
        assert!(parse_mac("zz:42:ac:11:00:02").unwrap_err().contains("hexadecimal"));
    }

    #[test]
    fn lease_time_is_read_big_endian() {
        let mut o = full_options(MSG_OFFER);
        // Replace the lease time with 0x0001_0203 (66051 seconds).
        let idx = o.windows(2).position(|w| w == [OPT_LEASE_TIME, 4]).unwrap();
        o[idx + 2..idx + 6].copy_from_slice(&[0, 1, 2, 3]);
        let lease = parse_reply(&reply(OP_BOOTREPLY, XID, MAC, OFFERED, &o), XID, MAC).unwrap().into_lease().unwrap();
        assert_eq!(lease.lease_secs, 0x0001_0203);
    }

    #[test]
    fn garbage_buffers_never_panic() {
        for len in 0..400usize {
            let buf: Vec<u8> = (0..len).map(|i| (i * 37 % 251) as u8).collect();
            let _ = parse_reply(&buf, XID, MAC);
        }
    }
}
