//! Pillar 5: pure-Rust netlink client for interface, address and route configuration, plus the
//! kernel WireGuard interface.
//!
//! No `ip` or `wg` binary is used. Requests are built as bytes (portable, unit-tested on every
//! platform) and sent over `AF_NETLINK` sockets (Linux only):
//!
//! - `NETLINK_ROUTE` for `RTM_NEWLINK`, `RTM_NEWADDR` and `RTM_NEWROUTE`, including creating a
//!   `wireguard` link through `IFLA_LINKINFO`.
//! - `NETLINK_GENERIC` for the `wireguard` family: `CTRL_CMD_GETFAMILY` to resolve the family id,
//!   then `WG_CMD_SET_DEVICE` to set the private key.
//!
//! Every request sets `NLM_F_ACK`, so the kernel reports success or an errno in an `NLMSG_ERROR`
//! message. `EEXIST` is tolerated where the operation is idempotent by design.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, Ordering};

// ---------------------------------------------------------------------------------------------
// Constants (linux/netlink.h, linux/rtnetlink.h, linux/if.h, linux/if_link.h, linux/genetlink.h)
// ---------------------------------------------------------------------------------------------

pub const NETLINK_ROUTE: i32 = 0;
pub const NETLINK_GENERIC: i32 = 16;

pub const NLMSG_HDRLEN: usize = 16;
pub const NLA_HDRLEN: usize = 4;
pub const GENL_HDRLEN: usize = 4;
pub const NLA_F_NESTED: u16 = 0x8000;

pub const NLMSG_ERROR: u16 = 2;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_NEWROUTE: u16 = 24;

pub const AF_UNSPEC: u8 = 0;
pub const AF_INET: u8 = 2;

pub const IFF_UP: u32 = 0x1;
pub const IFNAMSIZ: usize = 16;

pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_INFO_KIND: u16 = 1;

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;

pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;

pub const RT_TABLE_MAIN: u8 = 254;
pub const RTPROT_BOOT: u8 = 3;
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RTN_UNICAST: u8 = 1;

pub const GENL_ID_CTRL: u16 = 0x10;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;
pub const GENL_CTRL_VERSION: u8 = 2;

pub const WG_FAMILY_NAME: &str = "wireguard";
pub const WG_GENL_VERSION: u8 = 1;
pub const WG_CMD_SET_DEVICE: u8 = 1;
pub const WGDEVICE_A_IFINDEX: u16 = 1;
pub const WGDEVICE_A_IFNAME: u16 = 2;
pub const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
pub const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
pub const WGDEVICE_A_FLAGS: u16 = 5;
pub const WGDEVICE_A_LISTEN_PORT: u16 = 6;
pub const WGDEVICE_A_FWMARK: u16 = 7;
pub const WGDEVICE_A_PEERS: u16 = 8;
pub const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
pub const WGPEER_A_PUBLIC_KEY: u16 = 1;
pub const WGPEER_A_PRESHARED_KEY: u16 = 2;
pub const WGPEER_A_FLAGS: u16 = 3;
pub const WGPEER_A_ENDPOINT: u16 = 4;
pub const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
pub const WGPEER_A_ALLOWEDIPS: u16 = 9;
pub const WGPEER_F_REMOVE_ME: u32 = 1;
pub const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
pub const WGPEER_F_UPDATE_ONLY: u32 = 4;
pub const WGALLOWEDIP_A_FAMILY: u16 = 1;
pub const WGALLOWEDIP_A_IPADDR: u16 = 2;
pub const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
pub const WG_KEY_LEN: usize = 32;
pub const WG_LINK_KIND: &str = "wireguard";

/// `EEXIST` on Linux and macOS.
pub const EEXIST: i32 = 17;

// ---------------------------------------------------------------------------------------------
// Portable framing: builders and parsers
// ---------------------------------------------------------------------------------------------

/// Rounds `n` up to the netlink alignment (`NLMSG_ALIGN` and `RTA_ALIGN`).
pub const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn pad_to_4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// Incrementally builds one netlink message. Lengths are patched when the message is finished.
#[derive(Debug, Clone)]
pub struct NlBuilder {
    buf: Vec<u8>,
}

impl NlBuilder {
    /// Starts a message with a zeroed `nlmsghdr` (pid 0, the kernel assigns none to us).
    pub fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len, patched in finish()
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        Self { buf }
    }

    /// Appends a fixed-size family header such as `ifinfomsg`, `ifaddrmsg` or `rtmsg`.
    pub fn header(mut self, bytes: &[u8]) -> Self {
        self.buf.extend_from_slice(bytes);
        pad_to_4(&mut self.buf);
        self
    }

    /// Appends one `rtattr` with `payload`, padded to 4 bytes.
    pub fn attr(mut self, ty: u16, payload: &[u8]) -> Self {
        put_attr(&mut self.buf, ty, payload);
        self
    }

    /// Appends a nested attribute whose children are produced by `build`, setting `NLA_F_NESTED`.
    pub fn nested(mut self, ty: u16, build: impl FnOnce(NlBuilder) -> NlBuilder) -> Self {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes()); // rta_len, patched below
        self.buf.extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        let mut inner = build(self);
        let len = inner.buf.len() - start;
        let len16 = u16::try_from(len).expect("nested attribute fits in rta_len");
        inner.buf[start..start + 2].copy_from_slice(&len16.to_ne_bytes());
        pad_to_4(&mut inner.buf);
        inner
    }

    /// Patches `nlmsg_len` and returns the finished message.
    pub fn finish(mut self) -> Vec<u8> {
        let len = u32::try_from(self.buf.len()).expect("netlink message fits in nlmsg_len");
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn put_attr(buf: &mut Vec<u8>, ty: u16, payload: &[u8]) {
    let len = u16::try_from(NLA_HDRLEN + payload.len()).expect("attribute fits in rta_len");
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(payload);
    pad_to_4(buf);
}

/// One parsed netlink message, borrowing its payload from the received buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlMessage<'a> {
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload: &'a [u8],
}

/// Splits a buffer into netlink messages. Rejects truncated headers and lengths that run past the end.
pub fn parse_messages(buf: &[u8]) -> Result<Vec<NlMessage<'_>>, String> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        let rest = &buf[offset..];
        if rest.len() < NLMSG_HDRLEN {
            return Err(format!("truncated netlink header at offset {offset}"));
        }
        let len = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if len < NLMSG_HDRLEN || len > rest.len() {
            return Err(format!("netlink length {len} at offset {offset} is out of bounds"));
        }
        out.push(NlMessage {
            msg_type: u16::from_ne_bytes([rest[4], rest[5]]),
            flags: u16::from_ne_bytes([rest[6], rest[7]]),
            seq: u32::from_ne_bytes([rest[8], rest[9], rest[10], rest[11]]),
            payload: &rest[NLMSG_HDRLEN..len],
        });
        offset += align4(len).min(rest.len());
    }
    Ok(out)
}

/// Splits a payload into `(type, value)` attributes. The nested flag is masked off the type.
pub fn parse_attrs(buf: &[u8]) -> Result<Vec<(u16, &[u8])>, String> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        let rest = &buf[offset..];
        if rest.len() < NLA_HDRLEN {
            return Err(format!("truncated attribute header at offset {offset}"));
        }
        let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
        if len < NLA_HDRLEN || len > rest.len() {
            return Err(format!("attribute length {len} at offset {offset} is out of bounds"));
        }
        let ty = u16::from_ne_bytes([rest[2], rest[3]]) & 0x3fff;
        out.push((ty, &rest[NLA_HDRLEN..len]));
        offset += align4(len).min(rest.len());
    }
    Ok(out)
}

/// Returns the raw error value (0 or `-errno`) of the `NLMSG_ERROR` that acknowledges `seq`.
pub fn find_ack(messages: &[NlMessage<'_>], seq: u32) -> Option<i32> {
    messages
        .iter()
        .filter(|m| m.msg_type == NLMSG_ERROR && m.seq == seq)
        .find_map(|m| m.payload.get(..4).map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]])))
}

/// Finds the acknowledgement for `seq` across received datagrams.
pub fn ack_in_datagrams(datagrams: &[Vec<u8>], seq: u32) -> Option<i32> {
    datagrams
        .iter()
        .find_map(|d| parse_messages(d).ok().and_then(|msgs| find_ack(&msgs, seq)))
}

/// Turns a kernel ack value into a result. `EEXIST` counts as success when `tolerate_exists` is set.
pub fn ack_outcome(raw: i32, tolerate_exists: bool) -> Result<(), i32> {
    match raw {
        0 => Ok(()),
        r if r == -EEXIST && tolerate_exists => Ok(()),
        r => Err(-r),
    }
}

/// Validates an interface name against `IFNAMSIZ` and the characters the kernel accepts.
pub fn check_ifname(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() >= IFNAMSIZ {
        return Err(format!("interface name '{name}' must be 1 to {} bytes", IFNAMSIZ - 1));
    }
    if name.bytes().any(|b| b == 0 || b == b'/' || b.is_ascii_whitespace()) {
        return Err(format!("interface name '{name}' contains an invalid character"));
    }
    Ok(())
}

fn nul_terminated(name: &str) -> Vec<u8> {
    let mut v = name.as_bytes().to_vec();
    v.push(0);
    v
}

fn next_seq() -> u32 {
    static SEQ: AtomicU32 = AtomicU32::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------------------------------------
// Portable message builders (wire format)
// ---------------------------------------------------------------------------------------------

fn ifinfomsg(family: u8, index: i32, flags: u32, change: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = family;
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&change.to_ne_bytes());
    b
}

/// `RTM_NEWLINK` that sets `IFF_UP` on the link with `ifindex`.
pub fn link_up_message(seq: u32, ifindex: u32) -> Vec<u8> {
    let index = i32::try_from(ifindex).expect("ifindex fits in i32");
    NlBuilder::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq)
        .header(&ifinfomsg(AF_UNSPEC, index, IFF_UP, IFF_UP))
        .finish()
}

/// `RTM_NEWADDR` that assigns `ip/prefix_len` to `ifindex`. Sets both `IFA_LOCAL` and `IFA_ADDRESS`.
pub fn ipv4_addr_message(seq: u32, ifindex: u32, ip: Ipv4Addr, prefix_len: u8) -> Result<Vec<u8>, String> {
    if prefix_len > 32 {
        return Err(format!("IPv4 prefix length {prefix_len} exceeds 32"));
    }
    let mut hdr = [0u8; 8];
    hdr[0] = AF_INET;
    hdr[1] = prefix_len;
    hdr[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    let octets = ip.octets();
    Ok(NlBuilder::new(RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .header(&hdr)
        .attr(IFA_LOCAL, &octets)
        .attr(IFA_ADDRESS, &octets)
        .finish())
}

/// `RTM_NEWROUTE` for an on-link IPv4 `/32` host route (`host/32 dev oif scope link`).
/// Required on cloud networks (such as Hetzner Cloud and GCP) where DHCP issues a `/32`
/// address whose gateway (e.g. `172.31.1.1`) lies outside the interface prefix.
pub fn host_route_message(seq: u32, host: Ipv4Addr, oif: u32) -> Vec<u8> {
    let mut hdr = [0u8; 12];
    hdr[0] = AF_INET; // rtm_family
    hdr[1] = 32; // rtm_dst_len
    hdr[4] = RT_TABLE_MAIN; // rtm_table
    hdr[5] = RTPROT_BOOT; // rtm_protocol
    hdr[6] = RT_SCOPE_LINK; // rtm_scope
    hdr[7] = RTN_UNICAST; // rtm_type
    NlBuilder::new(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .header(&hdr)
        .attr(RTA_DST, &host.octets())
        .attr(RTA_OIF, &oif.to_ne_bytes())
        .finish()
}

/// Returns true when `gateway` is outside the subnet `ip/prefix_len` and therefore requires
/// an explicit on-link `/32` route before the default gateway route can be installed.
pub fn gateway_outside_subnet(ip: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr) -> bool {
    if prefix_len == 0 {
        return false;
    }
    if prefix_len >= 32 {
        return ip != gateway;
    }
    let mask = u32::MAX << (32 - prefix_len);
    (u32::from(ip) & mask) != (u32::from(gateway) & mask)
}

/// `RTM_NEWROUTE` for the IPv4 default route (`0.0.0.0/0`) via `gateway`, optionally out of `oif`.
pub fn default_route_message(seq: u32, gateway: Ipv4Addr, oif: Option<u32>) -> Vec<u8> {
    let mut hdr = [0u8; 12];
    hdr[0] = AF_INET; // rtm_family
    hdr[4] = RT_TABLE_MAIN; // rtm_table (rtm_dst_len and rtm_src_len stay 0)
    hdr[5] = RTPROT_BOOT; // rtm_protocol
    hdr[6] = RT_SCOPE_UNIVERSE; // rtm_scope
    hdr[7] = RTN_UNICAST; // rtm_type
    let mut builder = NlBuilder::new(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .header(&hdr)
        .attr(RTA_GATEWAY, &gateway.octets());
    if let Some(index) = oif {
        builder = builder.attr(RTA_OIF, &index.to_ne_bytes());
    }
    builder.finish()
}

/// `RTM_NEWLINK` that creates a `wireguard` link called `name` (`IFLA_LINKINFO` / `IFLA_INFO_KIND`).
pub fn wireguard_link_message(seq: u32, name: &str) -> Result<Vec<u8>, String> {
    check_ifname(name)?;
    Ok(NlBuilder::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .header(&ifinfomsg(AF_UNSPEC, 0, 0, 0))
        .attr(IFLA_IFNAME, &nul_terminated(name))
        .nested(IFLA_LINKINFO, |b| b.attr(IFLA_INFO_KIND, &nul_terminated(WG_LINK_KIND)))
        .finish())
}

/// `GENL` control request that resolves a generic netlink family name to its numeric id.
pub fn genl_family_request(seq: u32, family: &str) -> Vec<u8> {
    NlBuilder::new(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, seq)
        .header(&[CTRL_CMD_GETFAMILY, GENL_CTRL_VERSION, 0, 0])
        .attr(CTRL_ATTR_FAMILY_NAME, &nul_terminated(family))
        .finish()
}

/// Extracts `CTRL_ATTR_FAMILY_ID` from a `CTRL_CMD_NEWFAMILY` payload (genl header included).
pub fn parse_family_id(genl_payload: &[u8]) -> Result<u16, String> {
    let attrs = genl_payload
        .get(GENL_HDRLEN..)
        .ok_or_else(|| "generic netlink reply is shorter than its header".to_string())?;
    parse_attrs(attrs)?
        .into_iter()
        .find(|(ty, _)| *ty == CTRL_ATTR_FAMILY_ID)
        .and_then(|(_, value)| value.get(..2).map(|b| u16::from_ne_bytes([b[0], b[1]])))
        .ok_or_else(|| "generic netlink reply has no family id".to_string())
}

/// Configuration for one WireGuard peer in `WG_CMD_SET_DEVICE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeerConfig {
    pub public_key: [u8; WG_KEY_LEN],
    pub endpoint: Option<SocketAddrV4>,
    pub allowed_ips: Vec<(Ipv4Addr, u8)>,
    pub keepalive_secs: u16,
}

fn sockaddr_in_bytes(addr: SocketAddrV4) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..2].copy_from_slice(&u16::from(AF_INET).to_ne_bytes());
    buf[2..4].copy_from_slice(&addr.port().to_be_bytes());
    buf[4..8].copy_from_slice(&addr.ip().octets());
    buf
}

/// `WG_CMD_SET_DEVICE` that sets the private key of the WireGuard device `name`.
pub fn wg_set_private_key_message(seq: u32, family_id: u16, name: &str, key: &[u8; WG_KEY_LEN]) -> Result<Vec<u8>, String> {
    check_ifname(name)?;
    Ok(NlBuilder::new(family_id, NLM_F_REQUEST | NLM_F_ACK, seq)
        .header(&[WG_CMD_SET_DEVICE, WG_GENL_VERSION, 0, 0])
        .attr(WGDEVICE_A_IFNAME, &nul_terminated(name))
        .attr(WGDEVICE_A_PRIVATE_KEY, key)
        .finish())
}

/// `WG_CMD_SET_DEVICE` configuring private key, listen port, replace-peers flag, and full peer list.
pub fn wg_set_device_message(
    seq: u32,
    family_id: u16,
    name: &str,
    private_key: Option<&[u8; WG_KEY_LEN]>,
    listen_port: Option<u16>,
    replace_peers: bool,
    peers: &[WgPeerConfig],
) -> Result<Vec<u8>, String> {
    check_ifname(name)?;
    if peers.len() > 0x3fff {
        return Err(format!("too many WireGuard peers ({}) for one netlink message", peers.len()));
    }
    for (pidx, peer) in peers.iter().enumerate() {
        if peer.allowed_ips.len() > 0x3fff {
            return Err(format!("peer {pidx} has too many allowed_ips ({})", peer.allowed_ips.len()));
        }
        for &(_, prefix_len) in &peer.allowed_ips {
            if prefix_len > 32 {
                return Err(format!("WireGuard IPv4 allowed-ip prefix length {prefix_len} exceeds 32"));
            }
        }
    }

    let mut builder = NlBuilder::new(family_id, NLM_F_REQUEST | NLM_F_ACK, seq)
        .header(&[WG_CMD_SET_DEVICE, WG_GENL_VERSION, 0, 0])
        .attr(WGDEVICE_A_IFNAME, &nul_terminated(name));

    if replace_peers {
        builder = builder.attr(WGDEVICE_A_FLAGS, &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes());
    }
    if let Some(key) = private_key {
        builder = builder.attr(WGDEVICE_A_PRIVATE_KEY, key);
    }
    if let Some(port) = listen_port {
        builder = builder.attr(WGDEVICE_A_LISTEN_PORT, &port.to_ne_bytes());
    }
    if !peers.is_empty() {
        builder = builder.nested(WGDEVICE_A_PEERS, |mut peers_nest| {
            for (idx, peer) in peers.iter().enumerate() {
                peers_nest = peers_nest.nested(idx as u16, |mut peer_nest| {
                    peer_nest = peer_nest
                        .attr(WGPEER_A_PUBLIC_KEY, &peer.public_key)
                        .attr(WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes());
                    if let Some(ep) = peer.endpoint {
                        peer_nest = peer_nest.attr(WGPEER_A_ENDPOINT, &sockaddr_in_bytes(ep));
                    }
                    peer_nest = peer_nest.attr(
                        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                        &peer.keepalive_secs.to_ne_bytes(),
                    );
                    if !peer.allowed_ips.is_empty() {
                        peer_nest = peer_nest.nested(WGPEER_A_ALLOWEDIPS, |mut ips_nest| {
                            for (ip_idx, &(ip, prefix_len)) in peer.allowed_ips.iter().enumerate() {
                                ips_nest = ips_nest.nested(ip_idx as u16, |entry| {
                                    entry
                                        .attr(WGALLOWEDIP_A_FAMILY, &u16::from(AF_INET).to_ne_bytes())
                                        .attr(WGALLOWEDIP_A_IPADDR, &ip.octets())
                                        .attr(WGALLOWEDIP_A_CIDR_MASK, &[prefix_len])
                                });
                            }
                            ips_nest
                        });
                    }
                    peer_nest
                });
            }
            peers_nest
        });
    }

    Ok(builder.finish())
}

// ---------------------------------------------------------------------------------------------
// Linux: socket I/O
// ---------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod sys {
    use super::*;
    use std::io;

    /// Owned netlink socket, closed on drop.
    struct Socket(i32);

    impl Drop for Socket {
        fn drop(&mut self) {
            // SAFETY: the descriptor was returned by socket(2) and is closed exactly once here.
            unsafe {
                libc::close(self.0);
            }
        }
    }

    fn open(protocol: i32) -> Result<Socket, String> {
        // SAFETY: plain syscall with constant arguments; the result is checked below.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            return Err(format!("socket(AF_NETLINK, {protocol}): {}", io::Error::last_os_error()));
        }
        let sock = Socket(fd);
        // SAFETY: an all-zero sockaddr_nl is a valid value; pid 0 asks the kernel to assign one.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let addr_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: `addr` is a live sockaddr_nl and `addr_len` is its exact size.
        if unsafe { libc::bind(sock.0, &addr as *const libc::sockaddr_nl as *const libc::sockaddr, addr_len) } < 0 {
            return Err(format!("bind(AF_NETLINK): {}", io::Error::last_os_error()));
        }
        let timeout = libc::timeval { tv_sec: 5, tv_usec: 0 };
        // SAFETY: `timeout` is a live timeval and its size is passed exactly.
        let rc = unsafe {
            libc::setsockopt(
                sock.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!("setsockopt(SO_RCVTIMEO): {}", io::Error::last_os_error()));
        }
        Ok(sock)
    }

    /// Sends `request` to the kernel and returns every datagram received until the ack for `seq`.
    fn transact(protocol: i32, request: &[u8], seq: u32) -> Result<Vec<Vec<u8>>, String> {
        let sock = open(protocol)?;
        // SAFETY: an all-zero sockaddr_nl addresses the kernel (pid 0, no groups).
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let addr_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: `request` and `kernel` are live for the call; lengths match their sizes.
        let sent = unsafe {
            libc::sendto(
                sock.0,
                request.as_ptr() as *const libc::c_void,
                request.len(),
                0,
                &kernel as *const libc::sockaddr_nl as *const libc::sockaddr,
                addr_len,
            )
        };
        if sent < 0 {
            return Err(format!("sendto(AF_NETLINK): {}", io::Error::last_os_error()));
        }
        let mut datagrams = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            // SAFETY: `buf` is a writable allocation of `buf.len()` bytes.
            let n = unsafe { libc::recv(sock.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                return Err(format!("recv(AF_NETLINK): {}", io::Error::last_os_error()));
            }
            if n == 0 {
                return Err("netlink socket closed before acknowledgement".to_string());
            }
            datagrams.push(buf[..n as usize].to_vec());
            if ack_in_datagrams(&datagrams, seq).is_some() {
                return Ok(datagrams);
            }
        }
    }

    pub fn ifindex(name: &str) -> Result<u32, String> {
        let c_name = std::ffi::CString::new(name).map_err(|_| format!("interface name '{name}' contains NUL"))?;
        // SAFETY: `c_name` is a valid NUL-terminated string for the duration of the call.
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if index == 0 {
            Err(format!("no such interface '{name}'"))
        } else {
            Ok(index)
        }
    }

    pub fn send_route(message: Vec<u8>, seq: u32, what: &str, tolerate_exists: bool) -> Result<(), String> {
        let datagrams = transact(NETLINK_ROUTE, &message, seq).map_err(|e| format!("{what}: {e}"))?;
        let raw = ack_in_datagrams(&datagrams, seq).ok_or_else(|| format!("{what}: no acknowledgement"))?;
        ack_outcome(raw, tolerate_exists).map_err(|errno| format!("{what}: {}", io::Error::from_raw_os_error(errno)))
    }

    pub fn send_generic_family_id(seq: u32, family: &str) -> Result<u16, String> {
        let request = genl_family_request(seq, family);
        let datagrams = transact(NETLINK_GENERIC, &request, seq).map_err(|e| format!("resolve {family}: {e}"))?;
        let raw = ack_in_datagrams(&datagrams, seq).ok_or_else(|| format!("resolve {family}: no acknowledgement"))?;
        ack_outcome(raw, false).map_err(|errno| format!("resolve {family}: {}", io::Error::from_raw_os_error(errno)))?;
        datagrams
            .iter()
            .filter_map(|d| parse_messages(d).ok())
            .flatten()
            .find(|m| m.msg_type == GENL_ID_CTRL && m.seq == seq)
            .ok_or_else(|| format!("resolve {family}: no family reply"))
            .and_then(|m| parse_family_id(m.payload))
    }

    pub fn send_generic(message: Vec<u8>, seq: u32, what: &str) -> Result<(), String> {
        let datagrams = transact(NETLINK_GENERIC, &message, seq).map_err(|e| format!("{what}: {e}"))?;
        let raw = ack_in_datagrams(&datagrams, seq).ok_or_else(|| format!("{what}: no acknowledgement"))?;
        ack_outcome(raw, false).map_err(|errno| format!("{what}: {}", io::Error::from_raw_os_error(errno)))
    }
}

#[cfg(not(target_os = "linux"))]
mod sys {
    const UNSUPPORTED: &str = "netlink configuration requires Linux";

    pub fn ifindex(_name: &str) -> Result<u32, String> {
        Err(UNSUPPORTED.to_string())
    }

    pub fn send_route(_message: Vec<u8>, _seq: u32, what: &str, _tolerate_exists: bool) -> Result<(), String> {
        Err(format!("{what}: {UNSUPPORTED}"))
    }

    pub fn send_generic_family_id(_seq: u32, family: &str) -> Result<u16, String> {
        Err(format!("resolve {family}: {UNSUPPORTED}"))
    }

    pub fn send_generic(_message: Vec<u8>, _seq: u32, what: &str) -> Result<(), String> {
        Err(format!("{what}: {UNSUPPORTED}"))
    }
}

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

/// Brings `iface` up (`RTM_NEWLINK` with `IFF_UP`).
pub fn set_link_up(iface: &str) -> Result<(), String> {
    check_ifname(iface)?;
    let index = sys::ifindex(iface)?;
    let seq = next_seq();
    sys::send_route(link_up_message(seq, index), seq, &format!("bring {iface} up"), false)
}

/// Assigns `ip/prefix_len` to `iface`. An existing identical address is not an error.
pub fn add_ipv4_addr(iface: &str, ip: Ipv4Addr, prefix_len: u8) -> Result<(), String> {
    check_ifname(iface)?;
    let index = sys::ifindex(iface)?;
    let seq = next_seq();
    let message = ipv4_addr_message(seq, index, ip, prefix_len)?;
    sys::send_route(message, seq, &format!("add {ip}/{prefix_len} to {iface}"), true)
}

/// Installs the IPv4 default route via `gateway`, optionally pinned to `iface`. Existing routes are not an error.
pub fn add_default_route(gateway: Ipv4Addr, iface: Option<&str>) -> Result<(), String> {
    let oif = match iface {
        Some(name) => {
            check_ifname(name)?;
            Some(sys::ifindex(name)?)
        }
        None => None,
    };
    let seq = next_seq();
    sys::send_route(default_route_message(seq, gateway, oif), seq, &format!("default route via {gateway}"), true)
}

/// Installs an on-link `/32` host route for `host` out of `iface`. Existing routes are not an error.
pub fn add_host_route(host: Ipv4Addr, iface: &str) -> Result<(), String> {
    check_ifname(iface)?;
    let oif = sys::ifindex(iface)?;
    let seq = next_seq();
    sys::send_route(host_route_message(seq, host, oif), seq, &format!("host route {host}/32 dev {iface}"), true)
}

/// Brings `iface` up, assigns its address and, when given, installs the default gateway.
/// For `/32` or out-of-subnet gateways (such as Hetzner Cloud `172.31.1.1`), adds an on-link
/// `/32` host route first so the kernel accepts the default route without `ENETUNREACH`.
pub fn configure_ipv4_interface(iface: &str, ip: Ipv4Addr, prefix_len: u8, gateway: Option<Ipv4Addr>) -> Result<(), String> {
    set_link_up(iface)?;
    add_ipv4_addr(iface, ip, prefix_len)?;
    if let Some(gw) = gateway {
        if gateway_outside_subnet(ip, prefix_len, gw) {
            add_host_route(gw, iface)?;
        }
        add_default_route(gw, Some(iface))?;
    }
    Ok(())
}

/// Creates a kernel `wireguard` link called `name`. An existing link is not an error, so
/// `[network.wireguard]` uses the native module without any `ip` or `wg` binary.
pub fn ensure_wireguard_link(name: &str) -> Result<(), String> {
    let seq = next_seq();
    let message = wireguard_link_message(seq, name)?;
    sys::send_route(message, seq, &format!("create wireguard link {name}"), true)
}

/// Sets the WireGuard private key of device `name` through the `wireguard` generic netlink family.
pub fn set_wireguard_private_key(name: &str, key: &[u8; WG_KEY_LEN]) -> Result<(), String> {
    check_ifname(name)?;
    let family_id = sys::send_generic_family_id(next_seq(), WG_FAMILY_NAME)?;
    let seq = next_seq();
    let message = wg_set_private_key_message(seq, family_id, name, key)?;
    sys::send_generic(message, seq, &format!("set wireguard key on {name}"))
}

/// Creates and configures a WireGuard mesh interface (`wg0`): ensures the link exists, assigns
/// `mesh_ip/prefix_len`, brings the interface UP, and applies the device key, listen port, and
/// peer table atomically with `WGDEVICE_F_REPLACE_PEERS`.
#[cfg(target_os = "linux")]
pub fn configure_wireguard_mesh(
    name: &str,
    private_key: &[u8; WG_KEY_LEN],
    listen_port: u16,
    mesh_ip: Ipv4Addr,
    prefix_len: u8,
    peers: &[WgPeerConfig],
) -> Result<(), String> {
    check_ifname(name)?;
    ensure_wireguard_link(name)?;
    add_ipv4_addr(name, mesh_ip, prefix_len)?;
    set_link_up(name)?;
    let family_id = sys::send_generic_family_id(next_seq(), WG_FAMILY_NAME)?;
    let seq = next_seq();
    let message = wg_set_device_message(seq, family_id, name, Some(private_key), Some(listen_port), true, peers)?;
    sys::send_generic(message, seq, &format!("configure wireguard mesh on {name}"))
}

/// Non-Linux stub so `kiri-initd` builds and runs unit tests cleanly on macOS.
#[cfg(not(target_os = "linux"))]
pub fn configure_wireguard_mesh(
    name: &str,
    private_key: &[u8; WG_KEY_LEN],
    listen_port: u16,
    mesh_ip: Ipv4Addr,
    prefix_len: u8,
    peers: &[WgPeerConfig],
) -> Result<(), String> {
    let _ = (name, private_key, listen_port, mesh_ip, prefix_len, peers);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u32_at(buf: &[u8], at: usize) -> u32 {
        u32::from_ne_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
    }

    fn u16_at(buf: &[u8], at: usize) -> u16 {
        u16::from_ne_bytes([buf[at], buf[at + 1]])
    }

    #[test]
    fn netlink_header_is_sixteen_bytes_with_patched_length() {
        let msg = NlBuilder::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 77).finish();
        assert_eq!(msg.len(), NLMSG_HDRLEN);
        assert_eq!(u32_at(&msg, 0), 16);
        assert_eq!(u16_at(&msg, 4), RTM_NEWLINK);
        assert_eq!(u16_at(&msg, 6), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(u32_at(&msg, 8), 77);
        assert_eq!(u32_at(&msg, 12), 0);
    }

    #[test]
    fn align4_matches_nlmsg_and_rta_alignment() {
        assert_eq!(align4(0), 0);
        assert_eq!(align4(1), 4);
        assert_eq!(align4(4), 4);
        assert_eq!(align4(5), 8);
        assert_eq!(align4(9), 12);
    }

    #[test]
    fn attributes_are_padded_to_four_bytes_but_length_excludes_padding() {
        let mut buf = Vec::new();
        put_attr(&mut buf, 3, &[0xAA]);
        assert_eq!(buf.len(), 8);
        assert_eq!(u16_at(&buf, 0), 5);
        assert_eq!(u16_at(&buf, 2), 3);
        assert_eq!(&buf[4..], &[0xAA, 0, 0, 0]);

        let mut name = Vec::new();
        put_attr(&mut name, IFLA_IFNAME, &nul_terminated("eth0"));
        assert_eq!(name.len(), 12, "4 byte header + 5 byte name padded to 12");
        assert_eq!(u16_at(&name, 0), 9);
    }

    #[test]
    fn link_up_wire_bytes_match_ifinfomsg_layout() {
        let msg = link_up_message(5, 3);
        assert_eq!(msg.len(), 32);
        assert_eq!(u32_at(&msg, 0), 32);
        assert_eq!(u16_at(&msg, 4), RTM_NEWLINK);
        assert_eq!(u16_at(&msg, 6), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(u32_at(&msg, 8), 5);
        // ifinfomsg: family, pad, type(u16), index(i32), flags(u32), change(u32)
        assert_eq!(msg[16], AF_UNSPEC);
        assert_eq!(u32_at(&msg, 20), 3);
        assert_eq!(u32_at(&msg, 24), IFF_UP);
        assert_eq!(u32_at(&msg, 28), IFF_UP);
    }

    #[test]
    fn ipv4_addr_sets_local_and_address_attributes() {
        let ip = Ipv4Addr::new(10, 42, 0, 11);
        let msg = ipv4_addr_message(9, 4, ip, 24).unwrap();
        assert_eq!(msg.len(), 16 + 8 + 2 * (4 + 4));
        assert_eq!(u16_at(&msg, 4), RTM_NEWADDR);
        assert_eq!(
            u16_at(&msg, 6),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        assert_eq!(msg[16], AF_INET);
        assert_eq!(msg[17], 24, "prefix length");
        assert_eq!(u32_at(&msg, 20), 4, "ifindex");
        let attrs = parse_attrs(&msg[24..]).unwrap();
        assert_eq!(attrs, vec![(IFA_LOCAL, &[10, 42, 0, 11][..]), (IFA_ADDRESS, &[10, 42, 0, 11][..])]);
    }

    #[test]
    fn ipv4_addr_rejects_prefix_over_32() {
        assert!(ipv4_addr_message(1, 2, Ipv4Addr::LOCALHOST, 33).unwrap_err().contains("exceeds 32"));
        assert!(ipv4_addr_message(1, 2, Ipv4Addr::LOCALHOST, 32).is_ok());
        assert!(ipv4_addr_message(1, 2, Ipv4Addr::LOCALHOST, 0).is_ok());
    }

    #[test]
    fn default_route_without_interface_has_gateway_only() {
        let msg = default_route_message(3, Ipv4Addr::new(10, 42, 0, 1), None);
        assert_eq!(msg.len(), 16 + 12 + 8);
        assert_eq!(u16_at(&msg, 4), RTM_NEWROUTE);
        assert_eq!(msg[16], AF_INET, "rtm_family");
        assert_eq!(msg[17], 0, "rtm_dst_len is the default route");
        assert_eq!(msg[20], RT_TABLE_MAIN);
        assert_eq!(msg[21], RTPROT_BOOT);
        assert_eq!(msg[22], RT_SCOPE_UNIVERSE);
        assert_eq!(msg[23], RTN_UNICAST);
        let attrs = parse_attrs(&msg[28..]).unwrap();
        assert_eq!(attrs, vec![(RTA_GATEWAY, &[10, 42, 0, 1][..])]);
    }

    #[test]
    fn default_route_with_interface_adds_output_interface() {
        let msg = default_route_message(3, Ipv4Addr::new(10, 42, 0, 1), Some(7));
        assert_eq!(msg.len(), 16 + 12 + 8 + 8);
        let attrs = parse_attrs(&msg[28..]).unwrap();
        assert_eq!(attrs[1].0, RTA_OIF);
        assert_eq!(u32::from_ne_bytes([attrs[1].1[0], attrs[1].1[1], attrs[1].1[2], attrs[1].1[3]]), 7);
    }

    #[test]
    fn wireguard_link_nests_kind_inside_linkinfo() {
        let msg = wireguard_link_message(11, "wg0").unwrap();
        assert_eq!(u16_at(&msg, 4), RTM_NEWLINK);
        assert_eq!(u32_at(&msg, 0) as usize, msg.len());
        let top = parse_attrs(&msg[32..]).unwrap();
        assert_eq!(top[0], (IFLA_IFNAME, &b"wg0\0"[..]));
        assert_eq!(top[1].0, IFLA_LINKINFO);
        let info = parse_attrs(top[1].1).unwrap();
        assert_eq!(info, vec![(IFLA_INFO_KIND, &b"wireguard\0"[..])]);
    }

    #[test]
    fn interface_names_are_checked_against_ifnamsiz() {
        assert!(check_ifname("eth0").is_ok());
        assert!(check_ifname("").unwrap_err().contains("1 to 15"));
        assert!(check_ifname("abcdefghijklmnop").unwrap_err().contains("1 to 15"));
        assert!(check_ifname("abcdefghijklmno").is_ok());
        assert!(check_ifname("a/b").unwrap_err().contains("invalid character"));
        assert!(check_ifname("a b").unwrap_err().contains("invalid character"));
        assert!(wireguard_link_message(1, "").is_err());
    }

    #[test]
    fn nlmsg_error_ack_is_parsed_for_matching_sequence_only() {
        let mut payload = (-EEXIST).to_ne_bytes().to_vec();
        payload.extend_from_slice(&[0u8; 16]);
        let mut err = NlBuilder::new(NLMSG_ERROR, 0, 42);
        err = err.header(&payload);
        let bytes = err.finish();
        let msgs = parse_messages(&bytes).unwrap();
        assert_eq!(find_ack(&msgs, 42), Some(-EEXIST));
        assert_eq!(find_ack(&msgs, 43), None);
        assert_eq!(ack_in_datagrams(std::slice::from_ref(&bytes), 42), Some(-EEXIST));
    }

    #[test]
    fn ack_outcome_tolerates_exists_only_when_asked() {
        assert_eq!(ack_outcome(0, false), Ok(()));
        assert_eq!(ack_outcome(-EEXIST, true), Ok(()));
        assert_eq!(ack_outcome(-EEXIST, false), Err(EEXIST));
        assert_eq!(ack_outcome(-1, true), Err(1));
    }

    #[test]
    fn malformed_netlink_buffers_are_rejected() {
        assert!(parse_messages(&[0u8; 8]).unwrap_err().contains("truncated netlink header"));
        let mut short_len = vec![0u8; 16];
        short_len[..4].copy_from_slice(&8u32.to_ne_bytes());
        assert!(parse_messages(&short_len).unwrap_err().contains("out of bounds"));
        let mut long_len = vec![0u8; 16];
        long_len[..4].copy_from_slice(&64u32.to_ne_bytes());
        assert!(parse_messages(&long_len).unwrap_err().contains("out of bounds"));
    }

    #[test]
    fn malformed_attributes_are_rejected() {
        assert!(parse_attrs(&[1, 0, 0]).unwrap_err().contains("truncated attribute header"));
        assert!(parse_attrs(&[3, 0, 1, 0]).unwrap_err().contains("out of bounds"));
        assert!(parse_attrs(&[12, 0, 1, 0, 1, 2]).unwrap_err().contains("out of bounds"));
        // The nested flag does not change the attribute type seen by the parser.
        let nested = [4u8, 0, 0x01, 0x80];
        assert_eq!(parse_attrs(&nested).unwrap(), vec![(1, &[][..])]);
    }

    #[test]
    fn genl_family_request_names_the_family_with_nul() {
        let msg = genl_family_request(8, WG_FAMILY_NAME);
        assert_eq!(u16_at(&msg, 4), GENL_ID_CTRL);
        assert_eq!(u16_at(&msg, 6), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(msg[16], CTRL_CMD_GETFAMILY);
        assert_eq!(msg[17], GENL_CTRL_VERSION);
        let attrs = parse_attrs(&msg[20..]).unwrap();
        assert_eq!(attrs, vec![(CTRL_ATTR_FAMILY_NAME, &b"wireguard\0"[..])]);
    }

    #[test]
    fn family_id_is_read_from_control_reply() {
        let mut payload = vec![CTRL_CMD_GETFAMILY + 1, GENL_CTRL_VERSION, 0, 0];
        payload.extend_from_slice(&nul_terminated_attr(CTRL_ATTR_FAMILY_ID, &0x0123u16.to_ne_bytes()));
        assert_eq!(parse_family_id(&payload), Ok(0x0123));
        assert!(parse_family_id(&[1, 2, 0, 0]).unwrap_err().contains("no family id"));
        assert!(parse_family_id(&[1]).unwrap_err().contains("shorter than its header"));
    }

    fn nul_terminated_attr(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        put_attr(&mut buf, ty, payload);
        buf
    }

    #[test]
    fn wg_set_device_carries_name_and_32_byte_key() {
        let key = [0x5Au8; WG_KEY_LEN];
        let msg = wg_set_private_key_message(4, 0x1f, "wg0", &key).unwrap();
        assert_eq!(u16_at(&msg, 4), 0x1f, "family id is the message type");
        assert_eq!(msg[16], WG_CMD_SET_DEVICE);
        assert_eq!(msg[17], WG_GENL_VERSION);
        let attrs = parse_attrs(&msg[20..]).unwrap();
        assert_eq!(attrs[0], (WGDEVICE_A_IFNAME, &b"wg0\0"[..]));
        assert_eq!(attrs[1], (WGDEVICE_A_PRIVATE_KEY, &key[..]));
        assert!(wg_set_private_key_message(4, 0x1f, "bad/name", &key).is_err());
    }

    #[test]
    fn wireguard_family_constants_match_kernel_uapi() {
        assert_eq!(WG_FAMILY_NAME, "wireguard");
        assert_eq!(WG_CMD_SET_DEVICE, 1);
        assert_eq!(WGDEVICE_A_IFINDEX, 1);
        assert_eq!(WGDEVICE_A_IFNAME, 2);
        assert_eq!(WGDEVICE_A_PRIVATE_KEY, 3);
        assert_eq!(WGDEVICE_A_PUBLIC_KEY, 4);
        assert_eq!(WGDEVICE_A_FLAGS, 5);
        assert_eq!(WGDEVICE_A_LISTEN_PORT, 6);
        assert_eq!(WGDEVICE_A_FWMARK, 7);
        assert_eq!(WGDEVICE_A_PEERS, 8);
        assert_eq!(WGDEVICE_F_REPLACE_PEERS, 1);
        assert_eq!(WGPEER_A_PUBLIC_KEY, 1);
        assert_eq!(WGPEER_A_PRESHARED_KEY, 2);
        assert_eq!(WGPEER_A_FLAGS, 3);
        assert_eq!(WGPEER_A_ENDPOINT, 4);
        assert_eq!(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, 5);
        assert_eq!(WGPEER_A_ALLOWEDIPS, 9);
        assert_eq!(WGPEER_F_REMOVE_ME, 1);
        assert_eq!(WGPEER_F_REPLACE_ALLOWEDIPS, 2);
        assert_eq!(WGPEER_F_UPDATE_ONLY, 4);
        assert_eq!(WGALLOWEDIP_A_FAMILY, 1);
        assert_eq!(WGALLOWEDIP_A_IPADDR, 2);
        assert_eq!(WGALLOWEDIP_A_CIDR_MASK, 3);
        assert_eq!(WG_KEY_LEN, 32);
        assert_eq!(NLA_F_NESTED, 0x8000);
    }

    fn parse_attrs_raw(buf: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < buf.len() {
            let rest = &buf[offset..];
            let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
            let raw_ty = u16::from_ne_bytes([rest[2], rest[3]]);
            out.push((raw_ty, &rest[NLA_HDRLEN..len]));
            offset += align4(len).min(rest.len());
        }
        out
    }

    #[test]
    fn wg_set_device_message_encodes_device_and_nested_peers() {
        let priv_key = [0x11u8; WG_KEY_LEN];
        let peer1_key = [0x22u8; WG_KEY_LEN];
        let peer2_key = [0x33u8; WG_KEY_LEN];
        let peers = vec![
            WgPeerConfig {
                public_key: peer1_key,
                endpoint: Some(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 51820)),
                allowed_ips: vec![
                    (Ipv4Addr::new(10, 100, 0, 10), 32),
                    (Ipv4Addr::new(10, 42, 1, 0), 24),
                ],
                keepalive_secs: 25,
            },
            WgPeerConfig {
                public_key: peer2_key,
                endpoint: None,
                allowed_ips: vec![(Ipv4Addr::new(10, 100, 0, 11), 32)],
                keepalive_secs: 0,
            },
        ];

        let msg = wg_set_device_message(99, 0x2a, "wg0", Some(&priv_key), Some(51820), true, &peers).unwrap();
        assert_eq!(u32_at(&msg, 0) as usize, msg.len());
        assert_eq!(u16_at(&msg, 4), 0x2a);
        assert_eq!(u16_at(&msg, 6), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(u32_at(&msg, 8), 99);
        assert_eq!(msg[16], WG_CMD_SET_DEVICE);
        assert_eq!(msg[17], WG_GENL_VERSION);

        let top_raw = parse_attrs_raw(&msg[20..]);
        assert_eq!(top_raw.len(), 5);
        assert_eq!(top_raw[0], (WGDEVICE_A_IFNAME, &b"wg0\0"[..]));
        assert_eq!(top_raw[1], (WGDEVICE_A_FLAGS, &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes()[..]));
        assert_eq!(top_raw[2], (WGDEVICE_A_PRIVATE_KEY, &priv_key[..]));
        assert_eq!(top_raw[3], (WGDEVICE_A_LISTEN_PORT, &51820u16.to_ne_bytes()[..]));
        assert_eq!(top_raw[4].0, WGDEVICE_A_PEERS | NLA_F_NESTED);

        let peer_items = parse_attrs_raw(top_raw[4].1);
        assert_eq!(peer_items.len(), 2);
        assert_eq!(peer_items[0].0, NLA_F_NESTED);
        assert_eq!(peer_items[1].0, 1 | NLA_F_NESTED);

        // Verify peer 0 fields including sockaddr_in endpoint byte order and allowedips array.
        let p0 = parse_attrs_raw(peer_items[0].1);
        assert_eq!(p0.len(), 5);
        assert_eq!(p0[0], (WGPEER_A_PUBLIC_KEY, &peer1_key[..]));
        assert_eq!(p0[1], (WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes()[..]));
        assert_eq!(p0[2].0, WGPEER_A_ENDPOINT);
        let ep = p0[2].1;
        assert_eq!(ep.len(), 16);
        assert_eq!(u16::from_ne_bytes([ep[0], ep[1]]), u16::from(AF_INET));
        assert_eq!(u16::from_be_bytes([ep[2], ep[3]]), 51820);
        assert_eq!(&ep[4..8], &[198, 51, 100, 10]);
        assert_eq!(&ep[8..16], &[0u8; 8]);
        assert_eq!(p0[3], (WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, &25u16.to_ne_bytes()[..]));
        assert_eq!(p0[4].0, WGPEER_A_ALLOWEDIPS | NLA_F_NESTED);

        let p0_ips = parse_attrs_raw(p0[4].1);
        assert_eq!(p0_ips.len(), 2);
        assert_eq!(p0_ips[0].0, NLA_F_NESTED);
        assert_eq!(p0_ips[1].0, 1 | NLA_F_NESTED);
        assert_eq!(
            parse_attrs(p0_ips[0].1).unwrap(),
            vec![
                (WGALLOWEDIP_A_FAMILY, &u16::from(AF_INET).to_ne_bytes()[..]),
                (WGALLOWEDIP_A_IPADDR, &[10, 100, 0, 10][..]),
                (WGALLOWEDIP_A_CIDR_MASK, &[32u8][..]),
            ]
        );
        assert_eq!(
            parse_attrs(p0_ips[1].1).unwrap(),
            vec![
                (WGALLOWEDIP_A_FAMILY, &u16::from(AF_INET).to_ne_bytes()[..]),
                (WGALLOWEDIP_A_IPADDR, &[10, 42, 1, 0][..]),
                (WGALLOWEDIP_A_CIDR_MASK, &[24u8][..]),
            ]
        );

        // Verify peer 1 without endpoint.
        let p1 = parse_attrs_raw(peer_items[1].1);
        assert_eq!(p1.len(), 4);
        assert_eq!(p1[0], (WGPEER_A_PUBLIC_KEY, &peer2_key[..]));
        assert_eq!(p1[1], (WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes()[..]));
        assert_eq!(p1[2], (WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, &0u16.to_ne_bytes()[..]));
        assert_eq!(p1[3].0, WGPEER_A_ALLOWEDIPS | NLA_F_NESTED);
    }

    #[test]
    fn wg_set_device_message_validates_inputs_and_optional_fields() {
        // Minimal clear-peers message without private key or listen port.
        let msg = wg_set_device_message(7, 0x20, "wg0", None, None, true, &[]).unwrap();
        let attrs = parse_attrs(&msg[20..]).unwrap();
        assert_eq!(
            attrs,
            vec![
                (WGDEVICE_A_IFNAME, &b"wg0\0"[..]),
                (WGDEVICE_A_FLAGS, &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes()[..]),
            ]
        );

        // Rejects invalid interface name.
        assert!(wg_set_device_message(1, 0x20, "", None, None, false, &[]).is_err());

        // Rejects IPv4 CIDR prefix > 32.
        let bad_peer = WgPeerConfig {
            public_key: [0x44u8; WG_KEY_LEN],
            endpoint: None,
            allowed_ips: vec![(Ipv4Addr::new(10, 100, 0, 1), 33)],
            keepalive_secs: 0,
        };
        assert!(
            wg_set_device_message(1, 0x20, "wg0", None, None, false, &[bad_peer])
                .unwrap_err()
                .contains("exceeds 32")
        );
    }

    #[test]
    fn onlink_host_route_handles_hetzner_slash32_gateways() {
        assert!(gateway_outside_subnet(
            Ipv4Addr::new(46, 224, 10, 20),
            32,
            Ipv4Addr::new(172, 31, 1, 1)
        ));
        assert!(!gateway_outside_subnet(
            Ipv4Addr::new(192, 168, 1, 10),
            24,
            Ipv4Addr::new(192, 168, 1, 1)
        ));
        let msg = host_route_message(99, Ipv4Addr::new(172, 31, 1, 1), 2);
        let parsed = parse_messages(&msg).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].msg_type, RTM_NEWROUTE);
        assert_eq!(parsed[0].payload[0], AF_INET);
        assert_eq!(parsed[0].payload[1], 32);
        assert_eq!(parsed[0].payload[6], RT_SCOPE_LINK);
        let attrs = parse_attrs(&parsed[0].payload[12..]).unwrap();
        assert_eq!(
            attrs,
            vec![
                (RTA_DST, &[172, 31, 1, 1][..]),
                (RTA_OIF, &2u32.to_ne_bytes()[..]),
            ]
        );
    }

    #[test]
    fn sequence_numbers_increase() {
        let a = next_seq();
        let b = next_seq();
        assert!(b > a);
    }
}
