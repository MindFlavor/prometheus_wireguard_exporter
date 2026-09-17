use crate::exporter_error::ExporterError;
use crate::wireguard::{Endpoint, RemoteEndpoint, WireGuard};
use futures::StreamExt;
use genetlink::{new_connection, GenetlinkHandle};
use log::{debug, trace, warn};
use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;
use netlink_packet_wireguard::{
    WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute, WireguardCmd, WireguardMessage,
    WireguardPeerAttribute,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

/// The wireguard generic netlink family requires CAP_NET_ADMIN (kernel
/// `GENL_UNS_ADMIN_PERM` on `WG_CMD_GET_DEVICE`), also for the read only
/// `GET_DEVICE` dump.
pub(crate) const CAP_NET_ADMIN_HINT: &str = "the netlink backend requires CAP_NET_ADMIN (or root): run the exporter as root, grant the capability (setcap cap_net_admin+ep <binary> or systemd AmbientCapabilities=CAP_NET_ADMIN), or use the legacy backend with -b wg";

/// Checks the effective capabilities of the current process.
///
/// Returns `None` when `/proc/self/status` cannot be inspected.
pub(crate) fn has_cap_net_admin() -> Option<bool> {
    let contents = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_cap_effective(&contents).map(cap_net_admin_from_mask)
}

fn parse_cap_effective(contents: &str) -> Option<u64> {
    contents
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
}

/// Bit of CAP_NET_ADMIN in the capability masks of /proc/self/status
/// (see `linux/capability.h`).
const CAP_NET_ADMIN_BIT: u64 = 12;

fn cap_net_admin_from_mask(mask: u64) -> bool {
    mask & (1u64 << CAP_NET_ADMIN_BIT) != 0
}

/// Queries the kernel directly through the wireguard generic netlink family.
///
/// The returned structure is the same produced by parsing `wg show ... dump`
/// so that the rendering code can stay backend agnostic. Interfaces which are
/// not WireGuard interfaces (or have been removed concurrently) are skipped.
pub(crate) async fn query(interfaces: &[String]) -> Result<WireGuard, ExporterError> {
    debug!("WireGuard::netlink::query({:?}) called", interfaces);

    let (connection, mut handle, _) =
        new_connection().map_err(|e| ExporterError::Netlink { e: e.to_string() })?;
    tokio::spawn(connection);

    let mut wg = WireGuard {
        interfaces: HashMap::new(),
    };

    for interface in interfaces {
        if interface == "all" {
            for name in device_names()? {
                query_and_insert(&mut handle, &name, false, &mut wg).await?;
            }
        } else {
            query_and_insert(&mut handle, interface, true, &mut wg).await?;
        }
    }

    trace!("WireGuard::netlink::query result == {:?}", wg);
    Ok(wg)
}

async fn query_and_insert(
    handle: &mut GenetlinkHandle,
    name: &str,
    explicit: bool,
    wg: &mut WireGuard,
) -> Result<(), ExporterError> {
    match query_device(handle, name).await? {
        DeviceOutcome::Peers(endpoints) => {
            trace!("interface {} has {} endpoint(s)", name, endpoints.len());
            wg.interfaces.insert(name.to_owned(), endpoints);
        }
        DeviceOutcome::Unavailable { errno, reason } => {
            // Without CAP_NET_ADMIN nothing can be queried at all, so fail
            // with an actionable error instead of exporting empty metrics.
            if errno == Some(libc::EPERM) {
                return Err(ExporterError::Netlink {
                    e: CAP_NET_ADMIN_HINT.to_owned(),
                });
            }

            // ENODEV means the interface vanished while EOPNOTSUPP means it
            // exists but is not a WireGuard interface. Both are expected while
            // enumerating all the network interfaces. The old `wg` backend
            // silently ignored these errors as well, but now they are logged.
            let expected = matches!(errno, Some(libc::ENODEV) | Some(libc::EOPNOTSUPP));
            if explicit {
                warn!("interface {} is unavailable: {}", name, reason);
            } else if expected {
                debug!(
                    "interface {} is not a WireGuard interface: {}",
                    name, reason
                );
            } else {
                warn!("interface {} is unavailable: {}", name, reason);
            }
        }
    }
    Ok(())
}

enum DeviceOutcome {
    Peers(Vec<Endpoint>),
    Unavailable { errno: Option<i32>, reason: String },
}

async fn query_device(
    handle: &mut GenetlinkHandle,
    name: &str,
) -> Result<DeviceOutcome, ExporterError> {
    let genlmsg = GenlMessage::from_payload(WireguardMessage {
        cmd: WireguardCmd::GetDevice,
        attributes: vec![WireguardAttribute::IfName(name.to_owned())],
    });
    let mut nlmsg = NetlinkMessage::from(genlmsg);
    nlmsg.header.flags = NLM_F_REQUEST | NLM_F_DUMP;

    let mut stream = handle
        .request(nlmsg)
        .await
        .map_err(|e| ExporterError::Netlink { e: e.to_string() })?;

    let mut messages: Vec<WireguardMessage> = Vec::new();
    while let Some(item) = stream.next().await {
        let message = item.map_err(|e| ExporterError::Netlink { e: e.to_string() })?;
        match message.payload {
            NetlinkPayload::InnerMessage(genlmsg) => messages.push(genlmsg.payload),
            NetlinkPayload::Error(e) => {
                let io_error = e.to_io();
                return Ok(DeviceOutcome::Unavailable {
                    errno: io_error.raw_os_error(),
                    reason: io_error.to_string(),
                });
            }
            _ => {}
        }
    }

    Ok(DeviceOutcome::Peers(messages_to_endpoints(&messages)))
}

/// Lists the network interfaces of the current network namespace.
fn device_names() -> Result<Vec<String>, ExporterError> {
    // /proc/net/dev is network namespace aware while /sys/class/net reflects
    // the namespace of the process that mounted sysfs, so the former is tried
    // first.
    if let Ok(contents) = std::fs::read_to_string("/proc/net/dev") {
        let mut names: Vec<String> = contents
            .lines()
            .skip(2)
            .filter_map(|line| line.split(':').next())
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .collect();
        names.sort();
        return Ok(names);
    }

    let entries = std::fs::read_dir("/sys/class/net").map_err(|e| ExporterError::Netlink {
        e: format!("cannot enumerate the network interfaces: {}", e),
    })?;
    let mut names: Vec<String> = entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    Ok(names)
}

/// The kernel can split a peer across several dump messages. In that case the
/// following messages contain only the peer public key and the remaining
/// allowed IPs, so peers must be coalesced by public key.
struct PeerAccumulator {
    public_key: [u8; 32],
    endpoint: Option<SocketAddr>,
    last_handshake: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    keepalive: u16,
    allowed_ips: Vec<(IpAddr, u8)>,
}

fn messages_to_endpoints(messages: &[WireguardMessage]) -> Vec<Endpoint> {
    coalesce_peers(messages)
        .iter()
        .map(|peer| Endpoint::Remote(accumulator_to_remote(peer)))
        .collect()
}

fn coalesce_peers(messages: &[WireguardMessage]) -> Vec<PeerAccumulator> {
    let mut peers: Vec<PeerAccumulator> = Vec::new();
    let mut index: HashMap<[u8; 32], usize> = HashMap::new();

    for message in messages {
        for attribute in &message.attributes {
            let peer_list = match attribute {
                WireguardAttribute::Peers(peers) => peers,
                _ => continue,
            };
            for peer in peer_list {
                let public_key = match peer.iter().find_map(|attribute| match attribute {
                    WireguardPeerAttribute::PublicKey(public_key) => Some(*public_key),
                    _ => None,
                }) {
                    Some(public_key) => public_key,
                    None => {
                        trace!("skipping peer without a public key");
                        continue;
                    }
                };

                let position = match index.get(&public_key) {
                    Some(position) => *position,
                    None => {
                        let position = peers.len();
                        peers.push(PeerAccumulator {
                            public_key,
                            endpoint: None,
                            last_handshake: 0,
                            rx_bytes: 0,
                            tx_bytes: 0,
                            keepalive: 0,
                            allowed_ips: Vec::new(),
                        });
                        index.insert(public_key, position);
                        position
                    }
                };
                let accumulator = &mut peers[position];

                for attribute in peer.iter() {
                    match attribute {
                        WireguardPeerAttribute::Endpoint(endpoint) => {
                            accumulator.endpoint = Some(*endpoint)
                        }
                        WireguardPeerAttribute::PersistentKeepalive(keepalive) => {
                            accumulator.keepalive = *keepalive
                        }
                        WireguardPeerAttribute::LastHandshake(handshake) => {
                            accumulator.last_handshake = if handshake.seconds > 0 {
                                handshake.seconds as u64
                            } else {
                                0
                            }
                        }
                        WireguardPeerAttribute::RxBytes(bytes) => accumulator.rx_bytes = *bytes,
                        WireguardPeerAttribute::TxBytes(bytes) => accumulator.tx_bytes = *bytes,
                        WireguardPeerAttribute::AllowedIps(allowed_ips) => {
                            accumulator
                                .allowed_ips
                                .extend(allowed_ips.iter().filter_map(allowed_ip_to_ip));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    peers
}

fn allowed_ip_to_ip(allowed_ip: &WireguardAllowedIp) -> Option<(IpAddr, u8)> {
    let mut ip = None;
    let mut cidr = None;
    for attribute in allowed_ip.iter() {
        match attribute {
            WireguardAllowedIpAttr::IpAddr(value) => ip = Some(*value),
            WireguardAllowedIpAttr::Cidr(value) => cidr = Some(*value),
            _ => {}
        }
    }
    match (ip, cidr) {
        (Some(ip), Some(cidr)) => Some((ip, cidr)),
        _ => None,
    }
}

fn accumulator_to_remote(accumulator: &PeerAccumulator) -> RemoteEndpoint {
    let (remote_ip, remote_port) = match accumulator.endpoint {
        Some(endpoint) => (Some(endpoint.ip().to_string()), Some(endpoint.port())),
        None => (None, None),
    };

    RemoteEndpoint {
        public_key: base64::encode(accumulator.public_key),
        remote_ip,
        remote_port,
        allowed_ips: accumulator
            .allowed_ips
            .iter()
            .map(|(ip, cidr)| format!("{}/{}", ip, cidr))
            .collect::<Vec<String>>()
            .join(","),
        latest_handshake: accumulator.last_handshake,
        sent_bytes: accumulator.tx_bytes as u128,
        received_bytes: accumulator.rx_bytes as u128,
        persistent_keepalive: accumulator.keepalive != 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_wireguard::{WireguardPeer, WireguardTimeSpec};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    fn peer_message(attributes: Vec<WireguardPeerAttribute>) -> WireguardMessage {
        WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::Peers(vec![WireguardPeer(attributes)])],
        }
    }

    fn allowed_ip(addr: &str, cidr: u8) -> WireguardAllowedIp {
        WireguardAllowedIp(vec![
            WireguardAllowedIpAttr::IpAddr(addr.parse::<IpAddr>().unwrap()),
            WireguardAllowedIpAttr::Cidr(cidr),
        ])
    }

    #[test]
    fn test_coalesce_fragmented_peer() {
        let key = [7u8; 32];
        let first = peer_message(vec![
            WireguardPeerAttribute::PublicKey(key),
            WireguardPeerAttribute::Endpoint(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(10, 0, 0, 1),
                51820,
            ))),
            WireguardPeerAttribute::PersistentKeepalive(25),
            WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
                seconds: 1234,
                nano_seconds: 0,
            }),
            WireguardPeerAttribute::RxBytes(100),
            WireguardPeerAttribute::TxBytes(200),
            WireguardPeerAttribute::AllowedIps(vec![allowed_ip("10.0.0.0", 24)]),
        ]);
        let second = peer_message(vec![
            WireguardPeerAttribute::PublicKey(key),
            WireguardPeerAttribute::AllowedIps(vec![allowed_ip("10.0.1.0", 24)]),
        ]);

        let peers = coalesce_peers(&[first, second]);
        assert_eq!(peers.len(), 1);

        let endpoint = accumulator_to_remote(&peers[0]);
        assert_eq!(endpoint.public_key, base64::encode(key));
        assert_eq!(endpoint.remote_ip, Some("10.0.0.1".to_owned()));
        assert_eq!(endpoint.remote_port, Some(51820));
        assert_eq!(endpoint.allowed_ips, "10.0.0.0/24,10.0.1.0/24");
        assert_eq!(endpoint.latest_handshake, 1234);
        assert_eq!(endpoint.sent_bytes, 200);
        assert_eq!(endpoint.received_bytes, 100);
        assert!(endpoint.persistent_keepalive);
    }

    #[test]
    fn test_peer_without_endpoint_and_keepalive() {
        let peer = peer_message(vec![
            WireguardPeerAttribute::PublicKey([1u8; 32]),
            WireguardPeerAttribute::AllowedIps(vec![allowed_ip("10.70.0.3", 32)]),
        ]);

        let peers = coalesce_peers(&[peer]);
        assert_eq!(peers.len(), 1);

        let endpoint = accumulator_to_remote(&peers[0]);
        assert_eq!(endpoint.remote_ip, None);
        assert_eq!(endpoint.remote_port, None);
        assert_eq!(endpoint.allowed_ips, "10.70.0.3/32");
        assert_eq!(endpoint.latest_handshake, 0);
        assert_eq!(endpoint.sent_bytes, 0);
        assert_eq!(endpoint.received_bytes, 0);
        assert!(!endpoint.persistent_keepalive);
    }

    #[test]
    fn test_ipv6_endpoint_drops_scope() {
        let endpoint = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfd86, 0xea04, 0, 0, 0, 0, 0, 4),
            51820,
            0,
            3,
        ));
        let peer = peer_message(vec![
            WireguardPeerAttribute::PublicKey([2u8; 32]),
            WireguardPeerAttribute::Endpoint(endpoint),
        ]);

        let peers = coalesce_peers(&[peer]);
        let endpoint = accumulator_to_remote(&peers[0]);
        assert_eq!(endpoint.remote_ip, Some("fd86:ea04::4".to_owned()));
        assert_eq!(endpoint.remote_port, Some(51820));
    }

    #[test]
    fn test_ipv6_allowed_ip() {
        let peer = peer_message(vec![
            WireguardPeerAttribute::PublicKey([3u8; 32]),
            WireguardPeerAttribute::AllowedIps(vec![allowed_ip("fd86:ea04::4", 128)]),
        ]);

        let peers = coalesce_peers(&[peer]);
        assert_eq!(peers.len(), 1);
        let endpoint = accumulator_to_remote(&peers[0]);
        assert_eq!(endpoint.allowed_ips, "fd86:ea04::4/128");
    }

    #[test]
    fn test_multiple_peers_keep_order() {
        let first = peer_message(vec![
            WireguardPeerAttribute::PublicKey([1u8; 32]),
            WireguardPeerAttribute::AllowedIps(vec![allowed_ip("10.0.0.1", 32)]),
        ]);
        let second = peer_message(vec![
            WireguardPeerAttribute::PublicKey([2u8; 32]),
            WireguardPeerAttribute::AllowedIps(vec![allowed_ip("10.0.0.2", 32)]),
        ]);

        let peers = coalesce_peers(&[first, second]);
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].public_key, [1u8; 32]);
        assert_eq!(peers[1].public_key, [2u8; 32]);
        assert_eq!(
            peers[0].allowed_ips,
            vec![("10.0.0.1".parse().unwrap(), 32)]
        );
        assert_eq!(
            peers[1].allowed_ips,
            vec![("10.0.0.2".parse().unwrap(), 32)]
        );
    }

    #[test]
    fn test_peer_without_public_key_is_skipped() {
        let peer = peer_message(vec![WireguardPeerAttribute::AllowedIps(vec![allowed_ip(
            "10.0.0.1", 32,
        )])]);
        assert!(coalesce_peers(&[peer]).is_empty());
    }

    #[test]
    fn test_message_without_peers() {
        let message = WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::IfName("wg0".to_owned())],
        };
        assert!(coalesce_peers(&[message]).is_empty());
    }

    #[test]
    fn test_zero_key_base64() {
        assert_eq!(
            base64::encode([0u8; 32]),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
    }

    #[test]
    fn test_parse_cap_effective() {
        let status = "Name:\ttest\nCapInh:\t0000000000000000\nCapEff:\t0000000000001000\nCapBnd:\t0000003fffffffff\n";
        assert_eq!(parse_cap_effective(status), Some(0x1000));
        assert_eq!(parse_cap_effective("Name:\ttest\n"), None);
        assert_eq!(parse_cap_effective("CapEff:\tnot-hex\n"), None);
    }

    #[test]
    fn test_cap_net_admin_from_mask() {
        assert!(cap_net_admin_from_mask(1u64 << CAP_NET_ADMIN_BIT));
        assert!(cap_net_admin_from_mask(u64::MAX));
        assert!(!cap_net_admin_from_mask(0));
        assert!(!cap_net_admin_from_mask(1u64 << (CAP_NET_ADMIN_BIT - 1)));
        assert!(!cap_net_admin_from_mask(1u64 << (CAP_NET_ADMIN_BIT + 1)));
    }

    /// Exercises connection setup, family resolution and the per-interface
    /// error path. When the test runs without CAP_NET_ADMIN the query is
    /// expected to fail with the capability hint.
    #[tokio::test]
    async fn test_query_non_wireguard_interface() {
        match query(&["lo".to_owned()]).await {
            Ok(wg) => {
                if let Some(endpoints) = wg.interfaces.get("lo") {
                    assert!(endpoints.is_empty());
                }
            }
            Err(ExporterError::Netlink { e }) if e == CAP_NET_ADMIN_HINT => {
                eprintln!("query needs CAP_NET_ADMIN, as expected when unprivileged");
            }
            // The wireguard generic netlink family is not available in every
            // environment (for example if the module is not loaded).
            Err(error) => eprintln!("skipping netlink integration test: {}", error),
        }
    }

    /// Requires at least one WireGuard interface, a kernel with the wireguard
    /// module loaded and CAP_NET_ADMIN (run as root, or via
    /// `unshare -rn` with the interfaces created in that namespace).
    /// Run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn test_query_all_real_devices() {
        let wg = query(&["all".to_owned()])
            .await
            .expect("netlink query failed");
        println!("{:#?}", wg);
        assert!(!wg.interfaces.is_empty(), "no WireGuard interfaces found");
    }
}
