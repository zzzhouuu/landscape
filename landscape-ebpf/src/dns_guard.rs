//! Datapath side of the DNS guard.
//!
//! The LAN ingress programs mark the queries this host takes over. A policy
//! rule sends marked packets to a table whose only route is `local default`,
//! so they reach the DNS listeners with the original destination address.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use landscape_common::domain::dns::guard::DnsGuardDataplane;
use landscape_common::domain::flow::mark::LOCAL_DNS_MARK;
use landscape_common::system::config::DnsGuardRuntimeConfig;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{
    RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleHeader, RuleMessage};
use rtnetlink::{Handle, RouteMessageBuilder};

use crate::maps::{LandscapeMapPath, dns_guard::set_dns_guard};
use crate::wan_policy_route::{is_netlink_exists, is_netlink_missing};

/// Just before the per-WAN tables and rules in [`crate::wan_policy_route`].
const TABLE: u32 = 9_999;
const RULE_PRIORITY: u32 = 9_999;
/// The loopback device has this index in every network namespace.
const LOOPBACK_IFINDEX: u32 = 1;

pub struct EbpfDnsGuard {
    paths: Arc<LandscapeMapPath>,
}

impl EbpfDnsGuard {
    pub(crate) fn new(paths: Arc<LandscapeMapPath>) -> Self {
        Self { paths }
    }
}

#[async_trait::async_trait]
impl DnsGuardDataplane for EbpfDnsGuard {
    async fn apply(&self, mut config: DnsGuardRuntimeConfig) {
        // Marked packets need the route: install it first and remove it last.
        if config.redirect_plain
            && let Err(error) = with_netlink(install_local_route).await
        {
            tracing::error!(?error, "cannot take over DNS queries: no local route");
            config.redirect_plain = false;
        }
        if let Err(error) = set_dns_guard(&self.paths, &config) {
            tracing::error!(?error, "failed to update the DNS guard");
            return;
        }
        if !config.redirect_plain
            && let Err(error) = with_netlink(remove_local_route).await
        {
            tracing::warn!(?error, "failed to remove the local DNS route");
        }
    }
}

async fn with_netlink<F>(run: impl FnOnce(Handle) -> F) -> Result<(), rtnetlink::Error>
where
    F: Future<Output = Result<(), rtnetlink::Error>>,
{
    let (connection, handle, _) =
        rtnetlink::new_connection().map_err(|_| rtnetlink::Error::RequestFailed)?;
    let connection = tokio::spawn(connection);
    let result = run(handle).await;
    connection.abort();
    result
}

fn rule(family: AddressFamily) -> RuleMessage {
    let mut rule = RuleMessage::default();
    rule.header = RuleHeader {
        family,
        table: RouteHeader::RT_TABLE_UNSPEC,
        action: RuleAction::ToTable,
        ..Default::default()
    };
    rule.attributes = vec![
        RuleAttribute::Priority(RULE_PRIORITY),
        RuleAttribute::FwMark(LOCAL_DNS_MARK),
        RuleAttribute::FwMask(u32::MAX),
        RuleAttribute::Table(TABLE),
    ];
    rule
}

fn routes() -> [RouteMessage; 2] {
    macro_rules! local_default {
        ($addr:ty) => {
            RouteMessageBuilder::<$addr>::new()
                .table_id(TABLE)
                .output_interface(LOOPBACK_IFINDEX)
                .protocol(RouteProtocol::Static)
                .kind(RouteType::Local)
                .scope(RouteScope::Host)
                .build()
        };
    }
    [local_default!(Ipv4Addr), local_default!(Ipv6Addr)]
}

const FAMILIES: [AddressFamily; 2] = [AddressFamily::Inet, AddressFamily::Inet6];

async fn install_local_route(handle: Handle) -> Result<(), rtnetlink::Error> {
    for route in routes() {
        handle.route().add(route).replace().execute().await?;
    }
    for family in FAMILIES {
        let mut request = handle.rule().add();
        *request.message_mut() = rule(family);
        match request.execute().await {
            Err(error) if !is_netlink_exists(&error) => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

async fn remove_local_route(handle: Handle) -> Result<(), rtnetlink::Error> {
    let mut result = Ok(());
    let mut keep_error = |outcome: Result<(), rtnetlink::Error>| match outcome {
        Err(error) if !is_netlink_missing(&error) => result = Err(error),
        _ => {}
    };
    for family in FAMILIES {
        keep_error(handle.rule().del(rule(family)).execute().await);
    }
    for route in routes() {
        keep_error(handle.route().del(route).execute().await);
    }
    result
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{SocketAddr, UdpSocket};
    use std::time::Duration;

    /// Sends a marked datagram to a public address and returns whether a
    /// wildcard socket on this host got it.
    fn marked_packet_arrives(server: &UdpSocket, dst: SocketAddr) -> bool {
        let client =
            Socket::new(Domain::for_address(dst), Type::DGRAM, Some(Protocol::UDP)).unwrap();
        client.set_mark(LOCAL_DNS_MARK).unwrap();
        client.send_to(b"query", &dst.into()).is_ok() && server.recv(&mut [0; 16]).is_ok()
    }

    /// Runs in its own network namespace, so the host's rules stay untouched.
    #[test]
    fn marked_packets_reach_this_host_only_while_the_route_exists() {
        std::thread::spawn(|| {
            nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let netlink = |install| match install {
                true => runtime.block_on(with_netlink(install_local_route)).unwrap(),
                false => runtime.block_on(with_netlink(remove_local_route)).unwrap(),
            };
            runtime
                .block_on(with_netlink(|handle| async move {
                    let up = rtnetlink::LinkUnspec::new_with_index(LOOPBACK_IFINDEX).up().build();
                    handle.link().set(up).execute().await
                }))
                .unwrap();
            let server = UdpSocket::bind("[::]:0").unwrap();
            server.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let port = server.local_addr().unwrap().port();
            let arrives = || {
                ["8.8.8.8", "2001:4860:4860::8888"].map(|ip| {
                    marked_packet_arrives(&server, SocketAddr::new(ip.parse().unwrap(), port))
                })
            };

            netlink(false);
            assert_eq!(arrives(), [false, false]);
            netlink(true);
            netlink(true);
            assert_eq!(arrives(), [true, true]);
            netlink(false);
            assert_eq!(arrives(), [false, false]);
        })
        .join()
        .unwrap();
    }
}
