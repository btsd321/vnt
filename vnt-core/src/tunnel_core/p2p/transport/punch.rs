use crate::context::config::{PunchRule, allow_punch, punch_model_for};
use crate::context::nat::PunchBackoff;
use crate::context::{ServerInfoCollection, SharedNetworkAddr};
use crate::crypto::PacketCrypto;
use crate::protocol::client_message::{
    NETWORK_CODE_HASH_LEN, NodeIdentityTemplate, PunchInfo, network_code_hash,
};
use crate::protocol::ip_packet_protocol::{HEAD_LENGTH, MsgType, NetPacket};
use crate::protocol::transmission::TransmissionBytes;
use crate::runtime_config::RuntimePolicyStore;
use crate::transport_profile::{TransportPreference, transport_preference};
use crate::tunnel_core::outbound::BasicOutbound;
use crate::tunnel_core::p2p::node_info::NodeInfoMap;
use crate::tunnel_core::p2p::route_table::RouteTable;
use crate::tunnel_core::server::outbound::ServerOutbound;
use anyhow::bail;
use log::error;
use rand::seq::SliceRandom;
use rustp2p_core::punch::{PunchModel, PunchPolicy, PunchPolicySet, Puncher};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_CONCURRENT_PUNCHES: usize = 4;
const PUNCH_POLICIES: [PunchPolicy; 4] = [
    PunchPolicy::IPv4Tcp,
    PunchPolicy::IPv4Udp,
    PunchPolicy::IPv6Tcp,
    PunchPolicy::IPv6Udp,
];

#[derive(Clone)]
struct PunchLimiter {
    semaphore: Arc<Semaphore>,
}

impl Default for PunchLimiter {
    fn default() -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PUNCHES)),
        }
    }
}

impl PunchLimiter {
    fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        self.semaphore.clone().try_acquire_owned().ok()
    }
}

pub struct PunchTaskContext {
    pub network: SharedNetworkAddr,
    pub server_info: ServerInfoCollection,
    pub punch_backoff: PunchBackoff,
    pub punch_info_getter: PunchInfoGetter,
    pub policy: RuntimePolicyStore,
    pub node_info_map: NodeInfoMap,
}

pub type PunchInfoGetter = std::sync::Arc<dyn Fn(Ipv4Addr) -> Option<PunchInfo> + Send + Sync>;

fn is_other_peer(src_ip: Ipv4Addr, dest_ip: Ipv4Addr) -> bool {
    dest_ip != src_ip
}

pub async fn punch_task(
    tunnel_to_server: ServerOutbound,
    route_table: RouteTable,
    ctx: PunchTaskContext,
) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let Some(src_ip) = ctx.network.ip() else {
            continue;
        };
        if !ctx.server_info.is_any_server_connected(None) {
            continue;
        }
        let mut list = ctx.server_info.client_online_ips();
        list.retain(|dest_ip| {
            is_other_peer(src_ip, *dest_ip)
                && allow_punch(&ctx.policy.load().turn, dest_ip)
                && ctx.punch_backoff.should_punch(*dest_ip)
        });
        let preference = {
            let policy = ctx.policy.load();
            transport_preference(policy.transport_profile, policy.prefer_transport)
        };
        let mut list = list
            .into_iter()
            .filter_map(|dest_ip| {
                let mut punch_info = (ctx.punch_info_getter)(dest_ip)?;
                let missing = filter_punch_policies(
                    preference,
                    route_table.missing_punch_policies(&dest_ip, &punch_info.punch_model),
                );
                if !has_any_punch_policy(&missing) {
                    return None;
                }
                punch_info.punch_model = missing;
                Some((dest_ip, punch_info))
            })
            .collect::<Vec<_>>();
        list.shuffle(&mut rand::rng());
        list.truncate(5);
        for (dest_ip, punch_info) in list {
            // should_punch() 只用于候选过滤；最终必须原子占用，
            // 防止并发调度或重复报文同时启动同一目标。
            if !ctx.punch_backoff.try_begin(dest_ip) {
                continue;
            }
            log::info!("punching {dest_ip}");

            let data = punch_info.encode();
            let mut net_packet = NetPacket::new(TransmissionBytes::zeroed_size(
                HEAD_LENGTH + data.len(),
                tunnel_to_server.encrypt_reserve(),
            ))?;
            net_packet.set_msg_type(MsgType::PunchStart1);
            net_packet.set_ttl(2);
            net_packet.set_src_id(src_ip.into());
            net_packet.set_dest_id(dest_ip.into());
            net_packet.set_payload(data.as_ref())?;
            if let Err(e) = tunnel_to_server.send(dest_ip, net_packet).await {
                error!("punch send error {:?}", e);
            }
        }
    }
}
#[derive(Clone)]
pub struct NatPuncher {
    network: SharedNetworkAddr,
    punch_backoff: PunchBackoff,
    puncher: Option<Puncher>,
    packet_crypto: PacketCrypto,
    limiter: PunchLimiter,
    policy: RuntimePolicyStore,
    network_code_hash: [u8; NETWORK_CODE_HASH_LEN],
}

impl NatPuncher {
    pub fn new(
        network: SharedNetworkAddr,
        punch_backoff: PunchBackoff,
        puncher: Option<Puncher>,
        packet_crypto: PacketCrypto,
        policy: RuntimePolicyStore,
        identity: NodeIdentityTemplate,
    ) -> Self {
        Self {
            network,
            punch_backoff,
            puncher,
            packet_crypto,
            limiter: PunchLimiter::default(),
            policy,
            network_code_hash: network_code_hash(&identity.network_code),
        }
    }
    pub fn punch(
        &self,
        dest_ip: Ipv4Addr,
        punch_info: PunchInfo,
    ) -> anyhow::Result<Option<PunchPolicySet>> {
        let Some(puncher) = self.puncher.clone() else {
            return Ok(None);
        };
        if self.policy.load().no_punch {
            return Ok(None);
        }
        let Some((punch_model, effective_policies)) =
            self.effective_punch_model(dest_ip, &punch_info)
        else {
            log::debug!("skip punch to {dest_ip}: no punch policy after intersection/preference filter");
            return Ok(None);
        };
        let Some(permit) = self.limiter.try_acquire() else {
            log::debug!("skip punch to {dest_ip}: concurrent punch limit reached");
            return Ok(None);
        };
        if !self.punch_backoff.try_begin_punch(dest_ip) {
            log::debug!("skip punch to {dest_ip}: punched within the last 5 seconds");
            return Ok(None);
        }
        self.spawn_punch(
            puncher,
            dest_ip,
            punch_info,
            punch_model,
            Some(Duration::from_millis(50)),
            permit,
        )?;
        Ok(Some(effective_policies))
    }
    pub fn punch_uncheck(&self, dest_ip: Ipv4Addr, punch_info: PunchInfo) -> anyhow::Result<()> {
        self.punch_uncheck_delay(dest_ip, punch_info, None)
    }
    fn punch_uncheck_delay(
        &self,
        dest_ip: Ipv4Addr,
        punch_info: PunchInfo,
        time: Option<Duration>,
    ) -> anyhow::Result<()> {
        let Some(puncher) = self.puncher.clone() else {
            return Ok(());
        };
        if self.policy.load().no_punch {
            return Ok(());
        }
        let Some((punch_model, _)) = self.effective_punch_model(dest_ip, &punch_info) else {
            log::debug!("skip punch to {dest_ip}: no punch policy after intersection/preference filter");
            return Ok(());
        };
        let Some(permit) = self.limiter.try_acquire() else {
            log::debug!("skip punch to {dest_ip}: concurrent punch limit reached");
            return Ok(());
        };
        if !self.punch_backoff.try_begin_punch(dest_ip) {
            log::debug!("skip punch to {dest_ip}: punched within the last 5 seconds");
            return Ok(());
        }
        self.spawn_punch(puncher, dest_ip, punch_info, punch_model, time, permit)
    }
    fn effective_punch_model(
        &self,
        dest_ip: Ipv4Addr,
        punch_info: &PunchInfo,
    ) -> Option<(PunchModel, PunchPolicySet)> {
        let policy = self.policy.load();
        let (model, policies) =
            effective_punch_model(&policy.punch_model, dest_ip, punch_info.punch_model.clone())?;
        apply_transport_preference(
            model,
            policies,
            transport_preference(policy.transport_profile, policy.prefer_transport),
        )
    }
    fn spawn_punch(
        &self,
        puncher: Puncher,
        dest_ip: Ipv4Addr,
        punch_info: PunchInfo,
        punch_model: PunchModel,
        time: Option<Duration>,
        permit: OwnedSemaphorePermit,
    ) -> anyhow::Result<()> {
        let Some(src_ip) = self.network.ip() else {
            bail!("not ip");
        };
        let packet_crypto = self.packet_crypto.clone();
        let network_code_hash = self.network_code_hash;
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(time) = time {
                tokio::time::sleep(time).await;
            }
            if let Err(e) = punch_now(
                puncher,
                src_ip,
                dest_ip,
                punch_info,
                punch_model,
                packet_crypto,
                network_code_hash,
            )
            .await
            {
                log::warn!("punch send error {:?}", e);
            }
        });
        Ok(())
    }
}
async fn punch_now(
    puncher: Puncher,
    src_ip: Ipv4Addr,
    dest_ip: Ipv4Addr,
    nat_info: PunchInfo,
    punch_model: PunchModel,
    packet_crypto: PacketCrypto,
    network_code_hash: [u8; NETWORK_CODE_HASH_LEN],
) -> anyhow::Result<()> {
    let packet = build_punch_request(src_ip, dest_ip, &packet_crypto, network_code_hash)?;
    let buf = packet.into_buffer().into_bytes().freeze();
    let punch_info = rustp2p_core::punch::PunchInfo::new(punch_model, nat_info.nat_info);
    puncher
        .punch_now(Some(buf.clone()), buf, punch_info)
        .await?;
    Ok(())
}

fn build_punch_request(
    src_ip: Ipv4Addr,
    dest_ip: Ipv4Addr,
    packet_crypto: &PacketCrypto,
    network_code_hash: [u8; NETWORK_CODE_HASH_LEN],
) -> anyhow::Result<NetPacket<TransmissionBytes>> {
    let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
        HEAD_LENGTH + network_code_hash.len(),
        packet_crypto.encrypt_reserve(),
    ))?;
    packet.set_msg_type(MsgType::PunchReq);
    packet.set_ttl(1);
    packet.set_src_id(src_ip.into());
    packet.set_dest_id(dest_ip.into());
    packet.set_payload(&network_code_hash)?;
    packet_crypto.encrypt_in_place(&mut packet)?;
    Ok(packet)
}

/// Starts NAT negotiation with identities learned from Gossip. The control
/// packet follows the normal multi-hop route, so a server is not required.
pub async fn gossip_punch_task(
    outbound: BasicOutbound,
    route_table: RouteTable,
    ctx: PunchTaskContext,
) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let Some(src_ip) = ctx.network.ip() else {
            continue;
        };
        let Some(net) = ctx.network.get() else {
            continue;
        };
        let mut candidates = ctx.node_info_map.list();
        candidates.shuffle(&mut rand::rng());
        candidates.truncate(5);
        let preference = {
            let policy = ctx.policy.load();
            transport_preference(policy.transport_profile, policy.prefer_transport)
        };
        for node in candidates {
            let dest_ip = node.ip;
            if !is_other_peer(src_ip, dest_ip)
                || !allow_punch(&ctx.policy.load().turn, &dest_ip)
                || !ctx.punch_backoff.should_punch(dest_ip)
            {
                continue;
            }
            let Some(mut self_info) = (ctx.punch_info_getter)(dest_ip) else {
                continue;
            };
            let missing = filter_punch_policies(
                preference,
                route_table.missing_punch_policies(&dest_ip, &self_info.punch_model),
            );
            if !has_any_punch_policy(&missing) {
                continue;
            }
            if !ctx.punch_backoff.try_begin(dest_ip) {
                continue;
            }
            self_info.punch_model = missing;
            let payload = self_info.encode();
            let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
                HEAD_LENGTH + payload.len(),
                outbound.encrypt_reserve(),
            ))?;
            packet.set_msg_type(MsgType::PunchStart1);
            packet.set_ttl(15);
            packet.set_src_id(src_ip.into());
            packet.set_dest_id(dest_ip.into());
            packet.set_payload(&payload)?;
            if let Err(error) = outbound.send_encrypted_packet(net, dest_ip, packet).await {
                log::debug!("gossip punch negotiation failed for {dest_ip}: {error}");
            }
        }
    }
}

fn effective_punch_model(
    rules: &[PunchRule],
    dest_ip: Ipv4Addr,
    peer_model: PunchPolicySet,
) -> Option<(PunchModel, PunchPolicySet)> {
    let local_model = punch_model_for(rules, &dest_ip);
    let effective_policies = intersect_punch_policies(&local_model, &peer_model);
    has_any_punch_policy(&effective_policies)
        .then(|| (local_model & peer_model, effective_policies))
}

/// 按传输偏好裁剪打洞方式：UDP 只留 UDP、TCP 只留 TCP，避免双层重传或强制所需协议。
fn filter_punch_policies(
    preference: TransportPreference,
    policies: PunchPolicySet,
) -> PunchPolicySet {
    match preference {
        TransportPreference::Auto => policies,
        TransportPreference::Udp => udp_only_policies(&policies),
        TransportPreference::Tcp => tcp_only_policies(&policies),
    }
}

/// 返回裁剪后的打洞模型与策略。`PunchModel` 是策略集合的合取，
/// 不能从 `empty()` 逐个 `and` 构造，否则会得到“不允许任何策略”的模型；
/// 这里用 `&` 生成只允许目标协议的交集模型。
/// 与路由选择不同：不会为非偏好协议新建直连；交集为空时返回 `None`，
/// 目标继续使用既有路由或中继。
fn apply_transport_preference(
    model: PunchModel,
    policies: PunchPolicySet,
    preference: TransportPreference,
) -> Option<(PunchModel, PunchPolicySet)> {
    if preference == TransportPreference::Auto {
        return Some((model, policies));
    }
    let filtered = filter_punch_policies(preference, policies);
    if !has_any_punch_policy(&filtered) {
        log::debug!("prefer_transport 过滤后没有可用打洞策略");
        return None;
    }
    Some((filtered.clone() & PunchPolicySet::all(), filtered))
}

fn intersect_punch_policies(left: &PunchPolicySet, right: &PunchPolicySet) -> PunchPolicySet {
    let mut intersection = PunchPolicySet::empty();
    for policy in PUNCH_POLICIES {
        if left.is_match(policy) && right.is_match(policy) {
            intersection.or(policy);
        }
    }
    intersection
}

fn has_any_punch_policy(policies: &PunchPolicySet) -> bool {
    PUNCH_POLICIES
        .into_iter()
        .any(|policy| policies.is_match(policy))
}

/// 只保留 UDP 打洞方式；`throughput` 用它避免 TCP-in-TCP。
fn udp_only_policies(policies: &PunchPolicySet) -> PunchPolicySet {
    let mut udp_only = PunchPolicySet::empty();
    for policy in [PunchPolicy::IPv4Udp, PunchPolicy::IPv6Udp] {
        if policies.is_match(policy) {
            udp_only.or(policy);
        }
    }
    udp_only
}

fn tcp_only_policies(policies: &PunchPolicySet) -> PunchPolicySet {
    let mut tcp_only = PunchPolicySet::empty();
    for policy in [PunchPolicy::IPv4Tcp, PunchPolicy::IPv6Tcp] {
        if policies.is_match(policy) {
            tcp_only.or(policy);
        }
    }
    tcp_only
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_only_policies_drop_tcp_holes() {
        let mixed = PunchPolicy::IPv4Tcp | PunchPolicy::IPv4Udp | PunchPolicy::IPv6Udp;
        let filtered = udp_only_policies(&mixed);
        assert!(!filtered.is_match(PunchPolicy::IPv4Tcp));
        assert!(filtered.is_match(PunchPolicy::IPv4Udp));
        assert!(filtered.is_match(PunchPolicy::IPv6Udp));

        let tcp_only = PunchPolicy::IPv4Tcp | PunchPolicy::IPv6Tcp;
        assert!(!has_any_punch_policy(&udp_only_policies(&tcp_only)));
    }

    #[test]
    fn transport_preference_rebuilds_punch_model() {
        let mixed = PunchPolicy::IPv4Tcp | PunchPolicy::IPv4Udp;
        let model = mixed.clone() & PunchPolicySet::all();
        let (model, policies) =
            apply_transport_preference(model, mixed, TransportPreference::Udp).unwrap();
        assert!(policies.is_match(PunchPolicy::IPv4Udp));
        assert!(!policies.is_match(PunchPolicy::IPv4Tcp));
        assert!(model.is_match(PunchPolicy::IPv4Udp));
        assert!(!model.is_match(PunchPolicy::IPv4Tcp));

        let mixed = PunchPolicy::IPv4Tcp | PunchPolicy::IPv4Udp;
        let model = mixed.clone() & PunchPolicySet::all();
        let (model, policies) =
            apply_transport_preference(model, mixed, TransportPreference::Tcp).unwrap();
        assert!(policies.is_match(PunchPolicy::IPv4Tcp));
        assert!(!policies.is_match(PunchPolicy::IPv4Udp));
        assert!(model.is_match(PunchPolicy::IPv4Tcp));
        assert!(!model.is_match(PunchPolicy::IPv4Udp));

        let tcp_only = PunchPolicy::IPv4Tcp | PunchPolicy::IPv6Tcp;
        let model = tcp_only.clone() & PunchPolicySet::all();
        assert!(apply_transport_preference(model, tcp_only, TransportPreference::Udp).is_none());

        let udp_only = PunchPolicy::IPv4Udp | PunchPolicy::IPv6Udp;
        let model = udp_only.clone() & PunchPolicySet::all();
        assert!(apply_transport_preference(model, udp_only, TransportPreference::Tcp).is_none());

        let mixed = PunchPolicy::IPv4Tcp | PunchPolicy::IPv4Udp;
        let model = mixed.clone() & PunchPolicySet::all();
        let (model, _) = apply_transport_preference(model, mixed, TransportPreference::Auto).unwrap();
        assert!(model.is_match(PunchPolicy::IPv4Tcp));
    }

    #[test]
    fn both_ip_directions_are_candidates_but_self_is_not() {
        let src = Ipv4Addr::new(10, 26, 0, 2);

        assert!(is_other_peer(src, Ipv4Addr::new(10, 26, 0, 1)));
        assert!(is_other_peer(src, Ipv4Addr::new(10, 26, 0, 3)));
        assert!(!is_other_peer(src, src));
    }

    #[test]
    fn current_punch_request_contains_only_the_16_byte_network_hash() {
        let crypto = PacketCrypto::new_from_str(None).unwrap();
        let expected = network_code_hash("mesh-a");
        let packet = build_punch_request(
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(10, 26, 0, 3),
            &crypto,
            expected,
        )
        .unwrap();
        assert_eq!(packet.msg_type().unwrap(), MsgType::PunchReq);
        assert_eq!(packet.payload(), expected);
        assert_eq!(packet.payload().len(), 16);
    }

    #[test]
    fn punch_limiter_is_shared_and_releases_capacity() {
        let limiter = PunchLimiter::default();
        let clone = limiter.clone();
        let mut permits = Vec::new();

        for _ in 0..MAX_CONCURRENT_PUNCHES {
            permits.push(limiter.try_acquire().expect("前四个任务应获得许可"));
        }
        assert!(
            clone.try_acquire().is_none(),
            "克隆必须共享同一个全局并发上限"
        );

        permits.pop();

        assert!(
            clone.try_acquire().is_some(),
            "任务结束释放许可后应能立即开始下一轮"
        );
    }

    #[test]
    fn punch_model_uses_local_and_peer_intersection() {
        let rules = vec!["10.26.0.2,IPv4Tcp,IPv6Udp".parse::<PunchRule>().unwrap()];
        let mut peer = PunchPolicySet::empty();
        peer.or(PunchPolicy::IPv4Tcp);
        peer.or(PunchPolicy::IPv4Udp);

        let (effective, effective_policies) =
            effective_punch_model(&rules, Ipv4Addr::new(10, 26, 0, 2), peer)
                .expect("IPv4Tcp is allowed by both peers");
        assert!(effective.is_match(PunchPolicy::IPv4Tcp));
        assert!(!effective.is_match(PunchPolicy::IPv4Udp));
        assert!(!effective.is_match(PunchPolicy::IPv6Udp));
        assert!(effective_policies.is_match(PunchPolicy::IPv4Tcp));
        assert!(!effective_policies.is_match(PunchPolicy::IPv4Udp));
        assert!(!effective_policies.is_match(PunchPolicy::IPv6Udp));

        let mut incompatible = PunchPolicySet::empty();
        incompatible.or(PunchPolicy::IPv6Tcp);
        assert!(effective_punch_model(&rules, Ipv4Addr::new(10, 26, 0, 2), incompatible).is_none());
    }
}
