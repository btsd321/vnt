use std::fmt::{Display, Formatter};
use std::str::FromStr;

use anyhow::bail;

/// 客户端传输策略偏好。服务端的可用性约束通过 [`EffectiveTransport`] 解析，
/// 这里只表达用户意图，不直接决定运行期路径。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TransportProfile {
    #[default]
    Auto,
    Throughput,
    Stability,
    RelayOnly,
}

impl TransportProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Throughput => "throughput",
            Self::Stability => "stability",
            Self::RelayOnly => "relay_only",
        }
    }

    /// 空字符串表示未配置，回落到默认的 `auto`。
    pub fn parse_or_default(value: &str) -> anyhow::Result<Self> {
        if value.trim().is_empty() {
            Ok(Self::default())
        } else {
            value.parse()
        }
    }
}

impl FromStr for TransportProfile {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "auto" => Ok(Self::Auto),
            "throughput" => Ok(Self::Throughput),
            "stability" => Ok(Self::Stability),
            "relay_only" => Ok(Self::RelayOnly),
            other => bail!(
                "transport_profile 只能是 auto、throughput、stability 或 relay_only，收到 {other:?}"
            ),
        }
    }
}

impl Display for TransportProfile {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// 传输层覆盖项，`auto` 表示跟随 [`TransportProfile`]。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "lowercase")]
pub enum PreferTransport {
    #[default]
    Auto,
    Quic,
    Tcp,
}

impl PreferTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Quic => "quic",
            Self::Tcp => "tcp",
        }
    }

    /// 空字符串表示未配置，回落到默认的 `auto`。
    pub fn parse_or_default(value: &str) -> anyhow::Result<Self> {
        if value.trim().is_empty() {
            Ok(Self::default())
        } else {
            value.parse()
        }
    }
}

impl FromStr for PreferTransport {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "auto" => Ok(Self::Auto),
            "quic" => Ok(Self::Quic),
            "tcp" => Ok(Self::Tcp),
            other => bail!("prefer_transport 只能是 auto、quic 或 tcp，收到 {other:?}"),
        }
    }
}

impl Display for PreferTransport {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// 结合 `transport_profile` 与 `prefer_transport` 后真正用于选路的传输偏好。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportPreference {
    Auto,
    Udp,
    Tcp,
}

pub(crate) fn transport_preference(
    profile: TransportProfile,
    prefer: PreferTransport,
) -> TransportPreference {
    match prefer {
        PreferTransport::Quic => TransportPreference::Udp,
        PreferTransport::Tcp => TransportPreference::Tcp,
        PreferTransport::Auto => match profile {
            TransportProfile::Throughput => TransportPreference::Udp,
            _ => TransportPreference::Auto,
        },
    }
}

/// 服务端是否允许使用其中继转发。`Unknown` 来自旧服务端或尚未注册完成，
/// 按可用处理以保持向后兼容。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelayAvailability {
    #[default]
    Unknown,
    Allowed,
    Denied,
}

impl RelayAvailability {
    pub fn is_denied(self) -> bool {
        matches!(self, Self::Denied)
    }
}

/// 结合用户偏好与服务端约束后的生效策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveTransport {
    pub profile: TransportProfile,
    pub prefer: PreferTransport,
    /// 服务端中继是否可用；`Unknown` 视为可用。
    pub relay_available: bool,
    /// `relay_only` 且中继不可用：严格模式，禁止回退到直连或对等中继。
    pub blocked: bool,
    /// `stability` 且中继不可用：允许回退，但需要向用户展示已降级。
    pub degraded: bool,
}

impl EffectiveTransport {
    pub fn resolve(
        profile: TransportProfile,
        prefer: PreferTransport,
        availability: RelayAvailability,
    ) -> Self {
        let relay_available = !availability.is_denied();
        Self {
            profile,
            prefer,
            relay_available,
            blocked: profile == TransportProfile::RelayOnly && !relay_available,
            degraded: profile == TransportProfile::Stability && !relay_available,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_values_round_trip() {
        for (value, profile) in [
            ("auto", TransportProfile::Auto),
            ("throughput", TransportProfile::Throughput),
            ("stability", TransportProfile::Stability),
            ("relay_only", TransportProfile::RelayOnly),
        ] {
            assert_eq!(value.parse::<TransportProfile>().unwrap(), profile);
            assert_eq!(profile.to_string(), value);
        }
        for (value, prefer) in [
            ("auto", PreferTransport::Auto),
            ("quic", PreferTransport::Quic),
            ("tcp", PreferTransport::Tcp),
        ] {
            assert_eq!(value.parse::<PreferTransport>().unwrap(), prefer);
            assert_eq!(prefer.to_string(), value);
        }
    }

    #[test]
    fn empty_value_falls_back_to_default_and_unknown_value_is_rejected() {
        assert_eq!(
            TransportProfile::parse_or_default("  ").unwrap(),
            TransportProfile::Auto
        );
        assert_eq!(
            PreferTransport::parse_or_default("").unwrap(),
            PreferTransport::Auto
        );
        assert!("fast".parse::<TransportProfile>().is_err());
        assert!("udp".parse::<PreferTransport>().is_err());
    }

    #[test]
    fn relay_denied_blocks_strict_profile_and_degrades_preferring_profile() {
        let blocked = EffectiveTransport::resolve(
            TransportProfile::RelayOnly,
            PreferTransport::Auto,
            RelayAvailability::Denied,
        );
        assert!(blocked.blocked);
        assert!(!blocked.degraded);
        assert!(!blocked.relay_available);

        let degraded = EffectiveTransport::resolve(
            TransportProfile::Stability,
            PreferTransport::Quic,
            RelayAvailability::Denied,
        );
        assert!(!degraded.blocked);
        assert!(degraded.degraded);
        assert!(!degraded.relay_available);

        for profile in [
            TransportProfile::Auto,
            TransportProfile::Throughput,
            TransportProfile::Stability,
        ] {
            let effective =
                EffectiveTransport::resolve(profile, PreferTransport::Auto, RelayAvailability::Denied);
            assert!(!effective.blocked, "{profile}");
            assert_eq!(
                effective.degraded,
                profile == TransportProfile::Stability,
                "{profile}"
            );
        }
    }

    #[test]
    fn prefer_transport_overrides_profile_default() {
        use TransportPreference as P;
        for (profile, prefer, expected) in [
            (TransportProfile::Auto, PreferTransport::Auto, P::Auto),
            (TransportProfile::Throughput, PreferTransport::Auto, P::Udp),
            (TransportProfile::Stability, PreferTransport::Auto, P::Auto),
            (TransportProfile::RelayOnly, PreferTransport::Auto, P::Auto),
            (TransportProfile::Auto, PreferTransport::Quic, P::Udp),
            (TransportProfile::Stability, PreferTransport::Quic, P::Udp),
            (TransportProfile::Throughput, PreferTransport::Tcp, P::Tcp),
            (TransportProfile::RelayOnly, PreferTransport::Tcp, P::Tcp),
        ] {
            assert_eq!(
                transport_preference(profile, prefer),
                expected,
                "{profile:?} {prefer:?}"
            );
        }
    }

    #[test]
    fn unknown_availability_is_treated_as_allowed() {
        for availability in [RelayAvailability::Unknown, RelayAvailability::Allowed] {
            let effective = EffectiveTransport::resolve(
                TransportProfile::RelayOnly,
                PreferTransport::Tcp,
                availability,
            );
            assert!(effective.relay_available);
            assert!(!effective.blocked);
            assert!(!effective.degraded);
        }
    }
}
