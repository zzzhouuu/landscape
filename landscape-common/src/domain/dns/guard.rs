use crate::system::config::DnsGuardRuntimeConfig;

/// Datapath side of the DNS guard: takes over port 53 queries to public
/// servers and drops encrypted DNS from LAN devices.
#[async_trait::async_trait]
pub trait DnsGuardDataplane: Send + Sync {
    /// Replace the active settings. The default settings turn the guard off.
    async fn apply(&self, config: DnsGuardRuntimeConfig);
}
