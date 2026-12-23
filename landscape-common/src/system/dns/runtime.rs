use serde::{Deserialize, Serialize};

use crate::net::MacAddr;

use super::config::{LandscapeDnsCacheConfig, LandscapeDnsGuardConfig, LandscapeDohConfig};
use crate::domain::dns::error::DnsConfigError;
use crate::system::config::{RuntimeConfigSource, runtime::repair_on_error};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CacheRuntimeConfig {
    pub cache_capacity: u32,
    pub cache_ttl: u32,
    pub negative_cache_ttl: u32,
    pub optimistic: bool,
    pub optimistic_max_stale: u32,
    pub optimistic_answer_ttl: u32,
    pub persist: bool,
}

impl Default for CacheRuntimeConfig {
    fn default() -> Self {
        Self {
            cache_capacity: crate::DEFAULT_DNS_CACHE_CAPACITY,
            cache_ttl: crate::DEFAULT_DNS_CACHE_TTL,
            negative_cache_ttl: crate::DEFAULT_DNS_NEGATIVE_CACHE_TTL,
            optimistic: false,
            optimistic_max_stale: crate::DEFAULT_DNS_OPTIMISTIC_MAX_STALE,
            optimistic_answer_ttl: crate::DEFAULT_DNS_OPTIMISTIC_ANSWER_TTL,
            persist: false,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DohRuntimeConfig {
    pub listen_port: u16,
    pub http_endpoint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsGuardRuntimeConfig {
    pub redirect_plain: bool,
    pub block_encrypted: bool,
    pub exempt_devices: Vec<MacAddr>,
}

impl RuntimeConfigSource for LandscapeDnsGuardConfig {
    type Runtime = DnsGuardRuntimeConfig;
    type Error = DnsConfigError;

    fn validate(&self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn build_runtime(&self) -> DnsGuardRuntimeConfig {
        DnsGuardRuntimeConfig {
            redirect_plain: self.redirect_plain.unwrap_or(false),
            block_encrypted: self.block_encrypted.unwrap_or(false),
            exempt_devices: self.exempt_devices.clone(),
        }
    }
}

impl RuntimeConfigSource for LandscapeDnsCacheConfig {
    type Runtime = CacheRuntimeConfig;
    type Error = DnsConfigError;

    fn validate(&self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn build_runtime(&self) -> CacheRuntimeConfig {
        CacheRuntimeConfig {
            cache_capacity: self.capacity.unwrap_or(crate::DEFAULT_DNS_CACHE_CAPACITY),
            cache_ttl: self.ttl.unwrap_or(crate::DEFAULT_DNS_CACHE_TTL),
            negative_cache_ttl: self.negative_ttl.unwrap_or(crate::DEFAULT_DNS_NEGATIVE_CACHE_TTL),
            optimistic: self.optimistic.unwrap_or(false),
            optimistic_max_stale: self
                .optimistic_max_stale
                .unwrap_or(crate::DEFAULT_DNS_OPTIMISTIC_MAX_STALE),
            optimistic_answer_ttl: self
                .optimistic_answer_ttl
                .unwrap_or(crate::DEFAULT_DNS_OPTIMISTIC_ANSWER_TTL),
            persist: self.persist.unwrap_or(false),
        }
    }
}

// DNS/UDP and DNS/TCP own port 53; DoH must use a different port.
fn checked_doh_port(port: u16) -> Result<u16, DnsConfigError> {
    if port == crate::DNS_LISTEN_PORT {
        Err(DnsConfigError::DohPortConflict { port })
    } else {
        Ok(port)
    }
}

impl RuntimeConfigSource for LandscapeDohConfig {
    type Runtime = DohRuntimeConfig;
    type Error = DnsConfigError;

    fn validate(&self) -> Result<(), Self::Error> {
        if let Some(port) = self.listen_port {
            checked_doh_port(port)?;
        }
        Ok(())
    }

    fn build_runtime(&self) -> DohRuntimeConfig {
        DohRuntimeConfig {
            listen_port: repair_on_error(
                "dns.doh",
                "listen_port",
                checked_doh_port(self.listen_port.unwrap_or(crate::DEFAULT_DNS_DOH_LISTEN_PORT)),
                crate::DEFAULT_DNS_DOH_LISTEN_PORT,
                "using default port",
            ),
            http_endpoint: self.http_endpoint.clone().unwrap_or_else(|| "/dns-query".into()),
        }
    }
}
