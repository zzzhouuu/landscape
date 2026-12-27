use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(from = "DnsFileConfig")]
pub struct DnsConfig {
    pub cache: DnsCacheConfig,
    pub doh: DohConfig,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DnsCacheConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub capacity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub ttl: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub negative_ttl: Option<u32>,
    /// Serve expired answers immediately while refreshing them in the background.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub optimistic: Option<bool>,
    /// Seconds past expiry during which an answer may still be served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub optimistic_max_stale: Option<u32>,
    /// TTL in seconds on answers served past expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub optimistic_answer_ttl: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DohConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub http_endpoint: Option<String>,
}

/// Old flat keys can coexist with nested tables until both blocks have been edited.
#[derive(Default, Deserialize)]
#[serde(default)]
struct DnsFileConfig {
    cache: DnsCacheConfig,
    doh: DohConfig,
    cache_capacity: Option<u32>,
    cache_ttl: Option<u32>,
    negative_cache_ttl: Option<u32>,
    doh_listen_port: Option<u16>,
    doh_http_endpoint: Option<String>,
}

impl From<DnsFileConfig> for DnsConfig {
    fn from(file: DnsFileConfig) -> Self {
        Self {
            cache: DnsCacheConfig {
                capacity: file.cache.capacity.or(file.cache_capacity),
                ttl: file.cache.ttl.or(file.cache_ttl),
                negative_ttl: file.cache.negative_ttl.or(file.negative_cache_ttl),
                optimistic: file.cache.optimistic,
                optimistic_max_stale: file.cache.optimistic_max_stale,
                optimistic_answer_ttl: file.cache.optimistic_answer_ttl,
            },
            doh: DohConfig {
                listen_port: file.doh.listen_port.or(file.doh_listen_port),
                http_endpoint: file.doh.http_endpoint.or(file.doh_http_endpoint),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_fields_override_flat_keys_and_export_in_the_new_format() {
        let config: DnsConfig = toml::from_str(
            r#"
            cache_capacity = 100
            cache_ttl = 300
            doh_http_endpoint = '/old'
            tcp_enabled = false
            [cache]
            ttl = 600
            optimistic = true
            optimistic_max_stale = 3600
            optimistic_answer_ttl = 5
            [doh]
            listen_port = 8443
            "#,
        )
        .unwrap();
        assert_eq!(config.cache.capacity, Some(100));
        assert_eq!(config.cache.ttl, Some(600));
        assert_eq!(config.cache.optimistic, Some(true));
        assert_eq!(config.cache.optimistic_max_stale, Some(3600));
        assert_eq!(config.cache.optimistic_answer_ttl, Some(5));
        assert_eq!(config.doh.http_endpoint.as_deref(), Some("/old"));
        assert_eq!(config.doh.listen_port, Some(8443));
        let saved = toml::to_string(&config).unwrap();
        assert!(!saved.contains("tcp_enabled") && !saved.contains("cache_ttl"));
        assert_eq!(toml::from_str::<DnsConfig>(&saved).unwrap(), config);
    }
}
