use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use dashmap::DashSet;
use hickory_proto::{
    op::ResponseCode,
    rr::{RData, RecordType, rdata::svcb::SvcParamValue},
};
use moka::{Expiry, future::Cache};
use uuid::Uuid;

use landscape_common::{
    domain::dns::rule::FilterResult,
    domain::flow::{DnsResultSink, DnsRuntimeMarkInfo, FlowMarkInfo},
    system::config::CacheRuntimeConfig,
};

use crate::domain::ParsedDomain;

use super::{answer::DnsAnswer, rule::DNSResolveRuntime};

/// Upper bound on background refreshes per cache. Beyond it a stale answer is
/// still served and a later query retries the refresh.
const MAX_CONCURRENT_REFRESHES: usize = 256;

/// How long a failed lookup is remembered (RFC 9520), so that client retries
/// do not each wait for an upstream that just failed.
const FAILURE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub(crate) struct CacheDNSItem {
    pub answer: DnsAnswer,
    pub insert_time: Instant,

    pub min_ttl: u32,
    pub mark: DnsRuntimeMarkInfo,
    pub filter: FilterResult,
    pub matched_rule_id: Option<uuid::Uuid>,
    pub matched_rule_order: Option<u32>,
}

impl CacheDNSItem {
    fn remaining_ttl(&self) -> u32 {
        self.min_ttl
            .saturating_sub(u32::try_from(self.insert_time.elapsed().as_secs()).unwrap_or(u32::MAX))
    }

    pub(crate) fn get_update_rules(&self) -> HashSet<FlowMarkInfo> {
        self.get_update_rules_with_mark(&self.mark)
    }

    fn get_update_rules_with_mark(&self, info: &DnsRuntimeMarkInfo) -> HashSet<FlowMarkInfo> {
        let mut result = HashSet::new();
        if !info.mark.should_insert_dns_mark() {
            return result;
        }
        for rdata in self.answer.records.iter() {
            match &rdata.data {
                RData::A(a) => {
                    result.insert(FlowMarkInfo {
                        mark: info.mark.into(),
                        ip: std::net::IpAddr::V4(a.0),
                        priority: info.priority,
                        qos: info.qos,
                    });
                }
                RData::AAAA(a) => {
                    result.insert(FlowMarkInfo {
                        mark: info.mark.into(),
                        ip: std::net::IpAddr::V6(a.0),
                        priority: info.priority,
                        qos: info.qos,
                    });
                }
                // the ipv4hint / ipv6hint in HTTPS records may be used by the
                // client to connect directly, so write them into the eBPF map
                // as well to keep those connections under route mark control.
                RData::HTTPS(https) => {
                    for (_key, value) in https.0.svc_params.iter() {
                        match value {
                            SvcParamValue::Ipv4Hint(hint) => {
                                for a in hint.0.iter() {
                                    result.insert(FlowMarkInfo {
                                        mark: info.mark.into(),
                                        ip: std::net::IpAddr::V4(a.0),
                                        priority: info.priority,
                                        qos: info.qos,
                                    });
                                }
                            }
                            SvcParamValue::Ipv6Hint(hint) => {
                                for aaaa in hint.0.iter() {
                                    result.insert(FlowMarkInfo {
                                        mark: info.mark.into(),
                                        ip: std::net::IpAddr::V6(aaaa.0),
                                        priority: info.priority,
                                        qos: info.qos,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        result
    }
}

type CacheKey = (Arc<str>, RecordType);
pub(crate) type DNSCache = Cache<CacheKey, Arc<CacheDNSItem>>;

/// A cache rebuild reinserts the entry with its original timestamp.
#[derive(Clone, Copy, Debug, PartialEq)]
struct CacheExpiry {
    max_age: Duration,
    /// How long past expiry an answer may be served; `None` unless optimistic.
    max_stale: Option<Duration>,
}

impl From<&CacheRuntimeConfig> for CacheExpiry {
    fn from(config: &CacheRuntimeConfig) -> Self {
        Self {
            max_age: Duration::from_secs(config.cache_ttl.into()),
            max_stale: config
                .optimistic
                .then(|| Duration::from_secs(config.optimistic_max_stale.into())),
        }
    }
}

impl CacheExpiry {
    /// Age at which the entry expires.
    fn fresh_for(&self, item: &CacheDNSItem) -> Duration {
        self.max_age.min(Duration::from_secs(item.min_ttl.into()))
    }

    /// Age at which the entry can no longer be served, even as stale.
    /// NXDOMAIN is never served stale: it would hide a name that now exists.
    fn servable_for(&self, item: &CacheDNSItem) -> Duration {
        let fresh = self.fresh_for(item);
        match self.max_stale {
            Some(max_stale) if item.answer.response_code == ResponseCode::NoError => {
                fresh + max_stale
            }
            _ => fresh,
        }
    }
}

impl Expiry<CacheKey, Arc<CacheDNSItem>> for CacheExpiry {
    fn expire_after_create(
        &self,
        _: &CacheKey,
        item: &Arc<CacheDNSItem>,
        now: Instant,
    ) -> Option<Duration> {
        let age = now.saturating_duration_since(item.insert_time);
        Some(self.servable_for(item).saturating_sub(age))
    }

    fn expire_after_update(
        &self,
        key: &CacheKey,
        item: &Arc<CacheDNSItem>,
        now: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        self.expire_after_create(key, item, now)
    }
}

/// Data required to write (or update) one cache entry.
pub(crate) struct CacheEntry {
    pub(crate) domain_key: Arc<str>,
    pub(crate) query_type: RecordType,
    pub(crate) answer: DnsAnswer,
    pub(crate) mark: DnsRuntimeMarkInfo,
    pub(crate) filter: FilterResult,
    pub(crate) matched_rule_id: Option<Uuid>,
    pub(crate) matched_rule_order: Option<u32>,
}

impl CacheEntry {
    pub(crate) fn into_item(self, insert_time: Instant, min_ttl: u32) -> CacheDNSItem {
        CacheDNSItem {
            answer: self.answer,
            mark: self.mark,
            insert_time,
            min_ttl,
            filter: self.filter,
            matched_rule_id: self.matched_rule_id,
            matched_rule_order: self.matched_rule_order,
        }
    }
}

/// A cached answer with TTLs already adjusted for the client.
pub(crate) struct CacheHit {
    pub(crate) answer: DnsAnswer,
    pub(crate) filter: FilterResult,
    /// The entry has expired and should be refreshed.
    pub(crate) stale: bool,
}

/// Marks one entry as being refreshed until dropped.
pub(crate) struct RefreshGuard {
    refreshing: Arc<DashSet<CacheKey>>,
    key: CacheKey,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.refreshing.remove(&self.key);
    }
}

/// Cached entries that want a datapath mark, by address. The datapath keeps one
/// mark per address, so domains sharing one (e.g. on a CDN) compete for it.
#[derive(Default)]
struct MarkClaims(HashMap<IpAddr, Vec<Arc<CacheDNSItem>>>);

impl MarkClaims {
    fn add(&mut self, item: &Arc<CacheDNSItem>) {
        for info in item.get_update_rules() {
            self.0.entry(info.ip).or_default().push(item.clone());
        }
    }

    fn remove(&mut self, item: &Arc<CacheDNSItem>) {
        for info in item.get_update_rules() {
            if let Some(items) = self.0.get_mut(&info.ip) {
                items.retain(|other| !Arc::ptr_eq(other, item));
                if items.is_empty() {
                    self.0.remove(&info.ip);
                }
            }
        }
    }
}

/// Cache operations shared by the resolution chain, admin APIs and runtime
/// swaps: lookup with TTL decrement, insert with datapath side effects and
/// invalidation.
pub(crate) struct CacheHandle {
    cache: DNSCache,
    expiry: CacheExpiry,
    refreshing: Arc<DashSet<CacheKey>>,
    failures: Cache<CacheKey, ResponseCode>,
    /// Kept in step with `cache` by its eviction listener.
    claims: Arc<Mutex<MarkClaims>>,
    runtime_config: Arc<ArcSwap<CacheRuntimeConfig>>,
    flow_id: u32,
    sink: Arc<dyn DnsResultSink>,
    // Retiring this snapshot waits for any synchronous datapath updates in progress.
    active: RwLock<bool>,
}

impl std::fmt::Debug for CacheHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheHandle")
            .field("cache", &self.cache)
            .field("runtime_config", &self.runtime_config)
            .field("flow_id", &self.flow_id)
            .finish_non_exhaustive()
    }
}

impl CacheHandle {
    pub fn new(
        runtime_config: Arc<ArcSwap<CacheRuntimeConfig>>,
        flow_id: u32,
        sink: Arc<dyn DnsResultSink>,
    ) -> Self {
        let config = runtime_config.load_full();
        let expiry = CacheExpiry::from(&*config);
        let claims = Arc::<Mutex<MarkClaims>>::default();
        let evicted_claims = claims.clone();
        Self {
            cache: Cache::builder()
                .max_capacity(config.cache_capacity.into())
                .expire_after(expiry)
                .eviction_listener(move |_, item, _| {
                    evicted_claims.lock().unwrap_or_else(|err| err.into_inner()).remove(&item);
                })
                .build(),
            expiry,
            refreshing: Arc::default(),
            failures: Cache::builder()
                .max_capacity(config.cache_capacity.into())
                .time_to_live(FAILURE_TTL)
                .build(),
            claims,
            runtime_config,
            flow_id,
            sink,
            active: RwLock::new(true),
        }
    }

    /// Whether a config change affects settings fixed when a cache is built.
    pub fn needs_rebuild(old: &CacheRuntimeConfig, new: &CacheRuntimeConfig) -> bool {
        old.cache_capacity != new.cache_capacity || CacheExpiry::from(old) != CacheExpiry::from(new)
    }

    /// Whether this cache may still answer with the entry, fresh or stale.
    pub fn is_servable(&self, item: &CacheDNSItem) -> bool {
        item.insert_time.elapsed() < self.expiry.servable_for(item)
    }

    /// Claims the refresh of one entry. Returns `None` while another refresh
    /// of it is running, just after one failed, or when too many are in flight.
    pub fn begin_refresh(
        &self,
        domain: &ParsedDomain,
        query_type: RecordType,
    ) -> Option<RefreshGuard> {
        let key = (domain.raw_arc().clone(), query_type);
        if self.failures.contains_key(&key)
            || self.refreshing.len() >= MAX_CONCURRENT_REFRESHES
            || !self.refreshing.insert(key.clone())
        {
            return None;
        }
        Some(RefreshGuard { refreshing: self.refreshing.clone(), key })
    }

    /// Iterates over `(key, item)` pairs as owned `Arc`s, matching the
    /// underlying moka cache's iterator.
    pub fn iter(&self) -> moka::future::Iter<'_, (Arc<str>, RecordType), Arc<CacheDNSItem>> {
        self.cache.iter()
    }

    #[cfg(test)]
    pub async fn get(&self, key: &(Arc<str>, RecordType)) -> Option<Arc<CacheDNSItem>> {
        self.cache.get(key).await
    }

    /// Direct insert for cache migration paths (no TTL computation, no eBPF
    /// side effects): the item keeps its original bookkeeping.
    pub async fn insert_raw(&self, key: (Arc<str>, RecordType), item: Arc<CacheDNSItem>) {
        // Claim first: the cache may evict the item as soon as it is inserted.
        self.lock_claims().add(&item);
        self.cache.insert(key, item).await;
    }

    fn lock_claims(&self) -> std::sync::MutexGuard<'_, MarkClaims> {
        self.claims.lock().unwrap_or_else(|err| err.into_inner())
    }

    pub async fn run_pending_tasks(&self) {
        self.cache.run_pending_tasks().await;
    }

    /// The mark each cached address must have in the eBPF flow-dns map. An
    /// address shared by several rules gets the mark of the first one.
    pub fn dns_mark_list(&self) -> Vec<FlowMarkInfo> {
        let mut marks = HashMap::<IpAddr, FlowMarkInfo>::new();
        for (_key, value) in self.cache.iter() {
            if !self.is_servable(&value) {
                continue;
            }
            for info in value.get_update_rules() {
                let best = marks.entry(info.ip).or_insert_with(|| info.clone());
                if info.priority < best.priority {
                    *best = info;
                }
            }
        }
        marks.into_values().collect()
    }

    /// Marks to write for a new answer: its own, except on addresses where an
    /// earlier rule still has a servable entry.
    fn marks_after_insert(&self, claims: &MarkClaims, item: &CacheDNSItem) -> Vec<FlowMarkInfo> {
        item.get_update_rules()
            .into_iter()
            .map(|own| {
                let best = claims
                    .0
                    .get(&own.ip)
                    .into_iter()
                    .flatten()
                    .filter(|other| other.mark.priority < own.priority && self.is_servable(other))
                    .min_by_key(|other| other.mark.priority);
                match best {
                    Some(other) => FlowMarkInfo {
                        ip: own.ip,
                        mark: other.mark.mark.into(),
                        priority: other.mark.priority,
                        qos: other.mark.qos,
                    },
                    None => own,
                }
            })
            .collect()
    }

    /// Marks the addresses of all entries, keeping marks written before.
    pub fn record_all_marks(&self) {
        let marks = self.dns_mark_list();
        if !marks.is_empty() {
            self.sink.record_dns_answer(self.flow_id, marks);
        }
    }

    pub fn retire(&self) {
        *self.active.write().unwrap_or_else(|err| err.into_inner()) = false;
    }

    pub fn refresh_marks(&self) {
        let active = self.active.write().unwrap_or_else(|err| err.into_inner());
        if *active {
            self.sink.refresh_dns_marks(self.flow_id, self.dns_mark_list());
            self.sink.rebuild_route_cache();
        }
    }

    /// Returns TTL-decremented records for a fresh entry, or short-lived ones
    /// for an expired entry in optimistic mode. `None` means a cache miss.
    pub async fn lookup(&self, domain: &ParsedDomain, query_type: RecordType) -> Option<CacheHit> {
        let key = (domain.raw_arc().clone(), query_type);
        let item = self.cache.get(&key).await?;
        if !self.is_servable(&item) {
            // Moka will evict it. An unconditional removal here could erase a concurrent refresh.
            return None;
        }
        let remaining = item.remaining_ttl();
        let stale = item.insert_time.elapsed() >= self.expiry.fresh_for(&item);
        let ttl = if stale {
            self.runtime_config.load().optimistic_answer_ttl.min(item.min_ttl)
        } else {
            remaining
        };
        let mut answer = item.answer.clone();
        for record in &mut answer.records {
            record.ttl = ttl;
        }
        if let Some(soa) = &mut answer.soa {
            soa.ttl = ttl;
        }
        Some(CacheHit { answer, filter: item.filter.clone(), stale })
    }

    pub async fn record_failure(
        &self,
        domain: &ParsedDomain,
        query_type: RecordType,
        code: ResponseCode,
    ) {
        self.failures.insert((domain.raw_arc().clone(), query_type), code).await;
    }

    /// The response code of a lookup that failed moments ago.
    pub async fn recent_failure(
        &self,
        domain: &ParsedDomain,
        query_type: RecordType,
    ) -> Option<ResponseCode> {
        self.failures.get(&(domain.raw_arc().clone(), query_type)).await
    }

    #[cfg(test)]
    pub fn forget_failures(&self) {
        self.failures.invalidate_all();
    }

    pub async fn invalidate(&self, domain: &ParsedDomain, query_type: RecordType) {
        let key = (domain.raw_arc().clone(), query_type);
        self.failures.invalidate(&key).await;
        self.cache.invalidate(&key).await;
    }

    /// Invalidates the entry only when it exists; returns whether it did.
    pub async fn invalidate_if_present(
        &self,
        domain: &ParsedDomain,
        query_type: RecordType,
    ) -> bool {
        let key = (domain.raw_arc().clone(), query_type);
        self.failures.invalidate(&key).await;
        if self.cache.get(&key).await.is_none() {
            return false;
        }

        self.cache.invalidate(&key).await;
        true
    }

    pub async fn insert(&self, entry: CacheEntry) {
        let answer = &entry.answer;
        let record_ttl = answer.records.iter().map(|r| r.ttl).min();
        let min_ttl = match record_ttl {
            Some(ttl) if !answer.is_negative => ttl,
            _ => {
                let cap = self.runtime_config.load().negative_cache_ttl;
                cap.min(record_ttl.unwrap_or(cap))
                    .min(answer.soa.as_ref().map_or(cap, |soa| soa.ttl))
            }
        };

        let key = (entry.domain_key.clone(), entry.query_type);
        let cache_item = Arc::new(entry.into_item(Instant::now(), min_ttl));
        self.failures.invalidate(&key).await;
        if min_ttl == 0 {
            // Not cacheable, but the client still connects to these addresses,
            // so they need their marks below.
            self.cache.invalidate(&key).await;
        } else {
            self.insert_raw(key, cache_item.clone()).await;
        }
        self.record_marks(&cache_item);
    }

    /// Marks the addresses of an answer that is served but must not be cached,
    /// leaving any cached entry in place.
    pub fn mark_uncached(&self, entry: CacheEntry) {
        self.record_marks(&entry.into_item(Instant::now(), 0));
    }

    fn record_marks(&self, item: &CacheDNSItem) {
        // Hand the resulting marks to the datapath sink. The claims stay locked
        // so concurrent answers for one address are written in decision order.
        let active = self.active.read().unwrap_or_else(|err| err.into_inner());
        if *active {
            let claims = self.lock_claims();
            let marks = self.marks_after_insert(&claims, item);
            if !marks.is_empty() {
                self.sink.record_dns_answer(self.flow_id, marks);
            }
        }
    }

    pub fn resolver_cache_entry(
        resolver: &DNSResolveRuntime,
        domain_key: &Arc<str>,
        query_type: RecordType,
        answer: DnsAnswer,
    ) -> CacheEntry {
        CacheEntry {
            domain_key: domain_key.clone(),
            query_type,
            answer,
            mark: resolver.mark().clone(),
            filter: resolver.filter_mode(),
            matched_rule_id: Some(resolver.get_config_id()),
            matched_rule_order: Some(resolver.order()),
        }
    }
}
