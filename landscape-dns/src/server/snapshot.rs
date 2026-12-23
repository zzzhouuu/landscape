use std::sync::Arc;

use arc_swap::ArcSwap;
#[cfg(test)]
use arc_swap::Guard;

use landscape_common::domain::flow::DnsResultSink;
use landscape_common::system::config::CacheRuntimeConfig;

use crate::{
    domain::ParsedDomain,
    resolve::{
        RuntimeSnapshot,
        cache::{CacheDNSItem, CacheHandle},
        engine::ResolveEngine,
        local::LocalResolver,
        redirect::RedirectEngine,
    },
    server::persist::{PersistedEntry, RestoredEntry},
};

/// What part of the runtime snapshot to replace on a config refresh.
pub(crate) enum SnapshotPatch {
    /// Replace both engines, keeping cache entries whose rule and upstream are
    /// unchanged.
    Full { redirect_engine: RedirectEngine, resolve_engine: ResolveEngine },
    /// Replace only the resolve engine, with the same cache migration.
    Resolves { resolve_engine: ResolveEngine },
    /// Replace only the redirect engine, dropping cache entries now claimed
    /// by redirects.
    Redirects { redirect_engine: RedirectEngine },
    /// Rebuild the cache from the current config (capacity/TTL), keeping
    /// both engines.
    RebuildCache,
}

/// Owns the current [`RuntimeSnapshot`] and applies [`SnapshotPatch`]es with
/// cache migration and datapath side effects.
pub(crate) struct SnapshotStore {
    runtime: Arc<ArcSwap<RuntimeSnapshot>>,
    runtime_config: Arc<ArcSwap<CacheRuntimeConfig>>,
    flow_id: u32,
    local_resolver: Arc<LocalResolver>,
    sink: Arc<dyn DnsResultSink>,
}

impl SnapshotStore {
    pub fn new(
        redirect_engine: RedirectEngine,
        resolve_engine: ResolveEngine,
        runtime_config: Arc<ArcSwap<CacheRuntimeConfig>>,
        flow_id: u32,
        local_resolver: Arc<LocalResolver>,
        sink: Arc<dyn DnsResultSink>,
    ) -> Self {
        let cache = CacheHandle::new(runtime_config.clone(), flow_id, sink.clone());
        Self {
            runtime: Arc::new(ArcSwap::from_pointee(RuntimeSnapshot {
                redirect_engine: Arc::new(redirect_engine),
                resolve_engine: Arc::new(resolve_engine),
                cache,
            })),
            runtime_config,
            flow_id,
            local_resolver,
            sink,
        }
    }

    #[cfg(test)]
    pub fn runtime_config(&self) -> &Arc<ArcSwap<CacheRuntimeConfig>> {
        &self.runtime_config
    }

    pub fn local_resolver(&self) -> &Arc<LocalResolver> {
        &self.local_resolver
    }

    #[cfg(test)]
    pub fn load(&self) -> Guard<Arc<RuntimeSnapshot>> {
        self.runtime.load()
    }

    pub fn load_full(&self) -> Arc<RuntimeSnapshot> {
        self.runtime.load_full()
    }

    pub async fn apply(&self, patch: SnapshotPatch) {
        match patch {
            SnapshotPatch::Full { redirect_engine, resolve_engine } => {
                self.swap(Arc::new(redirect_engine), Arc::new(resolve_engine)).await;
            }
            SnapshotPatch::Resolves { resolve_engine } => {
                let current = self.runtime.load_full();
                self.swap(current.redirect_engine.clone(), Arc::new(resolve_engine)).await;
            }
            SnapshotPatch::Redirects { redirect_engine } => {
                let current = self.runtime.load_full();
                let new_cache =
                    self.remove_redirected_cache(&current.cache, &redirect_engine).await;
                self.publish(Arc::new(redirect_engine), current.resolve_engine.clone(), new_cache);
            }
            SnapshotPatch::RebuildCache => {
                let current = self.runtime.load_full();
                self.swap(current.redirect_engine.clone(), current.resolve_engine.clone()).await;
            }
        }
    }

    /// The cache in a form that outlives this process.
    pub fn persisted(&self) -> Vec<PersistedEntry> {
        let current = self.runtime.load_full();
        current
            .cache
            .iter()
            .filter(|(_, item)| current.cache.is_servable(item))
            .filter_map(|(key, item)| {
                let (domain, query_type) = &*key;
                let rule = current.resolve_engine.get(item.matched_rule_order?)?;
                let domain = ParsedDomain::new(domain).ok()?;
                PersistedEntry::encode(&domain, *query_type, &item, rule.answers_key())
            })
            .collect()
    }

    /// Adds persisted entries that the current rules would still answer from
    /// the same upstream. Must run before the first query.
    pub async fn restore(&self, entries: &[PersistedEntry]) {
        let current = self.runtime.load_full();
        for entry in entries {
            let Some(restored) = entry.decode() else { continue };
            let RestoredEntry { domain, query_type, answer, insert_time } = restored;
            let provider = self.local_resolver.local_answer_provider();
            if current.redirect_engine.lookup(&domain, query_type, provider).is_some() {
                continue;
            }
            let Some(rule) = current.resolve_engine.find_match(&domain) else { continue };
            if rule.answers_key() != entry.answers_key {
                continue;
            }
            let item = CacheDNSItem {
                answer,
                mark: rule.mark().clone(),
                insert_time,
                min_ttl: entry.min_ttl,
                filter: rule.filter_mode(),
                matched_rule_id: Some(rule.get_config_id()),
                matched_rule_order: Some(rule.order()),
            };
            if current.cache.is_servable(&item) {
                let key = (domain.raw_arc().clone(), query_type);
                current.cache.insert_raw(key, Arc::new(item)).await;
            }
        }
        current.cache.run_pending_tasks().await;
        current.cache.record_all_marks();
    }

    /// Rebuilds the cache, migrates surviving entries, publishes the new
    /// runtime snapshot and refreshes the eBPF mark/route maps.
    async fn swap(&self, redirect_engine: Arc<RedirectEngine>, resolve_engine: Arc<ResolveEngine>) {
        let new_cache =
            CacheHandle::new(self.runtime_config.clone(), self.flow_id, self.sink.clone());
        self.migrate_cache(&new_cache, &redirect_engine, &resolve_engine).await;
        new_cache.run_pending_tasks().await;
        self.publish(redirect_engine, resolve_engine, new_cache);
    }

    fn publish(
        &self,
        redirect_engine: Arc<RedirectEngine>,
        resolve_engine: Arc<ResolveEngine>,
        new_cache: CacheHandle,
    ) {
        // Drain writes to the old map before replacing it. A query holding the
        // old snapshot may still finish and respond to its client.
        self.runtime.load().cache.retire();
        new_cache.refresh_marks();
        self.runtime.store(Arc::new(RuntimeSnapshot {
            redirect_engine,
            resolve_engine,
            cache: new_cache,
        }));
    }

    async fn remove_redirected_cache(
        &self,
        current_cache: &CacheHandle,
        redirects: &RedirectEngine,
    ) -> CacheHandle {
        let new_cache =
            CacheHandle::new(self.runtime_config.clone(), self.flow_id, self.sink.clone());
        for (key, value) in current_cache.iter() {
            let (domain, req_type) = &*key;
            let Ok(pd) = ParsedDomain::new(domain) else { continue };
            if new_cache.is_servable(&value)
                && redirects
                    .lookup(&pd, *req_type, self.local_resolver.local_answer_provider())
                    .is_none()
            {
                new_cache.insert_raw((domain.clone(), *req_type), value).await;
            }
        }
        new_cache.run_pending_tasks().await;
        new_cache
    }

    async fn migrate_cache(
        &self,
        new_cache: &CacheHandle,
        redirects: &RedirectEngine,
        resolves: &ResolveEngine,
    ) {
        let current = self.runtime.load_full();

        for (key, cache_item) in current.cache.iter() {
            let (domain, req_type) = &*key;
            let Ok(pd) = ParsedDomain::new(domain) else { continue };
            if redirects
                .lookup(&pd, *req_type, self.local_resolver.local_answer_provider())
                .is_some()
            {
                continue;
            }
            if let Some(resolver) = resolves.find_match(&pd) {
                // Reuse only data obtained under the winning rule and upstream.
                let old = cache_item
                    .matched_rule_order
                    .and_then(|order| current.resolve_engine.get(order))
                    .or_else(|| current.resolve_engine.find_match(&pd));
                if cache_item.matched_rule_id.is_some_and(|id| id != resolver.get_config_id())
                    || !old.is_some_and(|old| old.can_reuse_answers_with(resolver))
                {
                    continue;
                }
                let new_item = CacheDNSItem {
                    answer: cache_item.answer.clone(),
                    mark: resolver.mark().clone(),
                    insert_time: cache_item.insert_time,
                    min_ttl: cache_item.min_ttl,
                    filter: resolver.filter_mode(),
                    matched_rule_id: Some(resolver.get_config_id()),
                    matched_rule_order: Some(resolver.order()),
                };

                if new_cache.is_servable(&new_item) {
                    new_cache.insert_raw((domain.clone(), *req_type), Arc::new(new_item)).await;
                }
            }
        }
    }
}
