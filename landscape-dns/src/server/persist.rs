//! DNS cache entries kept on disk while the service is stopped.

use std::{
    collections::HashMap,
    io::{ErrorKind, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Instant, SystemTime},
};

use base64::{Engine, prelude::BASE64_STANDARD};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::RecordType,
};
use serde::{Deserialize, Serialize};

use crate::{
    domain::ParsedDomain,
    resolve::{answer::DnsAnswer, cache::CacheDNSItem},
};

#[derive(Serialize, Deserialize)]
pub(crate) struct PersistedEntry {
    /// Name, type and answer as a base64 DNS message.
    message: String,
    inserted_at: SystemTime,
    pub(crate) min_ttl: u32,
    /// `DNSResolveRuntime::answers_key` of the rule that gave the answer.
    pub(crate) answers_key: u64,
}

pub(crate) struct RestoredEntry {
    pub(crate) domain: ParsedDomain,
    pub(crate) query_type: RecordType,
    pub(crate) answer: DnsAnswer,
    pub(crate) insert_time: Instant,
}

impl PersistedEntry {
    pub(crate) fn encode(
        domain: &ParsedDomain,
        query_type: RecordType,
        item: &CacheDNSItem,
        answers_key: u64,
    ) -> Option<Self> {
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.metadata.response_code = item.answer.response_code;
        message.add_query(Query::query(domain.as_dns_name().clone(), query_type));
        message.answers = item.answer.records.clone();
        message.authorities.extend(item.answer.soa.as_deref().cloned());
        Some(Self {
            message: BASE64_STANDARD.encode(message.to_vec().ok()?),
            inserted_at: SystemTime::now().checked_sub(item.insert_time.elapsed())?,
            min_ttl: item.min_ttl,
            answers_key,
        })
    }

    /// `None` for damaged entries, and for ones from the future: the clock was
    /// set back, so their age is unknown.
    pub(crate) fn decode(&self) -> Option<RestoredEntry> {
        let age = self.inserted_at.elapsed().ok()?;
        let message = Message::from_vec(&BASE64_STANDARD.decode(&self.message).ok()?).ok()?;
        let query = message.queries.first()?;
        Some(RestoredEntry {
            domain: ParsedDomain::from_wire_name(query.name().clone()),
            query_type: query.query_type(),
            insert_time: Instant::now().checked_sub(age)?,
            answer: DnsAnswer::from_message(message),
        })
    }
}

/// Entries by flow id.
pub(crate) type PersistedCaches = HashMap<u32, Vec<PersistedEntry>>;

pub(crate) struct CacheFile {
    path: PathBuf,
    /// Loaded entries whose flow has not started yet.
    pending: Mutex<PersistedCaches>,
}

impl CacheFile {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path, pending: Mutex::default() }
    }

    /// Reads the file for the flows about to start.
    pub(crate) fn load(&self) {
        let caches = match std::fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                tracing::warn!(%error, "ignoring unreadable DNS cache file");
                PersistedCaches::default()
            }),
            Err(error) => {
                if error.kind() != ErrorKind::NotFound {
                    tracing::warn!(%error, "failed to read DNS cache file");
                }
                PersistedCaches::default()
            }
        };
        *self.pending() = caches;
    }

    pub(crate) fn take(&self, flow_id: u32) -> Vec<PersistedEntry> {
        self.pending().remove(&flow_id).unwrap_or_default()
    }

    pub(crate) fn put_back(&self, flow_id: u32, entries: Vec<PersistedEntry>) {
        self.pending().insert(flow_id, entries);
    }

    pub(crate) fn save(&self, caches: &PersistedCaches) {
        if let Err(error) = write_private(&self.path, caches) {
            tracing::warn!(%error, "failed to save DNS cache");
        }
    }

    pub(crate) fn remove(&self) {
        self.pending().clear();
        if let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != ErrorKind::NotFound
        {
            tracing::warn!(%error, "failed to remove DNS cache file");
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, PersistedCaches> {
        self.pending.lock().unwrap_or_else(|err| err.into_inner())
    }
}

/// The names reveal what clients visit, so only the owner may read them.
fn write_private(path: &Path, caches: &PersistedCaches) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&serde_json::to_vec(caches)?)?;
    std::fs::rename(&tmp, path)
}
