use std::{
    net::IpAddr,
    num::NonZeroUsize,
    sync::Mutex,
    time::{Duration, Instant},
};

use lru::LruCache;

use crate::debug;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QType {
    A,
    Aaaa,
}

#[derive(Debug, Clone)]
pub struct CachedRecord {
    pub ip: IpAddr,
    pub expires_at: Instant,
}

pub struct Cache {
    inner: Mutex<LruCache<(String, QType), CachedRecord>>,
}

impl Cache {
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity).expect("Cache capacity must be non-zero");
        Self {
            inner: Mutex::new(LruCache::new(cap)),
        }
    }

    pub fn get(&self, domain: &str, qtype: QType) -> Option<(IpAddr, u32)> {
        let key = (domain.to_owned(), qtype);
        let mut cache = self.inner.lock().expect("Cache lock poisoned");
        let now = Instant::now();

        let found = cache.get(&key).map(|record| {
            let remaining_ttl = record
                .expires_at
                .saturating_duration_since(now)
                .as_secs()
                .max(1) as u32;

            (record.ip, remaining_ttl, now < record.expires_at)
        });

        match found {
            Some((ip, ttl, true)) => Some((ip, ttl)),
            Some((_, _, false)) => {
                debug!("Cache expired for {} ({:?})", domain, qtype);
                cache.pop(&key);
                None
            }
            None => None,
        }
    }

    pub fn insert(&self, domain: String, qtype: QType, ip: IpAddr, ttl_seconds: u64) {
        let expires_at = Instant::now() + Duration::from_secs(ttl_seconds);
        let record = CachedRecord { ip, expires_at };

        let mut cache = self.inner.lock().expect("Cache lock poisoned");
        cache.put((domain, qtype), record);
    }
}
