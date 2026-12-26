use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::HeaderMap;
use sha2::{Digest, Sha256};

use crate::config::CacheConfig;

/// Cached non-streaming `200 OK` upstream response.
#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub body: Bytes,
    pub headers: HeaderMap,
}

struct StoredEntry {
    response: CachedResponse,
    expires_at: Instant,
}

#[derive(Default)]
struct CacheInner {
    entries: HashMap<String, StoredEntry>,
    order: VecDeque<String>,
}

/// Thread-safe in-memory exact-match response cache with TTL and bounded size.
///
/// Keys are SHA-256 digests of `(upstream_base_url, auth_header_digest, post_firewall_body)`,
/// so raw prompts and API keys are never retained as map keys and different tenants
/// or upstreams can never share cached entries.
#[derive(Clone)]
pub struct ResponseCache {
    ttl: Duration,
    max_entries: usize,
    max_body_bytes: usize,
    inner: Arc<Mutex<CacheInner>>,
}

impl ResponseCache {
    pub fn new(config: CacheConfig) -> Self {
        Self {
            ttl: Duration::from_secs(config.ttl_secs),
            max_entries: config.max_entries,
            max_body_bytes: config.max_body_bytes,
            inner: Arc::new(Mutex::new(CacheInner::default())),
        }
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Build a tenant-, upstream-, and header-isolated SHA-256 cache key.
    /// Accepts the raw `Authorization` header bytes only to hash them — never stores them.
    pub fn compute_key(
        upstream_base_url: &str,
        auth_header: Option<&[u8]>,
        accept_header: Option<&[u8]>,
        content_type_header: Option<&[u8]>,
        body: &[u8],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(upstream_base_url.as_bytes());
        hasher.update(b"\0");
        match auth_header {
            Some(auth) => {
                hasher.update([1u8]);
                hasher.update(Sha256::digest(auth));
            }
            None => hasher.update([0u8]),
        }
        hasher.update(b"\0");
        match accept_header {
            Some(accept) => {
                hasher.update([1u8]);
                hasher.update(accept);
            }
            None => hasher.update([0u8]),
        }
        hasher.update(b"\0");
        match content_type_header {
            Some(ct) => {
                hasher.update([1u8]);
                hasher.update(ct);
            }
            None => hasher.update([0u8]),
        }
        hasher.update(b"\0");
        hasher.update(body);
        format!("{:x}", hasher.finalize())
    }

    /// Look up a cached response, evicting expired entries lazily.
    pub fn get(&self, key: &str) -> Option<CachedResponse> {
        self.get_at(key, Instant::now())
    }

    /// Deterministic lookup helper for unit tests.
    pub fn get_at(&self, key: &str, now: Instant) -> Option<CachedResponse> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let expired = guard
            .entries
            .get(key)
            .is_some_and(|entry| now >= entry.expires_at);
        if expired {
            guard.entries.remove(key);
            guard.order.retain(|k| k != key);
            return None;
        }

        guard.entries.get(key).map(|entry| entry.response.clone())
    }

    /// Insert a response into the cache if it fits within `max_body_bytes`.
    pub fn insert(&self, key: String, response: CachedResponse) {
        self.insert_at(key, response, Instant::now());
    }

    /// Deterministic insert helper for unit tests.
    pub fn insert_at(&self, key: String, response: CachedResponse, now: Instant) {
        if response.body.len() > self.max_body_bytes {
            return;
        }

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let CacheInner { entries, order } = &mut *guard;
        // Drop expired entries first to make room naturally.
        let mut expired_keys = Vec::new();
        for (k, v) in entries.iter() {
            if now >= v.expires_at {
                expired_keys.push(k.clone());
            }
        }
        for k in expired_keys {
            entries.remove(&k);
        }
        order.retain(|k| entries.contains_key(k));

        // Remove old position if replacing an existing key.
        if entries.contains_key(&key) {
            order.retain(|k| k != &key);
        } else {
            while entries.len() >= self.max_entries {
                if let Some(oldest) = order.pop_front() {
                    entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }

        order.push_back(key.clone());
        entries.insert(
            key,
            StoredEntry {
                response,
                expires_at: now + self.ttl,
            },
        );
    }
}

/// Check if a comma-separated `Cache-Control` header contains a given directive
/// (case-insensitive, e.g. `no-store`, `no-cache`, `private`).
pub fn cache_control_has_directive(headers: &HeaderMap, directive: &str) -> bool {
    headers.get_all("cache-control").iter().any(|val| {
        val.to_str().ok().is_some_and(|raw| {
            raw.split(',').any(|part| {
                let token = part.split('=').next().unwrap_or("").trim();
                token.eq_ignore_ascii_case(directive)
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn isolates_keys_by_upstream_auth_and_body() {
        let k1 = ResponseCache::compute_key(
            "http://a",
            Some(b"Bearer sk-test-1"),
            None,
            Some(b"application/json"),
            b"{\"a\":1}",
        );
        let k2 = ResponseCache::compute_key(
            "http://a",
            Some(b"Bearer sk-test-2"),
            None,
            Some(b"application/json"),
            b"{\"a\":1}",
        );
        let k3 = ResponseCache::compute_key(
            "http://b",
            Some(b"Bearer sk-test-1"),
            None,
            Some(b"application/json"),
            b"{\"a\":1}",
        );
        let k4 = ResponseCache::compute_key(
            "http://a",
            Some(b"Bearer sk-test-1"),
            None,
            Some(b"application/json"),
            b"{\"a\":2}",
        );
        let k5 = ResponseCache::compute_key(
            "http://a",
            Some(b"Bearer sk-test-1"),
            Some(b"text/plain"),
            Some(b"application/json"),
            b"{\"a\":1}",
        );
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
        assert_ne!(k1, k5);
        assert_eq!(k1.len(), 64); // hex SHA-256
    }

    #[test]
    fn respects_ttl_max_entries_and_max_body_bytes() {
        let cache = ResponseCache::new(CacheConfig {
            enabled: true,
            ttl_secs: 10,
            max_entries: 2,
            max_body_bytes: 16,
        });
        let t0 = Instant::now();
        let make = |b: &'static [u8]| CachedResponse {
            body: Bytes::from_static(b),
            headers: HeaderMap::new(),
        };

        cache.insert_at("k1".into(), make(b"one"), t0);
        cache.insert_at("k2".into(), make(b"two"), t0);
        assert!(cache.get_at("k1", t0 + Duration::from_secs(5)).is_some());

        // Inserting k3 evicts oldest entry k1.
        cache.insert_at("k3".into(), make(b"three"), t0);
        assert!(cache.get_at("k1", t0).is_none());
        assert!(cache.get_at("k2", t0).is_some());
        assert!(cache.get_at("k3", t0).is_some());

        // TTL expiry evicts k2 and k3.
        assert!(cache.get_at("k2", t0 + Duration::from_secs(10)).is_none());

        // Oversized body is silently skipped.
        cache.insert_at("big".into(), make(b"12345678901234567"), t0);
        assert!(cache.get_at("big", t0).is_none());
    }

    #[test]
    fn parses_cache_control_directives_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cache-control",
            HeaderValue::from_static("max-age=60, Private, no-store"),
        );
        assert!(cache_control_has_directive(&headers, "private"));
        assert!(cache_control_has_directive(&headers, "no-store"));
        assert!(!cache_control_has_directive(&headers, "no-cache"));
    }
}
