use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

#[derive(Debug, Clone)]
struct Bucket {
    count: u32,
    window_start: Instant,
}

#[derive(Clone)]
pub struct RateLimiter {
    enabled: bool,
    requests_per_minute: u32,
    auth_failures_per_minute: u32,
    requests: Arc<Mutex<HashMap<IpAddr, Bucket>>>,
    auth_failures: Arc<Mutex<HashMap<IpAddr, Bucket>>>,
}

impl RateLimiter {
    pub fn new(enabled: bool, requests_per_minute: u32, auth_failures_per_minute: u32) -> Self {
        Self {
            enabled,
            requests_per_minute,
            auth_failures_per_minute,
            requests: Arc::new(Mutex::new(HashMap::new())),
            auth_failures: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn check_request(&self, ip: IpAddr) -> bool {
        if !self.enabled || self.requests_per_minute == 0 {
            return true;
        }
        Self::consume(&self.requests, ip, self.requests_per_minute).await
    }

    pub async fn is_auth_blocked(&self, ip: IpAddr) -> bool {
        if !self.enabled || self.auth_failures_per_minute == 0 {
            return false;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let guard = self.auth_failures.lock().await;
        if let Some(b) = guard.get(&ip) {
            if now.duration_since(b.window_start) < window && b.count >= self.auth_failures_per_minute
            {
                return true;
            }
        }
        false
    }

    pub async fn record_auth_failure(&self, ip: IpAddr) {
        if !self.enabled || self.auth_failures_per_minute == 0 {
            return;
        }
        let _ = Self::consume(&self.auth_failures, ip, u32::MAX).await;
    }

    async fn consume(map: &Mutex<HashMap<IpAddr, Bucket>>, ip: IpAddr, limit: u32) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut guard = map.lock().await;

        if guard.len() > 4096 {
            guard.retain(|_, b| now.duration_since(b.window_start) < window);
        }

        let entry = guard.entry(ip).or_insert(Bucket {
            count: 0,
            window_start: now,
        });

        if now.duration_since(entry.window_start) >= window {
            entry.count = 0;
            entry.window_start = now;
        }

        if entry.count >= limit {
            return false;
        }

        entry.count += 1;
        true
    }
}
