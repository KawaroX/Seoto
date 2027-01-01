use super::Catalog;
use crate::{engine::Profile, proxies::Map};
use anyhow::{Result, ensure};
use meow_proxy::health;
use smol_str::SmolStr;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

#[derive(Default)]
pub(super) struct Checks {
    jobs: HashMap<SmolStr, Arc<Job>>,
    users: HashMap<SmolStr, Vec<Arc<Job>>>,
}

struct Job {
    url: String,
    status: String,
    interval: Duration,
    timeout: Duration,
    lazy: bool,
    requested: AtomicBool,
    ready: Notify,
}

impl Checks {
    pub fn register(
        &mut self,
        name: &str,
        url: &str,
        status: &str,
        interval: Option<u64>,
        timeout: Option<u64>,
        lazy: Option<bool>,
    ) -> Result<()> {
        let interval = interval.unwrap_or(300);
        let timeout = timeout.unwrap_or(5000);
        if interval == 0 {
            return Ok(());
        }
        ensure!(
            interval <= meow_common::MAX_DURATION_SECS && (1..=300_000).contains(&timeout),
            "invalid provider health-check timing"
        );
        let url = if url.is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            url
        };
        ensure!(
            health::is_valid_probe_url(url),
            "invalid provider health-check URL"
        );
        ensure!(
            status.is_empty() || health::validate_expected_status(status).is_ok(),
            "invalid provider expected-status"
        );
        self.jobs.insert(
            name.into(),
            Arc::new(Job {
                url: url.to_string(),
                status: status.to_string(),
                interval: Duration::from_secs(interval),
                timeout: Duration::from_millis(timeout),
                lazy: lazy.unwrap_or(true),
                requested: AtomicBool::new(false),
                ready: Notify::new(),
            }),
        );
        Ok(())
    }
}

impl Catalog {
    pub(super) fn index_checks(&mut self, p: &Profile) {
        if self.checks.jobs.is_empty() {
            return;
        }
        for (name, source) in &self.owners {
            if let Some(job) = self.checks.jobs.get(source).filter(|j| j.lazy) {
                self.checks.users.insert(name.clone(), vec![job.clone()]);
            }
        }
        // A selector can contain another selector, independently of the
        // declaration order. Expand the usage relation to the fixed point.
        for _ in 0..p.proxy_groups.len().min(64) {
            let mut changed = false;
            for g in &p.proxy_groups {
                let mut listeners = Vec::<Arc<Job>>::new();
                for name in &g.proxies {
                    for job in self.checks.users.get(name).into_iter().flatten() {
                        if !listeners.iter().any(|j| Arc::ptr_eq(j, job)) {
                            listeners.push(job.clone());
                        }
                    }
                }
                if !listeners.is_empty()
                    && self.checks.users.get(&g.name).map(Vec::len) != Some(listeners.len())
                {
                    self.checks.users.insert(g.name.clone(), listeners);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    pub fn touch(&self, target: &str) {
        for job in self.checks.users.get(target).into_iter().flatten() {
            if !job.requested.swap(true, Ordering::AcqRel) {
                job.ready.notify_one();
            }
        }
    }

    pub fn health_checks(
        &self,
        map: &Map,
    ) -> Vec<impl Future<Output = ()> + Send + 'static + use<>> {
        self.checks
            .jobs
            .iter()
            .map(|(name, job)| {
                let job = job.clone();
                let members: Vec<_> = self.proxies[name.as_str()]
                    .members
                    .iter()
                    .filter_map(|m| map.get(m).map(|p| (m.to_string(), p.clone())))
                    .collect();
                async move {
                    loop {
                        if job.lazy {
                            // Only one waiter. A notify permit also covers a dial
                            // racing the transition into the idle state.
                            job.ready.notified().await;
                            job.requested.store(false, Ordering::Release);
                        }
                        health::probe_many_bounded(
                            members.clone(),
                            &job.url,
                            (!job.status.is_empty()).then_some(job.status.as_str()),
                            job.timeout,
                            4,
                        )
                        .await;
                        tokio::time::sleep(job.interval).await;
                    }
                }
            })
            .collect()
    }
}
