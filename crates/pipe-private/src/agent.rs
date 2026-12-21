//! Nodes pull work from Lattice. The coordinator cannot push arbitrary
//! egress destinations or ask for a sample over its API.
use super::*;
use futures_util::{stream, StreamExt, TryStreamExt};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::{timeout, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

impl Service {
    async fn apply(
        self: &Arc<Self>,
        a: &Assignment,
        control: Option<&Control>,
    ) -> Result<(u64, Option<Signed<Observation>>)> {
        let o = &a.order.body;
        let v = o.version.clone();
        let expires = o.expires;
        match (&o.work, &a.route) {
            (Work::Seal | Work::Pin, None) => {
                let pin = o.work == Work::Pin;
                let n = v.reserved();
                self.disk(move |s| s.confirm(&v, pin, expires)).await?;
                Ok((n, None))
            }
            (Work::Release | Work::Retire { .. } | Work::ReleaseExtra { .. }, None) => {
                let consent = matches!(o.work, Work::Retire { .. } | Work::ReleaseExtra { .. });
                self.disk(move |s| s.remove(&v, consent, expires)).await?;
                Ok((0, None))
            }
            (Work::Inspect { index, .. }, Some(r)) => {
                let op = Operation::Audit {
                    job: o.id,
                    challenge: o.challenge,
                };
                let link = Link::coordinated(
                    &self.policy,
                    self.identity.clone(),
                    r.clone(),
                    &v,
                    &op,
                    control,
                )
                .await?;
                let (c, proof) = link.retrieve(*index).await?;
                Ok((c.bytes.len() as u64, proof))
            }
            (
                Work::Pull {
                    first, end, repair, ..
                },
                Some(r),
            ) => {
                let repair = *repair;
                let op = if repair {
                    Operation::Repair
                } else {
                    Operation::Replicate
                };
                let link = Link::coordinated(
                    &self.policy,
                    self.identity.clone(),
                    r.clone(),
                    &v,
                    &op,
                    control,
                )
                .await?;
                stream::iter(*first..*end)
                    .map(Ok::<_, anyhow::Error>)
                    .try_for_each_concurrent(3, |i| {
                        let probe = v.clone();
                        let v = v.clone();
                        let link = &link;
                        async move {
                            if !self.disk(move |s| s.contains(&probe, i)).await? {
                                let c = link.download(i).await?;
                                self.disk(move |s| s.write(&v, i, &c, expires, repair))
                                    .await?;
                            }
                            Ok(())
                        }
                    })
                    .await?;
                Ok((v.bytes(*first, *end)?, None))
            }
            _ => anyhow::bail!("invalid job"),
        }
    }
    pub async fn execute(self: &Arc<Self>, a: &Assignment) -> Result<Report> {
        self.execute_job(a, None).await
    }
    async fn execute_job(
        self: &Arc<Self>,
        a: &Assignment,
        control: Option<&Control>,
    ) -> Result<Report> {
        let start = Instant::now();
        self.valid()?;
        a.check(&self.policy, &self.me.node, now())?;
        let o = &a.order.body;
        ensure!(
            o.expires <= self.me.assessment.expires
                && a.route
                    .as_ref()
                    .is_none_or(|r| self.me.independent(&r.peer)),
            "conflicting assignment"
        );
        let mut report = Report::for_order(&a.order, self.policy.realm)?;
        let window = Duration::from_secs(o.expires.saturating_sub(now()).saturating_sub(1));
        if let Ok(Ok((bytes, obs))) = timeout(window, self.apply(a, control)).await {
            report.success = true;
            report.bytes = bytes;
            report.observation = obs;
        }
        report.elapsed_ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
        report.check(
            &a.order,
            self.policy.realm,
            self.me.id(),
            a.route.as_ref().map(|r| &r.peer.node.keys),
        )?;
        Ok(report)
    }

    pub async fn heartbeat(&self, c: &Control, drain: bool) -> Result<()> {
        self.valid()?;
        let (free, stats) = self.disk(|d| Ok((d.available()?, d.stats()?))).await?;
        let reply = c
            .node(
                &self.identity,
                NodeCall::Heartbeat {
                    health: Some(DiskHealth {
                        scrubbed: stats.scrubbed,
                        corrupt: stats.corrupt,
                        pinned: stats.pinned,
                    }),
                    generation: self.me.node.generation,
                    free,
                    drain: drain || stats.corrupt != 0,
                },
            )
            .await?;
        ensure!(matches!(reply, Reply::Accepted), "heartbeat unavailable");
        Ok(())
    }
    pub async fn step(self: &Arc<Self>, c: &Control) -> Result<bool> {
        self.valid()?;
        let reply = c
            .node(
                &self.identity,
                NodeCall::Poll {
                    generation: self.me.node.generation,
                },
            )
            .await?;
        match reply {
            Reply::Idle => Ok(false),
            Reply::Assignment(a) => {
                let report = self.execute_job(&a, Some(c)).await?;
                ensure!(
                    matches!(
                        c.node(&self.identity, NodeCall::Receipt { report }).await?,
                        Reply::Accepted
                    ),
                    "receipt rejected"
                );
                Ok(true)
            }
            _ => anyhow::bail!("unexpected poll response"),
        }
    }

    /// A heartbeat is independent of a slow download. A temporary control
    /// outage never discards a commitment. Expiration stops all new work.
    pub async fn agent(
        self: Arc<Self>,
        c: Arc<Control>,
        stop: CancellationToken,
        drain: impl Fn() -> bool + Sync + Send,
        update: impl Fn(Stats, bool, bool) -> Result<()> + Sync + Send,
    ) -> Result<()> {
        ensure!(
            c.policy().realm == self.policy.realm && c.policy().authority == self.policy.authority,
            "mismatched coordinator"
        );
        let worker = async {
            let mut retry = 1;
            loop {
                self.valid()?;
                match self.step(&c).await {
                    Ok(true) => {
                        retry = 1;
                        continue;
                    }
                    Ok(false) => retry = 1,
                    Err(_) => retry = (retry * 2).min(30),
                }
                let delay = if self.policy.network == Network::Loopback && retry == 1 {
                    Duration::from_millis(200)
                } else {
                    Duration::from_secs(retry)
                };
                tokio::time::sleep(delay).await;
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        };
        let deliveries = async {
            let mut ticks = tokio::time::interval(Duration::from_secs(5));
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                self.valid()?;
                let batch = self.disk(|s| s.pending_deliveries()).await?;
                if batch.is_empty() {
                    continue;
                }
                let reports = batch
                    .iter()
                    .filter_map(|(expires, d)| (*expires + 900 > now()).then_some(*d))
                    .collect::<Vec<_>>();
                if reports.is_empty()
                    || matches!(
                        c.node(&self.identity, NodeCall::Delivery { reports }).await,
                        Ok(Reply::Accepted)
                    )
                {
                    self.disk(move |s| s.acknowledged(&batch)).await?;
                }
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        };
        let scrubbing = async {
            loop {
                self.valid()?;
                // Aim for one pass per week, capped at two 4 MiB checks
                // per second. Re-check the disk snapshot after each pass.
                let stats = self.disk(|s| s.stats()).await?;
                let parts = stats.used.div_ceil(CHUNK).max(stats.versions).max(1);
                let delay = (604_800_000u64 / parts).clamp(500, 30_000);
                if stats.corrupt == 0 && self.disk(|d| d.scrub()).await.is_err() {
                    // Do not clear a corruption alarm on the next heartbeat.
                    self.heartbeat(&c, true).await.ok();
                    if self.disk(|s| s.stats()).await?.corrupt == 0 {
                        anyhow::bail!("storage integrity check unavailable")
                    }
                }
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        };
        let heartbeat = async {
            let mut ticks = tokio::time::interval(Duration::from_secs(HEARTBEAT));
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut retry = 1;
            loop {
                ticks.tick().await;
                self.valid()?;
                let draining = drain() || self.disk(|s| s.stats()).await?.corrupt != 0;
                let live = self.heartbeat(&c, draining).await.is_ok();
                update(self.disk(|d| d.stats()).await?, draining, live)?;
                if !live {
                    // A lost first heartbeat must not leave a restarted node
                    // invisible for a full interval. Keep outages bounded.
                    ticks.reset_after(Duration::from_secs(retry));
                    retry = (retry * 2).min(HEARTBEAT);
                    continue;
                }
                retry = 1;
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            _=stop.cancelled()=>Ok(()),
            r=worker=>r,
            r=heartbeat=>r,
            r=scrubbing=>r,
            r=deliveries=>r,
        }
    }
}
