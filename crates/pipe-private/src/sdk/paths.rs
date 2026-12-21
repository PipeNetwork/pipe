//! Connection selection within a single transfer. Never retain an address,
//! grant or channel between chunk groups.
use super::*;
use std::{future::Future, time::Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Attempt {
    Probe,
    Direct,
    Relay,
}

impl Attempt {
    pub fn select(relay_only: bool, retry: u8) -> Self {
        if relay_only || retry % 2 == 1 {
            Self::Relay
        } else if retry == 0 {
            Self::Probe
        } else {
            Self::Direct
        }
    }

    /// Limit the initial direct handshake, never a data operation. Keep the
    /// normal deadline if no relay can help and a direct retry is necessary.
    pub async fn dial<T>(self, connect: impl Future<Output = Result<T>>) -> Result<T> {
        if self == Self::Probe {
            tokio::time::timeout(Duration::from_secs(2), connect)
                .await
                .map_err(|_| TransferError::Unavailable)?
        } else {
            connect.await
        }
    }
}

#[derive(Default)]
pub(super) struct Preference(Option<Instant>);

impl Preference {
    pub fn initial(&self) -> u8 {
        u8::from(
            self.0
                .is_some_and(|v| v.elapsed() < Duration::from_secs(60)),
        )
    }

    pub fn completed(&mut self, attempt: Attempt) {
        if attempt != Attempt::Relay {
            self.0 = None;
        } else if self.initial() == 0 {
            self.0 = Some(Instant::now());
        }
    }
}

/// One small range normally needs just one connection. When the first
/// handshake stalls, open the next without requesting any ciphertext.
/// The caller caches results per grant and sends just one chunk request.
pub(super) async fn first_ready<F: Future<Output = bool>>(
    count: usize,
    ready: impl Fn(usize) -> F,
) -> Option<usize> {
    let mut candidates = stream::iter(0..count)
        .map(|offset| {
            let ready = &ready;
            async move {
                if offset != 0 {
                    tokio::time::sleep(Duration::from_millis(350 * offset as u64)).await;
                }
                (offset, ready(offset).await)
            }
        })
        .buffer_unordered(3);
    while let Some((offset, ok)) = candidates.next().await {
        if ok {
            return Some(offset);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_retry_order() {
        let mut p = Preference::default();
        assert_eq!(p.initial(), 0);
        assert_eq!(Attempt::select(false, 0), Attempt::Probe);
        assert_eq!(Attempt::select(false, 1), Attempt::Relay);
        assert_eq!(Attempt::select(false, 2), Attempt::Direct);
        assert_eq!(Attempt::select(false, 3), Attempt::Relay);
        for retry in 0..4 {
            assert_eq!(Attempt::select(true, retry), Attempt::Relay);
        }
        p.completed(Attempt::Relay);
        assert_eq!(p.initial(), 1);
        let start = p.0;
        p.completed(Attempt::Relay);
        assert_eq!(p.0, start);
        p.completed(Attempt::Direct);
        assert_eq!(p.initial(), 0);
    }

    #[tokio::test]
    async fn healthy_range_uses_one_dial_and_slow_primary_cannot_block_a_seek() {
        let primary = first_ready(3, |n| async move {
            assert_eq!(n, 0);
            true
        })
        .await;
        assert_eq!(primary, Some(0));
        let slow = first_ready(3, |n| async move {
            match n {
                0 => std::future::pending().await,
                1 => true,
                _ => panic!("third path was not necessary"),
            }
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), slow)
                .await
                .unwrap(),
            Some(1)
        );
        assert!(first_ready(2, |_| async { false }).await.is_none());
    }
}
