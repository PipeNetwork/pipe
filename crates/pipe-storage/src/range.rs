//! One HTTP bytes range. Authorization rounds out to complete AEAD chunks.
//! The caller crops plaintext only after authenticating each chunk.
use super::*;
use std::{ops::Range, str::FromStr};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ByteRange {
    From { start: u64, last: Option<u64> },
    Suffix(u64),
}

impl FromStr for ByteRange {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let (a, b) = s
            .strip_prefix("bytes=")
            .and_then(|s| s.split_once('-'))
            .ok_or_else(|| {
                anyhow::anyhow!("expected bytes=start-end, bytes=start- or bytes=-count")
            })?;
        ensure!(
            a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit()),
            "invalid byte range"
        );
        if a.is_empty() {
            let n = b.parse()?;
            ensure!(n > 0, "empty suffix");
            return Ok(Self::Suffix(n));
        }
        let start = a.parse()?;
        let last = if b.is_empty() { None } else { Some(b.parse()?) };
        ensure!(last.is_none_or(|n| n >= start), "reversed range");
        Ok(Self::From { start, last })
    }
}

impl ByteRange {
    pub fn resolve(self, size: u64) -> Result<Range<u64>> {
        let bounds = match self {
            Self::From { start, last } => {
                start..last.map_or(size, |n| n.saturating_add(1).min(size))
            }
            Self::Suffix(n) => size.saturating_sub(n)..size,
        };
        ensure!(!bounds.is_empty(), "unsatisfiable byte range");
        Ok(bounds)
    }
}

pub fn chunks(bytes: &Range<u64>) -> Range<u64> {
    // Empty files still have a single authentication tag.
    bytes.start / CHUNK..bytes.end.div_ceil(CHUNK).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inclusive_bounds_and_alignment() -> Result<()> {
        for invalid in [
            "bytes=1-0",
            "bytes=-0",
            "bytes=-",
            "1-3",
            "bytes=1-2,4-5",
            "bytes=+1-",
            "bytes=2--",
        ] {
            assert!(invalid.parse::<ByteRange>().is_err());
        }
        let parse = |s: &str, n| s.parse::<ByteRange>()?.resolve(n);
        assert!(parse("bytes=0-", 0).is_err());
        assert!(parse("bytes=5-", 5).is_err());
        assert_eq!(parse("bytes=-2", 5)?, 3..5);
        assert_eq!(parse("bytes=2-3", 5)?, 2..4);
        assert_eq!(parse("bytes=2-18446744073709551615", 5)?, 2..5);
        assert_eq!(chunks(&(0..0)), 0..1);
        assert_eq!(chunks(&(CHUNK..CHUNK + 1)), 1..2);
        assert_eq!(chunks(&(CHUNK - 1..CHUNK + 1)), 0..2);
        assert_eq!(chunks(&(0..CHUNK)), 0..1);
        Ok(())
    }
}
