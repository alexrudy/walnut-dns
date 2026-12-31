//! Durations as people write them, in configuration and on the command line.
//!
//! Text is read with `jiff`: its [friendly format](jiff::fmt::friendly), like `"150ms"`,
//! `"10s"`, `"1h 30m"` or `"14days"`, or ISO 8601, like `"PT10S"`. A day is 24 hours and a
//! week is seven days. Months and years have no fixed length, so are refused.
//!
//! For a field of a configuration type, use `#[serde(with = "walnut_dns::duration")]`,
//! or [`option`] for an `Option<Duration>`.

use std::time::Duration;

use jiff::{SignedDuration, Span, SpanRelativeTo, SpanRound, Unit};
use serde::{Deserialize, Deserializer, Serializer, de};

/// Why text is not a duration.
#[derive(Debug, thiserror::Error)]
#[error("invalid duration {text:?}: {source}")]
pub struct DurationError {
    text: String,
    source: jiff::Error,
}

/// Read a duration, which may not be negative.
///
/// # Errors
///
/// Returns an error if the text is not a duration, is negative, or uses months or years.
pub fn parse(text: &str) -> Result<Duration, DurationError> {
    text.parse::<Span>()
        .and_then(|span| span.to_duration(SpanRelativeTo::days_are_24_hours()))
        .and_then(Duration::try_from)
        .map_err(|source| DurationError {
            text: text.to_owned(),
            source,
        })
}

/// Write a duration, in units up to days, like `"14d"` or `"1h 30m"`.
///
/// What this writes, [`parse`] reads. A duration too long for that is written in seconds.
pub fn format(duration: Duration) -> String {
    SignedDuration::try_from(duration)
        .and_then(Span::try_from)
        .and_then(|span| span.round(SpanRound::new().largest(Unit::Day).days_are_24_hours()))
        .map_or_else(
            |_| format!("{}s", duration.as_secs()),
            |span| format!("{span:#}"),
        )
}

/// Serialize a duration as [`format()`] writes it.
///
/// # Errors
///
/// Returns an error if the serializer does.
pub fn serialize<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format(*duration))
}

/// Deserialize a duration from text which [`parse`] reads.
///
/// # Errors
///
/// Returns an error if the value is not such text.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse(&text).map_err(de::Error::custom)
}

/// The same, for an `Option<Duration>`.
pub mod option {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer, de};

    /// Serialize a duration, or nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the serializer does.
    pub fn serialize<S: Serializer>(
        duration: &Option<Duration>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match duration {
            Some(duration) => serializer.serialize_some(&super::format(*duration)),
            None => serializer.serialize_none(),
        }
    }

    /// Deserialize a duration which may be absent.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is present and not a duration.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Duration>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| super::parse(&text).map_err(de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3600;
    const DAY: u64 = 24 * HOUR;

    #[test]
    fn reads_what_configuration_uses() {
        for (text, expected) in [
            ("0s", Duration::ZERO),
            ("150ms", Duration::from_millis(150)),
            ("10s", Duration::from_secs(10)),
            ("5m", Duration::from_secs(300)),
            ("1h30m", Duration::from_secs(HOUR + 1800)),
            ("2days", Duration::from_secs(2 * DAY)),
            ("14d", Duration::from_secs(14 * DAY)),
            ("1 week 1 day", Duration::from_secs(8 * DAY)),
            ("PT10S", Duration::from_secs(10)),
        ] {
            assert_eq!(parse(text).unwrap(), expected, "{text}");
        }
    }

    #[test]
    fn refuses_what_has_no_length() {
        for text in ["", "10", "-1s", "1s ago", "1 month", "1y", "soon"] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn writes_what_it_reads() {
        assert_eq!(format(Duration::from_secs(14 * DAY)), "14d");
        assert_eq!(format(Duration::from_secs(HOUR + 1800)), "1h 30m");
        for duration in [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_millis(1500),
            Duration::from_secs(400 * DAY + 1),
            Duration::from_secs(u64::from(u32::MAX)),
        ] {
            assert_eq!(parse(&format(duration)).unwrap(), duration);
        }
    }
}
