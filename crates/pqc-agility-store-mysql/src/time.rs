//! UTC `DATETIME(6)` values computed in the application, so no session time zone is involved.

/// Milliseconds since the Unix epoch.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// `YYYY-MM-DD` (UTC) for a Unix millisecond timestamp.
pub(crate) fn date(epoch_ms: u64) -> String {
    datetime(epoch_ms).chars().take(10).collect()
}

/// `YYYY-MM-DD HH:MM:SS.ffffff` (UTC) for a Unix millisecond timestamp.
pub(crate) fn datetime(epoch_ms: u64) -> String {
    let secs = epoch_ms / 1000;
    let micros = (epoch_ms % 1000).saturating_mul(1000);
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{micros:06}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
#[allow(clippy::arithmetic_side_effects)] // bounded: days come from a u64 of seconds / 86400
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    #[test]
    fn known_dates() {
        assert_eq!(super::datetime(0), "1970-01-01 00:00:00.000000");
        assert_eq!(
            super::datetime(1_766_016_000_000),
            "2025-12-18 00:00:00.000000"
        );
        assert_eq!(
            super::datetime(951_782_400_123),
            "2000-02-29 00:00:00.123000"
        );
        assert_eq!(
            super::datetime(4_102_444_799_999),
            "2099-12-31 23:59:59.999000"
        );
    }
}
