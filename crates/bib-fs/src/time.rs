//! Conversions from native on-disk timestamps to the contract's unit: **milliseconds
//! since the Unix epoch (1970-01-01T00:00:00Z)**, as `i64`.
//!
//! Milliseconds are exact in JavaScript numbers (the desktop UI) for ±285,000 years.
//! Every function returns `None` on overflow; deciding whether a raw `0` means "unset"
//! is left to the driver.

/// Seconds between 1601-01-01 (Windows FILETIME epoch) and 1970-01-01.
pub const WINDOWS_EPOCH_OFFSET_SECS: i64 = 11_644_473_600;
/// Seconds between 1904-01-01 (HFS+ epoch) and 1970-01-01.
pub const HFS_EPOCH_OFFSET_SECS: i64 = 2_082_844_800;

/// Unix seconds → ms.
pub fn from_unix_secs(secs: i64) -> Option<i64> {
    secs.checked_mul(1000)
}

/// Unix seconds + nanoseconds (ext4 extra timestamps, Btrfs, XFS) → ms.
pub fn from_unix_secs_nanos(secs: i64, nanos: u32) -> Option<i64> {
    from_unix_secs(secs)?.checked_add(i64::from(nanos / 1_000_000))
}

/// Unix nanoseconds (APFS, signed or unsigned) → ms.
pub fn from_unix_nanos(nanos: i128) -> Option<i64> {
    i64::try_from(nanos.div_euclid(1_000_000)).ok()
}

/// Windows FILETIME (100 ns intervals since 1601-01-01 UTC; NTFS, exFAT) → ms.
pub fn from_windows_filetime(ft: u64) -> Option<i64> {
    let ms = i64::try_from(ft / 10_000).ok()?;
    ms.checked_sub(WINDOWS_EPOCH_OFFSET_SECS * 1000)
}

/// HFS+ seconds since 1904-01-01 UTC → ms.
pub fn from_hfs_secs(secs: u32) -> Option<i64> {
    from_unix_secs(i64::from(secs) - HFS_EPOCH_OFFSET_SECS)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// FAT/exFAT DOS date + time (+ 10 ms units, 0–199) → ms, interpreting the wall-clock
/// value as UTC (FAT stores local time with no zone; exFAT drivers should subtract their
/// UTC offset field afterwards). Returns `None` for invalid dates such as month 0.
pub fn from_dos_datetime(date: u16, time: u16, tens_of_ms: u8) -> Option<i64> {
    let year = 1980 + i64::from(date >> 9);
    let month = u32::from((date >> 5) & 0x0F);
    let day = u32::from(date & 0x1F);
    let hour = i64::from(time >> 11);
    let minute = i64::from((time >> 5) & 0x3F);
    let second = i64::from(time & 0x1F) * 2;
    if !(1..=12).contains(&month) || day == 0 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    Some(secs * 1000 + i64::from(tens_of_ms.min(199)) * 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(from_unix_secs(1), Some(1000));
        assert_eq!(from_unix_secs_nanos(1, 999_999_999), Some(1999));
        assert_eq!(
            from_unix_nanos(1_700_000_000_123_456_789),
            Some(1_700_000_000_123)
        );
        assert_eq!(from_unix_nanos(-1), Some(-1));
        // 2000-01-01T00:00:00Z
        assert_eq!(
            from_windows_filetime(125_911_584_000_000_000),
            Some(946_684_800_000)
        );
        assert_eq!(from_hfs_secs(3_029_529_600), Some(946_684_800_000));
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        // 2024-02-29 13:45:30.50
        let date = ((2024 - 1980) << 9) | (2 << 5) | 29;
        let time = (13 << 11) | (45 << 5) | 15;
        assert_eq!(from_dos_datetime(date, time, 50), Some(1_709_214_330_500));
        assert_eq!(from_dos_datetime(0, 0, 0), None);
    }
}
