//! Date formats used by S3 (no dependency on the system clock).

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date for a day number.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn split(ms: u64) -> (i64, u32, u32, u64, u64, u64, u64, usize) {
    let secs = ms / 1000;
    let days = (secs / 86_400) as i64;
    let (y, mo, d) = civil_from_days(days);
    let rem = secs % 86_400;
    (
        y,
        mo,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        ms % 1000,
        (days % 7) as usize,
    )
}

/// `2026-01-01T00:00:00.000Z`, used in XML bodies.
pub fn iso8601(ms: u64) -> String {
    let (y, mo, d, h, mi, s, frac, _) = split(ms);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{frac:03}Z")
}

/// `Thu, 01 Jan 2026 00:00:00 GMT`, used in headers.
pub fn http_date(ms: u64) -> String {
    let (y, mo, d, h, mi, s, _, wd) = split(ms);
    format!(
        "{}, {d:02} {} {y:04} {h:02}:{mi:02}:{s:02} GMT",
        DAYS[wd],
        MONTHS[mo as usize - 1]
    )
}

/// Parses an RFC 1123 date (`If-Modified-Since` and friends) to ms.
pub fn parse_http_date(s: &str) -> Option<u64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    let [_, d, mon, y, hms, tz] = parts[..] else {
        return None;
    };
    if !matches!(tz, "GMT" | "UTC" | "+0000" | "-0000") {
        return None;
    }
    let mo = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(mon))? as u32 + 1;
    let t: Vec<u64> = hms
        .split(':')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    let [h, mi, sec] = t[..] else { return None };
    let (y, d): (i64, u32) = (y.parse().ok()?, d.parse().ok()?);
    if !(0..=9999).contains(&y) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    let secs = u64::try_from(days).ok()? * 86_400 + h * 3600 + mi * 60 + sec;
    Some(secs * 1000)
}

/// Formats seconds in the SigV4 basic format `20260101T000000Z`.
pub fn amz_basic(secs: u64) -> String {
    let (y, mo, d, h, mi, s, _, _) = split(secs * 1000);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// Parses the SigV4 basic format `20260101T000000Z` to seconds.
pub fn parse_amz_date(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 16
        || b[8] != b'T'
        || b[15] != b'Z'
        || !s[..8]
            .bytes()
            .chain(s[9..15].bytes())
            .all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s[r].parse::<u32>().ok();
    let (y, mo, d) = (n(0..4)?, n(4..6)?, n(6..8)?);
    let (h, mi, sec) = (n(9..11)?, n(11..13)?, n(13..15)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let days = u64::try_from(days_from_civil(i64::from(y), mo, d)).ok()?;
    Some(days * 86_400 + u64::from(h) * 3600 + u64::from(mi) * 60 + u64::from(sec))
}

/// Parses ISO 8601 / RFC 3339 (`2026-01-01T00:00:00Z`, with optional
/// fraction and `+hh:mm` offset; a bare date is midnight UTC) to ms.
pub fn parse_iso8601(s: &str) -> Option<u64> {
    let s = s.trim();
    let (date, rest) = s.split_once('T').unwrap_or((s, ""));
    let dp: Vec<&str> = date.split('-').collect();
    let [y, mo, d] = dp[..] else { return None };
    let (y, mo, d): (i64, u32, u32) = (y.parse().ok()?, mo.parse().ok()?, d.parse().ok()?);
    if !(0..=9999).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let mut ms: i64 = days_from_civil(y, mo, d) * 86_400_000;
    if !rest.is_empty() {
        let (time, offset_ms) = if let Some(t) = rest.strip_suffix('Z').or(rest.strip_suffix('z')) {
            (t, 0i64)
        } else if let Some(i) = rest.rfind(['+', '-']) {
            let (t, off) = rest.split_at(i);
            let sign = if off.starts_with('-') { -1 } else { 1 };
            let (oh, om) = off[1..].split_once(':').unwrap_or((&off[1..], "0"));
            let (oh, om): (i64, i64) = (oh.parse().ok()?, om.parse().ok()?);
            if !(0..24).contains(&oh) || !(0..60).contains(&om) {
                return None;
            }
            (t, sign * (oh * 3_600_000 + om * 60_000))
        } else {
            (rest, 0)
        };
        let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
        let t: Vec<i64> = hms
            .split(':')
            .map(|x| x.parse().ok())
            .collect::<Option<_>>()?;
        let [h, mi, sec] = t[..] else { return None };
        if !(0..24).contains(&h) || !(0..60).contains(&mi) || !(0..=60).contains(&sec) {
            return None;
        }
        let frac_ms: i64 = if frac.is_empty() {
            0
        } else {
            if !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            format!("{frac:0<3}")[..3].parse().ok()?
        };
        ms += h * 3_600_000 + mi * 60_000 + sec * 1000 + frac_ms - offset_ms;
    }
    u64::try_from(ms).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        let ms = 1_767_225_600_000; // 2026-01-01T00:00:00Z, a Thursday
        assert_eq!(iso8601(ms + 1234), "2026-01-01T00:00:01.234Z");
        assert_eq!(http_date(ms), "Thu, 01 Jan 2026 00:00:00 GMT");
        assert_eq!(parse_http_date("Thu, 01 Jan 2026 00:00:00 GMT"), Some(ms));
        assert_eq!(parse_amz_date("20260101T000000Z"), Some(ms / 1000));
        assert_eq!(parse_amz_date("20261301T000000Z"), None);
        assert_eq!(parse_iso8601("2026-01-01T00:00:01.234Z"), Some(ms + 1234));
        assert_eq!(parse_iso8601("2026-01-01"), Some(ms));
        // Out-of-range fields are refused, not overflowed (found by fuzzing).
        assert_eq!(
            parse_http_date("Sun, 06 Nov 194294967296 08:49:37 GMT"),
            None
        );
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 99:49:37 GMT"), None);
        assert_eq!(parse_iso8601("99999999999999-01-01"), None);
        assert_eq!(parse_iso8601("2026-01-01T00:00:00+99999999999999:00"), None);
        assert_eq!(parse_iso8601("2026-01-01T02:00:00+02:00"), Some(ms));
        assert_eq!(amz_basic(ms / 1000 + 3661), "20260101T010101Z");
        assert_eq!(parse_http_date("Thu, 01 Jan 2026 00:00:00 -0000"), Some(ms));
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(iso8601(951_782_400_000), "2000-02-29T00:00:00.000Z");
        for days in [-1000i64, 0, 11_016, 20_454, 50_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }
}
