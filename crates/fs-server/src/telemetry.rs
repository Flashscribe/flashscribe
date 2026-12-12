//! Anonymous usage telemetry: off unless the operator opts in.
//!
//! | Variable | Meaning |
//! |---|---|
//! | `FLASHSCRIBE_TELEMETRY` | `on` to send reports (default `off`) |
//! | `FLASHSCRIBE_TELEMETRY_URL` | the collector reports are POSTed to (required with `on`) |
//! | `FLASHSCRIBE_TELEMETRY_INTERVAL` | seconds between reports (default 86400) |
//!
//! The report is built by `fs_s3::handler::telemetry` and printed, with or
//! without sending, by `fsc admin telemetry show`. In a cluster only the
//! coordinator sends, so a deployment reports once.

use std::time::Duration;

/// Telemetry settings: `None` when off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Where reports go.
    pub endpoint: String,
    /// Seconds between reports.
    pub interval_s: u64,
}

fn truthy(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1" | "yes")
}

/// Reads the settings through `get` (the environment, in the server).
pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Option<Config>, String> {
    let on = get("FLASHSCRIBE_TELEMETRY").is_some_and(|v| truthy(v.trim()));
    if !on {
        return Ok(None);
    }
    let endpoint = get("FLASHSCRIBE_TELEMETRY_URL")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or("FLASHSCRIBE_TELEMETRY=on needs FLASHSCRIBE_TELEMETRY_URL (the collector to send reports to)")?;
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err(format!(
            "FLASHSCRIBE_TELEMETRY_URL must be an http(s) URL, not {endpoint:?}"
        ));
    }
    let interval_s = match get("FLASHSCRIBE_TELEMETRY_INTERVAL") {
        None => 86_400,
        Some(v) => v
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                format!("FLASHSCRIBE_TELEMETRY_INTERVAL: {v:?} is not a number of seconds")
            })?,
    };
    Ok(Some(Config {
        endpoint,
        interval_s,
    }))
}

/// How long to wait before the first report: a minute, or the interval if
/// shorter, so a server that starts and stops at once sends nothing.
pub fn first_delay(cfg: &Config) -> Duration {
    Duration::from_secs(cfg.interval_s.min(60))
}

/// POSTs one report.
pub fn send(cfg: &Config, report: &serde_json::Value) -> Result<(), String> {
    let tls = crate::notify::tls::Tls::new(&crate::notify::tls::TlsOpts::default())?;
    tls.agent(Duration::from_secs(10))
        .post(&cfg.endpoint)
        .set("content-type", "application/json")
        .set(
            "user-agent",
            concat!("flashscribe/", env!("CARGO_PKG_VERSION")),
        )
        .send_string(&report.to_string())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> Result<Option<Config>, String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        from_env(|k| m.get(k).cloned())
    }

    #[test]
    fn off_unless_turned_on() {
        assert_eq!(cfg(&[]), Ok(None));
        assert_eq!(
            cfg(&[("FLASHSCRIBE_TELEMETRY_URL", "https://x/r")]),
            Ok(None)
        );
        assert_eq!(cfg(&[("FLASHSCRIBE_TELEMETRY", "off")]), Ok(None));
    }

    #[test]
    fn on_needs_a_url_and_reads_the_interval() {
        assert!(cfg(&[("FLASHSCRIBE_TELEMETRY", "on")]).is_err());
        assert!(
            cfg(&[
                ("FLASHSCRIBE_TELEMETRY", "on"),
                ("FLASHSCRIBE_TELEMETRY_URL", "ftp://x")
            ])
            .is_err()
        );
        let c = cfg(&[
            ("FLASHSCRIBE_TELEMETRY", "on"),
            ("FLASHSCRIBE_TELEMETRY_URL", "https://t.example/r"),
        ])
        .unwrap_or_default()
        .unwrap_or_else(|| panic!("telemetry should be on"));
        assert_eq!(c.interval_s, 86_400);
        assert_eq!(first_delay(&c), Duration::from_secs(60));
        let c = cfg(&[
            ("FLASHSCRIBE_TELEMETRY", "true"),
            ("FLASHSCRIBE_TELEMETRY_URL", "http://127.0.0.1:1/r"),
            ("FLASHSCRIBE_TELEMETRY_INTERVAL", "5"),
        ])
        .unwrap_or_default()
        .unwrap_or_else(|| panic!("telemetry should be on"));
        assert_eq!(first_delay(&c), Duration::from_secs(5));
        assert!(
            cfg(&[
                ("FLASHSCRIBE_TELEMETRY", "on"),
                ("FLASHSCRIBE_TELEMETRY_URL", "https://x"),
                ("FLASHSCRIBE_TELEMETRY_INTERVAL", "0")
            ])
            .is_err()
        );
    }
}
