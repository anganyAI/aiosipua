//! Session expiration and the choice of refresh method.
pub fn parse(value: &str) -> (i64, Option<String>) {
    let mut parts = value.split(';').map(str::trim);
    let Some(interval) = parts.next().and_then(|s| s.parse().ok()) else {
        return (0, None);
    };
    let refresher = parts
        .rev()
        .filter_map(|s| s.split_once('='))
        .find(|(k, _)| k.eq_ignore_ascii_case("refresher"))
        .map(|(_, v)| v.trim().to_lowercase());
    (interval, refresher)
}
pub fn watchdog_delay(interval: f64) -> f64 {
    (interval - (interval / 3.).min(32.)).max(0.)
}
pub fn peer_allows_update(allow: &[String]) -> bool {
    allow.is_empty()
        || allow
            .iter()
            .any(|v| v.trim().eq_ignore_ascii_case("update"))
}

/// A rejected interval carries the required Min-SE for a 422 response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agreement {
    pub interval: i64,
    pub uas_refreshes: bool,
}

pub fn negotiate(
    value: &str,
    default: i64,
    minimum: i64,
    allow: &[String],
) -> Result<Agreement, i64> {
    let (interval, role) = if value.is_empty() {
        (default, None)
    } else {
        parse(value)
    };
    if interval > 0 && interval < minimum {
        return Err(minimum);
    }
    Ok(Agreement {
        interval: if interval > 0 { interval } else { default },
        uas_refreshes: role.as_deref() != Some("uac") && peer_allows_update(allow),
    })
}
impl Agreement {
    pub fn header(self) -> String {
        format!(
            "{};refresher={}",
            self.interval,
            if self.uas_refreshes { "uas" } else { "uac" }
        )
    }
}
