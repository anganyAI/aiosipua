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
