//! Signaling decisions. Retransmission clocks, callbacks and network I/O
//! belong to the host application.
use crate::dialog::default_reason;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteAction {
    Ignore,
    Trying,
    Ringing,
    Answer,
    RetryInterval(i64),
    Authenticate,
    Reject,
}
pub fn invite_action(
    status: i64,
    auth_available: bool,
    requested: Option<i64>,
    minimum: &str,
) -> InviteAction {
    match status {
        100 => InviteAction::Trying,
        180 | 183 => InviteAction::Ringing,
        200..=299 => InviteAction::Answer,
        401 | 407 if auth_available => InviteAction::Authenticate,
        422 => requested
            .filter(|v| *v != 0)
            .and_then(|previous| minimum.trim().parse::<i64>().ok().filter(|v| *v > previous))
            .map_or(InviteAction::Reject, InviteAction::RetryInterval),
        300..=699 => InviteAction::Reject,
        _ => InviteAction::Ignore,
    }
}

pub fn prack(rseq: &str, last: i64, invite_seq: i64) -> Option<(i64, String)> {
    let n = rseq.trim().parse::<i64>().ok()?;
    (n > last).then(|| (n, format!("{n} {invite_seq} INVITE")))
}

pub fn acknowledged(rack: &str, pending: Option<i64>) -> bool {
    pending.is_some() && rack.split_whitespace().next().and_then(|s| s.parse().ok()) == pending
}

pub fn sipfrag(text: &str) -> (i64, String) {
    let line = text.trim().lines().next().unwrap_or_default();
    let Some((version, rest)) = line.split_once(char::is_whitespace) else {
        return (0, String::new());
    };
    if !version.to_ascii_uppercase().starts_with("SIP/") {
        return (0, String::new());
    }
    let rest = rest.trim_start();
    let (code, reason) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    code.parse()
        .map_or_else(|_| (0, String::new()), |s| (s, reason.trim_start().into()))
}

pub fn transfer_status(status: i64, reason: &str, done: Option<bool>) -> (&'static str, String) {
    let reason = if reason.is_empty() {
        default_reason(status)
    } else {
        reason
    };
    let state = if done.unwrap_or(status >= 200) {
        "terminated;reason=noresource"
    } else {
        "active;expires=60"
    };
    (state, format!("SIP/2.0 {status} {reason}\r\n"))
}

#[derive(Clone, Copy, Debug)]
pub struct Retransmit {
    interval: f64,
    cap: f64,
    remaining: f64,
}
impl Default for Retransmit {
    fn default() -> Self {
        use crate::transaction::{T1, T2, TIMER_H};
        Self::new(T1, T2, TIMER_H)
    }
}
impl Retransmit {
    pub fn new(interval: f64, cap: f64, timeout: f64) -> Self {
        Self {
            interval,
            cap,
            remaining: timeout,
        }
    }
}
impl Iterator for Retransmit {
    type Item = f64;
    fn next(&mut self) -> Option<f64> {
        let interval = self.interval;
        if self.remaining <= 0.
            || interval <= 0.
            || !self.remaining.is_finite()
            || !interval.is_finite()
            || self.remaining - interval == self.remaining
        {
            return None;
        }
        self.remaining -= interval;
        self.interval = (interval * 2.).min(self.cap);
        Some(interval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_only_on_increased_interval_and_new_reliable_responses() {
        assert_eq!(
            invite_action(422, false, Some(90), "180"),
            InviteAction::RetryInterval(180)
        );
        assert_eq!(invite_action(422, false, None, "180"), InviteAction::Reject);
        assert_eq!(prack("7", 6, 1), Some((7, "7 1 INVITE".into())));
        assert_eq!(prack("7", 7, 1), None);
        assert_eq!(
            Retransmit::default().take(5).collect::<Vec<_>>(),
            vec![0.5, 1., 2., 4., 4.]
        );
    }
}
