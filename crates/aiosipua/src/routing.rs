//! SIP response routing, independent of socket I/O.
use crate::headers::{param, Via};
use crate::wire::{expand, Message};

impl Via {
    fn set(&mut self, key: &str, value: &str) {
        if let Some((_, v)) = self.params.iter_mut().rev().find(|(k, _)| k == key) {
            *v = Some(value.into());
        } else {
            self.params.push((key.into(), Some(value.into())));
        }
    }
    pub fn stamp(&mut self, host: &str, port: i64) -> bool {
        let requested = self
            .params
            .iter()
            .rev()
            .find(|(k, _)| k == "rport")
            .is_some_and(|(_, p)| p.as_deref().unwrap_or_default().is_empty());
        if self.host == host && !requested {
            return false;
        }
        self.set("received", host);
        if requested {
            self.set("rport", &port.to_string());
        }
        true
    }
    pub fn destination(&self) -> (&str, i64) {
        let host = param(&self.params, "received")
            .filter(|v| !v.is_empty())
            .unwrap_or(&self.host);
        let port = param(&self.params, "rport")
            .and_then(|v| v.trim().parse().ok())
            .or(self.port.filter(|p| *p != 0))
            .unwrap_or(5060);
        (host, port)
    }
}

pub fn stamped(raw: &str, host: &str, port: i64) -> Option<String> {
    let mut via = Via::parse(raw);
    via.stamp(host, port).then(|| via.to_string())
}

impl Message {
    pub fn stamp_via(&mut self, host: &str, port: i64) {
        if let Some((_, v)) = self
            .headers
            .iter_mut()
            .find(|(k, _)| expand(k).eq_ignore_ascii_case("via"))
        {
            if let Some(updated) = stamped(v, host, port) {
                *v = updated;
            }
        }
    }
    pub fn response_destination(&self) -> Option<(String, i64)> {
        let via = Via::parse(self.first("via")?);
        let (host, port) = via.destination();
        Some((host.into(), port))
    }
}
