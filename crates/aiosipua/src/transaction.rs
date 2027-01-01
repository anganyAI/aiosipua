//! Transaction matching and lazy expiration. All times are monotonic seconds
//! supplied by the caller, so the same logic runs in any async runtime.
use crate::{
    headers::cseq,
    wire::{Message, StartLine},
};
use std::collections::HashMap;

pub const T1: f64 = 0.5;
pub const T2: f64 = 4.0;
pub const TIMER_H: f64 = 64.0 * T1;
pub const PROCEEDING_MAX: f64 = 300.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Trying,
    Proceeding,
    Completed,
    Terminated,
}
impl State {
    pub fn after(method: &str, status: i64) -> Option<Self> {
        match status {
            100..=199 => Some(Self::Proceeding),
            200..=299 if method != "INVITE" => Some(Self::Terminated),
            200..=699 => Some(Self::Completed),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trying => "trying",
            Self::Proceeding => "proceeding",
            Self::Completed => "completed",
            Self::Terminated => "terminated",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Expiry {
    pub linger: f64,
    pub proceeding_max: f64,
}

impl Default for Expiry {
    fn default() -> Self {
        Self {
            linger: TIMER_H,
            proceeding_max: PROCEEDING_MAX,
        }
    }
}

impl Expiry {
    pub fn expired(self, proceeding: bool, age: f64) -> bool {
        age > if proceeding {
            self.proceeding_max
        } else {
            self.linger
        }
    }
}

pub fn branch(via: &str) -> Option<&str> {
    via.split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| k.eq_ignore_ascii_case("branch"))
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
}

pub type Key = (String, String);
pub fn key(msg: &Message) -> Option<Key> {
    let branch = branch(msg.first("via")?)?;
    let method = match &msg.start {
        StartLine::Request { method, .. } => method.as_str(),
        StartLine::Response { .. } => cseq(msg.first("cseq")?).1,
    };
    (!method.is_empty()).then(|| (branch.into(), method.into()))
}

pub struct Transaction {
    pub request: Message,
    pub response: Option<Message>,
    pub state: State,
    pub updated_at: f64,
}
impl Transaction {
    pub fn update(&mut self, response: Message, now: f64) -> Result<(), &'static str> {
        let StartLine::Response { status, .. } = response.start else {
            return Err("Expected a response");
        };
        let StartLine::Request { method, .. } = &self.request.start else {
            return Err("Expected a request");
        };
        if key(&response) != key(&self.request) {
            return Err("Mismatched transaction");
        }
        if let Some(state) = State::after(method, status) {
            self.state = state;
        }
        self.updated_at = now;
        self.response = Some(response);
        Ok(())
    }
    pub fn terminate(&mut self, now: f64) {
        self.state = State::Terminated;
        self.updated_at = now;
    }
}

#[derive(Default)]
pub struct TransactionLayer {
    pub expiry: Expiry,
    client: HashMap<Key, Transaction>,
    server: HashMap<Key, Transaction>,
}

impl TransactionLayer {
    fn insert(
        &mut self,
        request: Message,
        now: f64,
        server: bool,
    ) -> Result<&mut Transaction, &'static str> {
        if !matches!(request.start, StartLine::Request { .. }) {
            return Err("Expected a request");
        }
        let key = key(&request).ok_or("Request has no Via branch parameter")?;
        self.prune_expired(now);
        let map = if server {
            &mut self.server
        } else {
            &mut self.client
        };
        let txn = Transaction {
            request,
            response: None,
            state: State::Trying,
            updated_at: now,
        };
        Ok(match map.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut e) => {
                e.insert(txn);
                e.into_mut()
            }
            std::collections::hash_map::Entry::Vacant(e) => e.insert(txn),
        })
    }
    pub fn create_client(
        &mut self,
        request: Message,
        now: f64,
    ) -> Result<&mut Transaction, &'static str> {
        self.insert(request, now, false)
    }
    pub fn create_server(
        &mut self,
        request: Message,
        now: f64,
    ) -> Result<&mut Transaction, &'static str> {
        self.insert(request, now, true)
    }
    pub fn match_request(&self, request: &Message) -> Option<&Transaction> {
        if !matches!(request.start, StartLine::Request { .. }) {
            return None;
        }
        self.server.get(&key(request)?)
    }
    pub fn get_server(&mut self, branch: &str, method: &str) -> Option<&mut Transaction> {
        self.server.get_mut(&(branch.into(), method.into()))
    }
    pub fn match_response(&mut self, response: Message, now: f64) -> Option<&mut Transaction> {
        let txn = self.client.get_mut(&key(&response)?)?;
        txn.update(response, now).ok()?;
        Some(txn)
    }
    pub fn remove(&mut self, key: &Key) {
        self.client.remove(key);
        self.server.remove(key);
    }
    fn prune(&mut self, keep: impl Fn(&Transaction) -> bool) -> usize {
        let count = self.client.len() + self.server.len();
        self.client.retain(|_, v| keep(v));
        self.server.retain(|_, v| keep(v));
        count - self.client.len() - self.server.len()
    }
    pub fn prune_expired(&mut self, now: f64) -> usize {
        let expiry = self.expiry;
        self.prune(|v| !expiry.expired(v.state == State::Proceeding, now - v.updated_at))
    }
    pub fn prune_terminated(&mut self) -> usize {
        self.prune(|v| v.state != State::Terminated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancel_and_invite_on_one_branch_expire_independently() {
        let mut tx = TransactionLayer::default();
        for method in ["INVITE", "CANCEL"] {
            let text = format!("{method} sip:x SIP/2.0\r\nVia: SIP/2.0/UDP x;branch=b\r\n\r\n");
            tx.create_client(Message::parse(text.as_bytes()).unwrap(), 0.0)
                .unwrap();
        }
        let response = Message::parse(
            b"SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP x;branch=b\r\nCSeq: 1 INVITE\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            tx.match_response(response, 1.).unwrap().state,
            State::Proceeding
        );
        assert_eq!(tx.prune_expired(33.), 1);
        assert_eq!(tx.prune_expired(302.), 1);
    }
}
