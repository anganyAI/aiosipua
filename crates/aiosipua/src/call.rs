//! Single-dialog call control, independent of the network runtime.
//! The application supplies a fresh Via branch for each new request,
//! maps Call-ID to calls and forwards the returned messages.
use crate::{
    dialog::{cancel, Dialog, State},
    headers::{cseq, Address, Via},
    sdp::SdpMessage,
    signaling::{self, InviteAction},
    transaction,
    wire::{Message, StartLine},
};

impl Message {
    pub fn set(&mut self, name: &str, value: &str) {
        self.headers.retain(|(k, _)| {
            !crate::wire::expand(k).eq_ignore_ascii_case(crate::wire::expand(name))
        });
        self.headers.push((name.into(), value.into()));
    }
    pub fn set_sdp(&mut self, sdp: &SdpMessage) {
        self.set("Content-Type", "application/sdp");
        self.body = sdp.to_string().into_bytes();
    }
    pub fn sdp(&self) -> Result<Option<SdpMessage>, String> {
        if self.body.is_empty() || self.first("content-type") != Some("application/sdp") {
            return Ok(None);
        }
        SdpMessage::parse(&String::from_utf8_lossy(&self.body)).map(Some)
    }
    pub fn method(&self) -> Option<&str> {
        match &self.start {
            StartLine::Request { method, .. } => Some(method),
            StartLine::Response { .. } => self.first("cseq").map(|v| cseq(v).1),
        }
    }
    pub fn sequence(&self) -> Option<i64> {
        cseq(self.first("cseq")?).0.parse().ok()
    }
}

impl Dialog {
    /// Validate a remote in-dialog request before advancing the remote CSeq.
    /// ACK and CANCEL reuse the INVITE's sequence and are handled separately.
    pub fn validate(&mut self, msg: &Message) -> Result<(), u16> {
        if msg.first("call-id") != Some(&self.call_id) || !self.tags_match(msg) {
            return Err(481);
        }
        if !matches!(msg.start, StartLine::Request { .. })
            || !msg.sequence().is_some_and(|n| self.accept_sequence(n))
        {
            return Err(500);
        }
        Ok(())
    }
    pub fn hangup(&mut self, via: &Via) -> Result<Message, &'static str> {
        if self.state != State::Confirmed {
            return Err("Cannot send BYE outside a confirmed dialog");
        }
        let msg = self.request("BYE", via)?;
        self.state = State::Terminated;
        Ok(msg)
    }
}

pub struct IncomingCall {
    pub dialog: Dialog,
    pub invite: Message,
    pub offer: Option<SdpMessage>,
    pub contact: Option<String>,
    rseq: i64,
    pending: Option<i64>,
}

impl IncomingCall {
    pub fn new(invite: Message, local_tag: &str) -> Result<Self, String> {
        if !matches!(&invite.start,StartLine::Request{method,..} if method=="INVITE")
            || !invite.missing_required().is_empty()
        {
            return Err("Expected an INVITE with all mandatory fields".into());
        }
        let dialog = Dialog::incoming(&invite, None, None, || local_tag.into())?;
        let offer = invite.sdp()?;
        Ok(Self {
            dialog,
            invite,
            offer,
            contact: None,
            rseq: 0,
            pending: None,
        })
    }
    fn response(&self, status: i64) -> Message {
        self.dialog
            .response(&self.invite, status, "", self.contact.as_deref())
    }
    pub fn trying(&self) -> Message {
        self.response(100)
    }
    pub fn ringing(&mut self, reliable: bool) -> Result<Message, &'static str> {
        if self.dialog.state != State::Early {
            return Err("Call no longer ringing");
        }
        let mut msg = self.response(180);
        if reliable {
            if self.pending.is_some() {
                return Err("A reliable provisional is already awaiting PRACK");
            }
            if !self.invite.headers.iter().any(|(k, v)| {
                (k.eq_ignore_ascii_case("supported") || k.eq_ignore_ascii_case("require"))
                    && v.split(',')
                        .any(|s| s.trim().eq_ignore_ascii_case("100rel"))
            }) {
                return Err("Caller did not advertise 100rel support");
            }
            self.rseq = self.rseq.checked_add(1).ok_or("RSeq overflow")?;
            self.pending = Some(self.rseq);
            msg.set("RSeq", &self.rseq.to_string());
            msg.set("Require", "100rel");
        }
        Ok(msg)
    }
    pub fn prack(&mut self, request: &Message) -> Result<Message, u16> {
        if request.method() != Some("PRACK")
            || !signaling::acknowledged(request.first("rack").unwrap_or_default(), self.pending)
        {
            return Err(481);
        }
        self.dialog.validate(request)?;
        self.pending = None;
        Ok(self.dialog.response(request, 200, "", None))
    }
    pub fn accept(&mut self, answer: Option<&SdpMessage>) -> Result<Message, &'static str> {
        if self.dialog.state != State::Early {
            return Err("Call no longer pending");
        }
        if self.pending.is_some() {
            return Err("Cannot accept: reliable provisional awaiting PRACK");
        }
        let mut msg = self.response(200);
        if let Some(s) = answer {
            msg.set_sdp(s)
        }
        self.dialog.state = State::Confirmed;
        Ok(msg)
    }
    pub fn reject(&mut self, status: i64, reason: &str) -> Result<Message, &'static str> {
        if !(300..=699).contains(&status) || self.dialog.state != State::Early {
            return Err("Cannot reject call");
        }
        self.dialog.state = State::Terminated;
        self.pending = None;
        Ok(self
            .dialog
            .response(&self.invite, status, reason, self.contact.as_deref()))
    }
    pub fn matches_ack(&self, msg: &Message) -> bool {
        matches!(msg.start, StartLine::Request { .. })
            && msg.method() == Some("ACK")
            && msg.first("call-id") == Some(&self.dialog.call_id)
            && msg.sequence() == self.invite.sequence()
            && self.dialog.tags_match(msg)
    }
}

pub struct OutgoingCall {
    pub dialog: Dialog,
    pub invite: Message,
    pub answer: Option<SdpMessage>,
    last_pracked: i64,
}

impl OutgoingCall {
    pub fn new(
        mut dialog: Dialog,
        via: &Via,
        offer: Option<&SdpMessage>,
    ) -> Result<Self, &'static str> {
        let mut invite = dialog.invite(via)?;
        if let Some(s) = offer {
            invite.set_sdp(s);
        }
        Ok(Self {
            dialog,
            invite,
            answer: None,
            last_pracked: 0,
        })
    }
    pub fn cancel(&mut self) -> Result<Message, &'static str> {
        if self.dialog.state != State::Early {
            return Err("Cannot cancel an established call");
        }
        let msg = cancel(&self.invite)?;
        self.dialog.state = State::Terminated;
        Ok(msg)
    }

    /// Handle an INVITE reply and return the required PRACK or ACK, if any.
    /// Authentication and Min-SE retries are explicit actions for the host.
    pub fn receive(
        &mut self,
        msg: &Message,
        via: &Via,
        can_authenticate: bool,
        retry_interval: Option<i64>,
    ) -> Result<(InviteAction, Option<Message>), String> {
        let StartLine::Response { status, .. } = msg.start else {
            return Err("Expected a response".into());
        };
        if self.dialog.state == State::Terminated
            || msg.first("call-id") != Some(&self.dialog.call_id)
            || msg.sequence() != self.invite.sequence()
            || transaction::key(&self.invite) != transaction::key(msg)
        {
            return Ok((InviteAction::Ignore, None));
        }
        let action = signaling::invite_action(
            status,
            can_authenticate,
            retry_interval,
            msg.first("min-se").unwrap_or_default(),
        );
        if self.dialog.state == State::Confirmed && action != InviteAction::Answer {
            return Ok((InviteAction::Ignore, None));
        }
        let tag = msg.first("to").map(Address::parse);
        if matches!(action, InviteAction::Ringing | InviteAction::Answer) {
            if let Some(v) = tag.as_ref().and_then(Address::tag) {
                if !self.dialog.remote_tag.is_empty() && self.dialog.remote_tag != v {
                    return Ok((InviteAction::Ignore, None));
                }
                self.dialog.remote_tag = v.into();
            }
        }
        let seq = self.invite.sequence().ok_or("Missing INVITE sequence")?;
        let request = match action {
            InviteAction::Ringing => {
                if let Some((n, rack)) = signaling::prack(
                    msg.first("rseq").unwrap_or_default(),
                    self.last_pracked,
                    seq,
                ) {
                    let mut prack = self.dialog.request("PRACK", via)?;
                    prack.set("RAck", &rack);
                    self.last_pracked = n;
                    Some(prack)
                } else {
                    None
                }
            }
            InviteAction::Answer => {
                self.answer = msg.sdp()?;
                self.dialog.state = State::Confirmed;
                Some(self.dialog.ack(via, seq))
            }
            InviteAction::Reject => {
                self.dialog.state = State::Terminated;
                None
            }
            _ => None,
        };
        Ok((action, request))
    }
}
