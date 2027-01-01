//! REGISTER requests and binding lifetime decisions. The host schedules
//! refresh/expiry and supplies a new branch for each request.
use crate::{
    dialog::Dialog,
    headers::{bracket, param, Address, SipUri, Via},
    wire::Message,
};

#[derive(Clone, Debug)]
pub struct Registration {
    pub aor: String,
    pub contact: String,
    pub registrar: String,
    pub call_id: String,
    pub tag: String,
    pub cseq: i64,
}

pub fn targets(aor: &str, host: &str, port: i64) -> (String, String) {
    let uri = SipUri::parse(aor);
    let user = uri
        .user
        .filter(|u| !u.is_empty())
        .map(|u| format!("{u}@"))
        .unwrap_or_default();
    (
        format!("sip:{user}{}:{port}", bracket(host)),
        format!("sip:{}", uri.host),
    )
}

impl Registration {
    pub fn new(aor: &str, host: &str, port: i64, id: &str, tag: &str) -> Self {
        let (contact, registrar) = targets(aor, host, port);
        Self {
            aor: aor.into(),
            contact,
            registrar,
            call_id: id.into(),
            tag: tag.into(),
            cseq: 0,
        }
    }
    pub fn request(&mut self, via: &Via, expires: i64) -> Result<Message, &'static str> {
        let mut dialog = Dialog::outgoing(&self.call_id, &self.tag, &self.aor, &self.aor);
        dialog.remote_target.clone_from(&self.registrar);
        dialog.local_cseq = self.cseq;
        let mut request = dialog.request("REGISTER", via)?;
        self.cseq = dialog.local_cseq;
        request
            .headers
            .push(("Contact".into(), format!("<{}>", self.contact)));
        request
            .headers
            .push(("Expires".into(), expires.to_string()));
        Ok(request)
    }
}

pub fn granted(contacts: &[String], expires: Option<&str>, requested: i64) -> i64 {
    contacts
        .iter()
        .find_map(|v| {
            param(&Address::parse(v).params, "expires")?
                .trim()
                .parse()
                .ok()
        })
        .or_else(|| expires?.trim().parse().ok())
        .unwrap_or(requested)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Pending,
    Success,
    Authenticate,
    Retry(i64),
    Fail,
}

pub fn decide(
    status: i64,
    can_authenticate: bool,
    requested: i64,
    retried: bool,
    minimum: &str,
) -> Decision {
    match status {
        ..200 => Decision::Pending,
        200..=299 => Decision::Success,
        401 | 407 if can_authenticate => Decision::Authenticate,
        423 if !retried => minimum
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|v| *v > requested)
            .map_or(Decision::Fail, Decision::Retry),
        _ => Decision::Fail,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn contact_wins_and_423_is_bounded() {
        let contacts = vec!["<sip:a@test>;expires=90".into()];
        assert_eq!(granted(&contacts, Some("60"), 30), 90);
        assert_eq!(decide(423, false, 30, false, "60"), Decision::Retry(60));
        assert_eq!(decide(423, false, 60, true, "90"), Decision::Fail);
        let mut reg = Registration::new("sip:a@example.net", "::1", 5070, "c", "t");
        let via = crate::dialog::via("::1", 5070, "UDP", "b");
        let first = reg.request(&via, 300).unwrap();
        assert_eq!(first.first("Contact"), Some("<sip:a@[::1]:5070>"));
        assert_eq!(
            reg.request(&via, 0).unwrap().first("CSeq"),
            Some("2 REGISTER")
        );
    }
}
