//! A local-only interoperability peer. No Python interpreter or async runtime.
use aiosipua::{
    call::{IncomingCall, OutgoingCall},
    dialog::{via, Dialog},
    sdp::{Audio, Codec, Session},
    signaling::InviteAction,
    wire::{Message, StartLine},
};
use std::{
    env,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn receive(socket: &UdpSocket) -> Result<(Message, SocketAddr)> {
    let mut buffer = [0u8; 65536];
    let (len, peer) = socket.recv_from(&mut buffer)?;
    assert!(peer.ip().is_loopback());
    let mut msg = Message::parse(&buffer[..len])?;
    if matches!(msg.start, StartLine::Request { .. }) {
        msg.stamp_via(&peer.ip().to_string(), peer.port().into());
    }
    Ok((msg, peer))
}

fn reply(socket: &UdpSocket, peer: SocketAddr, msg: Message) -> Result<()> {
    assert_eq!(
        msg.response_destination(),
        Some((peer.ip().to_string(), peer.port().into()))
    );
    socket.send_to(&msg.encode()?, peer)?;
    Ok(())
}

fn callee(socket: &UdpSocket) -> Result<()> {
    let (invite, peer) = receive(socket)?;
    assert_eq!(invite.first("session-expires"), Some("90"));
    let mut call = IncomingCall::new(invite, "loopback-b")?;
    let offer = call.offer.as_ref().ok_or("missing offer")?;
    assert_eq!(offer.rtp_address("audio"), Some(("127.0.0.1", 40000)));
    let session = Session::new("127.0.0.1", "42");
    let negotiated = session.negotiate(offer, Some(&Audio::new(40002)), None)?;
    assert_eq!(negotiated.audio, Some(8));
    reply(socket, peer, call.trying())?;
    reply(socket, peer, call.ringing(true)?)?;
    let (prack, source) = receive(socket)?;
    assert_eq!(source, peer);
    assert_eq!(prack.first("rack"), Some("1 1 INVITE"));
    reply(
        socket,
        peer,
        call.prack(&prack)
            .map_err(|s| format!("PRACK rejected ({s})"))?,
    )?;
    reply(socket, peer, call.accept(Some(&negotiated.answer))?)?;
    let (ack, source) = receive(socket)?;
    assert_eq!(source, peer);
    assert!(call.matches_ack(&ack));
    let (bye, source) = receive(socket)?;
    assert_eq!(source, peer);
    assert_eq!(bye.method(), Some("BYE"));
    call.dialog
        .validate(&bye)
        .map_err(|s| format!("BYE rejected ({s})"))?;
    reply(socket, peer, call.dialog.response(&bye, 200, "", None))
}

fn caller(socket: &UdpSocket, port: u16) -> Result<()> {
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let host = "127.0.0.1";
    let local = socket.local_addr()?.port().into();
    let dialog = Dialog::outgoing(
        "test@localhost",
        "loopback-a",
        "sip:a@localhost",
        "sip:b@localhost",
    );
    let offer = Session::new(host, "43").audio_offer(40000, &Codec::new(0, "PCMU", 8000), 101, 20);
    let route = |branch: &str| via(host, local, "UDP", branch);
    let mut call = OutgoingCall::new(dialog, &route("z9hG4bKinvite"), Some(&offer))?;
    socket.send_to(&call.invite.encode()?, peer)?;
    for expected in [
        InviteAction::Trying,
        InviteAction::Ringing,
        InviteAction::Answer,
    ] {
        let (msg, source) = receive(socket)?;
        assert_eq!(source, peer);
        let (action, out) = call.receive(&msg, &route("z9hG4bKack"), false, None)?;
        assert_eq!(action, expected);
        if let Some(ack) = out {
            socket.send_to(&ack.encode()?, peer)?;
        }
    }
    let answer = call.answer.as_ref().ok_or("missing answer")?;
    assert_eq!(answer.rtp_address("audio"), Some((host, 40002)));
    let bye = call.dialog.hangup(&route("z9hG4bKbye"))?;
    socket.send_to(&bye.encode()?, peer)?;
    let (response, source) = receive(socket)?;
    assert_eq!(source, peer);
    assert!(matches!(
        response.start,
        StartLine::Response { status: 200, .. }
    ));
    assert_eq!(response.method(), Some("BYE"));
    Ok(())
}

fn main() -> Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    println!("{}", socket.local_addr()?.port());
    match env::args().nth(1) {
        Some(port) => caller(&socket, port.parse()?),
        None => callee(&socket),
    }
}
