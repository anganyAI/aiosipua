"""Real UDP calls with an independent Rust caller and callee."""

import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest

from aiosipua.incoming_call import IncomingCall
from aiosipua.sdp import build_sdp, negotiate_sdp
from aiosipua.transport import UdpSipTransport
from aiosipua.uac import SipUAC
from aiosipua.uas import SipUAS


@asynccontextmanager
async def _peer(*args: str) -> AsyncIterator[tuple[str, int]]:
    peer = os.environ.get("AIOSIPUA_TEST_PEER")
    if not peer:
        pytest.skip("Run make interop to build the independent Rust peer")
    process = await asyncio.create_subprocess_exec(peer, *args, stdout=asyncio.subprocess.PIPE)
    try:
        assert process.stdout is not None
        async with asyncio.timeout(8):
            port = await process.stdout.readline()
            assert port, "Rust peer failed to bind"
            yield "127.0.0.1", int(port)
            assert await process.wait() == 0
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


@pytest.mark.asyncio
async def test_rust_callee_requires_prack_and_checks_ack() -> None:
    transport = UdpSipTransport(local_addr=("127.0.0.1", 0))
    uac = SipUAC(transport)
    caller = SipUAS(transport, uac=uac)
    await caller.start()
    try:
        async with _peer() as peer:
            call = uac.send_invite(
                "sip:a@localhost",
                "sip:b@localhost",
                peer,
                build_sdp("127.0.0.1", 40000, 8, "PCMA"),
                session_expires=90,
            )
            await call.wait_answered(timeout=4)
            assert call.sdp_answer is not None
            assert call.sdp_answer.rtp_address == ("127.0.0.1", 40002)
            assert call.dialog.remote_tag == "loopback-b"
            bye = call.hangup(uac)
            assert bye is not None
            assert bye.get_header("cseq") == "3 BYE"
    finally:
        uac.close()
        await caller.stop()


@pytest.mark.asyncio
async def test_rust_caller_receives_answer_and_hangs_up() -> None:
    transport = UdpSipTransport(local_addr=("127.0.0.1", 0))
    callee = SipUAS(transport)
    ended: list[str] = []

    def incoming(call: IncomingCall) -> None:
        assert call.sdp_offer is not None
        call.ringing()
        answer, pt = negotiate_sdp(call.sdp_offer, "127.0.0.1", 40002)
        assert pt == 0
        call.accept(answer)

    callee.on_invite = incoming
    callee.on_bye = lambda call, _request: ended.append(call.call_id)
    await callee.start()
    try:
        assert transport._udp_transport is not None
        port = transport._udp_transport.get_extra_info("socket").getsockname()[1]
        async with _peer(str(port)):
            pass
        assert ended == ["test@localhost"]
        assert not callee.active_calls
    finally:
        await callee.stop()
