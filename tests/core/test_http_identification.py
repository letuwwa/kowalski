import asyncio
import base64
import shutil
import ssl
import subprocess
from unittest.mock import AsyncMock, Mock

import pytest

from core.services.http import MAX_HEADER_BYTES, identify_http


@pytest.mark.parametrize(
    "response,status,code,error",
    [
        (b"HTTP/1.1 200 OK\r\nServer: Local/1\r\n\r\n", "identified", 200, None),
        (b"HTTP/1.0 405 Method Not Allowed\r\n\r\n", "identified", 405, None),
        (
            b"HTTP/1.1 302 Found\r\nLocation: http://outside.test/\r\n\r\n",
            "identified",
            302,
            None,
        ),
        (b"HTTP/1.1 100 Continue\r\n\r\n", "unidentified", None, "Provisional"),
        (b"SSH-2.0-Test\r\n\r\n", "unidentified", None, "status line"),
        (b"HTTP/1.1 200 OK\r\nBad header\r\n\r\n", "unidentified", None, "header"),
        (
            b"HTTP/1.1 200 OK\r\nServer: bad\x00\r\n\r\n",
            "unidentified",
            None,
            "Control",
        ),
        (b"HTTP/1.1 200 OK\r\n Server: folded\r\n\r\n", "unidentified", None, "header"),
        (b"HTTP/1.1 200 OK\r\n", "unidentified", None, "Incomplete"),
        (b"x" * (MAX_HEADER_BYTES + 100), "unidentified", None, "limit"),
        (
            b"HTTP/1.1 200 OK\r\nServer: A\r\nsErVeR: B\r\n\r\nbody",
            "identified",
            200,
            None,
        ),
    ],
    ids=[
        "http11",
        "http10-error-status",
        "redirect",
        "provisional",
        "non-http",
        "malformed-header",
        "control-byte",
        "folded-header",
        "incomplete",
        "oversized",
        "duplicate-server-and-body",
    ],
)
def test_local_response_parsing_and_bounded_evidence(response, status, code, error):
    async def scenario():
        received = []

        async def serve(reader, writer):
            try:
                received.append(await reader.readuntil(b"\r\n\r\n"))
                for offset in range(0, len(response), 113):
                    writer.write(response[offset : offset + 113])
                    await writer.drain()
                    await asyncio.sleep(0)
            except ConnectionError:
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionError:
                    pass

        async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            row = await identify_http(
                "127.0.0.1",
                port,
                target="web.example.test",
                allowed_targets=("127.0.0.1",),
                timeout=1,
            )
        assert row.status == status
        assert row.http_status == code
        evidence = base64.b64decode(row.evidence_base64)
        assert len(evidence) <= MAX_HEADER_BYTES
        assert response.startswith(evidence)
        assert len(received) == 1
        assert received[0].startswith(b"HEAD / HTTP/1.1\r\n")
        assert f"Host: web.example.test:{port}\r\n".encode() in received[0]
        assert row.tls_established is None
        if error:
            assert error in row.error
        else:
            assert row.protocol == "http"
            assert row.confidence == "high"
            assert row.error is None
            assert evidence.endswith(b"\r\n\r\n")
            assert row.to_dict()["http_status"] == code
        if code == 302:
            assert row.http_location == "http://outside.test/"
        if response.endswith(b"body"):
            assert row.advertised_software == "A, B"
            assert b"body" not in evidence

    asyncio.run(scenario())


def test_timeout_cancellation_and_partial_evidence():
    async def scenario():
        disconnected = asyncio.Queue()
        ready = asyncio.Queue()

        async def serve(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\n")
                await writer.drain()
                ready.put_nowait(True)
                await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()
                disconnected.put_nowait(True)

        async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            kwargs = {"target": "127.0.0.1", "allowed_targets": ("127.0.0.1",)}
            row = await identify_http("127.0.0.1", port, timeout=0.05, **kwargs)
            assert row.status == "timeout"
            assert base64.b64decode(row.evidence_base64) == b"HTTP/1.1 200 OK\r\n"
            await asyncio.wait_for(disconnected.get(), 1)
            await ready.get()
            task = asyncio.create_task(
                identify_http("127.0.0.1", port, timeout=10, **kwargs)
            )
            await asyncio.wait_for(ready.get(), 1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await asyncio.wait_for(disconnected.get(), 1)

    asyncio.run(scenario())


@pytest.fixture
def tls_contexts(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl is needed to generate a disposable local TLS certificate")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    client = ssl.create_default_context(cafile=str(cert))
    return server, client


def test_tls_verification_sni_host_and_pinned_ip(tls_contexts, monkeypatch):
    server_context, client_context = tls_contexts
    sni_names = []
    server_context.set_servername_callback(
        lambda connection, name, ctx: sni_names.append(name)
    )

    async def scenario():
        async def serve(reader, writer):
            try:
                request = await reader.readuntil(b"\r\n\r\n")
                assert b"Host: localhost:" in request
                writer.write(
                    b"HTTP/1.1 200 OK\r\nServer: SecureLocal/1\r\n\r\nignored body"
                )
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        async with await asyncio.start_server(
            serve, "127.0.0.1", 0, ssl=server_context
        ) as server:
            port = server.sockets[0].getsockname()[1]
            monkeypatch.setattr(
                "socket.getaddrinfo", Mock(side_effect=AssertionError("Unexpected DNS"))
            )
            kwargs = {
                "target": "localhost",
                "allowed_targets": ("127.0.0.1",),
                "tls": True,
                "timeout": 1,
            }
            untrusted = await identify_http("127.0.0.1", port, **kwargs)
            assert untrusted.status == "error"
            assert untrusted.tls_established is False
            assert "certificate" in untrusted.error
            trusted = await identify_http(
                "127.0.0.1", port, ssl_context=client_context, **kwargs
            )
            assert trusted.protocol == "https"
            assert trusted.tls_established is True
            assert trusted.advertised_software == "SecureLocal/1"
            assert b"ignored body" not in base64.b64decode(trusted.evidence_base64)
            wrong_name = await identify_http(
                "127.0.0.1",
                port,
                ssl_context=client_context,
                **{**kwargs, "target": "wrong.test"},
            )
            assert wrong_name.status == "error"
        assert sni_names == ["localhost", "localhost", "wrong.test"]

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "overrides",
    [
        {"ip_address": "127.0.0.2"},
        {"ip_address": "web.test"},
        {"port": True},
        {"port": 0},
        {"timeout": float("inf")},
        {"timeout": float("nan")},
        {"timeout": False},
        {"timeout": 0},
        {"tls": "yes"},
        {"target": "web.test\r\nInjected: yes"},
    ],
)
def test_invalid_probe_never_connects(monkeypatch, overrides):
    connect = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", connect)
    kwargs = {
        "ip_address": "127.0.0.1",
        "port": 80,
        "target": "localhost",
        "allowed_targets": ("127.0.0.1",),
        "timeout": 1,
    }
    with pytest.raises(ValueError):
        asyncio.run(identify_http(**{**kwargs, **overrides}))
    connect.assert_not_awaited()


def test_insecure_context_rejected_before_connecting(monkeypatch):
    connect = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", connect)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    for tls in (False, True):
        with pytest.raises(ValueError):
            asyncio.run(
                identify_http(
                    "127.0.0.1",
                    443,
                    target="localhost",
                    tls=tls,
                    ssl_context=context,
                    allowed_targets=("127.0.0.1",),
                    timeout=1,
                )
            )
    connect.assert_not_awaited()


def test_refused_connection_is_probe_error():
    async def scenario():
        server = await asyncio.start_server(
            lambda reader, writer: writer.close(), "127.0.0.1", 0
        )
        port = server.sockets[0].getsockname()[1]
        server.close()
        await server.wait_closed()
        row = await identify_http(
            "127.0.0.1",
            port,
            target="localhost",
            allowed_targets=("127.0.0.1",),
            timeout=1,
        )
        assert row.status == "error"
        assert row.protocol is None
        assert row.evidence_base64 == ""

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "tls,port,authority",
    [
        (False, 80, "example.test"),
        (True, 443, "example.test"),
        (False, 8000, "example.test:8000"),
    ],
)
def test_request_authority_and_close_failure(monkeypatch, tls, port, authority):
    reader = Mock()
    reader.read = AsyncMock(return_value=b"HTTP/1.1 200 OK\r\n\r\n")
    writer = Mock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock(side_effect=OSError("Peer reset"))
    connect = AsyncMock(return_value=(reader, writer))
    monkeypatch.setattr(asyncio, "open_connection", connect)
    row = asyncio.run(
        identify_http(
            "127.0.0.1",
            port,
            target="Example.Test.",
            tls=tls,
            allowed_targets=("127.0.0.1",),
            timeout=1,
        )
    )
    assert row.status == "identified"
    assert f"Host: {authority}\r\n".encode() in writer.write.call_args.args[0]
    writer.close.assert_called_once()
    writer.transport.abort.assert_called_once()
