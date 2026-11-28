"""Standalone, bounded HTTP/1.x identification against a scoped IPv4 address."""

import asyncio
import base64
import math
import re
import socket
import ssl
from dataclasses import dataclass
from ipaddress import IPv4Address

from core.report import ServiceObservation
from core.targets import normalize_target

MAX_HEADER_BYTES = 16 * 1024
_STATUS_LINE = re.compile(rb"HTTP/(1\.[01]) ([1-5][0-9]{2}) [\x20-\x7e\x80-\xff]*")
_FIELD_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


@dataclass(frozen=True)
class HTTPServiceObservation(ServiceObservation):
    """HTTP evidence; not yet wired into scan reports or database reconstruction."""

    http_status: int | None = None
    http_location: str | None = None
    # None for plaintext; True only after a verified TLS handshake completes.
    tls_established: bool | None = None


def _parse_headers(data: bytes) -> dict[str, object]:
    """Parse a complete HTTP/1.x header block without interpreting its values."""
    lines = data.removesuffix(b"\r\n\r\n").split(b"\r\n")
    match = _STATUS_LINE.fullmatch(lines[0])
    if match is None:
        raise ValueError("Malformed HTTP status line")
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        name, separator, value = line.partition(b":")
        if not separator or not _FIELD_NAME.fullmatch(name):
            raise ValueError("Malformed HTTP header")
        if any((byte < 32 and byte != 9) or byte == 127 for byte in value):
            raise ValueError("Control character in HTTP header")
        headers.setdefault(name.decode("ascii").lower(), []).append(
            value.strip(b" \t").decode("latin-1")
        )
    return {
        "protocol_version": match[1].decode("ascii"),
        "http_status": int(match[2]),
        "banner": lines[0].decode("latin-1"),
        "advertised_software": ", ".join(headers.get("server", [])) or None,
        "http_location": ", ".join(headers.get("location", [])) or None,
    }


async def identify_http(
    ip_address: str,
    port: int,
    *,
    target: str,
    allowed_targets: tuple[str, ...],
    timeout: float,
    tls: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> HTTPServiceObservation:
    """Send one HEAD request without resolving names, redirects, or retries.

    The caller supplies an authorized numeric IP snapshot and selects plaintext
    or TLS explicitly. A custom TLS context can add trust roots but must retain
    certificate and hostname verification. Each call makes at most one connection;
    the caller is responsible for rate and concurrency limits across calls.
    """
    address = str(IPv4Address(ip_address))
    hostname = normalize_target(target)
    if address not in allowed_targets:
        raise ValueError(f"Target {address} is outside the allowed scope")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number")
    if type(tls) is not bool:
        raise ValueError("tls must be a boolean")
    if ssl_context is not None and (
        not tls
        or ssl_context.verify_mode != ssl.CERT_REQUIRED
        or not ssl_context.check_hostname
    ):
        raise ValueError("A TLS context must verify certificates and hostnames")

    evidence = bytearray()
    writer: asyncio.StreamWriter | None = None
    tls_established = False if tls else None

    def observation(status: str, **fields: object) -> HTTPServiceObservation:
        return HTTPServiceObservation(
            address,
            port,
            status,
            base64.b64encode(evidence).decode("ascii"),
            tls_established=tls_established,
            **fields,
        )

    try:
        options = (
            {
                "ssl": ssl_context or ssl.create_default_context(),
                "server_hostname": hostname,
                "ssl_handshake_timeout": timeout,
                "ssl_shutdown_timeout": 0.1,
            }
            if tls
            else {}
        )
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(
                address, port, family=socket.AF_INET, limit=MAX_HEADER_BYTES, **options
            )
            tls_established = True if tls else None
            authority = (
                hostname if port == (443 if tls else 80) else f"{hostname}:{port}"
            )
            request = (
                f"HEAD / HTTP/1.1\r\nHost: {authority}\r\n"
                "User-Agent: Kowalski/0.1\r\nConnection: close\r\n\r\n"
            )
            writer.write(request.encode("ascii"))
            await writer.drain()
            while len(evidence) < MAX_HEADER_BYTES:
                chunk = await reader.read(min(1024, MAX_HEADER_BYTES - len(evidence)))
                if not chunk:
                    return observation("unidentified", error="Incomplete HTTP headers")
                evidence.extend(chunk)
                end = evidence.find(b"\r\n\r\n")
                if end != -1:
                    # Retain only headers if a peer sends a body despite HEAD.
                    del evidence[end + 4 :]
                    try:
                        fields = _parse_headers(bytes(evidence))
                    except ValueError as error:
                        return observation("unidentified", error=str(error))
                    if fields["http_status"] < 200:
                        return observation(
                            "unidentified",
                            error="Provisional HTTP response unsupported",
                        )
                    return observation(
                        "identified",
                        protocol="https" if tls else "http",
                        confidence="high",
                        **fields,
                    )
            return observation("unidentified", error="HTTP header byte limit reached")
    except TimeoutError:
        return observation("timeout", error="HTTP identification timed out")
    except ssl.SSLCertVerificationError:
        return observation("error", error="TLS certificate verification failed")
    except OSError as error:
        return observation("error", error=str(error))
    finally:
        if writer is not None:
            writer.close()
            try:
                async with asyncio.timeout(0.2):
                    await writer.wait_closed()
            except OSError, TimeoutError:
                writer.transport.abort()
