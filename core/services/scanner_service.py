"""Coordinate the currently implemented scanners."""

import asyncio
from collections.abc import Iterable
from datetime import UTC, datetime
from uuid import UUID, uuid4

from core.report import ScanConfiguration, ScanReport
from core.targets import normalize_target, resolve_ipv4

from .http import identify_http
from .ssh import identify_ssh
from .tcp import TCPPortScanner
from .tcp.scanner import validate_ports


class ScannerService:
    """Run available scanners and collect their results by scanner name.

    TCP reachability precedes optional SSH and HTTP/HTTPS identification.
    """

    def __init__(self, tcp_scanner: TCPPortScanner | None = None) -> None:
        self.tcp_scanner = tcp_scanner if tcp_scanner is not None else TCPPortScanner()

    async def run_all(
        self,
        target: str,
        ports: Iterable[int],
        *,
        allowed_targets: Iterable[str],
        report_id: UUID | None = None,
        service_ports: Iterable[int] = (22,),
        http_ports: Iterable[int] = (),
        https_ports: Iterable[int] = (),
    ) -> ScanReport:
        """Collect TCP results; no scans run during construction or import."""
        target = normalize_target(target)
        selected_ports = validate_ports(ports)
        service_ports = tuple(service_ports)
        selected_services = validate_ports(service_ports) if service_ports else ()
        http_ports, https_ports = tuple(http_ports), tuple(https_ports)
        selected_http = validate_ports(http_ports) if http_ports else ()
        selected_https = validate_ports(https_ports) if https_ports else ()
        selections = [set(selected_services), set(selected_http), set(selected_https)]
        if any(
            set(selected_ports) & selections[i] & selections[j]
            for i in range(3)
            for j in range(i + 1, 3)
        ):
            raise ValueError("Select only one identification protocol per scanned port")
        scope = tuple(normalize_target(item) for item in allowed_targets)
        if target not in scope:
            raise ValueError(f"Target {target} is outside the allowed scope")
        started_at = datetime.now(UTC)
        addresses = await resolve_ipv4(target)
        configuration = ScanConfiguration(
            ports=selected_ports,
            service_ports=selected_services,
            http_ports=selected_http,
            https_ports=selected_https,
            allowed_targets=scope,
            timeout=self.tcp_scanner.timeout,
            concurrency=self.tcp_scanner.concurrency,
            rate_limit=self.tcp_scanner.rate_limit,
        )
        results = []
        for index, address in enumerate(addresses):
            if index:
                # Keep the rate bound across separate address scans as well.
                await asyncio.sleep(1 / self.tcp_scanner.rate_limit)
            results.extend(
                await self.tcp_scanner.scan(
                    address, selected_ports, allowed_targets=addresses
                )
            )
        services = []
        # Sequential probing bounds concurrency and preserves the TCP rate bound.
        # Use only the resolved numeric snapshot; never resolve again.
        for row in results:
            if row.state == "open" and row.port in selected_services:
                await asyncio.sleep(1 / self.tcp_scanner.rate_limit)
                services.append(
                    await identify_ssh(
                        row.target,
                        row.port,
                        allowed_targets=addresses,
                        timeout=self.tcp_scanner.timeout,
                    )
                )
            elif row.state == "open" and row.port in (*selected_http, *selected_https):
                await asyncio.sleep(1 / self.tcp_scanner.rate_limit)
                services.append(
                    await identify_http(
                        row.target,
                        row.port,
                        target=target,
                        allowed_targets=addresses,
                        timeout=self.tcp_scanner.timeout,
                        tls=row.port in selected_https,
                    )
                )
        return ScanReport(
            schema_version=4 if selected_http or selected_https else 3,
            id=report_id if report_id is not None else uuid4(),
            target=target,
            configuration=configuration,
            started_at=started_at,
            completed_at=datetime.now(UTC),
            results={"tcp": results},
            services=services,
        )
