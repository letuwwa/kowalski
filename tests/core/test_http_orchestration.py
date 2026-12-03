import asyncio
import json
from unittest.mock import AsyncMock

import pytest

from core.report import HTTPServiceObservation
from core.services import ScannerService
from core.services.tcp import PortState, TCPPortResult, TCPPortScanner


def test_selected_open_http_ports_use_pinned_snapshot_and_rate_limit(monkeypatch):
    addresses = ("127.0.0.1", "127.0.0.2")
    lookup = AsyncMock(return_value=addresses)
    monkeypatch.setattr("core.services.scanner_service.resolve_ipv4", lookup)
    scanner = TCPPortScanner(timeout=0.5, rate_limit=10)
    scanner.scan = AsyncMock(
        side_effect=lambda address, *args, **kwargs: [
            TCPPortResult(address, port, state, "Observed")
            for port, state in (
                (80, PortState.OPEN),
                (443, PortState.OPEN),
                (8080, PortState.CLOSED),
                (8443, PortState.UNKNOWN),
                (9000, PortState.OPEN),
            )
        ]
    )
    probe = AsyncMock(
        side_effect=lambda address, port, **kwargs: HTTPServiceObservation(
            address,
            port,
            "timeout",
            "",
            tls_established=False if kwargs["tls"] else None,
        )
    )
    monkeypatch.setattr("core.services.scanner_service.identify_http", probe)
    pause = AsyncMock()
    monkeypatch.setattr("core.services.scanner_service.asyncio.sleep", pause)
    report = asyncio.run(
        ScannerService(scanner).run_all(
            "web.test",
            [80, 443, 8080, 8443, 9000],
            allowed_targets=["web.test"],
            http_ports=[80, 8080],
            https_ports=[443, 8443],
        )
    )
    lookup.assert_awaited_once()
    assert probe.await_count == 4
    assert all(
        call.args[0] in addresses and call.args[1] in (80, 443)
        for call in probe.await_args_list
    )
    for call in probe.await_args_list:
        assert call.kwargs == {
            "target": "web.test",
            "allowed_targets": addresses,
            "timeout": 0.5,
            "tls": call.args[1] == 443,
        }
    assert all(call.args == (0.1,) for call in pause.await_args_list)
    assert len(report.services) == 4
    assert report.schema_version == 4
    assert json.loads(report.to_json())["services"][0]["http_status"] is None
    assert report.results["tcp"][0].state == PortState.OPEN
    probe.reset_mock()
    asyncio.run(
        ScannerService(scanner).run_all(
            "web.test",
            [80, 443],
            allowed_targets=["web.test"],
            http_ports=[],
            https_ports=[],
        )
    )
    probe.assert_not_awaited()


@pytest.mark.parametrize(
    "options",
    [
        {"http_ports": [0]},
        {"https_ports": [True]},
        {"http_ports": [80], "https_ports": [80]},
        {"service_ports": [80], "http_ports": [80]},
    ],
)
def test_invalid_selection_rejected_before_dns(monkeypatch, options):
    lookup = AsyncMock()
    monkeypatch.setattr("core.services.scanner_service.resolve_ipv4", lookup)
    with pytest.raises(ValueError):
        asyncio.run(
            ScannerService().run_all(
                "web.test", [80], allowed_targets=["web.test"], **options
            )
        )
    lookup.assert_not_awaited()


def test_cancellation_during_web_probe_propagates(monkeypatch):
    scanner = TCPPortScanner()
    scanner.scan = AsyncMock(
        return_value=[TCPPortResult("127.0.0.1", 80, PortState.OPEN, "Accepted")]
    )
    monkeypatch.setattr(
        "core.services.scanner_service.identify_http",
        AsyncMock(side_effect=asyncio.CancelledError),
    )
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            ScannerService(scanner).run_all(
                "127.0.0.1", [80], allowed_targets=["127.0.0.1"], http_ports=[80]
            )
        )
