import json
import socket
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import dns.asyncresolver
import pytest
from rich.text import Text
from typer import rich_utils
from typer.testing import CliRunner

from cli import scan as cli
from core.report import ScanConfiguration, ScanReport
from core.services.tcp import PortState, TCPPortResult, TCPPortScanner

runner = CliRunner()
ARGS = ["127.0.0.1", "--allow-ip", "127.0.0.1", "--ports", "8000"]


@pytest.fixture(params=[False, True], ids=["plain", "styled"])
def terminal_output(request, monkeypatch):
    """Exercise Typer's plain and CI-style output regardless of the host terminal."""
    monkeypatch.setattr(rich_utils, "FORCE_TERMINAL", request.param)
    monkeypatch.setattr(
        rich_utils, "COLOR_SYSTEM", "standard" if request.param else None
    )
    return request.param


def test_cli_passes_options_and_displays_results(monkeypatch):
    service = Mock()
    service.run_all = AsyncMock(
        return_value=ScanReport(
            target="127.0.0.1",
            configuration=ScanConfiguration((8000,), ("127.0.0.1",), 0.5, 2, 10),
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
            results={
                "tcp": [
                    TCPPortResult(
                        "127.0.0.1", 8000, PortState.OPEN, "Connection accepted"
                    )
                ]
            },
        )
    )
    factory = Mock(return_value=service)
    monkeypatch.setattr(cli, "ScannerService", factory)
    result = runner.invoke(
        cli.app,
        [
            "127.0.0.1",
            "--ports",
            "8001,8000-8002,8000",
            "--allow-ip",
            "127.0.0.1",
            "--allow-ip",
            "127.0.0.2",
            "--timeout",
            "0.5",
            "--concurrency",
            "2",
            "--rate-limit",
            "10",
            "--no-color",
        ],
    )
    assert result.exit_code == 0, result.output
    service.run_all.assert_awaited_once_with(
        "127.0.0.1",
        [8000, 8001, 8002],
        allowed_targets=["127.0.0.1", "127.0.0.2"],
        service_ports=[22],
        http_ports=[80, 8080],
        https_ports=[443, 8443],
    )
    scanner = factory.call_args.kwargs["tcp_scanner"]
    assert (scanner.timeout, scanner.concurrency, scanner.rate_limit) == (0.5, 2, 10)
    assert "open" in result.output
    assert "Connection accepted" in result.output
    assert "TCP checks: 1" in result.output
    assert "\x1b[" not in result.output


@pytest.mark.parametrize("ports", ["", "0", "65536", "80-22", "22,", "abc", "1-2-3"])
def test_cli_rejects_bad_ports_before_service_creation(
    monkeypatch, ports, terminal_output
):
    factory = Mock()
    monkeypatch.setattr(cli, "ScannerService", factory)
    result = runner.invoke(cli.app, [*ARGS[:-1], ports])
    assert result.exit_code == 2
    assert "--ports" in Text.from_ansi(result.output).plain
    assert ("\x1b[" in result.output) == terminal_output
    factory.assert_not_called()


@pytest.mark.parametrize(
    "args",
    [
        ["127.0.0.1", "--ports", "80"],
        ["localhost", "--allow-ip", "127.0.0.1", "--ports", "80"],
        ["127.0.0.2", "--allow-ip", "127.0.0.1", "--ports", "80"],
        [*ARGS, "--timeout", "0"],
        [*ARGS, "--concurrency", "0"],
        [*ARGS, "--rate-limit", "nan"],
    ],
)
def test_cli_rejects_invalid_scope_or_configuration(args):
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 2


def test_cli_help_does_not_scan(monkeypatch, terminal_output):
    factory = Mock()
    monkeypatch.setattr(cli, "ScannerService", factory)
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    assert "--allow-ip" in Text.from_ansi(result.output).plain
    assert ("\x1b[" in result.output) == terminal_output
    factory.assert_not_called()


def test_cli_cancellation(monkeypatch):
    service = Mock()
    service.run_all = AsyncMock(side_effect=KeyboardInterrupt)
    monkeypatch.setattr(cli, "ScannerService", Mock(return_value=service))
    result = runner.invoke(cli.app, ARGS)
    assert result.exit_code == 130
    assert "Scan cancelled." in result.output


def test_cli_scans_local_listener():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        result = runner.invoke(cli.app, [*ARGS[:-1], str(port), "--no-color"])
    assert result.exit_code == 0, result.output
    assert str(port) in result.output
    assert "open" in result.output
    assert "Connection accepted" in result.output


def test_cli_json_is_clean_and_contains_report(monkeypatch):
    service = Mock()
    service.run_all = AsyncMock(
        return_value=ScanReport(
            target="127.0.0.1",
            configuration=ScanConfiguration((8000,), ("127.0.0.1",), 1, 20, 100),
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
            results={
                "tcp": [
                    TCPPortResult("127.0.0.1", 8000, PortState.UNKNOWN, "Timed out")
                ]
            },
        )
    )
    monkeypatch.setattr(cli, "ScannerService", Mock(return_value=service))
    result = runner.invoke(cli.app, [*ARGS, "--format", "json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["target"] == "127.0.0.1"
    assert payload["results"]["tcp"][0]["state"] == "unknown"
    assert payload["summary"]["tcp"]["unknown"] == 1
    assert result.stderr == ""


def test_cli_rejects_unknown_output_format(monkeypatch):
    factory = Mock()
    monkeypatch.setattr(cli, "ScannerService", factory)
    result = runner.invoke(cli.app, [*ARGS, "--format", "xml"])
    assert result.exit_code == 2
    factory.assert_not_called()


def test_cli_accepts_hostname_and_displays_actual_ip(monkeypatch):
    monkeypatch.setattr(
        dns.asyncresolver,
        "resolve",
        AsyncMock(return_value=[SimpleNamespace(address="127.0.0.1")]),
    )
    monkeypatch.setattr(
        TCPPortScanner,
        "scan",
        AsyncMock(
            return_value=[
                TCPPortResult("127.0.0.1", 443, PortState.OPEN, "Connection accepted")
            ]
        ),
    )
    result = runner.invoke(
        cli.app,
        [
            "scan.example.test",
            "--allow-target",
            "scan.example.test",
            "--ports",
            "443",
            "--no-color",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "scan.example.test" in result.output
    assert "127.0.0.1" in result.output


@pytest.mark.parametrize("ports,expected", [("2222", [2222]), ("none", [])])
def test_cli_service_options_and_safe_display(monkeypatch, ports, expected):
    from core.report import ServiceObservation

    report = ScanReport(
        target="127.0.0.1",
        configuration=ScanConfiguration((8000,), ("127.0.0.1",), 1, 20, 100),
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        results={"tcp": []},
        services=[
            ServiceObservation(
                "127.0.0.1",
                2222,
                "identified",
                "",
                protocol="ssh",
                advertised_software="OpenSSH_9.6",
            )
        ],
    )
    service = Mock(run_all=AsyncMock(return_value=report))
    monkeypatch.setattr(cli, "ScannerService", Mock(return_value=service))
    result = runner.invoke(cli.app, [*ARGS, "--service-ports", ports, "--no-color"])
    assert result.exit_code == 0, result.output
    assert "OpenSSH_9.6" in result.output
    assert "identified" in result.output
    assert service.run_all.await_args.kwargs["service_ports"] == expected
