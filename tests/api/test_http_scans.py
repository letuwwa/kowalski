from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from flask_jwt_extended import create_access_token
from werkzeug.exceptions import BadRequest

from api import worker
from api.extensions import db
from api.models import ScanJob, ScanRun, User
from api.services.reports import report_from_run, store_report
from api.services.scans import validate_scan
from core.report import ScanConfiguration, ScanReport
from core.services import ScannerService


@pytest.fixture
def owner(app):
    user = User(
        email="web@example.test",
        username="webtest",
        first_name="Web",
        last_name="Test",
        password_hash="unused",
    )
    db.session.add(user)
    db.session.commit()
    return user.id


@pytest.mark.parametrize("name", ["http_ports", "https_ports"])
@pytest.mark.parametrize("value", [None, "80", [True], [0], [65536]])
def test_web_port_validation(app, name, value):
    with pytest.raises(BadRequest):
        validate_scan({"target": "127.0.0.1", "ports": [80], name: value})


def test_default_disabled_and_conflicting_protocol_selections(app):
    _, config = validate_scan({"target": "127.0.0.1", "ports": [80, 443]})
    assert config["http_ports"] == [80, 8080]
    assert config["https_ports"] == [443, 8443]
    _, config = validate_scan(
        {"target": "127.0.0.1", "ports": [80], "http_ports": [], "https_ports": []}
    )
    assert config["http_ports"] == config["https_ports"] == []
    for options in ({"http_ports": [80], "https_ports": [80]}, {"service_ports": [80]}):
        with pytest.raises(BadRequest, match="one identification protocol"):
            validate_scan({"target": "127.0.0.1", "ports": [80], **options})


def test_web_api_worker_storage_and_history_changes(client, owner):
    state = {"location": "http://outside.test/first"}
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            requests.append((self.command, self.headers["Host"]))
            self.send_response(302)
            self.send_header("Location", state["location"])
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    headers = {"Authorization": f"Bearer {create_access_token(identity=str(owner))}"}
    try:
        ids = []
        for location in ("http://outside.test/first", "http://outside.test/second"):
            state["location"] = location
            queued = client.post(
                "/scans",
                headers=headers,
                json={
                    "target": "127.0.0.1",
                    "ports": [port],
                    "http_ports": [port],
                    "https_ports": [],
                    "service_ports": [],
                },
            )
            assert queued.status_code == 202
            assert worker.work_once()
            result = client.get(queued.headers["Location"], headers=headers).json
            assert result["status"] == "completed", result
            report = result["report"]
            ids.append(report["id"])
            assert report["schema_version"] == 4
            assert report["results"]["tcp"][0]["state"] == "open"
            assert report["services"][0]["http_location"] == location
            assert report["services"][0]["http_status"] == 302
            run = db.session.get(ScanRun, UUID(report["id"]))
            reconstructed = report_from_run(run)
            assert reconstructed.to_dict() == report
            assert store_report(reconstructed, owner).id == run.id
        history = client.get(
            "/scans/history?target=127.0.0.1&order=desc&limit=1", headers=headers
        ).json
        change = history["items"][0]["service_changes"][0]
        assert history["items"][0]["baseline_id"] == ids[0]
        assert change["kind"] == "http_changed"
        assert change["previous"]["http_location"].endswith("first")
        assert change["current"]["http_location"].endswith("second")
        assert requests == [("HEAD", f"127.0.0.1:{port}")] * 2
        # Disabling probes gives no removal claim and leaves TCP state unchanged.
        queued = client.post(
            "/scans",
            headers=headers,
            json={
                "target": "127.0.0.1",
                "ports": [port],
                "http_ports": [],
                "https_ports": [],
                "service_ports": [],
            },
        )
        assert worker.work_once()
        result = client.get(queued.headers["Location"], headers=headers).json
        assert result["report"]["services"] == []
        latest = client.get(
            "/scans/history?target=127.0.0.1&order=desc", headers=headers
        ).json["items"][0]
        assert latest["service_changes"] == latest["changes"] == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def test_legacy_queued_job_keeps_web_probes_disabled(app, owner, monkeypatch):
    config = {
        "ports": [80],
        "allowed_targets": ["127.0.0.1"],
        "timeout": 1,
        "concurrency": 2,
        "rate_limit": 100,
    }
    job = ScanJob(user_id=owner, target="127.0.0.1", configuration=config)
    db.session.add(job)
    db.session.commit()
    now = datetime.now(UTC)

    async def run(target, ports, **kwargs):
        assert kwargs["http_ports"] == kwargs["https_ports"] == []
        return ScanReport(
            target=target,
            id=kwargs["report_id"],
            started_at=now,
            completed_at=now,
            configuration=ScanConfiguration((80,), (target,), 1, 2, 100),
            results={"tcp": []},
        )

    job_id = job.id
    monkeypatch.setattr(ScannerService, "run_all", AsyncMock(side_effect=run))
    assert worker.work_once()
    assert db.session.get(ScanJob, job_id).status == "completed"


@pytest.mark.parametrize(
    "status,tls", [("timeout", None), ("error", False), ("unidentified", True)]
)
def test_inconclusive_web_evidence_round_trips_without_changing_tcp(
    app, owner, status, tls
):
    from core.report import HTTPServiceObservation
    from core.services.tcp import PortState, TCPPortResult

    now = datetime.now(UTC)
    report = ScanReport(
        target="127.0.0.1",
        schema_version=4,
        started_at=now,
        completed_at=now,
        configuration=ScanConfiguration(
            (443,), ("127.0.0.1",), 1, 2, 100, (), (), (443,)
        ),
        results={"tcp": [TCPPortResult("127.0.0.1", 443, PortState.OPEN, "Accepted")]},
        services=[
            HTTPServiceObservation(
                "127.0.0.1", 443, status, "", tls_established=tls, error="Probe failed"
            )
        ],
    )
    run = store_report(report, owner)
    db.session.commit()
    restored = report_from_run(run)
    assert restored.to_dict() == report.to_dict()
    assert restored.services[0].tls_established == tls
    assert restored.results["tcp"][0].state == PortState.OPEN
