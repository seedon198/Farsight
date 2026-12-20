"""Keep the published replay synthetic, self-contained and usable offline."""

import json
import re
from ipaddress import ip_network
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from farsight.modules.report_writer import ReportWriter
from farsight.web import orchestrator, screenshot
from farsight.web.app import DEFAULT_FIXTURE, DEMO_SCREENSHOTS_DIR, create_app
from farsight.web.events import EventType
from farsight.web.replay import replay_scan
from farsight.web.scan_manager import ScanManager


def test_demo_uses_reserved_names_and_documentation_addresses():
    text = DEFAULT_FIXTURE.read_text(encoding="utf-8")
    fixture = json.loads(text)
    assert fixture["synthetic"] is True
    assert fixture["results"]["threat"]["credentials"] == []

    # Check embedded URLs, email domains and DNS keys as well as domain fields.
    for name in re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", text, re.I):
        assert name.endswith(".test") or name.split(".")[-2:] in (
            ["example", "com"],
            ["example", "net"],
            ["example", "org"],
        )
    blocks = [
        ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ]
    for address in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b", text):
        assert any(ip_network(address).subnet_of(block) for block in blocks)


def test_demo_screenshots_are_complete_and_never_fall_back_to_live_capture(monkeypatch):
    capture = AsyncMock()
    monkeypatch.setattr(screenshot, "capture_domain", capture)
    monkeypatch.setattr(screenshot, "PLAYWRIGHT_AVAILABLE", True)
    fixture = json.loads(DEFAULT_FIXTURE.read_text(encoding="utf-8"))
    candidates = fixture["results"]["typosquat"]["typosquats"]
    domains = {fixture["domain"], *(item["domain"] for item in candidates)}
    assert {p.stem for p in DEMO_SCREENSHOTS_DIR.glob("*.png")} == domains

    with TestClient(create_app(demo_fixture=DEFAULT_FIXTURE)) as client:
        for domain in domains:
            response = client.get("/api/screenshot", params={"domain": domain})
            assert response.status_code == 200
            assert response.content.startswith(b"\x89PNG\r\n\x1a\n")
        missing = client.get("/api/screenshot", params={"domain": "missing.test"})
        assert missing.status_code == 404
        assert missing.json()["error"] == "no_demo_screenshot"
    capture.assert_not_awaited()


@pytest.mark.asyncio
async def test_demo_replays_every_module_and_writes_a_report(tmp_path, monkeypatch):
    manager = ScanManager()
    writer = ReportWriter(output_dir=tmp_path)
    monkeypatch.setattr(orchestrator, "scan_manager", manager)
    monkeypatch.setattr(orchestrator, "ReportWriter", lambda: writer)
    monkeypatch.setattr(writer, "convert_to_pdf", lambda _: None)
    events = []

    async def emit(event):
        events.append(event)

    await replay_scan(DEFAULT_FIXTURE, emit, pacing_seconds=0)
    completed = [e.module for e in events if e.type == EventType.MODULE_COMPLETED]
    assert completed == orchestrator.MODULE_ORDER
    assert events[-1].type == EventType.SCAN_COMPLETED
    assert events[-1].data["replay"] is True
    report = manager.get_report(events[-1].data["report_id"])["md"]
    assert "Synthetic demo" in report.read_text(encoding="utf-8")
