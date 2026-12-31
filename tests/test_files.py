"""Uploads go as multipart form data and downloads come back as bytes."""

from __future__ import annotations

from pathlib import Path

from pyfortiaigate import FortiAIGate

from .conftest import FakeFaig


def test_add_license_sends_every_file(fake: FakeFaig, faig: FortiAIGate, tmp_path: Path) -> None:
    on_disk = tmp_path / "one.lic"
    on_disk.write_bytes(b"first")
    faig.add_license(on_disk, ("two.lic", b"second"))
    sent = fake.calls("POST", "/api/v1/admin/licenses")[0]
    assert sent.headers["content-type"].startswith("multipart/form-data; boundary=")
    assert sent.headers["x-csrf-token"]
    assert b'name="files"; filename="one.lic"' in sent.body
    assert b"first" in sent.body
    assert b'name="files"; filename="two.lic"' in sent.body
    assert b"second" in sent.body


def test_restore_only_checks_unless_told_otherwise(fake: FakeFaig, faig: FortiAIGate) -> None:
    faig.restore(("x.backup", b"blob"), "secret")
    body = fake.calls("POST", "/api/v1/admin/restore")[0].body
    assert b'name="check"\r\n\r\ntrue' in body
    faig.restore(("x.backup", b"blob"), "secret", check=False)
    assert b'name="check"\r\n\r\nfalse' in fake.calls("POST", "/api/v1/admin/restore")[1].body


def test_backup_returns_the_bytes(fake: FakeFaig, faig: FortiAIGate) -> None:
    fake.answer("POST", "/api/v1/admin/backup", (200, {"not": "parsed"}))
    assert faig.backup("secret") == b'{"not": "parsed"}'
    assert fake.calls("POST", "/api/v1/admin/backup")[0].body == {"password": "secret"}


def test_an_upload_logs_in_again_after_a_401(fake: FakeFaig, faig: FortiAIGate) -> None:
    fake.answer("PUT", "/api/v1/me/avatar", (401, {"error": "expired"}), (200, {}))
    faig.set_avatar(("me.png", b"png"))
    assert len(fake.calls("PUT", "/api/v1/me/avatar")) == 2
    assert len(fake.calls("POST", "/api/v1/login")) == 2
