import json
import pytest

from dfir_toolkit.evidence import (
    ManifestError,
    add_custody_entry,
    build_manifest,
    load_manifest,
    save_manifest,
    verify_manifest,
)


@pytest.fixture
def evidence_files(tmp_path):
    a = tmp_path / "a.log"
    b = tmp_path / "b.log"
    a.write_text("alpha")
    b.write_text("bravo")
    return [a, b]


def test_build_manifest(evidence_files):
    m = build_manifest(evidence_files, "CASE-1", "analyst1")
    assert [i.evidence_id for i in m.items] == ["EV-0001", "EV-0002"]
    assert len(m.items[0].sha256) == 64
    assert m.items[0].custody_log[0].action == "COLLECTED"


def test_save_and_load_roundtrip(evidence_files, tmp_path):
    m = build_manifest(evidence_files, "CASE-1", "analyst1")
    out = tmp_path / "manifest.json"
    manifest_hash = save_manifest(m, out)
    assert len(manifest_hash) == 64
    loaded = load_manifest(out)
    assert loaded == m


def test_save_refuses_overwrite(evidence_files, tmp_path):
    m = build_manifest(evidence_files, "CASE-1", "analyst1")
    out = tmp_path / "manifest.json"
    save_manifest(m, out)
    with pytest.raises(ManifestError):
        save_manifest(m, out)


def test_verify_ok_modified_missing(evidence_files):
    m = build_manifest(evidence_files, "CASE-1", "analyst1")
    assert all(r.status == "OK" for r in verify_manifest(m))

    evidence_files[0].write_text("TAMPERED")
    evidence_files[1].unlink()
    statuses = {r.evidence_id: r.status for r in verify_manifest(m)}
    assert statuses == {
        "EV-0001": "MODIFIED",
        "EV-0002": "MISSING",
    }


def test_custody_is_appended(evidence_files):
    m = build_manifest(evidence_files, "CASE-1", "analyst1")
    add_custody_entry(
        m.items[0], "TRANSFERRED", "analyst2", "to lab"
    )
    assert [
        e.action for e in m.items[0].custody_log
    ] == ["COLLECTED", "TRANSFERRED"]


def test_blank_handler_rejected(evidence_files):
    with pytest.raises(ManifestError):
        build_manifest(evidence_files, "CASE-1", "   ")


def test_load_invalid_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ManifestError):
        load_manifest(bad)


def test_load_missing_keys(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"items": []}))
    with pytest.raises(ManifestError):
        load_manifest(bad)


def test_load_wrong_type(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2, 3]")
    with pytest.raises(ManifestError):
        load_manifest(bad)


def test_load_rejects_unsupported_schema(tmp_path):
    data = {
        "case_label": "CASE-1",
        "created_at": "2026-12-07T10:00:00+00:00",
        "created_by": "analyst",
        "schema_version": "99.0",
        "items": [],
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data))

    with pytest.raises(ManifestError, match="Unsupported schema"):
        load_manifest(path)


def test_load_rejects_invalid_digest(tmp_path):
    data = {
        "case_label": "CASE-1",
        "created_at": "2026-12-07T10:00:00+00:00",
        "created_by": "analyst",
        "items": [{
            "evidence_id": "EV-0001",
            "file_name": "test.log",
            "source_path": "/tmp/test.log",
            "size_bytes": 10,
            "sha256": "invalid",
            "collected_at": "2026-12-07T10:00:00+00:00",
            "collected_by": "analyst",
        }],
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data))

    with pytest.raises(ManifestError, match="SHA-256"):
        load_manifest(path)


def test_load_rejects_negative_file_size(tmp_path):
    data = {
        "case_label": "CASE-1",
        "created_at": "2026-12-07T10:00:00+00:00",
        "created_by": "analyst",
        "items": [{
            "evidence_id": "EV-0001",
            "file_name": "test.log",
            "source_path": "/tmp/test.log",
            "size_bytes": -1,
            "sha256": "a" * 64,
            "collected_at": "2026-12-07T10:00:00+00:00",
            "collected_by": "analyst",
        }],
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data))

    with pytest.raises(ManifestError, match="file size"):
        load_manifest(path)


def test_load_rejects_invalid_custody_log(tmp_path):
    data = {
        "case_label": "CASE-1",
        "created_at": "2026-12-07T10:00:00+00:00",
        "created_by": "analyst",
        "items": [{
            "evidence_id": "EV-0001",
            "file_name": "test.log",
            "source_path": "/tmp/test.log",
            "size_bytes": 10,
            "sha256": "a" * 64,
            "collected_at": "2026-12-07T10:00:00+00:00",
            "collected_by": "analyst",
            "custody_log": [{"invalid": "entry"}],
        }],
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data))

    with pytest.raises(ManifestError, match="custody"):
        load_manifest(path)


def test_load_rejects_non_object_root(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(["invalid"]))

    with pytest.raises(ManifestError, match="root"):
        load_manifest(path)
