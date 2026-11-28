"""Offline-only checks for the owner-authorized Telegram drill."""

import json
import os
import subprocess
from pathlib import Path

import pytest
from test_telegram_storage import CHAT_ID, MOCK_TOKEN, Connection, Reply, Server

from scripts import telegram_live as host
from scripts import telegram_live_stage as stage
from telega_backup import telegram_api
from telega_backup.rolling import inspect_rolling_transfer
from telega_backup.rolling_journal import RollingPhase


def _private(path: Path) -> Path:
    path.mkdir(mode=0o700)
    return path


@pytest.mark.parametrize("command", ["upload", "logout", "verify", "recover"])
def test_stage_requires_explicit_authorization(command, monkeypatch, capsys):
    def forbidden():
        pytest.fail("The stage attempted to read credentials or contact Telegram.")

    monkeypatch.setattr(stage, "_provider", forbidden)
    assert stage.main([command]) == 2
    assert json.loads(capsys.readouterr().out) == {
        "status": "failed",
        "reason": "authorization_required",
    }


def test_host_rejects_unauthorized_run_before_opening_inputs(monkeypatch, capsys):
    def forbidden(*_args):
        pytest.fail("Docker or private configuration was accessed.")

    monkeypatch.setattr(host, "_Docker", forbidden)
    monkeypatch.setattr(host, "_private_directory", forbidden)
    assert host.main(["run"]) == 2
    assert "authorization is required" in capsys.readouterr().err


def test_private_inputs_reject_shared_files_and_links(tmp_path):
    root = _private(tmp_path / "inputs")
    for name in host._FILES:
        (root / name).write_text("synthetic-value\n")
        (root / name).chmod(0o600)
    with host._private_directory(root) as directory:
        assert set(json.loads(host._inputs(directory))) == set(host._FILES)
        config = root / "bot-token"
        config.chmod(0o644)
        with pytest.raises(host._DrillFailure, match="unsafe_input_file"):
            host._inputs(directory)
        config.unlink()
        config.symlink_to(root / "api-id")
        with pytest.raises(OSError):
            host._inputs(directory)


def test_report_rejects_unexpected_diagnostics_and_never_copies_raw_output(tmp_path):
    reply = subprocess.CompletedProcess(
        [],
        1,
        json.dumps({"status": "failed", "reason": MOCK_TOKEN}).encode(),
    )
    with pytest.raises(host._DrillFailure, match="container_stage_failed") as error:
        host._stage_report("upload", reply)
    assert MOCK_TOKEN not in str(error.value)
    reply = subprocess.CompletedProcess(
        [],
        0,
        json.dumps(
            {"status": "passed", "metrics": {"ciphertext_bytes": MOCK_TOKEN}}
        ).encode(),
    )
    with pytest.raises(host._DrillFailure, match="invalid_stage_report"):
        host._stage_report("upload", reply)
    with host._private_directory(_private(tmp_path / "reports")) as directory:
        host._save_report(directory, "trial.json", {"status": "passed"})
        with pytest.raises(FileExistsError):
            host._save_report(directory, "trial.json", {"status": "failed"})
    assert (tmp_path / "reports/trial.json").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "description,expected",
    [
        (
            "Bad Request: wrong file_id or the file is temporarily unavailable",
            "Bad Request: wrong file_id or the file is temporarily unavailable",
        ),
        (f"Rejected /bot{MOCK_TOKEN}", "Telegram response description omitted."),
    ],
)
def test_live_error_report_carries_only_safe_telegram_details(
    description,
    expected,
    monkeypatch,
    capsys,
):
    def reject(*_args):
        raise telegram_api.TelegramRejected(
            400, method="getFile", description=description
        )

    monkeypatch.setattr(stage, "verify", reject)
    assert stage.main(["verify", "--authorize-live"]) == 1
    stdout = capsys.readouterr().out
    assert MOCK_TOKEN not in stdout
    report = subprocess.CompletedProcess([], 1, stdout.encode())
    with pytest.raises(host._DrillFailure) as error:
        host._stage_report("verify", report)
    assert error.value.telegram == {
        "method": "getFile",
        "http_status": 400,
        "description": expected,
    }


class _OfflineDocker:
    def __init__(self, fail_logout=False, fail_stop=False):
        self.calls = []
        self.fail_logout = fail_logout
        self.fail_stop = fail_stop

    def compose(self, *args, **_kwargs):
        self.calls.append(args)
        if self.fail_stop and args == ("ps", "--status", "running", "-q", "upload-api"):
            return b"fixture-container\n"
        return b""

    def stage(self, service, command, *_args, **_kwargs):
        self.calls.append((service, command))
        if command == "logout" and self.fail_logout:
            raise host._DrillFailure("uncertain_transfer")
        return {field: 1 for field in host._METRICS[command]}


@pytest.mark.parametrize(
    "interrupted_handover", [None, "upload_logout", "stop_uploader"]
)
def test_handover_waits_for_logout_and_uploader_stop(interrupted_handover):
    docker = _OfflineDocker(
        fail_logout=interrupted_handover == "upload_logout",
        fail_stop=interrupted_handover == "stop_uploader",
    )
    report = {"phases": {}, "status": "failed"}
    host._trial(docker, b"{}", "small", False, report)
    assert ("upload-client", "logout") in docker.calls
    assert ("stop", "--timeout", "20", "upload-api") in docker.calls
    if interrupted_handover:
        assert ("up", "-d", "--no-deps", "cold-api") not in docker.calls
        assert report["failure_phase"] == interrupted_handover
    else:
        assert docker.calls.index(
            ("ps", "--status", "running", "-q", "upload-api")
        ) < docker.calls.index(("up", "-d", "--no-deps", "cold-api"))
        assert ("recover-client", "recover") in docker.calls
        assert report["status"] == "passed"
    assert report["allocated_peaks"]["sample_count"] == 1
    assert all(call[0] != "down" for call in docker.calls)


def test_runner_rejects_remote_docker_context(monkeypatch):
    docker = host._Docker("telega-live-fixture", "test", 60)
    monkeypatch.setattr(
        docker,
        "_invoke",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(
            [], 0, b"ssh://test-host\n"
        ),
    )
    with pytest.raises(host._DrillFailure, match="local_docker_context_required"):
        docker.require_local()


def test_storage_sampler_ignores_link_targets(tmp_path):
    volume = _private(tmp_path / "volume")
    outside = tmp_path / "outside"
    outside.write_bytes(os.urandom(16_384))
    (volume / "link").symlink_to(outside)
    baseline = stage._allocated(volume)
    (volume / "bytes").write_bytes(os.urandom(8192))
    assert (
        stage._allocated(volume) == baseline + (volume / "bytes").stat().st_blocks * 512
    )


@pytest.mark.parametrize("case,pin", [("small", False), ("full-part", True)])
def test_mocked_drill_recovers_without_uploader_mounts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    pin: bool,
) -> None:
    expected_full = 1_900_000_000
    assert stage._CASES["full-part"] == (expected_full + 2**21, expected_full)
    size = expected_full
    if case == "full-part":
        # Exercise the same exact cutoff without allocating the live-size payload offline.
        size = 32 * 1024
        monkeypatch.setattr(stage, "DEFAULT_PART_SIZE", size)
        monkeypatch.setitem(stage._CASES, "full-part", (size + 8192, size))
    synthetic = _private(tmp_path / "fixtures")
    age_identity = _private(tmp_path / "identity")
    bootstrap = _private(tmp_path / "trust")
    inputs = _private(tmp_path / "inputs")
    staging = _private(tmp_path / "app-staging")
    _private(staging / "workspace")
    _private(staging / "catalog")
    for name, value in (("bot-token", MOCK_TOKEN), ("chat-id", str(CHAT_ID))):
        path = inputs / f"telegram-{name}"
        path.write_text(value + "\n")
        path.chmod(0o600)
    monkeypatch.setattr(stage, "_DATA", synthetic)
    monkeypatch.setattr(stage, "_CONFIG", age_identity)
    monkeypatch.setattr(stage, "_STAGING", bootstrap)
    monkeypatch.setattr(stage, "_INPUTS", inputs)
    stage.fixtures(case)
    assert not list(synthetic.glob("recovery*.key"))

    uploader = Server(tmp_path / "upload-cache")
    monkeypatch.setattr(telegram_api, "_wait_for_response", lambda *_args: None)
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_a, **_kw: Connection(uploader)
    )
    monkeypatch.setattr(stage, "_CACHE", uploader.cache)
    monkeypatch.setattr(stage, "_STAGING", staging)
    metrics = stage.upload(case)
    assert not uploader.requested_files
    assert (metrics["maximum_part_bytes"], metrics["full_size_parts"]) == (
        32 * 1024,
        int(case == "full-part"),
    )
    if case == "full-part":
        assert metrics["maximum_part_bytes"] == size
    uploader.inject["logOut"].append(Reply(200, {"ok": True, "result": True}))
    assert stage.logout() == {}
    assert uploader.calls["logOut"] == 1

    cold = Server(tmp_path / "cold-cache", uploader.remote)
    cold.pin_rights = pin
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_a, **_kw: Connection(cold)
    )
    monkeypatch.setattr(stage, "_CACHE", cold.cache)
    monkeypatch.setattr(stage, "_CONFIG", bootstrap)
    verified = stage.verify(case, pin)
    assert verified["released_parts"] == metrics["parts"]
    assert not list(staging.rglob("*.part"))
    identity, _ = stage._plan(bootstrap, case)
    assert (
        inspect_rolling_transfer(staging / "workspace", identity)[0].phase
        is RollingPhase.COMPLETE
    )
    assert len(cold.requested_files) >= verified["verified_objects"]

    reader = Server(tmp_path / "recovery-cache", cold.remote)
    reader.pinned = cold.pinned
    monkeypatch.setattr(
        telegram_api, "HTTPConnection", lambda *_a, **_kw: Connection(reader)
    )
    monkeypatch.setattr(stage, "_CACHE", reader.cache)
    monkeypatch.setattr(stage, "_DATA", _private(tmp_path / "restored"))
    monkeypatch.setattr(stage, "_STAGING", bootstrap)
    monkeypatch.setattr(stage, "_CONFIG", age_identity)
    assert stage.recover(case, pin) == {"full_components": 2, "selective_components": 1}
    assert not reader.calls["sendDocument"]
