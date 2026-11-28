"""Run an isolated Telegram integration drill after explicit owner authorization."""

import argparse
import fcntl
import json
import os
import re
import stat
import subprocess  # nosec B404
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Never
from uuid import uuid4

_REPO = Path(__file__).resolve().parents[1]
_COMPOSE = _REPO / "docker" / "telegram-live" / "compose.yaml"
_FILES = ("api-id", "api-hash", "bot-token", "chat-id")
_METRICS = {
    "fixtures": {"fixture_bytes"},
    "upload": {"ciphertext_bytes", "parts", "maximum_part_bytes", "full_size_parts"},
    "verify": {"verified_objects", "released_parts", "catalog_generation"},
    "recover": {"full_components", "selective_components"},
    "samples": {
        "sample_count",
        "interval_ms",
        "app_staging",
        "upload_documents",
        "upload_spool",
        "cold_documents",
        "cold_spool",
    },
    "seed": set(),
    "logout": set(),
}
_REASONS = {
    "invalid_inputs",
    "fixture_allocation",
    "wrong_fixture",
    "preexisting_catalog_pin",
    "unexpected_upload_state",
    "full_part_boundary",
    "logout_unconfirmed",
    "unverified_or_retained_parts",
    "pin_unconfirmed",
    "unexpected_recovery_member",
    "recovery_payload_missing",
    "recovery_payload_mismatch",
    "unexpected_recovery_components",
    "original_application_state_visible",
    "bootstrap_incomplete",
    "catalog_identity_or_integrity",
    "measurement_mount_missing",
    "uncertain_transfer",
    "destination_rejected",
    "telegram_request_rejected",
    "telegram_unavailable",
    "resource_limit",
    "object_missing",
    "integrity_failure",
    "tool_failed",
    "archive_failed",
    "filesystem_failed",
    "invalid_metadata",
    "internal_error",
    "authorization_required",
}


class _DrillFailure(RuntimeError):
    def __init__(
        self,
        reason: str,
        exit_code: int | None = None,
        *,
        telegram: dict[str, int | str] | None = None,
    ):
        self.reason = reason
        self.exit_code = exit_code
        self.telegram = telegram


class _Parser(argparse.ArgumentParser):
    def error(self, _message: str) -> Never:
        self.exit(2, "Invalid Telegram drill options. Use --help.\n")


@contextmanager
def _private_directory(path: Path) -> Iterator[int]:
    path = path.absolute()
    if (
        not path.is_dir()
        or path.resolve(strict=True) != path
        or path.is_relative_to(_REPO)
    ):
        raise _DrillFailure("private_directory_required")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        state = os.fstat(fd)
        if state.st_uid != os.geteuid() or stat.S_IMODE(state.st_mode) != 0o700:
            raise _DrillFailure("private_directory_required")
        yield fd
    finally:
        os.close(fd)


def _inputs(directory: int) -> bytes:
    values = {}
    for name in _FILES:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=directory)
        with os.fdopen(fd, "rb") as source:
            state = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(state.st_mode)
                or state.st_uid != os.geteuid()
                or stat.S_IMODE(state.st_mode) != 0o600
                or state.st_nlink != 1
                or not 0 < state.st_size <= 160
            ):
                raise _DrillFailure("unsafe_input_file")
            value = source.read(161).decode("ascii").rstrip("\r\n")
        if not value or len(value) > 160 or any(ord(char) <= 32 for char in value):
            raise _DrillFailure("invalid_input_file")
        values[name] = value
    return json.dumps(values).encode("ascii")


class _Docker:
    def __init__(self, project: str, context: str, timeout: int):
        self._base = ("docker", "--context", context)
        self._compose = (
            "compose",
            "--env-file",
            "/dev/null",
            "--project-name",
            project,
            "--profile",
            "upload",
            "--profile",
            "cold",
            "-f",
            str(_COMPOSE),
        )
        self._context = context
        self._timeout = timeout
        self._environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(
                ("COMPOSE_", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS")
            )
        }

    def _invoke(
        self,
        args: tuple[str, ...],
        *,
        data: bytes = b"",
        timeout: int | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(  # nosec B603
                (*self._base, *args),
                cwd=_REPO,
                env=self._environment,
                input=data,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=timeout or self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise _DrillFailure("command_timed_out") from None
        except OSError:
            raise _DrillFailure("docker_unavailable") from None

    def require_local(self) -> None:
        result = self._invoke(
            (
                "context",
                "inspect",
                self._context,
                "--format",
                "{{.Endpoints.docker.Host}}",
            ),
            timeout=20,
        )
        if result.returncode or not re.fullmatch(
            rb"unix:///[^\r\n]+", result.stdout.rstrip(b"\n")
        ):
            raise _DrillFailure("local_docker_context_required")

    def require_images(self) -> None:
        result = self._invoke(
            (
                "image",
                "inspect",
                "--format",
                "{{.Id}}",
                "telega-backup:telegram-live-drill",
                "telega-telegram-bot-api:10.3-r1",
            ),
            timeout=20,
        )
        if result.returncode:
            raise _DrillFailure("drill_images_required", result.returncode)

    def compose(self, *args: str, timeout: int | None = None) -> bytes:
        result = self._invoke((*self._compose, *args), timeout=timeout)
        if result.returncode:
            raise _DrillFailure("docker_command_failed", result.returncode)
        return result.stdout

    def stage(
        self,
        service: str,
        stage: str,
        *args: str,
        data: bytes = b"",
        exec_: bool = False,
    ) -> dict[str, int]:
        command = (
            ("exec", "-T", service, "python", "/harness.py")
            if exec_
            else ("run", "--rm", "--no-deps", "-T", service)
        )
        result = self._invoke((*self._compose, *command, stage, *args), data=data)
        return _stage_report(stage, result)


def _telegram_diagnostic(payload: object) -> dict[str, int | str] | None:
    if not isinstance(payload, dict):
        return None
    try:
        from telega_backup.telegram_api import telegram_rejection_details
    except ImportError:
        # A standalone runner still records the generic failure.
        return None
    return telegram_rejection_details(
        payload.get("method"),
        payload.get("http_status"),
        payload.get("description"),
    )


def _stage_report(
    stage: str, result: subprocess.CompletedProcess[bytes]
) -> dict[str, int]:
    try:
        payload = json.loads(result.stdout) if len(result.stdout) <= 8192 else None
    except (ValueError, RecursionError):
        payload = None
    if result.returncode:
        reason = payload.get("reason") if isinstance(payload, dict) else None
        if not isinstance(reason, str) or reason not in _REASONS:
            reason = "container_stage_failed"
        telegram = None
        if reason == "telegram_request_rejected" and isinstance(payload, dict):
            telegram = _telegram_diagnostic(payload.get("telegram"))
        raise _DrillFailure(reason, result.returncode, telegram=telegram)
    metrics = (
        payload.get("metrics")
        if isinstance(payload, dict) and payload.get("status") == "passed"
        else None
    )
    if (
        not isinstance(metrics, dict)
        or metrics.keys() != _METRICS[stage]
        or any(type(value) is not int or value < 0 for value in metrics.values())
    ):
        raise _DrillFailure("invalid_stage_report")
    if stage == "samples" and metrics["sample_count"] == 0:
        raise _DrillFailure("no_measurement_samples")
    return metrics


def _trial(
    docker: _Docker,
    inputs: bytes,
    case: str,
    pin: bool,
    report: dict,
    *,
    api_timeout: int = 900,
) -> None:
    live = (
        "--authorize-live",
        "--case",
        case,
        "--api-timeout",
        str(api_timeout),
        *(("--pin",) if pin else ()),
    )
    active: set[str] = set()
    phase = "prepare"
    records = report["phases"]

    def stage(
        name: str, service: str, command: str, *args: str, data: bytes = b""
    ) -> dict[str, int]:
        nonlocal phase
        phase = name
        print(f"{name} started.", flush=True)
        started = time.monotonic()
        metrics = docker.stage(service, command, *args, data=data)
        records[name] = {
            "elapsed_seconds": round(time.monotonic() - started, 3),
            **metrics,
        }
        return metrics

    def start(service: str) -> None:
        active.add(service)
        docker.compose("up", "-d", "--no-deps", service, timeout=90)

    def stop(service: str) -> None:
        docker.compose("stop", "--timeout", "20", service, timeout=60)
        if docker.compose(
            "ps", "--status", "running", "-q", service, timeout=20
        ).strip():
            raise _DrillFailure("service_still_running")
        active.remove(service)

    try:
        stage("seed", "seed", "seed", data=inputs)
        stage("fixtures", "fixtures", "fixtures", "--case", case)
        phase = "initialize_volumes"
        for service in ("upload-init", "cold-init"):
            docker.compose("run", "--rm", "--no-deps", "-T", service, timeout=90)
        start("monitor")
        phase = "start_uploader"
        start("upload-api")
        upload = stage("upload", "upload-client", "upload", *live)
        stage("upload_logout", "upload-client", "logout", *live)
        phase = "stop_uploader"
        stop("upload-api")
        phase = "start_cold_reader"
        start("cold-api")
        stage("verify", "verify-client", "verify", *live)
        stage("recover", "recover-client", "recover", *live)
        stage("cold_logout", "recover-client", "logout", *live)
        for name in ("upload", "verify"):
            elapsed = records[name]["elapsed_seconds"]
            if elapsed > 0:
                records[name]["ciphertext_bytes_per_second"] = round(
                    upload["ciphertext_bytes"] / elapsed
                )
        report["status"] = "passed"
    except _DrillFailure as error:
        report.update(
            status="failed",
            failure_phase=phase,
            reason=error.reason,
            exit_code=error.exit_code,
        )
        if error.telegram is not None:
            report["telegram"] = error.telegram
    except KeyboardInterrupt:
        report.update(status="interrupted", failure_phase=phase)
    finally:
        if "monitor" in active:
            try:
                report["allocated_peaks"] = docker.stage(
                    "monitor", "samples", exec_=True
                )
            except _DrillFailure as error:
                report["measurement_error"] = error.reason
                if report["status"] == "passed":
                    report.update(status="failed", failure_phase="measurements")
        for service in ("upload-api", "cold-api", "monitor"):
            if service in active:
                try:
                    stop(service)
                except _DrillFailure:
                    report.setdefault("stop_failed", []).append(service)
                    if report["status"] == "passed":
                        report.update(status="failed", failure_phase="stop")


def _save_report(directory: int, name: str, report: dict) -> None:
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=directory,
    )
    with os.fdopen(fd, "w", encoding="ascii") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    os.fsync(directory)


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("action", choices=("check", "run"))
    parser.add_argument("--credential-dir", type=Path)
    parser.add_argument("--report-dir", type=Path)
    parser.add_argument("--context", default="default")
    parser.add_argument("--case", choices=("small", "full-part"), default="small")
    parser.add_argument("--phase-timeout", type=int, default=3600, metavar="SECONDS")
    parser.add_argument("--api-timeout", type=int, default=900, metavar="SECONDS")
    parser.add_argument(
        "--pin", action="store_true", help="Use the optional channel pin permission."
    )
    parser.add_argument(
        "--authorize-live",
        action="store_true",
        help="Authorize Telegram calls with dedicated test inputs.",
    )
    options = parser.parse_args(argv)
    if options.action == "run" and not options.authorize_live:
        print("Live Telegram authorization is required.", file=sys.stderr)
        return 2
    if (
        not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", options.context)
        or not 30 <= options.phase_timeout <= 86_400
        or not 1 <= options.api_timeout <= 3600
    ):
        parser.error("")
    if options.action == "run" and (
        options.credential_dir is None or options.report_dir is None
    ):
        parser.error("")

    project = f"telega-live-{uuid4().hex[:16]}"
    docker = _Docker(project, options.context, options.phase_timeout)
    try:
        if options.action == "check":
            docker.compose("config", "--quiet", timeout=30)
            print("Offline Compose configuration passed.")
            return 0
        docker.require_local()
        docker.require_images()
        with (
            _private_directory(options.credential_dir) as credentials,
            _private_directory(options.report_dir) as reports,
        ):
            try:
                fcntl.flock(credentials, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise _DrillFailure("another_trial_uses_these_inputs") from None
            inputs = _inputs(credentials)
            report = {
                "format_version": 1,
                "project": project,
                "case": options.case,
                "mode": "live_telegram",
                "pin_requested": options.pin,
                "status": "failed",
                "phases": {},
            }
            print(f"Disposable project {project}.", flush=True)
            _trial(
                docker,
                inputs,
                options.case,
                options.pin,
                report,
                api_timeout=options.api_timeout,
            )
            name = f"m02-005-{options.case}-{project}.json"
            _save_report(reports, name, report)
            if details := report.get("telegram"):
                print(
                    f"Telegram {details['method']} returned HTTP "
                    f"{details['http_status']}. {details['description']}",
                    file=sys.stderr,
                )
            print(f"Drill {report['status']}. Report file {name}.")
            return 0 if report["status"] == "passed" else 1
    except _DrillFailure as error:
        print(f"Telegram drill stopped ({error.reason}).", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print(
            "Unable to read protected inputs or save the drill report.", file=sys.stderr
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
