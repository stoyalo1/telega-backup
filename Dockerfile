FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS python-base
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM python-base AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy
WORKDIR /opt/telega-backup

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src/telega_backup/ src/telega_backup/
RUN uv sync --locked --no-dev --no-editable --python /usr/local/bin/python3.12

FROM python-base AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends age minisign zstd \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 telega-backup \
    && useradd --uid 10001 --gid telega-backup --home-dir /data \
        --no-create-home --shell /usr/sbin/nologin telega-backup \
    && install -d -m 0750 -o telega-backup -g telega-backup /config /data /staging

COPY --from=build /opt/telega-backup/.venv /opt/telega-backup/.venv
ENV PATH="/opt/telega-backup/.venv/bin:${PATH}" \
    TELEGA_BACKUP_CONFIG=/config/config.yaml \
    TELEGA_BACKUP_DATA_DIR=/data \
    TELEGA_BACKUP_TEMP_DIR=/staging \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /data
USER 10001:10001
RUN tar --version | grep -q '^tar (GNU tar) ' \
    && zstd --version && age --version && minisign -v
STOPSIGNAL SIGTERM

ENTRYPOINT ["telega-backup"]
CMD ["--check"]
