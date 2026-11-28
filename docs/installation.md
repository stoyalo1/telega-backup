# Docker installation

Telega Backup 0.0.1 provides an experimental CLI for disposable test data.

## Build and check the image

Run these commands from a source checkout on a host with Docker Engine and the Docker Compose plugin. The build selects the host architecture by default.

```sh
docker build -t telega-backup:0.0.1 .
docker run --rm --init telega-backup:0.0.1 --version
docker run --rm --init telega-backup:0.0.1 --check
```

The CLI should report `telega-backup 0.0.1` and `Telega Backup foundation: ready`. The readiness message verifies the installed CLI. The image uses a locked uv install on Python 3.12 slim Debian and runs as the dedicated UID and GID `10001`.

The Debian Bookworm runtime includes GNU TAR, Zstandard, age and Minisign. The verified AMD64 image used GNU TAR 1.34, Zstandard 1.5.4, age 1.1.1 and Minisign 0.11. The build installs the Debian packages with their available security updates and checks that the tools run as UID/GID `10001`.

Use synthetic sources owned by the container account and a writable output directory outside the source. Supply only public recipients to the capture container. [Encrypted capture and recovery](recovery-keys.md)

## Run with Docker Compose

```sh
docker compose --profile cli config
docker compose --profile cli build telega-backup
docker compose run --rm telega-backup --version
docker compose run --rm telega-backup --check
```

The `cli` profile leaves the one-shot service out of default stack startup. `docker compose run --rm` starts, checks and removes a container without applying the service restart policy. Compose uses an init process to forward shutdown signals. Docker captures CLI output through its standard logging. Port `8765` is reserved for the future dashboard. [Docker Compose profiles](https://docs.docker.com/compose/how-tos/profiles/)

### Persistent directories

Compose uses project-scoped Docker named volumes. Set any of the following variables in the shell or the stack's `.env` file to choose a different test volume name.

| Container path | Volume name override | Reserved use |
| --- | --- | --- |
| `/config` | `TELEGA_BACKUP_CONFIG_VOLUME` | Application configuration |
| `/data` | `TELEGA_BACKUP_DATA_VOLUME` | Application data |
| `/staging` | `TELEGA_BACKUP_STAGING_VOLUME` | Temporary backup and recovery work |

Fresh volumes use the permissions prepared in the image. Any existing test volumes must allow UID and GID `10001` to access them. Use separate test volumes for this foundation.

### Container diagnostics

```sh
docker compose run --rm telega-backup diagnostics --json
docker compose run --rm -e TELEGA_BACKUP_LOG_DIR=/data/logs \
  -e TELEGA_BACKUP_LOG_LEVEL=DEBUG telega-backup diagnostics --json
```

The second command enables file logging on the `/data` volume. The image configures `/config`, `/data` and `/staging` for diagnostics, with permissions assessed as UID and GID `10001`. [Logging settings](diagnostics.md#configuration)

### Dockge

Keep the full checkout in its own directory under Dockge's configured stacks directory so `compose.yaml` can build from the adjacent `Dockerfile` and source. Scan the stacks directory in Dockge, then run the one-shot Compose commands from the checkout on the Docker host. Leave the `cli` profile inactive for regular stack startup. [Dockge stack management](https://github.com/louislam/dockge#can-i-manage-existing-stacks)

### Optional Telegram Bot API

The `telegram` profile adds a self-hosted local Bot API server, and the `telegram-cli` profile adds an application container connected to its private bridge. Provision separate secret files, dedicated volumes and an approved test channel before enabling these profiles. [Telegram installation](telegram-storage.md#install-with-docker-compose-or-dockge)

## Architecture targets

The pinned base images provide both `linux/amd64` and `linux/arm64`. Build on the target platform or use a builder that already supports that platform. Verify the CLI on an ARM64 host or with existing emulation to record an ARM64 runtime result separately from the build. [Docker multi-platform builds](https://docs.docker.com/build/building/multi-platform/)

Portable export, import and complete and selective recovery passed in the non-root AMD64 image with disposable data. ARM64 build and runtime recovery verification remain pending.

The application, future privileged backup worker and optional Telegram Bot API roles are documented in the architecture notes. [Deployment boundaries](architecture.md#deployment-boundaries)
