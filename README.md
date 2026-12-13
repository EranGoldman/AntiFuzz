# AntiFuzz

Flask-based 3-layer 404 handler and anti-scanner fuzzer.

## Run with Docker

The same image and `docker-compose.yml` run locally and on a server.

### Prerequisites

Docker Engine **and** the Compose v2 plugin. On Ubuntu the `docker.io` package
does *not* pull in Compose (it is only a suggested package), which causes
`docker compose ...` to fail with an unhelpful `unknown shorthand flag` error:

```bash
sudo apt install docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
docker compose version            # should print v2.x
```

Group membership only applies to **new** login sessions. After `usermod` an
already-open terminal will still get `permission denied while trying to connect
to the Docker daemon socket`. Either log out and back in (or reboot for the full
fix), or start a shell that carries the group right away:

```bash
newgrp docker        # this shell only
id -nG | grep -q docker && echo "docker group active"
```

### Start

```bash
# Build and start in the background
docker compose up -d --build

# Follow logs
docker compose logs -f

# Stop and remove the container
docker compose down
```

The app is served by gunicorn and published on <http://localhost:8000> by default.

### Configuration

| Variable        | Default   | Purpose                                                        |
| --------------- | --------- | -------------------------------------------------------------- |
| `ANTIFUZZ_PORT` | `8000`    | Host port to publish.                                          |
| `ANTIFUZZ_BIND` | `0.0.0.0` | Host interface to bind. Use `127.0.0.1` behind a reverse proxy. |

Example for a server where nginx terminates TLS:

```bash
ANTIFUZZ_BIND=127.0.0.1 ANTIFUZZ_PORT=8000 docker compose up -d --build
```

### Notes

- The container runs as an unprivileged user and ships a healthcheck on `/`.
- `NotFoundPageService` keeps its repeat-visitor counter in process memory, so
  gunicorn runs a single worker with threads. Scaling to multiple workers or
  replicas requires moving that state to a shared store (e.g. Redis).
- `tests/` and `.github/` are excluded from the image via `.dockerignore`.

## Local development without Docker

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
flask --app wsgi:app run --debug
```

## Tests

```bash
pytest
```
