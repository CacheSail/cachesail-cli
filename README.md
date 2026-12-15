# CacheSail CLI

Zero-key, RBAC-enforced container port-forwarding and interactive PTY shell access for CacheSail applications (`gce_compose` runtime lanes).

## Installation

### Homebrew (macOS & Linux)

```bash
brew install cachesail/tap/cachesail
```

Upgrade later with:

```bash
brew upgrade cachesail
```

### GitHub Releases (macOS, Linux, Windows)

Download prebuilt binaries and `checksums.txt` from [GitHub Releases](https://github.com/CacheSail/cachesail-cli/releases/latest).

### From Source (Go 1.23+)

```bash
go build -o ./bin/cachesail ./cmd/cachesail
./bin/cachesail --help
```

## Quick Start

```bash
# 1. Authenticate in your browser (stores revocable session in ~/.cachesail/credentials.json, chmod 0600)
cachesail login

# 2. Inspect your apps & discovered service ports
cachesail apps
cachesail services realask-backend

# 3. Forward PostgreSQL / Redis / RabbitMQ straight to 127.0.0.1
cachesail tunnel realask-backend --service postgres
# -> Connect pgAdmin / TablePlus / DBeaver / psql to 127.0.0.1:5432

# 4. Open an interactive PTY shell inside any running app/backing container
cachesail shell realask-backend --service api
```
