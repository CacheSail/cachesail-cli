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

# 2. Validate & plan declarative Pods / Sites (cachesail.yaml)
cachesail validate
cachesail drift
cachesail plan --target pod.api
cachesail apply --target pod.api --deploy

# 3. Manage Workspace Secrets (cachesail.secrets.yaml — never committed to Git)
cachesail secrets validate -f cachesail.secrets.yaml
cachesail secrets push -f cachesail.secrets.yaml
cachesail secrets list
cachesail secrets pull -o cachesail.secrets.yaml

# 4. Pull remote changes to resolve UI drift & deploy
cachesail pull --target pod.api
cachesail deploy pod.api

# 5. Legacy container tunnel & interactive PTY shell
cachesail apps
cachesail services realask-backend
cachesail tunnel realask-backend --service postgres
cachesail shell realask-backend --service api
```
