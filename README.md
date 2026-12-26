# SafeShare

[![Tests](https://github.com/fjmerc/safeshare/actions/workflows/build-and-push.yml/badge.svg)](https://github.com/fjmerc/safeshare/actions/workflows/build-and-push.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/fjmerc/safeshare)](https://goreportcard.com/report/github.com/fjmerc/safeshare)

Self-hosted file sharing that gets out of your way. Upload a file, get a link, share it. Files auto-expire when you want them to. No accounts required.

**Version**: 1.12.0

![SafeShare Main Interface](docs/screenshots/main.png)
*Drag-drop upload, QR codes, dark mode, and installable as a PWA*

![Admin Dashboard](docs/screenshots/admin-dashboard.png)
*Optional admin dashboard for file management and system configuration*

---

## Get Running

### One command

```bash
docker run -d -p 8080:8080 \
  -v safeshare-data:/app/data \
  -v safeshare-uploads:/app/uploads \
  --name safeshare \
  fjmerc/safeshare:latest
```

Visit **http://localhost:8080** and start sharing files.

### With encryption and admin dashboard

```bash
docker run -d -p 8080:8080 \
  -e ENCRYPTION_KEY="$(openssl rand -hex 32)" \
  -e ADMIN_USERNAME=admin \
  -e ADMIN_PASSWORD="YourSecurePassword123!" \
  -v safeshare-data:/app/data \
  -v safeshare-uploads:/app/uploads \
  --name safeshare \
  fjmerc/safeshare:latest
```

This gives you AES-256 encryption at rest and an admin dashboard at `/admin/login`.

### Docker Compose (recommended)

```yaml
# docker-compose.yml
services:
  safeshare:
    image: fjmerc/safeshare:latest
    ports:
      - "8080:8080"
    environment:
      - ENCRYPTION_KEY=${ENCRYPTION_KEY}       # openssl rand -hex 32
      - ADMIN_USERNAME=admin
      - ADMIN_PASSWORD=${ADMIN_PASSWORD}
      - QUOTA_LIMIT_GB=100
      - DEFAULT_EXPIRATION_HOURS=24
      - TZ=America/New_York
    volumes:
      - safeshare-data:/app/data
      - safeshare-uploads:/app/uploads
    restart: unless-stopped

volumes:
  safeshare-data:
  safeshare-uploads:
```

```bash
export ENCRYPTION_KEY=$(openssl rand -hex 32)
export ADMIN_PASSWORD="YourSecurePassword123!"
docker compose up -d
```

### Without Docker

```bash
wget https://github.com/fjmerc/safeshare/releases/latest/download/safeshare-linux-amd64
chmod +x safeshare-linux-amd64
./safeshare-linux-amd64
```

---

## What You Get

- **Drag-and-drop and paste uploads** with automatic expiration and download limits
- **Password-protected files** for sensitive shares
- **QR code generation** for easy mobile sharing
- **Several files, one link**: a bundle shares a set of files under one link and QR code, and Save all saves every file with one button
- **End-to-end encryption** in the browser, the CLI and the SDKs (the key never reaches the server)
- **Resumable uploads and downloads** for large files
- **AES-256 encryption at rest** for everything stored on disk
- **Metadata stripping** removes EXIF, GPS, and author info from uploads
- **Anonymous mode** redacts all IP addresses from logs and database
- **Tor onion service support**: visitors' IP addresses never reach the server (see [what Ghost mode protects against, and what it doesn't](docs/DEPLOYMENT_MODES.md#what-ghost-mode-protects-against))
- **No-JavaScript drop page** for senders who can't run the server's code, encrypted on arrival to the recipient's [age](https://age-encryption.org) key
- **`safeshare-cli verify`** checks that a server sends the web app published with its release
- **Admin dashboard** for file management, user administration, and system config
- **User accounts** with invite-only registration, MFA, and SSO (optional)
- **API with tokens** for programmatic access and integrations
- **Webhook notifications** for file lifecycle events
- **Tamper-evident audit log** of logins, admin actions and file events (on by default outside anonymous mode)
- **Scheduled backups** with retention, plus a backup CLI
- **~26MB Docker image**, starts in under a second, runs on ~15MB RAM
- **Installable PWA** with offline support

---

## Deployment Modes

SafeShare can serve very different purposes depending on how you configure it:

```
ANONYMITY                                                              SECURITY
Protect users from the system                    Protect the operator from users

  [GHOST]           [STANDARD]           [HARDENED]           [FORTRESS]
```

| Mode | For | What it means |
|------|-----|---------------|
| **Ghost** | Whistleblowers, journalists, activists | Tor hidden service, no IP logging, E2E encryption, metadata stripping |
| **Standard** | Personal use, small teams | Secure defaults out of the box, minimal config |
| **Hardened** | Enterprises, internal tools | Auth required, optional MFA, webhooks, tamper-evident audit log |
| **Fortress** | Regulated industries (HIPAA, SOC2) | SSO, automated backups, audit log, malware scanning (PostgreSQL/S3 planned, not yet supported) |

Each mode comes with a complete docker-compose example and configuration guide. See **[Deployment Modes](docs/DEPLOYMENT_MODES.md)** for details.

---

## Documentation

| Topic | Guide |
|-------|-------|
| Choosing a deployment mode | [DEPLOYMENT_MODES.md](docs/DEPLOYMENT_MODES.md) |
| Production deployment | [PRODUCTION.md](docs/PRODUCTION.md) |
| API reference | [API_REFERENCE.md](docs/API_REFERENCE.md) |
| Security and compliance | [SECURITY.md](docs/SECURITY.md) |
| Reverse proxy setup | [REVERSE_PROXY.md](docs/REVERSE_PROXY.md) |
| SSO / MFA setup | [SSO_SETUP.md](docs/SSO_SETUP.md) / [MFA_SETUP.md](docs/MFA_SETUP.md) |
| Backup and restore | [BACKUP_RESTORE.md](docs/BACKUP_RESTORE.md) |
| Tor hidden service | [TOR_DEPLOYMENT.md](docs/TOR_DEPLOYMENT.md) |
| E2E encryption | [E2E_ENCRYPTION.md](docs/E2E_ENCRYPTION.md) |
| Monitoring (Prometheus) | [PROMETHEUS.md](docs/PROMETHEUS.md) |
| Architecture | [ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Troubleshooting | [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |
| All documentation | [docs/](docs/README.md) |

---

## Contributing

Contributions welcome. See [CONTRIBUTING.md](docs/CONTRIBUTING.md) for guidelines and [VERSION_STRATEGY.md](docs/VERSION_STRATEGY.md) for the branching strategy. PRs go to the `develop` branch.

## License

MIT License - See [LICENSE](LICENSE) for details.

## Support

- [GitHub Issues](https://github.com/fjmerc/safeshare/issues) - Bugs and feature requests
- [Security Issues](docs/SECURITY.md) - Responsible disclosure
- [Changelog](docs/CHANGELOG.md) - Version history
