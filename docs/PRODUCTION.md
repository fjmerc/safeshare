# Production Deployment Guide - SafeShare

This guide walks you through deploying SafeShare to production with enterprise-grade security and reliability.

**Prerequisites**:
- Docker installed
- Domain name with DNS configured
- Server with minimum 2GB RAM, 20GB disk space
- Basic understanding of Docker and reverse proxies

---

## Table of Contents

1. [Quick Start (TL;DR)](#quick-start-tldr)
2. [Pre-Deployment Security Hardening](#pre-deployment-security-hardening)
3. [HTTPS Setup (Critical)](#https-setup-critical)
4. [Environment Configuration](#environment-configuration)
5. [Database & Storage Setup](#database--storage-setup)
6. [Monitoring & Logging](#monitoring--logging)
7. [Backup Strategy](#backup-strategy)
8. [Post-Deployment Verification](#post-deployment-verification)
9. [Maintenance & Updates](#maintenance--updates)

---

## Quick Start (TL;DR)

```bash
# 1. Generate encryption key
ENCRYPTION_KEY=$(openssl rand -hex 32)

# 2. Deploy with Traefik (automatic HTTPS)
docker network create web

docker run -d \
  -p 80:80 -p 443:443 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v traefik-certs:/letsencrypt \
  --name traefik \
  --network web \
  traefik:v2.10 \
  --api.dashboard=true \
  --providers.docker=true \
  --providers.docker.exposedbydefault=false \
  --entrypoints.web.address=:80 \
  --entrypoints.websecure.address=:443 \
  --certificatesresolvers.letsencrypt.acme.email=your@email.com \
  --certificatesresolvers.letsencrypt.acme.storage=/letsencrypt/acme.json \
  --certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=web

# 3. Deploy SafeShare with HTTPS enabled
docker run -d \
  --name safeshare \
  --network web \
  -e ENCRYPTION_KEY="$ENCRYPTION_KEY" \
  -e ADMIN_USERNAME=admin \
  -e ADMIN_PASSWORD="YourStrongPassword123!" \
  -e RATE_LIMIT_UPLOAD=10 \
  -e RATE_LIMIT_DOWNLOAD=100 \
  -e MAX_EXPIRATION_HOURS=168 \
  -e QUOTA_LIMIT_GB=50 \
  -e BLOCKED_EXTENSIONS=".exe,.bat,.cmd,.sh,.ps1,.dll,.so,.msi,.scr,.vbs,.jar" \
  -e TZ=Europe/Berlin \
  -v safeshare-data:/app/data \
  -v safeshare-uploads:/app/uploads \
  -l "traefik.enable=true" \
  -l "traefik.http.routers.safeshare.rule=Host(\`share.yourdomain.com\`)" \
  -l "traefik.http.routers.safeshare.entrypoints=websecure" \
  -l "traefik.http.routers.safeshare.tls.certresolver=letsencrypt" \
  -l "traefik.http.services.safeshare.loadbalancer.server.port=8080" \
  --restart unless-stopped \
  safeshare:latest

# 4. Store encryption key securely
echo "$ENCRYPTION_KEY" > /secure/path/safeshare-encryption-key.txt
chmod 600 /secure/path/safeshare-encryption-key.txt
```

**⚠️ CRITICAL**: Before deploying, read the [Pre-Deployment Security Hardening](#pre-deployment-security-hardening) section!

---

## Pre-Deployment Security Hardening

### 1. Fix Critical Security Issues

> **Note**: Both fixes below are already part of current releases: `HTTPS_ENABLED=true` turns on the `Secure` cookie flag, and user login is rate limited per IP (5 failed attempts per 15 minutes). On a current image you only need to set `HTTPS_ENABLED=true`; the code listings are kept for reference when building from a very old checkout.

**Required changes before production deployment (older versions only):**

#### A. Enable Secure Cookie Flag

**Option 1: Environment Variable (Recommended)**

Add to your code:
```go
// internal/config/config.go
type Config struct {
    // ... existing fields ...
    HTTPSEnabled bool
}

func Load() *Config {
    httpsEnabled := os.Getenv("HTTPS_ENABLED") == "true"

    return &Config{
        // ... existing fields ...
        HTTPSEnabled: httpsEnabled,
    }
}
```

Update cookie settings:
```go
// internal/middleware/admin.go:185
cookie := &http.Cookie{
    Name:     "csrf_token",
    Value:    token,
    Path:     "/admin",
    HttpOnly: false,
    Secure:   cfg.HTTPSEnabled, // ✅ Use config
    SameSite: http.SameSiteStrictMode,
}

// internal/handlers/user_auth.go:124, 180
http.SetCookie(w, &http.Cookie{
    Name:     "user_session",
    Value:    sessionToken,
    Path:     "/",
    HttpOnly: true,
    Secure:   cfg.HTTPSEnabled, // ✅ Use config
    SameSite: http.SameSiteStrictMode,
})
```

Set environment variable:
```bash
-e HTTPS_ENABLED=true
```

**Option 2: Hardcode (Quick Fix)**

Simply change `Secure: false` to `Secure: true` in:
- `internal/middleware/admin.go:186`
- `internal/handlers/user_auth.go:124`
- `internal/handlers/user_auth.go:180`

#### B. Add User Login Rate Limiting

Create middleware:
```go
// internal/middleware/ratelimit.go (add new function)
// RateLimitUserLogin rate limits user login attempts
func RateLimitUserLogin() func(http.Handler) http.Handler {
    type loginAttempt struct {
        count      int
        lastAttempt time.Time
    }

    attempts := make(map[string]*loginAttempt)
    maxAttempts := 5
    windowMinutes := 15

    return func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            clientIP := getClientIP(r)

            // Clean up old entries
            now := time.Now()
            for ip, attempt := range attempts {
                if now.Sub(attempt.lastAttempt) > time.Duration(windowMinutes)*time.Minute {
                    delete(attempts, ip)
                }
            }

            // Check rate limit
            if attempt, exists := attempts[clientIP]; exists {
                if attempt.count >= maxAttempts {
                    if now.Sub(attempt.lastAttempt) < time.Duration(windowMinutes)*time.Minute {
                        slog.Warn("user login rate limit exceeded",
                            "ip", clientIP,
                            "attempts", attempt.count,
                        )
                        http.Error(w, "Too many login attempts. Please try again later.", http.StatusTooManyRequests)
                        return
                    }
                    attempt.count = 0
                }
            }

            defer func() {
                if attempts[clientIP] == nil {
                    attempts[clientIP] = &loginAttempt{}
                }
                attempts[clientIP].count++
                attempts[clientIP].lastAttempt = now
            }()

            next.ServeHTTP(w, r)
        })
    }
}
```

Update route registration:
```go
// cmd/safeshare/main.go
rateLimitedUserLogin := middleware.RateLimitUserLogin()(
    http.HandlerFunc(handlers.UserLoginHandler(db, cfg)),
)
mux.Handle("/api/auth/login", rateLimitedUserLogin)
```

**Rebuild after making these changes:**
```bash
docker build -t safeshare:<version> .
```

---

## HTTPS Setup (Critical)

SafeShare does NOT include built-in TLS. You **MUST** use a reverse proxy with HTTPS.

### Option 1: Traefik (Recommended - Automatic Let's Encrypt)

**Advantages**: Automatic certificate management, Docker integration, easy configuration

```bash
# Create Docker network
docker network create web

# Deploy Traefik
docker run -d \
  -p 80:80 \
  -p 443:443 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v traefik-certs:/letsencrypt \
  --name traefik \
  --network web \
  traefik:v2.10 \
  --api.dashboard=true \
  --providers.docker=true \
  --providers.docker.exposedbydefault=false \
  --entrypoints.web.address=:80 \
  --entrypoints.web.http.redirections.entryPoint.to=websecure \
  --entrypoints.web.http.redirections.entryPoint.scheme=https \
  --entrypoints.websecure.address=:443 \
  --certificatesresolvers.letsencrypt.acme.email=your@email.com \
  --certificatesresolvers.letsencrypt.acme.storage=/letsencrypt/acme.json \
  --certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=web

# Deploy SafeShare with Traefik labels
docker run -d \
  --name safeshare \
  --network web \
  -e HTTPS_ENABLED=true \
  -e ENCRYPTION_KEY="$(openssl rand -hex 32)" \
  -e ADMIN_USERNAME=admin \
  -e ADMIN_PASSWORD="YourStrongPassword123!" \
  -v safeshare-data:/app/data \
  -v safeshare-uploads:/app/uploads \
  -l "traefik.enable=true" \
  -l "traefik.http.routers.safeshare.rule=Host(\`share.yourdomain.com\`)" \
  -l "traefik.http.routers.safeshare.entrypoints=websecure" \
  -l "traefik.http.routers.safeshare.tls.certresolver=letsencrypt" \
  -l "traefik.http.services.safeshare.loadbalancer.server.port=8080" \
  --restart unless-stopped \
  safeshare:latest
```

### Option 2: Caddy (Automatic HTTPS, Zero Config)

```bash
# Caddyfile
share.yourdomain.com {
    reverse_proxy safeshare:8080
}
```

```bash
docker run -d \
  -p 80:80 -p 443:443 \
  -v $PWD/Caddyfile:/etc/caddy/Caddyfile \
  -v caddy_data:/data \
  caddy:latest

docker run -d \
  --name safeshare \
  --link caddy \
  -e HTTPS_ENABLED=true \
  safeshare:latest
```

### Option 3: nginx + Certbot

```bash
# nginx.conf
server {
    listen 443 ssl http2;
    server_name share.yourdomain.com;

    ssl_certificate /etc/letsencrypt/live/share.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/share.yourdomain.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    location / {
        proxy_pass http://safeshare:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {
    listen 80;
    server_name share.yourdomain.com;
    return 301 https://$server_name$request_uri;
}
```

```bash
# Get Let's Encrypt certificate
certbot certonly --nginx -d share.yourdomain.com

# Deploy nginx
docker run -d \
  -p 80:80 -p 443:443 \
  -v $PWD/nginx.conf:/etc/nginx/conf.d/default.conf \
  -v /etc/letsencrypt:/etc/letsencrypt:ro \
  nginx:alpine

# Deploy SafeShare
docker run -d --name safeshare -e HTTPS_ENABLED=true safeshare:latest
```

---

## Environment Configuration

### Required Environment Variables

```bash
# Security (Required)
HTTPS_ENABLED=true                    # Enable secure cookies
ENCRYPTION_KEY=<64-char-hex>          # Generate: openssl rand -hex 32
ADMIN_USERNAME=admin                  # Admin dashboard username
ADMIN_PASSWORD=<strong-password>      # Minimum 16 characters recommended

# File Security
BLOCKED_EXTENSIONS=".exe,.bat,.cmd,.sh,.ps1,.dll,.so,.msi,.scr,.vbs,.jar,.com,.app,.deb,.rpm"
MAX_FILE_SIZE=104857600               # 100MB in bytes
MAX_EXPIRATION_HOURS=168              # 7 days

# Rate Limiting
RATE_LIMIT_UPLOAD=10                  # Uploads per hour per IP
RATE_LIMIT_DOWNLOAD=100               # Downloads per hour per IP
RATE_LIMIT_IPV6_PREFIX=64             # IPv6 clients are rate-limited/capped per this prefix width, not per address (48-128; 128 = per-address)

# Storage
QUOTA_LIMIT_GB=50                     # Total storage quota (0 = unlimited)
UPLOAD_DIR=/app/uploads               # File storage directory
DB_PATH=/app/data/safeshare.db        # Database path

# Sessions
SESSION_EXPIRY_HOURS=24               # Session lifetime

# Operational
TZ=Europe/Berlin                      # Timezone for display (logs always UTC)
PUBLIC_URL=https://share.yourdomain.com  # Public-facing URL
CLAIM_CODE_LENGTH=16                  # Claim code length, 8-32 (shorter = easier to guess)
SHORT_CLAIM_LINKS=false               # true = share links as /<code> (redirects to /api/claim/<code>)
```

### Optional Environment Variables

```bash
# Defaults
PORT=8080                             # HTTP server port
DEFAULT_EXPIRATION_HOURS=24           # Default file expiration
CLEANUP_INTERVAL_MINUTES=60           # Cleanup worker interval
```

Each file in a bundle (several files under one link) counts as one upload and one download, so `RATE_LIMIT_UPLOAD` and `RATE_LIMIT_DOWNLOAD` should both be at least `MAX_FILES_PER_BUNDLE` (default 10, maximum 100). Set both well above it (for example 300 for 100 files), because retries, page reloads and wrong passwords count as well. The default upload limit (10) equals the default bundle size, so one full bundle uses up the whole hour.

### Additional Environment Variables

Defaults are read from the configuration code (`internal/config`, `internal/utils/assembly_lease.go`).

**Data, audit log and backups**

| Variable | Default | Description |
|----------|---------|-------------|
| `DATA_DIR` | `./data` | Data directory; backups go to `<DATA_DIR>/backups` unless `BACKUP_DIR` is set. The Docker image runs from `/app`, so this resolves to `/app/data` |
| `BACKUP_DIR` | `<DATA_DIR>/backups` | Where backups are written (and where scheduled-backup retention deletes from; see [BACKUP_RESTORE.md](BACKUP_RESTORE.md)) |
| `AUTO_BACKUP_ENABLED` | `false` | Enable scheduled backups |
| `AUTO_BACKUP_SCHEDULE` | `0 2 * * *` | Cron expression |
| `AUTO_BACKUP_MODE` | `full` | `full`, `database` or `config` |
| `AUTO_BACKUP_RETENTION_DAYS` | `30` | Days to keep backups; `0` = forever. **Deletes every `backup-*` folder in `BACKUP_DIR` older than this, including manual backups** |
| `AUDIT_LOG` | `auto` | Tamper-evident audit log: `auto` (on, except in anonymous mode), `true`, `false`. Other values stop startup |
| `AUDIT_LOG_KEY` | generated `audit.key` | 64 hex characters (32 bytes) used to sign the audit log. If unset, a key is generated into `audit.key` next to the database on first start. Instances sharing a database must share it |
| `ANONYMOUS_MODE` | `false` | Ghost mode: keeps IPs, user agents and upload hashes out of storage and identifying data out of logs; blocks webhooks and SSO. See [DEPLOYMENT_MODES.md](DEPLOYMENT_MODES.md#ghost-mode) |
| `REQUIRE_CLIENT_ENCRYPTION` | value of `ANONYMOUS_MODE` | Refuse uploads that weren't encrypted in the browser (`400 CLIENT_ENCRYPTION_REQUIRED`). See [E2E_ENCRYPTION.md](E2E_ENCRYPTION.md#requiring-client-side-encryption) |
| `STRIP_METADATA` | value of `ANONYMOUS_MODE` | Strip identifying metadata from uploads (in the browser before encryption for JPEG, PNG, Office and PDF files; on the server for unencrypted uploads) |
| `METRICS_IN_ANONYMOUS_MODE` | `false` | Keep serving `/metrics` in anonymous mode |
| `DROP_RECIPIENT` | unset | age public key (`age1…` or `age1pq1…`) that turns on the no-JavaScript drop page at `/drop`; drops are encrypted to it on arrival. See [DROP_PAGE.md](DROP_PAGE.md) |
| `DROP_MAX_SIZE` | `52428800` | Largest drop in bytes (held in memory; also capped by `MAX_FILE_SIZE`) |
| `DROP_MAX_CONCURRENT` | `2` | Full-size drops that may be arriving and being processed at once (1 to 64); more get `503` |
| `DROP_EXPIRATION_HOURS` | `168` | How long a drop is kept (capped by `MAX_EXPIRATION_HOURS`) |
| `DROP_ALLOW_WITHOUT_LOGIN` | `false` | Confirms the drop page (which never asks for a login) on a server with `REQUIRE_AUTH_FOR_UPLOAD=true`; without it SafeShare won't start with both |

**Chunked upload assembly**

| Variable | Default | Description |
|----------|---------|-------------|
| `ASSEMBLY_WORKERS_MAX` | `10` | Maximum concurrent chunked-upload assembly workers; requests beyond this get `503` |
| `ASSEMBLY_LEASE_TTL` | `2m` | How long an assembly worker's lease lasts before it must renew or be taken over (Go duration, 30s to 30m; out-of-range values fall back to the default) |
| `ASSEMBLY_MAX_ATTEMPTS` | `5` | Attempts per upload before it fails with `ASSEMBLY_RETRIES_EXHAUSTED` (1 to 20) |
| `ASSEMBLY_SHUTDOWN_GRACE` | `30s` | How long shutdown waits for in-progress assemblies (Go duration, 5s to 5m) |

**Downloads of encrypted files**

| Variable | Default | Description |
|----------|---------|-------------|
| `DOWNLOAD_DECRYPT_MEMORY_BUDGET` | `268435456` (256 MiB) | Process-wide ceiling on decrypt memory across concurrent encrypted downloads; must be positive. A download that can't get a share in a few seconds gets `503` with `Retry-After` |
| `LEGACY_DECRYPT_MAX_BYTES` | `134217728` (128 MiB) | Largest legacy (pre-SFSE) encrypted file that will be decrypted into memory; larger ones fail with `500`. Run `migrate-encryption` to upgrade them. Must be positive |
| `MAX_ENCRYPTED_DOWNLOADS_PER_IP` | `8` | Concurrent encrypted downloads per client IP across all files; `0` disables. Raise or disable behind a proxy where all clients share one IP (for example Tor) |
| `MAX_INFLIGHT_PER_IP_PER_FILE` | `3` | Concurrent download reservations per (file, IP); `0` disables |

**API tokens, MFA, SSO, webhooks**

| Variable | Default | Description |
|----------|---------|-------------|
| `MAX_API_TOKENS_PER_USER` | `10` | Maximum API tokens per user (1 to 1000) |
| `MAX_API_TOKEN_EXPIRY_DAYS` | `365` | Maximum API token lifetime in days (1 to 3650) |
| `MFA_ENABLED` | `false` | Enable MFA |
| `MFA_REQUIRED` | `false` | Not yet enforced: only logs a message for users without MFA (see [MFA_SETUP.md](MFA_SETUP.md)) |
| `MFA_ISSUER` | `SafeShare` | Issuer name in authenticator apps (1 to 64 characters) |
| `MFA_TOTP_ENABLED` | `true` | Allow authenticator-app (TOTP) codes |
| `MFA_WEBAUTHN_ENABLED` | `true` | Allow security keys (WebAuthn). At least one of the two methods must be enabled when MFA is on |
| `MFA_RECOVERY_CODES_COUNT` | `10` | Recovery codes generated per user (5 to 20) |
| `MFA_CHALLENGE_EXPIRY_MINUTES` | `5` | How long a login MFA challenge stays valid (1 to 30) |
| `SSO_STATE_EXPIRY_MINUTES` | `10` | How long an SSO login state is valid (5 to 60) |
| `WEBHOOK_ALLOW_PRIVATE_TARGETS` | `false` | Allow webhook deliveries to private/loopback addresses (homelab/dev opt-out of the default block) |

### Dynamic Settings (v1.1.0+)

**Important:** Starting with v1.1.0, most admin settings persist to the database and can be changed dynamically via the admin dashboard **without requiring a restart**.

**Settings with Database Persistence:**
- `QUOTA_LIMIT_GB` - Storage quota limit
- `MAX_FILE_SIZE` - Maximum upload file size
- `DEFAULT_EXPIRATION_HOURS` - Default file expiration time
- `MAX_EXPIRATION_HOURS` - Maximum allowed expiration time
- `RATE_LIMIT_UPLOAD` - Upload rate limit per IP
- `RATE_LIMIT_DOWNLOAD` - Download rate limit per IP
- `BLOCKED_EXTENSIONS` - Blocked file extensions list

**How It Works:**
1. On first startup, SafeShare uses environment variable values
2. Changes made via admin dashboard are saved to the database
3. On subsequent restarts, database settings override environment variables
4. Settings take effect immediately (no restart required)

**Recommendation:** Set sensible defaults via environment variables, then use the admin dashboard for runtime adjustments.

### Secrets Management

**DO NOT** hardcode secrets in docker-compose.yml or scripts!

**Development**:
```bash
# Use .env file (add to .gitignore)
echo "ENCRYPTION_KEY=$(openssl rand -hex 32)" > .env
echo "ADMIN_PASSWORD=..." >> .env
docker run --env-file .env safeshare:latest
```

**Production**:

**Option 1: Docker Secrets**
```bash
# Create secrets
echo "$(openssl rand -hex 32)" | docker secret create safeshare_key -
echo "YourStrongPassword" | docker secret create safeshare_admin_pass -

# Use in Docker Swarm
docker service create \
  --name safeshare \
  --secret safeshare_key \
  --secret safeshare_admin_pass \
  safeshare:latest
```

**Option 2: Environment Variables from Vault/AWS Secrets Manager**
```bash
# Fetch from AWS Secrets Manager
ENCRYPTION_KEY=$(aws secretsmanager get-secret-value \
  --secret-id safeshare/encryption-key \
  --query SecretString \
  --output text)

docker run -e ENCRYPTION_KEY="$ENCRYPTION_KEY" safeshare:latest
```

**Option 3: Kubernetes Secrets**
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: safeshare-secrets
type: Opaque
data:
  encryption-key: <base64-encoded>
  admin-password: <base64-encoded>
```

---

## Database & Storage Setup

### Volume Strategy

**Persistent volumes are CRITICAL** - data loss will occur without them!

```bash
# Create named volumes (recommended for production)
docker volume create safeshare-data      # Database
docker volume create safeshare-uploads   # File storage

# Mount volumes
docker run -d \
  -v safeshare-data:/app/data \
  -v safeshare-uploads:/app/uploads \
  safeshare:latest
```

**Bind mounts (alternative)**:
```bash
mkdir -p /var/safeshare/{data,uploads}
chown -R 1000:1000 /var/safeshare  # Match container user

docker run -d \
  -v /var/safeshare/data:/app/data \
  -v /var/safeshare/uploads:/app/uploads \
  safeshare:latest
```

### Storage Requirements

- **SQLite and local filesystem only**: the server runs against a SQLite database and a local uploads directory. PostgreSQL and S3 are not yet supported (the server refuses to start with `DATABASE_TYPE=postgresql` or `STORAGE_TYPE=s3`), and running multiple instances against one database is not supported.
- **Uploads volume must be a local filesystem with free space for uploads in flight**: uploads are streamed to a temporary file under `/app/uploads/.spool/` (v1.9.0+) and chunks are stored under `/app/uploads/.partial/` before the final file is written, so budget free space beyond the stored files. Avoid network filesystems for the uploads volume (chunk handling uses hard links and fails over to a less strict path on filesystems without them, with a warning in the logs).
- The temporary spool files are unlinked as soon as they are created, so nothing is left behind after a crash.

### Database Maintenance

SafeShare uses SQLite with WAL mode for better concurrency.

**Vacuum database** (reclaim space):
```bash
# Stop SafeShare
docker stop safeshare

# Backup first!
docker run --rm \
  -v safeshare-data:/data \
  -v $(pwd):/backup \
  alpine tar czf /backup/safeshare-db-backup.tar.gz /data

# Vacuum
docker run --rm \
  -v safeshare-data:/app/data \
  --entrypoint sqlite3 \
  safeshare:latest \
  /app/data/safeshare.db "VACUUM;"

# Restart
docker start safeshare
```

**Check database integrity**:
```bash
docker exec safeshare sqlite3 /app/data/safeshare.db "PRAGMA integrity_check;"
```

---

## Monitoring & Logging

### Health Checks

SafeShare provides three health check endpoints with intelligent status detection for container orchestration and monitoring.

#### Health Check Endpoints

**1. `/health` - Comprehensive Health Check**

Full health status with detailed metrics:

```bash
curl https://share.yourdomain.com/health
```

Response when healthy:
```json
{
  "status": "healthy",
  "uptime_seconds": 3600,
  "total_files": 42,
  "storage_used_bytes": 5368709120,
  "disk_total_bytes": 107374182400,
  "disk_free_bytes": 53687091200,
  "disk_used_percent": 50.0,
  "disk_available_bytes": 53687091200,
  "quota_limit_bytes": 53687091200,
  "quota_used_percent": 10.0,
  "database_metrics": {
    "size_bytes": 102400,
    "size_mb": 0.1,
    "page_count": 25,
    "page_size": 4096,
    "index_count": 5,
    "wal_size_bytes": 8192
  }
}
```

Response when degraded (HTTP 503):
```json
{
  "status": "degraded",
  "status_details": [
    "warning: disk space low (1.5 GB remaining)",
    "warning: quota usage high (96.5%)"
  ],
  "uptime_seconds": 3600,
  ...
}
```

Response when unhealthy (HTTP 503):
```json
{
  "status": "unhealthy",
  "status_details": [
    "critical: disk space < 500MB (400 MB remaining)"
  ],
  "uptime_seconds": 3600,
  ...
}
```

**2. `/health/live` - Liveness Probe** (fast, < 10ms)

Minimal check: Is the process alive and can it ping the database?

```bash
curl https://share.yourdomain.com/health/live
```

Response:
```json
{"status": "alive"}  // HTTP 200 OK
{"status": "unhealthy"}  // HTTP 503 if database unreachable
```

**3. `/health/ready` - Readiness Probe**

Comprehensive check: Is the instance ready to accept traffic?

```bash
curl https://share.yourdomain.com/health/ready
```

Returns same response as `/health` with intelligent status detection.

#### Health Status Conditions

**Unhealthy (HTTP 503) - Critical failure requiring restart:**
- Database connection fails
- Database query fails
- Disk space < 500MB
- Disk usage > 98%
- Upload directory not writable

**Degraded (HTTP 503) - Warning, operational but problematic:**
- Disk space < 2GB
- Disk usage > 90%
- Quota usage > 95%
- Database WAL file > 100MB (needs checkpointing)
- Stats query takes > 100ms

**Healthy (HTTP 200) - All systems operational:**
- All checks pass
- Adequate resources available

#### Docker Health Check

Use the liveness endpoint for fast health checks:

```bash
docker run -d \
  --health-cmd="wget --no-verbose --tries=1 --spider http://localhost:8080/health/live || exit 1" \
  --health-interval=30s \
  --health-timeout=5s \
  --health-start-period=5s \
  --health-retries=3 \
  safeshare:latest
```

#### Kubernetes Probes

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: safeshare
spec:
  containers:
  - name: safeshare
    image: safeshare:latest
    ports:
    - containerPort: 8080
    livenessProbe:
      httpGet:
        path: /health/live
        port: 8080
      initialDelaySeconds: 5
      periodSeconds: 10
      timeoutSeconds: 2
      failureThreshold: 3
    readinessProbe:
      httpGet:
        path: /health/ready
        port: 8080
      initialDelaySeconds: 10
      periodSeconds: 5
      timeoutSeconds: 3
      failureThreshold: 2
```

#### Health Check Troubleshooting

**Status: degraded**
- Check disk space: `df -h`
- Check quota usage in `/health` response
- Monitor database WAL size: `ls -lh /app/data/safeshare.db-wal`
- Consider running VACUUM or checkpoint

**Status: unhealthy**
- Check database connectivity: `docker exec safeshare sqlite3 /app/data/safeshare.db "SELECT 1"`
- Check disk space: `df -h` (must have > 500MB free)
- Check upload directory permissions: `docker exec safeshare ls -la /app/uploads`
- Review logs: `docker logs safeshare --tail 100`

**Liveness probe failing**
- Database is unreachable (restart required)
- Process is deadlocked (restart required)

**Readiness probe failing**
- Disk space critically low (free up space)
- Quota exhausted (increase quota or delete files)
- Upload directory permission issues (fix permissions)

### Log Aggregation

SafeShare uses JSON-structured logging for easy aggregation.

**Splunk**:
```bash
# Forward Docker logs to Splunk
docker run -d \
  --log-driver=splunk \
  --log-opt splunk-token=<token> \
  --log-opt splunk-url=https://splunk.example.com:8088 \
  safeshare:latest
```

**ELK Stack (Elasticsearch, Logstash, Kibana)**:
```bash
# Logstash pipeline
input {
  docker {
    host => "unix:///var/run/docker.sock"
    codec => json
  }
}

filter {
  if [docker][name] == "safeshare" {
    json {
      source => "message"
    }
  }
}

output {
  elasticsearch {
    hosts => ["elasticsearch:9200"]
    index => "safeshare-%{+YYYY.MM.dd}"
  }
}
```

**Datadog**:
```bash
docker run -d \
  --label com.datadoghq.ad.logs='[{"source":"safeshare","service":"safeshare"}]' \
  safeshare:latest
```

**CloudWatch (AWS)**:
```bash
docker run -d \
  --log-driver=awslogs \
  --log-opt awslogs-region=us-east-1 \
  --log-opt awslogs-group=safeshare \
  --log-opt awslogs-stream=production \
  safeshare:latest
```

### Security Alerts

Set up alerts for security events:

```bash
# Alert on multiple failed login attempts
docker logs safeshare | jq -r '
  select(.msg=="admin login failed" or .msg=="user login failed") |
  .client_ip
' | sort | uniq -c | awk '$1 > 5 { print $2 }'

# Alert on blocked file uploads
docker logs safeshare | jq -r '
  select(.msg=="blocked file extension") |
  "\(.timestamp) \(.client_ip) attempted to upload \(.extension)"
'

# Alert on quota exceeded
docker logs safeshare | jq -r '
  select(.msg=="quota exceeded") |
  "\(.timestamp) Quota exceeded: \(.current_usage_gb)GB / \(.quota_limit_gb)GB"
'
```

### Metrics Collection

Use Prometheus for metrics:

```bash
# Add to SafeShare: Prometheus exporter endpoint
# For now, scrape /health endpoint

# prometheus.yml
scrape_configs:
  - job_name: 'safeshare'
    static_configs:
      - targets: ['safeshare:8080']
    metrics_path: '/health'
    scrape_interval: 60s
```

---

## Backup Strategy

### What to Backup

1. **Database** (`/app/data/safeshare.db`) - Contains all metadata
2. **Uploads** (`/app/uploads/`) - Contains actual files
3. **Encryption Key** - CRITICAL: Lost key = lost encrypted files
4. **Audit log key** (`/app/data/audit.key`, or the `AUDIT_LOG_KEY` value) - The audit log's signing key is deliberately not stored in the database. Back it up with the database; without it, audit log integrity verification reports the older entries as signed with a different key after a restore onto a new server. The `/data` volume backup in the script below already includes `audit.key`; if you set `AUDIT_LOG_KEY` instead, keep that secret with your encryption key.

SafeShare's built-in backups (Admin Dashboard, `safeshare-backup` CLI, scheduled backups) cover the database and uploads but not `audit.key`; see [BACKUP_RESTORE.md](BACKUP_RESTORE.md). If you enable scheduled backups with retention, note that retention deletes every `backup-*` folder in `BACKUP_DIR` older than the retention period, manual backups included.

### Backup Script

```bash
#!/bin/bash
# backup-safeshare.sh

BACKUP_DIR="/backups/safeshare"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="safeshare_backup_${TIMESTAMP}.tar.gz"

# Create backup directory
mkdir -p "$BACKUP_DIR"

# Backup database and uploads
docker run --rm \
  -v safeshare-data:/data \
  -v safeshare-uploads:/uploads \
  -v "$BACKUP_DIR":/backup \
  alpine tar czf "/backup/$BACKUP_FILE" /data /uploads

# Verify backup
if [ -f "$BACKUP_DIR/$BACKUP_FILE" ]; then
  echo "Backup created: $BACKUP_FILE"
  echo "Size: $(du -h "$BACKUP_DIR/$BACKUP_FILE" | cut -f1)"

  # Optional: Upload to S3
  # aws s3 cp "$BACKUP_DIR/$BACKUP_FILE" s3://my-backup-bucket/safeshare/

  # Optional: Keep only last 7 days
  find "$BACKUP_DIR" -name "safeshare_backup_*.tar.gz" -mtime +7 -delete
else
  echo "ERROR: Backup failed!"
  exit 1
fi
```

**Schedule with cron**:
```bash
# Daily backup at 2 AM
0 2 * * * /usr/local/bin/backup-safeshare.sh >> /var/log/safeshare-backup.log 2>&1
```

### Restore from Backup

```bash
#!/bin/bash
# restore-safeshare.sh

BACKUP_FILE="$1"

if [ ! -f "$BACKUP_FILE" ]; then
  echo "Usage: $0 <backup-file.tar.gz>"
  exit 1
fi

# Stop SafeShare
docker stop safeshare

# Restore data
docker run --rm \
  -v safeshare-data:/data \
  -v safeshare-uploads:/uploads \
  -v "$(dirname "$BACKUP_FILE")":/backup \
  alpine sh -c "
    rm -rf /data/* /uploads/*
    tar xzf /backup/$(basename "$BACKUP_FILE") -C /
  "

# Restart SafeShare
docker start safeshare

echo "Restore complete!"
```

### Encryption Key Backup

**CRITICAL**: Store encryption key separately from backups!

```bash
# Store in password manager (1Password, LastPass, Bitwarden)
# Or store in separate secure location

# Bad: Encryption key in same backup as encrypted files
# Good: Encryption key in password manager, backups in S3
```

---

## Post-Deployment Verification

### Security Checklist

```bash
# 1. Verify HTTPS redirect
curl -I http://share.yourdomain.com
# Should return: HTTP 301 -> HTTPS

# 2. Check security headers
curl -I https://share.yourdomain.com | grep -E "Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options"

# 3. Verify secure cookies
curl -I https://share.yourdomain.com/admin/login
# Should show: Secure; HttpOnly; SameSite=Strict

# 4. Test rate limiting
for i in {1..12}; do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -F "file=@test.txt" https://share.yourdomain.com/api/upload
done
# Should return 429 after 10 requests

# 5. Test file upload
curl -F "file=@test.txt" https://share.yourdomain.com/api/upload
# Should return claim code

# 6. Test admin login
curl -c cookies.txt \
  -d "username=admin&password=YourPassword" \
  https://share.yourdomain.com/admin/api/login
# Should return CSRF token

# 7. Check health endpoint
curl https://share.yourdomain.com/health | jq .
# Should return healthy status

# 8. Verify encryption (if enabled)
docker exec safeshare ls -lh /app/uploads/
# Encrypted files should have different sizes than originals

# 9. Test file expiration
# Upload with 1 minute expiration, wait, verify deletion

# 10. Check logs
docker logs safeshare | jq . | tail -20
# Should show JSON-formatted logs
```

### Performance Testing

```bash
# Load testing with Apache Bench
ab -n 100 -c 10 https://share.yourdomain.com/

# Upload performance
time curl -F "file=@100mb.bin" https://share.yourdomain.com/api/upload
```

---

## Maintenance & Updates

### Regular Tasks

**Weekly**:
```bash
# Check disk space
docker exec safeshare df -h /app/uploads

# Review security logs
docker logs safeshare | jq 'select(.level=="WARN" or .level=="ERROR")'
```

**Monthly**:
```bash
# Update Docker image
docker pull safeshare:latest
docker stop safeshare
docker rm safeshare
# Re-run docker run command with updated image

# Vacuum database
docker exec safeshare sqlite3 /app/data/safeshare.db "VACUUM;"

# Check certificate expiry (if not using auto-renewal)
openssl s_client -connect share.yourdomain.com:443 | openssl x509 -noout -dates
```

**Quarterly**:
```bash
# Security audit
# Review user accounts, disable inactive users
# Review blocked IPs
# Check for SafeShare updates

# Test restore from backup
./restore-safeshare.sh /backups/safeshare/latest.tar.gz
```

### Update Procedure

```bash
# 1. Backup current state
./backup-safeshare.sh

# 2. Pull new version (read the CHANGELOG and UPGRADING.md first)
docker pull safeshare:<new-version>

# 3. Stop current container
docker stop safeshare

# 4. Remove old container (volumes are preserved)
docker rm safeshare

# 5. Start new container (same volumes, updated image)
docker run -d \
  --name safeshare \
  # ... same configuration ...
  safeshare:<new-version>

# 6. Verify health
curl https://share.yourdomain.com/health

# 7. Check logs for errors
docker logs safeshare | tail -50

# 8. Rollback if needed
# docker stop safeshare
# docker rm safeshare
# docker run ... safeshare:<previous-version>
# (database migrations only move forward: restore the pre-upgrade backup of
#  /app/data if the new version changed the schema)
```

---

## Cloudflare CDN Integration

SafeShare works well behind Cloudflare CDN, but large file downloads require special configuration.

### Understanding Cloudflare Timeouts

Cloudflare has specific timeout limits:
- **Free/Pro plans:** 100 seconds
- **Business plan:** 100 seconds (customizable to 600s)
- **Enterprise plan:** Configurable up to 6000 seconds

Large file downloads that take longer than these limits will fail with a **524 timeout error**.

### Recommended Configuration

**Option 1: Separate Download Domain (Recommended)**

Create a subdomain that bypasses Cloudflare proxy for downloads:

```bash
# SafeShare configuration
docker run -d \
  -e PUBLIC_URL=https://share.example.com \
  -e DOWNLOAD_URL=https://downloads.example.com \
  safeshare:latest
```

**DNS Configuration:**
1. `share.example.com` → Cloudflare Proxied (orange cloud)
2. `downloads.example.com` → DNS Only (grey cloud), same server IP

This allows:
- Cloudflare protection for the web interface
- Direct server connection for large downloads
- No timeout issues for any file size

**Option 2: Cloudflare Workers (Advanced)**

For enterprise deployments, use Cloudflare Workers to handle streaming:

```javascript
// worker.js - Stream large files
export default {
  async fetch(request, env) {
    // Add custom timeout handling
    const response = await fetch(request.url.replace(
      'share.example.com', 
      'origin.example.com'
    ), {
      cf: { cacheTtl: 0 } // Disable caching for downloads
    });
    return response;
  }
}
```

### Cache Configuration

**Recommended Page Rules:**

1. **Cache static assets:**
   - URL: `share.example.com/assets/*`
   - Cache Level: Cache Everything
   - Edge Cache TTL: 1 day

2. **Don't cache API responses:**
   - URL: `share.example.com/api/*`
   - Cache Level: Bypass

3. **Don't cache downloads:**
   - URL: `share.example.com/api/claim/*`
   - Cache Level: Bypass

### Cache Purging After Deployments

After deploying frontend updates, purge the Cloudflare cache:

**Manual Purge:**
1. Cloudflare Dashboard → Your Domain → Caching → Configuration
2. Click "Purge Cache" → "Custom Purge"
3. Enter URLs:
   - `https://share.example.com/assets/*`
   - `https://share.example.com/`

**Verification:**
```bash
# Check cache status
curl -sI https://share.example.com/assets/app.js | grep cf-cache-status
# MISS = fresh from origin
# HIT = served from cache
```

**API Purge (Automation):**
```bash
curl -X POST "https://api.cloudflare.com/client/v4/zones/ZONE_ID/purge_cache" \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"purge_everything": true}'
```

### Security Settings

**Recommended Cloudflare Settings:**

| Setting | Value | Reason |
|---------|-------|--------|
| SSL/TLS | Full (Strict) | End-to-end encryption |
| Minimum TLS | 1.2 | Security compliance |
| Always Use HTTPS | On | Prevent HTTP access |
| Automatic HTTPS Rewrites | On | Fix mixed content |
| HSTS | On (with Preload) | Strict transport security |
| WAF | Enabled | Web application firewall |
| Bot Fight Mode | On | Protect against bots |
| Upload Size | 100MB+ | Match MAX_FILE_SIZE |

**Important:** Cloudflare's free plan limits uploads to 100MB. For larger uploads:
- Use Business or Enterprise plan
- Or bypass Cloudflare for uploads (separate upload domain)

### Troubleshooting Cloudflare Issues

**524 Timeout Error:**
- Large file download taking too long
- Solution: Use `DOWNLOAD_URL` with DNS-only subdomain

**520 Web Server Error:**
- Origin server returned unexpected response
- Check SafeShare logs: `docker logs safeshare`

**Error 1015: Rate Limited:**
- Cloudflare rate limiting triggered
- Review Rate Limiting rules in Cloudflare

**Stale Content After Deploy:**
- Browser cache or Cloudflare cache
- Purge Cloudflare cache and hard refresh browser

---

## Troubleshooting

### Common Issues

**1. "Permission denied" on volumes**
```bash
# Fix volume permissions
docker run --rm \
  -v safeshare-data:/data \
  -v safeshare-uploads:/uploads \
  alpine chown -R 1000:1000 /data /uploads
```

**2. "Database locked" errors**
```bash
# SQLite WAL mode should prevent this
# If it occurs, check for multiple instances accessing same database
docker ps | grep safeshare
```

**3. Certificates not renewing**
```bash
# Check Traefik logs
docker logs traefik | grep acme

# Manually trigger renewal
docker exec traefik sh -c "rm /letsencrypt/acme.json"
docker restart traefik
```

**4. High disk usage**
```bash
# Check quota usage
curl https://share.yourdomain.com/health | jq .quota_used_percent

# Manually trigger cleanup
docker exec safeshare /app/safeshare -cleanup-now  # (if implemented)
```

**5. Rate limiting not working**
```bash
# Check if middleware is applied
docker logs safeshare | grep "rate limit"

# Restart to clear in-memory counters
docker restart safeshare
```

---

## Security Incident Response

If you suspect a security breach:

1. **Immediately**:
   ```bash
   # Block suspicious IP
   docker exec safeshare sqlite3 /app/data/safeshare.db \
     "INSERT INTO blocked_ips (ip_address, reason) VALUES ('x.x.x.x', 'Security incident');"
   ```

2. **Investigate**:
   ```bash
   # Check recent logins
   docker logs safeshare | jq 'select(.msg | contains("login"))'

   # Check file access from suspicious IP
   docker logs safeshare | jq 'select(.client_ip=="x.x.x.x")'
   ```

3. **Rotate credentials**:
   ```bash
   # Change admin password via dashboard
   # Force all users to change passwords
   # Regenerate ENCRYPTION_KEY (will break existing encrypted files!)
   ```

4. **Audit**:
   ```bash
   # Export all logs for analysis
   docker logs safeshare > incident-logs-$(date +%Y%m%d).json

   # Review all user accounts
   # Review all files for suspicious content
   ```

---

## Next Steps

1. ✅ Read this guide completely
2. ✅ Fix the 2 critical security issues (HTTPS + rate limiting)
3. ✅ Set up monitoring and logging
4. ✅ Test deployment in staging environment
5. ✅ Create backup/restore procedures
6. ✅ Deploy to production
7. ✅ Schedule regular maintenance
8. ✅ Set up security alerts

**Additional Resources**:
- [SECURITY_AUDIT.md](./SECURITY_AUDIT.md) - Security audit report
- [CI_CD_EXAMPLES.md](./CI_CD_EXAMPLES.md) - CI/CD configurations
- [VERSION_STRATEGY.md](./VERSION_STRATEGY.md) - Version management
- [REVERSE_PROXY.md](./REVERSE_PROXY.md) - Detailed proxy configs

**Support**:
- GitHub Issues: https://github.com/fjmerc/safeshare/issues
- Security Issues: security@yourcompany.com (private disclosure)
