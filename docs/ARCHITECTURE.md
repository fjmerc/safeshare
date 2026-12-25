# SafeShare Architecture Documentation

This document provides detailed technical documentation about SafeShare's architecture, components, and implementation details.

## Table of Contents
- [Architecture Diagrams](#architecture-diagrams)
- [User Authentication Architecture](#user-authentication-architecture)
- [Admin Dashboard Architecture](#admin-dashboard-architecture)
- [Core Architecture Overview](#core-architecture-overview)
- [Configuration](#configuration)
- [Settings Persistence](#settings-persistence)
- [Frontend Architecture](#frontend-architecture)
- [Chunked Upload Architecture](#chunked-upload-architecture)
- [Webhook Architecture](#webhook-architecture)
- [Enterprise Backend Architecture](#enterprise-backend-architecture)
- [Key Dependencies](#key-dependencies)

---

## Architecture Diagrams

This section provides visual representations of SafeShare's key architectural flows.

### High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients
        Browser[Web Browser]
        SDK[SDK / CLI]
        API[API Client]
    end

    subgraph CDN["Cloudflare CDN (Optional)"]
        CF[Cloudflare Proxy]
    end

    subgraph "Reverse Proxy"
        RP[Traefik / nginx]
    end

    subgraph SafeShare
        HTTP[HTTP Server]
        MW[Middleware Chain]
        H[Handlers]
        DB[(SQLite Database)]
        FS[(File Storage)]
        WH[Webhook Dispatcher]
    end

    subgraph External
        WE[Webhook Endpoints]
    end

    Browser --> CF
    SDK --> CF
    API --> CF
    CF --> RP
    RP --> HTTP
    HTTP --> MW
    MW --> H
    H --> DB
    H --> FS
    H --> WH
    WH --> WE
```

### Request Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant RP as Reverse Proxy
    participant MW as Middleware
    participant H as Handler
    participant DB as Database
    participant FS as File Storage

    C->>RP: HTTP Request
    RP->>MW: Forward Request
    
    Note over MW: Recovery Middleware
    Note over MW: Logging Middleware
    Note over MW: Security Headers
    Note over MW: Rate Limiting
    Note over MW: Authentication (if required)
    
    MW->>H: Processed Request
    H->>DB: Query/Update
    DB-->>H: Result
    H->>FS: Read/Write File
    FS-->>H: File Data
    H-->>MW: Response
    MW-->>RP: Response with Headers
    RP-->>C: HTTP Response
```

### File Upload Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant S as SafeShare
    participant DB as Database
    participant FS as File Storage
    participant ENC as Encryption

    alt Simple Upload (< 100MB)
        C->>S: POST /api/upload (file)
        S->>FS: Stream body to unlinked temp file in uploads/.spool/<br/>(60s idle / 4 KiB/s floor, else 408 UPLOAD_TIMEOUT)
        S->>S: Validate (size, extension)
        S->>S: Detect MIME type
        S->>ENC: Encrypt file (if key set)
        ENC-->>S: Encrypted data
        S->>FS: Store file
        S->>DB: Create file record
        S-->>C: {claim_code, download_url}
    else Chunked Upload (>= 100MB)
        C->>S: POST /api/upload/init
        S->>DB: Create partial_upload, reserve full size against quota<br/>(507 QUOTA_EXCEEDED if it doesn't fit)
        S-->>C: {upload_id, chunk_size}
        
        loop For each chunk
            C->>S: POST /api/upload/chunk/:id/:num
            S->>FS: Stream chunk to disk (408 UPLOAD_TIMEOUT if it stalls)
            S->>DB: Update progress
            S-->>C: {success}
        end
        
        C->>S: POST /api/upload/complete/:id
        S->>FS: Assemble chunks
        S->>ENC: Encrypt assembled file
        S->>DB: Create file record
        S->>FS: Delete temp chunks
        S-->>C: {claim_code, download_url}
    end
```

### File Download Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant S as SafeShare
    participant DB as Database
    participant FS as File Storage
    participant DEC as Decryption

    C->>S: GET /api/claim/:code/info
    S->>DB: Lookup file by claim_code
    DB-->>S: File metadata
    S-->>C: {filename, size, password_required}

    C->>S: GET /api/claim/:code [?password=xxx]
    S->>DB: Validate claim_code
    S->>S: Check expiration
    S->>S: Check download limit
    
    alt Password Protected
        S->>S: Verify password (bcrypt)
    end
    
    alt Range Request
        S->>DEC: Decrypt specific chunks
        DEC->>FS: Read required chunks
        DEC-->>S: Decrypted range
        S-->>C: 206 Partial Content
    else Full Download
        S->>DEC: Stream decrypt
        DEC->>FS: Read file
        DEC-->>S: Decrypted stream
        S-->>C: 200 OK (streaming)
    end
    
    S->>DB: Increment download_count
```

### Authentication Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant S as SafeShare
    participant DB as Database

    C->>S: POST /api/auth/login {username, password}
    S->>DB: Lookup user by username
    DB-->>S: User record (with hash)
    S->>S: bcrypt.Compare(password, hash)
    
    alt Valid Credentials
        S->>S: Generate session token (32 bytes)
        S->>DB: Store session
        S-->>C: Set-Cookie: user_session=token
        S-->>C: {user: {...}}
    else Invalid Credentials
        S-->>C: 401 Unauthorized
    end

    Note over C,S: Subsequent Requests
    
    C->>S: GET /api/user/files (Cookie: user_session)
    S->>DB: Validate session token
    S->>DB: Update last_activity
    DB-->>S: User info
    S->>S: Add user to request context
    S->>DB: Query user's files
    S-->>C: {files: [...]}
```

### Webhook Delivery Flow

```mermaid
sequenceDiagram
    participant H as Handler
    participant D as Dispatcher
    participant W as Worker Pool
    participant DB as Database
    participant E as External Endpoint

    H->>D: EmitEvent(file.uploaded)
    D->>D: Queue event (buffered channel)
    D-->>H: Return immediately (non-blocking)
    
    W->>D: Pick up event
    W->>DB: Get matching webhook configs
    
    loop For each webhook
        W->>W: Transform payload (format)
        W->>W: Sign payload (HMAC)
        W->>DB: Create delivery record
        W->>E: HTTP POST (webhook URL)
        
        alt Success (2xx)
            E-->>W: 200 OK
            W->>DB: Update status=success
        else Failure
            E-->>W: Error/Timeout
            W->>DB: Update status=retrying
            W->>W: Schedule retry (exponential backoff)
        end
    end
```

### Database Schema Overview

```mermaid
erDiagram
    users ||--o{ files : uploads
    users ||--o{ user_sessions : has
    users ||--o{ api_tokens : owns
    files ||--o{ webhook_deliveries : triggers
    webhook_configs ||--o{ webhook_deliveries : sends

    users {
        int id PK
        string username UK
        string email UK
        string password_hash
        string role
        bool is_active
        datetime created_at
    }

    files {
        int id PK
        string claim_code UK
        string original_filename
        string stored_filename
        int file_size
        string mime_type
        datetime expires_at
        int max_downloads
        int download_count
        int user_id FK
        string sha256_hash
    }

    user_sessions {
        int id PK
        string session_token UK
        int user_id FK
        datetime expires_at
        datetime last_activity
    }

    api_tokens {
        int id PK
        string token_hash UK
        int user_id FK
        string name
        string scopes
        datetime expires_at
    }

    webhook_configs {
        int id PK
        string url
        string secret
        string events
        string format
        bool enabled
    }

    webhook_deliveries {
        int id PK
        int webhook_config_id FK
        string event_type
        string status
        int attempt_count
    }

    audit_logs {
        int id PK
        string timestamp
        string event_type
        string action
        string outcome
        string user_id
        string username
        string ip_address
        string user_agent
        string resource_type
        string resource_id
        string details
        string prev_hash
        string entry_hash
        string key_id
    }

    audit_log_state {
        int id PK "always 1"
        int anchor_id
        string anchor_hash
        int retention_days
    }
```

`audit_logs` entries are linked to the other tables only by value (`user_id` and `resource_id` are stored as text), so deleting a user or file never rewrites history. See [Audit Log Architecture](#audit-log-architecture-adr-018).

### At-Rest Encryption Architecture (SFSE1 / SFSE2)

SafeShare's at-rest encryption uses a SafeShare-Streaming-Encryption family of
formats with a shared `"SFSE1"` magic prefix and a one-byte version
discriminator. Two versions are currently defined:

- **SFSE1** (version `0x01`) — the original format. Per-chunk AES-256-GCM with
  no Additional Authenticated Data; chunks are authenticated individually but
  their position and file identity are not signed.
- **SFSE2** (version `0x02`, default for all new uploads since v1.6.0) —
  per-chunk AAD binds `enc_file_id ‖ chunk_index ‖ is_last_flag` into every
  GCM tag, and the header carries an authoritative `total_plaintext_length`
  trailer. Full-file downloads also verify the plaintext SHA-256 against
  `files.checksum_sha256` after decrypt.

Both formats coexist via a version-byte dispatcher in
`internal/utils/encryption.go`: the reader peeks the version byte at offset 5
and routes to the appropriate decrypt path. Legacy SFSE1 files remain readable
indefinitely with no operator action required.

The admin CLI tools (`cmd/import-file`, `cmd/migrate-encryption`) emit SFSE2
for every encrypted output as of the 3c-3 hardening pass, matching the web
upload path — previously they produced SFSE1. `migrate-encryption
--upgrade-format` re-seals any *existing* SFSE1 files to SFSE2 in place
(master finding #10); see that command's README for the crash-safety design
(a DB-commit-then-rename sequence) and `--verify`'s `upgradable` count.

```mermaid
flowchart LR
    subgraph Input
        F["Original File"]
    end

    subgraph Processing
        direction TB
        C1["Chunk 1 (10MB)"]
        C2["Chunk 2 (10MB)"]
        C3["Chunk 3 (10MB)"]
        CN["Chunk N"]
    end

    subgraph Encryption
        direction TB
        E1["AES-256-GCM\n+ Nonce + Tag\n+ AAD (V2)"]
        E2["AES-256-GCM\n+ Nonce + Tag\n+ AAD (V2)"]
        E3["AES-256-GCM\n+ Nonce + Tag\n+ AAD (V2)"]
        EN["AES-256-GCM\n+ Nonce + Tag\n+ AAD (V2)"]
    end

    subgraph Output
        H["SFSE Header\n(magic+version+chunk_size\n+plaintext_len for V2)"]
        EC1["Encrypted Chunk 1"]
        EC2["Encrypted Chunk 2"]
        EC3["Encrypted Chunk 3"]
        ECN["Encrypted Chunk N\n(is_last AAD bit set)"]
    end

    F --> C1 & C2 & C3 & CN
    C1 --> E1 --> EC1
    C2 --> E2 --> EC2
    C3 --> E3 --> EC3
    CN --> EN --> ECN

    H --- EC1 --- EC2 --- EC3 --- ECN
```

**On-disk layout:**

```
SFSE1: [magic(5) "SFSE1"] [version(1) 0x01] [chunk_size(4 LE)] [chunks...]
SFSE2: [magic(5) "SFSE1"] [version(1) 0x02] [chunk_size(4 LE)] [total_plaintext_len(8 BE)] [chunks...]

Each chunk (both versions): [nonce(12)] [ciphertext] [tag(16)]
SFSE2 per-chunk AAD: [enc_file_id(16)] [chunk_index(8 BE)] [flags(1)]
  flags bit 0 = is_last_chunk; bits 1-7 reserved-must-be-zero.
```

**Format Benefits:**
- Streaming encryption/decryption — constant ~10MB buffer
- HTTP Range requests only decrypt the chunks they touch
- Each chunk independently authenticated
- **SFSE2 additionally defeats** truncation (`is_last` AAD), reorder
  (`chunk_index` AAD), cross-file splice (`enc_file_id` AAD), and length
  forgery (header trailer + caller-supplied expected length)

The per-file `enc_file_id` is a 16-byte random value generated on first
encryption and persisted in `files.enc_file_id` (SQLite `BLOB`, PostgreSQL
`BYTEA`). It is decoupled from the auto-increment `files.id` so it survives
backup/restore and cross-instance file import unchanged. Legacy SFSE1 rows
leave this column NULL.

Full format rationale, threat model, and migration story: ADR-011 (in the
local planning notes under `SafeShare-Planning/06-Architecture-Decisions/`).

### S3-Backed At-Rest Encryption (SH-2.2)

The S3 storage backend (`internal/storage/s3/encrypted_storage.go`) wraps the
plain S3 backend with transparent SFSE2 encryption. All four hot methods
(`Retrieve`, `StreamRange`, `Store`, `AssembleChunks`) stream end-to-end — no
full plaintext or ciphertext is ever buffered in heap. This is enforced by an
`integration`-tagged MinIO test (`encrypted_storage_integration_test.go`) that
asserts `HeapInuse` delta < 256 MB on a 1 GB end-to-end round-trip.

**Streaming pipelines:**

- **Store**: source reader → `TeeReader(SHA-256)` → `io.Pipe(encrypt-goroutine)`
  → `manager.Uploader.Upload` (multipart). SFSE2 `enc_file_id` and plaintext
  length stashed in S3 object `UserMetadata` so the wrapper can recover them
  on read without DB plumbing.
- **Retrieve**: single `GetObject` → `io.Pipe(decrypt-goroutine)` → caller's
  `io.ReadCloser`. In-band SFSE version byte dispatches V1 or V2.
  `ContentLength` cross-checked against the SFSE2 header trailer for
  fast-fail.
- **StreamRange**: two `GetObject` calls per request — first 18 bytes for the
  header, then the covering ciphertext range computed by
  `utils.ComputeSFSE2CiphertextRange(plaintextStart, plaintextEnd, chunkSize,
  totalPlaintextLen)`. Chunks decrypt directly to the response writer.
- **AssembleChunks**: `orderedChunkReader` (sequential per-chunk
  `GetObject`s, one chunk's worth of body in flight at a time) →
  `TeeReader(SHA-256)` → `io.Pipe(encrypt-goroutine)` →
  `manager.Uploader.Upload`. Total plaintext length is precomputed by a
  single `ListObjectsV2` over the chunk prefix (which also validates that
  every expected `chunk_N` key is present and no foreign objects exist).

**Reader-agnostic decrypt core**: the SFSE2 chunk decrypt loop lives in
`internal/utils/encryption.go` as `decryptSFSE2Core(r io.Reader, w io.Writer,
gcm cipher.AEAD, p sfse2RangeParams)`. The file-based path
(`DecryptFileStreamingV2`) and the reader-based path
(`DecryptSFSE2FromReader` / `DecryptSFSE2RangeFromReader` in
`internal/utils/encryption_stream_reader.go`, plus
`DecryptSFSE1RangeFromReader` for legacy V1) both delegate to it. Single
source of truth for every per-chunk AAD check, length trailer check, and
full-read SHA-256 verification.

**Known limitation**: S3 object `UserMetadata` is not cryptographically
protected. A write-access attacker who substitutes both the object body and
the metadata together (with another SFSE2 file encrypted under the same key)
can replace files without the wrapper detecting it — the substituted file is
self-consistent. The filesystem download path doesn't have this gap because
production handlers source `expectedSHA256Hex` and `expectedPlaintextLen`
from `files.checksum_sha256` / `files.file_size` in the DB. A future
follow-up will plumb DB-sourced expected values through the S3 wrapper.

---

## User Authentication Architecture

### Overview
SafeShare implements a comprehensive user authentication system with invite-only registration, role-based access control, and secure session management. Users can track their uploads, manage their files, and admins can manage user accounts.

### Components

**Database Schema** (`internal/database/db.go`, `internal/database/users.go`):
- `users` table: Stores user accounts with username, email, password_hash, role, is_active, require_password_change
- `user_sessions` table: Stores active user sessions with expiration tracking
- `files.user_id`: Foreign key linking files to users (nullable for anonymous uploads)
- Session cleanup worker: Automatically removes expired user sessions

**Authentication & Security** (`internal/middleware/user_auth.go`):
- `UserAuth` middleware: Validates user session cookies, requires authentication
- `OptionalUserAuth` middleware: Adds user to context if authenticated, allows anonymous access
- Session management: Secure tokens generated with crypto/rand (32 bytes, base64-encoded)
- Password security: Bcrypt hashing with cost factor 10
- Temporary passwords: New users forced to change password on first login

**Handlers** (`internal/handlers/user_auth.go`, `internal/handlers/user_dashboard.go`, `internal/handlers/admin_users.go`):

*User Authentication:*
- `UserLoginHandler`: Validates credentials, creates session, sets cookies, returns user info
- `UserLogoutHandler`: Deletes session from database and clears cookies
- `UserGetCurrentHandler`: Returns current authenticated user info
- `UserChangePasswordHandler`: Allows users to change their password (validates old password)

*User Dashboard:*
- `UserDashboardDataHandler`: Returns paginated list of user's uploaded files
- `UserDeleteFileHandler`: Allows users to delete their own files (ownership validation)

*Admin User Management:*
- `AdminCreateUserHandler`: Creates new user with optional or auto-generated temporary password
- `AdminListUsersHandler`: Returns paginated list of all users with file counts
- `AdminUpdateUserHandler`: Updates user profile (username, email, role)
- `AdminToggleUserActiveHandler`: Enable/disable user accounts
- `AdminResetUserPasswordHandler`: Generates new temporary password for user
- `AdminDeleteUserHandler`: Permanently deletes user account

**Frontend** (`internal/static/web/`):
- `login.html`: User login page with username/password form, auto-redirect if logged in
- `dashboard.html`: User dashboard with file listing, delete functionality, password change modal
- `index.html`: Homepage with user status bar showing login/logout state
- `admin/dashboard.html`: Added Users tab for admin user management

### User Routes

**Public routes** (no auth):
- `GET /login` - User login page
- `POST /api/auth/login` - User login endpoint (JSON: {username, password})

**Protected routes** (require user session):
- `GET /dashboard` - User dashboard page (requires UserAuth middleware)
- `GET /api/auth/user` - Get current user info (requires UserAuth)
- `POST /api/auth/logout` - User logout (requires UserAuth)
- `POST /api/auth/change-password` - Change password (requires UserAuth)
- `GET /api/user/files` - Get user's uploaded files (requires UserAuth)
- `DELETE /api/user/files/delete` - Delete user's own file (requires UserAuth)

**Upload route** (optional auth):
- `POST /api/upload` - Upload file (uses OptionalUserAuth - tracks user_id if authenticated)

**Admin user management routes** (require admin session + CSRF):
- `POST /admin/api/users/create` - Create new user
- `GET /admin/api/users` - List all users with pagination
- `PUT /admin/api/users/:id` - Update user profile
- `POST /admin/api/users/:id/enable` - Enable user account
- `POST /admin/api/users/:id/disable` - Disable user account
- `POST /admin/api/users/:id/reset-password` - Reset user password
- `DELETE /admin/api/users/:id` - Delete user account

### User Authentication Features

1. **Invite-Only Registration**: No public registration endpoint, only admins can create accounts
2. **Temporary Password Flow**: Auto-generated passwords with forced change on first login
3. **Session Management**: Separate session tables, HttpOnly cookies, SameSite=Strict
4. **File Ownership**: Authenticated uploads tracked by user_id
5. **Role-Based Access**: User role (limited) vs Admin role (full access)
6. **Audit Logging**: All authentication events logged with IP and user agent

### User Dashboard Features

**File Management**:
- Table view with claim code, filename, size, dates, download counts
- Copy download link with one-click clipboard support
- Delete file with confirmation modal
- Empty state messaging

**Password Change**:
- Modal dialog requiring current password
- New password confirmation
- Clears require_password_change flag

**UI/UX Enhancements**:
- Responsive header layout with four action buttons
- Compact button styling optimized for horizontal space
- Cross-browser clipboard support with fallback
- Enhanced date formatting (compact display)
- Comprehensive mobile responsiveness

---

## Admin Dashboard Architecture

### Overview
The admin dashboard provides web-based administration for SafeShare with secure authentication, CSRF protection, comprehensive file/IP management, and full user account management.

### Components

**Database Schema** (`internal/database/db.go`, `internal/database/admin.go`):
- `admin_credentials` table: Stores admin username and bcrypt-hashed password (single row with id=1)
- `admin_sessions` table: Stores active admin sessions with expiration tracking
- `blocked_ips` table: IP blocklist with reason and timestamp tracking
- Session cleanup worker: Automatically removes expired admin sessions every 30 minutes

**Authentication & Security** (`internal/middleware/admin.go`):
- `AdminAuth` middleware: Validates session cookies, supports both admin_session and user_session (with admin role)
- `CSRFProtection` middleware: Validates CSRF tokens for state-changing operations
- `RateLimitAdminLogin` middleware: Limits login attempts to 5 per 15 minutes per IP
- Dual authentication: Admin dashboard accessible via admin credentials OR user accounts with admin role

**IP Blocking** (`internal/middleware/ipblock.go`):
- `IPBlockCheck` middleware: Applied to upload and download routes
- Checks incoming IP against blocked_ips table
- Returns HTTP 403 (Forbidden) for blocked IPs

**Handlers** (`internal/handlers/admin.go`, `internal/handlers/admin_users.go`):

*Admin Authentication:*
- `AdminLoginHandler`: Validates credentials, falls back to users table with admin role check
- `AdminLogoutHandler`: Deletes session and clears cookies

*Admin Dashboard:*
- `AdminDashboardDataHandler`: Returns paginated files, stats, blocked IPs, user counts

*Admin File Management:*
- `AdminDeleteFileHandler`: Deletes file from database and filesystem (requires CSRF)

*Admin IP Management:*
- `AdminBlockIPHandler`: Adds IP to blocklist (requires CSRF)
- `AdminUnblockIPHandler`: Removes IP from blocklist (requires CSRF)

*Admin Settings:*
- `AdminUpdateQuotaHandler`: Dynamically updates storage quota without restart (requires CSRF)
- `AdminChangePasswordHandler`: Changes admin password without restart (requires CSRF)

*Admin Backup Management:*
- `AdminListBackupsHandler`: Lists all backups in the backup directory
- `AdminCreateBackupHandler`, `AdminDeleteBackupHandler`, `AdminVerifyBackupHandler`, `AdminRestoreBackupHandler`: Create, delete, verify and restore backups (require CSRF)
- `AdminDownloadBackupHandler`: Downloads backup as zip file (requires CSRF)
- `BackupSchedulerHandler` (`internal/handlers/admin_backup_scheduler.go`): Backup schedules, run history, stats and manual triggers for the in-process scheduler (`internal/backup/scheduler.go`)

*Admin Audit Log (ADR-018):*
- `AdminAuditLogsHandler`, `AdminAuditLogsExportHandler`, `AdminAuditLogsVerifyHandler`, `AdminAuditLogsRetentionHandler` (`internal/handlers/admin_audit_logs.go`): List/filter, export, verify and configure retention. See [Audit Log Architecture](#audit-log-architecture-adr-018)

*Admin User Management:*
- `AdminCreateUserHandler`: Creates new user with optional or auto-generated temporary password
- `AdminListUsersHandler`: Returns paginated list of all users with file counts
- `AdminUpdateUserHandler`: Updates user profile (username, email, role)
- `AdminToggleUserActiveHandler`: Enable/disable user accounts
- `AdminResetUserPasswordHandler`: Generates new temporary password for user
- `AdminDeleteUserHandler`: Permanently deletes user account

**Frontend** (`internal/static/web/admin/`):
- `login.html`: Login page with username/password form
- `dashboard.html`: Eleven-tab interface (Files, Users, Blocked IPs, Enterprise Features, Webhooks, SSO Providers, API Tokens, Backups, Audit Log, Settings, Configuration Assistant)
- `admin.css`: Responsive design with light theme
- `admin.js`: Handles API calls, pagination, search, confirmations

### Admin Routes

**Public routes** (no auth):
- `GET /admin/login` - Login page
- `POST /admin/api/login` - Login endpoint (rate-limited: 5 attempts per 15 minutes)

**Protected routes** (require session):
- `GET /admin/dashboard` - Dashboard page
- `GET /admin/api/dashboard` - Dashboard data API (file list with search and filters)
- `GET /admin/api/files/uploaders` - Users who have files, for the Files tab user filter
- `POST /admin/api/logout` - Logout

**Protected routes with CSRF** (require session + CSRF token):
- File management: `POST /admin/api/files/delete`
- IP management: `POST /admin/api/ip/block`, `POST /admin/api/ip/unblock`
- Backup management: `POST /admin/api/backups` (create), `DELETE /admin/api/backups`, `POST /admin/api/backups/verify`, `POST /admin/api/backups/restore`, `POST /admin/api/backups/download`, `PUT /admin/api/backup-schedules/{id}`, `POST /admin/api/backup-trigger`
- Audit log: `POST /admin/api/audit-logs/verify`, `PUT /admin/api/audit-logs/retention` (the list and export endpoints are session-only `GET`s)
- Settings: `POST /admin/api/quota/update`, `POST /admin/api/settings/password`
- User management: `POST /admin/api/users/create`, `PUT /admin/api/users/:id`, `DELETE /admin/api/users/:id`, etc.

### Security Features

1. **Session Management**: Secure 32-byte random tokens, HttpOnly cookies, SameSite=Strict
2. **CSRF Protection**: Separate CSRF tokens, token validation on all state-changing operations
3. **Rate Limiting**: 5 login attempts per 15 minutes per IP
4. **Audit Logging**: Admin actions are written to the tamper-evident audit log (see [Audit Log Architecture](#audit-log-architecture-adr-018)) and to the structured JSON application log

### Dashboard Features

The dashboard has eleven tabs (`internal/static/web/admin/dashboard.html`):

**Files Tab**: Table view with search, pagination, delete functionality
**Users Tab**: User management with create, edit, enable/disable, reset password, delete
**Blocked IPs Tab**: IP blocklist with add/unblock functionality
**Enterprise Features Tab**: Runtime feature flags (MFA, SSO, webhooks, API tokens, and so on)
**Webhooks Tab**: Webhook configurations and delivery history
**SSO Providers Tab**: OIDC provider management and user SSO links
**API Tokens Tab**: All users' API tokens with usage stats, revoke, bulk revoke and bulk extend
**Backups Tab**: Backup list, create, verify, restore, download and delete (schedules and run history are managed through the admin API only; see [BACKUP_RESTORE.md](BACKUP_RESTORE.md))
**Audit Log Tab**: Filter, page through, export (CSV or JSON Lines) and verify the audit log; adjust retention
**Settings Tab**: Dynamic settings updates (storage, security, password, system info)
**Configuration Assistant Tab**: Questionnaire that recommends file size, quota, expiration, rate limits and blocked file types for your network and file sizes. It doesn't recommend chunk size or timeouts (the server handles both automatically). It reads anonymous mode, browser encryption and malware scanning from the server. In anonymous mode it never recommends requiring login, keeps `HTTPS_ENABLED` as it is, and recommends rate limits of at least 100 uploads and 500 downloads per hour and never lower than the current ones.
**Real-time Stats**: Total files, storage used, quota usage, blocked IPs, total users

---

## Core Architecture Overview

### Request Flow
1. **HTTP Server** (`cmd/safeshare/main.go`): Entry point with graceful shutdown
2. **Middleware Chain**: Recovery → Logging → SecurityHeaders → RateLimit → Handler
3. **Handlers** (`internal/handlers/`): Upload, Claim, ClaimInfo, Health
4. **Database** (`internal/database/`): Pure Go SQLite (modernc.org/sqlite, no CGO)
5. **Storage**: Files stored with UUID filenames, optionally encrypted at rest

**Middleware Order**:
```
Recovery (outermost - catches panics)
  → Logging (logs all requests with status/duration)
    → SecurityHeaders (adds CSP, X-Frame-Options, etc.)
      → RateLimit (enforces upload/download limits)
        → Handler (route-specific logic)
```

### Critical Architecture Decisions

**Route Registration Order Matters**
In `main.go`, the `/api/claim/` routes MUST be registered with logic to differentiate:
- `/api/claim/:code/info` → ClaimInfoHandler (metadata only)
- `/api/claim/:code` → ClaimHandler (download)

The handler checks `strings.HasSuffix(r.URL.Path, "/info")` to route correctly.

**Embedded Frontend**
The web UI is embedded in the binary using `//go:embed` in `internal/static/static.go`:
- Files in `internal/static/web/` are embedded at compile time
- No separate deployment needed for frontend
- Assets served via `/assets/*` route
- Frontend changes require rebuild

**Database Schema**
SQLite with WAL mode for concurrency:
- `files` table: Tracks metadata (claim_code, filenames, size, expiration, download limits, user_id)
- `partial_uploads` table: Tracks chunked upload sessions
- `migrations` table: Tracks applied database schema migrations
- `users` table: Stores user accounts
- `user_sessions` / `admin_sessions` tables: Store active sessions
- `admin_credentials` table: Stores admin credentials (single row with id=1)
- `blocked_ips` table: IP blocklist
- Indexes on `claim_code`, `expires_at`, `username`, `email`
- Foreign keys for user relationships

**Background Cleanup Workers**
Goroutines launched in `main.go` using context for cancellation:

*File Cleanup Worker:* Runs every `CLEANUP_INTERVAL_MINUTES` (default: 60), deletes expired files
*Partial Upload Cleanup Worker:* Runs every 6 hours, deletes abandoned partial uploads
*Session Cleanup Worker:* Runs every 30 minutes, removes expired sessions

**Enterprise Security Features**

1. **Password Protection**: Optional bcrypt-hashed passwords for file downloads
2. **Encryption at Rest**: AES-256-GCM authenticated encryption
3. **File Extension Blacklist**: Blocks dangerous file types
4. **Enhanced Audit Logging**: JSON-structured logs via `log/slog`

**Production Security Features** (P0 - Required for Production):

5. **Rate Limiting**: IP-based rate limiting with sliding window algorithm
6. **Filename Sanitization**: Prevents HTTP header injection attacks
7. **Security Headers**: CSP, X-Frame-Options, X-Content-Type-Options, X-XSS-Protection
8. **MIME Type Detection**: Server-side content detection using magic bytes
9. **Disk Space Monitoring**: Pre-upload disk space validation
10. **Maximum Expiration Validation**: Enforces maximum expiration time
11. **Storage Quota Management**: Configurable per-application storage quota
12. **HTTP Range Request Support**: Enables resumable downloads and partial content delivery

---

## Configuration

All configuration via environment variables (see `internal/config/config.go`):

### Basic Configuration
- `PORT`: HTTP server port (default: 8080)
- `DB_PATH`: SQLite database file location (default: ./safeshare.db)
- `UPLOAD_DIR`: Directory for storing uploaded files (default: ./uploads)
- `MAX_FILE_SIZE`: Maximum file size in bytes (default: 104857600 / 100MB)
- `DEFAULT_EXPIRATION_HOURS`: Default file expiration (default: 24)
- `CLEANUP_INTERVAL_MINUTES`: How often to run cleanup worker (default: 60)
- `PUBLIC_URL`: Public-facing URL for download links (e.g., `https://share.example.com`)
- `DOWNLOAD_URL`: Optional separate URL for download links to bypass CDN timeouts
- `CLAIM_CODE_LENGTH`: Length of newly generated claim codes, 8-32 (default: 16). Claim codes are bearer secrets, so the floor is 8 (the minimum the user-dashboard endpoints accept) and a shorter code is guessable. A non-integer or out-of-range value stops startup. Existing codes of any valid length keep working; regenerated codes use this length too
- `SHORT_CLAIM_LINKS`: Set to `true` to share links as `https://example.com/<code>` instead of `https://example.com/api/claim/<code>` (default: false). The short link answers with a 302 to the `/api/claim/<code>` URL (on `DOWNLOAD_URL` if set) without checking whether the code exists, so downloads and rate limiting behave exactly as before

### Enterprise Security
- `ENCRYPTION_KEY`: Optional 64-character hex key for AES-256-GCM encryption
- `BLOCKED_EXTENSIONS`: Comma-separated file extensions to block

### Production Security (P0)
- `MAX_EXPIRATION_HOURS`: Maximum allowed expiration time (default: 168 / 7 days)
- `RATE_LIMIT_UPLOAD`: Upload requests per hour per IP (default: 10)
- `RATE_LIMIT_DOWNLOAD`: Download requests per hour per IP (default: 50); claim-code lookups (`/api/claim/{code}/info`) get twice this
- `RATE_LIMIT_IPV6_PREFIX`: Width (bits) of the IPv6 prefix per-client rate limiters and concurrency caps (upload/download limits, login attempt limits, in-flight download/decrypt caps) group by, instead of the full address (default: 64; valid range 48-128; 128 = per-address). Does not affect what's logged/stored as the client IP — only limiter bucket keys (T43).
- `QUOTA_LIMIT_GB`: Maximum total storage quota in GB (default: 0 / unlimited)

### Trusted Proxy Security
- `TRUST_PROXY_HEADERS`: Controls whether to trust X-Forwarded-For and X-Real-IP headers (default: "auto")
  - "auto" - Only trust headers from RFC1918 + localhost IPs (recommended)
  - "true" - Always trust proxy headers (use only behind trusted reverse proxy)
  - "false" - Never trust proxy headers (use for direct internet exposure)
- `TRUSTED_PROXY_IPS`: Comma-separated list of trusted proxy IPs/CIDR ranges, plus the optional `cloudflare` keyword (expands to Cloudflare's published edge ranges). See "Client IP Resolution" below and `docs/REVERSE_PROXY.md`.

#### Client IP Resolution (T41)

When headers are trusted, SafeShare determines the client IP by walking
`X-Forwarded-For` **from the right**, skipping any entry that is itself a
trusted proxy (per `TRUSTED_PROXY_IPS`), and returning the first entry that
isn't. This is deliberate: the entries closest to SafeShare were appended by
proxies it trusts, while the leftmost entries are client-supplied and
therefore spoofable. Taking the leftmost entry (the old behavior) let any
client set its own rate-limit/audit IP by sending a crafted
`X-Forwarded-For` header through a trusted proxy chain.

`X-Real-IP` is only consulted when `X-Forwarded-For` is absent entirely.
Malformed entries stop the walk safely: if a trusted hop was already walked,
its IP is returned; otherwise the request falls back to `RemoteAddr`. The
walk is also capped at 32 hops (`maxForwardedForHops`) so an oversized
header can't force unbounded work or allocation; beyond the cap it's
treated the same as a malformed entry.

Local (operator-listed) trusted entries can be skipped without limit, but
the `cloudflare` keyword's entries cannot: at most **one** hop per request
may ever be attributed to Cloudflare (or the direct connection itself, if
there's no local reverse proxy between SafeShare and Cloudflare), because a
Cloudflare Worker can itself originate a request from inside Cloudflare's
own published ranges — skipping more than one such hop would let a
malicious Worker launder an attacker-chosen entry past its own egress IP.
Once that one hop is consumed, the next entry is always the client,
regardless of what range it falls in.

That one-hop budget alone still isn't enough for two topologies: **Cloudflare
Tunnel** (the entry SafeShare's own reverse proxy appends there is the
`cloudflared` daemon's own local address, not a published Cloudflare range,
so the walk can land on a forged entry past the Worker's own egress hop
anyway) and a **Worker connecting to the origin directly**, bypassing
Cloudflare's proxy entirely (`RemoteAddr` itself is a Cloudflare-range
address with no local proxy in front, so the budget is pre-spent with
nothing vouching for what follows). For these, whenever the result depends
on trusting Cloudflare at all — a Cloudflare hop was consumed in the walk,
or `RemoteAddr`'s budget was pre-spent, including along the `X-Real-IP`
path — SafeShare additionally requires the candidate to match the
`CF-Connecting-IP` header (`Cf-Pseudo-IPv4` is deliberately ignored, since a
Worker can forge it) before accepting it; a mismatch, missing header, or
malformed header falls back to the Cloudflare hop (or `RemoteAddr`) instead.
This header is only ever a veto -- it is never itself the returned value.

See `internal/proxytrust` (the `ParseListSplit`/`Trusted` split between
local and Cloudflare prefix sets) and `internal/utils/ipvalidation.go`
(`walkForwardedFor`, `applyCFConnectingIPVeto`) for the implementation, and
`docs/REVERSE_PROXY.md`'s Cloudflare section for the operator-facing
configuration implication and residual exposure (add every real hop,
including Cloudflare, to `TRUSTED_PROXY_IPS` — don't rely on
`TRUST_PROXY_HEADERS=true` alone; Worker-originated requests that go through
Cloudflare's real proxy are attributed to the Worker's own egress IP, not to
any value the Worker forges; a Worker that bypasses Cloudflare's proxy
entirely can still forge `CF-Connecting-IP` itself, which requires
Authenticated Origin Pulls or Cloudflare Tunnel exclusivity to fully close).

### Chunked Upload
- `CHUNKED_UPLOAD_ENABLED`: Enable/disable chunked upload support (default: true)
- `CHUNKED_UPLOAD_THRESHOLD`: Files >= this size use chunked upload in bytes (default: 100MB)
- Chunk size is not configurable. The server picks it per upload from the file size (5 MiB under 100 MiB, 10 MiB under 1 GiB, 20 MiB above; see `internal/utils/chunks.go`) and returns it as `chunk_size` in the `/api/upload/init` response. Clients split the file by that value. A single upload may have at most 10,000 chunks. `CHUNK_SIZE` is retired: if set, it is ignored and a warning is logged at startup. `chunk_size` in `GET /api/config` is deprecated and always 10 MiB.
- `READ_TIMEOUT` / `WRITE_TIMEOUT`: Limits for ordinary requests (default: 120 seconds). Uploads and downloads get their own deadline from their size (see Upload Flow) and use these values only as a minimum.
- `PARTIAL_UPLOAD_EXPIRY_HOURS`: Hours before abandoned uploads are cleaned up (default: 24)
- `MAX_FILES_PER_BUNDLE`: Most files one bundle (several files under one link) may hold, 1-100 (default: 10). Each bundle file counts as one upload and one download, so `RATE_LIMIT_UPLOAD` and `RATE_LIMIT_DOWNLOAD` should both be well above this value; a warning is logged at startup if either is below it
- `ENFORCE_API_TOKEN_SCOPES`: API tokens may only use the routes their scopes allow; account-security routes need a browser session (default: true). See `internal/middleware/token_policy.go`
- `AUDIT_LOG`: `auto` (default: on, except in anonymous mode), `true` or `false`. See `docs/SECURITY.md` → Audit Log.
- `AUDIT_LOG_KEY`: 64 hex characters (32 bytes) used to sign the audit log (default: generated into `audit.key` next to the database on first start). See `docs/SECURITY.md` → Audit Log.

### Admin Dashboard (Optional)
- `ADMIN_USERNAME`: Admin username (required to enable dashboard, minimum 3 characters)
- `ADMIN_PASSWORD`: Admin password (required to enable dashboard, minimum 8 characters)
- `SESSION_EXPIRY_HOURS`: Admin session expiration time (default: 24 hours)

**Note on Timestamps**: Logs use UTC timestamps (RFC3339 with `Z` suffix) regardless of TZ setting.

**Validation**: The config validates encryption key format (64 hex chars), normalizes blocked extensions (adds `.` prefix, lowercases), and ensures rate limits and expiration values are positive.

---

## Settings Persistence

Starting with v1.1.0, admin-configurable settings persist to the database and override environment variables on startup.

### Database Schema
`settings` table stores 7 admin-configurable settings:
- quota_limit_gb
- max_file_size_bytes
- default_expiration_hours
- max_expiration_hours
- rate_limit_upload
- rate_limit_download
- blocked_extensions (TEXT, comma-separated)

### How It Works
1. **First startup**: No settings in database → uses environment variable values
2. **Admin changes setting**: Handler updates in-memory config AND persists to database
3. **Subsequent startups**: Database settings loaded and override environment variables
4. **Fallback**: If database settings don't exist, falls back to environment variables

### Handler Updates
- `AdminUpdateStorageSettingsHandler`: Persists quota_limit_gb, max_file_size_bytes, expiration settings
- `AdminUpdateSecuritySettingsHandler`: Persists rate limits, blocked_extensions

### Benefits
- No restart required for admin setting changes
- Settings persist across container restarts
- Admin dashboard becomes fully dynamic
- Backward compatible with environment variable-only deployments

---

## Frontend Architecture

### Tab-Based UI
**Dropoff Tab**: File upload with drag-drop, QR code generation, expiration/download limit controls
**Pickup Tab**: Claim code input → retrieve file info → download button

### Two-Step Download Flow
1. User enters claim code → API call to `/api/claim/:code/info`
2. Display file metadata (name, size, downloads remaining, expiration)
3. User clicks download → `window.open(download_url, '_blank')` to trigger browser save dialog

This gives users control over download location (no automatic download).

### Theme Toggle
Dark/light mode with localStorage persistence (reduced size: 2rem, opacity: 0.7 for less intrusiveness).

### Installable App and Service Worker (v1.12.0+)
- `assets/manifest.json` makes SafeShare installable, with **Upload** and **My files** shortcuts and a share target.
- `assets/pwa.js` registers `service-worker.js` on every page and shows the **Install app** link or the iOS **Add to Home Screen** hint. It first reads `anonymous_mode` from `/api/config` and registers nothing until that says `false`.
- In anonymous mode (`ANONYMOUS_MODE=true`) there is no worker: `pwa.js` registers nothing, removes the manifest link (the server also returns 404 for `/assets/manifest.json`), unregisters existing registrations and deletes all caches, and `/service-worker.js` returns a kill-switch stub (`Cache-Control: no-store`, no request handler) that calls `skipWaiting`, deletes every cache and unregisters itself, so browsers that still hold an old worker drop it when they check its script. A 404 would leave the old worker in place.
- The service worker caches only `/assets/*` (cache-first, versioned by `CACHE_VERSION`). Page navigations go to the network first and are never cached, so session-dependent pages (`/login`, `/dashboard`) always reflect the current session. Offline, `/` falls back to its precached copy and other pages get `assets/offline.html`. API, admin, health and metrics requests bypass it.

---

## Chunked Upload Architecture

SafeShare supports chunked/resumable uploads for large files (>100MB by default) to overcome HTTP timeout limitations. (This was introduced under the old 2.x version numbering, before the November 2025 reset to 1.0.0; see the Version Reset Notice in [CHANGELOG.md](CHANGELOG.md).)

**Full Documentation**: See [CHUNKED_UPLOAD.md](CHUNKED_UPLOAD.md) for complete API specifications.

### Overview
**Problem Solved**: HTTP timeout issues for large file uploads that take longer than typical reverse proxy/load balancer timeouts.

**Solution**: Break large files into smaller chunks (5MB each) that can be uploaded independently, tracked, and assembled server-side.

### Components

**Database Migration System** (`internal/database/migrations.go`):
- Embedded SQL migration files using `//go:embed migrations/*.sql`
- `migrations` table tracks applied migrations
- Automatic migration execution on startup

**Partial Uploads Table** (`internal/database/partial_uploads.go`):
Tracks upload sessions with upload_id (UUID), filename, total_size, chunk_size, total_chunks, chunks_received, user_id, etc.

**Chunk Storage** (`internal/utils/chunks.go`):
- Chunks stored at: `{UPLOAD_DIR}/.partial/{upload_id}/chunk_{number}`
- Functions: SaveChunk, ChunkExists, GetMissingChunks, AssembleChunks, DeleteChunks
- Supports out-of-order chunk uploads
- Idempotent chunk uploads

**API Handlers** (`internal/handlers/upload_chunked.go`):
- `UploadInitHandler`: Initialize upload session
- `UploadChunkHandler`: Upload single chunk
- `UploadCompleteHandler`: Assemble chunks into final file
- `UploadStatusHandler`: Check upload progress

**Frontend ChunkedUploader Class** (`internal/static/web/chunked-uploader.js`):
- 499 lines of JavaScript implementing complete chunked upload flow
- Features: Automatic retry, parallel uploads, pause/resume, localStorage persistence
- Event-based architecture: progress, error, complete, chunk_uploaded

### Upload Flow

**Simple Upload** (files < threshold):
```
1. POST /api/upload (multipart/form-data)
2. Server streams the file part to an unlinked temp file under {UPLOAD_DIR}/.spool/
   (not held in memory; the uploads volume needs free space for it)
3. Server validates, encrypts if ENCRYPTION_KEY set, stores file, generates claim code
4. Return claim code to user
```

The request body is read under an idle/minimum-rate deadline (`internal/handlers/upload_stream.go`): no bytes for 60 seconds, or an average under 4 KiB/s, ends the request with `408 UPLOAD_TIMEOUT`. The overall per-request deadline scales with the expected size (assuming at least 64 KiB/s, plus 60 seconds, capped at 6 hours). Downloads get a deadline the same way. `READ_TIMEOUT` and `WRITE_TIMEOUT` act only as a minimum for these deadlines and as the limit for ordinary requests. A reverse proxy in front must let downloads and single-request uploads run for up to 6 hours; a chunk request needs only minutes.

**Chunked Upload** (files >= threshold):
```
1. Frontend checks file size against CHUNKED_UPLOAD_THRESHOLD
2. POST /api/upload/init (initialize session)
3. Server creates partial_upload record, reserves the full size against QUOTA_LIMIT_GB, returns upload_id
4. Frontend splits file into chunks
5. Upload chunks in parallel with retry
6. POST /api/upload/complete/:upload_id
   - Server assembles chunks
   - Encrypts if ENCRYPTION_KEY set
   - Generates claim code
7. Return claim code to user
```

### Reliability (ADR-016)

Assembly (step 6) runs asynchronously in a background worker, guarded by a lease-based state machine (fencing owner token + TTL on `partial_uploads`) rather than a simple status flag: a retryable failure (transient scan/IO/DB error) can be retried by POSTing `/complete` again instead of being stuck forever, and a crashed or stalled worker is recovered by a background sweep (`internal/handlers/assembly_recovery.go`, `internal/utils/assembly_recovery.go`) that takes over its lease — never by two workers racing to finish the same upload, which the owner-fenced `PublishAssembly`/`FailAssembly` transitions make structurally impossible. See [ADR-016](../../SafeShare-Planning/06-Architecture-Decisions/ADR-016-assembly-state-machine.md) and [CHUNKED_UPLOAD.md's state machine section](CHUNKED_UPLOAD.md#assembly-state-machine-adr-016) for the full design.

### Security Features
- Respects `REQUIRE_AUTH_FOR_UPLOAD` setting
- Per-IP rate limiting on every step: `/init` at `RATE_LIMIT_UPLOAD`, `/chunk` at enough chunks for that many maximum-size uploads (plus a quarter and 10 more for retries, never under 10x the upload limit), `/complete` at 10x it, `/status` at 600x it (never under 6,000/hour). Each has its own bucket
- Validates upload_id, chunk_number, chunk_size
- File extension blocking applied
- Disk space validation before accepting chunks
- Maximum 10,000 chunks per file (prevents DoS)
- Idle/minimum-rate read deadline on chunk bodies (60s idle, 4 KiB/s floor) so a stalled client can't hold a chunk temp file open
- Quota reservation lease (T30): `/init` reserves the upload's full size; after an hour without a new chunk the reservation shrinks to the bytes received so far, and the next new chunk re-reserves the rest (507 `QUOTA_EXCEEDED` if the quota has since filled)

### Error Handling
Comprehensive error codes: 400, 404, 408 (`UPLOAD_TIMEOUT`), 409, 410, 413, 429, 503, 507

### Performance Characteristics
- Chunk assembly: ~3 seconds for 5000 chunks (25GB file)
- Concurrent chunk uploads: 3 parallel by default (configurable)
- Memory usage during assembly: ~64KB buffer (not entire file in memory)

---

## Audit Log Architecture (ADR-018)

Since v1.11.0 SafeShare records security-relevant events in a tamper-evident log stored in the database. User-facing behavior (what is and isn't recorded, limits of the protection) is documented in [SECURITY.md](SECURITY.md) (Audit Log section); this section covers the design.

### Components

- **Package** `internal/audit`: `Logger` (append, verify, prune, checkpoint), key loading (`key.go`), and `audit.Record(r, cfg, event)` used by handlers.
- **Tables** (`internal/database/migrations/027_audit_logs.sql`): `audit_logs` (one row per entry) and `audit_log_state` (singleton row holding the chain's anchor after pruning, and `retention_days`, default 365). A PostgreSQL equivalent exists in the unwired PostgreSQL backend.
- **Models** (`internal/models/audit_log.go`): event types `AUTH`, `FILE`, `ADMIN`, `SECURITY`, `CONFIG`, `SYSTEM`; outcomes `SUCCESS`, `FAILURE`, `DENIED`.
- **Admin API** (`internal/handlers/admin_audit_logs.go`): list, export, verify, retention. See [API_REFERENCE.md](API_REFERENCE.md).
- **Frontend**: the **Audit Log** tab of the admin dashboard.

### Integrity design

1. Each entry's `entry_hash` is an HMAC-SHA256 over all of its fields plus the previous entry's hash (`prev_hash`), forming a chain. IDs are assigned by the application inside the append transaction, so they are contiguous: a deleted entry shows as a gap, an edited one as a bad hash.
2. The signing key is **not in the database**. It comes from `AUDIT_LOG_KEY` (64 hex characters) or from `audit.key`, generated with mode 0600 in the database's directory on first start. Entries record a non-secret `key_id` so entries signed with another key can be told apart from tampered ones.
3. Retention prunes only the oldest entries, verifying them first, in batches; each prune writes a signed `SYSTEM` entry (`retention_prune`) and moves the anchor, so verification can start from the anchor.
4. The newest entry's number and hash are written to the application log (`audit log checkpoint`) every 100 entries, hourly, and at startup and shutdown, so deleting the newest entries can be detected from logs shipped off-box.
5. Verification (`POST /admin/api/audit-logs/verify`) walks the whole chain, reports every problem it finds (up to 20 detailed), and only one verification runs at a time.

### Enabling

`AUDIT_LOG=auto` (default) enables it except in anonymous mode; `true`/`false` force it. Any other value stops startup. Instances that share one database must share one key (`AUDIT_LOG_KEY`). Backups contain the table but not the key; see [BACKUP_RESTORE.md](BACKUP_RESTORE.md).

---

## Webhook Architecture

SafeShare introduced (under the old 2.x numbering, before the November 2025 version reset) an event-driven webhook notification system for real-time file lifecycle monitoring.

### Overview
**Problem Solved**: External systems need real-time notifications when files are uploaded, downloaded, deleted, or expired for integration with monitoring tools, notification services, and automated workflows.

**Solution**: Event dispatcher with worker pool architecture that delivers webhooks asynchronously with retry logic, multiple payload formats, and comprehensive delivery tracking.

### Components

**Database Schema** (`internal/database/db.go`, `internal/database/webhooks.go`):

*webhook_configs table:* Stores webhook endpoint configurations
- `id`: Primary key
- `url`: Webhook endpoint URL (HTTP/HTTPS only)
- `secret`: HMAC secret for signature verification
- `service_token`: Optional authentication token for Gotify/ntfy services
- `enabled`: Boolean flag to enable/disable webhook
- `events`: JSON array of subscribed event types
- `format`: Webhook payload format (safeshare/gotify/ntfy/discord)
- `max_retries`: Maximum retry attempts (default: 5)
- `timeout_seconds`: Request timeout (default: 30)
- `created_at`, `updated_at`: Timestamps

*webhook_deliveries table:* Tracks delivery attempts and history
- `id`: Primary key
- `webhook_config_id`: Foreign key to webhook_configs
- `event_type`: Event type (file.uploaded, etc.)
- `payload`: JSON payload sent
- `attempt_count`: Number of delivery attempts
- `status`: Delivery status (pending/success/failed/retrying)
- `response_code`: HTTP response code
- `response_body`: HTTP response body (truncated to 1000 chars)
- `error_message`: Error message if delivery failed
- `created_at`: When delivery was queued
- `completed_at`: When delivery succeeded or exhausted retries
- `next_retry_at`: Scheduled retry time for failed deliveries

**Event Types** (`internal/webhooks/models.go`):
- `file.uploaded` - File successfully uploaded and ready for download
- `file.downloaded` - File downloaded by user (tracks each download). For a file with `max_downloads` set, this fires only once *every byte of the file has actually been delivered* — possibly across several resumed Range requests (ADR-014). That is a separate event from the download being credited toward `max_downloads`, which can happen earlier, on the request that crosses the internal commit threshold; a capped file can reach its download limit (`file.expired` below) before the `file.downloaded` webhook for that download has fired.
- `file.deleted` - File deleted by user or admin
- `file.expired` - File expired due to time limit or download limit reached

**Payload Formats** (`internal/webhooks/transformer.go`):
1. **safeshare** (default): Full JSON event with HMAC signature
2. **gotify**: Gotify notification format with service token auth
3. **ntfy**: ntfy.sh plain text format with headers
4. **discord**: Discord webhook embed format

**Webhook Dispatcher** (`internal/webhooks/dispatcher.go`):
- Worker pool architecture with configurable workers (default: 5)
- Buffered event channel (default: 1000 events)
- Async event emission (non-blocking for HTTP handlers)
- Graceful shutdown with in-flight request completion
- Metrics collection via Prometheus

**Delivery Service** (`internal/webhooks/delivery.go`):
- HTTP client with configurable timeout
- HMAC signature generation (SHA-256)
- Exponential backoff retry: 1s, 2s, 4s, 8s, 16s
- Service token injection for Gotify/ntfy
- Response body truncation (max 1000 chars)

**Webhook Handlers** (`internal/handlers/webhook_admin.go`):
- `ListWebhookConfigsHandler`: Get all webhook configs (masks secrets)
- `CreateWebhookConfigHandler`: Create new webhook endpoint
- `UpdateWebhookConfigHandler`: Update webhook (preserves masked secrets)
- `DeleteWebhookConfigHandler`: Delete webhook
- `TestWebhookConfigHandler`: Send test event
- `ListWebhookDeliveriesHandler`: Get delivery history with pagination
- `GetWebhookDeliveryHandler`: Get single delivery details

**Event Emitter** (`internal/handlers/webhook_emitter.go`):
- Global dispatcher instance set by main.go
- `EmitWebhookEvent()`: Helper function called by handlers
- Emits events for file upload, download, delete, expiration

### Webhook Flow

**Event Emission**:
```go
// Handler emits event (non-blocking)
webhooks.EmitWebhookEvent(&webhooks.Event{
    Type: webhooks.EventFileUploaded,
    Timestamp: time.Now(),
    File: webhooks.FileData{
        ClaimCode: "ABC123",
        Filename: "document.pdf",
        Size: 1048576,
        // ...
    },
})
```

**Dispatcher Processing**:
```
1. Event received in buffered channel
2. Worker picks up event from channel
3. Query enabled webhook configs subscribed to event type
4. For each config:
   a. Transform payload to configured format
   b. Create delivery record (status: pending)
   c. Attempt HTTP POST delivery
   d. If successful: Update status to success
   e. If failed: Schedule retry with exponential backoff
5. Worker returns to pool for next event
```

**Retry Logic**:
```
Attempt 1: Immediate
Attempt 2: +1 second
Attempt 3: +2 seconds
Attempt 4: +4 seconds
Attempt 5: +8 seconds
Attempt 6: +16 seconds (if max_retries >= 6)

HTTP 5xx and network errors → retry
HTTP 4xx → mark failed (no retry)
HTTP 2xx → mark success
```

### Security Features

1. **HMAC Signature Verification** (SafeShare format):
   - `X-SafeShare-Signature-V2` contains SHA-256 HMAC of `<timestamp>.<payload>`; `X-SafeShare-Timestamp` carries the signing time
   - Receivers should verify V2 and reject timestamps outside a tolerance window (prevents replay)
   - `X-SafeShare-Signature` (HMAC of payload only) kept for legacy receivers

2. **Service Token Masking**:
   - Secrets and service tokens masked in list responses
   - Update endpoint preserves existing values when masked token sent
   - Prevents accidental secret exposure in logs/UI

3. **URL Validation**:
   - Only HTTP/HTTPS schemes allowed (prevents SSRF to file://, etc.)
   - Hostname validation (prevents empty host)

4. **CSRF Protection**:
   - All webhook management endpoints require CSRF token

5. **Request Timeout**:
   - Configurable timeout prevents slow endpoints from blocking workers

6. **Worker Pool Isolation**:
   - Failed webhooks don't impact other webhooks
   - Buffered channel prevents memory exhaustion

### Performance Characteristics

**Event Emission**:
- Non-blocking (handler doesn't wait for delivery)
- Channel write ~microseconds
- No impact on upload/download latency

**Worker Pool**:
- 5 workers handle ~100-500 events/second
- Each worker processes events sequentially
- Configurable workers for high-volume deployments

**Delivery Latency**:
- Immediate delivery attempt
- Typical delivery: 10-100ms (depends on webhook endpoint)
- Retry delays: Exponential backoff (1s to 16s)

**Memory Usage**:
- Buffered channel: 1000 events * ~1KB/event = ~1MB
- Worker goroutines: 5 * ~2KB = ~10KB
- Minimal overhead

### Integration Examples

**Gotify Integration**:
```json
{
  "url": "https://gotify.example.com/message",
  "service_token": "Aabcd1234efgh",
  "format": "gotify",
  "events": ["file.uploaded", "file.downloaded"]
}
```

**ntfy Integration**:
```json
{
  "url": "https://ntfy.sh/safeshare-alerts",
  "service_token": "optional-bearer-token",
  "format": "ntfy",
  "events": ["file.expired", "file.deleted"]
}
```

**Discord Integration**:
```json
{
  "url": "https://discord.com/api/webhooks/.../...",
  "secret": "unused-for-discord",
  "format": "discord",
  "events": ["file.uploaded"]
}
```

**Custom Webhook** (with HMAC verification):
```json
{
  "url": "https://your-app.com/webhooks/safeshare",
  "secret": "your-secret-key-for-hmac",
  "format": "safeshare",
  "events": ["file.uploaded", "file.downloaded", "file.deleted", "file.expired"]
}
```

### Admin Dashboard Integration

The admin dashboard includes a Webhooks tab with:
- Webhook configuration table (URL, events, format, enabled status)
- Create webhook modal with format presets
- Edit webhook with masked secret preservation
- Delete webhook with confirmation
- Test webhook button (sends test event)
- Delivery history table (status, attempts, timestamps)
- Delivery detail modal (full payload, response, errors)

### Monitoring & Observability

**Prometheus Metrics** (`internal/webhooks/metrics.go`):
- `safeshare_webhook_events_total{event_type}` - Events emitted
- `safeshare_webhook_deliveries_total{status}` - Delivery outcomes
- `safeshare_webhook_delivery_duration_seconds` - Delivery latency
- `safeshare_webhook_retries_total{webhook_id}` - Retry attempts

**Structured Logging**:
- Event emissions logged with event_type and claim_code
- Delivery attempts logged with webhook_id, status, response_code
- Retry scheduling logged with next_retry_at

**Delivery History**:
- Admin dashboard shows last 50 deliveries (paginated)
- Full payload, response body, and error messages stored
- Useful for debugging webhook integration issues

---

## Enterprise Backend Architecture

> **PostgreSQL and S3 are not yet supported by the server.** Repository and storage implementations for both exist in the codebase (`internal/repository/postgres`, `internal/storage/s3`) and the configuration package validates their settings, but `cmd/safeshare` always builds the SQLite repositories and filesystem storage. To avoid silently keeping data on local disk, the server refuses to start with `DATABASE_TYPE` other than `sqlite` or `STORAGE_TYPE` other than `filesystem` (`cmd/safeshare/backends.go`). The rest of this section describes the planned setup. Multi-instance deployments are likewise not yet supported.

SafeShare v1.5.0+ includes the building blocks (repository pattern, PostgreSQL and S3 implementations) for production deployments requiring high availability, horizontal scaling, and object storage; wiring them into the server is planned.

### Overview

**Problem Solved**: SQLite is excellent for small-to-medium deployments but has limitations for enterprise environments:
- Single-writer concurrency model (not ideal for multi-node deployments)
- File-based locking (doesn't work well with network filesystems)
- Limited horizontal scaling capabilities
- Local filesystem storage doesn't support multi-node shared storage

**Planned solution**: Repository pattern abstraction so SQLite, PostgreSQL, and S3-compatible storage backends can be switched via environment variables without code changes. Today only SQLite and the local filesystem are selectable.

### Repository Pattern

SafeShare uses a repository pattern to abstract database and storage operations, allowing multiple backend implementations.

**Repository Interfaces** (`internal/repository/interfaces.go`):

```go
type FileRepository interface {
    CreateFile(ctx context.Context, file *models.File) error
    GetFileByClaimCode(ctx context.Context, claimCode string) (*models.File, error)
    UpdateFile(ctx context.Context, file *models.File) error
    DeleteFile(ctx context.Context, id int) error
    // ... 15+ methods for file operations
}

type UserRepository interface {
    CreateUser(ctx context.Context, user *models.User) error
    GetUserByUsername(ctx context.Context, username string) (*models.User, error)
    // ... 10+ methods for user operations
}

// Additional repositories:
// - SessionRepository (user and admin sessions)
// - AdminRepository (admin credentials and operations)
// - WebhookRepository (webhook configs and deliveries)
// - APITokenRepository (API token management)
// - SettingsRepository (dynamic settings)
// - PartialUploadRepository (chunked uploads)
// - BlockedIPRepository (IP blocklist)
// - MFARepository (multi-factor authentication)
// - SSORepository (single sign-on providers)
```

**Factories**: `internal/repository/factory.go` defines the `Repositories` struct that bundles every repository. Each backend has its own constructor: `sqlite.NewRepositories(cfg, db)` (`internal/repository/sqlite`, the only one `cmd/safeshare` calls) and `postgres.NewRepositories(cfg)` (`internal/repository/postgres`, not yet wired into the server).

**Storage Backend Interface** (`internal/storage/interfaces.go`):

```go
type StorageBackend interface {
    SaveFile(ctx context.Context, filename string, data io.Reader) error
    GetFile(ctx context.Context, filename string) (io.ReadCloser, error)
    DeleteFile(ctx context.Context, filename string) error
    FileExists(ctx context.Context, filename string) (bool, error)
    GetFileSize(ctx context.Context, filename string) (int64, error)
}
```

### PostgreSQL Backend

**When to Use PostgreSQL**:
- High-concurrency deployments (100+ concurrent users)
- Multi-node high availability requirements
- Enterprise environments requiring ACID compliance
- Deployments with strict audit/compliance requirements
- Need for advanced database features (replication, point-in-time recovery)

**Implementation** (`internal/repository/postgres/`):

All 14 repository interfaces implemented with PostgreSQL-specific optimizations:
- `FileRepository`: PostgreSQL-specific SQL queries with RETURNING clauses
- `UserRepository`: Optimized user lookups with prepared statements
- `SessionRepository`: Fast session validation with indexes
- `WebhookRepository`: Efficient event filtering and delivery tracking
- `APITokenRepository`: Token hash lookups with timing-attack resistance
- `MFARepository`: TOTP secret storage with encryption
- `SSORepository`: OIDC provider configuration storage

> **Not yet supported by the server.** The server refuses to start with `DATABASE_TYPE=postgresql`. The configuration below describes the intended setup and the variable names the config package already reads.

**Configuration** (Environment Variables):

```bash
# Enable PostgreSQL backend (NOT YET SUPPORTED by the server)
DATABASE_TYPE=postgresql

# Connection settings
PG_HOST=localhost             # default: localhost
PG_PORT=5432                  # default: 5432
PG_USER=safeshare
PG_PASSWORD=secure_password
PG_DATABASE=safeshare
PG_SSL_MODE=require           # default: prefer; options: disable, prefer, require, verify-ca, verify-full

# Connection pooling and schema
PG_MAX_CONNECTIONS=25         # default: 25
PG_AUTO_MIGRATE=true          # default: true
PG_OPTIONS=                   # extra connection options
```

**Database Schema**:

PostgreSQL schema matches SQLite schema with these enhancements:
- Uses `SERIAL` instead of `AUTOINCREMENT` for primary keys
- `TIMESTAMP WITH TIME ZONE` instead of `DATETIME` for proper timezone handling
- `BOOLEAN` type instead of INTEGER (0/1)
- Foreign key constraints with `ON DELETE CASCADE` for referential integrity
- Composite indexes for common query patterns
- `JSONB` type for structured data (webhook events, SSO metadata)

**Migration System**:

Schema migration is planned to run on startup (`PG_AUTO_MIGRATE`):
- `internal/repository/postgres/migrations.go` holds the ordered, named migrations (`001_initial`, then later additions such as the audit log table)
- Applied migrations are tracked in the `migrations` table

**Connection Pooling**:

```go
db.SetMaxOpenConns(25)      // Maximum connections
db.SetMaxIdleConns(5)       // Idle connections in pool
db.SetConnMaxLifetime(5 * time.Minute)  // Connection lifetime
```

**Performance Characteristics**:

- Concurrent writes: 1000+ TPS (transactions per second)
- Read queries: 10,000+ QPS (queries per second)
- Session validation: <1ms (with proper indexes)
- File lookups by claim code: <2ms
- Webhook delivery tracking: <5ms

**High Availability Setup** (planned; not yet supported):

```yaml
# PostgreSQL primary-replica setup
postgres-primary:
  image: postgres:16
  environment:
    POSTGRES_REPLICATION_MODE: master
    POSTGRES_REPLICATION_USER: replicator

postgres-replica:
  image: postgres:16
  environment:
    POSTGRES_REPLICATION_MODE: slave
    POSTGRES_MASTER_HOST: postgres-primary

safeshare-node1:
  environment:
    DATABASE_TYPE: postgresql
    PG_HOST: postgres-primary
    AUDIT_LOG_KEY: ${AUDIT_LOG_KEY}   # instances sharing a database must share one audit key

safeshare-node2:
  environment:
    DATABASE_TYPE: postgresql
    PG_HOST: postgres-primary
    AUDIT_LOG_KEY: ${AUDIT_LOG_KEY}
```

**Testing**:

Comprehensive integration tests with 64.8% coverage:
- All 14 repository implementations tested
- CRUD operations validated
- Edge cases and error conditions covered
- Uses PostgreSQL 16 test container
- Run tests: `./scripts/test-postgres.sh`

### S3-Compatible Storage Backend

**When to Use S3 Storage**:
- Multi-node deployments requiring shared storage
- Cloud deployments (AWS, GCP, Azure, DigitalOcean)
- Need for automatic backup/replication
- Compliance requirements (data residency, retention)
- Cost optimization (S3 cheaper than block storage at scale)

**Supported Services**:
- AWS S3
- MinIO (self-hosted)
- DigitalOcean Spaces
- Backblaze B2
- Wasabi
- Any S3-compatible object storage

**Implementation** (`internal/storage/s3/`):

```go
type S3Storage struct {
    client *s3.Client
    bucket string
}

func (s *S3Storage) SaveFile(ctx context.Context, filename string, data io.Reader) error {
    _, err := s.client.PutObject(ctx, &s3.PutObjectInput{
        Bucket: aws.String(s.bucket),
        Key:    aws.String(filename),
        Body:   data,
    })
    return err
}
```

> **Not yet supported by the server.** The S3 backend exists in `internal/storage/s3`, but the server does not use it yet and refuses to start with `STORAGE_TYPE=s3` (it would otherwise silently store files on local disk). The configuration below describes the intended setup.

**Configuration** (Environment Variables):

```bash
# Enable S3 storage backend (NOT YET SUPPORTED by the server)
STORAGE_TYPE=s3

# S3 connection settings
S3_BUCKET=safeshare-uploads
S3_REGION=us-east-1
S3_ENDPOINT=https://s3.amazonaws.com  # Optional: for MinIO/compatible services

# Authentication
S3_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
S3_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

# MinIO-specific settings
S3_PATH_STYLE=true  # Required for MinIO (default: false)
S3_STORAGE_QUOTA=0  # Optional quota in bytes (default: 0)
```

**Features**:

1. **Streaming Uploads**: Files streamed to S3 without buffering entire file in memory
2. **Streaming Downloads**: Files streamed from S3 directly to HTTP response
3. **Encryption Support**:
   - Server-side encryption (S3 SSE-S3, SSE-KMS)
   - Client-side encryption (SafeShare AES-256-GCM before upload)
4. **Automatic Bucket Creation**: Creates bucket if it doesn't exist on startup
5. **Multipart Upload**: Large files (>5GB) use S3 multipart upload automatically
6. **Range Requests**: HTTP Range requests work seamlessly with S3 GetObject range parameter

**Performance Characteristics**:

- Upload throughput: Limited by network bandwidth (typically 100-500 MB/s)
- Download throughput: Limited by network bandwidth
- First-byte latency: 10-50ms (depends on region)
- Concurrent operations: Unlimited (S3 scales horizontally)

**Cost Optimization**:

```bash
# S3 Lifecycle policies (configure in AWS Console or Terraform)
# Example: Transition to Glacier after 30 days
# Example: Delete expired files automatically (based on S3 metadata)
```

**MinIO Self-Hosted Setup**:

Upstream MinIO no longer publishes Docker images, so this example uses the
`pgsty/minio` community build (the same image SafeShare's CI tests against).
Any S3-compatible storage works.

```yaml
# docker-compose.yml
minio:
  image: pgsty/minio:RELEASE.2026-08-04T00-00-00Z
  command: server /data --console-address ":9001"
  environment:
    MINIO_ROOT_USER: minioadmin
    MINIO_ROOT_PASSWORD: minioadmin
  ports:
    - "9000:9000"
    - "9001:9001"
  volumes:
    - minio-data:/data

safeshare:
  environment:
    STORAGE_TYPE: s3
    S3_BUCKET: safeshare
    S3_REGION: us-east-1
    S3_ENDPOINT: http://minio:9000
    S3_ACCESS_KEY_ID: minioadmin
    S3_SECRET_ACCESS_KEY: minioadmin
    S3_PATH_STYLE: true
```

### High Availability Architecture

**Multi-Node Deployment** with PostgreSQL + S3 (planned design; **not yet supported** — the server only runs against SQLite and local disk):

```
                    ┌──────────────────┐
                    │  Load Balancer   │
                    │   (HAProxy)      │
                    └─────────┬────────┘
                              │
              ┌───────────────┼───────────────┐
              │               │               │
      ┌───────▼──────┐ ┌─────▼──────┐ ┌──────▼──────┐
      │ SafeShare    │ │ SafeShare  │ │ SafeShare   │
      │   Node 1     │ │   Node 2   │ │   Node 3    │
      └───────┬──────┘ └─────┬──────┘ └──────┬──────┘
              │               │               │
              └───────────────┼───────────────┘
                              │
              ┌───────────────┼───────────────┐
              │               │               │
      ┌───────▼──────┐ ┌─────▼──────────┐    │
      │  PostgreSQL  │ │  S3 Storage    │    │
      │   Primary    │ │   (Shared)     │    │
      └───────┬──────┘ └────────────────┘    │
              │                               │
      ┌───────▼──────┐              ┌────────▼────────┐
      │  PostgreSQL  │              │   Redis Cache   │
      │   Replica    │              │   (Optional)    │
      └──────────────┘              └─────────────────┘
```

**Features**:
- **Shared Database**: All nodes connect to PostgreSQL primary
- **Shared Storage**: All nodes use same S3 bucket
- **Session Replication**: Sessions stored in PostgreSQL (accessible from all nodes)
- **Distributed Locking**: Database-based locks prevent race conditions
- **Stateless Nodes**: Any node can handle any request (no sticky sessions required)

**Scaling Characteristics**:
- Horizontal scaling: Add more SafeShare nodes behind load balancer
- Vertical scaling: Increase PostgreSQL resources (CPU, RAM, IOPS)
- Storage scaling: S3 scales automatically
- Geographic distribution: Multi-region S3 with CloudFront CDN

### Migration Guide

**SQLite to PostgreSQL Migration** (planned; not yet supported — the server refuses `DATABASE_TYPE=postgresql`):

```bash
# 1. Export SQLite data
sqlite3 safeshare.db .dump > backup.sql

# 2. Convert SQLite SQL to PostgreSQL SQL
sed 's/AUTOINCREMENT/SERIAL/g' backup.sql > postgres.sql
sed 's/INTEGER PRIMARY KEY/SERIAL PRIMARY KEY/g' postgres.sql

# 3. Import to PostgreSQL
psql -h localhost -U safeshare -d safeshare < postgres.sql

# 4. Update SafeShare configuration
export DATABASE_TYPE=postgresql
export PG_HOST=localhost
export PG_PORT=5432
export PG_USER=safeshare
export PG_PASSWORD=password
export PG_DATABASE=safeshare

# 5. Restart SafeShare
docker restart safeshare
```

**Local Filesystem to S3 Migration**:

> **Not yet supported by the server.** The S3 backend exists in `internal/storage/s3`, but the server does not use it yet and refuses to start with `STORAGE_TYPE=s3` (it would otherwise silently store files on local disk). The configuration below describes the intended setup.

```bash
# 1. Sync local files to S3
aws s3 sync ./uploads s3://safeshare-uploads/

# 2. Update SafeShare configuration
export STORAGE_TYPE=s3
export S3_BUCKET=safeshare-uploads
export S3_REGION=us-east-1

# 3. Restart SafeShare
docker restart safeshare

# 4. Verify files are accessible
curl http://localhost:8080/api/claim/<claim-code>/info

# 5. Remove local files (after verification)
rm -rf ./uploads/*
```

### Monitoring & Observability

*(Applies once PostgreSQL/S3 are supported.)*

**PostgreSQL Monitoring**:
- Connection pool metrics: `db.Stats()` exposed via `/health` endpoint
- Slow query logging: `log_min_duration_statement = 1000` (log queries >1s)
- `pg_stat_statements` extension for query performance analysis

**S3 Monitoring**:
- CloudWatch metrics (AWS S3): Request count, latency, errors
- MinIO metrics: Prometheus endpoint at `:9000/minio/v2/metrics/cluster`

**Application Metrics** (Prometheus):
- `safeshare_db_connections_open{backend="postgres"}` - Open connections
- `safeshare_storage_operations_total{backend="s3",operation="upload"}` - S3 operations
- `safeshare_storage_operation_duration_seconds{backend="s3"}` - S3 latency

---

## Key Dependencies

- **modernc.org/sqlite**: Pure Go SQLite implementation (no CGO required)
- **github.com/google/uuid**: UUID generation for stored filenames
- **github.com/gabriel-vasile/mimetype**: Server-side MIME type detection from file content
- **Standard library**: HTTP server, crypto (AES-256-GCM), logging (slog), file I/O

No external web frameworks or ORMs. Minimal dependencies for security and portability.


## Bundles (Several Files, One Link)

A bundle shares several files under one code and one link. See [API_REFERENCE.md](API_REFERENCE.md#bundles-several-files-one-link) for the endpoints and [E2E_ENCRYPTION.md](E2E_ENCRYPTION.md#bundles) for encrypted bundles.

**Data model.** The `bundles` table (SQLite migration 028, PostgreSQL 016) holds the code, status (`draft` / `published`), `file_count`, the hash of the draft's upload token, and the settings: expiry, per-file download limit, password hash, owner, `client_encrypted` and, for encrypted bundles, the opaque `encrypted_manifest`. Member files are ordinary `files` rows with `bundle_id` and `bundle_position` set (unique per bundle). The bundle's settings are copied onto every member row, so the existing expiry sweep, password check, quota and download-limit (ADR-014 session) code applies unchanged. `files.bundle_id` has no `ON DELETE` action: a bundle can only be deleted after its members, which `BundleRepository.DeleteWithMembers` does in one transaction.

**Creation.** Draft, then member uploads through the existing direct and chunked endpoints (membership is fixed on the `partial_uploads` row at init, because assembly can run without a request), then publish, which checks in one transaction that positions `0..file_count-1` are all present and clean. Abandoned drafts and published bundles whose files have all gone are removed by `utils.CleanupAbandonedUploads`.

**Isolation from single files.** Members are excluded from `GetByClaimCode` and from every per-file user route, so their own claim codes (never returned to anyone) are useless. The receive routes `/api/bundle/{code}/info` and `/api/bundle/{code}/files/{n}` resolve the bundle and member, then run the same `serveClaimedFile` pipeline as `/api/claim/{code}`.

**Frontend.** `assets/bundle-upload.js` uploads a bundle from the upload page (two or more files selected); `assets/bundle-receive.js` is the receive view for `#/bundle/...` links. `assets/wake-lock.js` keeps the screen awake during transfers the page runs itself, where the browser allows it. With no download limit it fetches every file on open; with a limit it waits for a tap. Save all calls `navigator.share({files})` where available, else downloads each file. Chrome, on Android too, refuses large shares, so above 10 files or 50 MB it goes straight to downloads.
