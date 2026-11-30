# SafeShare Security Features

## Enterprise Security Implementation

SafeShare includes enterprise-grade security features designed for production deployments.

## 👤 User Authentication & Authorization

### Overview
SafeShare implements a comprehensive user authentication system with invite-only registration, role-based access control, and secure session management.

### Features
- **Invite-only registration**: Admin-managed user accounts prevent unauthorized access
- **Role-based access**: User and admin roles with different permission levels
- **Session-based authentication**: Secure httpOnly cookies with configurable expiry
- **Password security**: Bcrypt hashing (cost factor 10) for all passwords
- **Temporary passwords**: Force password change on first login for new accounts
- **File ownership tracking**: Authenticated uploads linked to user accounts
- **Anonymous uploads supported**: Public use cases still work without authentication
- **Public downloads**: No authentication required for claim code downloads

### Upload Authentication Modes

SafeShare supports two authentication modes for file uploads, controlled by the `REQUIRE_AUTH_FOR_UPLOAD` environment variable:

**Anonymous Mode (Default - `REQUIRE_AUTH_FOR_UPLOAD=false`)**:
- Allows anyone to upload files without creating an account
- Suitable for public file sharing services
- Files uploaded by anonymous users have `UserID=NULL` in the database
- IP address tracking still provides basic accountability
- Rate limiting and IP blocking still apply

**Authenticated Mode (`REQUIRE_AUTH_FOR_UPLOAD=true`)**:
- Requires valid user authentication for all uploads
- Enforces invite-only uploads (only registered users can upload)
- All uploads are linked to user accounts for full accountability
- Provides audit trails for compliance requirements
- Recommended for private deployments and controlled environments
- Frontend hides Dropoff tab for unauthenticated users and displays a "Sign in to upload" button
- After successful login, Dropoff tab appears automatically

**Use Cases:**
- **Anonymous Mode**: Public file sharing, temporary file transfer services, low-risk environments
- **Authenticated Mode**: Corporate deployments, compliance-sensitive environments, preventing abuse from strangers, user accountability requirements

**Security Consideration:** Frontend authentication checks can be bypassed. Backend enforcement (via this configuration) ensures actual security by rejecting unauthenticated API requests at the server level.

### User Management

**Admin-Only User Creation:**
Admins can create user accounts via the admin dashboard:

1. Navigate to the **Users** tab in `/admin/dashboard`
2. Click "Create User"
3. Provide username, email, role (user/admin), and optional password
4. If no password provided, a temporary password is auto-generated
5. New user receives temporary password and must change it on first login

**User Roles:**
- **User**: Can upload files, view their own upload history, delete own files
- **Admin**: Full access to admin dashboard, user management, all files

**Account Management:**
- **Enable/Disable**: Temporarily disable user accounts without deleting data
- **Reset Password**: Generate new temporary password requiring change on next login
- **Delete User**: Permanently remove user account (uploaded files can optionally be deleted or kept)

### API Endpoints

**User Authentication:**
```bash
# Login (sets session cookie)
POST /api/auth/login
Content-Type: application/json
{"username": "user", "password": "password"}

# Logout (clears session)
POST /api/auth/logout

# Get current user info
GET /api/auth/user

# Change password
POST /api/auth/change-password
Content-Type: application/json
{"current_password": "old", "new_password": "new", "confirm_password": "new"}
```

**User Dashboard:**
```bash
# Get user's uploaded files
GET /api/user/files?limit=50&offset=0

# Delete user's own file
DELETE /api/user/files/delete
Content-Type: application/json
{"file_id": 123}
```

**Admin User Management:**
```bash
# Create user (admin only)
POST /admin/api/users/create
X-CSRF-Token: <token>
Content-Type: application/json
{
  "username": "newuser",
  "email": "user@example.com",
  "role": "user",
  "password": "optional_custom_password"
}

# List all users (admin only)
GET /admin/api/users?limit=50&offset=0

# Update user (admin only)
PUT /admin/api/users/:id
X-CSRF-Token: <token>
Content-Type: application/json
{"username": "updated", "email": "new@example.com", "role": "admin"}

# Enable/disable user (admin only)
POST /admin/api/users/:id/enable
POST /admin/api/users/:id/disable
X-CSRF-Token: <token>

# Reset user password (admin only)
POST /admin/api/users/:id/reset-password
X-CSRF-Token: <token>

# Delete user (admin only)
DELETE /admin/api/users/:id
X-CSRF-Token: <token>
```

### Security Properties

✅ **Bcrypt password hashing** - Passwords hashed with cost factor 10
✅ **Secure session tokens** - Generated using crypto/rand (32 bytes)
✅ **HttpOnly cookies** - Prevents XSS attacks on session tokens
✅ **SameSite cookies** - Prevents CSRF attacks on authentication
✅ **Separate session stores** - User and admin sessions isolated
✅ **Session expiry** - Configurable via SESSION_EXPIRY_HOURS (default: 24 hours)
✅ **Activity tracking** - Last activity timestamp updated on each request
✅ **Automatic cleanup** - Background worker removes expired sessions
✅ **Audit logging** - All authentication events logged with IP and timestamp

### Web Interface

**User Pages:**
- Login: `http://localhost:8080/login`
- Dashboard: `http://localhost:8080/dashboard`
- Homepage: Shows user status and login/logout buttons

**Admin Pages:**
- Admin Login: `http://localhost:8080/admin/login`
- Admin Dashboard: `http://localhost:8080/admin/dashboard`
- Users tab: Full user management interface

### Best Practices

⚠️ **Production Deployment:**
1. Use strong admin passwords (minimum 16 characters, mixed case, numbers, symbols)
2. Use HTTPS in production (set cookie Secure flag)
3. Set SESSION_EXPIRY_HOURS appropriately for your use case
4. Monitor audit logs for suspicious authentication activity
5. Regularly review user accounts and disable inactive users
6. Use temporary passwords for all new user accounts
7. Enforce password complexity in client-side validation

⚠️ **Security Considerations:**
- **Invite-only**: Prevents unauthorized account creation
- **No password reset via email**: Admin must reset passwords manually
- **Session fixation prevention**: New session token generated on login
- **Brute force protection**: Rate limiting on login endpoints (5 attempts per 15 minutes)
- **SQL injection prevention**: All queries use parameterized statements

---

## 🕵️ Anonymous Mode

### Overview
Anonymous mode keeps SafeShare from storing or logging anything that identifies the people using it, and from keeping records that could confirm what passed through. It is the core of [Ghost mode](DEPLOYMENT_MODES.md#ghost-mode). It keeps uploaders' identities from the server's own administrators too, which matters for whistleblower drops and other privacy-sensitive deployments.

### Setup

Enable anonymous mode by setting the environment variable:
```bash
docker run -e ANONYMOUS_MODE=true ...
```

`ANONYMOUS_MODE` is read from the environment only; it can't be changed from the admin dashboard.

### What It Does

**Identity**
- **Database**: IP addresses are stored as `anonymous` (uploads, sessions, API token usage, SSO login state), and user agents are stored empty
- **Logs**: IP addresses and user agents are logged as `redacted`, and filenames as `[redacted]`. Request paths that can contain a claim code are reduced to their prefix (for example `/api/[redacted]`)
- **Admin dashboard**: IP columns show `anonymous`

**Contents**
- **Client-side encryption required**: `REQUIRE_CLIENT_ENCRYPTION` defaults to on. Uploads not marked as encrypted in the browser are refused with `400 CLIENT_ENCRYPTION_REQUIRED`. See [E2E_ENCRYPTION.md](E2E_ENCRYPTION.md#requiring-client-side-encryption) for what that does and doesn't guarantee
- **Metadata stripping**: `STRIP_METADATA` defaults to on. The browser strips JPEG, PNG, Office (docx/xlsx/pptx) and PDF metadata before encrypting. When the server strips (only possible with `REQUIRE_CLIENT_ENCRYPTION=false`), a file it can't strip is rejected with `422 METADATA_STRIP_FAILED` instead of being stored with its metadata. That includes files over 100 MB and encrypted PDFs

**Records**
- **No content hash**: the SHA-256 of uploads isn't stored or returned by `/api/claim/{code}/info`, so the server can't be used to confirm that a known document was shared
- **Rounded times**: a file's upload time and scan time are stored rounded down to the hour (UTC), and its expiry is rounded up to the next hour, so a seized database can't be lined up against network logs by exact time. Rounding never shortens a file's life: a file may stay available up to 59 minutes longer than requested (and the expiry shown to the uploader is the rounded one). SafeShare stores no per-download timestamp on file records. Rows already in the database are not rewritten
- **Secure deletion**: SQLite overwrites deleted rows (`secure_delete`), and the write-ahead log is truncated after deletions, so expired files' records can't be recovered from the database files
- **Audit log**: off by default. With `AUDIT_LOG=true`, entries record what happened but nothing about who: no IP address, account, username, user agent or filename

**Outbound connections and exposure**
- **Webhooks and SSO** can't be turned on, because both contact outside servers. The admin API returns `409 DISABLED_IN_ANONYMOUS_MODE`, and either flag found on at startup is switched off
- **`/metrics`** isn't served, unless `METRICS_IN_ANONYMOUS_MODE=true`

**Visitor's device**
- No **Recent uploads** list, no saved resume state and no filenames in notifications. Existing entries are cleared when the page loads

### What It Doesn't Do

- **Rate limiting still uses the raw client IP**, held in memory only and never stored. Behind Tor every visitor shares one address, so each limit is a single budget for the whole service (see [TOR_DEPLOYMENT.md](TOR_DEPLOYMENT.md#upload-and-download-rate-limits))
- **It doesn't erase earlier data.** IPs, user agents, hashes and audit entries recorded before anonymous mode was turned on stay until those files expire or are deleted. Start anonymous deployments on a fresh database
- **The server still knows each file's** size bucket, upload and expiry times (rounded to the hour), download count and claim code, and its filename unless the uploader hides it. Browser-encrypted uploads are padded to a PADME bucket, so the exact size is not visible, but the bucket narrows it to within about 12%. These are deleted with the file
- **Only file records are rounded.** Chunked-upload session rows, login sessions, rate-limit and lockout rows, and download-session rows keep exact times while they exist (they are short-lived and cleaned up automatically). The `import-file` CLI tool doesn't know about anonymous mode and writes exact times; don't use it on a Ghost deployment
- **Stored file blobs keep their filesystem times.** The encrypted file in the uploads directory (or the S3 object) has an exact modification and creation time set by the operating system, which SafeShare doesn't alter. Someone holding the disk can read upload times from there. Put uploads on storage that doesn't keep timestamps, or accept this limit
- **Container request logs still carry exact times.** Rounding applies to the database only. Docker's and your reverse proxy's logs timestamp every request to the second until they rotate, while the database persists, so an adversary who gets both can still correlate. Rotate or disable those logs
- **Docker's own logs** still contain whatever SafeShare logs. Use `logging: driver: none` for full deniability

### Behavior

- **Default**: Disabled (`ANONYMOUS_MODE=false`)
- **Combines with other features**: Works alongside E2E encryption and Tor deployment; see [TOR_DEPLOYMENT.md](TOR_DEPLOYMENT.md)
- **Irreversible per-upload**: identifying data is never written to disk, so there is nothing to recover later

### What it doesn't hide on the visitor's device

In anonymous mode the page itself keeps no recent-uploads list, resume state or filenames on the visitor's device (see above). It also installs no service worker, so the app's scripts, styles and icons aren't stored for offline use, and the web app manifest isn't served, so the browser has nothing to offer for installing (an app installed before the switch stays installed until the visitor removes it). If a visitor's browser still holds a service worker from before the instance was switched to anonymous mode, the page unregisters it and clears its caches on the next visit, and the server answers requests for `/service-worker.js` with a stub that does the same (so a browser that checks the old worker's script removes it even before the page's own code runs). The browser still keeps things of its own, such as history, the DNS cache and the normal HTTP cache, which can show the site was visited; clearing site data and history removes them.

---

## 📜 Audit Log

### Overview
SafeShare keeps a tamper-evident audit log of security-relevant events: logins and failed logins, MFA, password changes, admin actions on users, files, IP blocks, tokens, settings and backups, uploads, downloads, deletions and malware verdicts. Admins can browse, filter, export (CSV or JSON Lines) and verify it in the admin dashboard's **Audit Log** tab, or via `GET /admin/api/audit-logs`, `GET /admin/api/audit-logs/export`, `POST /admin/api/audit-logs/verify` and `GET|PUT /admin/api/audit-logs/retention`.

### Turning it on or off
`AUDIT_LOG=auto` (the default) records events except in anonymous mode, which promises that no record of who did what is kept. `AUDIT_LOG=true` records in anonymous mode too, without anything identifying: no IP address, account, username, user agent or filename. `AUDIT_LOG=false` turns it off. Any other value stops SafeShare from starting, so a typo can't silently disable auditing.

### How tampering is detected
- Every entry is signed with **HMAC-SHA256** over all of its fields, and includes the previous entry's signature, forming a chain. Entry numbers are consecutive.
- **Verify integrity** re-checks the whole chain and lists the entries that were edited, removed, inserted or signed with another key (it keeps going past the first, so one bad entry can't hide others).
- The signing key is **not stored in the database**: it's `AUDIT_LOG_KEY` (64 hex characters) if set, otherwise `audit.key`, generated on first start in the database's directory with mode 0600.
- Every 100 entries, hourly, and at startup and shutdown, SafeShare writes the newest entry's number and signature to its application log (`audit log checkpoint`). The admin dashboard's verify result shows the latest signature to compare against.
- Entries older than the retention period (default 365 days; 0 keeps them forever; otherwise at least 30) are removed daily. Removal only takes the oldest entries, up to the oldest one still within the period, and checks each one first: if anything about to be removed fails the check, nothing is removed and the error is logged, so pruning can't be used to discard tampered entries. Each removal is itself recorded, signed, in the chain. There is no way to delete or hide individual entries.

### What it protects against
- Someone who can change the database but doesn't have the key (a leaked or copied database, a database-only compromise, a modified backup): any edit, insertion or deletion inside the chain fails verification.
- Deleting the newest entries can't be detected from the database alone. That's what the checkpoint lines are for: **ship the container's logs to another machine** and compare the latest checkpoint with the verify result.

### What isn't recorded
To keep the log useful and cheap, high-volume or anonymous noise is left out: individual chunk uploads and upload status checks, `HEAD` requests, rate-limited (429) requests, requests from blocked IPs, and requests for claim codes that don't exist. A download is recorded once per download: for files with a download limit, when it's counted; for files without one, when a single request delivers the whole file (a download split into range requests by a download manager isn't recorded).

The CSV export protects spreadsheet users by prefixing text that starts with `=`, `+`, `-` or `@` with `'`, so it isn't an exact copy. Use the JSON Lines export when you need entries exactly as signed.

### What it doesn't protect against
- Someone with full access to the server, who can read the key file as well as the database, can rewrite the chain. Setting `AUDIT_LOG_KEY` from a secret store keeps the key off the data volume, and off-box checkpoint logs still show history that was rewritten after it was shipped.
- Events that were never recorded: if an entry can't be written (for example, the database is unavailable), the request still goes through. The failure is logged and counted in the `safeshare_audit_log_write_failures_total` metric.

### Several instances
Instances that share one database must share one key: set the same `AUDIT_LOG_KEY` on all of them. With separate generated keys, each instance's entries fail verification on the others. SafeShare logs an error at startup when the newest entry was signed with a different key than the one it loaded.

### Keep the key
SafeShare's own backups contain the database but not the key. A restore on the same server keeps working, because the key file stays where it is. Restoring a backup does replace the audit log with the one in the backup, so entries written after that backup are gone, and verification can't tell; the checkpoint lines in the application log (and the `backup_restore` entry written afterwards) are the record of what came after. When moving to a new server, copy `audit.key` along with the database, or set the same `AUDIT_LOG_KEY`; otherwise verification reports entries "signed with a different key". Replacing the key has the same effect on all older entries.

---

## 🧹 File Metadata Stripping

### Overview
Uploaded files can contain identifying metadata such as EXIF data (GPS coordinates, camera model, serial numbers, timestamps), document properties (author name, organization), and other embedded information. A whistleblower uploading a phone photo could leak their exact location through GPS metadata.

### Setup

Enable metadata stripping by setting the environment variable:
```bash
docker run -e STRIP_METADATA=true ...
```

When enabled, SafeShare automatically strips metadata from supported file types during upload. The stripping is **lossless** — image quality is preserved exactly; only metadata segments are removed.

### Supported File Types

This table is the server-side stripper, used for uploads that aren't end-to-end encrypted. For encrypted uploads (always the case in anonymous mode) the browser strips JPEG, PNG, Office and PDF files before encrypting, and covers more; see `docs/E2E_ENCRYPTION.md`.

| File Type | What's Stripped | Method |
|-----------|----------------|--------|
| JPEG | APP1-APP15 (EXIF, XMP, IPTC, ICC), COM — GPS, camera info, author, timestamps | Byte-level segment removal |
| PNG | tEXt, iTXt, zTXt, eXIf, tIME chunks — author, software, comments, timestamps | Chunk filtering |
| DOCX | docProps/ — author, company, template, revision history, timestamps | ZIP entry removal + XML filtering |
| XLSX | docProps/ — same as DOCX | ZIP entry removal + XML filtering |
| PPTX | docProps/ — same as DOCX | ZIP entry removal + XML filtering |
| PDF | Info dictionary (Author, Creator, Producer, dates), XMP metadata, document ID | pdfcpu library |
| MP4/MOV | udta (GPS, camera), meta (iTunes metadata), mvhd/tkhd timestamps | Manual atom parsing |
| MP3 | ID3v2 tags, ID3v1 tags, APE tags — artist, album, GPS, comments | Manual tag removal |

### Behavior

- **Default**: Disabled (`STRIP_METADATA=false`)
- **Unsupported types**: Passed through unchanged (no error)
- **Stripping failures**: Non-fatal — a warning is logged and the original file is kept
- **With encryption**: Metadata is stripped before encryption
- **File hash/size**: Recomputed after stripping so database records are accurate

### Limitations

- HEIC/HEIF, FLAC, WAV, OGG, and WebM files are not currently supported
- Legacy Office formats (.doc, .xls, .ppt) are not supported — only modern Open XML formats
- Server-side Office stripping removes only file-level metadata in docProps/ and customXml/; comment and tracked-change authors are not stripped. (The browser-side stripper used for end-to-end encrypted uploads does clear them; see `docs/E2E_ENCRYPTION.md`.)
- Already-uploaded files are not retroactively stripped
- Metadata stripping is irreversible — the original metadata cannot be recovered

---

## 🔐 Encryption at Rest

### Overview
Files are encrypted using **AES-256-GCM** before being stored on disk. This protects against:
- Disk theft
- Backup leaks
- Unauthorized server access
- Compliance requirements (HIPAA, SOC2, GDPR)

### Setup

**1. Generate an encryption key:**
```bash
openssl rand -hex 32
```

**2. Set the environment variable:**
```bash
export ENCRYPTION_KEY="your-64-character-hex-key"
```

**3. Run SafeShare:**
```bash
docker run -d \
  -p 8080:8080 \
  -e ENCRYPTION_KEY="your-64-character-hex-key" \
  -v safeshare-data:/app/data \
  -v safeshare-uploads:/app/uploads \
  safeshare:latest
```

### Technical Details
- **Algorithm**: AES-256-GCM (Galois/Counter Mode)
- **Key size**: 256 bits (32 bytes)
- **Nonce**: 12 bytes (randomly generated per file)
- **Authentication**: Built-in via GCM mode
- **Format**: `[nonce(12)][ciphertext][tag(16)]`

### Security Properties
✅ **Authenticated encryption** - Detects tampering
✅ **Unique nonce per file** - Prevents replay attacks
✅ **Unreadable at rest** - Stored files can't be read from the disk without `ENCRYPTION_KEY`. The server holds that key, so it can read them; for files the server can't read, use [client-side encryption](E2E_ENCRYPTION.md)
✅ **Backward compatible** - Works with existing plain files

**Plaintext while an upload is in progress:** files are encrypted as they're stored, so their unencrypted bytes exist briefly on the uploads volume while an upload is being processed - a simple upload in the spool directory (`.spool/`, unlinked as soon as it's created, so no file is left once processing ends, even if the server crashes), a chunked upload's chunks in `.partial/` until it's assembled, and - when metadata stripping is on with `ENCRYPTION_KEY` - a short-lived temp file in the system temp directory. Deleting a file frees its blocks but doesn't overwrite them, so the data can stay recoverable from the disk until it's reused. Put the uploads volume (and the container's temp directory) on encrypted storage if unencrypted data must never reach disk at all. The uploads volume should be a local filesystem: on NFS, unlinking an open file leaves a visible `.nfs*` placeholder behind instead.

### Key Management
⚠️ **IMPORTANT**: Store the encryption key securely!
- **Development**: Use environment variable
- **Production**: Use secrets manager (AWS Secrets Manager, Vault, etc.)
- **Lost key = lost files** - No recovery possible

### Backward Compatibility
- Existing files remain unencrypted (if uploaded before key was set)
- New files are encrypted if key is configured
- Downloads automatically detect and decrypt encrypted files

---

## 🚫 File Extension Blacklist

### Overview
Blocks dangerous file types to prevent malware distribution.

### Default Blocked Extensions
```
.exe, .bat, .cmd, .sh, .ps1, .dll, .so, .msi,
.scr, .vbs, .jar, .com, .app, .deb, .rpm
```

### Configuration

**Disable all blocking:**
```bash
export BLOCKED_EXTENSIONS=""
```

**Custom blacklist:**
```bash
export BLOCKED_EXTENSIONS=".exe,.bat,.ps1"
```

**Add to defaults:**
```bash
export BLOCKED_EXTENSIONS=".exe,.bat,.cmd,.sh,.ps1,.dll,.so,.msi,.scr,.vbs,.jar,.com,.app,.deb,.rpm,.apk,.ipa"
```

### Limitations
⚠️ **Known bypass**: Files can be zipped to circumvent extension filtering
⚠️ **Double extensions**: `.pdf.exe` files are detected and blocked
⚠️ **Rename attack**: Users can rename files after download

**Recommendation**: Combine with virus scanning for comprehensive protection.

---

## 🦠 Malware Scanning (ClamAV)

### Overview

Optional real-time malware scanning via a ClamAV sidecar, enabled with `FEATURE_MALWARE_SCAN=true`. See ADR-015 (`SafeShare-Planning/06-Architecture-Decisions/ADR-015-synchronous-plaintext-scanning.md`) for the full design rationale.

Scanning is **synchronous** and runs against the **original, unencrypted upload content** before the file is encrypted or stored, and before a claim code is generated — an infected upload is rejected outright (`422 MALWARE_DETECTED`) and never becomes downloadable. This matters specifically when `ENCRYPTION_KEY` is also set: scanning the plaintext (rather than the at-rest ciphertext) is the only way a scan result means anything.

### Download gate

Every download is gated on the file's own scan verdict, not just on whether scanning is currently enabled:

| `scan_status` | Download behavior |
|---|---|
| `infected` | Always blocked — `410 FILE_QUARANTINED` |
| `pending` | Blocked — `423`, retry after 15s (legacy value; nothing in the current design writes it, but old rows are still honored) |
| `error` | Blocked — `403 SCAN_FAILED` |
| `clean` | Allowed |
| `not_scanned` | Allowed (see below) |
| unset (scanning disabled, or pre-scanning-feature file) | Allowed |

### End-to-end encrypted and oversized uploads

Client-side (E2E) encrypted uploads are still scanned server-side — an attacker could smuggle plaintext malware through the `client_encrypted` flag — but a non-infected result is recorded as `not_scanned` rather than `clean`, since the server cannot verify the genuinely-decrypted content is safe. The same applies to uploads larger than `CLAMAV_MAX_FILE_SIZE`. A detected infection is still `infected` either way.

By default, `not_scanned` uploads are accepted. Set `MALWARE_SCAN_REJECT_UNSCANNABLE=true` to reject them outright (`422 UNSCANNABLE_UPLOAD`) instead.

### Scanner unavailability

If ClamAV cannot be reached, times out, or returns an unrecognized response, the scan is treated as failed — uploads are rejected (`503 SCAN_UNAVAILABLE`) and downloads of previously-`error`/`pending` files are blocked, by default. Set `MALWARE_SCAN_ALLOW_UNVERIFIED=true` to instead proceed without a verified scan (logged as a startup `WARN`); this never overrides a confirmed `infected` verdict.

⚠️ **`MALWARE_SCAN_ALLOW_UNVERIFIED` is uploader-triggerable, not just an operator escape hatch.** A clamd `ERROR` reply or a scan timeout are both things an uploader can deliberately provoke (a crafted/oversized stream, a payload shaped to run near `CLAMAV_SCAN_TIMEOUT`), and with this flag on, doing so gets their upload waved through as `scan_status=error` instead of blocked. In other words, a sufficiently motivated attacker can use it to *effectively disable scanning for their own upload* against a server running with this flag set. Only enable it if you've accepted that trade-off (e.g. availability matters more than guaranteed scanning for your deployment) — it does not weaken the `infected` verdict path, which is never bypassable.

Chunked-upload scan failures retry (3×, with backoff) only on a clamd **connection** failure (dial/refused/DNS) — a timeout waiting for a verdict, or a clamd `ERROR` reply, is not retried, since retrying against the same clamd would just reproduce the same outcome while holding an assembly-worker slot.

### Configuration

```bash
export FEATURE_MALWARE_SCAN=true
export CLAMAV_HOST=clamav
export CLAMAV_PORT=3310
export CLAMAV_TIMEOUT=30                    # seconds; IDLE timeout only — TCP dial and each individual write while streaming
export CLAMAV_SCAN_TIMEOUT=180              # seconds; separate bound on waiting for clamd's verdict AFTER the full stream is sent — see below
export CLAMAV_MAX_FILE_SIZE=104857600       # bytes; keep <= clamd's own StreamMaxLength
export MALWARE_SCAN_ALLOW_UNVERIFIED=false  # true: fail open on scanner errors (not on confirmed infections) — see warning above
export MALWARE_SCAN_REJECT_UNSCANNABLE=false # true: reject E2E/oversized uploads outright
```

`CLAMAV_TIMEOUT` vs `CLAMAV_SCAN_TIMEOUT`: clamd buffers the **entire** INSTREAM before it starts scanning, so zero reply bytes flow while a large file is actually being scanned — that wait is bounded by `CLAMAV_SCAN_TIMEOUT`, not `CLAMAV_TIMEOUT`. Keep `CLAMAV_SCAN_TIMEOUT` comfortably above clamd's own `MaxScanTime` (see hardening below): if it's lower, large-but-legitimate uploads fail with `SCAN_UNAVAILABLE` well before clamd would have finished.

### Hardening clamd itself

SafeShare trusts clamd's response at face value, so a permissively-configured clamd can silently under-report threats. In `clamd.conf`, set:

- **`AlertExceedsMax yes`** — without this, a file that exceeds clamd's own internal scan limits (`MaxFileSize`, `MaxScanSize`, `MaxRecursion`, etc.) is reported clean (`stream: OK`) rather than flagged, regardless of what `CLAMAV_MAX_FILE_SIZE` is set to on the SafeShare side. A `Heuristics.Limits.Exceeded.*` signature name in a `FOUND` reply — which this alert setting produces — is treated the same as any other match: `scan_status=infected`.
- **`StreamMaxLength`** must be `>= CLAMAV_MAX_FILE_SIZE`. If clamd's own limit is lower, clamd rejects larger streams (`INSTREAM size limit exceeded. ERROR`), which SafeShare treats as a scan error — the upload is refused with `SCAN_UNAVAILABLE`, or stored with `scan_status=error` under `MALWARE_SCAN_ALLOW_UNVERIFIED` — so files between the two limits can never be uploaded normally.
- **`MaxScanTime`** should be comfortably *below* `CLAMAV_SCAN_TIMEOUT` (SafeShare's client-side wait), so clamd itself gives up and replies before SafeShare's deadline does — otherwise SafeShare times out and reports `SCAN_UNAVAILABLE` for a scan that was actually still progressing normally.
- **`AlertEncrypted yes`** (and `AlertEncryptedArchive` / `AlertEncryptedDoc` as appropriate for your threat model) — flags encrypted archives/documents clamd cannot look inside, which would otherwise scan as clean despite being unexamined.

### Limitations

⚠️ **Legacy scan results**: files scanned before this synchronous design (upgrading from an older SafeShare version) have their `clean`/`pending`/`error` scan status relabeled `not_scanned` on migration — a pre-upgrade "clean" verdict may have been computed against ciphertext and cannot be trusted. Re-scan such files out of band if certainty is required.
⚠️ **E2E encryption vs. scanning**: these two features are in tension by design — a server that can decrypt content to scan it isn't offering true end-to-end confidentiality. Operators must choose the trade-off that fits their threat model via `MALWARE_SCAN_REJECT_UNSCANNABLE`.
⚠️ **Signature-based**: ClamAV, like any signature-based scanner, does not catch zero-day malware.
⚠️ **CLI import bypasses scanning entirely**: files imported via `cmd/import-file` never go through the HTTP upload path and are therefore never scanned — they're recorded as `scan_status=not_scanned`, `scan_result="imported via CLI"` unconditionally (the CLI has no reliable way to read the server's live, admin-toggleable scan setting). Treat CLI-imported content as unverified regardless of `FEATURE_MALWARE_SCAN`.

---

## 🔑 Password Protection

### Overview
Optional password protection for file downloads using bcrypt-hashed passwords. Files can be protected with a password during upload, requiring both the claim code and password for download.

### Features
- **Optional**: Files without passwords work normally
- **Bcrypt hashing**: Passwords hashed with cost factor 10
- **Secure verification**: Constant-time comparison via bcrypt
- **Audit logging**: Failed password attempts logged with client IP

### Usage

**Upload with password (Web UI):**
1. Select file and configure expiration/download limits
2. Enter password in "Password (optional)" field
3. Upload file - password will be hashed and stored securely

**Upload with password (API):**
```bash
curl -X POST \
  -F "file=@confidential.pdf" \
  -F "password=MySecretPass123" \
  -F "expires_in_hours=24" \
  http://localhost:8080/api/upload
```

**Download with password (Web UI):**
1. Enter claim code in Pickup tab
2. If password-protected, password field will appear
3. Enter password and click Download

The web UI sends the password in a POST body (never in the URL) and hands
the transfer to the browser's download manager.

**Download with password (API):**
```bash
curl -O -H "X-File-Password: MySecretPass123" "http://localhost:8080/api/claim/ABC123"
```

### API Response Fields

**Claim Info includes password_required:**
```json
{
  "claim_code": "ABC123",
  "original_filename": "confidential.pdf",
  "password_required": true,
  ...
}
```

### Security Properties
✅ **bcrypt hashing** - Passwords hashed with industry-standard algorithm
✅ **No plaintext storage** - Only hashes stored in database
✅ **Constant-time comparison** - Prevents timing attacks
✅ **Failed attempt logging** - All failed password attempts logged with IP
✅ **Optional feature** - No impact on non-password-protected files

### Security Logging

**Incorrect password attempt:**
```json
{
  "level": "warn",
  "msg": "file access denied",
  "reason": "incorrect_password",
  "claim_code": "ABC...23",
  "filename": "confidential.pdf",
  "client_ip": "192.168.1.100",
  "user_agent": "Mozilla/5.0..."
}
```

**Upload with password:**
```json
{
  "level": "info",
  "msg": "file uploaded",
  "claim_code": "ABC...23",
  "filename": "confidential.pdf",
  "password_protected": true,
  ...
}
```

### Best Practices
✅ Use strong passwords (12+ characters, mixed case, numbers, symbols)
✅ Don't share passwords via the same channel as claim codes
✅ Combine with download limits and short expiration times
✅ Monitor logs for brute force attempts on password-protected files

---

## 🎯 Download Limit Enforcement

### Overview
`max_downloads` on a shared file is enforced via a resumable download-session
pattern (ADR-014, amending ADR-012). A recipient's download only counts once
they have actually received the file, and a download that is split across
several HTTP requests — a paused/resumed browser download, a retried
connection — still counts exactly once, by presenting an `X-Download-Session`
bearer token issued on the first response.

### Bounded, accepted leakage
Small "probe" requests (e.g. a link-preview crawler fetching a few bytes, or
a browser range-checking a resumable download before starting) are free and
do not consume a download, up to a small per-file byte budget
(`B = 4 * clamp(file_size / 16, 1, 64 KiB)`). This is an intentional,
bounded trade-off: without it, any HTTP client probe would burn the only
download of a `max_downloads=1` file (the original SH-2.3/ADR-012 bug this
design replaces). Once a file's cumulative "free" probe bytes reach `B`,
every subsequent tokenless byte on that file counts immediately — so the
maximum a client can ever extract from a single-use file without spending its
one download is `B` bytes (at most 256 KiB for very large files, far less for
small ones), never the whole file. A `max_downloads=1` file therefore cannot
be fully exfiltrated by staying under the per-request threshold; it can only
leak a small, capped prefix before either the recipient's real download or an
attacker's own probing spends the file's only credit.

### Session tokens are bearer credentials
The `X-Download-Session` token is a 256-bit `crypto/rand` value; only its
SHA-256 hash is stored server-side, and only a short, non-reversible prefix
of that hash is ever written to logs. Presenting a valid token for a file is
sufficient to resume (or, for an uncommitted session, credit) that download
— treat it with the same care as the claim code itself. An unrecognised,
foreign (issued for a different file), or expired token is silently treated
as a fresh download attempt rather than rejected with a distinguishing error,
so a guessed or replayed token can't be used to probe for the existence of
other sessions.

### Abandoned session cleanup
A background reaper releases sessions that stop making progress: an
uncommitted (not-yet-credited) session is released after a short lease
timeout (`DOWNLOAD_RESERVATION_TTL`, default 5 minutes) if no bytes have been
received recently, while a committed session's resumability window is bounded
separately (`DOWNLOAD_SESSION_IDLE_TTL`, default 1 hour; hard cap 24 hours)
since the download has already been credited and reaping it is pure
bookkeeping cleanup, not a security control. A genuinely slow-but-active
transfer renews its own lease as bytes flow, so transfer duration alone never
causes a released slot or a double-delivered file.

### Post-completion resume grace window (T42)
The server marks a capped download's session "complete" as soon as it has
written the entire file to the response — but a client (a resumable download
manager, including most browsers' built-in one)
can still be interrupted between receiving the last byte and finishing its
own write to disk. Without any allowance for this, a resume attempt in that
narrow window would present a perfectly valid session token that the server
had already retired, and get an unhelpful "Download Limit Reached" instead of
its remaining bytes. `DOWNLOAD_SESSION_COMPLETE_GRACE` (default 5 minutes,
clamped to `[1s, 1h]`; an unparseable or negative value fails closed to `0`
rather than silently defaulting to enabled; `0`, or the words `off` /
`false` / `disabled` / `none` / `no`, disable it outright) lets a
trusted-token resume still resolve a session for a short window after it
completed — but ONLY for a genuine tail resume (a partial `Range` that
starts after byte 0 and reaches EOF), never a plain re-request of the whole
file or an arbitrary range; anything else against a completed session is
treated exactly like an unresolved token.

This does not reopen the replay concern the completed-session check above
exists for. `ReserveSessionBytes`' ~2×(file size) ceiling now bounds
`bytes_reserved` for a session's **entire lifetime** — the request that
creates the session charges its own declared range against the ceiling
immediately, the same way every resume already did — not just the resumes on
top of an unaccounted-for first transfer. A normal download plus pause/resume
retries stays well within that budget; a client that tries to extract more
than roughly two copies of the file total, through any combination of an
initial request and resumes, before or after completion, eventually gets a
charge refused and falls back to a fresh reservation, which then enforces
`max_downloads` normally. Re-committing/re-completing an already-committed/
-completed session is an idempotent no-op — `download_count` is never
incremented and the `file.downloaded` webhook is never re-fired for a
grace-window resume. The background reaper also protects a just-completed
session's row from being swept by `DOWNLOAD_SESSION_IDLE_TTL` before its own
grace window elapses, so the window is never "open" in policy but empty in
practice. See ADR-014's addendum for the full design.

## 📊 Enhanced Audit Logging

### Overview
Comprehensive JSON-formatted logs for security monitoring and compliance.

### Log Events

#### File Uploaded
```json
{
  "time": "2025-11-04T22:00:00Z",
  "level": "INFO",
  "msg": "file uploaded",
  "claim_code": "Xy9kLm8pQz4vDwE",
  "filename": "document.pdf",
  "file_extension": ".pdf",
  "size": 1048576,
  "expires_at": "2025-11-06T22:00:00Z",
  "max_downloads": 5,
  "client_ip": "192.168.1.100",
  "user_agent": "Mozilla/5.0..."
}
```

#### File Downloaded
```json
{
  "time": "2025-11-04T22:05:00Z",
  "level": "INFO",
  "msg": "file downloaded",
  "claim_code": "Xy9kLm8pQz4vDwE",
  "filename": "document.pdf",
  "size": 1048576,
  "download_count": 1,
  "remaining_downloads": "4",
  "client_ip": "192.168.1.200",
  "user_agent": "curl/7.68.0"
}
```

#### Access Denied - Blocked Extension
```json
{
  "time": "2025-11-04T22:10:00Z",
  "level": "WARN",
  "msg": "blocked file extension",
  "filename": "malware.exe",
  "extension": ".exe",
  "client_ip": "192.168.1.100"
}
```

#### Access Denied - Download Limit
```json
{
  "time": "2025-11-04T22:15:00Z",
  "level": "WARN",
  "msg": "file access denied",
  "reason": "download_limit_reached",
  "claim_code": "Xy9kLm8pQz4vDwE",
  "filename": "document.pdf",
  "download_count": 5,
  "max_downloads": 5,
  "client_ip": "192.168.1.300"
}
```

#### Access Denied - Not Found/Expired
```json
{
  "time": "2025-11-04T22:20:00Z",
  "level": "WARN",
  "msg": "file access denied",
  "reason": "not_found_or_expired",
  "claim_code": "InvalidCode123",
  "client_ip": "192.168.1.400"
}
```

### Log Aggregation
Logs are JSON-formatted for easy parsing by:
- **Splunk**: `source="/var/log/safeshare/*.log" | spath`
- **ELK Stack**: Logstash with JSON codec
- **Datadog**: Log pipeline with JSON parsing
- **CloudWatch**: Filter patterns on JSON fields

### Compliance Mapping
- **HIPAA**: Audit trail of file access (§164.312(b))
- **SOC 2**: Monitoring and logging (CC7.2)
- **GDPR**: Data processing records (Article 30)
- **PCI-DSS**: Log all access to cardholder data (Req 10)

---

## 🎛️ Admin Dashboard Security

SafeShare includes a secure web-based admin dashboard for managing files, blocking IPs, and adjusting quotas.

### Overview

The admin dashboard provides comprehensive administrative capabilities with enterprise-grade security:
- Session-based authentication
- CSRF protection on all state-changing operations
- Rate-limited login attempts
- IP blocking and unblocking
- File management (view, search, delete)
- Dynamic quota adjustment
- Complete audit logging

### Setup

Enable the admin dashboard by setting both environment variables:

```bash
export ADMIN_USERNAME="admin"
export ADMIN_PASSWORD="your_secure_password_here"  # Minimum 8 characters
export SESSION_EXPIRY_HOURS=24  # Optional, defaults to 24 hours
```

**Access**:
- Login: `http://your-server:8080/admin/login`
- Dashboard: `http://your-server:8080/admin/dashboard`

### Security Features

#### 1. Session Management
- **Secure tokens**: 32-byte cryptographically random tokens (crypto/rand)
- **HttpOnly cookies**: Prevents XSS attacks
- **SameSite=Strict**: Prevents CSRF attacks on cookies
- **Automatic expiration**: Configurable session timeout (default: 24 hours)
- **Activity tracking**: Last activity timestamp updated on each request
- **Background cleanup**: Expired sessions removed every 30 minutes

#### 2. CSRF Protection
- **Independent tokens**: Separate from session tokens
- **Token validation**: Required for all POST/PUT/DELETE/PATCH requests
- **Cookie + header verification**: Token must match between cookie and request header
- **24-hour lifetime**: Tokens expire automatically
- **Logged failures**: All CSRF validation failures are logged with IP

#### 3. Rate Limiting
- **Login protection**: 5 *failed* attempts per 15 minutes, per client IP, for admin login and user login. Only failures count — a successful login **refunds that one request's own reservation**, not a full reset, so legitimate use (including repeated logins from a shared address, e.g. behind Tor or a NAT) never accumulates toward the lockout, while an attacker who controls one account can't wipe out failed guesses at a different account by interleaving their own successful logins (a full reset was tried and rejected in review for exactly this reason - see CHANGELOG `[1.8.0]`). Any non-success response counts as a failure (wrong credentials, malformed request, wrong HTTP method), not just a rejected password, so the endpoint can't be probed for free. A lockout lasts 15 minutes from the last failed attempt that actually counted - a request rejected because the IP is already locked out does not itself extend that window. This is **per-IP only**: there is currently no separate per-account (per-username) limit (a prototype was built and then removed - see CHANGELOG `[1.8.0]` for why it's unsafe without a way to distinguish the account's real owner from an attacker).
- **Separate limiters for MFA login verification, MFA enrollment, and SSO.** `/api/auth/mfa/verify`, `.../webauthn/begin`, and `.../webauthn/finish` share one 5/15-minute per-IP budget; `webauthn/begin` participates in that shared budget's cap but never itself adds or subtracts from its failure count, since starting a challenge proves nothing about the caller. The authenticated MFA-enrollment routes (TOTP verify-and-enable, TOTP disable) have their own limiter, keyed by user ID. SSO login-initiation has its own limiter that counts every request regardless of outcome (20/15 minutes per IP), since initiation always redirects and doesn't prove anything either way; SSO callback has a separate refund-only limiter, judging success by the redirect destination rather than the (always-3xx) status code.
- **Per-account MFA code limit**: on top of the per-IP budget above, wrong MFA codes (TOTP or recovery) at login are limited per account - 5 per 15 minutes across all challenges and client IPs - so an attacker who already has the password can't keep guessing codes by rotating addresses or requesting fresh challenges. A correct code doesn't count, and neither this limit's own rejections nor an exhausted challenge count against the client IP's MFA budget, so an owner can still use a security key while it's in effect. Authenticator-app codes are only accepted for accounts with an authenticator app enabled. Someone holding the password can therefore block that account's MFA step for up to 15 minutes; that fails closed, and the password is compromised at that point anyway.
- **Password-change limits**: `/api/auth/change-password` allows 5 wrong current passwords per account per 15 minutes; the admin password-change endpoint allows 5 in total per 15 minutes, shared across all callers, since it checks the single built-in admin password (any admin session can reach it, so a per-IP budget would let a stolen session guess from many addresses). Only a wrong current password counts, not a rejected new password.
- **Username enumeration**: login does the same password-hashing work whether or not the username exists, so response time doesn't reveal valid usernames.
- **In-memory tracking**: a per-key (client IP, or user ID for MFA enrollment, MFA login codes and password changes) counter that resets once `window` has passed since its last counted attempt - not a "sliding window" in the classical rate-limiting sense; a rejected, over-limit attempt never extends that window (see "Login protection" above)
- **Auto cleanup**: old attempts automatically removed
- **HTTP 429 response**: clear feedback when the per-key limit is exceeded

#### 4. Audit Logging
All admin actions are logged with full context:

**Login Success**:
```json
{
  "time": "2025-11-05T07:38:15Z",
  "level": "INFO",
  "msg": "admin login successful",
  "username": "admin",
  "ip": "192.168.254.1",
  "user_agent": "Mozilla/5.0..."
}
```

**File Deletion**:
```json
{
  "time": "2025-11-05T07:40:52Z",
  "level": "INFO",
  "msg": "admin deleted file",
  "claim_code": "Jsi...ue",
  "filename": "test-file.txt",
  "size": 18,
  "admin_ip": "192.168.254.1"
}
```

**IP Blocking**:
```json
{
  "time": "2025-11-05T07:30:14Z",
  "level": "INFO",
  "msg": "admin blocked IP",
  "blocked_ip": "192.168.1.100",
  "reason": "Test block",
  "admin_ip": "192.168.254.1"
}
```

**Quota Update**:
```json
{
  "time": "2025-11-05T07:30:44Z",
  "level": "INFO",
  "msg": "admin updated storage quota",
  "old_quota_gb": 0,
  "new_quota_gb": 10,
  "admin_ip": "192.168.254.1"
}
```

### Dashboard Features

#### Files Tab
- View all uploaded files with full metadata
- Search by claim code, filename, or uploader IP
- Pagination (20 files per page)
- Delete files before expiration
- See password protection status
- Monitor download counts

#### Blocked IPs Tab
- Block IP addresses from uploads/downloads
- View all blocked IPs with reason and timestamp
- Unblock IPs with one click
- Automatic enforcement on all file operations

#### Settings Tab
- Adjust storage quota without restart
- View system configuration
- Real-time stats update

### IP Blocking

When an IP is blocked:
1. **Immediate enforcement**: Blocks take effect instantly
2. **Upload prevention**: HTTP 403 on upload attempts
3. **Download prevention**: HTTP 403 on download attempts
4. **Audit trail**: All blocked attempts logged
5. **Admin bypass**: Admin dashboard remains accessible

**Canonical matching and CIDR ranges**: an entry accepts a bare IPv4/IPv6
address or a CIDR range (e.g. `203.0.113.0/24`, `2001:db8:1:2::/64`), and is
canonicalized before storage — IPv4-mapped IPv6 addresses are unmapped, zone
IDs are dropped, and hex is lowercased/compressed — so the same logical
address always matches the blocklist regardless of how it was typed or how
a proxy represented it on the wire. A CIDR broader than `/8` (IPv4) or `/32`
(IPv6) is rejected, as is any range that would include loopback or the
requesting admin's own current IP, to prevent an operator from locking
themselves out with a typo.

**IPv6 rate limiting**: by default, IPv6 clients are rate-limited and
concurrency-capped per `/64` prefix rather than per exact address, since many
residential/mobile IPv6 allocations let a client rotate addresses freely
within their own `/64`. Configurable via `RATE_LIMIT_IPV6_PREFIX` (default
`64`, valid range 48–128; `128` restores strict per-address limiting). This
does not affect what's logged or stored as the client's IP — audit logs and
`uploader_ip` always keep the full address; only the rate-limit/concurrency
bucket key is grouped.

Grouping by `/64` is the same tradeoff IPv4 clients behind NAT already have:
one abuser sharing a `/64` (or a NAT gateway) can exhaust the rate limit or
trigger a login lockout for every other client sharing that same allocation,
since they all group into the same bucket. This is expected, not a bug —
without it, an attacker could bypass every limit for free by requesting a
new address within their own `/64` on each attempt. If a deployment sees
this cause real collateral impact (e.g. many legitimate users sharing one
provider's `/64`), set `RATE_LIMIT_IPV6_PREFIX=128` to restore strict
per-address limiting, accepting the original address-rotation bypass in
exchange for finer-grained isolation between clients. The IP-blocklist's
Block IP action is unaffected either way — it's always per-address or
per-explicit-CIDR, never implicitly grouped by `/64` — so blocking a
rotating IPv6 abuser outright requires blocking its `/64` explicitly (e.g.
`2001:db8:1234:5678::/64`), not just the one address seen in a log line; see
the admin dashboard's Block IP field for this exact suggestion.

**Blocked access log**:
```json
{
  "time": "2025-11-05T08:00:00Z",
  "level": "WARN",
  "msg": "blocked IP attempted access",
  "ip": "192.168.1.100",
  "path": "/api/upload",
  "method": "POST",
  "user_agent": "curl/7.81.0"
}
```

### Security Best Practices

**1. Strong Credentials**:
- Use minimum 12-character passwords
- Mix uppercase, lowercase, numbers, symbols
- Never use default credentials in production

**2. HTTPS Deployment**:
- Always use HTTPS in production
- Update cookie settings to `Secure: true`
- Configure reverse proxy with TLS

**3. Network Isolation**:
- Restrict admin dashboard to internal networks
- Use VPN for remote admin access
- Consider IP whitelisting at firewall level

**4. Session Management**:
- Keep SESSION_EXPIRY_HOURS reasonable (12-24 hours)
- Log out when done with admin tasks
- Monitor active sessions via database

**5. Audit Review**:
- Regularly review admin action logs
- Set up alerts for suspicious activity
- Export logs to SIEM for analysis

### Database Tables

**admin_sessions**:
```sql
CREATE TABLE admin_sessions (
    id INTEGER PRIMARY KEY,
    session_token TEXT UNIQUE NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    last_activity DATETIME DEFAULT CURRENT_TIMESTAMP,
    ip_address TEXT NOT NULL,
    user_agent TEXT
);
```

**blocked_ips**:
```sql
CREATE TABLE blocked_ips (
    id INTEGER PRIMARY KEY,
    ip_address TEXT UNIQUE NOT NULL,
    reason TEXT NOT NULL,
    blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    blocked_by TEXT DEFAULT 'admin'
);
```

---

## 🛡️ Production Security Features

SafeShare includes 7 critical security features required for production deployment.

### 1. Rate Limiting

**Protection**: Prevents DoS attacks and resource exhaustion

**Configuration**:
```bash
export RATE_LIMIT_UPLOAD=10      # Uploads per hour per IP
export RATE_LIMIT_DOWNLOAD=100   # Downloads per hour per IP
```

**How it works**:
- Tracks requests per IP address using sliding window algorithm
- Separate limits for uploads and downloads
- Returns HTTP 429 (Too Many Requests) when limit exceeded
- Automatic cleanup of old records

**Testing**:
```bash
# Test upload rate limit (should fail on 11th request)
for i in {1..12}; do
  curl -X POST -F "file=@test.txt" http://localhost:8080/api/upload
done
```

### 2. Filename Sanitization

**Protection**: Prevents HTTP header injection, path traversal, and log injection attacks

**How it works**:
- Removes control characters, newlines, quotes from filenames
- Prevents directory traversal sequences (`../`, `..\\`)
- Sanitizes Content-Disposition headers
- Limits filename length to 255 characters

**Example**:
```bash
# Attempt header injection (will be sanitized)
curl -F 'file=@test.txt;filename="evil\r\nX-Injected: true\r\n\r\nMALICIOUS"' \
  http://localhost:8080/api/upload

# Filename becomes: evil_X-Injected__true___MALICIOUS
```

### 3. Security Headers

**Protection**: Prevents clickjacking, XSS, MIME sniffing, and other browser-based attacks

**Headers Added**:
```
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
X-XSS-Protection: 1; mode=block
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; ...
Referrer-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

**Verification**:
```bash
curl -I http://localhost:8080/ | grep -E "X-Frame|X-Content|Content-Security"
```

### 4. MIME Type Detection

**Protection**: Prevents malware from masquerading as safe file types

**How it works**:
- Uses server-side content detection (magic bytes)
- Ignores user-provided Content-Type header
- Stores detected MIME type in database
- Logs both user-provided and detected types

**Example**:
```bash
# Upload .exe file claiming to be PNG (will be detected)
curl -F "file=@malware.exe;type=image/png" http://localhost:8080/api/upload

# Server logs:
# "detected_mime": "application/x-msdownload"
# "user_provided_mime": "image/png"
```

**Dependency**: `github.com/gabriel-vasile/mimetype`

### 5. Disk Space Monitoring

**Protection**: Prevents disk exhaustion and service outages

**Limits**:
- Minimum free space: 1 GB
- Maximum disk usage: 80%

**How it works**:
- Pre-upload disk space check
- Rejects uploads if insufficient space
- Health endpoint includes disk metrics
- Real-time monitoring via `/health` endpoint

**Configuration**: Automatic, no configuration needed

**Monitoring**:
```bash
# Check disk space metrics
curl http://localhost:8080/health | jq '{
  total: .disk_total_bytes,
  free: .disk_free_bytes,
  used_percent: .disk_used_percent
}'
```

### 6. Maximum Expiration Validation

**Protection**: Prevents disk space abuse from files that never expire

**Configuration**:
```bash
export MAX_EXPIRATION_HOURS=168  # 7 days (default)
```

**How it works**:
- Validates expiration time on upload
- Rejects requests exceeding maximum
- Returns HTTP 400 with error message

**Example**:
```bash
# Attempt 30-day expiration (will fail if max is 168 hours)
curl -F "file=@test.txt" -F "expires_in_hours=720" \
  http://localhost:8080/api/upload

# Response: HTTP 400
# {"error": "Expiration time exceeds maximum allowed (168 hours)"}
```

### 7. Storage Quota Management

**Protection**: Prevents disk abuse and enables multi-tenant deployments with per-application limits

**Configuration**:
```bash
export QUOTA_LIMIT_GB=20  # Maximum 20GB total storage (0 = unlimited)
```

**How it works**:
- Tracks total storage usage via database query
- Pre-upload validation: rejects if quota would be exceeded
- Automatic quota reclamation when files expire
- Health endpoint exposes quota metrics
- Returns HTTP 507 (Insufficient Storage) when quota exceeded

**Example**:
```bash
# Set 20GB quota
docker run -d -p 8080:8080 \
  -e QUOTA_LIMIT_GB=20 \
  safeshare:latest

# Upload will fail if it would exceed quota
curl -F "file=@large.iso" http://localhost:8080/api/upload

# Response: HTTP 507
# {"error": "Storage quota exceeded. Current usage: 18.50 GB / 20 GB"}
```

**Monitoring**:
```bash
# Check quota usage
curl http://localhost:8080/health | jq '{
  quota_limit_gb: (.quota_limit_bytes / 1073741824),
  quota_used_percent: .quota_used_percent,
  storage_used_gb: (.storage_used_bytes / 1073741824)
}'

# Example output:
# {
#   "quota_limit_gb": 20,
#   "quota_used_percent": 75.5,
#   "storage_used_gb": 15.1
# }
```

**Benefits**:
- ✅ Prevents runaway disk usage
- ✅ Enables predictable resource allocation
- ✅ Supports multi-tenant deployments
- ✅ Automatic cleanup frees quota
- ✅ Real-time monitoring via health endpoint

---

## 🔒 Complete Enterprise Deployment Example

```bash
# Generate encryption key
ENCRYPTION_KEY=$(openssl rand -hex 32)

# Start with all security features enabled
docker run -d \
  -p 8080:8080 \
  --name safeshare \
  -e ENCRYPTION_KEY="$ENCRYPTION_KEY" \
  -e BLOCKED_EXTENSIONS=".exe,.bat,.cmd,.sh,.ps1,.dll,.so,.msi,.scr,.vbs,.jar" \
  -e MAX_FILE_SIZE=104857600 \
  -e DEFAULT_EXPIRATION_HOURS=24 \
  -e MAX_EXPIRATION_HOURS=168 \
  -e RATE_LIMIT_UPLOAD=10 \
  -e RATE_LIMIT_DOWNLOAD=100 \
  -e QUOTA_LIMIT_GB=20 \
  -e TZ=Europe/Berlin \
  -v safeshare-data:/app/data \
  -v safeshare-uploads:/app/uploads \
  --restart unless-stopped \
  safeshare:latest

# View security logs
docker logs -f safeshare | jq 'select(.level=="WARN" or .level=="ERROR")'
```

---

## 🛡️ Security Best Practices

### 1. Always Use TLS
SafeShare does NOT include built-in TLS. Use a reverse proxy:
- ✅ Traefik with Let's Encrypt (recommended)
- ✅ nginx with certbot
- ✅ Caddy (automatic HTTPS)

### 2. Secure the Encryption Key
```bash
# BAD - key in command line (visible in history)
docker run -e ENCRYPTION_KEY=abc123...

# GOOD - key from file
docker run -e ENCRYPTION_KEY=$(cat /secure/path/encryption.key)

# BETTER - use Docker secrets
docker secret create safeshare_key encryption.key
docker service create --secret safeshare_key safeshare:latest
```

### 3. Monitor Logs
Set up alerts for suspicious activity:
```bash
# Alert on multiple failed access attempts from same IP
docker logs safeshare | jq -r 'select(.msg=="file access denied") | .client_ip' | sort | uniq -c | awk '$1 > 10'
```

### 4. Regular Updates
```bash
# Check for updates
docker pull safeshare:latest

# Restart with new image
docker stop safeshare && docker rm safeshare
docker run -d ... safeshare:latest
```

### 5. Backup Strategy
```bash
# Backup database and uploads (encrypted!)
docker run --rm -v safeshare-data:/data -v $(pwd):/backup alpine tar czf /backup/safeshare-backup.tar.gz /data

# Store encryption key separately from backups
```

---

## 🔍 Security Audit Checklist

### Production-Required (P0)
- [x] Rate limiting enabled (DoS protection)
- [x] Filename sanitization active (header injection prevention)
- [x] Security headers configured (XSS/clickjacking prevention)
- [x] MIME type detection enabled (malware prevention)
- [x] Disk space monitoring active (exhaustion prevention)
- [x] Maximum expiration limits enforced (abuse prevention)

### Enterprise Security
- [x] TLS/HTTPS enabled via reverse proxy
- [x] Encryption at rest configured
- [x] File extension blacklist enabled
- [x] Audit logging active
- [x] Regular log monitoring
- [x] Encryption key stored in secrets manager

### Operational Security
- [x] Automatic file expiration configured
- [x] Download limits enforced
- [x] Non-root container user
- [x] Regular security updates

---

## 📞 Security Vulnerability Disclosure Policy

### Responsible Disclosure

We take security seriously at SafeShare. If you discover a security vulnerability, we appreciate your help in disclosing it to us responsibly.

### How to Report

**Do NOT create public GitHub issues for security vulnerabilities.**

1. **Email:** security@yourcompany.com
2. **Subject:** `[SECURITY] Brief description of issue`
3. **Include:**
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Any proof-of-concept code
   - Your suggested fix (if any)

### What to Expect

| Timeline | Action |
|----------|--------|
| Within 48 hours | Acknowledgment of your report |
| Within 7 days | Initial assessment and severity rating |
| Within 30 days | Fix developed and tested |
| Within 45 days | Security patch released |
| After patch release | Public disclosure (coordinated with reporter) |

### Severity Ratings

We use CVSS v3.1 for severity assessment:

| Severity | CVSS Score | Response Time |
|----------|------------|---------------|
| Critical | 9.0 - 10.0 | 24-48 hours |
| High | 7.0 - 8.9 | 7 days |
| Medium | 4.0 - 6.9 | 30 days |
| Low | 0.1 - 3.9 | Next release |

### Scope

**In Scope:**
- Authentication and authorization bypasses
- SQL injection, XSS, CSRF vulnerabilities
- Remote code execution
- Encryption weaknesses
- Data exposure or leakage
- Denial of service vulnerabilities
- Path traversal attacks
- Session management issues

**Out of Scope:**
- Social engineering attacks
- Physical security issues
- Vulnerabilities in third-party dependencies (report to upstream)
- Issues in outdated versions (please test on latest)
- Theoretical vulnerabilities without proof-of-concept

### Safe Harbor

We will not take legal action against researchers who:
- Make a good faith effort to avoid privacy violations and data destruction
- Do not access, modify, or delete data belonging to others
- Stop testing and report immediately upon discovering a vulnerability
- Do not publicly disclose until we've had reasonable time to fix

### Recognition

We believe in recognizing security researchers for their contributions:

- Acknowledgment in security advisories (with permission)
- Mention in CHANGELOG.md security fixes (with permission)
- Potential inclusion in a future security hall of fame

### Security Advisories

Security advisories are published via:
- GitHub Security Advisories
- CHANGELOG.md with `[Security]` tag
- Version release notes

### Past Security Fixes

Notable security improvements:

| Version | Fix | Severity |
|---------|-----|----------|
| v1.13.0 | Anonymous (Ghost) mode did not keep several documented promises: the operator could read files not encrypted in the browser, metadata and a content hash were kept, user agents and filenames were stored or logged, and webhooks, SSO and metrics could still be enabled | Medium |
| v1.12.0 | Offline support kept copies of the dashboard and login pages, so after logout the dashboard page could still open from the stored copy (its data stayed protected) and the login page could skip its redirect | Low |
| v1.11.1 | The upload page kept claim codes in the browser for 7 days and showed them in a pop-up to whoever used the browser next, even after logout | Low |
| v1.11.0 | No tamper-evident record of security events (audit log added, ADR-018) | Medium |
| v1.10.1 | Two concurrent first uploads of the same chunk with different bytes both succeeded; the later silently replaced the earlier | Low |
| v1.10.0 | Chunked-upload inits that sent no data held their full size against the storage quota for 24h | Medium |
| v1.10.0 | Web UI downloads held the whole file in browser memory (~2× file size), failing for large files | Low |
| v1.9.0 | Stalled upload bodies held connections and partly received uploads for up to 6h; slow request headers held for 120s | Medium |
| v1.9.0 | Uploads buffered in RAM (512 MB upload peaked at ~2 GB): memory-exhaustion risk from large or concurrent uploads | Medium |
| v1.9.0 | Upload status endpoint had no rate limit | Low |
| v1.8.1 | MFA bypass: security-key-only accounts accepted a TOTP code for an empty secret (servers without ENCRYPTION_KEY) | High |
| v1.8.1 | MFA codes limited only per IP/challenge; password-change endpoints unlimited; login timing revealed valid usernames | Medium |
| v1.8.0 | IP blocklist entries bypassable via equivalent address spellings (case, leading zeros, IPv4-mapped IPv6) | Medium |
| v1.8.0 | Per-IP rate limits and login lockouts bypassable by rotating IPv6 addresses within one /64 | Medium |
| v1.8.0 | TOTP brute-force guard reset by the always-successful WebAuthn challenge route; SSO initiation limit ineffective | Medium |
| v1.8.0 | Admin tools produced SFSE1 files (no truncation/reorder detection); download-limit replay ceiling ignored the first request | Low |
| v1.7.1 | Login brute-force lockout never took effect for admin/user password logins | High |
| v1.7.1 | Remote crash (`fatal error: concurrent map iteration and map write`) from concurrent TOTP/SSO login requests | High |
| v1.7.1 | Login lockout counter bypassable via parallel request bursts from one IP | Medium |
| v1.7.0 | Client IP spoofing via X-Forwarded-For behind proxies/CDNs | High |
| v1.7.0 | Download memory exhaustion and stalled-reader lockout (decrypt admission, legacy cap) | Medium |
| v2.8.2 | Constant-time token comparison | Medium |
| v2.8.2 | Session invalidation on password change | High |
| v2.8.2 | SQL LIKE wildcard injection fix | Medium |
| v2.8.2 | Integer overflow in chunk calculations | High |
| v2.7.0 | Trusted proxy header validation | High |
| v2.7.0 | Defense-in-depth filename validation | Medium |
| v2.1.0 | Streaming encryption (memory exhaustion fix) | High |

### Security Update Policy

- **Supported versions:** Current major version and previous major version
- **Critical fixes:** Backported to all supported versions
- **EOL versions:** Not patched; please upgrade

| Version | Status | Support Until |
|---------|--------|---------------|
| 2.x | Active | Current |
| 1.x | EOL | Security fixes only until Dec 2025 |

---

## CI/CD Security Scanning

SafeShare implements comprehensive automated security scanning in the CI/CD pipeline.

### Vulnerability Scanning Tools

#### 1. govulncheck (Go Vulnerability Scanner)

Scans Go dependencies for known vulnerabilities from the [Go Vulnerability Database](https://vuln.go.dev/).

**When it runs:**
- On every push to `develop` branch
- On every pull request
- Weekly scheduled scan (Sundays at midnight UTC)

**Integration:**
- Results uploaded to GitHub Security tab (SARIF format)
- Blocks builds if critical vulnerabilities found in direct dependencies
- Text output available in CI logs

#### 2. Trivy (Container Scanner)

Scans Docker images for OS and library vulnerabilities.

**When it runs:**
- After Docker image is built and pushed
- PR builds get local single-platform scan
- Weekly scheduled scan of `latest` image
- Filesystem scan on scheduled runs

**Configuration:**
- Severity levels: CRITICAL, HIGH, MEDIUM
- Scans both OS packages and Go libraries
- Results uploaded to GitHub Security tab

**Integration:**
- Container scan runs after successful image push
- Filesystem scan checks go.mod dependencies
- Non-blocking to allow assessment before action

### Dependency Management

#### Dependabot

Automated dependency update PRs for:

| Ecosystem | Directory | Schedule |
|-----------|-----------|----------|
| Go modules | `/` | Weekly (Monday) |
| Go SDK | `/sdk/go` | Weekly (Monday) |
| Docker | `/` | Weekly (Monday) |
| GitHub Actions | `/` | Weekly (Monday) |

**Features:**
- Grouped updates for AWS SDK (reduces PR noise)
- Grouped updates for golang.org/x packages
- Semantic commit prefixes (`deps`, `deps(docker)`, etc.)
- PR labels for easy filtering

### GitHub Security Tab

All security findings are uploaded to the GitHub Security tab:

1. Navigate to **Security** > **Code scanning alerts**
2. Filter by tool: `govulncheck`, `trivy-container`, `trivy-filesystem`
3. View vulnerability details, severity, and affected code

### Manual Security Scan

Run a security scan manually:

1. Go to **Actions** > **Security Scan**
2. Click **Run workflow**
3. Select scan type: `all`, `govulncheck`, or `trivy`
4. View results in workflow logs and Security tab

### Responding to Vulnerabilities

**Critical/High Severity:**
1. Create hotfix branch from `main`
2. Update affected dependency
3. Test thoroughly
4. Merge via expedited review

**Medium/Low Severity:**
1. Add to next sprint backlog
2. Update in regular release cycle
3. Document in CHANGELOG.md

---

## Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

---

## License

MIT License - See LICENSE file
