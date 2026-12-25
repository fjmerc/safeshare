// Package postgres provides PostgreSQL implementations of repository interfaces.
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fjmerc/safeshare/internal/models"
	"github.com/fjmerc/safeshare/internal/repository"
)

// reservationLapsed is true for an uploading partial upload that hasn't stored
// a chunk within PartialUploadReservationIdle, i.e. whose quota reservation has
// lapsed (T30). It's NULL - and so treated as held - when last_activity is
// missing, so bad data fails closed. storageUsageQuery and RenewReservation
// must agree on it, so both use this one expression.
var reservationLapsed = fmt.Sprintf(
	"(COALESCE(status, 'uploading') = 'uploading' AND last_activity <= NOW() - INTERVAL '%d seconds')",
	int64(repository.PartialUploadReservationIdle/time.Second))

// storageUsageQuery returns the storage counted against the quota: unexpired
// files plus what incomplete partial uploads hold. A partial upload holds its
// full total_size unless its reservation has lapsed (reservationLapsed), in
// which case it counts only the bytes it has received (T30). Every quota
// check must use this one query so chunked and simple uploads agree.
//
// Defense in depth (bug-hunter finding, ADR-015): infected-audit rows are
// already inserted with file_size=0, but exclude them explicitly too, so a
// future insert bug can't silently reintroduce quota inflation.
var storageUsageQuery = `
	SELECT
		COALESCE(SUM(file_size), 0) +
		COALESCE((
			SELECT SUM(CASE WHEN ` + reservationLapsed + `
				THEN COALESCE(received_bytes, 0)
				ELSE total_size
			END)
			FROM partial_uploads WHERE completed = false
		), 0)
	FROM files
	WHERE expires_at > NOW()
	AND (scan_status IS NULL OR scan_status != 'infected')
`

// quotaLockKey is the pg_advisory_xact_lock key that makes quota checks take
// turns across every connection and instance ("quota" in ASCII).
const quotaLockKey int64 = 0x71756f7461

// beginQuotaTx starts a transaction holding the quota lock, for the writers
// that check storageUsageQuery before taking up space. It is READ COMMITTED on
// purpose: under Serializable the lock statement would fix the snapshot before
// it waits, and the usage read after it would be stale. The lock must stay the
// transaction's first locking statement, so that nobody waits for it while
// holding a row lock.
func beginQuotaTx(ctx context.Context, pool *Pool) (pgx.Tx, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	// Don't queue indefinitely behind a stalled lock holder: a check that
	// can't get in within a few seconds fails the upload.
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("failed to set quota lock timeout: %w", err)
	}
	// Nor hold the others up: a holder that goes quiet loses its connection,
	// and with it the lock.
	if _, err := tx.Exec(ctx, `SET LOCAL idle_in_transaction_session_timeout = '30s'`); err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("failed to set quota idle timeout: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, quotaLockKey); err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("failed to lock storage quota: %w", err)
	}
	return tx, nil
}

// PostgreSQL error codes
const (
	// UniqueViolation is the PostgreSQL error code for unique constraint violations.
	UniqueViolation = "23505"
	// ForeignKeyViolation is the PostgreSQL error code for foreign key violations.
	ForeignKeyViolation = "23503"
	// SerializationFailure is the PostgreSQL error code for serialization failures.
	SerializationFailure = "40001"
	// DeadlockDetected is the PostgreSQL error code for deadlock detection.
	DeadlockDetected = "40P01"
)

// Pool wraps pgxpool.Pool to provide a consistent interface.
type Pool struct {
	*pgxpool.Pool
}

// NewPool creates a new PostgreSQL connection pool.
func NewPool(ctx context.Context, connString string, maxConns int32) (*Pool, error) {
	config, err := pgxpool.ParseConfig(connString)
	if err != nil {
		return nil, fmt.Errorf("failed to parse connection string: %w", err)
	}

	// Configure pool settings
	if maxConns > 0 {
		config.MaxConns = maxConns
	} else {
		config.MaxConns = 25 // Default max connections
	}

	config.MinConns = 5
	config.MaxConnLifetime = time.Hour
	config.MaxConnIdleTime = 30 * time.Minute
	config.HealthCheckPeriod = 1 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create connection pool: %w", err)
	}

	// Verify connection
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	return &Pool{Pool: pool}, nil
}

// validateStoredFilename validates that a stored filename is safe to use in file paths.
// This is a defense-in-depth measure to prevent path traversal attacks.
func validateStoredFilename(filename string) error {
	if filename == "" {
		return fmt.Errorf("filename cannot be empty")
	}
	if strings.Contains(filename, "/") || strings.Contains(filename, "\\") {
		return fmt.Errorf("filename contains path separator")
	}
	if strings.Contains(filename, "..") {
		return fmt.Errorf("filename contains path traversal sequence")
	}
	if strings.HasPrefix(filename, ".") {
		return fmt.Errorf("filename starts with dot (hidden file)")
	}
	for _, char := range filename {
		isValid := (char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') ||
			char == '-' ||
			char == '_' ||
			char == '.'
		if !isValid {
			return fmt.Errorf("filename contains invalid character: %c", char)
		}
	}
	return nil
}

// escapeLikePattern escapes SQL LIKE wildcard characters (% and _) to prevent LIKE injection.
func escapeLikePattern(s string) string {
	// Remove null bytes (defense in depth)
	s = strings.ReplaceAll(s, "\x00", "")
	// Replace \ with \\ first to avoid double-escaping
	s = strings.ReplaceAll(s, "\\", "\\\\")
	// Escape % and _ wildcards
	s = strings.ReplaceAll(s, "%", "\\%")
	s = strings.ReplaceAll(s, "_", "\\_")
	return s
}

// isRetryableError checks if an error is a transient PostgreSQL error worth retrying.
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case SerializationFailure, DeadlockDetected:
			return true
		}
	}

	return false
}

// isUniqueViolation checks if an error is a unique constraint violation.
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == UniqueViolation
	}
	return false
}

// isFilesPartialUploadIDViolation reports whether err is specifically a
// UNIQUE violation of idx_files_partial_upload_id — the ADR-016
// belt-and-suspenders index that makes a double-publish for one upload_id
// structurally impossible. insertFile itself always returns the raw wrapped
// error (so both classifications below stay possible via errors.As); its
// callers pick which check to apply:
//   - FileRepository.Create/CreateWithQuotaCheck use the broader
//     isUniqueViolation (any violation on files, in practice claim_code, is
//     a real duplicate-key situation for that caller).
//   - PartialUploadRepository.PublishAssembly/FailAssembly use this
//     narrower check instead: their OTHER possible violation (files.claim_code,
//     a rare claim-code-generation race) is a different kind of collision —
//     not "this upload was already published/failed by someone else" — and
//     must not be misreported as repository.ErrDuplicateKey (code-reviewer /
//     DB-review finding).
func isFilesPartialUploadIDViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == UniqueViolation && pgErr.ConstraintName == "idx_files_partial_upload_id"
	}
	return false
}

// withRetry executes a function with exponential backoff retry logic for transient errors.
func withRetry[T any](ctx context.Context, maxRetries int, fn func() (T, error)) (T, error) {
	var zero T
	var lastErr error
	baseDelay := 50 * time.Millisecond

	for attempt := 0; attempt <= maxRetries; attempt++ {
		result, err := fn()
		if err == nil {
			return result, nil
		}

		lastErr = err

		if !isRetryableError(err) {
			return zero, err
		}

		if attempt < maxRetries {
			delay := baseDelay * time.Duration(1<<uint(attempt))
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-time.After(delay):
			}
		}
	}

	return zero, fmt.Errorf("failed after %d retries: %w", maxRetries, lastErr)
}

// withRetryNoReturn executes a function with exponential backoff retry logic for transient errors.
// This variant is for functions that don't return a value.
func withRetryNoReturn(ctx context.Context, maxRetries int, fn func() error) error {
	var lastErr error
	baseDelay := 50 * time.Millisecond

	for attempt := 0; attempt <= maxRetries; attempt++ {
		err := fn()
		if err == nil {
			return nil
		}

		lastErr = err

		if !isRetryableError(err) {
			return err
		}

		if attempt < maxRetries {
			delay := baseDelay * time.Duration(1<<uint(attempt))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
	}

	return fmt.Errorf("failed after %d retries: %w", maxRetries, lastErr)
}

// TxOptions returns the default transaction options for PostgreSQL.
func TxOptions() pgx.TxOptions {
	return pgx.TxOptions{
		IsoLevel:   pgx.Serializable,
		AccessMode: pgx.ReadWrite,
	}
}

// scanNullableString scans a nullable string and returns the value if valid.
func scanNullableString(ns sql.NullString) string {
	if ns.Valid {
		return ns.String
	}
	return ""
}

// scanNullableInt64 scans a nullable int64 and returns a pointer if valid.
func scanNullableInt64(ni sql.NullInt64) *int64 {
	if ni.Valid {
		return &ni.Int64
	}
	return nil
}

// scanNullableInt scans a nullable int64 and returns an int pointer if valid.
func scanNullableInt(ni sql.NullInt64) *int {
	if ni.Valid {
		val := int(ni.Int64)
		return &val
	}
	return nil
}

// scanNullableTime scans a nullable time.Time and returns the value if valid.
func scanNullableTime(nt sql.NullTime) *time.Time {
	if nt.Valid {
		return &nt.Time
	}
	return nil
}

// boolToInt converts a boolean to an integer (0 or 1) for compatibility.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// nullableBytea converts a Go byte slice to a value suitable for a nullable
// BYTEA column: nil/empty slice becomes SQL NULL via pgx's interface{} path,
// everything else is passed through. The corresponding SELECT scans into a
// *[]byte so NULL maps back to a nil slice.
func nullableBytea(b []byte) interface{} {
	if len(b) == 0 {
		return nil
	}
	return b
}

// pgExecer is satisfied by both *Pool and pgx.Tx, letting insertFile be
// shared by FileRepository.Create/CreateWithQuotaCheck and
// PartialUploadRepository.PublishAssembly/FailAssembly's audit-row insert
// (ADR-016) — all of which run the identical files INSERT, either against
// the bare pool or an already-open transaction.
type pgExecer interface {
	Exec(ctx context.Context, sql string, args ...interface{}) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...interface{}) pgx.Row
}

// insertFile runs the shared files INSERT against execer (a *Pool or an
// open pgx.Tx) and sets file.ID/file.CreatedAt from the RETURNING clause.
func insertFile(ctx context.Context, execer pgExecer, file *models.File) error {
	query := `
		INSERT INTO files (
			claim_code, original_filename, stored_filename, file_size,
			mime_type, expires_at, max_downloads, uploader_ip, password_hash, user_id, sha256_hash,
			client_encrypted, enc_file_id, scan_status, scan_result, scanned_at, partial_upload_id,
			bundle_id, bundle_position, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, COALESCE($20::timestamptz, CURRENT_TIMESTAMP))
		RETURNING id, created_at
	`

	var passwordHash *string
	if file.PasswordHash != "" {
		passwordHash = &file.PasswordHash
	}

	var sha256Hash *string
	if file.SHA256Hash != "" {
		sha256Hash = &file.SHA256Hash
	}

	var scanStatus, scanResult *string
	if file.ScanStatus != "" {
		scanStatus = &file.ScanStatus
	}
	if file.ScanResult != "" {
		scanResult = &file.ScanResult
	}

	// A zero CreatedAt means "let the database stamp the row" (historical
	// behaviour); a caller-supplied value (anonymous mode: hour-rounded) wins.
	var createdAtArg *time.Time
	if !file.CreatedAt.IsZero() {
		createdAtArg = &file.CreatedAt
	}

	err := execer.QueryRow(
		ctx,
		query,
		file.ClaimCode,
		file.OriginalFilename,
		file.StoredFilename,
		file.FileSize,
		file.MimeType,
		file.ExpiresAt,
		file.MaxDownloads,
		file.UploaderIP,
		passwordHash,
		file.UserID,
		sha256Hash,
		file.ClientEncrypted,
		nullableBytea(file.EncFileID),
		scanStatus,
		scanResult,
		file.ScannedAt,
		file.PartialUploadID,
		file.BundleID,
		file.BundlePosition,
		createdAtArg,
	).Scan(&file.ID, &file.CreatedAt)

	if err != nil {
		return fmt.Errorf("failed to insert file: %w", err)
	}

	return nil
}

// parseBlockedExtensions converts a comma-separated string to a slice of extensions.
func parseBlockedExtensions(s string) []string {
	if s == "" {
		return []string{}
	}

	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// applyBundleColumns copies nullable files.bundle_id / bundle_position scan
// results onto file (nil for a standalone file).
func applyBundleColumns(file *models.File, bundleID, bundlePosition sql.NullInt64) {
	if bundleID.Valid {
		id := bundleID.Int64
		file.BundleID = &id
	}
	if bundlePosition.Valid {
		pos := int(bundlePosition.Int64)
		file.BundlePosition = &pos
	}
}
