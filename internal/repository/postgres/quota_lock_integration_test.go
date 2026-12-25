//go:build integration
// +build integration

package postgres

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fjmerc/safeshare/internal/models"
	"github.com/fjmerc/safeshare/internal/repository"
)

// TestPGQuotaHoldsUnderParallelUploads runs all three writers that take up
// quota at once: simple uploads, chunked upload starts and renewals of lapsed
// reservations. Exactly as many succeed as fit; the rest are refused.
func TestPGQuotaHoldsUnderParallelUploads(t *testing.T) {
	const (
		perPath = 8
		size    = 100 // what one successful call adds to the usage
		held    = 50  // bytes each lapsed upload already counts for
		fits    = 10
		limit   = perPath*held + fits*size
	)
	repos := setupTestRepos(t)
	ctx := context.Background()

	partial := func(id string, total, received int64, activity time.Time) *models.PartialUpload {
		return &models.PartialUpload{
			UploadID: id, Filename: id + ".bin", TotalSize: total, ChunkSize: held, TotalChunks: 3,
			ReceivedBytes: received, ExpiresInHours: 24, CreatedAt: activity, LastActivity: activity,
		}
	}

	var calls []func() error
	for i := range perPath {
		lapsed := fmt.Sprintf("quota-lapsed-%d", i)
		idle := time.Now().Add(-2 * repository.PartialUploadReservationIdle)
		if err := repos.PartialUploads.Create(ctx, partial(lapsed, held+size, held, idle)); err != nil {
			t.Fatal(err)
		}
		f := pgBundleTestFile(fmt.Sprintf("quotaF%04d", i), nil, nil, nil)
		f.FileSize = size
		started := partial(fmt.Sprintf("quota-new-%d", i), size, 0, time.Now())
		calls = append(calls,
			func() error { return repos.Files.CreateWithQuotaCheck(ctx, f, limit) },
			func() error { return repos.PartialUploads.CreateWithQuotaCheck(ctx, started, limit) },
			func() error { return repos.PartialUploads.RenewReservation(ctx, lapsed, limit) },
		)
	}
	rand.Shuffle(len(calls), func(i, j int) { calls[i], calls[j] = calls[j], calls[i] })

	start := make(chan struct{})
	errs := make([]error, len(calls))
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = call()
		}()
	}
	close(start)
	wg.Wait()

	succeeded := 0
	for _, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case !errors.Is(err, repository.ErrQuotaExceeded):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if succeeded != fits {
		t.Errorf("%d calls succeeded, %d fit", succeeded, fits)
	}
	var usage int64
	if err := testPool.QueryRow(ctx, storageUsageQuery).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if usage != limit {
		t.Errorf("usage = %d, want the limit %d", usage, limit)
	}
}

// TestPGQuotaLockTimeoutFailsTheCall: a writer that can't get the quota lock
// in time must fail without writing anything, not skip its check.
func TestPGQuotaLockTimeoutFailsTheCall(t *testing.T) {
	const limit = 1 << 20
	repos := setupTestRepos(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	idle := time.Now().Add(-2 * repository.PartialUploadReservationIdle)
	partial := func(id string, activity time.Time) *models.PartialUpload {
		return &models.PartialUpload{
			UploadID: id, Filename: id + ".bin", TotalSize: 100, ChunkSize: 50, TotalChunks: 2,
			ExpiresInHours: 24, CreatedAt: activity, LastActivity: activity,
		}
	}
	if err := repos.PartialUploads.Create(ctx, partial("lock-lapsed", idle)); err != nil {
		t.Fatal(err)
	}
	calls := map[string]func() error{
		"file": func() error {
			return repos.Files.CreateWithQuotaCheck(ctx, pgBundleTestFile("quotaLT001", nil, nil, nil), limit)
		},
		"chunked start": func() error {
			return repos.PartialUploads.CreateWithQuotaCheck(ctx, partial("lock-new", time.Now()), limit)
		},
		"renewal": func() error {
			return repos.PartialUploads.RenewReservation(ctx, "lock-lapsed", limit)
		},
	}
	// Files stored, uploads started, lapsed uploads renewed.
	written := func() (n [3]int) {
		t.Helper()
		if err := testPool.QueryRow(ctx, `SELECT
			(SELECT COUNT(*) FROM files),
			(SELECT COUNT(*) FROM partial_uploads WHERE upload_id = 'lock-new'),
			(SELECT COUNT(*) FROM partial_uploads WHERE upload_id = 'lock-lapsed' AND last_activity > created_at)`,
		).Scan(&n[0], &n[1], &n[2]); err != nil {
			t.Fatal(err)
		}
		return n
	}

	holder, err := testPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, quotaLockKey); err != nil {
		t.Fatal(err)
	}

	// Side by side, so the lock timeout is waited out only once.
	var wg sync.WaitGroup
	for name, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := call()
			var pgErr *pgconn.PgError
			if errors.Is(err, repository.ErrQuotaExceeded) || !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
				t.Errorf("%s with the lock held: %v, want SQLSTATE 55P03", name, err)
			}
		}()
	}
	wg.Wait()
	if got := written(); got != [3]int{} {
		t.Fatalf("written with the lock held: %v", got)
	}

	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for name, call := range calls {
		if err := call(); err != nil {
			t.Errorf("%s after the lock was released: %v", name, err)
		}
	}
	if got := written(); got != [3]int{1, 1, 1} {
		t.Fatalf("written after the lock was released: %v", got)
	}
}

// TestPGQuotaTxTimeouts: the quota transaction's timeouts end with it and
// don't follow its connection back into the pool.
func TestPGQuotaTxTimeouts(t *testing.T) {
	setupTestRepos(t)
	ctx := context.Background()
	show := func(q interface {
		QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	}) (v [2]string) {
		t.Helper()
		for i, name := range []string{"lock_timeout", "idle_in_transaction_session_timeout"} {
			if err := q.QueryRow(ctx, "SHOW "+name).Scan(&v[i]); err != nil {
				t.Fatal(err)
			}
		}
		return v
	}
	before := show(testPool)
	tx, err := beginQuotaTx(ctx, testPool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if got := show(tx); got != [2]string{"5s", "30s"} {
		t.Errorf("timeouts in the transaction = %v, want 5s and 30s", got)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	conns := testPool.AcquireAllIdle(ctx)
	if len(conns) == 0 {
		t.Error("no connections to check")
	}
	for _, conn := range conns {
		if got := show(conn); got != before {
			t.Errorf("timeouts after the transaction = %v, want %v", got, before)
		}
		conn.Release()
	}
}
