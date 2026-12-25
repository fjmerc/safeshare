//go:build integration
// +build integration

package postgres

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fjmerc/safeshare/internal/models"
	"github.com/fjmerc/safeshare/internal/repository"
)

func pgNewBundle(code string, fileCount int, userID *int64) *models.Bundle {
	max := 3
	return &models.Bundle{
		BundleCode: code, FileCount: fileCount, UploadTokenHash: "h-" + code,
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second), MaxDownloads: &max,
		PasswordHash: "pw", UserID: userID, ClientEncrypted: true, UploaderIP: "10.0.0.1",
	}
}

func pgAddMember(t *testing.T, repos *repository.Repositories, b *models.Bundle, pos int, scan string) *models.File {
	t.Helper()
	f := pgBundleTestFile(b.BundleCode+"-m"+string(rune('0'+pos)), b.UserID, &b.ID, pgIntPtr(pos))
	f.ScanStatus = scan
	if err := repos.Files.Create(context.Background(), f); err != nil {
		t.Fatalf("create member: %v", err)
	}
	return f
}

func TestPGBundleCreatePublishGet(t *testing.T) {
	repos := setupTestRepos(t)
	ctx := context.Background()

	b := pgNewBundle("bundleCP01", 2, nil)
	if err := repos.Bundles.Create(ctx, b); err != nil || b.ID == 0 {
		t.Fatalf("create: %v", err)
	}
	if err := repos.Bundles.Create(ctx, pgNewBundle("bundleCP01", 1, nil)); !errors.Is(err, repository.ErrDuplicateKey) {
		t.Fatalf("duplicate: %v", err)
	}
	got, err := repos.Bundles.GetByID(ctx, b.ID)
	if err != nil || got == nil || got.Status != models.BundleStatusDraft || !got.ExpiresAt.Equal(b.ExpiresAt) ||
		got.MaxDownloads == nil || *got.MaxDownloads != 3 || !got.ClientEncrypted || got.UploaderIP != "10.0.0.1" {
		t.Fatalf("round trip: %+v %v", got, err)
	}

	pgAddMember(t, repos, b, 0, "")
	if err := repos.Bundles.Publish(ctx, b.ID, nil, time.Time{}); !errors.Is(err, repository.ErrInvalidInput) {
		t.Fatalf("publish incomplete: %v", err)
	}
	if got, _ := repos.Bundles.GetPublishedByCode(ctx, "bundleCP01"); got != nil {
		t.Fatal("draft visible")
	}
	pgAddMember(t, repos, b, 1, "pending")
	if err := repos.Bundles.Publish(ctx, b.ID, nil, time.Time{}); !errors.Is(err, repository.ErrInvalidInput) {
		t.Fatalf("publish with pending member: %v", err)
	}
	if _, err := testPool.Exec(ctx, `UPDATE files SET scan_status = 'clean' WHERE bundle_id = $1`, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := repos.Bundles.Publish(ctx, b.ID, []byte{9}, time.Time{}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if err := repos.Bundles.Publish(ctx, b.ID, nil, time.Time{}); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("second publish: %v", err)
	}
	pub, err := repos.Bundles.GetPublishedByCode(ctx, "bundleCP01")
	if err != nil || pub == nil || pub.PublishedAt == nil || string(pub.EncryptedManifest) != "\x09" {
		t.Fatalf("published: %+v %v", pub, err)
	}
	if m, err := repos.Bundles.GetMember(ctx, b.ID, 1); err != nil || m == nil || *m.BundlePosition != 1 {
		t.Fatalf("GetMember: %+v %v", m, err)
	}
	list, err := repos.Bundles.ListMembers(ctx, b.ID)
	if err != nil || len(list) != 2 || *list[0].BundlePosition != 0 {
		t.Fatalf("ListMembers: %v %v", list, err)
	}
}

func TestPGBundleOwnerOpsAndDelete(t *testing.T) {
	repos := setupTestRepos(t)
	ctx := context.Background()
	u, err := repos.Users.Create(ctx, "bundleowner", "o@example.com", "hash", "user", false)
	if err != nil {
		t.Fatal(err)
	}
	uid := u.ID

	b := pgNewBundle("bundleOO01", 1, &uid)
	repos.Bundles.Create(ctx, b)
	m := pgAddMember(t, repos, b, 0, "")
	if err := repos.Bundles.Publish(ctx, b.ID, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	list, total, err := repos.Bundles.ListByUser(ctx, uid, 10, 0)
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("ListByUser: %d %d %v", len(list), total, err)
	}

	newExp := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	if err := repos.Bundles.UpdateExpiration(ctx, b.ID, uid+100, newExp); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("wrong owner: %v", err)
	}
	if err := repos.Bundles.UpdateExpiration(ctx, b.ID, uid, newExp); err != nil {
		t.Fatal(err)
	}
	if gm, _ := repos.Files.GetByID(ctx, m.ID); !gm.ExpiresAt.Equal(newExp) {
		t.Fatalf("member expiry %v, want %v", gm.ExpiresAt, newExp)
	}

	repos.Bundles.Create(ctx, pgNewBundle("bundleOO02", 1, nil))
	if err := repos.Bundles.RegenerateCode(ctx, b.ID, uid, "bundleOO02"); !errors.Is(err, repository.ErrDuplicateKey) {
		t.Fatalf("collision: %v", err)
	}
	if err := repos.Bundles.RegenerateCode(ctx, b.ID, uid, "bundleOO03"); err != nil {
		t.Fatal(err)
	}

	taken, err := repos.Bundles.MemberPositionTaken(ctx, b.ID, 0)
	if err != nil || !taken {
		t.Fatalf("MemberPositionTaken(0) = %v %v", taken, err)
	}

	deleted, err := repos.Bundles.DeleteWithMembers(ctx, b.ID)
	if err != nil || len(deleted) != 1 || deleted[0].StoredFilename == "" {
		t.Fatalf("DeleteWithMembers: %+v %v", deleted, err)
	}
	if got, _ := repos.Bundles.GetByID(ctx, b.ID); got != nil {
		t.Fatal("bundle not deleted")
	}
}

func TestPGBundleCleanupLists(t *testing.T) {
	repos := setupTestRepos(t)
	ctx := context.Background()

	old := pgNewBundle("bundleCL01", 1, nil)
	old.CreatedAt = time.Now().Add(-48 * time.Hour)
	repos.Bundles.Create(ctx, old)
	repos.Bundles.Create(ctx, pgNewBundle("bundleCL02", 1, nil))
	ids, err := repos.Bundles.ListAbandonedDrafts(ctx, time.Now().Add(-24*time.Hour))
	if err != nil || len(ids) != 1 || ids[0] != old.ID {
		t.Fatalf("ListAbandonedDrafts = %v %v", ids, err)
	}

	empty := pgNewBundle("bundleCL03", 1, nil)
	repos.Bundles.Create(ctx, empty)
	m := pgAddMember(t, repos, empty, 0, "")
	repos.Bundles.Publish(ctx, empty.ID, nil, time.Time{})
	if err := repos.Files.Delete(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	ids, err = repos.Bundles.ListEmptyPublished(ctx)
	if err != nil || len(ids) != 1 || ids[0] != empty.ID {
		t.Fatalf("ListEmptyPublished = %v %v", ids, err)
	}
}

// TestPGBundleParallelMembersAndDelete adds members of one bundle 4 at a
// time, then races 4 adds against the bundle's deletion. Both insert paths
// the upload handler uses are covered: with a quota and without one.
func TestPGBundleParallelMembersAndDelete(t *testing.T) {
	const parallel = 4
	for name, create := range map[string]func(*repository.Repositories, *models.File) error{
		"create": func(r *repository.Repositories, f *models.File) error {
			return r.Files.Create(context.Background(), f)
		},
		"quota": func(r *repository.Repositories, f *models.File) error {
			return r.Files.CreateWithQuotaCheck(context.Background(), f, 100<<30)
		},
	} {
		member := func(b *models.Bundle, pos int) *models.File {
			return pgBundleTestFile(fmt.Sprintf("%s-%02d", b.BundleCode, pos), nil, &b.ID, pgIntPtr(pos))
		}

		t.Run(name+"/parallel", func(t *testing.T) {
			const files = 20
			repos := setupTestRepos(t)
			ctx := context.Background()
			b := pgNewBundle("bundlePL01", files, nil)
			if err := repos.Bundles.Create(ctx, b); err != nil {
				t.Fatal(err)
			}
			queue := make(chan int, files)
			for _, pos := range rand.Perm(files) {
				queue <- pos
			}
			close(queue)
			var wg sync.WaitGroup
			for range parallel {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for pos := range queue {
						if err := create(repos, member(b, pos)); err != nil {
							t.Errorf("member %d: %v", pos, err)
						}
					}
				}()
			}
			wg.Wait()
			if t.Failed() {
				t.FailNow()
			}
			if err := repos.Bundles.Publish(ctx, b.ID, nil, time.Time{}); err != nil {
				t.Fatalf("publish: %v", err)
			}
			list, err := repos.Bundles.ListMembers(ctx, b.ID)
			if err != nil || len(list) != files {
				t.Fatalf("ListMembers: %d %v", len(list), err)
			}
			for pos, f := range list {
				if *f.BundlePosition != pos || f.ClaimCode != member(b, pos).ClaimCode {
					t.Errorf("file %d: position %d, code %s", pos, *f.BundlePosition, f.ClaimCode)
				}
			}
		})

		t.Run(name+"/delete", func(t *testing.T) {
			const rounds = 25
			repos := setupTestRepos(t)
			ctx := context.Background()
			added, refused := 0, 0
			for round := range rounds {
				b := pgNewBundle(fmt.Sprintf("bundleDL%02d", round), parallel, nil)
				if err := repos.Bundles.Create(ctx, b); err != nil {
					t.Fatal(err)
				}
				delay := time.Duration(0)
				if round%5 != 0 {
					delay = rand.N(10 * time.Millisecond)
				}

				start := make(chan struct{})
				errs := make([]error, parallel)
				var deleted []*models.File
				var deleteErr error
				var wg sync.WaitGroup
				for pos := range parallel {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						errs[pos] = create(repos, member(b, pos))
					}()
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					time.Sleep(delay)
					deleted, deleteErr = repos.Bundles.DeleteWithMembers(ctx, b.ID)
				}()
				close(start)
				wg.Wait()

				succeeded := 0
				var addedNames, deletedNames []string
				for pos, err := range errs {
					var pgErr *pgconn.PgError
					switch {
					case err == nil:
						succeeded++
						addedNames = append(addedNames, member(b, pos).StoredFilename)
					case errors.As(err, &pgErr) && pgErr.Code == ForeignKeyViolation:
						refused++ // the bundle was already gone
					default:
						t.Errorf("round %d member %d: %v", round, pos, err)
					}
				}
				added += succeeded
				if deleteErr != nil {
					t.Fatalf("round %d delete (%d members added): %v", round, succeeded, deleteErr)
				}
				// The caller removes the stored files of exactly these rows.
				for _, f := range deleted {
					deletedNames = append(deletedNames, f.StoredFilename)
				}
				slices.Sort(addedNames)
				slices.Sort(deletedNames)
				if !slices.Equal(deletedNames, addedNames) {
					t.Errorf("round %d: delete returned %v, added %v", round, deletedNames, addedNames)
				}
				var rows int
				if err := testPool.QueryRow(ctx, `SELECT COUNT(*) FROM files WHERE bundle_id = $1`, b.ID).Scan(&rows); err != nil {
					t.Fatal(err)
				}
				if rows != 0 {
					t.Errorf("round %d: %d files rows remain", round, rows)
				}
			}
			t.Logf("over %d rounds: %d adds succeeded, %d refused", rounds, added, refused)
		})
	}
}

// TestPGBundleDeleteWaitsForInFlightMember: a delete that has to wait for a
// member insert in another transaction must also delete that member.
func TestPGBundleDeleteWaitsForInFlightMember(t *testing.T) {
	repos := setupTestRepos(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b := pgNewBundle("bundleIF01", 1, nil)
	if err := repos.Bundles.Create(ctx, b); err != nil {
		t.Fatal(err)
	}

	tx, err := testPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	m := pgBundleTestFile("memberIF01", nil, &b.ID, pgIntPtr(0))
	if err := insertFile(ctx, tx, m); err != nil {
		t.Fatal(err)
	}

	var deleted []*models.File
	var deleteErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		deleted, deleteErr = repos.Bundles.DeleteWithMembers(ctx, b.ID)
	}()

	// Commit only once the delete is really waiting on the insert's lock.
	for blocked := false; !blocked; {
		select {
		case <-done:
			t.Fatalf("delete did not wait for the insert: %+v %v", deleted, deleteErr)
		case <-time.After(10 * time.Millisecond):
		}
		if err := testPool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
			WHERE $1::int = ANY(pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	<-done

	if deleteErr != nil || len(deleted) != 1 || deleted[0].StoredFilename != m.StoredFilename {
		t.Fatalf("delete: %+v %v", deleted, deleteErr)
	}
	if got, err := repos.Bundles.GetByID(ctx, b.ID); err != nil || got != nil {
		t.Fatalf("bundle still there: %+v %v", got, err)
	}
}

func TestPGBundleIDForMemberClaimCode(t *testing.T) {
	repos := setupTestRepos(t)
	ctx := context.Background()
	b := pgNewBundle("bundleMC01", 1, nil)
	repos.Bundles.Create(ctx, b)
	m := pgAddMember(t, repos, b, 0, "")
	repos.Files.Create(ctx, pgBundleTestFile("plainMC001", nil, nil, nil))

	if id, ok, err := repos.Bundles.BundleIDForMemberClaimCode(ctx, m.ClaimCode); err != nil || !ok || id != b.ID {
		t.Fatalf("member: %d %v %v", id, ok, err)
	}
	for _, code := range []string{"plainMC001", "nosuchcode"} {
		if _, ok, err := repos.Bundles.BundleIDForMemberClaimCode(ctx, code); err != nil || ok {
			t.Fatalf("%s: %v %v", code, ok, err)
		}
	}
}
