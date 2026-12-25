package integration

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fjmerc/safeshare/internal/config"
	"github.com/fjmerc/safeshare/internal/database"
	"github.com/fjmerc/safeshare/internal/handlers"
	"github.com/fjmerc/safeshare/internal/models"
	"github.com/fjmerc/safeshare/internal/repository"
	"github.com/fjmerc/safeshare/internal/repository/sqlite"
	"github.com/fjmerc/safeshare/internal/testutil"
)

// parallelUploads is how many members of one bundle a client sends at once.
const parallelUploads = 4

const bundleTokenHeader = "X-Bundle-Upload-Token"

// parallelEnv uses a file database opened the way the server opens it.
// testutil.SetupTestDB allows a single connection, which would serialize
// every request and hide locking problems.
func parallelEnv(t *testing.T) (*sql.DB, *repository.Repositories, *config.Config) {
	t.Helper()
	cfg := testutil.SetupTestConfig(t)
	cfg.DBPath = filepath.Join(t.TempDir(), "safeshare.db") // outside UploadDir
	db, err := database.Initialize(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repos, err := sqlite.NewRepositories(cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	return db, repos, cfg
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func createParallelBundle(t *testing.T, repos *repository.Repositories, cfg *config.Config, files int) models.BundleCreateResponse {
	t.Helper()
	body := fmt.Sprintf(`{"file_count":%d,"expires_in_hours":24}`, files)
	req := httptest.NewRequest(http.MethodPost, "/api/bundles", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := serve(handlers.BundleCreateHandler(repos, cfg), req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create bundle: %d %s", rr.Code, rr.Body.String())
	}
	var resp models.BundleCreateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// memberRequest must be called on the test goroutine (it may call t.Fatal).
func memberRequest(t *testing.T, b models.BundleCreateResponse, pos int, name string, content []byte) *http.Request {
	t.Helper()
	body, contentType := testutil.CreateMultipartForm(t, content, name, map[string]string{
		"bundle_id": fmt.Sprint(b.BundleID), "bundle_position": fmt.Sprint(pos),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/upload", body)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set(bundleTokenHeader, b.UploadToken)
	return req
}

func publishParallelBundle(repos *repository.Repositories, cfg *config.Config, b models.BundleCreateResponse) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/bundles/%d/publish", b.BundleID), bytes.NewReader([]byte("{}")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(bundleTokenHeader, b.UploadToken)
	return serve(handlers.BundleManageHandler(repos, cfg), req)
}

// filesUnder lists every file below dir, including stored files, temp files
// and spooled request bodies (which live in a subdirectory that stays).
func filesUnder(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// captureErrorLogs sends ERROR records to the returned buffer for the rest of
// the test. Read it only while no handler is running.
func captureErrorLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	logs := &bytes.Buffer{}
	previous, writer, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelError})))
	// SetDefault alone would leave the log package writing into our handler.
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	return logs
}

func TestBundleParallelUpload_SQLite(t *testing.T) {
	const files = 20
	_, repos, cfg := parallelEnv(t)
	cfg.MaxFilesPerBundle = files
	b := createParallelBundle(t, repos, cfg, files)

	name := func(pos int) string { return fmt.Sprintf("file-%02d.txt", pos) }
	content := func(pos int) []byte { return bytes.Repeat([]byte("x"), pos+1) }
	requests := make([]*http.Request, files)
	for pos := range requests {
		requests[pos] = memberRequest(t, b, pos, name(pos), content(pos))
	}

	upload := handlers.UploadHandler(repos, cfg)
	responses := make([]*httptest.ResponseRecorder, files)
	queue := make(chan int, files)
	for _, pos := range rand.Perm(files) {
		queue <- pos
	}
	close(queue)
	var wg sync.WaitGroup
	for range parallelUploads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pos := range queue {
				responses[pos] = serve(upload, requests[pos])
			}
		}()
	}
	wg.Wait()

	for pos, rr := range responses {
		if rr.Code != http.StatusCreated {
			t.Errorf("upload %d: %d %s", pos, rr.Code, rr.Body.String())
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	rr := publishParallelBundle(repos, cfg, b)
	if rr.Code != http.StatusOK {
		t.Fatalf("publish: %d %s", rr.Code, rr.Body.String())
	}
	var published models.BundleResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &published); err != nil {
		t.Fatal(err)
	}
	if len(published.Files) != files {
		t.Fatalf("published %d files, want %d", len(published.Files), files)
	}
	for pos, f := range published.Files {
		if f.Position != pos || f.Name != name(pos) || f.Size != int64(len(content(pos))) {
			t.Errorf("file %d = %+v", pos, f)
		}
	}
}

func TestBundleUploadRacesDelete_SQLite(t *testing.T) {
	const rounds = 25
	db, repos, cfg := parallelEnv(t)
	upload := handlers.UploadHandler(repos, cfg)
	manage := handlers.BundleManageHandler(repos, cfg)
	tally := map[int]int{} // upload status -> count over all rounds
	logs := captureErrorLogs(t)

	for round := range rounds {
		b := createParallelBundle(t, repos, cfg, parallelUploads)
		requests := make([]*http.Request, parallelUploads)
		for pos := range requests {
			requests[pos] = memberRequest(t, b, pos, fmt.Sprintf("f%d.txt", pos), []byte("member"))
		}
		del := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/bundles/%d", b.BundleID), nil)
		del.Header.Set(bundleTokenHeader, b.UploadToken)
		// Spread the delete from "before every upload" to "after most of them".
		delay := time.Duration(0)
		if round%5 != 0 {
			delay = rand.N(20 * time.Millisecond)
		}

		logs.Reset()
		start := make(chan struct{})
		responses := make([]*httptest.ResponseRecorder, parallelUploads)
		var deleted *httptest.ResponseRecorder
		var wg sync.WaitGroup
		for pos := range requests {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				responses[pos] = serve(upload, requests[pos])
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(delay)
			deleted = serve(manage, del)
		}()
		close(start)
		wg.Wait()

		failed := 0
		for pos, rr := range responses {
			tally[rr.Code]++
			if rr.Code == http.StatusInternalServerError {
				failed++
			}
			// 404: the draft was already gone. 500: it went between the
			// authorization check and the insert, which then fails.
			if rr.Code != http.StatusCreated && rr.Code != http.StatusNotFound && rr.Code != http.StatusInternalServerError {
				t.Errorf("round %d upload %d: %d %s", round, pos, rr.Code, rr.Body.String())
			}
		}
		// Every 500, and every logged error, must be the insert hitting the
		// deleted bundle: a locked or busy database is a failure.
		var logged []string
		if s := strings.TrimSpace(logs.String()); s != "" {
			logged = strings.Split(s, "\n")
		}
		for _, line := range logged {
			if !strings.Contains(line, "FOREIGN KEY constraint failed") {
				t.Errorf("round %d: unexpected error: %s", round, line)
			}
		}
		if len(logged) != failed {
			t.Errorf("round %d: %d uploads got 500, %d errors logged", round, failed, len(logged))
		}
		if deleted.Code != http.StatusNoContent {
			t.Fatalf("round %d delete: %d %s", round, deleted.Code, deleted.Body.String())
		}
		var rows int
		if err := db.QueryRow(`SELECT COUNT(*) FROM files WHERE bundle_id = ?`, b.BundleID).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 0 {
			t.Fatalf("round %d: %d files rows remain", round, rows)
		}
		if left := filesUnder(t, cfg.UploadDir); len(left) != 0 {
			t.Fatalf("round %d: files remain on disk: %v", round, left)
		}
	}
	t.Logf("upload statuses over %d rounds: %v", rounds, tally)
}

func TestBundleEmptyMember(t *testing.T) {
	for name, key := range map[string]string{
		"plain":     "",
		"encrypted": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	} {
		t.Run(name, func(t *testing.T) {
			_, repos, cfg := parallelEnv(t)
			cfg.EncryptionKey = key
			b := createParallelBundle(t, repos, cfg, 1)

			rr := serve(handlers.UploadHandler(repos, cfg), memberRequest(t, b, 0, "empty.txt", []byte{}))
			if rr.Code != http.StatusCreated {
				t.Fatalf("upload: %d %s", rr.Code, rr.Body.String())
			}
			m, err := repos.Bundles.GetMember(t.Context(), b.BundleID, 0)
			if err != nil || m == nil || m.FileSize != 0 {
				t.Fatalf("stored member: %+v %v", m, err)
			}
			if encrypted := m.EncFileID != nil; encrypted != (key != "") {
				t.Fatalf("encrypted at rest = %v, want %v", encrypted, key != "")
			}
			if rr := publishParallelBundle(repos, cfg, b); rr.Code != http.StatusOK {
				t.Fatalf("publish: %d %s", rr.Code, rr.Body.String())
			}

			req := httptest.NewRequest(http.MethodGet, "/api/bundle/"+b.BundleCode+"/files/0", nil)
			rr = serve(handlers.BundleFileHandler(repos, cfg), req)
			if rr.Code != http.StatusOK || rr.Body.Len() != 0 || rr.Header().Get("Content-Length") != "0" {
				t.Fatalf("download: %d, %d bytes, Content-Length %q: %s",
					rr.Code, rr.Body.Len(), rr.Header().Get("Content-Length"), rr.Body.String())
			}
		})
	}
}
