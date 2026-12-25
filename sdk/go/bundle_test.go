package safeshare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// bundleFake is a minimal bundle API: create, member upload (direct), publish,
// delete, info and file download.
type bundleFake struct {
	mu          sync.Mutex
	createBody  map[string]any
	members     map[int][]byte
	names       map[int]string
	memberForms []map[string]string
	manifest    []byte
	published   bool
	deleted     bool
	failAt      int  // member position whose upload answers 429 (-1: none)
	swap        bool // serve members 0 and 1 swapped
	drop        bool // list one member fewer in info
	encrypted   bool
	fileGets    int
	missingAt   int // member position that answers 404 on download (-1: none)

	password string        // if set, info asks for it and a download without it answers 401
	sizes    map[int]int64 // sizes info reports instead of the real ones
	busyAt   map[int]int   // how many times a position's download answers 429 first
	stall    func(pos int) // if set, called with half of a download sent
	slots    int           // if set, how many downloads are served at once; more get a 429
	serving  int           // downloads being served
	refused  map[int]int   // 429s for want of a slot, per position

	delay    func(pos int) // if set, called before a file request is answered
	inFlight int           // file requests being held by delay
	peak     int           // the most there were at once

	sessions   map[string]*fakeSession // chunked uploads, by upload ID
	completes  int                     // complete requests
	busy       int                     // how many of them answer 503 first
	busyHeader string                  // the Retry-After on those, if any
	events     []string                // "cancel <upload ID>" and "delete draft", as they came
}

// fakeSession is a chunked upload of a bundle member.
type fakeSession struct {
	pos    int
	name   string
	total  int64
	chunks map[int][]byte
}

// fakeChunkSize is the chunk size bundleFake hands out.
const fakeChunkSize = 1000

// hold counts a file request as in flight while delay runs.
func (f *bundleFake) hold(pos int) {
	if f.delay == nil {
		return
	}
	f.mu.Lock()
	f.inFlight++
	f.peak = max(f.peak, f.inFlight)
	f.mu.Unlock()
	f.delay(pos)
	f.mu.Lock()
	f.inFlight--
	f.mu.Unlock()
}

// waitPeak waits until n file requests have been in flight at once, or limit.
func (f *bundleFake) waitPeak(n int, limit time.Duration) {
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		f.mu.Lock()
		peak := f.peak
		f.mu.Unlock()
		if peak >= n {
			return
		}
	}
}

// heldIs reports whether n file requests are in flight.
func (f *bundleFake) heldIs(n int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inFlight == n
}

const fakeBundleCode = "BundleCode01"

func newBundleFake(t *testing.T, cfg map[string]any) (*bundleFake, *httptest.Server) {
	f := &bundleFake{members: map[int][]byte{}, names: map[int]string{}, sessions: map[string]*fakeSession{}, refused: map[int]int{}, failAt: -1, missingAt: -1}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(cfg) })
	mux.HandleFunc("/api/bundles", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		json.NewDecoder(r.Body).Decode(&f.createBody)
		f.encrypted, _ = f.createBody["client_encrypted"].(bool)
		f.mu.Unlock()
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"bundle_id": 7, "bundle_code": fakeBundleCode, "upload_token": "tok", "expires_at": "2030-01-01T00:00:00Z"})
	})
	mux.HandleFunc("/api/bundles/7/publish", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Manifest string `json:"encrypted_manifest"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		if body.Manifest != "" {
			f.manifest, _ = base64.StdEncoding.DecodeString(body.Manifest)
		}
		f.published = true
		n := len(f.members)
		f.mu.Unlock()
		files := []map[string]any{}
		for i := 0; i < n; i++ {
			files = append(files, map[string]any{"position": i, "name": f.names[i], "size": len(f.members[i])})
		}
		json.NewEncoder(w).Encode(map[string]any{"bundle_code": fakeBundleCode, "bundle_url": "x", "expires_at": "2030-01-01T00:00:00Z",
			"max_downloads": nil, "client_encrypted": f.encrypted, "files": files})
	})
	mux.HandleFunc("/api/bundles/7", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.Header.Get("X-Bundle-Upload-Token") == "tok" {
			f.mu.Lock()
			f.deleted = true
			f.events = append(f.events, "delete draft")
			f.mu.Unlock()
			w.WriteHeader(204)
			return
		}
		http.Error(w, "no", 404)
	})
	mux.HandleFunc("/api/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(64 << 20); err != nil {
			http.Error(w, "bad form", 400) // cut off: the client gave up
			return
		}
		pos, _ := strconv.Atoi(r.FormValue("bundle_position"))
		form := map[string]string{"bundle_id": r.FormValue("bundle_id"), "bundle_position": r.FormValue("bundle_position"),
			"token": r.Header.Get("X-Bundle-Upload-Token"), "max_downloads": r.FormValue("max_downloads"), "password": r.FormValue("password")}
		f.hold(pos)
		f.mu.Lock()
		f.memberForms = append(f.memberForms, form)
		fail := pos == f.failAt
		f.mu.Unlock()
		if fail {
			w.WriteHeader(429)
			json.NewEncoder(w).Encode(map[string]any{"error": "slow down", "code": "RATE_LIMIT_EXCEEDED"})
			return
		}
		file, h, _ := r.FormFile("file")
		data, _ := io.ReadAll(file)
		f.mu.Lock()
		f.members[pos], f.names[pos] = data, sanitizeLikeServer(h.Filename)
		f.mu.Unlock()
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"bundle_id": 7, "bundle_position": pos, "original_filename": h.Filename, "file_size": len(data)})
	})
	f.handleChunked(mux)
	mux.HandleFunc("/api/bundle/"+fakeBundleCode+"/info", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		n := len(f.members)
		if f.drop {
			n--
		}
		files := []map[string]any{}
		for i := 0; i < n; i++ {
			size, ok := f.sizes[i]
			if !ok {
				size = int64(len(f.members[i]))
			}
			files = append(files, map[string]any{"position": i, "original_filename": f.names[i], "file_size": size,
				"mime_type": "application/octet-stream", "download_available": true})
		}
		info := map[string]any{"bundle_code": fakeBundleCode, "expires_at": "2030-01-01T00:00:00Z", "file_count": n,
			"max_downloads": nil, "password_required": f.password != "", "client_encrypted": f.encrypted, "files": files}
		if f.manifest != nil {
			info["encrypted_manifest"] = f.manifest
		}
		json.NewEncoder(w).Encode(info)
	})
	mux.HandleFunc("/api/bundle/"+fakeBundleCode+"/files/", func(w http.ResponseWriter, r *http.Request) {
		pos, _ := strconv.Atoi(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		f.mu.Lock()
		f.fileGets++
		full := f.slots > 0 && f.serving >= f.slots
		if full {
			f.refused[pos]++
		} else {
			f.serving++
		}
		f.mu.Unlock()
		if full {
			w.Header().Set("Retry-After", "1")
			http.Error(w, `{"error":"slow down","code":"RATE_LIMIT_EXCEEDED"}`, 429)
			return
		}
		free := sync.OnceFunc(func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.serving--
		})
		defer free()
		f.hold(pos)

		f.mu.Lock()
		refused := f.password != "" && r.Header.Get("X-File-Password") != f.password
		busy := f.busyAt[pos] > 0
		if busy {
			f.busyAt[pos]--
		}
		missing := pos == f.missingAt
		from := pos
		if f.swap && pos < 2 {
			from = 1 - pos
		}
		data, ok := f.members[from]
		stall := f.stall
		f.mu.Unlock()
		switch {
		case refused:
			http.Error(w, `{"error":"Incorrect password","code":"INCORRECT_PASSWORD"}`, 401)
		case busy:
			w.Header().Set("Retry-After", "1")
			http.Error(w, `{"error":"slow down","code":"RATE_LIMIT_EXCEEDED"}`, 429)
		case missing:
			http.Error(w, `{"error":"gone","code":"NOT_FOUND"}`, 404)
		case !ok:
			http.Error(w, "missing", 404)
		case stall != nil:
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Write(data[:len(data)/2])
			w.(http.Flusher).Flush()
			stall(pos)
			free() // before the client can know it has everything
			w.Write(data[len(data)/2:])
		default:
			w.Write(data)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return f, srv
}

// handleChunked adds the chunked upload API. Like the server, it assembles in
// the background (202, then the status says completed) and a member gets no
// claim code. Only the session's start carries the bundle fields and token.
func (f *bundleFake) handleChunked(mux *http.ServeMux) {
	fail := func(w http.ResponseWriter, status int, code string) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]any{"error": "refused", "code": code})
	}
	mux.HandleFunc("POST /api/upload/init", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		id, hasID := body["bundle_id"].(float64)
		pos, hasPos := body["bundle_position"].(float64)
		name, _ := body["filename"].(string)
		total, _ := body["total_size"].(float64)
		encrypted, _ := body["client_encrypted"].(bool)
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case !hasID || !hasPos || id != 7 || r.Header.Get("X-Bundle-Upload-Token") != "tok":
			fail(w, 404, "NOT_FOUND")
			return
		case encrypted != f.encrypted || body["max_downloads"] != nil || body["password"] != nil:
			fail(w, 400, "INVALID_PARAMETER")
			return
		case total <= 0:
			fail(w, 400, "INVALID_TOTAL_SIZE")
			return
		}
		uploadID := fmt.Sprintf("00000000-0000-4000-8000-%012d", len(f.sessions))
		f.sessions[uploadID] = &fakeSession{pos: int(pos), name: sanitizeLikeServer(name), total: int64(total), chunks: map[int][]byte{}}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"upload_id": uploadID, "chunk_size": fakeChunkSize,
			"total_chunks": (int64(total) + fakeChunkSize - 1) / fakeChunkSize, "expires_at": "2030-01-01T00:00:00Z"})
	})
	session := func(r *http.Request) *fakeSession {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.sessions[r.PathValue("id")]
	}
	mux.HandleFunc("POST /api/upload/chunk/{id}/{n}", func(w http.ResponseWriter, r *http.Request) {
		s := session(r)
		if s == nil {
			fail(w, 404, "UPLOAD_NOT_FOUND")
			return
		}
		n, _ := strconv.Atoi(r.PathValue("n"))
		file, _, err := r.FormFile("chunk")
		if err != nil {
			fail(w, 400, "MISSING_CHUNK")
			return
		}
		data, _ := io.ReadAll(file)
		f.hold(s.pos)
		f.mu.Lock()
		defer f.mu.Unlock()
		if s.pos == f.failAt {
			fail(w, 429, "RATE_LIMIT_EXCEEDED")
			return
		}
		if int64(len(data)) != min(fakeChunkSize, s.total-int64(n)*fakeChunkSize) {
			fail(w, 400, "INVALID_CHUNK_SIZE")
			return
		}
		s.chunks[n] = data
		json.NewEncoder(w).Encode(map[string]any{"upload_id": r.PathValue("id"), "chunk_number": n, "chunks_received": len(s.chunks)})
	})
	mux.HandleFunc("POST /api/upload/complete/{id}", func(w http.ResponseWriter, r *http.Request) {
		s := session(r)
		if s == nil {
			fail(w, 404, "UPLOAD_NOT_FOUND")
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.completes++
		if f.completes <= f.busy {
			if f.busyHeader != "" {
				w.Header().Set("Retry-After", f.busyHeader)
			}
			fail(w, 503, "ASSEMBLY_BUSY")
			return
		}
		var data []byte
		for n := range len(s.chunks) {
			data = append(data, s.chunks[n]...)
		}
		if int64(len(data)) != s.total {
			fail(w, 400, "MISSING_CHUNKS")
			return
		}
		f.members[s.pos], f.names[s.pos] = data, s.name
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{"status": "processing", "upload_id": r.PathValue("id")})
	})
	mux.HandleFunc("GET /api/upload/status/{id}", func(w http.ResponseWriter, r *http.Request) {
		s := session(r)
		if s == nil {
			fail(w, 404, "UPLOAD_NOT_FOUND")
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"upload_id": r.PathValue("id"), "filename": s.name, "complete": true,
			"status": "completed", "file_size": s.total, "expires_at": "2030-01-01T00:00:00Z"})
	})
	// The server has no such route, so it answers 404; only the order of the
	// requests matters here.
	mux.HandleFunc("DELETE /api/upload/cancel/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.events = append(f.events, "cancel "+r.PathValue("id"))
		http.NotFound(w, r)
	})
}

var bundleTestConfig = map[string]any{"max_file_size": 10 << 20, "chunked_upload_threshold": 100 << 20, "chunk_size": 1 << 20}

func writeBundleFiles(t *testing.T, contents ...string) []string {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for i, c := range contents {
		p := filepath.Join(dir, "file"+strconv.Itoa(i)+".txt")
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

func bundleClient(t *testing.T, srv *httptest.Server) *Client {
	c, err := NewClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUploadBundle_Plain(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	limit := 2
	res, err := c.UploadBundle(context.Background(), writeBundleFiles(t, "aaa", "bb"), &UploadOptions{Encrypt: EncryptNever, DownloadLimit: &limit, Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if res.BundleCode != fakeBundleCode || res.Encrypted || res.EncryptionKey != "" || res.BundleURL != srv.URL+"/#/bundle/"+fakeBundleCode ||
		len(res.Files) != 2 || res.Files[1].Name != "file1.txt" || res.Files[1].Size != 2 || !res.PasswordProtected {
		t.Fatalf("result: %+v", res)
	}
	if f.createBody["file_count"] != float64(2) || f.createBody["max_downloads"] != float64(2) || f.createBody["password"] != "pw" {
		t.Fatalf("create body: %+v", f.createBody)
	}
	for _, form := range f.memberForms {
		if form["bundle_id"] != "7" || form["token"] != "tok" || form["max_downloads"] != "" || form["password"] != "" {
			t.Fatalf("member upload form: %+v", form)
		}
	}
	if string(f.members[0]) != "aaa" || f.manifest != nil || !f.published {
		t.Fatalf("server state: %q manifest=%v published=%v", f.members[0], f.manifest, f.published)
	}
}

func TestUploadBundle_EncryptedOneKeyAndManifest(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	res, err := c.UploadBundle(context.Background(), writeBundleFiles(t, "first", "second"), &UploadOptions{Encrypt: EncryptAlways})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Encrypted || res.EncryptionKey == "" || res.BundleURL != BuildBundleURL(srv.URL, fakeBundleCode, res.EncryptionKey) {
		t.Fatalf("result: %+v", res)
	}
	key, _ := decodeKey(res.EncryptionKey)
	for pos, want := range []string{"first", "second"} {
		pt, err := decryptBlob(key, append([]byte(nil), f.members[pos]...))
		if err != nil {
			t.Fatalf("member %d does not open with the bundle key: %v", pos, err)
		}
		df, err := unwrapDownload(pt, f.names[pos])
		if err != nil || string(df.Data) != want || df.Filename != "file"+strconv.Itoa(pos)+".txt" {
			t.Fatalf("member %d: %+v %v", pos, df, err)
		}
	}
	m, err := OpenManifest(res.EncryptionKey, f.manifest)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	sum := sha256.Sum256([]byte("second"))
	if len(m.Files) != 2 || m.Files[1].Name != "file1.txt" || m.Files[1].Size != 6 || m.Files[1].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("manifest: %+v", m)
	}
}

func TestUploadBundle_FailureDeletesDraft(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	f.failAt = 2
	c := bundleClient(t, srv)
	paths := writeBundleFiles(t, "a", "b", "c")
	_, err := c.UploadBundle(context.Background(), paths, &UploadOptions{Encrypt: EncryptNever})
	var bErr *BundleUploadError
	if !errors.As(err, &bErr) || bErr.Path != paths[2] || bErr.Position != 2 || !errors.Is(err, ErrRateLimit) {
		t.Fatalf("err = %v", err)
	}
	if !f.deleted || f.published {
		t.Fatalf("draft deleted=%v published=%v", f.deleted, f.published)
	}
}

func TestUploadBundle_RejectsNonRegularFiles(t *testing.T) {
	_, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	if _, err := c.UploadBundle(context.Background(), nil, nil); err == nil {
		t.Fatal("empty path list accepted")
	}
	if _, err := c.UploadBundle(context.Background(), []string{t.TempDir()}, nil); err == nil {
		t.Fatal("directory accepted")
	}
}

func uploadThenDownload(t *testing.T, f *bundleFake, srv *httptest.Server, encrypt EncryptMode, contents ...string) (*BundleResult, string, []string, error) {
	t.Helper()
	c := bundleClient(t, srv)
	res, err := c.UploadBundle(context.Background(), writeBundleFiles(t, contents...), &UploadOptions{Encrypt: encrypt})
	if err != nil {
		t.Fatal(err)
	}
	link, err := ParseBundleURL(res.BundleURL)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "out")
	paths, err := c.DownloadBundle(context.Background(), link, dir, nil)
	return res, dir, paths, err
}

func TestDownloadBundle_RoundTrip(t *testing.T) {
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		f, srv := newBundleFake(t, bundleTestConfig)
		_, dir, paths, err := uploadThenDownload(t, f, srv, mode, "one", "two")
		if err != nil || len(paths) != 2 {
			t.Fatalf("mode %v: %v %v", mode, paths, err)
		}
		for i, want := range []string{"one", "two"} {
			got, _ := os.ReadFile(paths[i])
			if string(got) != want || filepath.Dir(paths[i]) != dir || filepath.Base(paths[i]) != "file"+strconv.Itoa(i)+".txt" {
				t.Fatalf("mode %v file %d: %s = %q", mode, i, paths[i], got)
			}
		}
	}
}

func TestDownloadBundle_VerifiesManifest(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	f.swap = true
	_, dir, _, err := uploadThenDownload(t, f, srv, EncryptAlways, "one", "two")
	if !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("swapped members: err = %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files written despite mismatch: %v", entries)
	}
}

func TestDownloadBundle_DropsMember(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	f.drop = true
	_, dir, _, err := uploadThenDownload(t, f, srv, EncryptAlways, "one", "two", "three")
	if !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("dropped member: err = %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files written despite mismatch: %v", entries)
	}
}

func TestDownloadBundle_EncryptedLinkNeedsKey(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	if _, err := c.UploadBundle(context.Background(), writeBundleFiles(t, "x"), &UploadOptions{Encrypt: EncryptAlways}); err != nil {
		t.Fatal(err)
	}
	_ = f
	_, err := c.DownloadBundle(context.Background(), &BundleLink{BaseURL: srv.URL, BundleCode: fakeBundleCode}, t.TempDir(), nil)
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("encrypted bundle without key: %v", err)
	}
}

// TestDownloadBundle_KeyedLinkRefusesUnencryptedClaim: a link with a key
// means the sender encrypted the bundle. A server that then claims the
// bundle is not encrypted must not get its plaintext saved unchecked.
func TestDownloadBundle_KeyedLinkRefusesUnencryptedClaim(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	res, err := c.UploadBundle(context.Background(), writeBundleFiles(t, "x"), &UploadOptions{Encrypt: EncryptAlways})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.encrypted, f.manifest = false, nil
	f.members[0] = []byte("attacker content")
	f.mu.Unlock()

	link, _ := ParseBundleURL(res.BundleURL)
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := c.DownloadBundle(context.Background(), link, dir, nil); !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("err = %v, want ErrManifestMismatch", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("saved files: %v", entries)
	}
}

// sanitizeLikeServer mirrors utils.SanitizeFilename: anything but letters,
// digits, space, '-', '_' and '.' becomes '_'.
func sanitizeLikeServer(name string) string {
	out := []rune(name)
	for i, r := range out {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == ' ' || r == '-' || r == '_' || r == '.') {
			out[i] = '_'
		}
	}
	return string(out)
}

// TestDownloadBundle_VisibleNameWithSpecialCharacters: with the name left
// visible (ShowFilename), the server stores a cleaned-up name; the
// encrypted manifest's name is the real one and must win, not count as tampering.
func TestDownloadBundle_VisibleNameWithSpecialCharacters(t *testing.T) {
	_, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	dir := t.TempDir()
	p := filepath.Join(dir, "photo (1)&co.txt")
	if err := os.WriteFile(p, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := c.UploadBundle(context.Background(), []string{p}, &UploadOptions{Encrypt: EncryptAlways, ShowFilename: true})
	if err != nil {
		t.Fatal(err)
	}
	link, _ := ParseBundleURL(res.BundleURL)
	out := filepath.Join(t.TempDir(), "out")
	saved, err := c.DownloadBundle(context.Background(), link, out, nil)
	if err != nil || len(saved) != 1 || filepath.Base(saved[0]) != "photo (1)&co.txt" {
		t.Fatalf("saved %v, err %v", saved, err)
	}
}

// TestDownloadBundle_ChecksDirBeforeDownloading: a destination that can't be
// used is reported before any file is fetched (fetching may spend downloads).
func TestDownloadBundle_ChecksDirBeforeDownloading(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	res, err := c.UploadBundle(context.Background(), writeBundleFiles(t, "a"), &UploadOptions{Encrypt: EncryptNever})
	if err != nil {
		t.Fatal(err)
	}
	notADir := filepath.Join(t.TempDir(), "file")
	os.WriteFile(notADir, []byte("x"), 0o600)
	link, _ := ParseBundleURL(res.BundleURL)
	if _, err := c.DownloadBundle(context.Background(), link, notADir, nil); err == nil {
		t.Fatal("downloading into a regular file succeeded")
	}
	if f.fileGets != 0 {
		t.Fatalf("%d files fetched before the destination was checked", f.fileGets)
	}
}

// TestDownloadBundle_PlainFailureLeavesNothing: a plain bundle is streamed
// to disk; if a later file fails, nothing (not even a partial file) is left.
func TestDownloadBundle_PlainFailureLeavesNothing(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	res, err := c.UploadBundle(context.Background(), writeBundleFiles(t, "first", "second"), &UploadOptions{Encrypt: EncryptNever})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.missingAt = 1
	f.mu.Unlock()
	link, _ := ParseBundleURL(res.BundleURL)
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := c.DownloadBundle(context.Background(), link, dir, nil); err == nil {
		t.Fatal("download with a missing file succeeded")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
}

// Each of the first and last four files is answered only after the next one,
// so files finish out of order.
func TestUploadBundle_ParallelKeepsOrder(t *testing.T) {
	contents := []string{"zero", "one", "two", "three", "four", "five", "six", "seven"}
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		f, srv := newBundleFake(t, bundleTestConfig)
		answered := make([]chan struct{}, len(contents))
		for i := range answered {
			answered[i] = make(chan struct{})
		}
		allFour := make(chan struct{})
		fourth := sync.OnceFunc(func() { close(allFour) })
		f.delay = func(pos int) {
			defer close(answered[pos])
			if f.heldIs(4) {
				fourth()
			}
			wait := allFour
			if pos%4 != 3 {
				wait = answered[pos+1]
			}
			select {
			case <-wait:
			case <-time.After(time.Second): // not sent in parallel
			}
		}
		res, err := bundleClient(t, srv).UploadBundle(t.Context(), writeBundleFiles(t, contents...), &UploadOptions{Encrypt: mode})
		if err != nil {
			t.Fatal(err)
		}
		if f.peak != 4 {
			t.Errorf("mode %v: %d files at once, want 4", mode, f.peak)
		}
		checkBundleContents(t, f, res, contents)
	}
}

// checkBundleContents fails unless the server holds each file in its place,
// and res and an encrypted bundle's manifest list them in order.
func checkBundleContents(t *testing.T, f *bundleFake, res *BundleResult, contents []string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(res.Files) != len(contents) || len(f.members) != len(contents) {
		t.Fatalf("%d files on the server, result: %+v", len(f.members), res.Files)
	}
	for i, want := range contents {
		if got := res.Files[i]; got != (BundleFile{Position: i, Name: "file" + strconv.Itoa(i) + ".txt", Size: int64(len(want))}) {
			t.Errorf("file %d = %+v", i, got)
		}
	}
	if !res.Encrypted {
		for i, want := range contents {
			if string(f.members[i]) != want {
				t.Errorf("member %d = %.20q (%d bytes), want %.20q (%d bytes)", i, f.members[i], len(f.members[i]), want, len(want))
			}
		}
		return
	}
	m, err := OpenManifest(res.EncryptionKey, f.manifest)
	if err != nil || len(m.Files) != len(contents) {
		t.Fatalf("manifest: %+v %v", m, err)
	}
	key, _ := decodeKey(res.EncryptionKey)
	for i, want := range contents {
		sum := sha256.Sum256([]byte(want))
		if got := m.Files[i]; got != (ManifestFile{Position: i, Name: res.Files[i].Name, Size: int64(len(want)), SHA256: hex.EncodeToString(sum[:])}) {
			t.Errorf("manifest file %d = %+v", i, got)
		}
		pt, err := decryptBlob(key, f.members[i])
		if err != nil {
			t.Fatalf("member %d: %v", i, err)
		}
		if df, err := unwrapDownload(pt, f.names[i]); err != nil || string(df.Data) != want || df.Filename != res.Files[i].Name {
			t.Errorf("member %d: %+v %v", i, df, err)
		}
	}
}

// hangUntilCleanup returns a channel closed before the test's server is shut
// down, which waits for its handlers.
func hangUntilCleanup(t *testing.T) <-chan struct{} {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return release
}

// watchDraftDelete returns how many member uploads the client had in flight
// when it sent the draft's DELETE (-1: not sent).
func watchDraftDelete(c *Client) *atomic.Int64 {
	var inFlight, atDelete atomic.Int64
	atDelete.Store(-1)
	next := c.httpClient.Transport
	c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/api/upload") {
			inFlight.Add(1)
			defer inFlight.Add(-1)
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/bundles/") {
			atDelete.Store(inFlight.Load())
		}
		return next.RoundTrip(r)
	})
	return &atDelete
}

func checkDraftDeleted(t *testing.T, f *bundleFake, inFlightAtDelete int64) {
	t.Helper()
	if inFlightAtDelete != 0 {
		t.Errorf("%d uploads in flight when the draft was deleted, want 0 (-1: no delete)", inFlightAtDelete)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.deleted || f.published {
		t.Errorf("draft deleted=%v published=%v", f.deleted, f.published)
	}
}

func TestUploadBundle_FailureCancelsOthers(t *testing.T) {
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		f, srv := newBundleFake(t, bundleTestConfig)
		f.failAt = 2
		release := hangUntilCleanup(t)
		f.delay = func(pos int) {
			if pos != 2 {
				select {
				case <-release:
				case <-time.After(3 * time.Second): // not cancelled
				}
				return
			}
			for deadline := time.Now().Add(time.Second); !f.heldIs(4) && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
		}
		c := bundleClient(t, srv)
		atDelete := watchDraftDelete(c)
		paths := writeBundleFiles(t, "a", "b", "c", "d", "e", "f")
		start := time.Now()
		_, err := c.UploadBundle(t.Context(), paths, &UploadOptions{Encrypt: mode})
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("mode %v: took %v", mode, took)
		}
		var bErr *BundleUploadError
		if !errors.As(err, &bErr) || bErr.Position != 2 || bErr.Path != paths[2] || !errors.Is(err, ErrRateLimit) {
			t.Errorf("mode %v: err = %v", mode, err)
		}
		checkDraftDeleted(t, f, atDelete.Load())
	}
}

// A file that can't be encrypted stops the bundle like one that can't be sent.
func TestUploadBundle_SealFailure(t *testing.T) {
	cfg := maps.Clone(bundleTestConfig)
	cfg["anonymous_mode"], cfg["strip_metadata"] = true, true
	f, srv := newBundleFake(t, cfg)
	c := bundleClient(t, srv)
	atDelete := watchDraftDelete(c)
	_, err := c.UploadBundle(t.Context(), writeBundleFiles(t, "a", "\xff\xd8\xff a photo", "c", "d", "e"), nil)
	var bErr *BundleUploadError
	if !errors.As(err, &bErr) || bErr.Position != 1 || !errors.Is(err, ErrMetadataNotRemoved) {
		t.Errorf("err = %v", err)
	}
	checkDraftDeleted(t, f, atDelete.Load())
}

func TestUploadBundle_InterruptDeletesDraft(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	release := hangUntilCleanup(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var cancelled atomic.Int64
	f.delay = func(int) {
		if f.heldIs(4) {
			cancelled.Store(time.Now().UnixNano())
			cancel()
		}
		select {
		case <-release:
		case <-time.After(3 * time.Second): // not four at once
		}
	}
	c := bundleClient(t, srv)
	atDelete := watchDraftDelete(c)
	_, err := c.UploadBundle(ctx, writeBundleFiles(t, "a", "b", "c", "d", "e", "f"), &UploadOptions{Encrypt: EncryptNever})
	if cancelled.Load() == 0 {
		t.Fatal("four uploads were never in flight")
	}
	if took := time.Since(time.Unix(0, cancelled.Load())); took > 2*time.Second {
		t.Errorf("returned %v after the interrupt", took)
	}
	var bErr *BundleUploadError
	if !errors.As(err, &bErr) || !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want a BundleUploadError for context.Canceled", err)
	}
	checkDraftDeleted(t, f, atDelete.Load())
}

func TestUploadBundle_Progress(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		for _, contents := range [][]string{{"", "0123456789", big, big}, {"", "", ""}} {
			var total int64
			for _, s := range contents {
				total += int64(len(s))
			}
			_, srv := newBundleFake(t, bundleTestConfig)
			var log progressLog
			var running, overlaps atomic.Int64
			_, err := bundleClient(t, srv).UploadBundle(t.Context(), writeBundleFiles(t, contents...), &UploadOptions{Encrypt: mode, OnProgress: func(p UploadProgress) {
				if running.Add(1) > 1 {
					overlaps.Add(1)
				}
				time.Sleep(time.Millisecond)
				log.add(p)
				running.Add(-1)
			}})
			if err != nil {
				t.Fatal(err)
			}
			checkProgress(t, log.all(), total)
			if n := overlaps.Load(); n != 0 {
				t.Errorf("mode %v: %d overlapping calls", mode, n)
			}
		}
	}
}

// A chunked file's own chunk numbers mean nothing for the bundle, a file sent
// again starts over, and a file that is done counts in full.
func TestBundleProgress(t *testing.T) {
	var log progressLog
	p := newBundleProgress([]int64{100, 300}, log.add)
	first, second := p.file(0), p.file(1)
	second(UploadProgress{BytesUploaded: 200, TotalBytes: 400, CurrentChunk: 1, TotalChunks: 2}) // sealed size 400
	second(UploadProgress{BytesUploaded: 100, TotalBytes: 400, CurrentChunk: 1, TotalChunks: 2})
	first(UploadProgress{BytesUploaded: 50, TotalBytes: 100})
	p.done(0)
	p.done(1)
	p.done(1)
	want := []UploadProgress{
		{BytesUploaded: 150, TotalBytes: 400, Percentage: 37},
		{BytesUploaded: 200, TotalBytes: 400, Percentage: 50},
		{BytesUploaded: 250, TotalBytes: 400, Percentage: 62},
		{BytesUploaded: 400, TotalBytes: 400, Percentage: 100},
	}
	if got := log.all(); !slices.Equal(got, want) {
		t.Errorf("calls = %+v, want %+v", got, want)
	}
}

func TestSealedMemory(t *testing.T) {
	const mb = 1 << 20
	for _, tt := range []struct{ size, threshold, want int64 }{
		{0, 100 * mb, 2 * mb},
		{0, 0, mb},
		{80 * mb, 100 * mb, 2 * (80 + 10 + 1) * mb},
		{100*mb - 1, 100 * mb, 2 * (100*mb - 1 + (100*mb-1)/8 + mb)},
		{100 * mb, 100 * mb, (100 + 12.5 + 1) * mb},
		{800 * mb, 100 * mb, (800 + 100 + 1) * mb},
	} {
		if got := sealedMemory(tt.size, tt.threshold); got != tt.want {
			t.Errorf("sealedMemory(%d, %d) = %d, want %d", tt.size, tt.threshold, got, tt.want)
		}
	}
}

// Plain files just under the server's chunk threshold still go four at once.
func TestPlainMemory_FourFit(t *testing.T) {
	for _, threshold := range []int64{50 << 20, 100 << 20} {
		if got := bundleWorkers * plainMemory(threshold-1); got > bundleMemoryCap {
			t.Errorf("four files below %d take %d, more than %d", threshold, got, bundleMemoryCap)
		}
	}
}

// The cap has room for two of these files. An encrypted one is held twice:
// sealed, and again in the form it is sent in.
func TestUploadBundle_MemoryCap(t *testing.T) {
	t.Run("encrypted", func(t *testing.T) { testUploadMemoryCap(t, EncryptAlways, 9<<20, 2) })
	t.Run("plain", func(t *testing.T) { testUploadMemoryCap(t, EncryptNever, 5<<20, 1) })
}

func testUploadMemoryCap(t *testing.T, mode EncryptMode, limit, copies int64) {
	old := bundleMemoryCap
	bundleMemoryCap = limit
	t.Cleanup(func() { bundleMemoryCap = old })

	f, srv := newBundleFake(t, bundleTestConfig)
	f.delay = func(int) {
		two := func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.peak >= 2
		}
		for deadline := time.Now().Add(2 * time.Second); !two() && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond) // long enough for a third to arrive
	}
	c := bundleClient(t, srv)
	var mu sync.Mutex
	var files, peakFiles int
	var held, peakHeld int64
	next := c.httpClient.Transport
	c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/upload" {
			n := copies * r.ContentLength
			mu.Lock()
			files++
			held += n
			peakFiles, peakHeld = max(peakFiles, files), max(peakHeld, held)
			mu.Unlock()
			defer func() {
				mu.Lock()
				files--
				held -= n
				mu.Unlock()
			}()
		}
		return next.RoundTrip(r)
	})
	big := strings.Repeat("x", 1<<20)
	if _, err := c.UploadBundle(t.Context(), writeBundleFiles(t, big, big, big, big, big, big), &UploadOptions{Encrypt: mode}); err != nil {
		t.Fatal(err)
	}
	if peakFiles != 2 || peakHeld > bundleMemoryCap {
		t.Errorf("%d files and %d bytes at once, want 2 files and at most %d bytes", peakFiles, peakHeld, bundleMemoryCap)
	}
}

// Sealing shows only in the goroutines' stack traces, so this
// samples those while a bundle is encrypted.
func TestUploadBundle_SealsOneAtATime(t *testing.T) {
	_, srv := newBundleFake(t, bundleTestConfig)
	c := bundleClient(t, srv)
	contents := make([]string, 8)
	for i := range contents {
		contents[i] = strings.Repeat("x", 4<<20)
	}
	paths := writeBundleFiles(t, contents...)
	done := make(chan error, 1)
	go func() {
		_, err := c.UploadBundle(t.Context(), paths, &UploadOptions{Encrypt: EncryptAlways})
		done <- err
	}()
	most := 0
	buf := make([]byte, 1<<20)
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			if most != 1 {
				t.Errorf("%d files sealed at once, want 1", most)
			}
			return
		case <-time.After(100 * time.Microsecond):
		}
		sealing := 0
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(g, ".sealForUpload(") {
				sealing++
			}
		}
		most = max(most, sealing)
	}
}

// Chunked and small files in one bundle. Each file takes longer than the
// client's timeout for one request.
func TestUploadBundle_Chunked(t *testing.T) {
	cfg := maps.Clone(bundleTestConfig)
	cfg["chunked_upload_threshold"] = 5000 // an empty file is over 4096 bytes sealed
	contents := []string{"small", strings.Repeat("abcdefg", 1050), "", strings.Repeat("0123456789", 600), "last"}
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		f, srv := newBundleFake(t, cfg)
		var slowed sync.Map
		f.delay = func(pos int) {
			if _, again := slowed.LoadOrStore(pos, true); !again {
				time.Sleep(time.Second)
			}
		}
		c, err := NewClient(ClientConfig{BaseURL: srv.URL, Timeout: 500 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		var log progressLog
		res, err := c.UploadBundle(t.Context(), writeBundleFiles(t, contents...), &UploadOptions{Encrypt: mode, OnProgress: log.add})
		if err != nil {
			t.Fatalf("mode %v: %v", mode, err)
		}
		checkBundleContents(t, f, res, contents)
		var chunked []int
		f.mu.Lock()
		for _, s := range f.sessions {
			chunked = append(chunked, s.pos)
		}
		for _, form := range f.memberForms {
			if form["bundle_id"] != "7" || form["token"] != "tok" {
				t.Errorf("mode %v: member upload form: %+v", mode, form)
			}
		}
		f.mu.Unlock()
		if slices.Sort(chunked); !slices.Equal(chunked, []int{1, 3}) {
			t.Errorf("mode %v: files %v were sent in chunks, want 1 and 3", mode, chunked)
		}
		checkProgress(t, log.all(), int64(len(strings.Join(contents, ""))))
		for _, p := range log.all() {
			if p.CurrentChunk != 0 || p.TotalChunks != 0 {
				t.Errorf("mode %v: chunk fields set: %+v", mode, p)
			}
		}
	}
}

// The server must hear that every session is over before the draft goes.
func TestUploadBundle_ChunkedFailureCancelsSessions(t *testing.T) {
	cfg := maps.Clone(bundleTestConfig)
	cfg["chunked_upload_threshold"] = 1000
	big := strings.Repeat("x", 2500)
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		f, srv := newBundleFake(t, cfg)
		f.failAt = 2
		release := hangUntilCleanup(t)
		f.delay = func(pos int) {
			if pos != 2 {
				select {
				case <-release:
				case <-time.After(3 * time.Second): // not cancelled
				}
				return
			}
			for deadline := time.Now().Add(2 * time.Second); !f.heldIs(4) && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
		}
		c := bundleClient(t, srv)
		atDelete := watchDraftDelete(c)
		_, err := c.UploadBundle(t.Context(), writeBundleFiles(t, big, big, big, big, big), &UploadOptions{Encrypt: mode})
		var bErr *BundleUploadError
		if !errors.As(err, &bErr) || bErr.Position != 2 || !errors.Is(err, ErrRateLimit) {
			t.Errorf("mode %v: err = %v", mode, err)
		}
		checkDraftDeleted(t, f, atDelete.Load())
		f.mu.Lock()
		var want []string
		for id := range f.sessions {
			want = append(want, "cancel "+id)
		}
		slices.Sort(want)
		want = append(want, "delete draft")
		got := slices.Clone(f.events)
		f.mu.Unlock()
		if len(got) > 0 {
			slices.Sort(got[:len(got)-1]) // the cancels come in any order
		}
		if len(want) != 5 || !slices.Equal(got, want) {
			t.Errorf("mode %v: requests %q, want %q", mode, got, want)
		}
	}
}

// Files sent side by side share the link, so each may take longer than the
// timeout for one request.
func TestUploadBundle_SlowLinkOutlivesOldTimeout(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	f.delay = func(int) { time.Sleep(time.Second) }
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Timeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.UploadBundle(t.Context(), writeBundleFiles(t, "a", "b", "c", "d"), &UploadOptions{Encrypt: EncryptNever}); err != nil {
		t.Fatal(err)
	}
}

// noShortWaits makes the waits before a retry end at once, and returns the
// waits that were asked for.
func noShortWaits(t *testing.T) func() []time.Duration {
	var mu sync.Mutex
	var waits []time.Duration
	old := shortWaitAfter
	t.Cleanup(func() { shortWaitAfter = old })
	shortWaitAfter = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		defer mu.Unlock()
		waits = append(waits, d)
		ch := make(chan time.Time, 1)
		ch <- time.Time{}
		return ch
	}
	return func() []time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(waits)
	}
}

// The server can be busy putting other files together when a file's last
// chunk is in.
func TestUploadBundle_AssemblyBusy(t *testing.T) {
	cfg := maps.Clone(bundleTestConfig)
	cfg["chunked_upload_threshold"] = 1000
	contents := []string{strings.Repeat("x", 2500)}
	t.Run("once", func(t *testing.T) {
		waits := noShortWaits(t)
		f, srv := newBundleFake(t, cfg)
		f.busy, f.busyHeader = 1, "5"
		res, err := bundleClient(t, srv).UploadBundle(t.Context(), writeBundleFiles(t, contents...), &UploadOptions{Encrypt: EncryptNever})
		if err != nil {
			t.Fatal(err)
		}
		checkBundleContents(t, f, res, contents)
		if got := waits(); f.completes != 2 || !slices.Equal(got, []time.Duration{5 * time.Second}) {
			t.Errorf("%d complete requests, waits %v, want 2 and one of 5s", f.completes, got)
		}
	})
	t.Run("always", func(t *testing.T) {
		waits := noShortWaits(t)
		f, srv := newBundleFake(t, cfg)
		f.busy, f.busyHeader = 1000, "5"
		_, err := bundleClient(t, srv).UploadBundle(t.Context(), writeBundleFiles(t, contents...), &UploadOptions{Encrypt: EncryptNever})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 503 {
			t.Errorf("err = %v, want the server's 503", err)
		}
		if got := len(waits()); f.completes != 4 || got != 4 {
			t.Errorf("%d complete requests and %d waits, want 4 and 4", f.completes, got)
		}
	})
	t.Run("without Retry-After", func(t *testing.T) {
		waits := noShortWaits(t)
		f, srv := newBundleFake(t, cfg)
		f.busy = 1
		_, err := bundleClient(t, srv).UploadBundle(t.Context(), writeBundleFiles(t, contents...), &UploadOptions{Encrypt: EncryptNever})
		var bErr *BundleUploadError
		var cErr *ChunkedUploadError
		var apiErr *APIError
		if !errors.As(err, &bErr) || !errors.As(err, &cErr) || !errors.As(err, &apiErr) || apiErr.StatusCode != 503 || apiErr.Code != "ASSEMBLY_BUSY" {
			t.Errorf("err = %v, want the server's 503", err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if got := waits(); f.completes != 1 || len(got) != 0 {
			t.Errorf("%d complete requests, waits %v, want 1 and none", f.completes, got)
		}
		if len(f.events) != 2 || !strings.HasPrefix(f.events[0], "cancel ") || f.events[1] != "delete draft" {
			t.Errorf("requests %q, want the session's cancel, then the draft's delete", f.events)
		}
	})
}

// uploadedLink uploads files for a download test and returns their link.
func uploadedLink(t *testing.T, srv *httptest.Server, mode EncryptMode, paths []string) *BundleLink {
	t.Helper()
	res, err := bundleClient(t, srv).UploadBundle(t.Context(), paths, &UploadOptions{Encrypt: mode})
	if err != nil {
		t.Fatal(err)
	}
	link, err := ParseBundleURL(res.BundleURL)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

// fileWatch follows a client's bundle file downloads, each from its request
// until the client is done with the answer.
type fileWatch struct {
	mu       sync.Mutex
	requests int
	active   int
	peak     int
	closed   func(pos int) // if set, called when the client is done with a file
}

func watchFiles(c *Client) *fileWatch {
	fw := &fileWatch{}
	next := c.httpClient.Transport
	c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, n, isFile := strings.Cut(r.URL.Path, "/files/")
		if !isFile {
			return next.RoundTrip(r)
		}
		pos, _ := strconv.Atoi(n)
		fw.mu.Lock()
		fw.requests++
		fw.active++
		fw.peak = max(fw.peak, fw.active)
		fw.mu.Unlock()
		done := sync.OnceFunc(func() {
			fw.mu.Lock()
			fw.active--
			fw.mu.Unlock()
			if fw.closed != nil {
				fw.closed(pos)
			}
		})
		resp, err := next.RoundTrip(r)
		if err != nil {
			done()
			return nil, err
		}
		resp.Body = watchedBody{resp.Body, done}
		return resp, nil
	})
	return fw
}

type watchedBody struct {
	io.ReadCloser
	done func()
}

func (b watchedBody) Close() error {
	defer b.done()
	return b.ReadCloser.Close()
}

// counts returns the requests made, those not finished, and the most at once.
func (fw *fileWatch) counts() (requests, active, peak int) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return fw.requests, fw.active, fw.peak
}

// checkNothingLeft fails if a download is still running or dir isn't empty.
func checkNothingLeft(t *testing.T, fw *fileWatch, dir string) {
	t.Helper()
	if _, active, _ := fw.counts(); active != 0 {
		t.Errorf("%d downloads still running", active)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("left behind: %v %v", entries, err)
	}
}

func checkSaved(t *testing.T, saved []string, dir string, names, contents []string) {
	t.Helper()
	if len(saved) != len(contents) {
		t.Fatalf("saved %v, want %d files", saved, len(contents))
	}
	for i, want := range contents {
		got, err := os.ReadFile(saved[i])
		if err != nil || string(got) != want || saved[i] != filepath.Join(dir, names[i]) {
			t.Errorf("file %d: %s = %.20q %v, want %s = %.20q", i, saved[i], got, err, names[i], want)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != len(contents) {
		t.Errorf("%s holds %v", dir, entries)
	}
}

// finishInReverse makes c's downloads of n files end last to first within
// each four: a file is sent only when the client is done with the next one.
func finishInReverse(f *bundleFake, c *Client, n int) *fileWatch {
	closed := make([]chan struct{}, n)
	for i := range closed {
		closed[i] = make(chan struct{})
	}
	fw := watchFiles(c)
	fw.closed = func(pos int) { close(closed[pos]) }
	notParallel := make(chan struct{})
	giveUp := sync.OnceFunc(func() { close(notParallel) })
	atOnce := min(n, 4)
	f.delay = func(pos int) {
		if pos%4 == 3 || pos == n-1 {
			f.waitPeak(atOnce, 5*time.Second)
			return
		}
		select {
		case <-closed[pos+1]:
		case <-notParallel:
		case <-time.After(5 * time.Second):
			giveUp()
		}
	}
	f.mu.Lock()
	f.peak = 0 // the upload's
	f.mu.Unlock()
	return fw
}

func TestDownloadBundle_ParallelKeepsOrder(t *testing.T) {
	contents := []string{"zero", "one", "two", "three", "four", "five", "six", "seven"}
	var names []string
	for i := range contents {
		names = append(names, "file"+strconv.Itoa(i)+".txt")
	}
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, mode, writeBundleFiles(t, contents...))
		c := bundleClient(t, srv)
		fw := finishInReverse(f, c, len(contents))
		dir := filepath.Join(t.TempDir(), "out")
		saved, err := c.DownloadBundle(t.Context(), link, dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, peak := fw.counts(); peak != 4 {
			t.Errorf("mode %v: %d files at once, want 4", mode, peak)
		}
		checkSaved(t, saved, dir, names, contents)
	}
}

func TestDownloadBundle_SameNames(t *testing.T) {
	contents := []string{"first", "second", "third"}
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		var paths []string
		for _, s := range contents {
			p := filepath.Join(t.TempDir(), "a.txt")
			if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
			paths = append(paths, p)
		}
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, mode, paths)
		c := bundleClient(t, srv)
		finishInReverse(f, c, len(contents))
		dir := filepath.Join(t.TempDir(), "out")
		saved, err := c.DownloadBundle(t.Context(), link, dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		checkSaved(t, saved, dir, []string{"a.txt", "a (2).txt", "a (3).txt"}, contents)
	}
}

func TestDownloadBundle_SmallBundles(t *testing.T) {
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		for _, contents := range [][]string{{"one"}, {""}, {"", "x", "", "", ""}} {
			f, srv := newBundleFake(t, bundleTestConfig)
			_, dir, saved, err := uploadThenDownload(t, f, srv, mode, contents...)
			if err != nil {
				t.Fatalf("mode %v, %q: %v", mode, contents, err)
			}
			checkSaved(t, saved, dir, []string{"file0.txt", "file1.txt", "file2.txt", "file3.txt", "file4.txt"}, contents)
		}
	}
}

func TestDownloadBundle_TamperWhileOthersInFlight(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	link := uploadedLink(t, srv, EncryptAlways, writeBundleFiles(t, "a", "b", "c", "d", "e", "f"))
	release := hangUntilCleanup(t)
	f.swap, f.peak = true, 0
	f.delay = func(pos int) {
		if pos < 2 {
			f.waitPeak(4, 5*time.Second)
			return
		}
		select {
		case <-release:
		case <-time.After(10 * time.Second): // not cancelled
		}
	}
	c := bundleClient(t, srv)
	fw := watchFiles(c)
	dir := filepath.Join(t.TempDir(), "out")
	start := time.Now()
	saved, err := c.DownloadBundle(t.Context(), link, dir, nil)
	if took := time.Since(start); took > 7*time.Second {
		t.Errorf("took %v: the others were not stopped", took)
	}
	if !errors.Is(err, ErrManifestMismatch) || errors.Is(err, context.Canceled) || saved != nil {
		t.Errorf("saved %v, err = %v, want ErrManifestMismatch", saved, err)
	}
	if requests, _, peak := fw.counts(); requests != 4 || peak != 4 {
		t.Errorf("%d requests, %d at once, want 4 and 4", requests, peak)
	}
	checkNothingLeft(t, fw, dir)
}

// The others are cut off with half of their files here.
func TestDownloadBundle_FailureCancelsOthers(t *testing.T) {
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, mode, writeBundleFiles(t, "aaaa", "bbbb", "cccc", "dddd", "eeee", "ffff"))
		release := hangUntilCleanup(t)
		var stalled atomic.Int64
		f.missingAt = 2
		f.stall = func(int) {
			stalled.Add(1)
			select {
			case <-release:
			case <-time.After(10 * time.Second): // not cancelled
			}
		}
		f.delay = func(pos int) {
			for deadline := time.Now().Add(5 * time.Second); pos == 2 && stalled.Load() < 3 && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
		}
		c := bundleClient(t, srv)
		fw := watchFiles(c)
		dir := filepath.Join(t.TempDir(), "out")
		start := time.Now()
		saved, err := c.DownloadBundle(t.Context(), link, dir, nil)
		if took := time.Since(start); took > 7*time.Second {
			t.Errorf("took %v: the others were not stopped", took)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 404 || saved != nil {
			t.Errorf("mode %v: saved %v, err = %v, want the 404", mode, saved, err)
		}
		if requests, _, _ := fw.counts(); requests != 4 {
			t.Errorf("mode %v: %d requests, want 4", mode, requests)
		}
		checkNothingLeft(t, fw, dir)
	}
}

func TestDownloadBundle_Interrupt(t *testing.T) {
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, mode, writeBundleFiles(t, "aaaa", "bbbb", "cccc", "dddd", "eeee", "ffff"))
		release := hangUntilCleanup(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var stalled, cancelled atomic.Int64
		f.stall = func(int) {
			if stalled.Add(1) == 4 {
				cancelled.Store(time.Now().UnixNano())
				cancel()
			}
			select {
			case <-release:
			case <-time.After(10 * time.Second): // not four at once, or not cancelled
			}
		}
		c := bundleClient(t, srv)
		fw := watchFiles(c)
		dir := filepath.Join(t.TempDir(), "out")
		saved, err := c.DownloadBundle(ctx, link, dir, nil)
		if _, _, peak := fw.counts(); peak != 4 {
			t.Fatalf("mode %v: %d files at once, want 4", mode, peak)
		}
		if took := time.Since(time.Unix(0, cancelled.Load())); took > 5*time.Second {
			t.Errorf("mode %v: returned %v after the interrupt", mode, took)
		}
		if !errors.Is(err, context.Canceled) || saved != nil {
			t.Errorf("mode %v: saved %v, err = %v, want context.Canceled", mode, saved, err)
		}
		checkNothingLeft(t, fw, dir)
	}
}

func TestDownloadBundle_RetriesShortWait(t *testing.T) {
	waits := noShortWaits(t)
	f, srv := newBundleFake(t, bundleTestConfig)
	contents := []string{"a", "b", "c"}
	link := uploadedLink(t, srv, EncryptAlways, writeBundleFiles(t, contents...))
	f.busyAt = map[int]int{1: 1}
	c := bundleClient(t, srv)
	fw := watchFiles(c)
	dir := filepath.Join(t.TempDir(), "out")
	saved, err := c.DownloadBundle(t.Context(), link, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkSaved(t, saved, dir, []string{"file0.txt", "file1.txt", "file2.txt"}, contents)
	// If another file was still being transferred, a second wait follows.
	if requests, _, _ := fw.counts(); requests != 4 || len(waits()) == 0 || waits()[0] != time.Second {
		t.Errorf("%d requests, waits %v, want 4 and first one of 1s", requests, waits())
	}
}

func TestDownloadBundle_WrongPasswordAsksOnce(t *testing.T) {
	for _, password := range []string{"wrong", ""} {
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, EncryptNever, writeBundleFiles(t, "a", "b", "c", "d"))
		f.password, f.peak = "right", 0
		f.delay = func(int) { f.waitPeak(4, 500*time.Millisecond) } // time for more to arrive
		c := bundleClient(t, srv)
		fw := watchFiles(c)
		dir := filepath.Join(t.TempDir(), "out")
		_, err := c.DownloadBundle(t.Context(), link, dir, &DownloadOptions{Password: password})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 401 {
			t.Errorf("password %q: err = %v, want the 401", password, err)
		}
		if requests, _, _ := fw.counts(); requests != 1 {
			t.Errorf("password %q: %d file requests, want 1", password, requests)
		}
		checkNothingLeft(t, fw, dir)
	}
}

func TestDownloadBundle_PasswordFirstAlone(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	contents := []string{"zero", "one", "two", "three", "four", "five"}
	link := uploadedLink(t, srv, EncryptAlways, writeBundleFiles(t, contents...))
	c := bundleClient(t, srv)
	fw := watchFiles(c)
	f.password, f.peak = "right", 0
	var withFirst atomic.Int64
	f.delay = func(pos int) {
		if pos == 0 {
			f.waitPeak(2, 200*time.Millisecond) // time for another to arrive
			requests, _, _ := fw.counts()
			withFirst.Store(int64(requests))
			return
		}
		f.waitPeak(4, 5*time.Second)
	}
	dir := filepath.Join(t.TempDir(), "out")
	saved, err := c.DownloadBundle(t.Context(), link, dir, &DownloadOptions{Password: "right"})
	if err != nil {
		t.Fatal(err)
	}
	checkSaved(t, saved, dir, []string{"file0.txt", "file1.txt", "file2.txt", "file3.txt", "file4.txt", "file5.txt"}, contents)
	if _, _, peak := fw.counts(); withFirst.Load() != 1 || peak != 4 {
		t.Errorf("%d requests while the first file ran, then %d at once, want 1 and 4", withFirst.Load(), peak)
	}
}

// A file too big to decrypt is refused before any download is spent.
func TestDownloadBundle_TooLargeAsksNothing(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	link := uploadedLink(t, srv, EncryptAlways, writeBundleFiles(t, "a", "b", "c"))
	f.sizes = map[int]int64{2: maxEncryptedPayload + CiphertextOverhead + 1}
	c := bundleClient(t, srv)
	fw := watchFiles(c)
	if _, err := c.DownloadBundle(t.Context(), link, t.TempDir(), nil); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("err = %v, want ErrFileTooLarge", err)
	}
	if requests, _, _ := fw.counts(); requests != 0 {
		t.Errorf("%d file requests, want none", requests)
	}
}

func TestDownloadBundle_WrongReportedSize(t *testing.T) {
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		for _, diff := range []int64{-1, 1} {
			f, srv := newBundleFake(t, bundleTestConfig)
			// Big enough that one byte more could still be padding.
			big := strings.Repeat("x", 4000)
			link := uploadedLink(t, srv, mode, writeBundleFiles(t, big, big))
			f.sizes = map[int]int64{1: int64(len(f.members[1])) + diff}
			c := bundleClient(t, srv)
			fw := watchFiles(c)
			dir := filepath.Join(t.TempDir(), "out")
			if _, err := c.DownloadBundle(t.Context(), link, dir, nil); !errors.Is(err, ErrManifestMismatch) {
				t.Errorf("mode %v, %+d: err = %v, want ErrManifestMismatch", mode, diff, err)
			}
			checkNothingLeft(t, fw, dir)
		}
	}
}

// Files fetched side by side share the link, so each may take longer than the
// timeout for one request.
func TestDownloadBundle_SlowLinkOutlivesOldTimeout(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	link := uploadedLink(t, srv, EncryptNever, writeBundleFiles(t, "a", "b", "c", "d"))
	f.delay = func(int) { time.Sleep(2 * time.Second) }
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DownloadBundle(t.Context(), link, t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestOpenedMemory(t *testing.T) {
	const mb = 1 << 20
	for _, tt := range []struct{ size, want int64 }{
		{0, mb},
		{8 * mb, (21 + 1) * mb},
		{100 * mb, (262.5 + 1) * mb},
		{maxEncryptedPayload, (42<<10 + 1) * mb},
	} {
		if got := openedMemory(tt.size); got != tt.want {
			t.Errorf("openedMemory(%d) = %d, want %d", tt.size, got, tt.want)
		}
	}
}

// skipIfGrowingCopies skips a test that measures how much growing a slice
// allocates in a build (-race) that allocates each new piece twice.
func skipIfGrowingCopies(t *testing.T) {
	t.Helper()
	var piece []byte
	if testing.AllocsPerRun(1, func() { piece = append([]byte(nil), make([]byte, 1<<20)...) }) > 1 {
		t.Skip("this build (-race) allocates each piece twice")
	}
	runtime.KeepAlive(piece)
}

// openedMemory rests on how io.ReadAll, decryptBlob and unwrapPayload
// allocate, so this measures them. Nothing they allocate is given up before
// io.ReadAll returns.
func TestOpenedMemory_CoversAllocations(t *testing.T) {
	skipIfGrowingCopies(t)
	key := make([]byte, e2eKeyLength)
	buf := make([]byte, 16<<20)
	for size := 4 << 20; size < 16<<20; size += size / 16 {
		payload, err := wrapPayload("a.txt", buf[:size], true, 0)
		if err != nil {
			t.Fatal(err)
		}
		plain := make([]byte, e2eIVLength+len(payload), CiphertextOverhead+len(payload))
		copy(plain[e2eIVLength:], payload)
		sealed, err := sealInPlace(key, make([]byte, e2eIVLength), plain)
		if err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		blob, err := io.ReadAll(io.LimitReader(bytes.NewReader(sealed), int64(len(sealed))+1))
		if err != nil {
			t.Fatal(err)
		}
		pt, err := decryptBlob(key, blob)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unwrapPayload(pt); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		if got, limit := int64(after.TotalAlloc-before.TotalAlloc), openedMemory(int64(len(sealed))); got > limit {
			t.Errorf("%d bytes: allocated %d, more than %d", len(sealed), got, limit)
		}
	}
}

// Each file is stored in a little over 1 MB, so it takes under 4 MB to open:
// there is room for two in 9 MB. With no room for even one, each goes alone.
func TestDownloadBundle_MemoryCap(t *testing.T) {
	old := bundleMemoryCap
	t.Cleanup(func() { bundleMemoryCap = old })
	big := strings.Repeat("x", 1<<20)
	contents := []string{big, big, big, big, big, big}
	f, srv := newBundleFake(t, bundleTestConfig)
	link := uploadedLink(t, srv, EncryptAlways, writeBundleFiles(t, contents...))
	for _, tt := range []struct {
		cap  int64
		want int
	}{{9 << 20, 2}, {1, 1}} {
		bundleMemoryCap = tt.cap
		f.mu.Lock()
		f.peak = 0
		f.mu.Unlock()
		f.delay = func(int) {
			f.waitPeak(tt.want, 5*time.Second)
			time.Sleep(200 * time.Millisecond) // long enough for one more to arrive
		}
		c := bundleClient(t, srv)
		fw := watchFiles(c)
		saved, err := c.DownloadBundle(t.Context(), link, t.TempDir(), nil)
		if err != nil || len(saved) != len(contents) {
			t.Fatalf("saved %v, err = %v", saved, err)
		}
		if _, _, peak := fw.counts(); peak != tt.want {
			t.Errorf("cap %d: %d files at once, want %d", tt.cap, peak, tt.want)
		}
	}
}

// With room for one file, the next may be asked for only when the one before
// is decrypted and written, not as soon as it has arrived.
func TestDownloadBundle_MemoryHeldUntilWritten(t *testing.T) {
	old := bundleMemoryCap
	t.Cleanup(func() { bundleMemoryCap = old })
	big := strings.Repeat("x", 8<<20) // takes a while to decrypt
	contents := []string{big, big, big, big}
	f, srv := newBundleFake(t, bundleTestConfig)
	link := uploadedLink(t, srv, EncryptAlways, writeBundleFiles(t, contents...))
	bundleMemoryCap = openedMemory(int64(len(f.members[0]))) * 3 / 2

	dir := filepath.Join(t.TempDir(), "out")
	var mu sync.Mutex
	var asked []int
	f.delay = func(pos int) {
		mu.Lock()
		defer mu.Unlock()
		for _, before := range asked {
			staged, _ := filepath.Glob(filepath.Join(dir, ".safeshare-bundle-*", strconv.Itoa(before)))
			var size int64
			if len(staged) == 1 {
				if info, err := os.Stat(staged[0]); err == nil {
					size = info.Size()
				}
			}
			if size != int64(len(big)) {
				t.Errorf("file %d was asked for with %d of %d bytes of file %d written", pos, size, len(big), before)
			}
		}
		asked = append(asked, pos)
	}
	saved, err := bundleClient(t, srv).DownloadBundle(t.Context(), link, dir, nil)
	if err != nil || len(saved) != len(contents) {
		t.Fatalf("saved %v, err = %v", saved, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != len(contents) {
		t.Errorf("files asked for: %v, want each once", asked)
	}
}

// slowWaits makes each wait before a retry short, but not instant.
func slowWaits(t *testing.T) {
	old := shortWaitAfter
	t.Cleanup(func() { shortWaitAfter = old })
	shortWaitAfter = func(time.Duration) <-chan time.Time { return time.After(100 * time.Millisecond) }
}

// The server serves two files at once and refuses the others far more often
// than a file alone may ask again.
func TestDownloadBundle_BusyWhileOthersTransfer(t *testing.T) {
	contents := []string{"zero", "one!", "two!", "three", "four", "five"}
	names := []string{"file0.txt", "file1.txt", "file2.txt", "file3.txt", "file4.txt", "file5.txt"}
	for _, mode := range []EncryptMode{EncryptNever, EncryptAlways} {
		slowWaits(t)
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, mode, writeBundleFiles(t, contents...))
		f.slots = 2
		// Hold each file until another was refused five times meanwhile, or
		// none is left to refuse.
		var served atomic.Int32
		f.stall = func(int) {
			served.Add(1)
			f.mu.Lock()
			before := maps.Clone(f.refused)
			f.mu.Unlock()
			for deadline := time.Now().Add(20 * time.Second); int(served.Load()) < len(contents); time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Error("no file was refused five times while another was held")
					return
				}
				f.mu.Lock()
				often := false
				for pos, n := range f.refused {
					often = often || n-before[pos] >= 5
				}
				f.mu.Unlock()
				if often {
					return
				}
			}
		}
		dir := filepath.Join(t.TempDir(), "out")
		saved, err := bundleClient(t, srv).DownloadBundle(t.Context(), link, dir, nil)
		if err != nil {
			t.Fatalf("mode %v: %v", mode, err)
		}
		checkSaved(t, saved, dir, names, contents)
	}
}

func TestDownloadBundle_AlwaysBusy(t *testing.T) {
	noShortWaits(t)
	f, srv := newBundleFake(t, bundleTestConfig)
	link := uploadedLink(t, srv, EncryptNever, writeBundleFiles(t, "a", "b", "c", "d", "e"))
	const plenty = 1000
	f.busyAt = map[int]int{0: plenty, 1: plenty, 2: plenty, 3: plenty, 4: plenty}
	_, err := bundleClient(t, srv).DownloadBundle(t.Context(), link, t.TempDir(), nil)
	if !errors.Is(err, ErrRateLimit) {
		t.Errorf("err = %v, want ErrRateLimit", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	most := 0
	for _, left := range f.busyAt {
		most = max(most, plenty-left)
	}
	if most != 4 {
		t.Errorf("up to %d requests for one file, want 4", most)
	}
}

// Interrupted while one file is transferred and another waits to ask again.
func TestDownloadBundle_InterruptWhileBusy(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	link := uploadedLink(t, srv, EncryptNever, writeBundleFiles(t, "aaaa", "bbbb"))
	release := hangUntilCleanup(t)
	stalled := make(chan struct{})
	f.stall = func(int) {
		close(stalled)
		<-release
	}
	f.busyAt = map[int]int{1: 1000}
	f.delay = func(pos int) {
		if pos == 1 {
			<-stalled
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	old := shortWaitAfter
	t.Cleanup(func() { shortWaitAfter = old })
	shortWaitAfter = func(time.Duration) <-chan time.Time {
		cancel()
		return nil // never fires
	}
	done := make(chan error, 1)
	go func() {
		_, err := bundleClient(t, srv).DownloadBundle(ctx, link, t.TempDir(), nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(20 * time.Second):
		t.Error("still waiting after the interrupt")
	}
}

// One file is still being sent while the server refuses to put the other
// together, more often than a file alone may ask again.
func TestUploadBundle_AssemblyBusyWhileOthersSend(t *testing.T) {
	cfg := maps.Clone(bundleTestConfig)
	cfg["chunked_upload_threshold"] = 1000
	big := strings.Repeat("x", 2500)
	for _, slow := range []string{big, "small"} {
		noShortWaits(t)
		f, srv := newBundleFake(t, cfg)
		f.busy, f.busyHeader = 6, "1"
		f.delay = func(pos int) {
			for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
				f.mu.Lock()
				completes := f.completes
				f.mu.Unlock()
				if completes >= 6 || pos == 1 && f.heldIs(2) {
					return
				}
			}
		}
		contents := []string{slow, big}
		res, err := bundleClient(t, srv).UploadBundle(t.Context(), writeBundleFiles(t, contents...), &UploadOptions{Encrypt: EncryptNever})
		if err != nil {
			t.Fatalf("with a file of %d bytes being sent: %v", len(slow), err)
		}
		checkBundleContents(t, f, res, contents)
	}
}

// within fails the test if f takes unreasonably long, as in an endless loop.
func within(t *testing.T, limit time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("not done after %v", limit)
	}
}

// serverNames makes the server report these names for a plain bundle's files.
func (f *bundleFake) serverNames(names ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, name := range names {
		f.names[i] = name
	}
}

func TestDownloadBundle_LongNames(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }
	for _, tt := range []struct{ what, name, first, second string }{
		{"short extension", a(251) + ".txt", a(251) + ".txt", a(247) + " (2).txt"},
		{"two-byte letters", strings.Repeat("é", 125) + ".text", strings.Repeat("é", 125) + ".text", strings.Repeat("é", 123) + " (2).text"},
		{"long extension", "b." + a(253), "b." + a(253), "b." + a(249) + " (2)"},
		{"no extension", a(255), a(255), a(251) + " (2)"},
		{"almost full", a(249) + ".txt", a(249) + ".txt", a(247) + " (2).txt"},
		{"device name", "CON." + a(251), "_CON." + a(250), "_CON." + a(246) + " (2)"},
	} {
		t.Run(tt.what, func(t *testing.T) {
			f, srv := newBundleFake(t, bundleTestConfig)
			link := uploadedLink(t, srv, EncryptNever, writeBundleFiles(t, "one", "two"))
			f.serverNames(tt.name, tt.name)
			c := bundleClient(t, srv)
			for _, overwrite := range []bool{false, true} {
				within(t, 20*time.Second, func() {
					dir := filepath.Join(t.TempDir(), "out")
					saved, err := c.DownloadBundle(t.Context(), link, dir, &DownloadOptions{Overwrite: overwrite})
					if err != nil {
						t.Errorf("overwrite %v: %v", overwrite, err)
						return
					}
					for i, want := range []string{tt.first, tt.second} {
						if got := filepath.Base(saved[i]); got != want {
							t.Errorf("overwrite %v: file %d saved as %q (%d bytes), want %q", overwrite, i, got, len(got), want)
						}
						if got, err := os.ReadFile(saved[i]); err != nil || string(got) != []string{"one", "two"}[i] {
							t.Errorf("overwrite %v: file %d = %q, %v", overwrite, i, got, err)
						}
					}
				})
			}

			// The first name is already in the folder.
			f.serverNames(tt.name, "other.txt")
			within(t, 20*time.Second, func() {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, tt.first), []byte("mine"), 0o600); err != nil {
					t.Error(err)
					return
				}
				saved, err := c.DownloadBundle(t.Context(), link, dir, nil)
				if err != nil {
					t.Error(err)
					return
				}
				if got := filepath.Base(saved[0]); got != tt.second {
					t.Errorf("saved as %q, want %q", got, tt.second)
				}
				if got, _ := os.ReadFile(filepath.Join(dir, tt.first)); string(got) != "mine" {
					t.Errorf("the file already there now holds %q", got)
				}
			})
		})
	}
}

func TestFreeBundleName_Error(t *testing.T) {
	within(t, 20*time.Second, func() {
		if path, err := freeBundleName(t.TempDir(), strings.Repeat("a", 300), nil); err == nil {
			t.Errorf("got %q for a name no file can have, want an error", path)
		}
	})
}

// On some file systems these names are the same file.
func TestDownloadBundle_NamesDifferInCase(t *testing.T) {
	contents := []string{"one", "two", "three", "four", "five"}
	for _, overwrite := range []bool{false, true} {
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, EncryptNever, writeBundleFiles(t, contents...))
		f.serverNames("Photo.txt", "photo.TXT", "PHOTO (2).txt", "σ.txt", "ς.txt")
		dir := filepath.Join(t.TempDir(), "out")
		saved, err := bundleClient(t, srv).DownloadBundle(t.Context(), link, dir, &DownloadOptions{Overwrite: overwrite})
		if err != nil {
			t.Fatal(err)
		}
		checkSaved(t, saved, dir, []string{"Photo.txt", "photo (2).TXT", "PHOTO (2) (2).txt", "σ.txt", "ς (2).txt"}, contents)
	}
}

func TestDownloadBundle_ErrorNamesFile(t *testing.T) {
	for _, tt := range []struct {
		what   string
		mode   EncryptMode
		break_ func(f *bundleFake)
		want   string
		is     error
	}{
		{"refused", EncryptNever, func(f *bundleFake) { f.missingAt = 1 }, "downloading file 1: ", ErrNotFound},
		{"plain size", EncryptNever, func(f *bundleFake) { f.sizes = map[int]int64{1: 3} }, "downloading file 1: ", ErrManifestMismatch},
		{"sealed size", EncryptAlways, func(f *bundleFake) { f.sizes = map[int]int64{1: 3} }, "downloading file 1: ", ErrManifestMismatch},
		{"contents", EncryptAlways, func(f *bundleFake) { f.members[1][20] ^= 1 }, "downloading file 1: ", ErrManifestMismatch},
		{"password", EncryptNever, func(f *bundleFake) { f.password = "right" }, "downloading file 0: ", ErrPasswordRequired},
		{"after the password", EncryptNever, func(f *bundleFake) { f.password, f.missingAt = "ok", 1 }, "downloading file 1: ", ErrNotFound},
	} {
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, tt.mode, writeBundleFiles(t, "aaaa", "bbbb"))
		tt.break_(f)
		_, err := bundleClient(t, srv).DownloadBundle(t.Context(), link, t.TempDir(), &DownloadOptions{Password: "ok"})
		if err == nil || !strings.HasPrefix(err.Error(), tt.want) || strings.Count(err.Error(), "file "+tt.want[17:18]) != 1 || !errors.Is(err, tt.is) {
			t.Errorf("%s: err = %v, want %q once and %v", tt.what, err, tt.want, tt.is)
		}
	}
}

// Every way the SDK and the web app pack a file must fit, and the longest one
// fits exactly.
func TestMaxStoredSize(t *testing.T) {
	long := strings.Repeat("n", maxFilenameBytes)
	check := func(size int64) {
		t.Helper()
		most := maxStoredSize(size)
		for _, p := range []struct {
			what, name string
			pad        bool
		}{{"SF02", long, true}, {"SF02 without a name", "", true}, {"SF01", long, false}, {"raw", "", false}} {
			l, err := framePayload(p.name, size, p.pad, 0)
			if err != nil {
				t.Fatal(err)
			}
			if stored := l.total + CiphertextOverhead; stored > most {
				t.Errorf("%s: %d bytes are stored as %d, over the limit of %d", p.what, size, stored, most)
			} else if p.pad && p.name != "" && stored != most {
				t.Errorf("%s: %d bytes are stored as %d, the limit is %d", p.what, size, stored, most)
			}
		}
	}
	for size := int64(0); size < 20000; size++ {
		check(size)
	}
	for size := int64(20000); size <= maxEncryptedPayload; size += size / 7 {
		for d := int64(-1); d <= 1; d++ {
			check(size + d)
		}
	}
	for _, size := range []int64{maxEncryptedPayload, 1<<63 - 1} {
		if got := maxStoredSize(size); got < maxEncryptedPayload+CiphertextOverhead {
			t.Errorf("maxStoredSize(%d) = %d, below what may be downloaded", size, got)
		}
	}
}

// A size the sender's file can't have is refused before any download is spent.
func TestDownloadBundle_ImpossibleSizeAsksNothing(t *testing.T) {
	content := strings.Repeat("x", 100000)
	most := maxStoredSize(int64(len(content)))
	for _, tt := range []struct {
		size  int64
		asked bool
	}{{most, true}, {most + 1, false}} {
		f, srv := newBundleFake(t, bundleTestConfig)
		link := uploadedLink(t, srv, EncryptAlways, writeBundleFiles(t, "a", content))
		f.sizes = map[int]int64{1: tt.size}
		c := bundleClient(t, srv)
		fw := watchFiles(c)
		if _, err := c.DownloadBundle(t.Context(), link, t.TempDir(), nil); !errors.Is(err, ErrManifestMismatch) {
			t.Errorf("size %d: err = %v, want ErrManifestMismatch", tt.size, err)
		}
		if requests, _, _ := fw.counts(); (requests > 0) != tt.asked {
			t.Errorf("size %d: %d file requests, want any: %v", tt.size, requests, tt.asked)
		}
	}
}

// A file that changes while it is uploaded must still match the manifest.
func TestUploadBundle_ManifestMatchesWhatIsSent(t *testing.T) {
	f, srv := newBundleFake(t, bundleTestConfig)
	path := writeBundleFiles(t, strings.Repeat("x", 1<<20))[0]
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				file.WriteAt([]byte{byte(i)}, 0)
			}
		}
	}()
	paths := make([]string, 16)
	for i := range paths {
		paths[i] = path
	}
	res, err := bundleClient(t, srv).UploadBundle(t.Context(), paths, &UploadOptions{Encrypt: EncryptAlways})
	close(stop)
	<-stopped
	if err != nil {
		t.Fatal(err)
	}
	m, err := OpenManifest(res.EncryptionKey, f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := decodeKey(res.EncryptionKey)
	for i := range paths {
		pt, err := decryptBlob(key, f.members[i])
		if err != nil {
			t.Fatal(err)
		}
		df, err := unwrapDownload(pt, f.names[i])
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(df.Data); hex.EncodeToString(sum[:]) != m.Files[i].SHA256 {
			t.Errorf("file %d is not the one in the manifest", i)
		}
	}
}

// No server allows more than 100 files, so a longer list is refused.
func TestDownloadBundle_TooManyFiles(t *testing.T) {
	for _, n := range []int{maxBundleFiles, maxBundleFiles + 1} {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/info") {
				requests.Add(1)
				io.WriteString(w, "x")
				return
			}
			files := []map[string]any{}
			for i := range n {
				files = append(files, map[string]any{"position": i, "original_filename": fmt.Sprintf("%d.txt", i), "file_size": 1, "download_available": true})
			}
			json.NewEncoder(w).Encode(map[string]any{"bundle_code": fakeBundleCode, "file_count": n, "files": files})
		}))
		t.Cleanup(srv.Close)
		saved, err := bundleClient(t, srv).DownloadBundle(t.Context(), &BundleLink{BaseURL: srv.URL, BundleCode: fakeBundleCode}, t.TempDir(), nil)
		if n <= maxBundleFiles {
			if err != nil || len(saved) != n {
				t.Errorf("%d files: saved %d, err = %v", n, len(saved), err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "listed 101 files") || requests.Load() != 0 {
			t.Errorf("%d files: %d file requests, err = %v, want none and a refusal", n, requests.Load(), err)
		}
	}
}

// A hard link stands in for a file system that takes two names for one.
func TestBundlePath(t *testing.T) {
	dir := t.TempDir()
	saved := filepath.Join(dir, "saved.txt")
	for _, path := range []string{saved, filepath.Join(dir, "other.txt")} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(saved, filepath.Join(dir, "same.txt")); err != nil {
		t.Skip("no hard links here: ", err)
	}
	fi, err := os.Lstat(saved)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name      string
		overwrite bool
		want      string
	}{
		{"same.txt", true, "same (2).txt"},
		{"SAVED.txt", true, "SAVED (2).txt"},
		{"other.txt", true, "other.txt"},
		{"other.txt", false, "other (2).txt"},
		{"new.txt", true, "new.txt"},
		{"new.txt", false, "new.txt"},
	} {
		path, err := bundlePath(dir, tt.name, tt.overwrite, map[string]bool{"saved.txt": true}, []os.FileInfo{fi})
		if err != nil || path != filepath.Join(dir, tt.want) {
			t.Errorf("%s, overwrite %v: %s, %v, want %s", tt.name, tt.overwrite, filepath.Base(path), err, tt.want)
		}
	}
}
