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
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// bundleUploadTokenHeader carries the token that lets this client add files
// to, publish, or delete the draft bundle it created.
const bundleUploadTokenHeader = "X-Bundle-Upload-Token"

// bundleMember marks an upload as a file joining a draft bundle.
type bundleMember struct {
	id       int64
	position int
	token    string
}

// withHeader returns h plus the bundle token header (h unchanged for a nil member).
func (m *bundleMember) withHeader(h http.Header) http.Header {
	if m == nil {
		return h
	}
	out := http.Header{}
	for k, v := range h {
		out[k] = v
	}
	out.Set(bundleUploadTokenHeader, m.token)
	return out
}

// BundleFile describes one file of an uploaded bundle.
type BundleFile struct {
	// Position is the file's place in the bundle, from 0.
	Position int `json:"position"`
	// Name is the local file name.
	Name string `json:"name"`
	// Size is the local (plaintext) size in bytes.
	Size int64 `json:"size"`
}

// BundleResult is the result of UploadBundle.
type BundleResult struct {
	BundleCode string `json:"bundle_code"`
	// BundleURL is the link to the bundle. For an encrypted bundle it
	// contains the key: treat it as a secret.
	BundleURL         string       `json:"-"`
	ExpiresAt         *time.Time   `json:"expires_at"`
	DownloadLimit     *int         `json:"download_limit"` // per file; nil = unlimited
	PasswordProtected bool         `json:"password_protected"`
	Encrypted         bool         `json:"encrypted"`
	EncryptionKey     string       `json:"-"`
	Files             []BundleFile `json:"files"`
}

// BundleUploadError reports which file stopped a bundle upload. The draft
// bundle is deleted, so no link to a partial bundle exists.
type BundleUploadError struct {
	Path     string
	Position int
	Err      error
}

func (e *BundleUploadError) Error() string {
	return fmt.Sprintf("uploading %s: %v", e.Path, e.Err)
}

func (e *BundleUploadError) Unwrap() error { return e.Err }

type apiBundleCreateResponse struct {
	BundleID    int64     `json:"bundle_id"`
	BundleCode  string    `json:"bundle_code"`
	UploadToken string    `json:"upload_token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type apiBundleResponse struct {
	BundleCode   string    `json:"bundle_code"`
	ExpiresAt    time.Time `json:"expires_at"`
	MaxDownloads *int      `json:"max_downloads"`
}

// UploadBundle uploads several files as one bundle: one code and one link
// for all of them. opts applies to the whole bundle (expiry, per-file
// download limit, password, encryption). Up to four files are sent at once,
// each with four times the client's request timeout. If the server is too busy
// to put a large file together (429 or 503 with a Retry-After of 1 to 10
// seconds), it is asked again after that long, up to 3 times. While another
// file of the bundle is being sent, retries don't count but come less often:
// each time one finishes being sent, the server is asked again for the file
// that has waited longest, once its Retry-After is over. It is also asked for
// one waiting file after 30 seconds, then after twice as long each time, up to
// 10 minutes; this doesn't start over. After progress by another file the count
// starts again.
//
// Encrypted files are held in memory while they are sent, and one below the
// server's chunk threshold is held twice. Plain files below that threshold are
// held once. All these wait their turn so that together they take at most
// about 512 MB; one that needs more than that is sent on its own. The process
// itself can use more, until Go frees the memory of finished files. Bigger
// plain files are read a chunk at a time.
//
// opts.OnProgress reports the bundle as a whole: BytesUploaded and TotalBytes
// are sums over all the files, and the chunk fields stay 0. Calls are made one
// at a time but on other goroutines, so a panic in OnProgress can't be
// recovered around UploadBundle.
//
// If any file fails, the others are stopped, the draft is deleted and a
// *BundleUploadError says which file; no link is returned.
func (c *Client) UploadBundle(ctx context.Context, paths []string, opts *UploadOptions) (*BundleResult, error) {
	if opts == nil {
		opts = &UploadOptions{}
	}
	if len(paths) == 0 {
		return nil, &ValidationError{Field: "paths", Message: "at least one file is required"}
	}

	type localFile struct {
		path, name string
		size       int64
	}
	files := make([]localFile, 0, len(paths))
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("resolving path: %w", err)
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, fmt.Errorf("getting file info: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, &ValidationError{Field: "paths", Message: p + " is not a regular file"}
		}
		name := filepath.Base(abs)
		if err := validateFilename(name); err != nil {
			return nil, err
		}
		files = append(files, localFile{path: abs, name: name, size: info.Size()})
	}

	cfg, err := c.GetConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting config: %w", err)
	}
	encrypt, err := shouldEncrypt(opts.Encrypt, cfg)
	if err != nil {
		return nil, err
	}
	var key string
	if encrypt {
		if key, err = GenerateEncryptionKey(); err != nil {
			return nil, err
		}
	}

	createBody := map[string]any{"file_count": len(files), "client_encrypted": encrypt}
	if opts.ExpiresInHours != nil {
		createBody["expires_in_hours"] = *opts.ExpiresInHours
	}
	if opts.DownloadLimit != nil {
		createBody["max_downloads"] = *opts.DownloadLimit
	}
	if opts.Password != "" {
		createBody["password"] = opts.Password
	}
	raw, _ := json.Marshal(createBody)
	resp, err := c.doRequest(ctx, http.MethodPost, "/api/bundles", bytes.NewReader(raw), "application/json", "", clientEncryptedHeader(encrypt))
	if err != nil {
		return nil, err
	}
	var draft apiBundleCreateResponse
	if err := handleResponse(resp, &draft); err != nil {
		return nil, err
	}
	if err := checkServerClaimCode(draft.BundleCode); err != nil {
		return nil, err
	}
	member := &bundleMember{id: draft.BundleID, token: draft.UploadToken}

	fail := func(i int, err error) (*BundleResult, error) {
		c.deleteDraftBundle(ctx, member)
		return nil, &BundleUploadError{Path: paths[i], Position: i, Err: err}
	}

	manifest := &BundleManifest{V: 1, Files: make([]ManifestFile, len(files))}
	result := &BundleResult{BundleCode: draft.BundleCode, Encrypted: encrypt, EncryptionKey: key, PasswordProtected: opts.Password != "",
		Files: make([]BundleFile, len(files))}
	sizes := make([]int64, len(files))
	for i, f := range files {
		result.Files[i] = BundleFile{Position: i, Name: f.name, Size: f.size}
		sizes[i] = f.size
	}
	var progress *bundleProgress
	if opts.OnProgress != nil {
		progress = newBundleProgress(sizes, opts.OnProgress)
	}

	sender := c.forBundle() // copies the config fetched above
	budget := newByteBudget(bundleMemoryCap)
	var sealing sync.Mutex // files are encrypted one at a time

	seal := func(ctx context.Context, i int, fileOpts *UploadOptions) (*sealedUpload, error) {
		f := files[i]
		sealing.Lock()
		defer sealing.Unlock()
		if err := ctx.Err(); err != nil { // stopped while waiting for the others
			return nil, err
		}
		sealed, err := sealForUpload(f.path, f.name, f.size, cfg, fileOpts)
		if err != nil {
			return nil, err
		}
		manifest.Files[i] = ManifestFile{Position: i, Name: f.name, Size: f.size, SHA256: sealed.sha256}
		return sealed, nil
	}

	failed, err := runBundle(ctx, len(files), func(ctx context.Context, i int) error {
		m := *member
		m.position = i
		fileOpts := *opts
		fileOpts.member, fileOpts.bundleKey = &m, key
		if progress != nil {
			fileOpts.OnProgress = progress.file(i)
		}

		f := files[i]
		src := fileSource(f.path, f.name, f.size)
		switch {
		case encrypt:
			release, err := budget.acquire(ctx, sealedMemory(f.size, cfg.ChunkUploadThreshold))
			if err != nil {
				return err
			}
			defer release()
			sealed, err := seal(ctx, i, &fileOpts)
			if err != nil {
				return err
			}
			if _, err := sender.sendSealed(ctx, sealed, cfg, &fileOpts); err != nil {
				return err
			}
		case f.size < cfg.ChunkUploadThreshold:
			release, err := budget.acquire(ctx, plainMemory(f.size))
			if err != nil {
				return err
			}
			defer release()
			if _, err := sender.uploadSimple(ctx, src, &fileOpts, false); err != nil {
				return err
			}
		default:
			if _, err := sender.uploadChunked(ctx, src, &fileOpts, false); err != nil {
				return err
			}
		}
		if progress != nil {
			progress.done(i)
		}
		return nil
	})
	if err != nil {
		return fail(failed, err)
	}

	publishBody := map[string]string{}
	if encrypt {
		sealed, err := SealManifest(key, manifest)
		if err != nil {
			return fail(len(files)-1, err)
		}
		publishBody["encrypted_manifest"] = base64.StdEncoding.EncodeToString(sealed)
	}
	raw, _ = json.Marshal(publishBody)
	resp, err = c.doRequest(ctx, http.MethodPost, "/api/bundles/"+strconv.FormatInt(draft.BundleID, 10)+"/publish",
		bytes.NewReader(raw), "application/json", "", member.withHeader(nil))
	if err != nil {
		return fail(len(files)-1, err)
	}
	var published apiBundleResponse
	if err := handleResponse(resp, &published); err != nil {
		return fail(len(files)-1, err)
	}

	result.ExpiresAt = &published.ExpiresAt
	result.DownloadLimit = published.MaxDownloads
	result.BundleURL = BuildBundleURL(c.baseURL, draft.BundleCode, key)
	return result, nil
}

// sealedMemory is about how much memory encrypting and sending a file of this
// size takes: the file with its padding (at most an eighth more) and framing.
// A file below the chunk threshold may be sent in one request, whose form
// holds a second copy.
func sealedMemory(size, chunkThreshold int64) int64 {
	n := size + size/8 + 1<<20
	if size < chunkThreshold {
		n *= 2
	}
	return n
}

// plainMemory is about how much memory sending a file of this size in one
// request takes: the file and the form around it.
func plainMemory(size int64) int64 {
	return size + 1<<20
}

// bundleProgress adds up the progress of a bundle's files, which are sent side
// by side, and reports the sum when it grows, one call at a time.
type bundleProgress struct {
	onProgress func(UploadProgress)
	sizes      []int64
	total      int64

	mu       sync.Mutex // held during onProgress
	sent     []int64    // per file, of sizes
	reported int64      // last sum reported
}

func newBundleProgress(sizes []int64, onProgress func(UploadProgress)) *bundleProgress {
	p := &bundleProgress{onProgress: onProgress, sizes: sizes, sent: make([]int64, len(sizes)), reported: -1}
	for _, size := range sizes {
		p.total += size
	}
	return p
}

// file returns the OnProgress for uploading file i. What is sent may be bigger
// than the file (encrypted, padded), so only the fraction counts.
func (p *bundleProgress) file(i int) func(UploadProgress) {
	return func(u UploadProgress) {
		if u.TotalBytes <= 0 {
			p.report(i, p.sizes[i])
			return
		}
		p.report(i, int64(float64(u.BytesUploaded)/float64(u.TotalBytes)*float64(p.sizes[i])))
	}
}

// done counts file i in full.
func (p *bundleProgress) done(i int) {
	p.report(i, p.sizes[i])
}

func (p *bundleProgress) report(i int, sent int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sent[i] = max(p.sent[i], min(sent, p.sizes[i]))
	var sum int64
	for _, n := range p.sent {
		sum += n
	}
	if sum <= p.reported {
		return
	}
	p.reported = sum
	percentage := 100
	if p.total > 0 {
		percentage = int(float64(sum) / float64(p.total) * 100)
	}
	p.onProgress(UploadProgress{BytesUploaded: sum, TotalBytes: p.total, Percentage: percentage})
}

// deleteDraftBundle discards a draft after a failed upload, best effort,
// even if ctx was cancelled.
func (c *Client) deleteDraftBundle(ctx context.Context, m *bundleMember) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	resp, err := c.doRequest(dctx, http.MethodDelete, "/api/bundles/"+strconv.FormatInt(m.id, 10), nil, "", "", m.withHeader(nil))
	if err == nil {
		resp.Body.Close()
	}
}

// BundleInfoFile describes one file of a bundle as the server reports it.
type BundleInfoFile struct {
	Position          int    `json:"position"`
	Name              string `json:"original_filename"` // "encrypted.bin" when the real name is inside an encrypted file
	Size              int64  `json:"file_size"`         // stored size (ciphertext for encrypted bundles)
	MimeType          string `json:"mime_type"`
	SHA256            string `json:"sha256_hash,omitempty"`
	DownloadAvailable bool   `json:"download_available"`
}

// BundleInfo is what GetBundleInfo returns.
type BundleInfo struct {
	BundleCode        string           `json:"bundle_code"`
	ExpiresAt         time.Time        `json:"expires_at"`
	FileCount         int              `json:"file_count"`
	MaxDownloads      *int             `json:"max_downloads"`
	PasswordRequired  bool             `json:"password_required"`
	ClientEncrypted   bool             `json:"client_encrypted"`
	EncryptedManifest []byte           `json:"encrypted_manifest,omitempty"`
	Files             []BundleInfoFile `json:"files"`
}

// maxBundleFiles is the most files a server can allow in a bundle
// (MAX_FILES_PER_BUNDLE).
const maxBundleFiles = 100

// GetBundleInfo returns a bundle's settings and file list. It needs no password.
// A list of more than 100 files, the most a server can allow, is refused.
func (c *Client) GetBundleInfo(ctx context.Context, bundleCode string) (*BundleInfo, error) {
	if err := validateClaimCode(bundleCode); err != nil {
		return nil, err
	}
	resp, err := c.request(ctx, http.MethodGet, "/api/bundle/"+bundleCode+"/info", nil, "")
	if err != nil {
		return nil, err
	}
	var info BundleInfo
	if err := handleResponse(resp, &info); err != nil {
		return nil, err
	}
	if info.FileCount != len(info.Files) {
		return nil, fmt.Errorf("%w: the server listed %d of %d files", ErrManifestMismatch, len(info.Files), info.FileCount)
	}
	if len(info.Files) > maxBundleFiles {
		return nil, fmt.Errorf("the server listed %d files, more than the %d a bundle can have", len(info.Files), maxBundleFiles)
	}
	for i, f := range info.Files {
		if f.Position != i || f.Size < 0 {
			return nil, fmt.Errorf("%w: the server's file list is malformed", ErrManifestMismatch)
		}
	}
	return &info, nil
}

// DownloadBundle downloads every file of a bundle into dir (created if
// needed, mode 0700) and returns the saved paths in bundle order. For an
// encrypted bundle (link.Key set) each file is decrypted and checked
// against the bundle's encrypted manifest — count, order, name, size and
// SHA-256 — and if anything differs nothing is saved and the error wraps
// ErrManifestMismatch. Existing files are not overwritten unless
// opts.Overwrite; a " (n)" suffix is added instead. A second file of the bundle
// with the same name gets one even with opts.Overwrite. A bundle that lists more
// than 100 files is refused.
//
// Up to four files are fetched at once, each with four times the client's
// request timeout. With a password, the first file is fetched alone, so a
// wrong password is tried once. If the server answers a file's request with
// 429 or 503 and a Retry-After of 1 to 10 seconds, it is asked again after
// that long, up to 3 times. While another file is being transferred, retries
// don't count but come less often: each time one finishes, the file that has
// waited longest is asked for again, once its Retry-After is over. One waiting
// file is also asked for again after 30 seconds, then after twice as long each
// time, up to 10 minutes; this doesn't start over. After progress by another
// file the count starts again. Refused requests count against the server's
// hourly limit too, so a large bundle on a busy server can still reach it.
//
// If any download fails, the others are stopped and nothing is saved, but each
// file that was requested may have used up a download.
//
// Plain files are streamed to disk. Encrypted files are held in memory until
// they are checked and written, up to about 2.6 times their size each and
// about 512 MB together; one that needs more than that is fetched on its own.
// The process itself can use more, until Go frees the memory of finished files.
func (c *Client) DownloadBundle(ctx context.Context, link *BundleLink, dir string, opts *DownloadOptions) ([]string, error) {
	if opts == nil {
		opts = &DownloadOptions{}
	}
	if link == nil {
		return nil, &ValidationError{Field: "link", Message: "is required"}
	}
	info, err := c.GetBundleInfo(ctx, link.BundleCode)
	if err != nil {
		return nil, err
	}

	var rawKey []byte
	var manifest *BundleManifest
	if link.Key != "" && !info.ClientEncrypted {
		// The link's key says the sender encrypted this bundle; a server that
		// claims otherwise would have its files saved unchecked.
		return nil, fmt.Errorf("%w: the link has a key but the server says the bundle is not encrypted", ErrManifestMismatch)
	}
	if info.ClientEncrypted {
		if link.Key == "" {
			return nil, &ValidationError{Field: "link", Message: "is for an end-to-end encrypted bundle but has no key"}
		}
		if rawKey, err = decodeKey(link.Key); err != nil {
			return nil, err
		}
		defer clear(rawKey)
		if manifest, err = OpenManifest(link.Key, info.EncryptedManifest); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrManifestMismatch, err)
		}
		if len(manifest.Files) != len(info.Files) {
			return nil, fmt.Errorf("%w: the bundle should hold %d files but the server lists %d", ErrManifestMismatch, len(manifest.Files), len(info.Files))
		}
		for i, f := range info.Files {
			if f.Size > maxEncryptedPayload+CiphertextOverhead {
				return nil, fmt.Errorf("%w: file %d is %d bytes; decrypting holds each file in memory", ErrFileTooLarge, i, f.Size)
			}
			if most := maxStoredSize(manifest.Files[i].Size); f.Size > most {
				return nil, fmt.Errorf("%w: the server reports %d bytes for file %d, which can't take more than %d", ErrManifestMismatch, f.Size, i, most)
			}
		}
	}

	// Check the destination before fetching anything: a fetch may spend a
	// download. Files are written to a staging directory inside dir as they
	// arrive and moved into place only once every file is here and checked.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating %s: %w", dir, err)
	}
	staging, err := os.MkdirTemp(dir, ".safeshare-bundle-")
	if err != nil {
		return nil, fmt.Errorf("preparing %s: %w", dir, err)
	}
	defer os.RemoveAll(staging)

	stagePath := func(i int) string { return filepath.Join(staging, strconv.Itoa(i)) }
	getter := c.forBundle()
	get := func(ctx context.Context, i int) (*http.Response, error) {
		return getter.getBundleFile(ctx, "/api/bundle/"+link.BundleCode+"/files/"+strconv.Itoa(i), opts.Password)
	}

	fetchPlain := func(ctx context.Context, i int) error {
		resp, err := get(ctx, i)
		if err != nil {
			return err
		}
		// Stream it to disk, never more than the reported size.
		received := getter.transfers.start()
		limit := info.Files[i].Size
		n, err := writeLimited(stagePath(i), resp.Body, limit)
		resp.Body.Close()
		received()
		if err != nil {
			return err
		}
		if n != limit {
			return fmt.Errorf("%w: it is %d bytes but the server reported %d", ErrManifestMismatch, n, limit)
		}
		return nil
	}

	fetchEncrypted := func(ctx context.Context, i int) error {
		resp, err := get(ctx, i)
		if err != nil {
			return err
		}
		received := getter.transfers.start()
		limit := info.Files[i].Size
		blob, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		received()
		if err != nil {
			return err
		}
		if int64(len(blob)) != limit {
			return fmt.Errorf("%w: it is %d bytes but the server reported %d", ErrManifestMismatch, len(blob), limit)
		}
		pt, err := decryptBlob(rawKey, blob)
		if err != nil {
			return fmt.Errorf("%w: it does not decrypt with the bundle key", ErrManifestMismatch)
		}
		// The name is checked only when it travelled inside the encrypted
		// payload; a name left visible was cleaned up by the server, and the
		// manifest (encrypted, authenticated) holds the real one. Content is
		// always checked by size and SHA-256.
		data, payloadName := pt, ""
		if info.Files[i].Name == EncryptedFilename || hasPaddedPayloadMagic(pt) {
			p, err := unwrapPayload(pt)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrManifestMismatch, err)
			}
			data, payloadName = p.data, p.filename
		}
		want := manifest.Files[i]
		sum := sha256.Sum256(data)
		if (payloadName != "" && payloadName != want.Name) || int64(len(data)) != want.Size || hex.EncodeToString(sum[:]) != want.SHA256 {
			return fmt.Errorf("%w: it is not the file the sender put there", ErrManifestMismatch)
		}
		return writeNewFile(stagePath(i), data, false)
	}

	budget := newByteBudget(bundleMemoryCap)
	fetch := func(ctx context.Context, i int) error {
		if manifest == nil {
			return fetchPlain(ctx, i)
		}
		release, err := budget.acquire(ctx, openedMemory(info.Files[i].Size))
		if err != nil {
			return err
		}
		defer release()
		return fetchEncrypted(ctx, i)
	}

	// With a password the first file goes alone, so a wrong one is tried once.
	first := 0
	if (opts.Password != "" || info.PasswordRequired) && len(info.Files) > 0 {
		first = 1
		if _, err := runBundle(ctx, 1, fetch); err != nil {
			return nil, fmt.Errorf("downloading file 0: %w", err)
		}
	}
	if i, err := runBundle(ctx, len(info.Files)-first, func(ctx context.Context, i int) error {
		return fetch(ctx, first+i)
	}); err != nil {
		return nil, fmt.Errorf("downloading file %d: %w", first+i, err)
	}

	// The names saved so far, by foldName, and the files.
	used := map[string]bool{}
	var savedFiles []os.FileInfo
	saved := make([]string, 0, len(info.Files))
	for i, f := range info.Files {
		name := f.Name
		if manifest != nil {
			name = manifest.Files[i].Name
		}
		name = SafeFilename(name, "file-"+strconv.Itoa(i+1))
		path, err := bundlePath(dir, name, opts.Overwrite, used, savedFiles)
		if err != nil {
			return saved, err
		}
		used[foldName(filepath.Base(path))] = true
		if err := CheckDestination(path, opts.Overwrite); err != nil {
			return saved, err
		}
		if err := os.Rename(stagePath(i), path); err != nil {
			return saved, fmt.Errorf("saving %s: %w", path, err)
		}
		saved = append(saved, path)
		if fi, err := os.Lstat(path); err == nil {
			savedFiles = append(savedFiles, fi)
		}
	}
	return saved, nil
}

// bundlePath returns where to save a file of a bundle: dir/name if overwrite is
// set and no file of this bundle was saved there (by its name in used, or as
// one of savedFiles), and otherwise a free name.
func bundlePath(dir, name string, overwrite bool, used map[string]bool, savedFiles []os.FileInfo) (string, error) {
	path := filepath.Join(dir, name)
	if overwrite && !used[foldName(name)] && !isOneOf(path, savedFiles) {
		return path, nil
	}
	return freeBundleName(dir, name, used)
}

// isOneOf reports whether path is one of files. A file system can take two
// names for the same one that foldName doesn't, such as an accented letter
// written as one character or as two.
func isOneOf(path string, files []os.FileInfo) bool {
	fi, err := os.Lstat(path)
	return err == nil && slices.ContainsFunc(files, func(f os.FileInfo) bool { return os.SameFile(fi, f) })
}

// openedMemory is about how much memory fetching and decrypting a file of this
// stored size takes. Decrypting works in place, but io.ReadAll collects the
// file in pieces, up to 1.6 times its size, and then joins them in a copy.
func openedMemory(size int64) int64 {
	return 2*size + size*5/8 + 1<<20
}

// maxStoredSize is the most the server can hold for a file of size bytes, in
// any payload format: encrypted, with the longest name and, as in SF02, the
// longest header and padding.
func maxStoredSize(size int64) int64 {
	size = min(size, maxEncryptedPayload) // nothing bigger is downloaded
	return max(padmeLength(v2FixedHeader+maxFilenameBytes+size), padMinBytes) + CiphertextOverhead
}

// writeLimited copies at most limit+1 bytes of r to a new file at path
// (mode 0600) and returns how many bytes it wrote.
func writeLimited(path string, r io.Reader, limit int64) (int64, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// foldName returns the same string for names that differ only in case: on some
// file systems those are the same file. Upper case first, because some letters
// have two lower-case forms (the Greek sigma).
func foldName(name string) string {
	return strings.ToLower(strings.ToUpper(name))
}

// freeBundleName returns dir/name, or dir/"name (n).ext" for the first n
// that is neither on disk nor, by foldName, in used. A stem that leaves no
// room for the " (n)" is shortened.
func freeBundleName(dir, name string, used map[string]bool) (string, error) {
	candidate := name
	for n := 2; ; n++ {
		if !used[foldName(candidate)] {
			path := filepath.Join(dir, candidate)
			if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
				return path, nil
			} else if err != nil {
				return "", fmt.Errorf("looking for a free name: %w", err)
			}
		}
		suffix := fmt.Sprintf(" (%d)", n)
		ext := filepath.Ext(name)
		stem := name[:len(name)-len(ext)]
		if len(name)+len(suffix) > maxNameBytes {
			stem, ext = splitName(name)
			stem = cutName(stem, maxNameBytes-len(suffix)-len(ext))
		}
		candidate = stem + suffix + ext
	}
}

// UserBundleFile is one file of a bundle in ListBundles.
type UserBundleFile struct {
	Position           int    `json:"position"`
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	CompletedDownloads int    `json:"completed_downloads"`
}

// UserBundle is one of the signed-in user's bundles.
type UserBundle struct {
	ID                int64            `json:"id"`
	BundleCode        string           `json:"bundle_code"`
	CreatedAt         time.Time        `json:"created_at"`
	ExpiresAt         time.Time        `json:"expires_at"`
	DownloadLimit     *int             `json:"max_downloads"` // per file; nil = unlimited
	PasswordProtected bool             `json:"password_protected"`
	Encrypted         bool             `json:"client_encrypted"`
	FileCount         int              `json:"file_count"`
	TotalSize         int64            `json:"total_size"`
	Files             []UserBundleFile `json:"files"`
}

// UserBundlesResponse is a page of the signed-in user's bundles.
type UserBundlesResponse struct {
	Bundles []UserBundle `json:"bundles"`
	Total   int          `json:"total"`
	Limit   int          `json:"limit"`
	Offset  int          `json:"offset"`
}

// ListBundles returns the signed-in user's bundles, newest first. Requires
// an API token. limit is clamped to 1..100 (default 50).
func (c *Client) ListBundles(ctx context.Context, limit, offset int) (*UserBundlesResponse, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	resp, err := c.request(ctx, http.MethodGet, fmt.Sprintf("/api/user/bundles?limit=%d&offset=%d", limit, offset), nil, "")
	if err != nil {
		return nil, err
	}
	var out UserBundlesResponse
	if err := handleResponse(resp, &out); err != nil {
		return nil, err
	}
	if out.Bundles == nil {
		out.Bundles = []UserBundle{}
	}
	for _, b := range out.Bundles {
		if err := checkServerClaimCode(b.BundleCode); err != nil {
			return nil, err
		}
	}
	return &out, nil
}
