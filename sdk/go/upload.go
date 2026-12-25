package safeshare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Upload uploads a file to SafeShare.
// It automatically uses chunked upload for large files based on server configuration.
//
// By default (EncryptAuto) the file is encrypted on this machine, in the web
// app's format, when the server is in Ghost (anonymous) mode or requires
// client-side encryption; the result's ShareURL then carries the key. See
// UploadOptions.Encrypt.
//
// Example:
//
//	result, err := client.Upload(ctx, "/path/to/file.txt", &safeshare.UploadOptions{
//	    ExpiresInHours: intPtr(24),
//	    DownloadLimit:  intPtr(10),
//	    OnProgress: func(p safeshare.UploadProgress) {
//	        fmt.Printf("Upload: %d%%\n", p.Percentage)
//	    },
//	})
func (c *Client) Upload(ctx context.Context, filePath string, opts *UploadOptions) (*UploadResult, error) {
	if opts == nil {
		opts = &UploadOptions{}
	}

	// Get absolute path and validate
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, fmt.Errorf("resolving path: %w", err)
	}

	// Get file info
	fileInfo, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("getting file info: %w", err)
	}

	filename := filepath.Base(absPath)
	if err := validateFilename(filename); err != nil {
		return nil, err
	}

	// Get config to determine if chunked upload is needed
	config, err := c.GetConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting config: %w", err)
	}

	encrypt, err := shouldEncrypt(opts.Encrypt, config)
	if err != nil {
		return nil, err
	}
	if encrypt {
		return c.uploadEncrypted(ctx, absPath, filename, fileInfo.Size(), config, opts)
	}

	src := fileSource(absPath, filename, fileInfo.Size())
	if fileInfo.Size() >= config.ChunkUploadThreshold {
		return c.uploadChunked(ctx, src, opts, false)
	}

	return c.uploadSimple(ctx, src, opts, false)
}

// uploadSource is the data sent as the uploaded file: a file on disk, or an
// encrypted blob in memory.
type uploadSource struct {
	name string
	size int64
	open func() (io.ReadCloser, error)
}

func fileSource(path, name string, size int64) uploadSource {
	return uploadSource{name: name, size: size, open: func() (io.ReadCloser, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("opening file: %w", err)
		}
		return f, nil
	}}
}

func memorySource(name string, data []byte) uploadSource {
	return uploadSource{name: name, size: int64(len(data)), open: func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}}
}

// clientEncryptedHeader marks upload requests whose content was encrypted
// before upload; servers that require client-side encryption check it.
func clientEncryptedHeader(encrypted bool) http.Header {
	if !encrypted {
		return nil
	}
	return http.Header{"X-Safeshare-Client-Encrypted": []string{"true"}}
}

// formOverhead is more than the form around a file takes in uploadSimple: the
// file name (at most 255 bytes) and a few short fields. A password, which can
// be of any length, comes on top.
const formOverhead = 4096

// uploadSimple performs a simple (non-chunked) file upload.
func (c *Client) uploadSimple(ctx context.Context, src uploadSource, opts *UploadOptions, encrypted bool) (*UploadResult, error) {
	filename := src.name
	fileSize := src.size

	// Open file
	file, err := src.open()
	if err != nil {
		return nil, err
	}
	defer file.Close()

	// Create multipart form, at its final size so the file is held only once
	var buf bytes.Buffer
	buf.Grow(int(fileSize) + formOverhead + len(opts.Password))
	writer := multipart.NewWriter(&buf)

	// Add file field
	part, err := writer.CreateFormFile("file", filename)
	if err != nil {
		return nil, fmt.Errorf("creating form file: %w", err)
	}

	if _, err := io.Copy(part, file); err != nil {
		return nil, fmt.Errorf("copying file: %w", err)
	}

	// Add optional fields. A bundle member takes its settings from the bundle.
	if m := opts.member; m != nil {
		writer.WriteField("bundle_id", strconv.FormatInt(m.id, 10))
		writer.WriteField("bundle_position", strconv.Itoa(m.position))
	} else {
		if opts.ExpiresInHours != nil {
			writer.WriteField("expires_in_hours", strconv.Itoa(*opts.ExpiresInHours))
		}
		if opts.DownloadLimit != nil {
			writer.WriteField("max_downloads", strconv.Itoa(*opts.DownloadLimit))
		}
		if opts.Password != "" {
			writer.WriteField("password", opts.Password)
		}
	}
	if encrypted {
		writer.WriteField("client_encrypted", "true")
	}

	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing multipart writer: %w", err)
	}

	// Make request, with progress tracking as the body is sent
	req, err := c.newRequest(ctx, http.MethodPost, "/api/upload", bytes.NewReader(buf.Bytes()), writer.FormDataContentType(), "", opts.member.withHeader(clientEncryptedHeader(encrypted)))
	if err != nil {
		return nil, err
	}
	if opts.OnProgress != nil {
		stop := trackSent(req, fileSize, opts.OnProgress)
		defer stop()
	}
	sent := c.transfers.start()
	resp, err := c.sendRequest(req)
	sent()
	if err != nil {
		return nil, err
	}

	var apiResp apiUploadResponse
	if err := handleResponse(resp, &apiResp); err != nil {
		return nil, err
	}
	if opts.member != nil {
		// A bundle member has no claim code of its own.
		return &UploadResult{Filename: apiResp.Filename, Size: apiResp.Size}, nil
	}
	if err := checkServerClaimCode(apiResp.ClaimCode); err != nil {
		return nil, err
	}

	return &UploadResult{
		ClaimCode:         apiResp.ClaimCode,
		Filename:          apiResp.Filename,
		Size:              apiResp.Size,
		MimeType:          apiResp.MimeType,
		ExpiresAt:         parseTime(apiResp.ExpiresAt),
		DownloadLimit:     downloadLimitOrNil(apiResp.DownloadLimit),
		PasswordProtected: opts.Password != "", // Server does not echo this; we know it from the request
		UserID:            apiResp.UserID,
	}, nil
}

// maxChunkSize is the largest chunk size accepted from a server, which uses 5,
// 10 or 20 MB: chunks are held in memory.
const maxChunkSize = 64 << 20

// checkChunks refuses a server's division of a file into chunks unless the
// chunks are of a sane size and cover the file exactly.
func checkChunks(fileSize, chunkSize int64, totalChunks int) error {
	if chunkSize < 1 || chunkSize > maxChunkSize {
		return fmt.Errorf("server returned an invalid chunk size: %d", chunkSize)
	}
	want := fileSize / chunkSize
	if fileSize%chunkSize != 0 {
		want++
	}
	if int64(totalChunks) != want {
		return fmt.Errorf("server returned an invalid number of chunks: %d, want %d", totalChunks, want)
	}
	return nil
}

// uploadChunked performs a chunked file upload for large files.
func (c *Client) uploadChunked(ctx context.Context, src uploadSource, opts *UploadOptions, encrypted bool) (*UploadResult, error) {
	filename := src.name
	fileSize := src.size

	// Initialize chunked upload
	initBody := map[string]interface{}{
		"filename":   filename,
		"total_size": fileSize,
	}
	if m := opts.member; m != nil {
		initBody["bundle_id"] = m.id
		initBody["bundle_position"] = m.position
	} else {
		if opts.ExpiresInHours != nil {
			initBody["expires_in_hours"] = *opts.ExpiresInHours
		}
		if opts.DownloadLimit != nil {
			initBody["max_downloads"] = *opts.DownloadLimit
		}
		if opts.Password != "" {
			initBody["password"] = opts.Password
		}
	}
	if encrypted {
		initBody["client_encrypted"] = true
	}

	initJSON, err := json.Marshal(initBody)
	if err != nil {
		return nil, fmt.Errorf("marshaling init body: %w", err)
	}

	resp, err := c.doRequest(ctx, http.MethodPost, "/api/upload/init", bytes.NewReader(initJSON), "application/json", "", opts.member.withHeader(clientEncryptedHeader(encrypted)))
	if err != nil {
		return nil, err
	}

	var session apiChunkedUploadInitResponse
	if err := handleResponse(resp, &session); err != nil {
		return nil, err
	}

	uploadID := session.UploadID
	// Validate server-provided upload ID to prevent URL injection
	if err := validateUploadID(uploadID); err != nil {
		return nil, fmt.Errorf("server returned invalid upload_id: %w", err)
	}
	chunkSize := session.ChunkSize
	totalChunks := session.TotalChunks
	if err := checkChunks(fileSize, chunkSize, totalChunks); err != nil {
		c.cancelUpload(ctx, uploadID)
		return nil, err
	}

	sent := c.transfers.start()
	defer sent()

	// Open file
	file, err := src.open()
	if err != nil {
		c.cancelUpload(ctx, uploadID)
		return nil, err
	}
	defer file.Close()

	// Upload chunks
	var bytesUploaded int64
	chunkBuffer := make([]byte, chunkSize)

	for chunkNum := 0; chunkNum < totalChunks; chunkNum++ {
		// Read chunk
		n, err := io.ReadFull(file, chunkBuffer)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			c.cancelUpload(ctx, uploadID)
			return nil, &ChunkedUploadError{
				UploadID:    uploadID,
				ChunkNumber: chunkNum,
				Err:         fmt.Errorf("reading chunk: %w", err),
			}
		}

		chunk := chunkBuffer[:n]

		// Create multipart form for chunk
		var buf bytes.Buffer
		writer := multipart.NewWriter(&buf)

		part, err := writer.CreateFormFile("chunk", "chunk")
		if err != nil {
			c.cancelUpload(ctx, uploadID)
			return nil, &ChunkedUploadError{
				UploadID:    uploadID,
				ChunkNumber: chunkNum,
				Err:         fmt.Errorf("creating chunk form: %w", err),
			}
		}

		if _, err := part.Write(chunk); err != nil {
			c.cancelUpload(ctx, uploadID)
			return nil, &ChunkedUploadError{
				UploadID:    uploadID,
				ChunkNumber: chunkNum,
				Err:         fmt.Errorf("writing chunk: %w", err),
			}
		}

		if err := writer.Close(); err != nil {
			c.cancelUpload(ctx, uploadID)
			return nil, &ChunkedUploadError{
				UploadID:    uploadID,
				ChunkNumber: chunkNum,
				Err:         fmt.Errorf("closing chunk writer: %w", err),
			}
		}

		// Upload chunk
		path := fmt.Sprintf("/api/upload/chunk/%s/%d", uploadID, chunkNum)
		chunkResp, err := c.doRequest(ctx, http.MethodPost, path, &buf, writer.FormDataContentType(), "", clientEncryptedHeader(encrypted))
		if err != nil {
			c.cancelUpload(ctx, uploadID)
			return nil, &ChunkedUploadError{
				UploadID:    uploadID,
				ChunkNumber: chunkNum,
				Err:         err,
			}
		}

		if err := handleResponse(chunkResp, nil); err != nil {
			c.cancelUpload(ctx, uploadID)
			return nil, &ChunkedUploadError{
				UploadID:    uploadID,
				ChunkNumber: chunkNum,
				Err:         err,
			}
		}

		bytesUploaded += int64(n)

		// Report progress
		if opts.OnProgress != nil {
			opts.OnProgress(UploadProgress{
				BytesUploaded: bytesUploaded,
				TotalBytes:    fileSize,
				Percentage:    int(float64(bytesUploaded) / float64(fileSize) * 100),
				CurrentChunk:  chunkNum + 1,
				TotalChunks:   totalChunks,
			})
		}
	}

	// Complete the upload. The server may be busy assembling other files;
	// asking again is safe. Until it agrees, this file is not in transfer.
	sent()
	completeResp, err := c.retryShortWait(ctx, func() (*http.Response, error) {
		return c.request(ctx, http.MethodPost, fmt.Sprintf("/api/upload/complete/%s", uploadID), nil, "")
	})
	if err != nil {
		c.cancelUpload(ctx, uploadID)
		return nil, &ChunkedUploadError{
			UploadID: uploadID,
			Err:      err,
		}
	}

	defer c.transfers.start()()

	// Check if server returned 202 Accepted (async assembly in progress)
	if completeResp.StatusCode == http.StatusAccepted {
		completeResp.Body.Close()
		// Poll for completion
		return c.pollForCompletion(ctx, uploadID, filename, fileSize, opts)
	}

	var apiResp apiUploadResponse
	if err := handleResponse(completeResp, &apiResp); err != nil {
		c.cancelUpload(ctx, uploadID)
		return nil, &ChunkedUploadError{
			UploadID: uploadID,
			Err:      err,
		}
	}
	if opts.member != nil {
		return &UploadResult{Filename: filename, Size: fileSize}, nil
	}
	if err := checkServerClaimCode(apiResp.ClaimCode); err != nil {
		return nil, &ChunkedUploadError{UploadID: uploadID, Err: err}
	}

	return &UploadResult{
		ClaimCode:         apiResp.ClaimCode,
		Filename:          apiResp.Filename,
		Size:              apiResp.Size,
		MimeType:          apiResp.MimeType,
		ExpiresAt:         parseTime(apiResp.ExpiresAt),
		DownloadLimit:     downloadLimitOrNil(apiResp.DownloadLimit),
		PasswordProtected: opts.Password != "",
		UserID:            apiResp.UserID,
	}, nil
}

// cancelUpload attempts to cancel a chunked upload session.
func (c *Client) cancelUpload(ctx context.Context, uploadID string) {
	// Best effort - ignore errors. Sent even when ctx was cancelled (that is
	// often why the upload stopped), so the server can drop the session now.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	resp, err := c.request(ctx, http.MethodDelete, fmt.Sprintf("/api/upload/cancel/%s", uploadID), nil, "")
	if err == nil {
		resp.Body.Close()
	}
}

// checkServerClaimCode rejects a claim code from the server that isn't one:
// it ends up in links, QR codes and terminal output, so a malicious server
// must not be able to put escape sequences or URL syntax in it.
func checkServerClaimCode(code string) error {
	if err := validateClaimCode(code); err != nil {
		return fmt.Errorf("server returned an invalid claim code: %w", err)
	}
	return nil
}

// Bounds on the wait after a rate-limited status poll (variables so tests can
// shorten them).
var (
	rateLimitPollMinWait = 15 * time.Second
	rateLimitPollMaxWait = 60 * time.Second
)

// rateLimitPollDelay is how long to wait after the status endpoint answers
// 429: the server's Retry-After, clamped to 15-60 seconds (the same range the
// web uploader uses), or 15 seconds without one.
func rateLimitPollDelay(err error) time.Duration {
	minWait, maxWait := rateLimitPollMinWait, rateLimitPollMaxWait
	wait := minWait
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.RetryAfter > wait {
		wait = apiErr.RetryAfter
	}
	if wait > maxWait {
		wait = maxWait
	}
	return wait
}

// pollForCompletion polls the upload status endpoint until assembly is complete.
// This is used when the server returns 202 Accepted for async assembly.
func (c *Client) pollForCompletion(ctx context.Context, uploadID, filename string, fileSize int64, opts *UploadOptions) (*UploadResult, error) {
	// Poll with exponential backoff: start at 500ms, max 5s, timeout after 10 minutes
	const (
		initialDelay  = 500 * time.Millisecond
		maxDelay      = 5 * time.Second
		maxDuration   = 10 * time.Minute
		maxIterations = 200 // Safety limit to prevent runaway polling
	)

	deadline := time.Now().Add(maxDuration)
	delay := initialDelay

	// ADR-016: bounds how many times this poll loop will POST /complete
	// again after observing a retryable "failed" status (SCAN_UNAVAILABLE, a
	// transient IO/DB error, etc). The server enforces its own attempt cap
	// independently; this just keeps a permanently broken server from
	// looping the SDK caller forever.
	const maxAssemblyRetries = 3
	assemblyRetries := 0

	for iteration := 0; iteration < maxIterations && time.Now().Before(deadline); iteration++ {
		// Check context cancellation
		select {
		case <-ctx.Done():
			c.cancelUpload(context.Background(), uploadID)
			return nil, ctx.Err()
		default:
		}

		// Get status
		status, err := c.getUploadStatusInternal(ctx, uploadID)
		if err != nil && errors.Is(err, ErrRateLimit) {
			// T52: a 429 from the status endpoint only means "poll more
			// slowly" - the upload is still assembling, and its claim code
			// is only ever returned here. Wait (honouring Retry-After) and
			// try again; the overall deadline still applies.
			wait := rateLimitPollDelay(err)
			if remaining := time.Until(deadline); wait > remaining {
				wait = remaining
			}
			select {
			case <-ctx.Done():
				c.cancelUpload(context.Background(), uploadID)
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			iteration-- // rate-limited polls don't count toward maxIterations
			continue
		}
		if err != nil {
			return nil, &ChunkedUploadError{
				UploadID: uploadID,
				Err:      fmt.Errorf("polling status: %w", err),
			}
		}

		switch status.Status {
		case "completed":
			// Assembly complete - return result. A bundle member has no
			// claim code of its own.
			if opts.member != nil {
				return &UploadResult{Filename: filename, Size: fileSize}, nil
			}
			if status.ClaimCode == nil || *status.ClaimCode == "" {
				return nil, &ChunkedUploadError{
					UploadID: uploadID,
					Err:      fmt.Errorf("upload completed but no claim code returned"),
				}
			}
			if err := checkServerClaimCode(*status.ClaimCode); err != nil {
				return nil, &ChunkedUploadError{UploadID: uploadID, Err: err}
			}
			return &UploadResult{
				ClaimCode:         *status.ClaimCode,
				Filename:          filename,
				Size:              fileSize,
				MimeType:          "", // Not available in status response
				ExpiresAt:         &status.ExpiresAt,
				DownloadLimit:     downloadLimitOrNil(status.MaxDownloads),
				PasswordProtected: opts.Password != "",
			}, nil

		case "failed":
			// ADR-016: a retryable failure still has its chunks on the
			// server — POSTing /complete again reopens the upload and
			// re-runs assembly, up to the server's own attempt cap.
			if status.Retryable && assemblyRetries < maxAssemblyRetries {
				assemblyRetries++
				select {
				case <-ctx.Done():
					c.cancelUpload(context.Background(), uploadID)
					return nil, ctx.Err()
				case <-time.After(delay):
				}
				resp, err := c.request(ctx, http.MethodPost, fmt.Sprintf("/api/upload/complete/%s", uploadID), nil, "")
				if err == nil {
					resp.Body.Close()
				}
				// Whether the retry POST succeeded, failed again, or hit a
				// network error, fall through to the next poll iteration —
				// the next status read is the source of truth. A terminal
				// 409 from the retry POST just means the very next status
				// read will show a non-retryable failure (or the same one
				// with attempts exhausted), which is handled above.
				delay = delay * 2
				if delay > maxDelay {
					delay = maxDelay
				}
				continue
			}

			errMsg := "assembly failed"
			if status.ErrorMessage != nil {
				errMsg = fmt.Sprintf("assembly failed: %q", *status.ErrorMessage)
			}
			code := ""
			if status.ErrorCode != nil {
				code = *status.ErrorCode
			}
			return nil, &ChunkedUploadError{
				UploadID: uploadID,
				Code:     code,
				Err:      fmt.Errorf("%s", errMsg),
			}

		case "uploading":
			// Should not normally happen while polling (polling only starts
			// after /complete already returned 202) — but defensively, if
			// the row ever falls back to "uploading" underneath us, re-POST
			// /complete (bounded by the same budget as a retryable failure)
			// rather than silently poll a row nothing is ever going to
			// finish on its own.
			if assemblyRetries < maxAssemblyRetries {
				assemblyRetries++
				select {
				case <-ctx.Done():
					c.cancelUpload(context.Background(), uploadID)
					return nil, ctx.Err()
				case <-time.After(delay):
				}
				resp, err := c.request(ctx, http.MethodPost, fmt.Sprintf("/api/upload/complete/%s", uploadID), nil, "")
				if err == nil {
					resp.Body.Close()
				}
				delay = delay * 2
				if delay > maxDelay {
					delay = maxDelay
				}
				continue
			}
			return nil, &ChunkedUploadError{
				UploadID: uploadID,
				Err:      fmt.Errorf("upload fell back to uploading state and could not be resumed"),
			}

		case "processing":
			// Wait with cancellation support before retrying
			select {
			case <-ctx.Done():
				c.cancelUpload(context.Background(), uploadID)
				return nil, ctx.Err()
			case <-time.After(delay):
			}
			// Exponential backoff
			delay = delay * 2
			if delay > maxDelay {
				delay = maxDelay
			}

		default:
			return nil, &ChunkedUploadError{
				UploadID: uploadID,
				Err:      fmt.Errorf("unexpected status: %s", status.Status),
			}
		}
	}

	return nil, &ChunkedUploadError{
		UploadID: uploadID,
		Err:      fmt.Errorf("timeout waiting for assembly to complete (max %v)", maxDuration),
	}
}

// GetUploadStatus retrieves the status of a chunked upload session.
func (c *Client) GetUploadStatus(ctx context.Context, uploadID string) (*UploadStatus, error) {
	if err := validateUploadID(uploadID); err != nil {
		return nil, err
	}
	return c.getUploadStatusInternal(ctx, uploadID)
}

// getUploadStatusInternal is the internal implementation of GetUploadStatus.
// It's separated to allow calling without re-validating the uploadID during polling.
func (c *Client) getUploadStatusInternal(ctx context.Context, uploadID string) (*UploadStatus, error) {
	resp, err := c.request(ctx, http.MethodGet, fmt.Sprintf("/api/upload/status/%s", uploadID), nil, "")
	if err != nil {
		return nil, err
	}

	var apiResp struct {
		UploadID       string  `json:"upload_id"`
		Filename       string  `json:"filename"`
		TotalSize      int64   `json:"total_size"`
		UploadedSize   int64   `json:"uploaded_size"`
		UploadedChunks []int   `json:"uploaded_chunks"`
		TotalChunks    int     `json:"total_chunks"`
		ChunkSize      int64   `json:"chunk_size"`
		ExpiresAt      string  `json:"expires_at"`
		Complete       bool    `json:"complete"`
		Status         string  `json:"status"`
		ClaimCode      *string `json:"claim_code,omitempty"`
		ErrorMessage   *string `json:"error_message,omitempty"`
		ErrorCode      *string `json:"error_code,omitempty"`
		Retryable      bool    `json:"retryable"`
		Attempts       int     `json:"attempts"`
		MaxDownloads   *int    `json:"max_downloads,omitempty"`
	}

	if err := handleResponse(resp, &apiResp); err != nil {
		return nil, err
	}

	return &UploadStatus{
		UploadID:       apiResp.UploadID,
		Filename:       apiResp.Filename,
		TotalSize:      apiResp.TotalSize,
		UploadedSize:   apiResp.UploadedSize,
		UploadedChunks: apiResp.UploadedChunks,
		TotalChunks:    apiResp.TotalChunks,
		ChunkSize:      apiResp.ChunkSize,
		ExpiresAt:      parseTimeRequired(apiResp.ExpiresAt),
		Complete:       apiResp.Complete,
		Status:         apiResp.Status,
		ClaimCode:      apiResp.ClaimCode,
		ErrorMessage:   apiResp.ErrorMessage,
		ErrorCode:      apiResp.ErrorCode,
		Retryable:      apiResp.Retryable,
		Attempts:       apiResp.Attempts,
		MaxDownloads:   apiResp.MaxDownloads,
	}, nil
}

// trackSent reports req's body to onProgress as it is sent, scaled to
// fileSize (the body also holds the form around the file). The HTTP transport
// reads the body on its own goroutine, may still do so after it has a
// response, and starts over on a redirect or a dropped connection, so calls
// are made one at a time, only when progress grows, and never after stop
// returns.
func trackSent(req *http.Request, fileSize int64, onProgress func(UploadProgress)) (stop func()) {
	var mu sync.Mutex
	stopped := false
	reported := int64(-1)
	total := req.ContentLength

	track := func(body io.ReadCloser) io.ReadCloser {
		reader := &progressReader{reader: body, size: total, onProgress: func(sent int64) {
			fraction := float64(sent) / float64(total)
			uploaded := min(int64(fraction*float64(fileSize)), fileSize)
			mu.Lock()
			defer mu.Unlock()
			if stopped || uploaded <= reported {
				return
			}
			reported = uploaded
			percentage := 100
			if fileSize > 0 {
				percentage = int(float64(uploaded) / float64(fileSize) * 100)
			}
			onProgress(UploadProgress{
				BytesUploaded: uploaded,
				TotalBytes:    fileSize,
				Percentage:    percentage,
			})
		}}
		return struct {
			io.Reader
			io.Closer
		}{reader, body}
	}

	req.Body = track(req.Body)
	getBody := req.GetBody
	req.GetBody = func() (io.ReadCloser, error) {
		body, err := getBody()
		if err != nil {
			return nil, err
		}
		return track(body), nil
	}
	return func() {
		mu.Lock()
		defer mu.Unlock()
		stopped = true
	}
}

// progressReader wraps an io.Reader to track read progress.
type progressReader struct {
	reader     io.Reader
	size       int64
	read       int64
	onProgress func(int64)
}

func (pr *progressReader) Read(p []byte) (int, error) {
	n, err := pr.reader.Read(p)
	if n > 0 {
		pr.read += int64(n)
		if pr.onProgress != nil {
			pr.onProgress(pr.read)
		}
	}
	return n, err
}
