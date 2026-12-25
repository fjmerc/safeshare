package safeshare

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"
)

// bundleWorkers is how many files of a bundle are sent or fetched at once.
const bundleWorkers = 4

// bundleMemoryCap bounds what a bundle holds in memory at once: its encrypted
// files, and the plain ones small enough to be sent in one request (a variable
// so tests can lower it).
var bundleMemoryCap int64 = 512 << 20

// runBundle calls work(ctx, i) for 0..n-1, at most bundleWorkers at once. On
// the first failure it cancels the rest, waits for them all, and returns that
// failure's index and error (never a cancellation it caused). If ctx ends
// before every item was started, that is a failure of the next item. It
// returns -1, nil on success.
func runBundle(ctx context.Context, n int, work func(ctx context.Context, i int) error) (int, error) {
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		next     int
		failed   = -1
		firstErr error
	)
	fail := func(i int, err error) { // with mu held
		if firstErr == nil {
			failed, firstErr = i, err
			cancel()
		}
	}
	// take returns the next item to work on, if any.
	take := func() (int, bool) {
		mu.Lock()
		defer mu.Unlock()
		if firstErr != nil || next == n {
			return 0, false
		}
		if err := ctx.Err(); err != nil {
			fail(next, err)
			return 0, false
		}
		next++
		return next - 1, true
	}

	for range min(n, bundleWorkers) {
		wg.Go(func() {
			for {
				i, ok := take()
				if !ok {
					return
				}
				if err := work(workCtx, i); err != nil {
					mu.Lock()
					fail(i, err)
					mu.Unlock()
					return
				}
			}
		})
	}
	wg.Wait()
	return failed, firstErr
}

// byteBudget limits how many bytes are held at once. Waiters are served in
// the order they came.
type byteBudget struct {
	mu      sync.Mutex
	max     int64
	held    int64
	waiters []*budgetWaiter
}

type budgetWaiter struct {
	n     int64
	ready chan struct{} // closed once the bytes are held
}

func newByteBudget(max int64) *byteBudget {
	return &byteBudget{max: max}
}

// acquire waits for room for n bytes and holds them until release is called.
// A request over max is admitted only when nothing is held.
func (b *byteBudget) acquire(ctx context.Context, n int64) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w := &budgetWaiter{n: n, ready: make(chan struct{})}
	b.mu.Lock()
	b.waiters = append(b.waiters, w)
	b.admit()
	b.mu.Unlock()

	select {
	case <-w.ready:
		return sync.OnceFunc(func() { b.release(n) }), nil
	case <-ctx.Done():
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if i := slices.Index(b.waiters, w); i >= 0 {
		b.waiters = slices.Delete(b.waiters, i, i+1)
	} else {
		b.held -= n // admitted at the same moment: give it back
	}
	b.admit()
	return nil, ctx.Err()
}

func (b *byteBudget) release(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held -= n
	b.admit()
}

// admit lets in waiters from the front while there is room. b.mu is held.
func (b *byteBudget) admit() {
	for len(b.waiters) > 0 {
		w := b.waiters[0]
		if b.held > 0 && w.n > b.max-b.held {
			return
		}
		b.held += w.n
		b.waiters = slices.Delete(b.waiters, 0, 1)
		close(w.ready)
	}
}

// forBundle returns a copy of c for the files of one bundle: with 4 times the
// request timeout (0 stays 0) and its own transfers, sharing its transport and
// cached config. Files sent side by side share the connection's speed, so each
// one can take that much longer.
func (c *Client) forBundle() *Client {
	httpClient := *c.httpClient
	httpClient.Timeout *= bundleWorkers
	out := *c
	out.httpClient = &httpClient
	out.transfers = &transfers{}
	return &out
}

// transfers counts the files of a bundle that are really being transferred. A
// download is from the server's go-ahead until its content is in, a small
// upload while it is sent, a chunked upload from its accepted start until it is
// assembled. One that waits before asking again, for memory or to be encrypted
// is not. Nil (not a bundle) counts nothing.
type transfers struct {
	mu      sync.Mutex
	active  int
	changes int       // goes up whenever a file starts or stops
	waiters []*waiter // files being asked for, the one that waits longest first

	// When a waiter is next asked for although no file stopped (see
	// otherWaitMin), and how often that has been.
	otherAt time.Time
	others  int
}

// waiter is a file that is asked for with retryShortWait.
type waiter struct {
	turn   chan struct{} // gets a value when it becomes this file's turn to ask again
	isTurn bool          // whether that has happened since its last request began
	asking bool          // whether a request for it is under way
}

// start counts one more file until stop is called.
func (t *transfers) start() (stop func()) {
	if t == nil {
		return func() {}
	}
	t.add(1)
	return sync.OnceFunc(func() { t.add(-1) })
}

func (t *transfers) add(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.active += n
	t.changes++
	if n < 0 {
		t.wakeOne()
	}
}

// wakeOne makes it one waiter's turn to ask again: the one that waits longest,
// passing over those whose turn it is already. If that leaves only waiters with
// a request under way, it is the first of those, in case it is refused. One
// turn per file that stops is enough, as that frees at most one place on the
// server. The end of a small upload, or of a file's chunks, frees none there
// for putting files together, and costs at most one request in vain. t.mu is
// held.
func (t *transfers) wakeOne() {
	for _, asking := range []bool{false, true} {
		for _, w := range t.waiters {
			if w.asking == asking && !w.isTurn {
				w.isTurn = true
				w.turn <- struct{}{}
				return
			}
		}
	}
}

// join adds a file to the end of the waiters, until leave is called.
func (t *transfers) join() *waiter {
	w := &waiter{turn: make(chan struct{}, 1)}
	if t != nil {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.waiters = append(t.waiters, w)
	}
	return w
}

// leave removes w. A turn it has not used goes to the next one.
func (t *transfers) leave(w *waiter) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.waiters = slices.DeleteFunc(t.waiters, func(o *waiter) bool { return o == w })
	if w.isTurn {
		t.wakeOne()
	}
}

// asking records that a request for w begins, which uses up its turn.
func (t *transfers) asking(w *waiter) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	w.asking, w.isTurn = true, false
	select {
	case <-w.turn:
	default:
	}
}

// refused records that the request for w was refused.
func (t *transfers) refused(w *waiter) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	w.asking = false
	if now := time.Now(); !t.otherAt.After(now) {
		t.otherAt = now.Add(t.otherWait())
	}
}

// otherWait is the wait before a waiter is next asked for although no file
// stopped. t.mu is held.
func (t *transfers) otherWait() time.Duration {
	wait := otherWaitMin
	for range t.others {
		wait = min(2*wait, otherWaitMax)
	}
	return wait
}

// untilOther returns how long until otherAt, and the number to pass to other
// then.
func (t *transfers) untilOther() (wait time.Duration, others int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return time.Until(t.otherAt), t.others
}

// other makes it one waiter's turn although no file stopped, unless another
// waiter has done so since untilOther returned others.
func (t *transfers) other(others int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.others != others {
		return
	}
	t.others++
	t.otherAt = time.Now().Add(t.otherWait())
	t.wakeOne()
}

func (t *transfers) now() (active, changes int) {
	if t == nil {
		return 0, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.active, t.changes
}

// Limits on retrying a request the server asks to repeat after a short wait:
// how often while no other file makes progress, and how long a wait. A longer
// wait than this is left to the caller.
const (
	shortWaitRetries = 3
	shortWaitMin     = 1 * time.Second
	shortWaitMax     = 10 * time.Second
)

// While another file of the bundle is being transferred, a refused one is asked
// for again when one stops and it has waited longest. In case someone else
// frees a place on the server meanwhile, the one that has waited longest is
// also asked for after otherWaitMin, then after twice as long each time, up to
// otherWaitMax. The waiting files share this and it never starts over, so that
// it stays seldom: every request counts against the server's hourly limit,
// which others may share.
const (
	otherWaitMin = 30 * time.Second
	otherWaitMax = 10 * time.Minute
)

// shortWaitAfter starts each of the waits above (a variable so tests don't have
// to wait).
var shortWaitAfter = time.After

// getBundleFile is a GET with retryShortWait. An error status is returned as
// an error.
func (c *Client) getBundleFile(ctx context.Context, path, password string) (*http.Response, error) {
	return c.retryShortWait(ctx, func() (*http.Response, error) {
		return c.requestWithPassword(ctx, http.MethodGet, path, nil, "", password)
	})
}

// retryShortWait sends a request that is safe to repeat: when the server
// answers 429 or 503 with a Retry-After of 1 to 10 seconds, it waits that long
// and sends it again. After 3 such retries it gives up, in a bundle only after
// one more wait: another file may just have been accepted, but not be counted
// in c.transfers yet.
//
// The server may be busy with other files of the same bundle. While one is
// being transferred, it waits that long and then until it is this file's turn:
// one waiter's turn comes with each file that stops, and now and then without
// (see otherWaitMin). It can come during the request or the first wait. Such
// retries don't count, and after progress by another file the count starts
// again. The file being asked for must not be counted in c.transfers itself.
// An error status is returned as an error.
func (c *Client) retryShortWait(ctx context.Context, send func() (*http.Response, error)) (*http.Response, error) {
	retries := 0
	_, seen := c.transfers.now()
	w := c.transfers.join()
	defer c.transfers.leave(w)
	for {
		c.transfers.asking(w)
		resp, err := send()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 400 {
			return resp, nil
		}
		err = handleResponse(resp, nil) // closes the body
		wait, ok := shortWait(err)
		if !ok {
			return nil, err
		}
		c.transfers.refused(w)
		active, changes := c.transfers.now()
		if changes != seen {
			retries, seen = 0, changes
		}
		if active == 0 {
			if retries == shortWaitRetries && c.transfers == nil {
				return nil, err
			}
			retries++
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-shortWaitAfter(wait):
		}
		// The place this file didn't get may have gone to another that was not
		// counted yet when the refusal came.
		activeNow, changesNow := c.transfers.now()
		if retries > shortWaitRetries && activeNow == 0 && changesNow == seen {
			return nil, err
		}
		for turn := active == 0 && activeNow == 0; !turn; {
			wait, others := c.transfers.untilOther()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-w.turn: // maybe already since the request
				turn = true
			case <-shortWaitAfter(wait):
				c.transfers.other(others) // this file's turn, or another's
			}
		}
	}
}

// shortWait returns how long to wait before retrying after err, and
// whether to retry at all.
func shortWait(err error) (time.Duration, bool) {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return 0, false
	}
	if apiErr.StatusCode != http.StatusTooManyRequests && apiErr.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	return apiErr.RetryAfter, apiErr.RetryAfter >= shortWaitMin && apiErr.RetryAfter <= shortWaitMax
}
