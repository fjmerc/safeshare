package safeshare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRunBundle_AtMostFour(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var running, peak atomic.Int32
		var ran [20]atomic.Int32
		i, err := runBundle(t.Context(), len(ran), func(ctx context.Context, i int) error {
			n := running.Add(1)
			for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
			}
			defer running.Add(-1)
			ran[i].Add(1)
			time.Sleep(time.Second) // fake clock: everyone who can start has started
			return nil
		})
		if i != -1 || err != nil {
			t.Fatalf("runBundle = %d, %v, want -1, nil", i, err)
		}
		if got := peak.Load(); got != 4 {
			t.Errorf("peak concurrency = %d, want 4", got)
		}
		for i := range ran {
			if got := ran[i].Load(); got != 1 {
				t.Errorf("item %d ran %d times, want once", i, got)
			}
		}
	})
}

func TestRunBundle_FirstRealFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		boom := errors.New("boom")
		var running, started atomic.Int32
		i, err := runBundle(t.Context(), 20, func(ctx context.Context, i int) error {
			started.Add(1)
			running.Add(1)
			defer running.Add(-1)
			switch {
			case i < 2: // make room for items 4 and 5
				return nil
			case i == 5:
				time.Sleep(time.Second) // the others are waiting on ctx by now
				return boom
			}
			<-ctx.Done()
			time.Sleep(time.Second) // slow to stop: runBundle must wait
			return ctx.Err()
		})
		if i != 5 || err != boom {
			t.Errorf("runBundle = %d, %v, want 5, boom", i, err)
		}
		if got := running.Load(); got != 0 {
			t.Errorf("%d workers still running on return", got)
		}
		if got := started.Load(); got != 6 {
			t.Errorf("%d items started, want 6: nothing new after a failure", got)
		}
	})
}

func TestRunBundle_ParentCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		i, err := runBundle(ctx, 20, func(ctx context.Context, i int) error {
			<-ctx.Done()
			return fmt.Errorf("sending: %w", ctx.Err())
		})
		if !errors.Is(err, context.Canceled) || i < 0 || i > 3 {
			t.Errorf("in flight: runBundle = %d, %v, want 0..3, context.Canceled", i, err)
		}

		// Already cancelled, or cancelled between items: no worker reports
		// it, but the bundle is not done.
		i, err = runBundle(ctx, 3, func(context.Context, int) error {
			t.Error("work called after cancellation")
			return nil
		})
		if i != 0 || !errors.Is(err, context.Canceled) {
			t.Errorf("before start: runBundle = %d, %v, want 0, context.Canceled", i, err)
		}
	})
}

func TestByteBudget(t *testing.T) {
	// acquire starts an acquire and returns its result once it has one.
	type result struct {
		release func()
		err     error
	}
	acquire := func(ctx context.Context, b *byteBudget, n int64) chan result {
		ch := make(chan result, 1)
		go func() {
			release, err := b.acquire(ctx, n)
			ch <- result{release, err}
		}()
		synctest.Wait()
		return ch
	}
	got := func(t *testing.T, ch chan result, what string) result {
		t.Helper()
		synctest.Wait()
		select {
		case r := <-ch:
			return r
		default:
			t.Fatalf("%s: still waiting", what)
			return result{}
		}
	}
	waiting := func(t *testing.T, ch chan result, what string) {
		t.Helper()
		synctest.Wait()
		if len(ch) != 0 {
			t.Errorf("%s: did not wait", what)
		}
	}

	t.Run("60+60 never overlap", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newByteBudget(100)
			first := got(t, acquire(t.Context(), b, 60), "first")
			second := acquire(t.Context(), b, 60)
			waiting(t, second, "second")
			first.release()
			first.release() // releasing twice gives the room back once
			held := got(t, second, "second")
			third := acquire(t.Context(), b, 60)
			waiting(t, third, "third")
			held.release()
			got(t, third, "third").release()
		})
	})

	t.Run("over max runs alone", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newByteBudget(100)
			small := got(t, acquire(t.Context(), b, 10), "small")
			big := acquire(t.Context(), b, 150)
			waiting(t, big, "150 while 10 is held")
			later := acquire(t.Context(), b, 10)
			waiting(t, later, "10 queued behind 150")
			small.release()
			held := got(t, big, "150 once nothing is held")
			waiting(t, later, "10 while 150 is held")
			held.release()
			got(t, later, "10 after 150").release()
		})
	})

	t.Run("cancelled waiter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newByteBudget(100)
			first := got(t, acquire(t.Context(), b, 60), "first")
			ctx, cancel := context.WithCancel(t.Context())
			cancelled := acquire(ctx, b, 60)
			next := acquire(t.Context(), b, 30)
			waiting(t, next, "30 queued behind 60")
			cancel()
			if r := got(t, cancelled, "cancelled"); !errors.Is(r.err, context.Canceled) {
				t.Errorf("cancelled waiter: err = %v, want context.Canceled", r.err)
			}
			got(t, next, "30 after the cancelled waiter left").release()
			first.release()
			got(t, acquire(t.Context(), b, 100), "all room given back").release()
		})
	})

	// No synctest here: it can't wait for a goroutine blocked on a mutex.
	t.Run("admitted while being cancelled", func(t *testing.T) {
		b := newByteBudget(100)
		if _, err := b.acquire(t.Context(), 60); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := b.acquire(ctx, 60)
			done <- err
		}()
		waitFor(t, "the second acquire to queue", func() bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			return len(b.waiters) == 1
		})

		// Release the first 60 after the waiter has seen the cancellation
		// but before it can take the lock.
		b.mu.Lock()
		cancel()
		waitFor(t, "the cancelled waiter to want the lock", acquireWantsLock)
		b.held -= 60
		b.admit()
		b.mu.Unlock()

		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		short, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if _, err := b.acquire(short, 100); err != nil {
			t.Errorf("acquiring all the room afterwards: %v", err)
		}
	})
}

// waitFor polls until cond holds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// acquireWantsLock reports whether a goroutine in byteBudget.acquire is
// blocked on the mutex, which only its stack trace shows.
func acquireWantsLock() bool {
	buf := make([]byte, 1<<20)
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		header, frames, _ := strings.Cut(g, "\n")
		if strings.Contains(header, "[sync.Mutex.Lock") && strings.Contains(frames, "(*byteBudget).acquire(") {
			return true
		}
	}
	return false
}

func TestForBundle_Timeout(t *testing.T) {
	c, err := NewClient(ClientConfig{BaseURL: "https://share.example.com", APIToken: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	c.configCache = &PublicConfig{}
	b := c.forBundle()
	if got := b.httpClient.Timeout; got != 20*time.Minute {
		t.Errorf("bundle timeout = %v, want 20m", got)
	}
	if got := c.httpClient.Timeout; got != 5*time.Minute {
		t.Errorf("original timeout = %v, want 5m", got)
	}
	if b.httpClient.Transport != c.httpClient.Transport {
		t.Error("the transport is not shared")
	}
	if b.httpClient.CheckRedirect == nil || b.configCache != c.configCache || b.apiToken != c.apiToken || b.baseURL != c.baseURL {
		t.Error("the copy lost its redirect policy, config, token or URL")
	}
	if got := c.httpClient.Transport.(*http.Transport).MaxIdleConnsPerHost; got != bundleWorkers {
		t.Errorf("MaxIdleConnsPerHost = %d, want %d", got, bundleWorkers)
	}

	c.httpClient.Timeout = 0
	if got := c.forBundle().httpClient.Timeout; got != 0 {
		t.Errorf("no timeout became %v", got)
	}
}

func TestGetBundleFile_Retry(t *testing.T) {
	oldAfter := shortWaitAfter
	defer func() { shortWaitAfter = oldAfter }()

	for _, tc := range []struct {
		name       string
		status     int
		retryAfter string
		failures   int // answers with status before a 200
		requests   int
		wantStatus int // of the error; 0 for success
	}{
		{"429 twice", 429, "1", 2, 3, 0},
		{"503 longest wait", 503, "10", 1, 2, 0},
		{"long wait", 429, "3600", 99, 1, 429},
		{"just too long", 429, "11", 99, 1, 429},
		{"zero wait", 429, "0", 99, 1, 429},
		{"503 without the header", 503, "", 99, 1, 503},
		{"other status", 500, "1", 99, 1, 500},
		{"never recovers", 429, "1", 99, 4, 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var waits []time.Duration
			shortWaitAfter = func(d time.Duration) <-chan time.Time {
				waits = append(waits, d)
				ch := make(chan time.Time, 1)
				ch <- time.Time{}
				return ch
			}
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/f" || r.Header.Get("X-File-Password") != "pw" {
					t.Errorf("request = %s %s, password %q", r.Method, r.URL.Path, r.Header.Get("X-File-Password"))
				}
				if int(requests.Add(1)) <= tc.failures {
					if tc.retryAfter != "" {
						w.Header().Set("Retry-After", tc.retryAfter)
					}
					w.WriteHeader(tc.status)
					fmt.Fprint(w, `{"error":"later"}`)
					return
				}
				fmt.Fprint(w, "content")
			}))
			defer srv.Close()
			c, err := NewClient(ClientConfig{BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}

			resp, err := c.getBundleFile(t.Context(), "/f", "pw")
			if got := int(requests.Load()); got != tc.requests {
				t.Errorf("requests = %d, want %d", got, tc.requests)
			}
			if len(waits) != tc.requests-1 {
				t.Errorf("waits = %v, want %d", waits, tc.requests-1)
			}
			for _, d := range waits {
				if d.String() != tc.retryAfter+"s" {
					t.Errorf("waited %v, want %ss", d, tc.retryAfter)
				}
			}
			if tc.wantStatus != 0 {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.wantStatus {
					t.Fatalf("err = %v, want status %d", err, tc.wantStatus)
				}
				if tc.wantStatus == 429 && !errors.Is(err, ErrRateLimit) {
					t.Errorf("err = %v, want ErrRateLimit", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if body, _ := io.ReadAll(resp.Body); string(body) != "content" {
				t.Errorf("body = %q", body)
			}
		})
	}

	t.Run("cancelled while waiting", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		shortWaitAfter = func(time.Duration) <-chan time.Time {
			cancel()
			return nil // never fires
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
		}))
		defer srv.Close()
		c, err := NewClient(ClientConfig{BaseURL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.getBundleFile(ctx, "/f", ""); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

// While another file is being transferred, retries don't count and wait for one
// to stop; when one started or stopped since the last answer, the count starts
// again.
func TestRetryShortWait_ProgressByOthers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		active  int                 // other files in transfer at first
		events  func(tr *transfers) // what the others do, from second 0
		want    []int               // the seconds at which requests are made
		wantErr error
	}{
		{"none", 0, func(*transfers) {}, []int{0, 5, 10, 15}, ErrRateLimit},
		{"one came and went", 0, func(tr *transfers) {
			time.Sleep(12 * time.Second)
			tr.start()()
		}, []int{0, 5, 10, 15, 20, 25, 30}, ErrRateLimit},
		{"one starts right after the refusal", 0, func(tr *transfers) {
			time.Sleep(time.Second)
			tr.start()
		}, []int{0, 30, 90, 210, 450, 930, 1530, 2130, 2730, 3330}, context.DeadlineExceeded},
		{"one of two stops during the first wait", 2, func(tr *transfers) {
			time.Sleep(2 * time.Second)
			tr.add(-1)
		}, []int{0, 5, 30, 90, 210, 450, 930, 1530, 2130, 2730, 3330}, context.DeadlineExceeded},
		{"the only one stops after 10 minutes", 1, func(tr *transfers) {
			time.Sleep(10 * time.Minute)
			tr.add(-1)
		}, []int{0, 30, 90, 210, 450, 600, 605, 610, 615}, ErrRateLimit},
		{"another starts after 100 seconds", 1, func(tr *transfers) {
			time.Sleep(100 * time.Second)
			tr.add(1)
		}, []int{0, 30, 90, 210, 450, 930, 1530, 2130, 2730, 3330}, context.DeadlineExceeded},
		{"no change for an hour", 1, func(*transfers) {}, []int{0, 30, 90, 210, 450, 930, 1530, 2130, 2730, 3330}, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
				defer cancel()
				c := &Client{transfers: &transfers{active: tc.active}}
				begin := time.Now()
				go tc.events(c.transfers)
				var asked []int
				_, err := c.retryShortWait(ctx, func() (*http.Response, error) {
					asked = append(asked, int(time.Since(begin).Seconds()))
					return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"5"}}, Body: http.NoBody}, nil
				})
				if !errors.Is(err, tc.wantErr) || !slices.Equal(asked, tc.want) {
					t.Errorf("asked at %v, err = %v, want %v and %v", asked, err, tc.want, tc.wantErr)
				}
				if took := time.Since(begin); took > time.Hour {
					t.Errorf("returned %v after its context ended", took-time.Hour)
				}
			})
		})
	}
}

// waiting starts n files that are asked for while another is in transfer, one
// second apart, and returns a log of who asked when. answer, if set, is called
// during each request and says whether to accept it.
func waiting(ctx context.Context, tr *transfers, n int, answer func(i, request int) bool) func() []string {
	var mu sync.Mutex
	var asked []string
	c, begin := &Client{transfers: tr}, time.Now()
	for i := range n {
		go func() {
			time.Sleep(time.Duration(i) * time.Second)
			request := 0
			c.retryShortWait(ctx, func() (*http.Response, error) {
				mu.Lock()
				asked = append(asked, fmt.Sprintf("%c%d", 'a'+i, int(time.Since(begin).Seconds())))
				mu.Unlock()
				request++
				if answer != nil && answer(i, request) {
					return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
				}
				return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"5"}}, Body: http.NoBody}, nil
			})
		}()
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(asked)
	}
}

func countWaiters(tr *transfers) int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return len(tr.waiters)
}

// Each stop wakes the one file that waits longest; a start wakes none.
func TestRetryShortWait_OneTurnPerStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		tr := &transfers{active: 5}
		asked := waiting(ctx, tr, 3, func(_, request int) bool { return request == 2 })
		time.Sleep(10 * time.Second)
		for range 3 {
			tr.add(1)
			time.Sleep(time.Second)
			tr.add(-1)
			time.Sleep(time.Second)
		}
		if got, want := asked(), []string{"a0", "b1", "c2", "a11", "b13", "c15"}; !slices.Equal(got, want) {
			t.Errorf("asked %v, want %v", got, want)
		}
		if n := countWaiters(tr); n != 0 {
			t.Errorf("%d waiters left", n)
		}
	})
}

// A refused file keeps its place, and two stops at once wake two.
func TestRetryShortWait_KeepsItsPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		tr := &transfers{active: 5}
		asked := waiting(ctx, tr, 3, nil)
		time.Sleep(10 * time.Second)
		tr.add(-1) // a's turn, refused
		time.Sleep(8 * time.Second)
		tr.add(-1) // a's again
		time.Sleep(8 * time.Second)
		tr.add(-1) // a's and b's
		tr.add(-1)
		time.Sleep(time.Second)
		got := asked()
		slices.Sort(got[5:])
		if want := []string{"a0", "b1", "c2", "a10", "a18", "a26", "b26"}; !slices.Equal(got, want) {
			t.Errorf("asked %v, want %v", got, want)
		}
	})
}

// A stop during a file's only request must not be lost, whether that request is
// then refused or, with others waiting by now, accepted.
func TestRetryShortWait_StopDuringRequest(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tr := &transfers{active: 2}
			asked := waiting(ctx, tr, 2, func(i, request int) bool {
				if i == 0 && request == 1 {
					time.Sleep(500 * time.Millisecond)
					tr.add(-1)
					time.Sleep(time.Second) // b is refused meanwhile
					return accepted
				}
				return false
			})
			time.Sleep(15 * time.Second)
			want := []string{"a0", "b1", "a6"} // 5 s after the answer
			if accepted {
				want = []string{"a0", "b1", "b6"}
			}
			if got := asked(); !slices.Equal(got, want) {
				t.Errorf("accepted %v: asked %v, want %v", accepted, got, want)
			}
		})
	}
}

// A cancelled file leaves the queue and hands on a turn it can't use.
func TestRetryShortWait_CancelledWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := &transfers{active: 5}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first, cancelFirst := context.WithCancel(ctx)
		defer cancelFirst()
		waiting(first, tr, 1, nil)
		time.Sleep(time.Second)
		others := waiting(ctx, tr, 2, nil)
		time.Sleep(2 * time.Second)
		tr.add(-1) // the first one's turn, but it is still in its Retry-After
		synctest.Wait()
		cancelFirst()
		time.Sleep(8 * time.Second) // so it goes to the next, a
		if got, want := others(), []string{"a0", "b1", "a5"}; !slices.Equal(got, want) {
			t.Errorf("asked %v, want %v", got, want)
		}
		if n := countWaiters(tr); n != 2 {
			t.Errorf("%d waiters, want 2", n)
		}
	})
}

// Someone else holds the only place until second 12. All four files are asked
// for a last time at 15; the one that gets it has its answer after the others
// are refused, and must not be stopped by them giving up.
func TestRetryShortWait_AcceptedButNotCountedYet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, begin := &Client{transfers: &transfers{}}, time.Now()
		var mu sync.Mutex
		var taken bool
		requests := 0
		failed, err := runBundle(t.Context(), 4, func(ctx context.Context, i int) error {
			_, err := c.retryShortWait(ctx, func() (*http.Response, error) {
				mu.Lock()
				requests++
				accepted := !taken && time.Since(begin) > 12*time.Second
				taken = taken || accepted
				mu.Unlock()
				if accepted {
					time.Sleep(2 * time.Second)
					return &http.Response{StatusCode: 200, Body: http.NoBody}, ctx.Err()
				}
				return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"5"}}, Body: http.NoBody}, nil
			})
			if err != nil {
				return err
			}
			received := c.transfers.start()
			time.Sleep(20 * time.Second)
			mu.Lock()
			taken = false
			mu.Unlock()
			received()
			return nil
		})
		if err != nil {
			t.Errorf("file %d: %v after %v", failed, err, time.Since(begin))
		}
		if requests > 25 {
			t.Errorf("%d requests, want at most 25", requests)
		}
		t.Logf("%d requests in %v", requests, time.Since(begin))
	})
}

// When no place ever frees, a file of a bundle gives up one wait after its
// fourth request, and a single file right after it.
func TestRetryShortWait_GivesUp(t *testing.T) {
	for _, tc := range []struct {
		transfers *transfers
		want      time.Duration
	}{{nil, 15 * time.Second}, {&transfers{}, 20 * time.Second}} {
		synctest.Test(t, func(t *testing.T) {
			begin, requests := time.Now(), 0
			_, err := (&Client{transfers: tc.transfers}).retryShortWait(t.Context(), func() (*http.Response, error) {
				requests++
				return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"5"}}, Body: http.NoBody}, nil
			})
			if took := time.Since(begin); !errors.Is(err, ErrRateLimit) || requests != 4 || took != tc.want {
				t.Errorf("%d requests, err = %v after %v, want 4 and ErrRateLimit after %v", requests, err, took, tc.want)
			}
		})
	}
}

// Without a stop, one file is asked for at a time, on a schedule they share.
func TestRetryShortWait_SharedSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		asked := waiting(ctx, &transfers{active: 1}, 3, func(_, request int) bool { return request == 2 })
		time.Sleep(time.Hour)
		if got, want := asked(), []string{"a0", "b1", "c2", "a30", "b90", "c210"}; !slices.Equal(got, want) {
			t.Errorf("asked %v, want %v", got, want)
		}
	})
}

// heldBody is a download that takes a while to arrive.
type heldBody struct {
	io.Reader
	hold func()
}

func (b *heldBody) Read(p []byte) (int, error) {
	b.hold()
	return b.Reader.Read(p)
}

func (b *heldBody) Close() error { return nil }

// A server that sends one or two files at once, each for a while, and like the real
// one allows 50 file requests an hour, the refused ones included.
func TestDownloadBundle_StaysBelowHourlyLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		slots int // how many files the server sends at once
		files int
		takes func(n int) time.Duration // the nth file served, from 0
		most  int                       // requests
	}{
		{"two long ones first", 2, 6, func(n int) time.Duration {
			if n < 2 {
				return 10 * time.Minute
			}
			return time.Second
		}, 16},
		{"ten in turns", 2, 10, func(n int) time.Duration { return time.Minute + time.Duration(n)*7*time.Second }, 23},
		{"ten one by one", 1, 10, func(int) time.Duration { return time.Minute }, 25},
		{"twenty one by one", 1, 20, func(int) time.Duration { return time.Minute }, 46},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var mu sync.Mutex
				requests, serving, served := 0, 0, 0
				answer := func(r *http.Request, status int, h http.Header, body io.ReadCloser) (*http.Response, error) {
					return &http.Response{StatusCode: status, Header: h, Body: body, ContentLength: -1, Request: r}, nil
				}
				c, err := NewClient(ClientConfig{BaseURL: "http://share.example.com"})
				if err != nil {
					t.Fatal(err)
				}
				c.httpClient.Timeout = 0
				c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					defer time.Sleep(50 * time.Millisecond) // the answer's way back, with mu free
					if strings.HasSuffix(r.URL.Path, "/info") {
						var files []map[string]any
						for i := range tc.files {
							files = append(files, map[string]any{"position": i, "original_filename": fmt.Sprintf("%d.txt", i), "file_size": 1, "download_available": true})
						}
						raw, _ := json.Marshal(map[string]any{"bundle_code": fakeBundleCode, "file_count": tc.files, "files": files})
						return answer(r, 200, http.Header{}, io.NopCloser(bytes.NewReader(raw)))
					}
					mu.Lock()
					defer mu.Unlock()
					requests++
					if requests > 50 {
						return answer(r, 429, http.Header{"Retry-After": {"3600"}}, http.NoBody)
					}
					if serving == tc.slots {
						return answer(r, 429, http.Header{"Retry-After": {"5"}}, http.NoBody)
					}
					takes := tc.takes(served)
					serving++
					served++
					return answer(r, 200, http.Header{}, &heldBody{strings.NewReader("x"), sync.OnceFunc(func() {
						time.Sleep(takes)
						mu.Lock()
						defer mu.Unlock()
						serving--
					})})
				})
				begin := time.Now()
				_, err = c.DownloadBundle(t.Context(), &BundleLink{BaseURL: "http://share.example.com", BundleCode: fakeBundleCode}, t.TempDir(), nil)
				t.Logf("%d requests in %v", requests, time.Since(begin))
				if err != nil || requests > tc.most {
					t.Errorf("%d requests, err = %v, want at most %d and success", requests, err, tc.most)
				}
			})
		})
	}
}

// chunkServer is a server for one chunked upload of a 2500 byte file. It
// answers the start with these values and is always too busy to complete it.
func chunkServer(t *testing.T, chunkSize int64, totalChunks int) (c *Client, path string, requests func() []string) {
	const id = "00000000-0000-4000-8000-000000000000"
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/config" {
			fmt.Fprint(w, `{"max_file_size":1048576,"chunked_upload_threshold":1000,"chunk_size":1000}`)
			return
		}
		io.Copy(io.Discard, r.Body)
		what := strings.Split(r.URL.Path, "/")[3] // /api/upload/<what>/...
		mu.Lock()
		seen = append(seen, what)
		mu.Unlock()
		switch what {
		case "init":
			fmt.Fprintf(w, `{"upload_id":%q,"chunk_size":%d,"total_chunks":%d}`, id, chunkSize, totalChunks)
		case "complete":
			w.Header().Set("Retry-After", "5")
			http.Error(w, `{"error":"busy","code":"ASSEMBLY_BUSY"}`, 503)
		default:
			fmt.Fprint(w, `{}`)
		}
	}))
	t.Cleanup(srv.Close)
	return bundleClient(t, srv), writeBundleFiles(t, strings.Repeat("x", 2500))[0], func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func TestUploadChunked_BusyServerAskedFourTimes(t *testing.T) {
	waits := noShortWaits(t)
	c, path, requests := chunkServer(t, 1000, 3)
	_, err := c.Upload(t.Context(), path, &UploadOptions{Encrypt: EncryptNever})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 503 {
		t.Errorf("err = %v, want the 503", err)
	}
	want := []string{"init", "chunk", "chunk", "chunk", "complete", "complete", "complete", "complete", "cancel"}
	if got := requests(); !slices.Equal(got, want) || len(waits()) != 3 {
		t.Errorf("requests %v and %d waits, want %v and 3", got, len(waits()), want)
	}
}

func TestUploadChunked_RefusesBadChunks(t *testing.T) {
	for _, tc := range []struct {
		chunkSize   int64
		totalChunks int
	}{
		{0, 3}, {-1000, 3}, {1 << 50, 1}, {maxChunkSize + 1, 1},
		{1000, 2}, {1000, 4}, {1000, 0}, {1000, -3}, {1, 1 << 30},
	} {
		c, path, requests := chunkServer(t, tc.chunkSize, tc.totalChunks)
		if _, err := c.Upload(t.Context(), path, &UploadOptions{Encrypt: EncryptNever}); err == nil || !strings.Contains(err.Error(), "server returned an invalid") {
			t.Errorf("%+v: err = %v, want it refused", tc, err)
		}
		if got := requests(); !slices.Equal(got, []string{"init", "cancel"}) {
			t.Errorf("%+v: requests %v, want init and cancel", tc, got)
		}
	}
}

func TestCheckChunks_Accepts(t *testing.T) {
	const mb = 1 << 20
	for _, tc := range []struct {
		size, chunkSize int64
		totalChunks     int
	}{
		{1, 5 * mb, 1}, {5 * mb, 5 * mb, 1}, {5*mb + 1, 5 * mb, 2}, {100*mb - 1, 5 * mb, 20},
		{100 * mb, 10 * mb, 10}, {5000 * mb, 20 * mb, 250}, {64 * mb, maxChunkSize, 1}, {3, 1, 3},
	} {
		if err := checkChunks(tc.size, tc.chunkSize, tc.totalChunks); err != nil {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestHandleResponse_SizeLimit(t *testing.T) {
	old := maxJSONResponse
	maxJSONResponse = 1000
	t.Cleanup(func() { maxJSONResponse = old })
	decode := func(size int) error {
		body := `{"x":"` + strings.Repeat("y", size-8) + `"}`
		var out struct{ X string }
		return handleResponse(&http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, &out)
	}
	if err := decode(1000); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := decode(1001); err == nil || !strings.Contains(err.Error(), "larger than the limit of 1000 bytes") {
		t.Errorf("over the limit: %v", err)
	}
}

// The largest page the server can send: 100 bundles of 100 files, whose names
// are 255 bytes that JSON writes as 6 each.
func TestMaxJSONResponse_FitsLargestPage(t *testing.T) {
	const big = 1<<63 - 1
	b := UserBundle{ID: big, BundleCode: strings.Repeat("c", 32), FileCount: 100, TotalSize: big}
	for i := range 100 {
		b.Files = append(b.Files, UserBundleFile{Position: i, Name: strings.Repeat("&", 255), Size: big, CompletedDownloads: big})
	}
	raw, err := json.Marshal(UserBundlesResponse{Bundles: slices.Repeat([]UserBundle{b}, 100), Total: big})
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(raw)) > maxJSONResponse {
		t.Errorf("a full page takes %d bytes, more than %d", len(raw), maxJSONResponse)
	}
}

// uploadSimple holds the file once: the form is made at its final size.
func TestUploadSimple_AllocatesOnce(t *testing.T) {
	skipIfGrowingCopies(t)
	const size = 32 << 20
	path := writeBundleFiles(t, strings.Repeat("x", size))[0]
	c, err := NewClient(ClientConfig{BaseURL: "http://share.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(uploadOK)), Request: r}, nil
	})
	name := strings.Repeat("\"", 251) + ".txt" // each is escaped in the form
	hours, limit := 1000000, 1000000
	opts := &UploadOptions{ExpiresInHours: &hours, DownloadLimit: &limit, Password: strings.Repeat("p", 100000)}
	for _, src := range []uploadSource{fileSource(path, name, size), memorySource(name, make([]byte, size))} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := c.uploadSimple(t.Context(), src, opts, true); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		if got := int64(after.TotalAlloc - before.TotalAlloc); got > plainMemory(size) {
			t.Errorf("allocated %d bytes to send %d", got, size)
		}
	}
}

// progressLog records progress callbacks, which may come from another goroutine.
type progressLog struct {
	mu    sync.Mutex
	calls []UploadProgress
}

func (l *progressLog) add(p UploadProgress) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, p)
}

func (l *progressLog) all() []UploadProgress {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.calls)
}

// checkProgress fails unless the calls only go up and end at 100% of size.
func checkProgress(t *testing.T, calls []UploadProgress, size int64) {
	t.Helper()
	if len(calls) == 0 {
		t.Fatal("no progress reported")
	}
	last := int64(-1)
	for _, p := range calls {
		if p.BytesUploaded <= last || p.BytesUploaded > size || p.TotalBytes != size || p.Percentage < 0 || p.Percentage > 100 {
			t.Fatalf("progress %+v after %d bytes of %d", p, last, size)
		}
		last = p.BytesUploaded
	}
	if p := calls[len(calls)-1]; p.BytesUploaded != size || p.Percentage != 100 {
		t.Errorf("last progress = %+v, want %d bytes, 100%%", p, size)
	}
}

const uploadOK = `{"claim_code":"AbCdEfGh12345678","original_filename":"f.bin"}`

func TestUploadSimple_ProgressCountsSentBytes(t *testing.T) {
	const size = 32 << 20
	arrived, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		if r.ContentLength <= size {
			t.Errorf("Content-Length = %d, want more than %d", r.ContentLength, size)
		}
		io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, uploadOK)
	}))
	defer srv.Close()
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	c, err := NewClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	var log progressLog
	done := make(chan error, 1)
	go func() {
		_, err := c.uploadSimple(t.Context(), memorySource("f.bin", make([]byte, size)), &UploadOptions{OnProgress: log.add}, false)
		done <- err
	}()
	select {
	case <-arrived:
	case err := <-done:
		t.Fatalf("upload ended early: %v", err)
	}
	// Let the client fill the socket buffers: wait until progress stands still.
	for n := -1; n != len(log.all()); time.Sleep(50 * time.Millisecond) {
		n = len(log.all())
	}
	for _, p := range log.all() {
		if p.Percentage >= 100 || p.BytesUploaded >= size {
			t.Fatalf("progress %+v before the server read anything", p)
		}
	}
	releaseOnce()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkProgress(t, log.all(), size)
}

func TestUploadSimple_ProgressSizes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read it all, then ask for it again at the final address.
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/api/upload" {
			http.Redirect(w, r, "/api/upload2", http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, uploadOK)
	}))
	defer srv.Close()
	c, err := NewClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 1 << 20} {
		var log progressLog
		if _, err := c.uploadSimple(t.Context(), memorySource("f.bin", make([]byte, size)), &UploadOptions{OnProgress: log.add}, false); err != nil {
			t.Fatal(err)
		}
		checkProgress(t, log.all(), int64(size))
	}
}

// A redirect that comes before the whole body was sent: the second attempt
// must be counted too.
func TestUploadSimple_ProgressOnReplay(t *testing.T) {
	const size = 1 << 20
	c, err := NewClient(ClientConfig{BaseURL: "http://share.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var log progressLog
	requests := 0
	c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		requests++
		if requests == 1 {
			io.CopyN(io.Discard, r.Body, 1000)
			return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"/api/upload2"}}, Body: http.NoBody, Request: r}, nil
		}
		if calls := log.all(); len(calls) == 0 || calls[len(calls)-1].BytesUploaded >= size/2 {
			t.Errorf("progress before the replay = %+v, want a small part", calls)
		}
		io.Copy(io.Discard, r.Body)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(uploadOK)), Request: r}, nil
	})
	if _, err := c.uploadSimple(t.Context(), memorySource("f.bin", make([]byte, size)), &UploadOptions{OnProgress: log.add}, false); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Errorf("requests = %d, want 2", requests)
	}
	checkProgress(t, log.all(), size)
}

// The transport may still be sending when an early error ends the upload.
func TestUploadSimple_NoProgressAfterReturn(t *testing.T) {
	var returned, late atomic.Bool
	inFirst := make(chan struct{})
	entered := sync.OnceFunc(func() { close(inFirst) })
	c, err := NewClient(ClientConfig{BaseURL: "http://share.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	sent := make(chan struct{})
	c.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		go func() { // like net/http, keeps reading after the response
			defer close(sent)
			io.CopyN(io.Discard, r.Body, 1000)
			entered()
			for !returned.Load() {
				time.Sleep(time.Millisecond)
			}
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}()
		<-inFirst
		return &http.Response{StatusCode: 413, Status: "413", Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(nil)), Request: r}, nil
	})
	_, err = c.uploadSimple(t.Context(), memorySource("f.bin", make([]byte, 1<<20)), &UploadOptions{OnProgress: func(UploadProgress) {
		if returned.Load() {
			late.Store(true)
		}
	}}, false)
	returned.Store(true)
	if !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("err = %v, want ErrFileTooLarge", err)
	}
	<-sent
	if late.Load() {
		t.Error("OnProgress was called after the upload returned")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
