package oidcserver

import (
	"container/list"
	"context"
	"crypto/sha256"
	"sync"
	"time"
)

const (
	passwordAttempts   = 5
	passwordWindow     = 5 * time.Minute
	passwordMaxTracked = 4096
	passwordMaxRunning = 2
)

type passwordAttemptWindow struct {
	key      [sha256.Size]byte
	expires  time.Time
	attempts int
}

// passwordThrottle limits attempts within a fixed window and caps concurrent password checks.
// Its zero value is ready to use.
type passwordThrottle struct {
	mu      sync.Mutex
	windows map[[sha256.Size]byte]*list.Element
	expiry  list.List // Oldest window first; attempts never extend a window.
	running int
}

// acquire reserves a check when it returns zero. The caller must then call release.
func (t *passwordThrottle) acquire(username string) time.Duration {
	// Use a fixed-size key since the submitted username is untrusted.
	key := sha256.Sum256([]byte(username))
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	for oldest := t.expiry.Front(); oldest != nil; oldest = t.expiry.Front() {
		window := oldest.Value.(*passwordAttemptWindow)
		if now.Before(window.expires) {
			break
		}
		delete(t.windows, window.key)
		t.expiry.Remove(oldest)
	}

	var window *passwordAttemptWindow
	if entry := t.windows[key]; entry != nil {
		window = entry.Value.(*passwordAttemptWindow)
		if window.attempts >= passwordAttempts {
			return window.expires.Sub(now)
		}
	} else if len(t.windows) >= passwordMaxTracked {
		// Don't evict active windows to admit new usernames.
		return t.expiry.Front().Value.(*passwordAttemptWindow).expires.Sub(now)
	}
	if t.running >= passwordMaxRunning {
		return time.Second
	}

	if window == nil {
		if t.windows == nil {
			t.windows = make(map[[sha256.Size]byte]*list.Element)
		}
		window = &passwordAttemptWindow{key: key, expires: now.Add(passwordWindow)}
		t.windows[key] = t.expiry.PushBack(window)
	}
	window.attempts++
	t.running++
	return 0
}

func (t *passwordThrottle) release() {
	t.mu.Lock()
	t.running--
	t.mu.Unlock()
}

func (l *loginServer) verifyPassword(ctx context.Context, username string, password []byte) (uid string, retryAfter time.Duration, err error) {
	if retryAfter = l.passwordThrottle.acquire(username); retryAfter > 0 {
		return "", retryAfter, nil
	}
	defer l.passwordThrottle.release()
	uid, err = l.users.VerifyPassword(ctx, username, password)
	return uid, 0, err
}
