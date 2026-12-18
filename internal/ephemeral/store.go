package ephemeral

import (
	"sync"
	"time"
)

type entry[T any] struct {
	value   T
	expires time.Time
}

// Store holds expiring values in memory. Get and Take reject expired values.
type Store[T any] struct {
	mu          sync.Mutex
	entries     map[string]entry[T]
	nextCleanup time.Time
}

func (s *Store[T]) Put(key string, value T, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.entries == nil {
		s.entries = make(map[string]entry[T])
	}
	if now.After(s.nextCleanup) {
		for key, entry := range s.entries {
			if !now.Before(entry.expires) {
				delete(s.entries, key)
			}
		}
		s.nextCleanup = now.Add(time.Minute)
	}
	s.entries[key] = entry[T]{value, now.Add(ttl)}
}

func (s *Store[T]) Get(key string) (T, bool)  { return s.read(key, false) }
func (s *Store[T]) Take(key string) (T, bool) { return s.read(key, true) }

func (s *Store[T]) read(key string, consume bool) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.entries[key]; ok {
		valid := time.Now().Before(entry.expires)
		if consume || !valid {
			delete(s.entries, key)
		}
		if valid {
			return entry.value, true
		}
	}
	var zero T
	return zero, false
}
