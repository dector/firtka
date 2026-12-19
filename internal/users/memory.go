package users

import (
	"context"
	"sync"
)

// Memory stores distinct usernames for the lifetime of the server.
type Memory struct {
	mu    sync.RWMutex
	names map[string]struct{}
}

func (m *Memory) Record(_ context.Context, username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.names == nil {
		m.names = make(map[string]struct{})
	}
	m.names[username] = struct{}{}
	return nil
}

func (m *Memory) List(context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make([]string, 0, len(m.names))
	for name := range m.names {
		names = append(names, name)
	}
	return names, nil
}
