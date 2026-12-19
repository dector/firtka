package users

import (
	"context"
	"slices"
	"time"
)

type LoginEvent struct {
	ID          int64
	Time        time.Time
	Username    string
	ClientID    string
	ServiceName string
	Succeeded   bool
}

func (s *SQLite) RecordLogin(ctx context.Context, event LoginEvent) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO login_history (occurred_at, username, client_id, service_name, succeeded)
		VALUES (?, ?, ?, ?, ?)`, event.Time.UnixMilli(), event.Username, event.ClientID, event.ServiceName, event.Succeeded)
	return err
}

// LoginHistory returns events newest first. For newer pages, read forward from
// the cursor so the query finds the immediately adjacent page.
func (s *SQLite) LoginHistory(ctx context.Context, cursor int64, newer bool, limit int) (events []LoginEvent, more bool, err error) {
	query := `SELECT id, occurred_at, username, client_id, service_name, succeeded FROM login_history`
	args := []any{limit + 1}
	switch {
	case newer:
		query += ` WHERE id > ? ORDER BY id ASC LIMIT ?`
		args = []any{cursor, limit + 1}
	case cursor > 0:
		query += ` WHERE id < ? ORDER BY id DESC LIMIT ?`
		args = []any{cursor, limit + 1}
	default:
		query += ` ORDER BY id DESC LIMIT ?`
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var event LoginEvent
		var millis int64
		if err := rows.Scan(&event.ID, &millis, &event.Username, &event.ClientID, &event.ServiceName, &event.Succeeded); err != nil {
			return nil, false, err
		}
		event.Time = time.UnixMilli(millis).UTC()
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more = len(events) > limit
	if more {
		events = events[:limit]
	}
	if newer {
		slices.Reverse(events)
	}
	return events, more, nil
}
