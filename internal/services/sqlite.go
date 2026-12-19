package services

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// Service contains the public fields of a registered OIDC client.
type Service struct {
	ClientID    string
	RedirectURI string
}

type SQLite struct{ db *sql.DB }

func Open(ctx context.Context, path string) (*SQLite, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	// The database holds client secrets. Create new files with owner-only access.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	options := url.Values{"_pragma": {"busy_timeout(5000)"}}
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: options.Encode()}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS services (
		client_id TEXT PRIMARY KEY NOT NULL CHECK (client_id <> ''),
		client_secret TEXT NOT NULL CHECK (client_secret <> ''),
		redirect_uri TEXT NOT NULL CHECK (redirect_uri <> '')
	)`); err != nil {
		db.Close()
		return nil, err
	}
	return &SQLite{db: db}, nil
}

func (s *SQLite) Close() error { return s.db.Close() }

func (s *SQLite) Lookup(ctx context.Context, id string) (service Service, secret string, err error) {
	service.ClientID = id
	err = s.db.QueryRowContext(ctx, `SELECT redirect_uri, client_secret FROM services WHERE client_id = ?`, id).
		Scan(&service.RedirectURI, &secret)
	return
}

func (s *SQLite) List(ctx context.Context) ([]Service, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT client_id, redirect_uri FROM services ORDER BY client_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var services []Service
	for rows.Next() {
		var service Service
		if err := rows.Scan(&service.ClientID, &service.RedirectURI); err != nil {
			return nil, err
		}
		services = append(services, service)
	}
	return services, rows.Err()
}
