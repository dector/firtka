package services

import (
	"context"
	"database/sql"
)

// Service contains the public fields of a registered OIDC client.
type Service struct {
	ClientID    string
	RedirectURI string
}

type SQLite struct{ db *sql.DB }

func New(ctx context.Context, db *sql.DB) (*SQLite, error) {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS services (
		client_id TEXT PRIMARY KEY NOT NULL CHECK (client_id <> ''),
		client_secret TEXT NOT NULL CHECK (client_secret <> ''),
		redirect_uri TEXT NOT NULL CHECK (redirect_uri <> '')
	)`); err != nil {
		return nil, err
	}
	return &SQLite{db: db}, nil
}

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
