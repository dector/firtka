package services

import (
	"context"
	"database/sql"
	"errors"

	gonanoid "github.com/matoous/go-nanoid/v2"
)

// Service describes a registered OIDC client without exposing its secret.
type Service struct {
	ClientID    string
	Name        string
	RedirectURI string
	Active      bool
	// Sign-in changes invalidate pending requests and codes. UserInfo revocation is independent.
	SignInVersion   int64
	UserInfoVersion int64
}

type SQLite struct{ db *sql.DB }

const (
	clientIDAlphabet = "23456789abcdefghjkmnpqrstuvwxyz"
	clientIDLength   = 26
)

const serviceSchema = `CREATE TABLE IF NOT EXISTS services (
	client_id TEXT PRIMARY KEY NOT NULL CHECK (client_id <> ''),
	client_secret TEXT NOT NULL CHECK (client_secret <> ''),
	redirect_uri TEXT NOT NULL CHECK (redirect_uri <> '')
)`

const managementSchema = `
	ALTER TABLE services ADD COLUMN name TEXT NOT NULL DEFAULT '';
	ALTER TABLE services ADD COLUMN active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1));
	ALTER TABLE services ADD COLUMN deleted_at INTEGER;
	ALTER TABLE services ADD COLUMN sign_in_version INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE services ADD COLUMN user_info_version INTEGER NOT NULL DEFAULT 0;
`

func New(ctx context.Context, db *sql.DB) (*SQLite, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, serviceSchema); err != nil {
		return nil, err
	}
	// The service table predates the account schema version and can be registered independently.
	var managed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pragma_table_info('services') WHERE name = 'sign_in_version')`).Scan(&managed); err != nil {
		return nil, err
	}
	if !managed {
		if _, err := tx.ExecContext(ctx, managementSchema); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &SQLite{db: db}, nil
}

func (s *SQLite) Lookup(ctx context.Context, id string) (service Service, secret string, err error) {
	service.ClientID = id
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(name, ''), client_id), redirect_uri, active,
		sign_in_version, user_info_version, client_secret
		FROM services WHERE client_id = ? AND active = 1 AND deleted_at IS NULL`, id).
		Scan(&service.Name, &service.RedirectURI, &service.Active, &service.SignInVersion, &service.UserInfoVersion, &secret)
	return
}

func (s *SQLite) List(ctx context.Context) ([]Service, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT client_id, COALESCE(NULLIF(name, ''), client_id), redirect_uri, active
		FROM services WHERE deleted_at IS NULL ORDER BY client_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var services []Service
	for rows.Next() {
		var service Service
		if err := rows.Scan(&service.ClientID, &service.Name, &service.RedirectURI, &service.Active); err != nil {
			return nil, err
		}
		services = append(services, service)
	}
	return services, rows.Err()
}

// Get returns an active or inactive service for the admin console without its secret.
func (s *SQLite) Get(ctx context.Context, id string) (service Service, err error) {
	service.ClientID = id
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(name, ''), client_id), redirect_uri, active
		FROM services WHERE client_id = ? AND deleted_at IS NULL`, id).
		Scan(&service.Name, &service.RedirectURI, &service.Active)
	return
}

func (s *SQLite) Create(ctx context.Context, secret, name, redirectURI string) (string, error) {
	for range 3 {
		id, err := gonanoid.Generate(clientIDAlphabet, clientIDLength)
		if err != nil {
			return "", err
		}
		var createdID string
		err = s.db.QueryRowContext(ctx, `INSERT INTO services (client_id, client_secret, name, redirect_uri)
			VALUES (?, ?, ?, ?) ON CONFLICT(client_id) DO NOTHING RETURNING client_id`, id, secret, name, redirectURI).Scan(&createdID)
		if !errors.Is(err, sql.ErrNoRows) {
			return createdID, err
		}
	}
	return "", errors.New("could not generate a unique client ID")
}

func (s *SQLite) Update(ctx context.Context, id, name, redirectURI string) error {
	return requireService(s.db.ExecContext(ctx, `UPDATE services SET name = ?,
		sign_in_version = sign_in_version + (redirect_uri <> ?), redirect_uri = ?
		WHERE client_id = ? AND deleted_at IS NULL`, name, redirectURI, redirectURI, id))
}

func (s *SQLite) SetActive(ctx context.Context, id string, active, revokeUserInfo bool) error {
	return requireService(s.db.ExecContext(ctx, `UPDATE services SET active = ?, sign_in_version = sign_in_version + 1,
		user_info_version = user_info_version + ? WHERE client_id = ? AND active <> ? AND deleted_at IS NULL`,
		active, !active && revokeUserInfo, id, active))
}

func (s *SQLite) SoftDelete(ctx context.Context, id string, revokeUserInfo bool) error {
	return requireService(s.db.ExecContext(ctx, `UPDATE services SET deleted_at = unixepoch(), active = 0,
		sign_in_version = sign_in_version + 1, user_info_version = user_info_version + ?
		WHERE client_id = ? AND deleted_at IS NULL`, revokeUserInfo, id))
}

// UserInfoVersion includes inactive and deleted rows so unrevoked grants can expire normally.
func (s *SQLite) UserInfoVersion(ctx context.Context, id string) (version int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT user_info_version FROM services WHERE client_id = ?`, id).Scan(&version)
	return
}

func requireService(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}
