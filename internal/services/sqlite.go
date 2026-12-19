package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	gonanoid "github.com/matoous/go-nanoid/v2"
)

// Service describes a registered OIDC client without exposing its secret.
type Service struct {
	ClientID  string
	Name      string
	Callbacks CallbackConfig
	Active    bool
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
	callbacks TEXT NOT NULL CHECK (callbacks <> '')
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
	if err := migrateCallbacks(ctx, tx); err != nil {
		return nil, fmt.Errorf("migrate service callbacks: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &SQLite{db: db}, nil
}

func (s *SQLite) Lookup(ctx context.Context, id string) (service Service, secret string, err error) {
	service.ClientID = id
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(name, ''), client_id), callbacks, active,
		sign_in_version, user_info_version, client_secret
		FROM services WHERE client_id = ? AND active = 1 AND deleted_at IS NULL`, id).
		Scan(&service.Name, (*storedCallbacks)(&service.Callbacks), &service.Active, &service.SignInVersion, &service.UserInfoVersion, &secret)
	return
}

func (s *SQLite) List(ctx context.Context) ([]Service, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT client_id, COALESCE(NULLIF(name, ''), client_id), callbacks, active
		FROM services WHERE deleted_at IS NULL ORDER BY client_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var services []Service
	for rows.Next() {
		var service Service
		if err := rows.Scan(&service.ClientID, &service.Name, (*storedCallbacks)(&service.Callbacks), &service.Active); err != nil {
			return nil, err
		}
		services = append(services, service)
	}
	return services, rows.Err()
}

// Get returns an active or inactive service for the admin console without its secret.
func (s *SQLite) Get(ctx context.Context, id string) (service Service, err error) {
	service.ClientID = id
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(name, ''), client_id), callbacks, active
		FROM services WHERE client_id = ? AND deleted_at IS NULL`, id).
		Scan(&service.Name, (*storedCallbacks)(&service.Callbacks), &service.Active)
	return
}

func (s *SQLite) Create(ctx context.Context, secret, name string, callbacks CallbackConfig) (string, error) {
	encoded, err := encodeCallbacks(callbacks)
	if err != nil {
		return "", err
	}
	for range 3 {
		id, err := gonanoid.Generate(clientIDAlphabet, clientIDLength)
		if err != nil {
			return "", err
		}
		var createdID string
		err = s.db.QueryRowContext(ctx, `INSERT INTO services (client_id, client_secret, name, callbacks)
			VALUES (?, ?, ?, ?) ON CONFLICT(client_id) DO NOTHING RETURNING client_id`, id, secret, name, encoded).Scan(&createdID)
		if !errors.Is(err, sql.ErrNoRows) {
			return createdID, err
		}
	}
	return "", errors.New("could not generate a unique client ID")
}

func (s *SQLite) Update(ctx context.Context, id, name string, callbacks CallbackConfig) error {
	encoded, err := encodeCallbacks(callbacks)
	if err != nil {
		return err
	}
	return requireService(s.db.ExecContext(ctx, `UPDATE services SET name = ?,
		sign_in_version = sign_in_version + (callbacks <> ?), callbacks = ?
		WHERE client_id = ? AND deleted_at IS NULL`, name, encoded, encoded, id))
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

type storedCallbacks CallbackConfig

func (c *storedCallbacks) Scan(value any) error {
	text, ok := value.(string)
	if !ok {
		return fmt.Errorf("expected callback configuration as text, got %T", value)
	}
	return json.Unmarshal([]byte(text), c)
}

func encodeCallbacks(c CallbackConfig) (string, error) {
	if _, err := c.RedirectURIs(); err != nil {
		return "", err
	}
	data, err := json.Marshal(c)
	return string(data), err
}

func migrateCallbacks(ctx context.Context, tx *sql.Tx) error {
	var legacy bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pragma_table_info('services') WHERE name = 'redirect_uri')`).Scan(&legacy); err != nil || !legacy {
		return err
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE services ADD COLUMN callbacks TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT client_id, redirect_uri FROM services`)
	if err != nil {
		return err
	}
	defer rows.Close()
	configs := make(map[string]string)
	for rows.Next() {
		var id, uri string
		if err := rows.Scan(&id, &uri); err != nil {
			return err
		}
		config, err := legacyCallback(uri)
		if err != nil {
			return fmt.Errorf("client %q: %w", id, err)
		}
		encoded, err := encodeCallbacks(config)
		if err != nil {
			return err
		}
		configs[id] = encoded
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, config := range configs {
		if _, err := tx.ExecContext(ctx, `UPDATE services SET callbacks = ? WHERE client_id = ?`, config, id); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `ALTER TABLE services DROP COLUMN redirect_uri`)
	return err
}
