package users

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const passwordCost = 12

type SQLite struct {
	db        *sql.DB
	dummyHash []byte
}

func New(ctx context.Context, db *sql.DB) (*SQLite, error) {
	if err := migrate(ctx, db); err != nil {
		return nil, err
	}
	// Use the same password verification cost for unknown usernames.
	dummy, err := bcrypt.GenerateFromPassword([]byte("unused dummy password"), passwordCost)
	if err != nil {
		return nil, err
	}
	return &SQLite{db: db, dummyHash: dummy}, nil
}

var (
	ErrUsernameEmpty  = errors.New("username must not be empty")
	ErrPasswordLength = errors.New("password must be 12 to 72 bytes")
	ErrUsernameTaken  = errors.New("username already exists")
)

func accountPasswordHash(username string, password []byte) ([]byte, error) {
	if username == "" {
		return nil, ErrUsernameEmpty
	}
	if len(password) < 12 || len(password) > 72 {
		return nil, ErrPasswordLength
	}
	return bcrypt.GenerateFromPassword(password, passwordCost)
}

func (s *SQLite) Add(ctx context.Context, username string, password []byte) error {
	username = strings.TrimSpace(username)
	hash, err := accountPasswordHash(username, password)
	if err != nil {
		return err
	}
	uid, err := newUID()
	if err != nil {
		return err
	}
	return insertUser(ctx, s.db, uid, username, hash)
}

func insertUser(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, uid, username string, hash []byte) error {
	result, err := db.ExecContext(ctx, `INSERT INTO users (uid, username, password_hash) VALUES (?, ?, ?) ON CONFLICT(username) DO NOTHING`, uid, username, hash)
	if err != nil {
		return err
	}
	added, err := result.RowsAffected()
	if err == nil && added == 0 {
		return ErrUsernameTaken
	}
	return err
}

// VerifyPassword returns the user's UID, or an empty string for invalid credentials.
func (s *SQLite) VerifyPassword(ctx context.Context, username string, password []byte) (string, error) {
	if len(password) > 72 {
		return "", nil
	}
	var uid string
	var hash []byte
	err := s.db.QueryRowContext(ctx, `SELECT uid, password_hash FROM users WHERE username = ? AND active = 1`, username).Scan(&uid, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		_ = bcrypt.CompareHashAndPassword(s.dummyHash, password)
		return "", nil
	}
	if err != nil {
		return "", err
	}
	err = bcrypt.CompareHashAndPassword(hash, password)
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return uid, nil
}

type AccountSummary struct {
	UID          string
	Username     string
	IsAdmin      bool
	Active       bool
	LastSignIn   *time.Time
	ServiceNames []string
}

func (s *SQLite) ListAccounts(ctx context.Context) ([]AccountSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		WITH accounts AS (
			SELECT u.uid, u.username, u.active, EXISTS (
				SELECT 1 FROM global_role_assignments WHERE user_uid = u.uid AND role = 'admin'
			) AS is_admin, EXISTS (
				SELECT 1 FROM all_service_access WHERE user_uid = u.uid
			) AS has_all_services
			FROM users AS u
		)
		SELECT u.uid, u.username, u.is_admin, u.active, h.last_sign_in, (
			SELECT json_group_array(COALESCE(NULLIF(s.name, ''), s.client_id) ORDER BY COALESCE(NULLIF(s.name, ''), s.client_id), s.client_id)
			FROM services AS s
			WHERE s.active = 1 AND s.deleted_at IS NULL AND (
				u.is_admin OR u.has_all_services OR EXISTS (
					SELECT 1 FROM service_access WHERE user_uid = u.uid AND client_id = s.client_id
				)
			)
		)
		FROM accounts AS u
		LEFT JOIN (
			SELECT username, MAX(occurred_at) AS last_sign_in
			FROM login_history WHERE succeeded = 1 GROUP BY username
		) AS h ON h.username = u.username
		ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var accounts []AccountSummary
	for rows.Next() {
		var account AccountSummary
		var millis sql.NullInt64
		var namesJSON []byte
		if err := rows.Scan(&account.UID, &account.Username, &account.IsAdmin, &account.Active, &millis, &namesJSON); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(namesJSON, &account.ServiceNames); err != nil {
			return nil, err
		}
		if millis.Valid {
			lastSignIn := time.UnixMilli(millis.Int64).UTC()
			account.LastSignIn = &lastSignIn
		}
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}
