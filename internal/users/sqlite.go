package users

import (
	"context"
	"database/sql"
	"errors"
	"strings"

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

func (s *SQLite) Add(ctx context.Context, username string, password []byte) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username must not be empty")
	}
	if len(password) < 12 || len(password) > 72 {
		return errors.New("password must be 12 to 72 bytes")
	}
	hash, err := bcrypt.GenerateFromPassword(password, passwordCost)
	if err != nil {
		return err
	}
	uid, err := newUID()
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO users (uid, username, password_hash) VALUES (?, ?, ?) ON CONFLICT(username) DO NOTHING`, uid, username, hash)
	if err != nil {
		return err
	}
	added, err := result.RowsAffected()
	if err == nil && added == 0 {
		return errors.New("username already exists")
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
	err := s.db.QueryRowContext(ctx, `SELECT uid, password_hash FROM users WHERE username = ?`, username).Scan(&uid, &hash)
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

func (s *SQLite) List(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT username FROM users`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
