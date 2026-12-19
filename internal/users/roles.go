package users

import (
	"context"
	"database/sql"
	"errors"
)

var ErrUserNotFound = errors.New("user not found")

func (s *SQLite) LookupUID(ctx context.Context, username string) (string, error) {
	var uid string
	err := s.db.QueryRowContext(ctx, `SELECT uid FROM users WHERE username = ?`, username).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUserNotFound
	}
	return uid, err
}

func (s *SQLite) IsAdmin(ctx context.Context, uid string) (bool, error) {
	var admin bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM global_role_assignments WHERE user_uid = ? AND role = 'admin'
	)`, uid).Scan(&admin)
	return admin, err
}

func (s *SQLite) SetAdmin(ctx context.Context, uid string, grant bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE uid = ?)`, uid).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrUserNotFound
	}
	if grant {
		_, err = tx.ExecContext(ctx, `INSERT INTO global_role_assignments (user_uid, role) VALUES (?, 'admin')
			ON CONFLICT(user_uid, role) DO NOTHING`, uid)
	} else {
		_, err = tx.ExecContext(ctx, `DELETE FROM global_role_assignments WHERE user_uid = ? AND role = 'admin'`, uid)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
