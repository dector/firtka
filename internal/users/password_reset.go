package users

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

const passwordResetLifetime = 30 * time.Minute

var ErrPasswordResetUnavailable = errors.New("password reset link is invalid, expired, or already used")

func (s *SQLite) CreatePasswordReset(ctx context.Context, uid string) (string, error) {
	token := rand.Text()
	hash := sha256.Sum256([]byte(token))
	result, err := s.db.ExecContext(ctx, `INSERT INTO password_resets (user_uid, token_hash, expires_at)
		SELECT uid, ?, ? FROM users WHERE uid = ?
		ON CONFLICT(user_uid) DO UPDATE SET token_hash = excluded.token_hash, expires_at = excluded.expires_at`,
		hash[:], time.Now().Add(passwordResetLifetime).Unix(), uid)
	if err != nil {
		return "", err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if changed == 0 {
		return "", ErrUserNotFound
	}
	return token, nil
}

func (s *SQLite) RedeemPasswordReset(ctx context.Context, token string, password []byte) error {
	tokenHash := sha256.Sum256([]byte(token))
	var username string
	err := s.db.QueryRowContext(ctx, `SELECT u.username FROM password_resets AS r JOIN users AS u ON u.uid = r.user_uid
		WHERE r.token_hash = ? AND r.expires_at > ?`, tokenHash[:], time.Now().Unix()).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPasswordResetUnavailable
	}
	if err != nil {
		return err
	}
	passwordHash, err := accountPasswordHash(username, password)
	if err != nil {
		return err
	}

	// Recheck availability after hashing; only one redemption can consume the token.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var uid string
	err = tx.QueryRowContext(ctx, `DELETE FROM password_resets WHERE token_hash = ? AND expires_at > ? RETURNING user_uid`,
		tokenHash[:], time.Now().Unix()).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPasswordResetUnavailable
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE uid = ?`, passwordHash, uid); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_uid = ?`, uid); err != nil {
		return err
	}
	return tx.Commit()
}
