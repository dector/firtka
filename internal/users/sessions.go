package users

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

const (
	SessionLifetime = 7 * 24 * time.Hour
	RenewalWindow   = 48 * time.Hour
)

type Session struct {
	UserUID       string
	Username      string
	AuthTime      time.Time
	ExpiresAt     time.Time
	Current       bool
	AdminVerified bool
}

func sessionHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func (s *SQLite) StartSession(ctx context.Context, issuer, uid, oldToken, newToken string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var invited bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM invited_users WHERE user_uid = ?)`, uid).Scan(&invited); err != nil {
		return err
	}
	if invited {
		return ErrTOTPStale
	}
	if err := insertSession(ctx, tx, issuer, uid, oldToken, newToken, now, false); err != nil {
		return err
	}
	return tx.Commit()
}

func insertSession(ctx context.Context, tx *sql.Tx, issuer, uid, oldToken, newToken string, now time.Time, adminVerified bool) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now.Unix()); err != nil {
		return err
	}
	if err := revokeSession(ctx, tx, issuer, oldToken, now); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO sessions
		(issuer, user_uid, auth_time, expires_at, current_hash, admin_verified)
		SELECT ?, uid, ?, ?, ?, ? FROM users WHERE uid = ? AND active = 1`,
		issuer, now.Unix(), now.Add(SessionLifetime).Unix(), sessionHash(newToken), adminVerified, uid)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrTOTPStale
	}
	return nil
}

// RevokeSession invalidates both tokens for the session identified by the cookie.
func (s *SQLite) RevokeSession(ctx context.Context, issuer, token string, now time.Time) error {
	return revokeSession(ctx, s.db, issuer, token, now)
}

func revokeSession(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, issuer, token string, now time.Time) error {
	if token == "" {
		return nil
	}
	hash := sessionHash(token)
	_, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE issuer = ? AND
		(current_hash = ? OR (previous_hash = ? AND previous_expires_at > ?))`,
		issuer, hash, hash, now.Unix())
	return err
}

func (s *SQLite) FindSession(ctx context.Context, issuer, token string, now time.Time) (session Session, found bool, err error) {
	if token == "" {
		return session, false, nil
	}
	hash := sessionHash(token)
	var authenticated, expires int64
	err = s.db.QueryRowContext(ctx, `SELECT u.uid, u.username, s.auth_time, s.expires_at, s.current_hash = ?, s.admin_verified
		FROM sessions AS s JOIN users AS u ON u.uid = s.user_uid WHERE issuer = ? AND expires_at > ? AND u.active = 1 AND
		(current_hash = ? OR (previous_hash = ? AND previous_expires_at > ?))`,
		hash, issuer, now.Unix(), hash, hash, now.Unix()).
		Scan(&session.UserUID, &session.Username, &authenticated, &expires, &session.Current, &session.AdminVerified)
	if errors.Is(err, sql.ErrNoRows) {
		return session, false, nil
	}
	if err != nil {
		return session, false, err
	}
	session.AuthTime = time.Unix(authenticated, 0)
	session.ExpiresAt = time.Unix(expires, 0)
	return session, true, nil
}

// RotateSession changes both tokens in one update. Only the current token can win a rotation.
func (s *SQLite) RotateSession(ctx context.Context, issuer, oldToken, newToken string, now time.Time) (bool, error) {
	windowEnd := now.Add(RenewalWindow).Unix()
	result, err := s.db.ExecContext(ctx, `UPDATE sessions SET
		previous_hash = current_hash, previous_expires_at = ?, current_hash = ?, expires_at = ?
		WHERE issuer = ? AND current_hash = ? AND expires_at > ? AND expires_at <= ?`,
		windowEnd, sessionHash(newToken), now.Add(SessionLifetime).Unix(),
		issuer, sessionHash(oldToken), now.Unix(), windowEnd)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}
