package users

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const inviteLifetime = 72 * time.Hour

var ErrInviteUnavailable = errors.New("invite is invalid, expired, or already used")

func (s *SQLite) CreateInvite(ctx context.Context) (string, error) {
	token := rand.Text()
	hash := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	now := time.Now()
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_invites WHERE expires_at <= ?`, now.Unix()); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO user_invites (token_hash, expires_at) VALUES (?, ?)`,
		hash[:], now.Add(inviteLifetime).Unix()); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

func (s *SQLite) InviteAvailable(ctx context.Context, token string) (bool, error) {
	hash := sha256.Sum256([]byte(token))
	var available bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_invites WHERE token_hash = ? AND expires_at > ?)`,
		hash[:], time.Now().Unix()).Scan(&available)
	return available, err
}

func (s *SQLite) RedeemInvite(ctx context.Context, token, username string, password []byte) (string, error) {
	available, err := s.InviteAvailable(ctx, token)
	if err != nil {
		return "", err
	}
	if !available {
		return "", ErrInviteUnavailable
	}
	username = strings.TrimSpace(username)
	hash, err := accountPasswordHash(username, password)
	if err != nil {
		return "", err
	}
	uid, err := newUID()
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	tokenHash := sha256.Sum256([]byte(token))
	result, err := tx.ExecContext(ctx, `DELETE FROM user_invites WHERE token_hash = ? AND expires_at > ?`,
		tokenHash[:], time.Now().Unix())
	if err != nil {
		return "", err
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if deleted == 0 {
		return "", ErrInviteUnavailable
	}
	if err := insertUser(ctx, tx, uid, username, hash); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO invited_users (user_uid) VALUES (?)`, uid); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return uid, nil
}

type InviteTOTPState struct {
	Invited, Enrolled bool
}

func (s *SQLite) InviteTOTP(ctx context.Context, uid string) (InviteTOTPState, error) {
	var state InviteTOTPState
	err := s.db.QueryRowContext(ctx, `SELECT secret != '' FROM invited_users WHERE user_uid = ?`, uid).Scan(&state.Enrolled)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	state.Invited = err == nil
	return state, err
}

type InviteTOTPLogin struct {
	UserUID, Issuer                  string
	SetupSecret, Code                string
	Skip                             bool
	OldSessionToken, NewSessionToken string
}

// CompleteInviteTOTP commits enrollment or Skip with the session, if sign-in
// was started by a service. Redemption itself does not create a session.
func (s *SQLite) CompleteInviteTOTP(ctx context.Context, login InviteTOTPLogin, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var secret string
	var lastStep, windowEnd int64
	var failures int
	err = tx.QueryRowContext(ctx, `SELECT secret, last_step, failures, attempt_window_end
		FROM invited_users WHERE user_uid = ?`, login.UserUID).Scan(&secret, &lastStep, &failures, &windowEnd)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrTOTPStale
	}
	if err != nil {
		return err
	}
	enrolling := secret == ""
	if enrolling != (login.SetupSecret != "") || (login.Skip && !enrolling) {
		return ErrTOTPStale
	}
	if login.Skip {
		if _, err := tx.ExecContext(ctx, `UPDATE invited_users SET pending = 0 WHERE user_uid = ?`, login.UserUID); err != nil {
			return err
		}
	} else {
		if windowEnd <= now.Unix() {
			failures = 0
			windowEnd = now.Add(totpAttemptWindow).Unix()
		}
		if failures >= totpAttemptLimit {
			return ErrTOTPRateLimited
		}
		if enrolling {
			secret = login.SetupSecret
		}
		step := matchingTOTPStep(login.Code, secret, now)
		if step < 0 || step <= lastStep {
			failures++
			if _, err := tx.ExecContext(ctx, `UPDATE invited_users SET failures = ?, attempt_window_end = ? WHERE user_uid = ?`,
				failures, windowEnd, login.UserUID); err != nil {
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			if failures >= totpAttemptLimit {
				return ErrTOTPRateLimited
			}
			return ErrTOTPInvalid
		}
		if _, err := tx.ExecContext(ctx, `UPDATE invited_users SET pending = 0, secret = ?, last_step = ?,
			failures = 0, attempt_window_end = 0 WHERE user_uid = ?`, secret, step, login.UserUID); err != nil {
			return err
		}
	}
	if login.NewSessionToken != "" {
		if err := insertSession(ctx, tx, login.Issuer, login.UserUID, login.OldSessionToken, login.NewSessionToken, now, false); err != nil {
			return err
		}
	}
	return tx.Commit()
}
