package users

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pquerna/otp/hotp"
)

const (
	TOTPPeriod        = 30
	totpAttemptLimit  = 5
	totpAttemptWindow = 5 * time.Minute
)

var (
	ErrTOTPStale       = errors.New("sign-in is no longer valid")
	ErrTOTPInvalid     = errors.New("invalid or already used authenticator code")
	ErrTOTPRateLimited = errors.New("too many authenticator attempts")
)

type AdminTOTPState struct {
	Enrolled   bool
	Generation int64
}

func (s *SQLite) AdminTOTP(ctx context.Context, uid string) (state AdminTOTPState, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(t.secret != '', 0), COALESCE(t.generation, 0)
		FROM global_role_assignments r LEFT JOIN admin_totp t ON t.user_uid = r.user_uid
		WHERE r.user_uid = ? AND r.role = 'admin'
		AND NOT EXISTS (SELECT 1 FROM invited_users WHERE user_uid = r.user_uid AND pending = 1)`,
		uid).Scan(&state.Enrolled, &state.Generation)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrTOTPStale
	}
	return state, err
}

type AdminTOTPLogin struct {
	UserUID, Issuer                  string
	Generation                       int64
	SetupSecret, Code                string
	OldSessionToken, NewSessionToken string
}

// StartAdminSession commits the used time step, any new enrollment, and the
// elevated session together so another sign-in or a local reset cannot race them.
func (s *SQLite) StartAdminSession(ctx context.Context, login AdminTOTPLogin, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	uid := login.UserUID
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_totp (user_uid)
		SELECT user_uid FROM global_role_assignments WHERE user_uid = ? AND role = 'admin'
		ON CONFLICT(user_uid) DO NOTHING`, uid); err != nil {
		return err
	}
	var secret string
	var generation, lastStep, windowEnd int64
	var failures int
	err = tx.QueryRowContext(ctx, `SELECT t.secret, t.generation, t.last_step, t.failures, t.attempt_window_end
		FROM admin_totp t JOIN global_role_assignments r ON r.user_uid = t.user_uid
		WHERE t.user_uid = ? AND r.role = 'admin'
		AND NOT EXISTS (SELECT 1 FROM invited_users WHERE user_uid = t.user_uid AND pending = 1)`, uid).
		Scan(&secret, &generation, &lastStep, &failures, &windowEnd)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrTOTPStale
	}
	if err != nil {
		return err
	}
	enrolling := secret == ""
	if generation != login.Generation || enrolling != (login.SetupSecret != "") {
		return ErrTOTPStale
	}
	if windowEnd <= now.Unix() {
		failures = 0
		windowEnd = now.Add(totpAttemptWindow).Unix()
	}
	if failures >= totpAttemptLimit {
		return ErrTOTPRateLimited
	}
	if enrolling {
		secret = login.SetupSecret
		generation++
	}
	step := matchingTOTPStep(login.Code, secret, now)
	if step < 0 || step <= lastStep {
		failures++
		if _, err := tx.ExecContext(ctx, `UPDATE admin_totp SET failures = ?, attempt_window_end = ? WHERE user_uid = ?`, failures, windowEnd, uid); err != nil {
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
	if _, err := tx.ExecContext(ctx, `UPDATE admin_totp SET secret = ?, generation = ?, last_step = ?,
		failures = 0, attempt_window_end = 0 WHERE user_uid = ?`, secret, generation, step, uid); err != nil {
		return err
	}
	if err := insertSession(ctx, tx, login.Issuer, uid, login.OldSessionToken, login.NewSessionToken, now, true); err != nil {
		return err
	}
	return tx.Commit()
}

func matchingTOTPStep(code, secret string, now time.Time) int64 {
	step := now.Unix() / TOTPPeriod
	for _, candidate := range [...]int64{step, step - 1, step + 1} {
		if candidate >= 0 && hotp.Validate(code, uint64(candidate), secret) {
			return candidate
		}
	}
	return -1
}

// ResetTOTP clears both authenticator enrollments and revokes sessions atomically.
func (s *SQLite) ResetTOTP(ctx context.Context, uid string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO admin_totp (user_uid, generation)
		SELECT uid, 1 FROM users WHERE uid = ? ON CONFLICT(user_uid) DO UPDATE SET
		generation = generation + 1, secret = '', last_step = -1, failures = 0, attempt_window_end = 0`, uid)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrUserNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE invited_users SET
		totp_generation = totp_generation + 1, reenroll_required = reenroll_required OR secret <> '',
		secret = '', last_step = -1, failures = 0, attempt_window_end = 0 WHERE user_uid = ?`, uid); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_uid = ?`, uid); err != nil {
		return err
	}
	return tx.Commit()
}
