package users

import (
	"context"
	"database/sql"
	"errors"
)

// UpdateRegularAccount replaces a regular user's grants and updates their status together.
func (s *SQLite) UpdateRegularAccount(ctx context.Context, uid string, active, all bool, clientIDs []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var wasActive bool
	err = tx.QueryRowContext(ctx, `SELECT active FROM users WHERE uid = ?1 AND NOT EXISTS (
		SELECT 1 FROM global_role_assignments WHERE user_uid = ?1 AND role = 'admin'
	)`, uid).Scan(&wasActive)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM service_access WHERE user_uid = ?`, uid); err != nil {
		return err
	}
	seen := make(map[string]bool, len(clientIDs))
	for _, id := range clientIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		result, err := tx.ExecContext(ctx, `INSERT INTO service_access (user_uid, client_id)
			SELECT ?, client_id FROM services WHERE client_id = ? AND deleted_at IS NULL`, uid, id)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrServiceNotFound
		}
	}
	if all {
		_, err = tx.ExecContext(ctx, `INSERT INTO all_service_access (user_uid) VALUES (?) ON CONFLICT DO NOTHING`, uid)
	} else {
		_, err = tx.ExecContext(ctx, `DELETE FROM all_service_access WHERE user_uid = ?`, uid)
	}
	if err != nil {
		return err
	}
	if wasActive != active {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET active = ? WHERE uid = ?`, active, uid); err != nil {
			return err
		}
		if !active {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_uid = ?`, uid); err != nil {
				return err
			}
			// Invalidate pending invite sign-ins without clearing authenticator enrollment.
			if _, err := tx.ExecContext(ctx, `UPDATE invited_users SET totp_generation = totp_generation + 1 WHERE user_uid = ?`, uid); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
