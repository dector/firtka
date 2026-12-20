package users

import (
	"context"
	"database/sql"
	"errors"
)

var ErrServiceNotFound = errors.New("service not found")

func (s *SQLite) CanAccessService(ctx context.Context, uid, clientID string) (bool, error) {
	var allowed bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE uid = ?1 AND active = 1 AND (
		EXISTS (SELECT 1 FROM global_role_assignments WHERE user_uid = ?1 AND role = 'admin') OR
		EXISTS (SELECT 1 FROM all_service_access WHERE user_uid = ?1) OR
		EXISTS (SELECT 1 FROM service_access WHERE user_uid = ?1 AND client_id = ?2)))`, uid, clientID).Scan(&allowed)
	return allowed, err
}

// SetServiceAccess changes only the selected grant. An empty client ID means all services.
func (s *SQLite) SetServiceAccess(ctx context.Context, uid, clientID string, grant bool) error {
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
	if grant && clientID != "" {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM services WHERE client_id = ? AND deleted_at IS NULL)`, clientID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrServiceNotFound
		}
	}
	switch {
	case grant && clientID == "":
		_, err = tx.ExecContext(ctx, `INSERT INTO all_service_access (user_uid) VALUES (?) ON CONFLICT DO NOTHING`, uid)
	case grant:
		_, err = tx.ExecContext(ctx, `INSERT INTO service_access (user_uid, client_id) VALUES (?, ?) ON CONFLICT DO NOTHING`, uid, clientID)
	case clientID == "":
		_, err = tx.ExecContext(ctx, `DELETE FROM all_service_access WHERE user_uid = ?`, uid)
	default:
		_, err = tx.ExecContext(ctx, `DELETE FROM service_access WHERE user_uid = ? AND client_id = ?`, uid, clientID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

type ServiceAccess struct {
	Admin, All bool
	ClientIDs  []string
}

type AccountSettings struct {
	Username string
	Active   bool
	ServiceAccess
}

func (s *SQLite) ListServiceAccess(ctx context.Context, uid string) (ServiceAccess, error) {
	account, err := s.AccountSettings(ctx, uid)
	return account.ServiceAccess, err
}

func (s *SQLite) AccountSettings(ctx context.Context, uid string) (AccountSettings, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT u.username, u.active,
		EXISTS (SELECT 1 FROM global_role_assignments WHERE user_uid = u.uid AND role = 'admin'),
		EXISTS (SELECT 1 FROM all_service_access WHERE user_uid = u.uid), a.client_id
		FROM users u LEFT JOIN service_access a ON a.user_uid = u.uid
		WHERE u.uid = ? ORDER BY a.client_id`, uid)
	if err != nil {
		return AccountSettings{}, err
	}
	defer rows.Close()
	var account AccountSettings
	found := false
	for rows.Next() {
		found = true
		var id sql.NullString
		if err := rows.Scan(&account.Username, &account.Active, &account.Admin, &account.All, &id); err != nil {
			return AccountSettings{}, err
		}
		if id.Valid {
			account.ClientIDs = append(account.ClientIDs, id.String)
		}
	}
	if err := rows.Err(); err != nil {
		return AccountSettings{}, err
	}
	if !found {
		return AccountSettings{}, ErrUserNotFound
	}
	return account, nil
}
