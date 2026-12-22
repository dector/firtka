package users

import (
	"context"
	"database/sql"
	"time"
)

type AccessibleService struct {
	Name         string
	LastSignInAt time.Time
}

func (s *SQLite) RecordServiceSignIn(ctx context.Context, uid, clientID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO service_sign_ins (user_uid, client_id, last_signed_in_at)
		VALUES (?, ?, ?) ON CONFLICT (user_uid, client_id) DO UPDATE
		SET last_signed_in_at = MAX(service_sign_ins.last_signed_in_at, excluded.last_signed_in_at)`, uid, clientID, at.UnixMilli())
	return err
}

func (s *SQLite) AccessibleServices(ctx context.Context, uid string) ([]AccessibleService, error) {
	// Use the same grants as CanAccessService and only show services accepting sign-ins.
	rows, err := s.db.QueryContext(ctx, `SELECT COALESCE(NULLIF(s.name, ''), s.client_id) AS display_name, l.last_signed_in_at
		FROM users u CROSS JOIN services s
		LEFT JOIN service_sign_ins l ON l.user_uid = u.uid AND l.client_id = s.client_id
		WHERE u.uid = ? AND u.active = 1 AND s.active = 1 AND s.deleted_at IS NULL AND (
			EXISTS (SELECT 1 FROM global_role_assignments WHERE user_uid = u.uid AND role = 'admin') OR
			EXISTS (SELECT 1 FROM all_service_access WHERE user_uid = u.uid) OR
			EXISTS (SELECT 1 FROM service_access WHERE user_uid = u.uid AND client_id = s.client_id))
		ORDER BY display_name COLLATE NOCASE, s.client_id`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var services []AccessibleService
	for rows.Next() {
		var service AccessibleService
		var millis sql.NullInt64
		if err := rows.Scan(&service.Name, &millis); err != nil {
			return nil, err
		}
		if millis.Valid {
			service.LastSignInAt = time.UnixMilli(millis.Int64).UTC()
		}
		services = append(services, service)
	}
	return services, rows.Err()
}
