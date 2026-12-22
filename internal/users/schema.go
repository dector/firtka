package users

import (
	"context"
	"database/sql"
	"fmt"

	gonanoid "github.com/matoous/go-nanoid/v2"
)

const (
	uidAlphabet   = "23456789abcdefghjkmnpqrstuvwxyz"
	uidLength     = 26
	schemaVersion = 9
)

func newUID() (string, error) { return gonanoid.Generate(uidAlphabet, uidLength) }

const accountSchema = `
	CREATE TABLE users (
		uid TEXT PRIMARY KEY NOT NULL,
		username TEXT UNIQUE NOT NULL,
		password_hash BLOB NOT NULL
	);
	CREATE TABLE sessions (
		id INTEGER PRIMARY KEY,
		issuer TEXT NOT NULL,
		user_uid TEXT NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
		auth_time INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		current_hash BLOB UNIQUE NOT NULL,
		previous_hash BLOB UNIQUE,
		previous_expires_at INTEGER
	);
	CREATE TABLE global_role_assignments (
		user_uid TEXT NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
		role TEXT NOT NULL CHECK (role = 'admin'),
		PRIMARY KEY (user_uid, role)
	);
`

const adminTOTPSchema = `
	ALTER TABLE sessions ADD COLUMN admin_verified INTEGER NOT NULL DEFAULT 0;
	CREATE TABLE admin_totp (
		user_uid TEXT PRIMARY KEY NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
		generation INTEGER NOT NULL DEFAULT 0,
		secret TEXT NOT NULL DEFAULT '',
		last_step INTEGER NOT NULL DEFAULT -1,
		failures INTEGER NOT NULL DEFAULT 0,
		attempt_window_end INTEGER NOT NULL DEFAULT 0
	);
`

const loginHistorySchema = `
	CREATE TABLE login_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		occurred_at INTEGER NOT NULL,
		username TEXT NOT NULL,
		client_id TEXT NOT NULL,
		service_name TEXT NOT NULL,
		succeeded INTEGER NOT NULL CHECK (succeeded IN (0, 1))
	);
`

const inviteSchema = `
	CREATE TABLE user_invites (
		token_hash BLOB PRIMARY KEY NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE TABLE invited_users (
		user_uid TEXT PRIMARY KEY NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
		pending INTEGER NOT NULL DEFAULT 1 CHECK (pending IN (0, 1)),
		secret TEXT NOT NULL DEFAULT '',
		last_step INTEGER NOT NULL DEFAULT -1,
		failures INTEGER NOT NULL DEFAULT 0,
		attempt_window_end INTEGER NOT NULL DEFAULT 0
	);
`

const serviceAccessSchema = `
	CREATE TABLE all_service_access (
		user_uid TEXT PRIMARY KEY NOT NULL REFERENCES users(uid) ON DELETE CASCADE
	);
	CREATE TABLE service_access (
		user_uid TEXT NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
		client_id TEXT NOT NULL REFERENCES services(client_id) ON DELETE CASCADE,
		PRIMARY KEY (user_uid, client_id)
	);
`

const passwordResetSchema = `
	CREATE TABLE password_resets (
		user_uid TEXT PRIMARY KEY NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
		token_hash BLOB UNIQUE NOT NULL,
		expires_at INTEGER NOT NULL
	);
`

const inviteTOTPResetSchema = `
	ALTER TABLE invited_users ADD COLUMN totp_generation INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE invited_users ADD COLUMN reenroll_required INTEGER NOT NULL DEFAULT 0 CHECK (reenroll_required IN (0, 1));
`

const serviceSignInSchema = `
	CREATE TABLE service_sign_ins (
		user_uid TEXT NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
		client_id TEXT NOT NULL REFERENCES services(client_id) ON DELETE CASCADE,
		last_signed_in_at INTEGER NOT NULL,
		PRIMARY KEY (user_uid, client_id)
	);
`

func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version == schemaVersion {
		return tx.Commit()
	}
	switch version {
	case 0:
		if err := migrateAccounts(ctx, tx); err != nil {
			return err
		}
		fallthrough
	case 1:
		if _, err := tx.ExecContext(ctx, adminTOTPSchema); err != nil {
			return err
		}
		fallthrough
	case 2:
		if _, err := tx.ExecContext(ctx, loginHistorySchema); err != nil {
			return err
		}
		fallthrough
	case 3:
		if _, err := tx.ExecContext(ctx, inviteSchema); err != nil {
			return err
		}
		fallthrough
	case 4:
		if _, err := tx.ExecContext(ctx, serviceAccessSchema); err != nil {
			return err
		}
		fallthrough
	case 5:
		if _, err := tx.ExecContext(ctx, passwordResetSchema); err != nil {
			return err
		}
		fallthrough
	case 6:
		if _, err := tx.ExecContext(ctx, inviteTOTPResetSchema); err != nil {
			return err
		}
		fallthrough
	case 7:
		if _, err := tx.ExecContext(ctx, `ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))`); err != nil {
			return err
		}
		fallthrough
	case 8:
		if _, err := tx.ExecContext(ctx, serviceSignInSchema); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported Firtka database version %d", version)
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d;`, schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

func migrateAccounts(ctx context.Context, tx *sql.Tx) error {
	var legacy bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'users')`).Scan(&legacy); err != nil {
		return err
	}
	if legacy {
		// Rename the old tables so the new schema can be built with foreign keys enabled.
		if _, err := tx.ExecContext(ctx, `ALTER TABLE sessions RENAME TO sessions_legacy; ALTER TABLE users RENAME TO users_legacy;`); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, accountSchema); err != nil {
		return err
	}
	if legacy {
		if err := copyLegacyAccounts(ctx, tx); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `
		CREATE INDEX sessions_expiry ON sessions(expires_at);
		CREATE INDEX sessions_user_uid ON sessions(user_uid);
	`)
	return err
}

func copyLegacyAccounts(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT username FROM users_legacy`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, name := range names {
		uid, err := newUID()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO users (uid, username, password_hash)
			SELECT ?, username, password_hash FROM users_legacy WHERE username = ?`, uid, name); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO sessions (id, issuer, user_uid, auth_time, expires_at, current_hash, previous_hash, previous_expires_at)
		SELECT s.id, s.issuer, u.uid, s.auth_time, s.expires_at, s.current_hash, s.previous_hash, s.previous_expires_at
		FROM sessions_legacy AS s LEFT JOIN users AS u ON u.username = s.username;
		DROP TABLE sessions_legacy;
		DROP TABLE users_legacy;
	`)
	return err
}
