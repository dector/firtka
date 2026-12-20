package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	"github.com/dector/firtka/internal/app/config"
	"github.com/dector/firtka/internal/database"
	"github.com/dector/firtka/internal/users"
)

func addUser(ctx context.Context, cmd *cli.Command) error {
	username := strings.TrimSpace(cmd.Args().First())
	if cmd.Args().Len() != 1 || username == "" {
		return errors.New("usage: firtka ctl users add USERNAME")
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("a terminal is required to enter the password")
	}
	readPassword := func(prompt string) ([]byte, error) {
		fmt.Fprint(cmd.ErrWriter, prompt)
		password, err := term.ReadPassword(fd)
		fmt.Fprintln(cmd.ErrWriter)
		return password, err
	}
	password, err := readPassword("Password (12–72 bytes): ")
	defer clear(password)
	if err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	confirmation, err := readPassword("Repeat password: ")
	defer clear(confirmation)
	if err != nil {
		return fmt.Errorf("read confirmation: %w", err)
	}
	if !bytes.Equal(password, confirmation) {
		return errors.New("passwords do not match")
	}
	return withUsers(ctx, func(accounts *users.SQLite) error {
		if err := accounts.Add(ctx, username, password); err != nil {
			return fmt.Errorf("add user: %w", err)
		}
		fmt.Fprintf(cmd.Writer, "Added user %q.\n", username)
		return nil
	})
}

func inviteUser(ctx context.Context, cmd *cli.Command) error {
	if cmd.Args().Len() != 0 {
		return errors.New("usage: firtka ctl users invite")
	}
	cfg, err := config.Resolve()
	if err != nil {
		return err
	}
	link, err := url.Parse(cfg.Issuer())
	if err != nil || link.Hostname() == "" || (link.Scheme != "http" && link.Scheme != "https") ||
		link.User != nil || link.RawQuery != "" || link.ForceQuery || link.Fragment != "" {
		return errors.New("FIRTKA_SERVER_URL must be an HTTP(S) URL without credentials, query, or fragment")
	}
	link.Path = strings.TrimSuffix(link.Path, "/") + "/invite"
	return withUsers(ctx, func(accounts *users.SQLite) error {
		token, err := accounts.CreateInvite(ctx)
		if err != nil {
			return fmt.Errorf("create user invite: %w", err)
		}
		link.RawQuery = url.Values{"token": {token}}.Encode()
		_, err = fmt.Fprintln(cmd.Writer, link.String())
		return err
	})
}

func lookupUser(ctx context.Context, cmd *cli.Command) error {
	username := strings.TrimSpace(cmd.Args().First())
	if cmd.Args().Len() != 1 || username == "" {
		return errors.New("usage: firtka ctl users lookup USERNAME")
	}
	return withUsers(ctx, func(accounts *users.SQLite) error {
		uid, err := accounts.LookupUID(ctx, username)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.Writer, uid)
		return err
	})
}

func setAdmin(grant bool) cli.ActionFunc {
	return func(ctx context.Context, cmd *cli.Command) error {
		uid := strings.TrimSpace(cmd.Args().First())
		if cmd.Args().Len() != 1 || uid == "" {
			return fmt.Errorf("usage: firtka ctl users %s UID", cmd.Name)
		}
		return withUsers(ctx, func(accounts *users.SQLite) error {
			if err := accounts.SetAdmin(ctx, uid, grant); err != nil {
				return err
			}
			action := "revoked from"
			if grant {
				action = "granted to"
			}
			_, err := fmt.Fprintf(cmd.Writer, "Global admin %s %s.\n", action, uid)
			return err
		})
	}
}

func resetPassword(ctx context.Context, cmd *cli.Command) error {
	uid := strings.TrimSpace(cmd.Args().First())
	if cmd.Args().Len() != 1 || uid == "" {
		return errors.New("usage: firtka ctl users reset-password UID")
	}
	cfg, err := config.Resolve()
	if err != nil {
		return err
	}
	link, err := url.Parse(cfg.Issuer())
	if err != nil || link.Hostname() == "" || link.User != nil || link.RawQuery != "" || link.ForceQuery || link.Fragment != "" {
		return errors.New("FIRTKA_SERVER_URL must be an HTTPS or loopback HTTP URL without credentials, query, or fragment")
	}
	host := link.Hostname()
	if link.Scheme != "https" && !(link.Scheme == "http" && (host == "localhost" || net.ParseIP(host).IsLoopback())) {
		return errors.New("FIRTKA_SERVER_URL must use HTTPS unless it is a loopback URL")
	}
	link.Path = strings.TrimSuffix(link.Path, "/") + "/reset-password"
	return withUsers(ctx, func(accounts *users.SQLite) error {
		token, err := accounts.CreatePasswordReset(ctx, uid)
		if err != nil {
			return fmt.Errorf("create password reset link: %w", err)
		}
		link.Fragment = token
		_, err = fmt.Fprintln(cmd.Writer, link.String())
		return err
	})
}

func resetTOTP(ctx context.Context, cmd *cli.Command) error {
	uid := strings.TrimSpace(cmd.Args().First())
	if cmd.Args().Len() != 1 || uid == "" {
		return errors.New("usage: firtka ctl users reset-totp UID")
	}
	return withUsers(ctx, func(accounts *users.SQLite) error {
		if err := accounts.ResetTOTP(ctx, uid); err != nil {
			return err
		}
		_, err := fmt.Fprintf(cmd.Writer, "Reset authenticator enrollments and revoked all sessions for %s.\n", uid)
		return err
	})
}

func withUsers(ctx context.Context, run func(*users.SQLite) error) error {
	return withUsersDB(ctx, func(_ *sql.DB, accounts *users.SQLite) error { return run(accounts) })
}

func withUsersDB(ctx context.Context, run func(*sql.DB, *users.SQLite) error) error {
	path, err := config.DatabasePath()
	if err != nil {
		return err
	}
	db, err := database.Open(path)
	if err != nil {
		return fmt.Errorf("open Firtka database: %w", err)
	}
	defer db.Close()
	accounts, err := users.New(ctx, db)
	if err != nil {
		return fmt.Errorf("initialize users: %w", err)
	}
	return run(db, accounts)
}
