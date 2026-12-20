package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/dector/firtka/internal/services"
	"github.com/dector/firtka/internal/users"
)

func accessCommand() *cli.Command {
	return &cli.Command{
		Name: "access", Usage: "Manage user access to services",
		Commands: []*cli.Command{
			accessChangeCommand("grant", "Grant service access", true),
			accessChangeCommand("revoke", "Revoke a service access grant", false),
			{Name: "list", Usage: "List a user's service grants and inherited admin access", ArgsUsage: "UID", Action: listAccess},
		},
	}
}

func accessChangeCommand(name, usage string, grant bool) *cli.Command {
	return &cli.Command{
		Name: name, Usage: usage, ArgsUsage: "UID [CLIENT_ID]",
		Flags: []cli.Flag{&cli.BoolFlag{Name: "all", Usage: "Apply to the grant for all current and future services"}},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			uid := strings.TrimSpace(cmd.Args().First())
			clientID := strings.TrimSpace(cmd.Args().Get(1))
			all := cmd.Bool("all")
			if uid == "" || (all && cmd.Args().Len() != 1) || (!all && (cmd.Args().Len() != 2 || clientID == "")) {
				return fmt.Errorf("usage: firtka ctl access %s UID CLIENT_ID or firtka ctl access %s --all UID", name, name)
			}
			return withUsersDB(ctx, func(db *sql.DB, accounts *users.SQLite) error {
				if !all {
					if _, err := services.New(ctx, db); err != nil {
						return fmt.Errorf("initialize service registry: %w", err)
					}
				}
				if err := accounts.SetServiceAccess(ctx, uid, clientID, grant); err != nil {
					return err
				}
				scope := "all services"
				if !all {
					scope = "service " + clientID
				}
				if grant {
					_, err := fmt.Fprintf(cmd.Writer, "Access to %s granted to %s.\n", scope, uid)
					return err
				}
				_, err := fmt.Fprintf(cmd.Writer, "Explicit grant for %s removed from %s.\n", scope, uid)
				return err
			})
		},
	}
}

func listAccess(ctx context.Context, cmd *cli.Command) error {
	uid := strings.TrimSpace(cmd.Args().First())
	if cmd.Args().Len() != 1 || uid == "" {
		return errors.New("usage: firtka ctl access list UID")
	}
	return withUsers(ctx, func(accounts *users.SQLite) error {
		access, err := accounts.ListServiceAccess(ctx, uid)
		if err != nil {
			return err
		}
		var lines []string
		if access.Admin {
			lines = append(lines, "All services (inherited from admin role)")
		}
		if access.All {
			lines = append(lines, "All services (explicit grant)")
		}
		for _, id := range access.ClientIDs {
			lines = append(lines, "Service "+id+" (explicit grant)")
		}
		if len(lines) == 0 {
			lines = append(lines, "No service access")
		}
		_, err = fmt.Fprintln(cmd.Writer, strings.Join(lines, "\n"))
		return err
	})
}
