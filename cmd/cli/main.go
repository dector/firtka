package main

import (
	"context"
	"log"
	"os"

	"github.com/urfave/cli/v3"

	"github.com/dector/firtka/internal/app"
	"github.com/dector/firtka/internal/app/config"
)

func main() {
	cmd := &cli.Command{
		Name:  "firtka",
		Usage: "Run the Firtka demo identity server",
		Commands: []*cli.Command{
			{
				Name:   "serve",
				Usage:  "Start the Firtka issuer on a loopback listener",
				Action: serve,
			},
			{
				Name:  "ctl",
				Usage: "Manage Firtka",
				Commands: []*cli.Command{accessCommand(), {
					Name:  "users",
					Usage: "Manage user accounts",
					Commands: []*cli.Command{
						{Name: "add", Usage: "Create a user account", ArgsUsage: "USERNAME", Action: addUser},
						{Name: "invite", Usage: "Print a one-time user invite link valid for 3 days", Action: inviteUser},
						{Name: "lookup", Usage: "Print a user's UID", ArgsUsage: "USERNAME", Action: lookupUser},
						{Name: "grant-admin", Usage: "Grant global admin to a UID", ArgsUsage: "UID", Action: setAdmin(true)},
						{Name: "revoke-admin", Usage: "Revoke global admin from a UID", ArgsUsage: "UID", Action: setAdmin(false)},
						{Name: "reset-password", Usage: "Print a secret, one-time password reset link valid for 30 minutes", ArgsUsage: "UID", Action: resetPassword},
						{Name: "reset-totp", Usage: "Reset authenticator enrollments and revoke all sessions for a UID", ArgsUsage: "UID", Action: resetTOTP},
					},
				}},
			},
		},
	}
	if err := cmd.Run(context.Background(), os.Args); err != nil {
		log.Fatal(err)
	}
}

func serve(_ context.Context, _ *cli.Command) error {
	cfg, err := config.Resolve()
	if err != nil {
		return err
	}
	return runWithSignals(app.New(cfg).Run)
}
