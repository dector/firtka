package main

import (
	"context"
	"log"
	"os"

	"github.com/urfave/cli/v3"

	"firtka/internal/app"
	"firtka/internal/app/config"
)

func main() {
	cmd := &cli.Command{
		Name:  "firtka",
		Usage: "Run the Firtka demo identity server",
		Commands: []*cli.Command{
			{
				Name:   "serve",
				Usage:  "Start the Firtka issuer on a loopback listener",
				Flags:  []cli.Flag{&cli.StringFlag{Name: "issuer", Usage: "Set the public OIDC issuer URL"}},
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
						{
							Name: "invite", Usage: "Print a one-time user invite link valid for 3 days", Action: inviteUser,
							Flags: []cli.Flag{&cli.StringFlag{Name: "issuer", Usage: "Override the public Firtka issuer URL"}},
						},
						{Name: "lookup", Usage: "Print a user's UID", ArgsUsage: "USERNAME", Action: lookupUser},
						{Name: "grant-admin", Usage: "Grant global admin to a UID", ArgsUsage: "UID", Action: setAdmin(true)},
						{Name: "revoke-admin", Usage: "Revoke global admin from a UID", ArgsUsage: "UID", Action: setAdmin(false)},
						{Name: "reset-totp", Usage: "Reset authenticator setup and revoke all sessions for a UID", ArgsUsage: "UID", Action: resetTOTP},
					},
				}},
			},
		},
	}
	if err := cmd.Run(context.Background(), os.Args); err != nil {
		log.Fatal(err)
	}
}

func serve(_ context.Context, cmd *cli.Command) error {
	cfg, err := config.Resolve()
	if err != nil {
		return err
	}
	cfg.IssuerURL = cmd.String("issuer")
	return runWithSignals(app.New(cfg).Run)
}
