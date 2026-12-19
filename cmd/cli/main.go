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
			{Name: "serve", Usage: "Start the loopback-only demo server", Action: serve},
			{
				Name:  "ctl",
				Usage: "Manage Firtka",
				Commands: []*cli.Command{{
					Name:  "users",
					Usage: "Manage user accounts",
					Commands: []*cli.Command{{
						Name:      "add",
						Usage:     "Create a user account",
						ArgsUsage: "USERNAME",
						Action:    addUser,
					}},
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
