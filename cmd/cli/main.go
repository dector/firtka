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
			{Name: "ctl", Usage: "Manage Firtka (placeholder)", Action: func(_ context.Context, cmd *cli.Command) error { return cli.ShowSubcommandHelp(cmd) }},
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
