package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	"firtka/internal/app/config"
	"firtka/internal/database"
	"firtka/internal/users"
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
	if err := accounts.Add(ctx, username, password); err != nil {
		return fmt.Errorf("add user: %w", err)
	}
	fmt.Fprintf(cmd.Writer, "Added user %q.\n", username)
	return nil
}
