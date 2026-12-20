package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/dector/firtka/internal/app"
)

func Resolve() (*app.AppCfg, error) {
	cfg := app.NewWithDefaults()
	cfg.IssuerURL = os.Getenv("FIRTKA_SERVER_URL")
	if value := os.Getenv("PORT"); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid PORT %q: expected an integer from 1 to 65535", value)
		}
		cfg.Port = port
	}
	path, err := DatabasePath()
	if err != nil {
		return nil, err
	}
	cfg.DatabasePath = path
	return cfg, nil
}

func DatabasePath() (string, error) {
	if path := os.Getenv("FIRTKA_DATABASE_PATH"); path != "" {
		return path, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate default Firtka database: %w", err)
	}
	return filepath.Join(dir, "firtka", "firtka.db"), nil
}
