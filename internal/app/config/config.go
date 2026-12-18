package config

import (
	"fmt"
	"os"
	"strconv"

	"firtka/internal/app"
)

func Resolve() (*app.AppCfg, error) {
	cfg := app.NewWithDefaults()
	if value := os.Getenv("PORT"); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid PORT %q: expected an integer from 1 to 65535", value)
		}
		cfg.Port = port
	}
	for name, field := range map[string]*string{
		"FIRTKA_CLIENT_ID":     &cfg.ClientID,
		"FIRTKA_CLIENT_SECRET": &cfg.ClientSecret,
		"FIRTKA_REDIRECT_URI":  &cfg.RedirectURI,
	} {
		if value, ok := os.LookupEnv(name); ok {
			*field = value
		}
	}
	return cfg, nil
}
