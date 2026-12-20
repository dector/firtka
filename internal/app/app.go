package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/dector/firtka/internal/database"
	"github.com/dector/firtka/internal/oidcserver"
	"github.com/dector/firtka/internal/services"
	"github.com/dector/firtka/internal/users"
)

type AppCfg struct {
	Port         int
	IssuerURL    string
	DatabasePath string
}

func (cfg *AppCfg) Addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Port)) }
func (cfg *AppCfg) Issuer() string {
	if cfg.IssuerURL != "" {
		return cfg.IssuerURL
	}
	return "http://" + cfg.Addr()
}

type App struct{ cfg AppCfg }

func New(cfg *AppCfg) *App { return &App{cfg: *cfg} }

func (a *App) Run(ctx context.Context) error {
	cfg := a.cfg
	db, err := database.Open(cfg.DatabasePath)
	if err != nil {
		return fmt.Errorf("open Firtka database: %w", err)
	}
	defer db.Close()
	registry, err := services.New(ctx, db)
	if err != nil {
		return fmt.Errorf("initialize service registry: %w", err)
	}
	accounts, err := users.New(ctx, db)
	if err != nil {
		return fmt.Errorf("initialize users: %w", err)
	}
	handler, err := oidcserver.New(cfg.Issuer(), registry, accounts)
	if err != nil {
		return fmt.Errorf("configure OIDC provider: %w", err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	listener, err := net.Listen("tcp", cfg.Addr())
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.Addr(), err)
	}
	log.Printf("Firtka demo issuer: %s", cfg.Issuer())
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(listener) }()

	select {
	case err := <-serveErr:
		return fmt.Errorf("serve HTTP: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
			return fmt.Errorf("shut down HTTP server: %w", err)
		}
		if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve HTTP: %w", err)
		}
		return nil
	}
}
