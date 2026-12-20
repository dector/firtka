package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dector/firtka/client"
	"github.com/dector/firtka/internal/app"
	"github.com/dector/firtka/internal/app/config"
)

func main() {
	useTailscale := flag.Bool("tailscale", false, "use the local Tailscale hostname as the demo HTTPS origin")
	httpsPort := flag.Int("https-port", 18443, "Tailscale Serve HTTPS port")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *useTailscale, *httpsPort); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, useTailscale bool, httpsPort int) error {
	cfg, err := config.Resolve()
	if err != nil {
		return err
	}
	origin, err := url.Parse(app.DemoServiceURL)
	if err != nil {
		return err
	}
	var backchannel *http.Client
	var proxy http.Handler
	if useTailscale {
		origin, err = tailscaleOrigin(ctx, httpsPort)
		if err != nil {
			return err
		}
		cfg.IssuerURL = origin.String() + issuerPrefix
		backchannel = &http.Client{Transport: issuerTransport{origin, cfg.Addr()}, Timeout: 5 * time.Second}
		proxy = issuerProxy(cfg)
	}

	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", app.DemoServicePort))
	if err != nil {
		return fmt.Errorf("listen for demo service: %w", err)
	}
	defer listener.Close()

	ctx, cancel := context.WithCancel(ctx)
	issuerDone := make(chan error, 1)
	go func() { issuerDone <- app.New(cfg).Run(ctx) }()
	defer func() {
		cancel()
		if err := <-issuerDone; err != nil {
			log.Print(err)
		}
	}()

	firtka, err := discover(ctx, client.Config{
		IssuerURL:    cfg.Issuer(),
		ClientID:     "basic",
		ClientSecret: "basic-demo-only",
		RedirectURL:  origin.String() + "/callback",
		FetchProfile: true,
		HTTPClient:   backchannel,
	}, issuerDone)
	if err != nil {
		return err
	}
	demo := &service{origin: origin, firtka: firtka}
	server := &http.Server{
		Handler: demo.handler(proxy), ReadHeaderTimeout: 5 * time.Second,
	}
	serviceDone := make(chan error, 1)
	go func() { serviceDone <- server.Serve(listener) }()
	if useTailscale {
		log.Printf("For a tailnet-only demo, run: tailscale serve --https=%d http://127.0.0.1:%s", httpsPort, app.DemoServicePort)
	}
	log.Printf("Open %s/me in your browser", origin)
	select {
	case err := <-issuerDone:
		issuerDone <- nil // The deferred cleanup no longer needs to wait for the issuer.
		_ = server.Close()
		return err
	case err := <-serviceDone:
		return err
	case <-ctx.Done():
		shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return err
		}
		if err := <-serviceDone; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func discover(ctx context.Context, cfg client.Config, issuerDone chan error) (*client.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		firtka, err := client.New(ctx, cfg)
		if err == nil {
			return firtka, nil
		}
		select {
		case failure := <-issuerDone:
			issuerDone <- nil
			if failure != nil {
				return nil, failure
			}
			return nil, errors.New("Firtka stopped before discovery")
		case <-ctx.Done():
			return nil, err
		case <-ticker.C:
		}
	}
}
