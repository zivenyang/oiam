// Command oiamd serves the platform identity service.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/zivenyang/oiam/internal/bridge"
	"github.com/zivenyang/oiam/internal/config"
	"github.com/zivenyang/oiam/internal/db"
	"github.com/zivenyang/oiam/internal/health"
	"github.com/zivenyang/oiam/internal/keyring"
	"github.com/zivenyang/oiam/internal/login"
	"github.com/zivenyang/oiam/internal/oidcop"
	"github.com/zivenyang/oiam/internal/platform"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("oiamd stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	cfg, err := config.Load(true)
	if err != nil {
		return err
	}
	tlsConfig, err := serverTLS(cfg)
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return errors.New("cannot listen on OIAM_LISTEN_ADDR")
	}
	defer listener.Close()
	internal, err := bridge.Load()
	if err != nil {
		return err
	}
	var private net.Listener
	if internal != nil {
		if cfg.Issuer == internal.CloudOrigin {
			return errors.New("login relay must have a separate origin")
		}
		private, err = net.Listen("tcp", internal.ListenAddr)
		if err != nil {
			return errors.New("cannot listen on OIAM_INTERNAL_LISTEN_ADDR")
		}
		defer private.Close()
	}

	startup, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	pool, err := db.Open(startup, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(startup, pool, cfg.Issuer); err != nil {
		return err
	}
	store := platform.Store{Pool: pool}
	if err := store.StartWriteEpoch(startup); err != nil {
		return errors.New("cannot invalidate prior write decisions")
	}
	keys := keyring.New(pool, cfg.WrapKey)
	if err := keys.Ensure(startup); err != nil {
		return errors.New("OIDC signing key initialization failed")
	}
	delegationKeys := keyring.NewDelegation(pool, cfg.DelegationWrapKey)
	var source login.Source
	var sso *platform.SSO
	if internal != nil {
		key, err := login.LogoutKey(cfg.CryptoKey)
		if err != nil {
			return errors.New("cannot initialize login authority")
		}
		sso = &platform.SSO{
			Events:  platform.Events{Store: store, Issuer: cfg.Issuer, Peer: internal.Client},
			Session: internal.Client.Session, LogoutKey: key,
		}
		if internal.DelegationOrigin != "" {
			if err := store.BindDelegation(startup, internal.DelegationOrigin, cfg.DelegationAdminCheck); err != nil {
				slog.Error("delegation resource registration failed, delegation disabled")
			} else if err := delegationKeys.Ensure(startup); err != nil {
				slog.Error("delegation key initialization failed, delegation disabled")
			} else {
				sso.Delegation = &platform.Delegations{Origin: internal.DelegationOrigin, Keys: delegationKeys, Check: internal.Client.CheckDelegation, Writes: internal.Client}
			}
		}
		source = &login.Cloud{Origin: internal.CloudOrigin, Authority: sso}
	}
	provider, err := oidcop.New(startup, pool, keys, cfg.Issuer, cfg.CryptoKey, source)
	if err != nil {
		return errors.New("OIDC provider initialization failed")
	}
	cancel()

	mux := http.NewServeMux()
	checks := health.Handler(pool.Ping)
	mux.Handle("/livez", checks)
	mux.Handle("/readyz", checks)
	mux.Handle("/", provider)
	srv := &http.Server{
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ErrorLog:          log.New(httpLog{}, "", 0),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errs := make(chan error, 2)
	servers := []*http.Server{srv}
	if internal != nil {
		handler := bridge.Handler(sso)
		jobs, stop := context.WithCancel(ctx)
		var multi platform.Multi
		if internal.Multi {
			multi = platform.Multi{SSO: sso, Wrap: cfg.DelegationWrapKey, Peer: internal.Client}
			handler = bridge.MultiHandler(handler, multi)
		}
		api := &http.Server{
			Handler: handler, TLSConfig: internal.TLS, ErrorLog: log.New(httpLog{}, "", 0),
			ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 30 * time.Second,
		}
		servers = append(servers, api)
		go func() { errs <- api.ServeTLS(private, "", "") }()

		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			var workers sync.WaitGroup
			workers.Go(func() { sso.Events.RunWithDelivery(jobs, internal.Legacy) })
			if internal.Multi {
				workers.Go(func() { multi.Run(jobs) })
			}
			workers.Wait()
		}()
		defer func() { stop(); <-stopped }()
	}
	defer func() {
		for _, server := range servers {
			_ = server.Close()
		}
	}()
	go func() { errs <- srv.ServeTLS(listener, "", "") }()
	slog.Info("oiamd listening", "address", listener.Addr().String())
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-errs:
			return errors.New("HTTPS listener stopped unexpectedly")
		case <-tick.C:
			cleanup, done := context.WithTimeout(ctx, 30*time.Second)
			if err := errors.Join(store.Cleanup(cleanup), keys.Cleanup(cleanup), delegationKeys.Cleanup(cleanup)); err != nil {
				slog.Error("expired state cleanup failed")
			}
			done()
		case <-ctx.Done():
			shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			for _, server := range servers {
				if err := server.Shutdown(shutdown); err != nil {
					return errors.New("HTTPS shutdown did not complete")
				}
			}
			slog.Info("oiamd stopped")
			return nil
		}
	}
}

func serverTLS(cfg config.Config) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, errors.New("cannot load TLS certificate and private key")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	issuer, parseErr := url.Parse(cfg.Issuer)
	now := time.Now()
	if err != nil || parseErr != nil || leaf.VerifyHostname(issuer.Hostname()) != nil ||
		now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, errors.New("invalid TLS certificate for issuer")
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// net/http diagnostics may include untrusted handshake input or panic values.
type httpLog struct{}

func (httpLog) Write(p []byte) (int, error) {
	slog.Warn("HTTP transport error")
	return len(p), nil
}
