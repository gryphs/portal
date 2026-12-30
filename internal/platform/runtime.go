package platform

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"portal/internal/api"
	"portal/internal/remote"
	"portal/internal/store"
	"portal/internal/transport"
)

type ServeConfig struct {
	Paths   Paths
	Bind    string
	Extra   []string
	Policy  remote.Policy
	Ingress transport.Ingress
	Version string
	Web     http.Handler
}

// On Linux a wildcard tcp listener already covers IPv4 loopback. Reserve
// both sockets before reporting readiness if --bind names another IP.
func listenHTTPS(addr string) ([]net.Listener, error) {
	main, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	bound := main.Addr().(*net.TCPAddr)
	local := net.IPv4(127, 0, 0, 1)
	if bound.IP.IsUnspecified() || bound.IP.Equal(local) {
		return []net.Listener{main}, nil
	}
	loopback, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: local, Port: bound.Port})
	if err != nil {
		main.Close()
		return nil, err
	}
	return []net.Listener{main, loopback}, nil
}

func Serve(parent context.Context, cfg ServeConfig) error {
	addr, err := transport.Address(cfg.Bind)
	if err != nil {
		return err
	}
	db, err := cfg.Paths.Open()
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Verify(); err != nil {
		return fmt.Errorf("database integrity: %w", err)
	}
	cert, err := cfg.Paths.EnsureCertificate(db, cfg.Extra, false)
	if err != nil {
		return err
	}
	tlsManager := transport.NewManager(cert)
	listeners, err := listenHTTPS(addr)
	if err != nil {
		return err
	}
	for _, l := range listeners {
		defer l.Close()
	}
	limiter := cfg.Ingress.Limiter()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	handler, err := api.New(ctx, api.Config{DB: db, TLS: tlsManager, Web: cfg.Web, Version: cfg.Version, SSH: cfg.Policy, Ingress: cfg.Ingress, IngressStats: limiter.Stats})
	if err != nil {
		return err
	}
	defer handler.Close()
	server := &http.Server{
		Addr: addr, Handler: handler, TLSConfig: tlsManager.TLSConfig(),
		ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 90 * time.Second,
		IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: transport.SocketContext,
	}
	if err := db.Audit(store.Actor{Name: "local"}, "platform.start", cfg.Version, "ok"); err != nil {
		return err
	}
	done := make(chan error, len(listeners))
	for _, l := range listeners {
		go func() { done <- server.ServeTLS(limiter.Filter(l), "", "") }()
		slog.Info("Portal HTTPS", "listen", l.Addr().String(), "certificate_sha256", cert.Fingerprint, "version", cfg.Version)
	}
	if err := notify("READY=1\nSTATUS=Serving Portal HTTPS on port " + transport.Port); err != nil {
		server.Close()
		return err
	}
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			cancel()
			server.Close()
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-ctx.Done():
			notify("STOPPING=1")
			stop, finish := context.WithTimeout(context.Background(), 8*time.Second)
			err := server.Shutdown(stop)
			finish()
			if err != nil {
				server.Close()
			}
			if auditErr := db.Audit(store.Actor{Name: "local"}, "platform.stop", cfg.Version, "ok"); auditErr != nil {
				return auditErr
			}
			return err
		case <-ticker.C:
			if time.Until(tlsManager.Info().Expires) > 14*24*time.Hour {
				continue
			}
			next, err := cfg.Paths.EnsureCertificate(db, cfg.Extra, false)
			if err != nil {
				slog.Error("TLS renewal failed", "error", err)
				continue
			}
			tlsManager.Replace(next)
			slog.Info("Portal certificate renewed", "certificate_sha256", next.Fingerprint)
		}
	}
}

// A notify unit is considered started only after opening the database,
// verifying its audit chain and binding all HTTPS listeners.
func notify(message string) error {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return nil
	}
	if !strings.HasPrefix(socket, "/") && !strings.HasPrefix(socket, "@") {
		return errors.New("invalid systemd notify address")
	}
	conn, err := net.DialTimeout("unixgram", socket, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write([]byte(message))
	return err
}
