package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ashwnn/crowdsec-cloud/internal/control"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		slog.Error("crowdsec-cloud", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: crowdsec-cloud serve | provision | policy | refresh-feed | healthcheck")
	}
	switch args[0] {
	case "serve":
		return serve(ctx, args[1:])
	case "provision":
		return provision(ctx, args[1:])
	case "policy":
		return policy(ctx, args[1:])
	case "refresh-feed":
		return refreshFeed(ctx, args[1:])
	case "healthcheck":
		return healthcheck(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func healthcheck(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return errors.New("healthcheck does not accept arguments")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("health endpoint unavailable")
	}
	return nil
}

func provision(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("provision", flag.ContinueOnError)
	path := flags.String("db", "crowdsec-cloud.db", "SQLite database")
	machine := flags.String("machine", "", "unique machine ID")
	public := flags.String("public-url", "", "private HTTPS origin")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *machine == "" || flags.NArg() != 0 {
		return errors.New("usage: crowdsec-cloud provision --machine ID --public-url URL [--db PATH]")
	}
	base, err := control.ParseBaseURL(*public)
	if err != nil {
		return err
	}
	s, err := control.Open(ctx, *path)
	if err != nil {
		return err
	}
	defer s.Close()
	password, err := s.Provision(ctx, *machine)
	if err != nil {
		return err
	}
	_, err = fmt.Print(control.OnlineCredentials(base, *machine, password))
	return err
}

func serve(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := flags.String("db", "crowdsec-cloud.db", "SQLite database")
	listen := flags.String("listen", "127.0.0.1:8080", "HTTP listen address")
	public := flags.String("public-url", "http://127.0.0.1:8080/", "advertised HTTP(S) origin")
	cert := flags.String("tls-cert", "", "TLS certificate file")
	key := flags.String("tls-key", "", "TLS key file")
	ca := flags.String("tls-ca", "", "public CA certificates for direct TLS agent onboarding")
	insecure := flags.Bool("allow-plain-http", false, "allow cleartext on a non-loopback listener behind a trusted TLS proxy")
	console := flags.Bool("console", false, "enable the browser console after provisioning an administrator")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || (*cert == "") != (*key == "") {
		return errors.New("set both TLS files or neither; no positional arguments are accepted")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	if *cert == "" && !*insecure && host != "localhost" && !net.ParseIP(host).IsLoopback() {
		return errors.New("non-loopback listeners require TLS or an explicit --allow-plain-http")
	}
	base, err := control.ParseBaseURL(*public)
	if err != nil {
		return err
	}
	var caPEM []byte
	if *ca != "" {
		if *cert == "" || base.Scheme != "https" {
			return errors.New("--tls-ca requires direct TLS and an HTTPS public URL")
		}
		caPEM, err = readTLSCA(*ca)
		if err != nil {
			return err
		}
	}
	store, err := control.Open(ctx, *path)
	if err != nil {
		return err
	}
	defer store.Close()
	handler, err := store.Handler(ctx, control.Config{
		PublicURL: base, RegistrationToken: os.Getenv("CROWDSEC_CLOUD_REGISTRATION_TOKEN"),
		ConsolePassword: os.Getenv("CROWDSEC_CLOUD_CONSOLE_PASSWORD"),
		ConsoleEnabled:  *console,
		ConsoleTLSCA:    caPEM,
	})
	if err != nil {
		return err
	}
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	return runServer(ctx, server, *cert, *key)
}

func readTLSCA(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var public bytes.Buffer
	for remaining := bytes.TrimSpace(raw); len(remaining) > 0; remaining = bytes.TrimSpace(remaining) {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("--tls-ca must contain only PEM CA certificates")
		}
		var block *pem.Block
		block, remaining = pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("--tls-ca must contain only PEM CA certificates")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, errors.New("--tls-ca contains an invalid certificate or a non-CA certificate")
		}
		if err := pem.Encode(&public, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return nil, err
		}
	}
	if public.Len() == 0 {
		return nil, errors.New("--tls-ca is empty")
	}
	return public.Bytes(), nil
}

func runServer(ctx context.Context, server *http.Server, cert, key string) error {
	done := make(chan error, 1)
	go func() {
		if cert != "" {
			done <- server.ListenAndServeTLS(cert, key)
		} else {
			done <- server.ListenAndServe()
		}
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			server.Close()
			<-done
			return err
		}
		err := <-done
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
