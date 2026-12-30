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
	"strings"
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
	_, err = fmt.Print(control.OnlineCredentials(base, *machine, password, os.Getenv("CROWDSEC_CLOUD_PAPI") == "true"))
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
	if raw := os.Getenv("CROWDSEC_CLOUD_ALERT_RETENTION"); raw != "" {
		retention, err := time.ParseDuration(raw)
		if err != nil || retention < 24*time.Hour {
			return errors.New("CROWDSEC_CLOUD_ALERT_RETENTION must be a duration of at least 24h")
		}
		if err := store.PruneAlerts(ctx, time.Now().Add(-retention)); err != nil {
			return err
		}
		pruning, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		defer func() { cancel(); <-done }()
		go func() {
			defer close(done)
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case now := <-ticker.C:
					if err := store.PruneAlerts(pruning, now.Add(-retention)); err != nil && pruning.Err() == nil {
						slog.Error("alert pruning failed", "error", err)
					}
				case <-pruning.Done():
					return
				}
			}
		}()
	}
	var contextKeys []string
	for _, key := range strings.Split(os.Getenv("CROWDSEC_CLOUD_ALERT_CONTEXT_KEYS"), ",") {
		if key := strings.TrimSpace(key); key != "" {
			if len(key) > 64 || len(contextKeys) == 16 {
				return errors.New("CROWDSEC_CLOUD_ALERT_CONTEXT_KEYS accepts up to 16 keys of at most 64 bytes")
			}
			contextKeys = append(contextKeys, key)
		}
	}
	notifications, err := control.ParseNotificationDestinations(os.Getenv("CROWDSEC_CLOUD_NOTIFICATION_DESTINATIONS"))
	if err != nil {
		return err
	}
	feodo := os.Getenv("CROWDSEC_CLOUD_CTI_FEODO") == "true"
	notifications.SetConsoleURL(base)
	handler, err := store.Handler(ctx, control.Config{
		PublicURL: base, RegistrationToken: os.Getenv("CROWDSEC_CLOUD_REGISTRATION_TOKEN"),
		PAPIEnabled:       os.Getenv("CROWDSEC_CLOUD_PAPI") == "true",
		ConsolePassword:   os.Getenv("CROWDSEC_CLOUD_CONSOLE_PASSWORD"),
		ConsoleEnabled:    *console,
		ConsoleTLSCA:      caPEM,
		AlertContextKeys:  contextKeys,
		Notifications:     notifications,
		FeodoIntelligence: feodo,
		Intelligence: control.IntelligenceOptions{
			DBIPCountry:  os.Getenv("CROWDSEC_CLOUD_CTI_DBIP_COUNTRY"),
			DBIPASN:      os.Getenv("CROWDSEC_CLOUD_CTI_DBIP_ASN"),
			GreyNoise:    os.Getenv("CROWDSEC_CLOUD_CTI_GREYNOISE") == "true",
			GreyNoiseKey: os.Getenv("CROWDSEC_CLOUD_CTI_GREYNOISE_KEY"),
			InternetDB:   os.Getenv("CROWDSEC_CLOUD_CTI_INTERNETDB") == "true",
			ThreatFoxKey: os.Getenv("CROWDSEC_CLOUD_CTI_THREATFOX_KEY"),
			OTXKey:       os.Getenv("CROWDSEC_CLOUD_CTI_OTX_KEY"),
		},
	})
	if err != nil {
		return err
	}
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() {
		defer close(done)
		store.RunNotifications(worker, notifications, func(err error) {
			slog.Error("notification evaluation failed", "error", err)
		})
	}()
	if feodo {
		feodoDone := make(chan struct{})
		defer func() { cancel(); <-feodoDone }()
		go func() {
			defer close(feodoDone)
			store.RunFeodoIntelligence(worker)
		}()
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
