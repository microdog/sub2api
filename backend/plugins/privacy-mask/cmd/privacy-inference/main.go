// privacy-inference serves warmed native privacy detectors on Linux.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/detectors"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/inference"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/remote"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	flags := flag.NewFlagSet("privacy-inference", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	root := flags.String("root", "/opt/sub2api/privacy-mask", "Absolute root of externally provisioned native libraries and pinned model assets")
	device := flags.String("device", "cpu", "Native execution device cpu, nvidia, or intel, checked before readiness")
	modelsFlag := flags.String("models", inference.Guard+","+inference.Filter, "Comma-separated enabled models astrlink-guard,privacy-filter, loaded and warmed at startup")
	threads := flags.Int("threads", 0, "Native CPU threads, 0 selects up to eight available CPUs")
	listen := flags.String("listen", "127.0.0.1:8099", "Listen address. Plain HTTP requires a loopback/private IP and a TLS-terminating reverse proxy")
	tokenFile := flags.String("token-file", "", "Required file containing a 32–4096 character visible-ASCII bearer token, optionally ending in a newline")
	certFile := flags.String("tls-cert", "", "TLS certificate PEM file, required together with -tls-key for direct HTTPS")
	keyFile := flags.String("tls-key", "", "TLS private key PEM file, required together with -tls-cert")
	if err := flags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("invalid inference command settings: %w", err)
	}
	if flags.NArg() != 0 || *tokenFile == "" || (*certFile == "") != (*keyFile == "") {
		return errors.New("invalid inference command settings")
	}
	if *certFile == "" && !privateAddress(*listen) {
		return errors.New("plain HTTP requires a private reverse-proxy listen address")
	}
	var tlsConfig *tls.Config
	if *certFile != "" {
		certificate, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			return fmt.Errorf("inference TLS configuration unavailable: %w", err)
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	}
	token, err := readToken(*tokenFile)
	if err != nil {
		return err
	}
	models := strings.Split(*modelsFlag, ",")
	if inference.ValidateModels(models) != nil {
		return errors.New("invalid inference model selection")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	startup, cancelStartup := context.WithTimeout(ctx, 5*time.Minute)
	pool, err := detectors.Open(startup, *root, *device, *threads, models)
	cancelStartup()
	if err != nil {
		return fmt.Errorf("native inference startup failed: %w", err)
	}
	defer pool.Close()
	handler, err := remote.NewHandler(pool, token, *device, models)
	if err != nil {
		return fmt.Errorf("invalid inference service settings: %w", err)
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("inference listen failed: %w", err)
	}
	server := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      125 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	finished := make(chan error, 1)
	go func() {
		if tlsConfig != nil {
			finished <- server.ServeTLS(listener, "", "")
			return
		}
		finished <- server.Serve(listener)
	}()
	select {
	case err := <-finished:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("inference HTTP server failed: %w", err)
		}
		return nil
	case <-ctx.Done():
	}
	handler.Drain()
	drain, cancelDrain := context.WithTimeout(context.Background(), 130*time.Second)
	defer cancelDrain()
	if server.Shutdown(drain) != nil {
		_ = server.Close()
	}
	if err := <-finished; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("inference HTTP server failed: %w", err)
	}
	return nil
}

func readToken(path string) (_ string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("inference credential unavailable: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("inference credential unavailable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("inference credential unavailable: not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 4099))
	if err != nil {
		return "", fmt.Errorf("inference credential unavailable: %w", err)
	}
	if len(data) > 4098 {
		return "", errors.New("invalid inference credential: file is too large")
	}
	token := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if len(token) < 32 || len(token) > 4096 {
		return "", errors.New("invalid inference credential: length must be 32 to 4096 characters")
	}
	for i := range len(token) {
		if token[i] < '!' || token[i] > '~' {
			return "", errors.New("invalid inference credential: must be visible ASCII")
		}
	}
	return token, nil
}

func privateAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}
