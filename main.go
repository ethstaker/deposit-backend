package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/EthStaker/deposit-backend/beacon"
	"github.com/EthStaker/deposit-backend/service"
)

// version is set at build time via -ldflags "-X main.version=..."
var version = "dev"

var (
	port            = flag.Int("port", 8080, "The port to listen on")
	host            = flag.String("host", "127.0.0.1", "The host to listen on")
	apiKey          = flag.String("api-key", "", "The X-API-Key to send to the beacon node")
	refreshInterval = flag.Uint64("refreshInterval", 4, "How many slots to wait between refreshes of the index")
	showVersion     = flag.Bool("version", false, "Print the version and exit")
	beaconUrls      []string
	logLevel        logLevelValue
	logFormat       logFormatValue
)

func parseBeaconUrl(s string) error {
	beaconUrl := &beaconUrlValue{}
	if err := beaconUrl.Set(s); err != nil {
		return err
	}
	beaconUrls = append(beaconUrls, beaconUrl.String())
	return nil
}

func main() {
	// Initialize non-primitive flags
	flag.Var(&logLevel, "log-level", "The log level to use")
	err := logLevel.Set("info")
	if err != nil {
		panic(err)
	}
	flag.Var(&logFormat, "log-format", "The log format to use - 'text' or 'json'")
	err = logFormat.Set("text")
	if err != nil {
		panic(err)
	}
	flag.Func("beacon-url", "The beacon URL to use. May be repeated.", parseBeaconUrl)
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	if len(beaconUrls) == 0 {
		_ = parseBeaconUrl("http://localhost:5052")
	}
	handler := logFormat.Handler(os.Stdout, &slog.HandlerOptions{Level: logLevel.slogLevel})
	logger := slog.New(handler)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create the beacon client
	beaconClient, err := beacon.NewClient(ctx, logger, logLevel.zerologLevel, beaconUrls, *apiKey, *refreshInterval)
	if err != nil {
		logger.Error("Failed to create beacon client", "error", err)
		os.Exit(1)
	}

	svc := service.Service{
		Logger:  logger,
		Context: ctx,
		Host:    *host,
		Port:    *port,
		Beacon:  beaconClient,
	}

	signalChannel := make(chan os.Signal, 1)
	signal.Notify(signalChannel, os.Interrupt, syscall.SIGTERM)

	go func() {
		if err := svc.Run(); err != nil {
			logger.Error("Failed to run service", "error", err)
			os.Exit(1)
		}
	}()

	for {
		select {
		case <-ctx.Done():
			logger.Info("Context cancelled")
			os.Exit(0)
		case <-signalChannel:
			logger.Info("Signal received")
			cancel()
			signal.Reset(os.Interrupt, syscall.SIGTERM)
		}
	}
}
