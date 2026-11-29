// Watchpost is an abuse-investigation workspace built for the Vibe Apps
// Platform: one process, configuration from the environment, all data in the
// Postgres add-on, and company sign-in through corptools SSO.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/z354prance/watchpost/internal/web"
)

var version = "dev"

func main() {
	logger := log.New(os.Stdout, "watchpost ", log.LstdFlags|log.LUTC)
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	app, err := web.New(logger, version)
	if err != nil {
		logger.Fatal(err)
	}

	// Listen first so Vibe's TCP probes pass; the database connects in the
	// background and retries until the Postgres add-on accepts connections.
	server := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go app.Start(ctx)

	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()

	logger.Printf("version %s listening on %s", version, server.Addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatal(err)
	}
	app.Close()
}
