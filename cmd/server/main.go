// Command server is the palog daemon: multi-device Panabit PNB log receiver
// + MongoDB storage + multi-user web console, all in one binary.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"flag"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"palog/internal/api"
	"palog/internal/receiver"
	"palog/internal/store"
)

func main() {
	// -db is kept as a deprecated no-op so existing systemd units keep
	// starting; all connection settings come from PALOG_MONGO_* env vars.
	_ = flag.String("db", "", "deprecated: MongoDB is configured via PALOG_MONGO_* env vars")
	httpAddr := flag.String("http", "", "HTTP listen address (overrides env and kv config)")
	adminPw := flag.String("admin-pw", "", "initial admin password (only used when no users exist yet); auto-generated if empty")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	// Environment variables are the deployment-friendly fallback; explicit
	// command-line flags still take precedence.
	if *httpAddr == "" {
		*httpAddr = os.Getenv("PALOG_HTTP_ADDR")
	}
	if *adminPw == "" {
		*adminPw = os.Getenv("PALOG_ADMIN_PW")
	}

	mongoCfg := store.MongoConfigFromEnv()
	st, err := store.Open(mongoCfg)
	if err != nil {
		slog.Error("open store", "err", err)
		os.Exit(1)
	}
	defer st.Close()

	// config.db_path is kept in the response for API compatibility; it now
	// reports the MongoDB database name instead of a SQLite file path.
	dbPath := mongoCfg.Database
	cfg, err := st.GetConfig(dbPath)
	if err != nil {
		slog.Error("read config", "err", err)
		os.Exit(1)
	}
	if *httpAddr != "" {
		cfg.HTTPAddr = *httpAddr
	}

	// Bootstrap the first admin account when the user table is empty.
	n, err := st.CountUsers()
	if err != nil {
		slog.Error("count users", "err", err)
		os.Exit(1)
	}
	if n == 0 {
		pw := *adminPw
		if pw == "" {
			pw = genPassword(16)
			slog.Warn("generated initial admin password", "username", "admin",
				"password", pw, "note", "this is printed ONCE — change it after first login")
		} else {
			slog.Warn("creating initial admin from -admin-pw", "username", "admin")
		}
		admin, err := st.CreateUser(store.User{Username: "admin", Role: store.RoleAdmin, Devices: "*"}, pw)
		if err != nil {
			slog.Error("bootstrap admin", "err", err)
			os.Exit(1)
		}
		slog.Info("admin account ready", "username", admin.Username)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Load the full Panabit app dictionary (web/app_names.json) into the
	// store so app-ranking and log-detail views show real app names.
	if n := api.LoadAppNames(); n > 0 {
		slog.Info("app dictionary loaded", "entries", n)
	}

	// MongoDB manages its own cache; no page-cache warmup is needed. The
	// receiver starts accepting packets immediately.

	rx := receiver.New(st, 4096)
	go func() {
		if err := rx.Run(ctx); err != nil {
			slog.Error("receiver exited", "err", err)
			stop()
		}
	}()

	started := time.Now()
	srv := &api.Server{Store: st, RX: rx, Started: started, DBPath: dbPath}
	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	// HTTPS is configured in the console and stored in kv. The certificate is
	// loaded in-process from the stored PEM, so nothing is written to disk; a
	// missing or invalid certificate falls back to HTTP instead of refusing to
	// start (the console stays reachable so the admin can fix it).
	useTLS := false
	if cfg.TLS {
		switch cert, err := tls.X509KeyPair([]byte(cfg.TLSCert), []byte(cfg.TLSKey)); {
		case cfg.TLSCert == "" || cfg.TLSKey == "":
			slog.Error("tls enabled but certificate/key missing; serving HTTP")
		case err != nil:
			slog.Error("tls certificate invalid; serving HTTP", "err", err)
		default:
			httpSrv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
			useTLS = true
		}
	}
	go func() {
		if useTLS {
			slog.Info("https listening", "addr", cfg.HTTPAddr)
			if err := httpSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				slog.Error("http server", "err", err)
				stop()
			}
			return
		}
		slog.Info("http listening", "addr", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("http server", "err", err)
			stop()
		}
	}()

	// daily retention + session sweep
	retentionDays := cfg.RetentionDays
	if retentionDays > 0 {
		go func() {
			ticker := time.NewTicker(24 * time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				if n, err := st.ApplyRetention(retentionDays); err != nil {
					slog.Error("retention", "err", err)
				} else if n > 0 {
					slog.Info("retention applied", "deleted", n)
				}
				if err := st.CleanExpiredSessions(); err != nil {
					slog.Error("session sweep", "err", err)
				}
			}
		}()
	}

	// Disk quota watchdog: checks the filesystem holding the DB every 5
	// minutes and prunes the oldest logs when usage exceeds the configured
	// threshold. The config is re-read on every tick so enabling or changing
	// the threshold takes effect without a restart.
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			cfg, err := st.GetConfig(dbPath)
			if err != nil {
				slog.Warn("disk quota config", "err", err)
				continue
			}
			// Re-sync the TTL index in case a previous collMod failed.
			_ = st.UpdateRetentionTTL(cfg.RetentionDays)
			if cfg.DiskThresholdPct <= 0 {
				continue
			}
			usage, deleted, err := st.ApplyDiskQuota(cfg.DiskThresholdPct)
			if err != nil {
				slog.Warn("disk quota", "err", err)
				continue
			}
			if deleted > 0 {
				slog.Info("disk quota applied", "usage_pct", usage,
					"threshold_pct", cfg.DiskThresholdPct, "deleted", deleted)
			} else if usage > float64(cfg.DiskThresholdPct) {
				slog.Warn("disk over threshold but nothing pruned",
					"usage_pct", usage, "threshold_pct", cfg.DiskThresholdPct)
			}
		}
	}()

	// Hourly rollup maintenance: folds newly inserted rows into agg_hour /
	// agg_dim so the heavy long-window 系统概况 / 流量分析 panels can be served
	// from roughly 1/20th of the rows instead of scanning `logs` for 60s.
	// Starting from rollup_state.last_id = 0 it also backfills all existing
	// history, so no separate migration step is needed. It runs on the
	// read-only pool and commits short transactions, so it never joins the
	// ingest transaction — a read starving the writer is the exact incident
	// this package was hardened against.
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var folded int64
		lastLog := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			n, err := st.RollupTick(20000)
			if err != nil {
				slog.Warn("rollup", "err", err)
				continue
			}
			folded += int64(n)
			if time.Since(lastLog) < time.Minute {
				continue
			}
			lastLog = time.Now()
			lag, lerr := st.RollupLag()
			if lerr != nil {
				slog.Warn("rollup lag", "err", lerr)
				continue
			}
			if lag > 0 {
				slog.Info("rollup backfill", "folded", folded, "lag", lag)
			} else {
				slog.Info("rollup current", "folded", folded)
			}
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	httpSrv.Shutdown(shutdownCtx)
	select {
	case <-rx.Done():
	case <-shutdownCtx.Done():
		slog.Warn("receiver drain timeout")
	}
	slog.Info("bye")
}

const pwAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func genPassword(n int) string {
	b := make([]byte, n)
	max := big.NewInt(int64(len(pwAlphabet)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "change-me-now"
		}
		b[i] = pwAlphabet[idx.Int64()]
	}
	return string(b)
}