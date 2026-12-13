package store

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// MongoConfig holds every MongoDB setting. All values come from environment
// variables so a deployment never needs to recompile the binary.
type MongoConfig struct {
	URI          string
	Database     string
	Logs         string
	Devices      string
	Users        string
	Sessions     string
	Config       string
	Counters     string
	AggHour      string
	AggDim       string
	RollupState  string
	DataDir      string
	PoolSize     uint64
	ConnectTO    time.Duration
	RetentionDays int
}

func envStr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// MongoConfigFromEnv reads PALOG_MONGO_* variables with production-safe
// defaults. Collection names are configurable to ease blue/green migrations.
func MongoConfigFromEnv() MongoConfig {
	return MongoConfig{
		URI:           envStr("PALOG_MONGO_URI", "mongodb://127.0.0.1:27017"),
		Database:      envStr("PALOG_MONGO_DB", "palog"),
		Logs:          envStr("PALOG_MONGO_LOGS", "logs"),
		Devices:       envStr("PALOG_MONGO_DEVICES", "devices"),
		Users:         envStr("PALOG_MONGO_USERS", "users"),
		Sessions:      envStr("PALOG_MONGO_SESSIONS", "sessions"),
		Config:        envStr("PALOG_MONGO_CONFIG", "config"),
		Counters:      envStr("PALOG_MONGO_COUNTERS", "counters"),
		AggHour:       envStr("PALOG_MONGO_AGG_HOUR", "agg_hour"),
		AggDim:        envStr("PALOG_MONGO_AGG_DIM", "agg_dim"),
		RollupState:   envStr("PALOG_MONGO_ROLLUP_STATE", "rollup_state"),
		DataDir:       envStr("PALOG_MONGO_DATA_DIR", "."),
		PoolSize:      uint64(envInt("PALOG_MONGO_POOL_SIZE", 100)),
		ConnectTO:     time.Duration(envInt("PALOG_MONGO_CONNECT_TIMEOUT_MS", 10000)) * time.Millisecond,
		RetentionDays: envInt("PALOG_RETENTION_DAYS", 30),
	}
}

// MongoConfigForTest returns a config pointing at an isolated test database.
func MongoConfigForTest(uri, db string) MongoConfig {
	return MongoConfig{
		URI: uri, Database: db,
		Logs: "logs", Devices: "devices", Users: "users", Sessions: "sessions",
		Config: "config", Counters: "counters", AggHour: "agg_hour",
		AggDim: "agg_dim", RollupState: "rollup_state", DataDir: ".",
		PoolSize: 10, ConnectTO: 10 * time.Second, RetentionDays: 30,
	}
}

// openMongo connects, verifies the server is reachable and returns a client
// plus the configured database. The caller must Disconnect on shutdown.
func openMongo(cfg MongoConfig) (*mongo.Client, *mongo.Database, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.ConnectTO)
	defer cancel()
	opts := options.Client().ApplyURI(cfg.URI)
	if cfg.PoolSize > 0 {
		opts = opts.SetMaxPoolSize(cfg.PoolSize)
	}
	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, nil, fmt.Errorf("mongo connect: %w", err)
	}
	if err := client.Ping(ctx, nil); err != nil {
		_ = client.Disconnect(context.Background())
		return nil, nil, fmt.Errorf("mongo ping: %w", err)
	}
	return client, client.Database(cfg.Database), nil
}
