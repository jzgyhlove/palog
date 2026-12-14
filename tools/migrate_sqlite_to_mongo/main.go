// Command migrate_sqlite_to_mongo performs a one-time copy of an existing
// palog SQLite database into MongoDB, preserving the original integer ids.
//
// Usage:
//
//	go run . -sqlite /opt/palog/palog.db -uri mongodb://127.0.0.1:27017 -db palog
//
// It is intentionally a separate Go module so the main service does not need
// to depend on a SQLite driver.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	_ "modernc.org/sqlite"
)

type logDoc struct {
	ID       int64             `bson:"_id"`
	Device   string            `bson:"device"`
	RecvTS   time.Time         `bson:"recv_ts"`
	Kind     string            `bson:"kind"`
	TS       time.Time         `bson:"ts"`
	TSEnd    time.Time         `bson:"ts_end"`
	SrcIP    string            `bson:"src_ip"`
	SrcPort  int               `bson:"src_port"`
	DstIP    string            `bson:"dst_ip"`
	DstPort  int               `bson:"dst_port"`
	Proto    int               `bson:"proto"`
	MAC      string            `bson:"mac"`
	Iface    string            `bson:"iface"`
	Iface2   string            `bson:"iface2"`
	Appid    int               `bson:"appid"`
	Domain   string            `bson:"domain"`
	Host     string            `bson:"host"`
	Path     string            `bson:"path"`
	Method   string            `bson:"method"`
	User     string            `bson:"user"`
	BytesIn  int64             `bson:"bytes_in"`
	BytesOut int64             `bson:"bytes_out"`
	Counters []uint32          `bson:"counters"`
	Flags    string            `bson:"flags"`
	RecType  int               `bson:"rec_type"`
	Extra    map[string]string `bson:"extra"`
	Raw      string            `bson:"raw"`
}

func main() {
	sqlitePath := flag.String("sqlite", "./palog.db", "source SQLite database path")
	uri := flag.String("uri", "mongodb://127.0.0.1:27017", "MongoDB URI")
	dbName := flag.String("db", "palog", "MongoDB database name")
	batch := flag.Int("batch", 5000, "rows per batch")
	logsOnly := flag.Bool("logs-only", false, "only migrate logs (skip devices/users/sessions/kv)")
	flag.Parse()

	if _, err := os.Stat(*sqlitePath); err != nil {
		log.Fatalf("sqlite: %v", err)
	}
	ctx := context.Background()
	sdb, err := sql.Open("sqlite", *sqlitePath+"?_pragma=busy_timeout(60000)")
	if err != nil {
		log.Fatalf("open sqlite: %v", err)
	}
	defer sdb.Close()

	client, err := mongo.Connect(options.Client().ApplyURI(*uri).SetMaxPoolSize(20))
	if err != nil {
		log.Fatalf("mongo connect: %v", err)
	}
	defer client.Disconnect(ctx)
	if err := client.Ping(ctx, nil); err != nil {
		log.Fatalf("mongo ping: %v", err)
	}
	db := client.Database(*dbName)

	// Legacy databases may lack the device column.
	if err := ensureColumn(ctx, sdb, "logs", "device"); err != nil {
		log.Fatal(err)
	}

	var lastID int64
	var migrated int64
	for {
		rows, err := sdb.QueryContext(ctx, `SELECT id, device, recv_ts, kind, ts, ts_end, src_ip,
			src_port, dst_ip, dst_port, proto, mac, iface, iface2, appid, domain, host, path,
			method, user, bytes_in, bytes_out, counters, flags, rec_type, extra, raw
			FROM logs WHERE id > ? ORDER BY id LIMIT ?`, lastID, *batch)
		if err != nil {
			log.Fatalf("select logs: %v", err)
		}
		var docs []interface{}
		for rows.Next() {
			var d logDoc
			var counters, extra string
			var recvTS, ts, tsEnd int64
			if err := rows.Scan(&d.ID, &d.Device, &recvTS, &d.Kind, &ts, &tsEnd, &d.SrcIP,
				&d.SrcPort, &d.DstIP, &d.DstPort, &d.Proto, &d.MAC, &d.Iface, &d.Iface2,
				&d.Appid, &d.Domain, &d.Host, &d.Path, &d.Method, &d.User, &d.BytesIn,
				&d.BytesOut, &counters, &d.Flags, &d.RecType, &extra, &d.Raw); err != nil {
				rows.Close()
				log.Fatalf("scan: %v", err)
			}
			d.RecvTS = time.Unix(recvTS, 0).UTC()
			d.TS = time.Unix(ts, 0).UTC()
			d.TSEnd = time.Unix(tsEnd, 0).UTC()
			d.Counters = parseIntSlice(counters)
			d.Extra = parseStringMap(extra)
			docs = append(docs, d)
			lastID = d.ID
		}
		rows.Close()
		if len(docs) == 0 {
			break
		}
		if _, err := db.Collection("logs").InsertMany(ctx, docs); err != nil {
			log.Fatalf("insert logs: %v", err)
		}
		migrated += int64(len(docs))
		log.Printf("logs: %d migrated", migrated)
	}
	log.Printf("logs done: %d rows", migrated)

	if !*logsOnly {
		if err := migrateKV(ctx, sdb, db); err != nil {
			log.Fatal(err)
		}
		if err := migrateDevices(ctx, sdb, db); err != nil {
			log.Fatal(err)
		}
		if err := migrateUsers(ctx, sdb, db); err != nil {
			log.Fatal(err)
		}
		if err := migrateSessions(ctx, sdb, db); err != nil {
			log.Fatal(err)
		}
	}

	// Reserve ids beyond the migrated rows so new inserts do not collide.
	_, err = db.Collection("counters").UpdateOne(ctx, bson.D{{Key: "_id", Value: "logs"}},
		bson.D{{Key: "$set", Value: bson.D{{Key: "next", Value: lastID}}}},
		options.UpdateOne().SetUpsert(true))
	if err != nil {
		log.Fatalf("counter: %v", err)
	}
	// Devices and users use their own id sequences; without advancing these
	// the first new device/user reuses an existing _id and fails with E11000.
	for _, key := range []string{"devices", "users"} {
		var top struct {
			ID int64 `bson:"_id"`
		}
		err := db.Collection(key).FindOne(ctx, bson.D{},
			options.FindOne().SetSort(bson.D{{Key: "_id", Value: -1}})).Decode(&top)
		if err != nil {
			// Empty collection: leave counter untouched (defaults to 0).
			continue
		}
		_, err = db.Collection("counters").UpdateOne(ctx,
			bson.D{{Key: "_id", Value: key}},
			bson.D{{Key: "$set", Value: bson.D{{Key: "next", Value: top.ID}}}},
			options.UpdateOne().SetUpsert(true))
		if err != nil {
			log.Fatalf("counter %s: %v", key, err)
		}
	}
	log.Printf("complete. next log id will be %d", lastID+1)
}

func ensureColumn(ctx context.Context, db *sql.DB, table, col string) error {
	var n int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?", table, col).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		_, err := db.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s TEXT NOT NULL DEFAULT ''", table, col))
		return err
	}
	return nil
}

func parseIntSlice(s string) []uint32 {
	if s == "" {
		return nil
	}
	var out []uint32
	if err := json.Unmarshal([]byte(s), &out); err == nil {
		return out
	}
	return nil
}

func parseStringMap(s string) map[string]string {
	if s == "" {
		return nil
	}
	out := map[string]string{}
	// Old format was JSON object; keep it raw when not parseable.
	if jsonErr := decodeJSON(s, &out); jsonErr != nil {
		return nil
	}
	return out
}

func migrateKV(ctx context.Context, sdb *sql.DB, db *mongo.Database) error {
	rows, err := sdb.QueryContext(ctx, "SELECT key, value FROM kv")
	if err != nil {
		return err
	}
	defer rows.Close()
	cfg := bson.M{"_id": "service"}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		switch k {
		case "http_addr":
			cfg["http_addr"] = v
		case "retention_days":
			if n, err := strconv.Atoi(v); err == nil {
				cfg["retention_days"] = n
			}
		case "db_path":
			cfg["db_path"] = v
		case "disk_threshold_pct":
			if n, err := strconv.Atoi(v); err == nil {
				cfg["disk_threshold_pct"] = n
			}
		case "tls":
			cfg["tls"] = v == "1" || v == "true"
		case "captcha":
			cfg["captcha"] = v == "1" || v == "true"
		case "tls_cert":
			cfg["tls_cert"] = v
		case "tls_key":
			cfg["tls_key"] = v
		}
	}
	_, err = db.Collection("config").UpdateOne(ctx, bson.D{{Key: "_id", Value: "service"}},
		bson.D{{Key: "$set", Value: cfg}}, options.UpdateOne().SetUpsert(true))
	return err
}

func migrateDevices(ctx context.Context, sdb *sql.DB, db *mongo.Database) error {
	rows, err := sdb.QueryContext(ctx, "SELECT id, name, port, enabled FROM devices")
	if err != nil {
		return fmt.Errorf("devices: %w", err)
	}
	defer rows.Close()
	var docs []interface{}
	for rows.Next() {
		var id, port int64
		var name string
		var enabled int
		if err := rows.Scan(&id, &name, &port, &enabled); err != nil {
			return err
		}
		docs = append(docs, bson.M{
			"_id": id, "name": name, "port": int(port), "enabled": enabled != 0,
		})
	}
	if len(docs) == 0 {
		return nil
	}
	_, err = db.Collection("devices").InsertMany(ctx, docs)
	return err
}

func migrateUsers(ctx context.Context, sdb *sql.DB, db *mongo.Database) error {
	rows, err := sdb.QueryContext(ctx, "SELECT id, username, pass_hash, role, devices, created_at, tfa_required, tfa_secret FROM users")
	if err != nil {
		return fmt.Errorf("users: %w", err)
	}
	defer rows.Close()
	var docs []interface{}
	for rows.Next() {
		var id, createdAt int64
		var username, passHash, role, devices, tfaSecret string
		var tfaRequired int
		if err := rows.Scan(&id, &username, &passHash, &role, &devices, &createdAt, &tfaRequired, &tfaSecret); err != nil {
			return err
		}
		docs = append(docs, bson.M{
			"_id": id, "username": username, "pass_hash": passHash,
			"role": role, "devices": devices, "created_at": createdAt,
			"tfa_required": tfaRequired != 0, "tfa_secret": tfaSecret,
		})
	}
	if len(docs) == 0 {
		return nil
	}
	_, err = db.Collection("users").InsertMany(ctx, docs)
	return err
}

func migrateSessions(ctx context.Context, sdb *sql.DB, db *mongo.Database) error {
	rows, err := sdb.QueryContext(ctx, "SELECT token, user_id, expires FROM sessions")
	if err != nil {
		return fmt.Errorf("sessions: %w", err)
	}
	defer rows.Close()
	var docs []interface{}
	for rows.Next() {
		var token string
		var userID int64
		var expires int64 // unix seconds -> BSON datetime
		if err := rows.Scan(&token, &userID, &expires); err != nil {
			return err
		}
		docs = append(docs, bson.M{
			"_id": token, "user_id": userID,
			"expires": time.Unix(expires, 0).UTC(),
		})
	}
	if len(docs) == 0 {
		return nil
	}
	_, err = db.Collection("sessions").InsertMany(ctx, docs)
	return err
}

func decodeJSON(s string, v interface{}) error {
	return json.Unmarshal([]byte(s), v)
}
