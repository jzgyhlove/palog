// Package store persists normalized log records in MongoDB and serves the
// queries required by the REST API. It also holds the device registry, the
// user registry and auth sessions. The public surface is unchanged from the
// SQLite implementation so the API layer needs no modifications.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"crypto/pbkdf2"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"

	"palog/internal/xcharset"
)

// Entry is one normalized log row. BSON timestamps are ISODate; JSON keeps
// plain integer seconds for API compatibility.
type Entry struct {
	ID       int64        `json:"id" bson:"_id"`
	Device   string       `json:"device" bson:"device"`
	RecvTS   UnixSeconds  `json:"recv_ts" bson:"recv_ts"`
	Kind     string       `json:"kind" bson:"kind"`
	TS       UnixSeconds  `json:"ts" bson:"ts"`
	TSEnd    UnixSeconds  `json:"ts_end" bson:"ts_end"`
	SrcIP    string       `json:"src_ip" bson:"src_ip"`
	SrcPort  int          `json:"src_port" bson:"src_port"`
	DstIP    string       `json:"dst_ip" bson:"dst_ip"`
	DstPort  int          `json:"dst_port" bson:"dst_port"`
	Proto    int          `json:"proto" bson:"proto"`
	MAC      string       `json:"mac" bson:"mac"`
	Iface    string       `json:"iface" bson:"iface"`
	Iface2   string       `json:"iface2" bson:"iface2"`
	Appid    int          `json:"appid" bson:"appid"`
	Domain   string       `json:"domain" bson:"domain"`
	Host     string       `json:"host" bson:"host"`
	Path     string       `json:"path" bson:"path"`
	Method   string       `json:"method" bson:"method"`
	User     string       `json:"user" bson:"user"`
	BytesIn  int64        `json:"bytes_in" bson:"bytes_in"`
	BytesOut int64        `json:"bytes_out" bson:"bytes_out"`
	Counters []uint32     `json:"counters" bson:"counters"`
	Flags    string       `json:"flags" bson:"flags"`
	RecType  int          `json:"rec_type" bson:"rec_type"`
	Extra    map[string]string `json:"extra" bson:"extra"`
	Raw      string       `json:"raw" bson:"raw"`
}

type LogQuery struct {
	Kind, Q, SrcIP, DstIP, Domain, Device string
	Devices                              []string
	From, To                             int64
	Limit, Offset                        int
	Order                                string
}

type Counters struct{ Packets, Records, ParseErrors int64 }

type CountValue struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}
type HourCount struct {
	Hour  string `json:"hour"`
	Count int64  `json:"count"`
}
type IPRankValue struct {
	IP     string `json:"ip"`
	Bytes  int64  `json:"bytes"`
	Records int64 `json:"records"`
}

type Stats struct {
	Total       int64  `json:"total"`
	LastHour    int64  `json:"last_hour"`
	Packets     int64  `json:"packets"`
	Records     int64  `json:"records"`
	ParseErrors int64  `json:"parse_errors"`
	PPS         float64 `json:"pps"`
	ByKind      map[string]int64 `json:"by_kind"`
	ByDevice    map[string]int64 `json:"by_device"`
	TopDomains  []CountValue `json:"top_domains"`
	TopSrcIP    []CountValue `json:"top_src_ip"`
	Hourly      []HourCount  `json:"hourly"`
	Recent      []Entry      `json:"recent"`
	Devices     []Device     `json:"devices"`
}

type OfficialStats struct {
	Traffic struct {
		TotalRecords int64            `json:"total_records"`
		BytesIn      int64            `json:"bytes_in"`
		BytesOut     int64            `json:"bytes_out"`
		LastHour     int64            `json:"last_hour"`
		ByKind       map[string]int64 `json:"by_kind"`
	} `json:"traffic"`
	Security struct {
		ParseErrors int64 `json:"parse_errors"`
		LastHour    int64 `json:"last_hour"`
	} `json:"security"`
	IPRanking  []IPRankValue `json:"ip_ranking"`
	AppRanking []CountValue  `json:"app_ranking"`
	TopDomains []CountValue  `json:"top_domains"`
	TopSrcIP   []CountValue  `json:"top_src_ip"`
	ByDevice   map[string]int64 `json:"by_device"`
	Recent     []Entry `json:"recent"`
	Warnings   []string `json:"warnings,omitempty"`
}

type Config struct {
	DocID            string `json:"-" bson:"_id"`
	HTTPAddr         string `json:"http_addr" bson:"http_addr"`
	RetentionDays    int    `json:"retention_days" bson:"retention_days"`
	DBPath           string `json:"db_path" bson:"db_path"`
	DiskThresholdPct int    `json:"disk_threshold_pct" bson:"disk_threshold_pct"`
	TLS              bool   `json:"tls" bson:"tls"`
	TLSCert          string `json:"tls_cert" bson:"tls_cert"`
	TLSKey           string `json:"tls_key" bson:"tls_key"`
	Captcha          bool   `json:"captcha" bson:"captcha"`
}

type Device struct {
	ID      int64  `json:"id" bson:"_id"`
	Name    string `json:"name" bson:"name"`
	Port    int    `json:"port,omitempty" bson:"port"`
	Enabled bool   `json:"enabled" bson:"enabled"`
}

type User struct {
	ID          int64  `json:"id" bson:"_id"`
	Username    string `json:"username" bson:"username"`
	PassHash    string `json:"pass_hash,omitempty" bson:"pass_hash"`
	Role        string `json:"role" bson:"role"`
	Devices     string `json:"devices" bson:"devices"`
	CreatedAt   int64  `json:"created_at" bson:"created_at"`
	TFARequired bool   `json:"tfa_required" bson:"tfa_required"`
	TFAEnabled  bool   `json:"tfa_enabled" bson:"-"`
	TFASecret   string `json:"-" bson:"tfa_secret"`
}

type sessionDoc struct {
	Token   string      `bson:"_id"`
	UserID  int64       `bson:"user_id"`
	Expires UnixSeconds `bson:"expires"` // BSON datetime so the TTL index actually works
}

const (
	RoleAdmin    = "admin"
	RoleUser     = "user"
	DefaultDevice = "panabit"
	statsWindow  = 1 * time.Hour
	qTimeout     = 15 * time.Second
	aggTimeout   = 60 * time.Second
	aggBudget    = 60 * time.Second
	pbkdf2Iter   = 210000
)

var AppNames = map[string]string{}

func init() {
	for k, v := range map[int]string{
		23: "SMTP", 714: "HTTP-Alt", 6: "HTTP", 17: "DNS",
	} {
		AppNames[strconv.Itoa(k)] = v
	}
}

func SetAppNames(m map[string]string) {
	if len(m) == 0 {
		return
	}
	AppNames = m
}

func AppNameOf(appid int) string {
	if appid < 0 {
		return ""
	}
	return AppNames[strconv.Itoa(appid)]
}

// Store is the MongoDB-backed implementation. A single client (with its pool)
// serves both reads and writes; MongoDB has no SQLite-style WAL lock problem.
type Store struct {
	client   *mongo.Client
	db       *mongo.Database
	cfg      MongoConfig
	qTimeout time.Duration
}

// ctx returns the base context for short single-document operations. The
// MongoDB driver applies its own server/socket timeouts, so no per-call
// context timer is needed here.
func (s *Store) ctx() context.Context { return context.Background() }

// Open connects to MongoDB and ensures all indexes exist.
func Open(cfg MongoConfig) (*Store, error) {
	client, db, err := openMongo(cfg)
	if err != nil {
		return nil, err
	}
	s := &Store{client: client, db: db, cfg: cfg, qTimeout: qTimeout}

	// Read retention_days from config collection if available, so TTL index
	// matches the persisted setting and avoids IndexOptionsConflict on restart.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	var cfgDoc struct {
		RetentionDays int `bson:"retention_days"`
	}
	if err := db.Collection(cfg.Config).FindOne(ctx, bson.D{{Key: "_id", Value: "service"}}).Decode(&cfgDoc); err == nil && cfgDoc.RetentionDays > 0 {
		cfg.RetentionDays = cfgDoc.RetentionDays
	}
	cancel()

	// Use a longer timeout for index creation (15 min) since logs collection
	// can have millions of documents and 11 indexes including a text index.
	indexCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := ensureIndexes(indexCtx, db, cfg); err != nil {
		_ = client.Disconnect(context.Background())
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s.client == nil {
		return nil
	}
	return s.client.Disconnect(context.Background())
}

// DropDatabase removes the isolated database used by integration tests.
func (s *Store) DropDatabase() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return s.db.Drop(ctx)
}

// CollectionIndexes lists the server-side indexes of a collection, for
// deployment verification.
func (s *Store) CollectionIndexes(name string) ([]IndexInfo, error) {
	cur, err := s.db.Collection(name).Indexes().List(s.ctx())
	if err != nil {
		return nil, err
	}
	defer cur.Close(s.ctx())
	var out []IndexInfo
	for cur.Next(s.ctx()) {
		var raw bson.Raw
		if err := cur.Decode(&raw); err != nil {
			return nil, err
		}
		ix := IndexInfo{KeyPattern: map[string]int{}}
		elems, err := raw.Elements()
		if err != nil {
			return nil, err
		}
		for _, el := range elems {
			v := el.Value()
			switch el.Key() {
			case "name":
				ix.Name = v.StringValue()
			case "key":
				// key is a document like {ts:1, id:-1}; parse via extended JSON.
				if kdoc, ok := v.DocumentOK(); ok {
					_ = json.Unmarshal([]byte(kdoc.String()), &ix.KeyPattern)
				}
			case "expireAfterSeconds":
				if exp, ok := v.Int32OK(); ok {
					e := exp
					ix.ExpireAfter = &e
				}
			}
		}
		out = append(out, ix)
	}
	return out, cur.Err()
}

// RawSum aggregates record counts from the raw logs collection over a range.
// ts is stored as BSON datetime, so the match must compare against unixSeconds
// (which MarshalBSONValue encodes as datetime), not raw int64.
func (s *Store) RawSum(from, to int64) (int64, error) {
	cur, err := s.db.Collection(s.cfg.Logs).Aggregate(s.ctx(), mongo.Pipeline{
		bson.D{{Key: "$match", Value: bson.D{
			{Key: "ts", Value: bson.D{{Key: "$gte", Value: unixSeconds(from)}, {Key: "$lte", Value: unixSeconds(to)}}},
		}}},
		bson.D{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: nil},
			{Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}},
		}}},
	})
	if err != nil {
		return 0, err
	}
	defer cur.Close(s.ctx())
	var out struct {
		N int64 `bson:"n"`
	}
	if cur.Next(s.ctx()) {
		_ = cur.Decode(&out)
	}
	return out.N, nil
}

// RollupSum aggregates record counts from the agg_hour collection.
func (s *Store) RollupSum(from, to int64) (int64, error) {
	cur, err := s.db.Collection(s.cfg.AggHour).Aggregate(s.ctx(), mongo.Pipeline{
		bson.D{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: nil},
			{Key: "n", Value: bson.D{{Key: "$sum", Value: "$n"}}},
		}}},
	})
	if err != nil {
		return 0, err
	}
	defer cur.Close(s.ctx())
	var out struct {
		N int64 `bson:"n"`
	}
	if cur.Next(s.ctx()) {
		_ = cur.Decode(&out)
	}
	return out.N, nil
}

// RollupAndRawSums returns (raw, rollup) record counts over [from, to].
func (s *Store) RollupAndRawSums(from, to int64) (int64, int64, error) {
	raw, err := s.RawSum(from, to)
	if err != nil {
		return 0, 0, err
	}
	agg, err := s.RollupSum(from, to)
	if err != nil {
		return 0, 0, err
	}
	return raw, agg, nil
}

// Ping verifies connectivity (used by health checks / tests).
func (s *Store) Ping() error {
	ctx, cancel := context.WithTimeout(context.Background(), s.qTimeout)
	defer cancel()
	return s.client.Ping(ctx, readpref.Primary())
}

func escapeLike(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `%`, `\%`)
	v = strings.ReplaceAll(v, `_`, `\_`)
	return v
}

func regexQuote(v string) string { return regexp.QuoteMeta(v) }

func normalizeEntry(e *Entry) {
	for _, p := range []*string{&e.Iface, &e.Iface2, &e.MAC, &e.Domain, &e.Host, &e.Path,
		&e.Method, &e.User, &e.Raw, &e.Device} {
		*p = xcharset.ToUTF8(*p)
	}
}

// InsertBatch writes a batch of entries in one InsertMany.
//
// By default it reserves n monotonic ids from the counters collection
// (one $inc per call) and assigns them to entries whose ID is still zero.
// Callers that have already pre-reserved ids via AllocateIDs (the high-rate
// path, typically in batches of 100) set e.ID beforehand so the global
// counter is not a write hotspot; those entries are written with the
// pre-assigned ids and are not re-allocated.
//
// A partial batch (some IDs set, some zero) is an error: it would silently
// mix pre-reserved and freshly-allocated sequences and corrupt monotonic
// ordering. Either pre-allocate for the whole batch or let InsertBatch do
// it.
func (s *Store) InsertBatch(entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	preAlloc := false
	for i := range entries {
		if entries[i].ID != 0 {
			preAlloc = true
			break
		}
	}
	if preAlloc {
		// All-or-nothing: mixing pre-reserved and zero-valued IDs would
		// corrupt the id sequence.
		for i := range entries {
			if entries[i].ID == 0 {
				return fmt.Errorf("entry[%d] has no pre-allocated _id; either pre-allocate every entry or none", i)
			}
		}
	} else {
		base, err := s.nextIDs(len(entries))
		if err != nil {
			return err
		}
		for i := range entries {
			entries[i].ID = base + int64(i)
		}
	}
	docs := make([]interface{}, len(entries))
	for i := range entries {
		e := entries[i]
		docs[i] = &e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := s.db.Collection(s.cfg.Logs).InsertMany(ctx, docs)
	return err
}

func (s *Store) buildFilter(q LogQuery) bson.D {
	f := bson.D{}
	if q.Kind != "" {
		f = append(f, bson.E{Key: "kind", Value: q.Kind})
	}
	if q.SrcIP != "" {
		f = append(f, bson.E{Key: "src_ip", Value: q.SrcIP})
	}
	if q.DstIP != "" {
		f = append(f, bson.E{Key: "dst_ip", Value: q.DstIP})
	}
	if q.Domain != "" {
		f = append(f, bson.E{Key: "domain", Value: q.Domain})
	}
	if q.Device != "" {
		f = append(f, bson.E{Key: "device", Value: q.Device})
	} else if len(q.Devices) == 1 {
		f = append(f, bson.E{Key: "device", Value: q.Devices[0]})
	} else if len(q.Devices) > 1 {
		f = append(f, bson.E{Key: "device", Value: bson.D{{Key: "$in", Value: q.Devices}}})
	}
	if q.Q != "" {
		rx := bson.D{{Key: "$regex", Value: regexQuote(q.Q)}, {Key: "$options", Value: "i"}}
		f = append(f, bson.E{Key: "$or", Value: bson.A{
			bson.D{{Key: "src_ip", Value: rx}}, bson.D{{Key: "dst_ip", Value: rx}},
			bson.D{{Key: "domain", Value: rx}}, bson.D{{Key: "host", Value: rx}},
			bson.D{{Key: "path", Value: rx}}, bson.D{{Key: "user", Value: rx}},
			bson.D{{Key: "raw", Value: rx}},
		}})
	}
	// Only add a lower bound when the caller supplied one. The API layer
	// defaults an absent ?from to the last hour; from=0 explicitly means
	// "all history" and must not be rewritten here (see api.handleLogs).
	rangeF := bson.D{}
	if q.From > 0 {
		rangeF = append(rangeF, bson.E{Key: "$gte", Value: unixSeconds(q.From)})
	}
	if q.To > 0 {
		rangeF = append(rangeF, bson.E{Key: "$lte", Value: unixSeconds(q.To)})
	}
	if len(rangeF) > 0 {
		f = append(f, bson.E{Key: "ts", Value: rangeF})
	}
	return f
}

func (s *Store) Query(q LogQuery) (int64, []Entry, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	filter := s.buildFilter(q)
	ctx, cancel := context.WithTimeout(context.Background(), s.qTimeout)
	defer cancel()
	coll := s.db.Collection(s.cfg.Logs)
	total, err := coll.CountDocuments(ctx, filter, options.Count().SetLimit(100001))
	if err != nil {
		return 0, nil, err
	}
	if total > 100000 {
		total = 100001
	}
	dir := -1
	if strings.EqualFold(q.Order, "asc") {
		dir = 1
	}
	cur, err := coll.Find(ctx, filter, options.Find().
		SetSort(bson.D{{Key: "ts", Value: dir}, {Key: "_id", Value: dir}}).
		SetSkip(int64(q.Offset)).SetLimit(int64(limit)))
	if err != nil {
		return 0, nil, err
	}
	defer cur.Close(ctx)
	items := []Entry{}
	if err := cur.All(ctx, &items); err != nil {
		return 0, nil, err
	}
	for i := range items {
		normalizeEntry(&items[i])
	}
	return total, items, nil
}

func (s *Store) Get(id int64) (*Entry, error) {
	var e Entry
	err := s.db.Collection(s.cfg.Logs).FindOne(s.ctx(), bson.D{{Key: "_id", Value: id}}).Decode(&e)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	normalizeEntry(&e)
	return &e, nil
}

/* ---------------- configuration ---------------- */

func (s *Store) GetConfig(dbPath string) (Config, error) {
	cfg := Config{HTTPAddr: ":8080", RetentionDays: s.cfg.RetentionDays, DBPath: dbPath}
	var doc Config
	err := s.db.Collection(s.cfg.Config).FindOne(s.ctx(), bson.D{{Key: "_id", Value: "service"}}).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if doc.HTTPAddr != "" {
		cfg.HTTPAddr = doc.HTTPAddr
	}
	if doc.RetentionDays > 0 {
		cfg.RetentionDays = doc.RetentionDays
	}
	cfg.TLS = doc.TLS
	cfg.TLSCert = doc.TLSCert
	cfg.TLSKey = doc.TLSKey
	cfg.Captcha = doc.Captcha
	cfg.DiskThresholdPct = doc.DiskThresholdPct
	return cfg, nil
}

func (s *Store) SetConfig(c Config) error {
	c.DocID = "service"
	_, err := s.db.Collection(s.cfg.Config).ReplaceOne(
		s.ctx(), bson.D{{Key: "_id", Value: "service"}}, c,
		options.Replace().SetUpsert(true))
	if err != nil {
		return err
	}
	// TTL changes are best-effort: a collMod failure must not block saving
	// the rest of the configuration. The watchdog re-syncs it on each tick.
	_ = s.UpdateRetentionTTL(c.RetentionDays)
	return nil
}

/* ---------------- devices ---------------- */

func (s *Store) ListDevices() ([]Device, error) {
	cur, err := s.db.Collection(s.cfg.Devices).Find(s.ctx(), bson.D{},
		options.Find().SetSort(bson.D{{Key: "name", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(s.ctx())
	var out []Device
	if err := cur.All(s.ctx(), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) ListEnabledDevices() ([]Device, error) {
	cur, err := s.db.Collection(s.cfg.Devices).Find(s.ctx(), bson.D{{Key: "enabled", Value: true}},
		options.Find().SetSort(bson.D{{Key: "name", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(s.ctx())
	var out []Device
	if err := cur.All(s.ctx(), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) CountDevices() (int64, error) {
	return s.db.Collection(s.cfg.Devices).CountDocuments(s.ctx(), bson.D{})
}

func (s *Store) UpsertDevice(d Device) (Device, error) {
	if strings.TrimSpace(d.Name) == "" {
		return d, fmt.Errorf("device name required")
	}
	if d.Port < 1 || d.Port > 65535 {
		return d, fmt.Errorf("invalid port")
	}
	coll := s.db.Collection(s.cfg.Devices)
	if d.ID > 0 {
		var old Device
		err := coll.FindOne(s.ctx(), bson.D{{Key: "_id", Value: d.ID}}).Decode(&old)
		if errors.Is(err, mongo.ErrNoDocuments) {
			return d, fmt.Errorf("device %d not found", d.ID)
		}
		if err != nil {
			return d, err
		}
		if _, err := coll.UpdateOne(s.ctx(), bson.D{{Key: "_id", Value: d.ID}},
			bson.D{{Key: "$set", Value: bson.D{{Key: "name", Value: d.Name}, {Key: "port", Value: d.Port}, {Key: "enabled", Value: d.Enabled}}}}); err != nil {
			return d, err
		}
		if old.Name != d.Name {
			// Keep every collection that stores a device name in sync:
			// raw logs, hourly/dimension pre-aggregates and user permissions.
			logsColl := s.db.Collection(s.cfg.Logs)
			_, err = logsColl.UpdateMany(s.ctx(),
				bson.D{{Key: "device", Value: old.Name}},
				bson.D{{Key: "$set", Value: bson.D{{Key: "device", Value: d.Name}}}})
			if err != nil {
				return d, err
			}
			for _, name := range []string{s.cfg.AggHour, s.cfg.AggDim} {
				_, err = s.db.Collection(name).UpdateMany(s.ctx(),
					bson.D{{Key: "device", Value: old.Name}},
					bson.D{{Key: "$set", Value: bson.D{{Key: "device", Value: d.Name}}}})
				if err != nil {
					return d, err
				}
			}
			// Authorized devices are stored as a comma-separated string. Replace
			// the exact old name in the list, skipping wildcards/admins.
			cur, err := s.db.Collection(s.cfg.Users).Find(s.ctx(), bson.D{
				{Key: "devices", Value: bson.D{{Key: "$ne", Value: "*"}}},
			})
			if err == nil {
				var users []User
				if err := cur.All(s.ctx(), &users); err == nil {
					for _, u := range users {
						parts := strings.Split(u.Devices, ",")
						changed := false
						for i := range parts {
							if strings.TrimSpace(parts[i]) == old.Name {
								parts[i] = d.Name
								changed = true
							}
						}
						if changed {
							joined := strings.Join(parts, ",")
							_, _ = s.db.Collection(s.cfg.Users).UpdateOne(s.ctx(),
								bson.D{{Key: "_id", Value: u.ID}},
								bson.D{{Key: "$set", Value: bson.D{{Key: "devices", Value: joined}}}})
						}
					}
				}
				cur.Close(s.ctx())
			}
		}
		return d, nil
	}
	id, err := s.nextValue("devices")
	if err != nil {
		return d, err
	}
	d.ID = id
	_, err = coll.InsertOne(s.ctx(), &d)
	return d, err
}

func (s *Store) DeleteDevice(id int64) (string, error) {
	var d Device
	err := s.db.Collection(s.cfg.Devices).FindOneAndDelete(s.ctx(), bson.D{{Key: "_id", Value: id}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return "", fmt.Errorf("device %d not found", id)
	}
	if err != nil {
		return "", err
	}
	return d.Name, nil
}

/* ---------------- users ---------------- */

func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2$sha256$%d$%s$%s", pbkdf2Iter,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

func CheckPassword(hash, pw string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 5 || parts[0] != "pbkdf2" || parts[1] != "sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[2])
	if err != nil || iter <= 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func decodeUser(u *User) {
	u.TFAEnabled = u.TFASecret != ""
}

func (s *Store) CreateUser(u User, password string) (User, error) {
	if strings.TrimSpace(u.Username) == "" {
		return u, fmt.Errorf("username required")
	}
	if u.Role != RoleAdmin && u.Role != RoleUser {
		return u, fmt.Errorf("invalid role")
	}
	if password == "" {
		return u, fmt.Errorf("password required")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return u, err
	}
	id, err := s.nextValue("users")
	if err != nil {
		return u, err
	}
	u.ID = id
	u.PassHash = hash
	u.CreatedAt = time.Now().Unix()
	_, err = s.db.Collection(s.cfg.Users).InsertOne(s.ctx(), &u)
	u.PassHash = ""
	return u, err
}

func (s *Store) UpdateUser(id int64, role, devices, newPassword string) error {
	set := bson.D{}
	if role != "" {
		set = append(set, bson.E{Key: "role", Value: role})
	}
	if devices != "" {
		set = append(set, bson.E{Key: "devices", Value: devices})
	}
	if newPassword != "" {
		h, err := HashPassword(newPassword)
		if err != nil {
			return err
		}
		set = append(set, bson.E{Key: "pass_hash", Value: h})
	}
	if len(set) == 0 {
		return nil
	}
	_, err := s.db.Collection(s.cfg.Users).UpdateOne(s.ctx(),
		bson.D{{Key: "_id", Value: id}}, bson.D{{Key: "$set", Value: set}})
	return err
}

func (s *Store) SetUserTFARequired(id int64, required bool) error {
	_, err := s.db.Collection(s.cfg.Users).UpdateOne(s.ctx(),
		bson.D{{Key: "_id", Value: id}}, bson.D{{Key: "$set", Value: bson.D{{Key: "tfa_required", Value: required}}}})
	return err
}

func (s *Store) SetUserTFASecret(id int64, secret string) error {
	_, err := s.db.Collection(s.cfg.Users).UpdateOne(s.ctx(),
		bson.D{{Key: "_id", Value: id}}, bson.D{{Key: "$set", Value: bson.D{{Key: "tfa_secret", Value: secret}}}})
	return err
}

func (s *Store) ListUsers() ([]User, error) {
	cur, err := s.db.Collection(s.cfg.Users).Find(s.ctx(), bson.D{},
		options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(s.ctx())
	var out []User
	if err := cur.All(s.ctx(), &out); err != nil {
		return nil, err
	}
	for i := range out {
		decodeUser(&out[i])
		out[i].PassHash = ""
		out[i].TFASecret = ""
	}
	return out, nil
}

func (s *Store) GetUserByUsername(name string) (*User, error) {
	var u User
	err := s.db.Collection(s.cfg.Users).FindOne(s.ctx(), bson.D{{Key: "username", Value: name}}).Decode(&u)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	decodeUser(&u)
	return &u, nil
}

func (s *Store) GetUser(id int64) (*User, error) {
	var u User
	err := s.db.Collection(s.cfg.Users).FindOne(s.ctx(), bson.D{{Key: "_id", Value: id}}).Decode(&u)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	decodeUser(&u)
	u.PassHash = ""
	return &u, nil
}

func (s *Store) DeleteUser(id int64) error {
	me, err := s.GetUser(id)
	if err != nil || me == nil {
		return fmt.Errorf("user not found")
	}
	if me.Role == RoleAdmin {
		n, err := s.db.Collection(s.cfg.Users).CountDocuments(s.ctx(), bson.D{{Key: "role", Value: RoleAdmin}})
		if err != nil {
			return err
		}
		if n <= 1 {
			return fmt.Errorf("cannot delete the last admin")
		}
	}
	_, err = s.db.Collection(s.cfg.Users).DeleteOne(s.ctx(), bson.D{{Key: "_id", Value: id}})
	if err != nil {
		return err
	}
	_, err = s.db.Collection(s.cfg.Sessions).DeleteMany(s.ctx(), bson.D{{Key: "user_id", Value: id}})
	return err
}

func (s *Store) CountUsers() (int64, error) {
	return s.db.Collection(s.cfg.Users).CountDocuments(s.ctx(), bson.D{})
}

/* ---------------- sessions ---------------- */

func (s *Store) CreateSession(userID int64, ttl time.Duration) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	_, err := s.db.Collection(s.cfg.Sessions).InsertOne(s.ctx(), sessionDoc{
		Token: token, UserID: userID, Expires: UnixSeconds(time.Now().Add(ttl).Unix()),
	})
	return token, err
}

func (s *Store) GetUserByToken(token string) (*User, error) {
	var sess sessionDoc
	err := s.db.Collection(s.cfg.Sessions).FindOne(s.ctx(), bson.D{{Key: "_id", Value: token}}).Decode(&sess)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if int64(sess.Expires) <= time.Now().Unix() {
		_ = s.DeleteSession(token)
		return nil, nil
	}
	return s.GetUser(sess.UserID)
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Collection(s.cfg.Sessions).DeleteOne(s.ctx(), bson.D{{Key: "_id", Value: token}})
	return err
}

func (s *Store) DeleteSessionsExcept(userID int64, keepToken string) error {
	_, err := s.db.Collection(s.cfg.Sessions).DeleteMany(s.ctx(),
		bson.D{{Key: "user_id", Value: userID}, {Key: "_id", Value: bson.D{{Key: "$ne", Value: keepToken}}}})
	return err
}

func (s *Store) CleanExpiredSessions() error {
	_, err := s.db.Collection(s.cfg.Sessions).DeleteMany(s.ctx(),
		bson.D{{Key: "expires", Value: bson.D{{Key: "$lte", Value: unixSeconds(time.Now().Unix())}}}})
	return err
}

/* ---------------- retention / disk quota ---------------- */

func (s *Store) ApplyRetention(retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	cutoff := unixSeconds(time.Now().Unix() - int64(retentionDays)*86400)
	ctx, cancel := context.WithTimeout(context.Background(), aggTimeout)
	defer cancel()
	res, err := s.db.Collection(s.cfg.Logs).DeleteMany(ctx, bson.D{{Key: "ts", Value: bson.D{{Key: "$lt", Value: cutoff}}}})
	if err != nil {
		return 0, err
	}
	// Derived rollups are keyed by hour; prune whole expired buckets.
	hour := int64(cutoff) / 3600 * 3600
	_, _ = s.db.Collection(s.cfg.AggHour).DeleteMany(ctx, bson.D{{Key: "hour", Value: bson.D{{Key: "$lt", Value: hour}}}})
	_, _ = s.db.Collection(s.cfg.AggDim).DeleteMany(ctx, bson.D{{Key: "hour", Value: bson.D{{Key: "$lt", Value: hour}}}})
	return res.DeletedCount, nil
}

func (s *Store) DiskUsagePct() (float64, error) {
	return diskUsagePct(s.cfg.DataDir)
}

const (
	diskQuotaBatch      = 20000
	diskQuotaMaxBatches = 25
)

func (s *Store) ApplyDiskQuota(thresholdPct int) (float64, int64, error) {
	usage, err := s.DiskUsagePct()
	if err != nil {
		return 0, 0, err
	}
	if thresholdPct <= 0 || usage <= float64(thresholdPct) {
		return usage, 0, nil
	}
	var deleted int64
	for batch := 0; batch < diskQuotaMaxBatches; batch++ {
		n, err := s.pruneOldest(diskQuotaBatch)
		if err != nil {
			return usage, deleted, err
		}
		deleted += n
		if n < diskQuotaBatch {
			break
		}
	}
	usage, err = s.DiskUsagePct()
	return usage, deleted, err
}

// pruneOldest deletes the rows with the smallest ids (oldest first) and drops
// rollup hour buckets that become empty as a result.
func (s *Store) pruneOldest(limit int) (int64, error) {
	if limit <= 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), aggTimeout)
	defer cancel()
	coll := s.db.Collection(s.cfg.Logs)
	cur, err := coll.Find(ctx, bson.D{}, options.Find().
		SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(int64(limit)).SetProjection(bson.D{{Key: "_id", Value: 1}, {Key: "ts", Value: 1}}))
	if err != nil {
		return 0, err
	}
	var rows []struct {
		ID int64       `bson:"_id"`
		TS UnixSeconds `bson:"ts"`
	}
	if err := cur.All(ctx, &rows); err != nil {
		cur.Close(ctx)
		return 0, err
	}
	cur.Close(ctx)
	if len(rows) == 0 {
		return 0, nil
	}
	ids := make([]int64, len(rows))
	hours := map[int64]bool{}
	for i, r := range rows {
		ids[i] = r.ID
		hours[hourBucket(int64(r.TS))] = true
	}
	res, err := coll.DeleteMany(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}})
	if err != nil {
		return 0, err
	}
	for h := range hours {
		n, err := coll.CountDocuments(ctx, bson.D{{Key: "ts", Value: bson.D{
			{Key: "$gte", Value: unixSeconds(h)}, {Key: "$lt", Value: unixSeconds(h + 3600)},
		}}})
		if err != nil {
			return res.DeletedCount, err
		}
		if n == 0 {
			_, _ = s.db.Collection(s.cfg.AggHour).DeleteMany(ctx, bson.D{{Key: "hour", Value: h}})
			_, _ = s.db.Collection(s.cfg.AggDim).DeleteMany(ctx, bson.D{{Key: "hour", Value: h}})
		}
	}
	return res.DeletedCount, nil
}

func topCounts(m map[string]int64, n int) []CountValue {
	out := make([]CountValue, 0, len(m))
	for k, v := range m {
		out = append(out, CountValue{Value: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func topPairs(m map[string][2]int64, n int) []IPRankValue {
	out := make([]IPRankValue, 0, len(m))
	for k, v := range m {
		out = append(out, IPRankValue{IP: k, Records: v[0], Bytes: v[1]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bytes != out[j].Bytes {
			return out[i].Bytes > out[j].Bytes
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func appRankingFromCounts(m map[string]int64, n int) []CountValue {
	out := make([]CountValue, 0, len(m))
	for k, v := range m {
		name := k
		if id, err := strconv.Atoi(k); err == nil {
			if a := AppNameOf(id); a != "" {
				name = a
			}
		}
		out = append(out, CountValue{Value: name, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func decodeAggTop(cur *mongo.Cursor, ctx context.Context) (map[string]int64, error) {
	out := map[string]int64{}
	for cur.Next(ctx) {
		var row struct {
			ID    string `bson:"_id"`
			Count int64  `bson:"n"`
		}
		if err := cur.Decode(&row); err != nil {
			return nil, err
		}
		out[row.ID] = row.Count
	}
	return out, cur.Err()
}

// jsonRoundTrip is used by tests to compare official-stats payloads bytewise.
func jsonRoundTrip(v interface{}) ([]byte, error) { return json.Marshal(v) }

