package store

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

func TestUnixSecondsBSONAndJSON(t *testing.T) {
	const want = int64(1700000000)
	s := UnixSeconds(want)

	// BSON round-trip must preserve the value through the BSON datetime codec.
	raw, err := bson.Marshal(bson.M{"ts": s})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		TS UnixSeconds `bson:"ts"`
	}
	if err := bson.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if int64(doc.TS) != want {
		t.Fatalf("bson round trip = %d, want %d", doc.TS, want)
	}
	// The stored BSON type must be a datetime (ISODate), not an integer.
	if bt := bson.Raw(raw).Lookup("ts").Type; byte(bt) != 9 { // 9 = BSON datetime
		t.Fatalf("bson type = %d, want 9 (datetime)", bt)
	}

	// JSON stays a plain integer for API compatibility.
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "1700000000" {
		t.Fatalf("json = %s, want 1700000000", b)
	}
}

func openTest(t *testing.T) *Store {
	t.Helper()
	uri := os.Getenv("PALOG_MONGO_TEST_URI")
	if uri == "" {
		t.Skip("PALOG_MONGO_TEST_URI not set; start MongoDB via docker-compose to run store tests")
	}
	db := "palog_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	cfg := MongoConfigForTest(uri, db)
	s, err := Open(cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.db.Drop(ctx)
		_ = s.Close()
	})
	return s
}

func sampleEntries() []Entry {
	now := time.Now().Unix()
	return []Entry{
		{RecvTS: UnixSeconds(now), Kind: "dnsquery", TS: UnixSeconds(now), SrcIP: "10.10.10.222",
			DstIP: "223.5.5.5", DstPort: 53, Proto: 17, Appid: -1, Domain: "edr.syslog.top", Raw: "dnsquery3 ..."},
		{RecvTS: UnixSeconds(now), Kind: "http", TS: UnixSeconds(now), SrcIP: "10.10.10.222",
			DstIP: "95.211.79.57", DstPort: 80, Proto: 6, Appid: 714, Host: "ehtracker.org",
			Path: "/announce", Method: "GET", User: "_NULL_USER_"},
		{RecvTS: UnixSeconds(now), Kind: "session", TS: UnixSeconds(now - 100), TSEnd: UnixSeconds(now - 50),
			SrcIP: "172.16.16.83", SrcPort: 64536, DstIP: "223.5.5.5", Proto: 17, Appid: 23,
			Domain: "edr.syslog.top", BytesIn: 1794, BytesOut: 643, Counters: []uint32{2, 9}, Flags: "0100"},
	}
}

func TestInsertAndQuery(t *testing.T) {
	s := openTest(t)
	if err := s.InsertBatch(sampleEntries()); err != nil {
		t.Fatal(err)
	}
	total, items, err := s.Query(LogQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(items) != 3 {
		t.Fatalf("total=%d items=%d, want 3/3", total, len(items))
	}
	// Default order is ts desc, then _id desc. session has the oldest ts so
	// it comes last; the two "now" rows come first ordered by _id desc.
	if len(items) == 0 || items[0].ID == 0 {
		t.Fatalf("bad default query: %+v", items)
	}
	if items[len(items)-1].Kind != "session" {
		t.Fatalf("unexpected order: %+v", items)
	}
	seen := map[int64]bool{}
	for _, it := range items {
		if it.ID == 0 || seen[it.ID] {
			t.Fatalf("bad/duplicate id %d in %+v", it.ID, items)
		}
		seen[it.ID] = true
	}
	// filters
	for _, tc := range []struct {
		q    LogQuery
		want int64
	}{
		{LogQuery{Kind: "http"}, 1},
		{LogQuery{SrcIP: "10.10.10.222"}, 2},
		{LogQuery{Domain: "edr.syslog.top"}, 2},
		{LogQuery{Q: "ehtracker"}, 1},
		{LogQuery{Order: "asc"}, 3}, // count is the full match count, independent of limit/order
	} {
		n, _, err := s.Query(tc.q)
		if err != nil || n != tc.want {
			t.Errorf("query %+v got %d/%v, want %d", tc.q, n, err, tc.want)
		}
	}
	e, err := s.Get(items[0].ID)
	if err != nil || e == nil {
		t.Fatalf("get: %v %v", e, err)
	}
	if e, err := s.Get(999999); err != nil || e != nil {
		t.Fatalf("get missing: %v %v", e, err)
	}
}

func TestConfigAndRetention(t *testing.T) {
	s := openTest(t)
	cfg, err := s.GetConfig("mongo")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPAddr != ":8080" || cfg.RetentionDays != 30 || cfg.DBPath != "mongo" {
		t.Fatalf("defaults: %+v", cfg)
	}
	if err := s.SetConfig(Config{HTTPAddr: ":9090", RetentionDays: 7}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = s.GetConfig("mongo")
	if cfg.HTTPAddr != ":9090" || cfg.RetentionDays != 7 {
		t.Fatalf("after set: %+v", cfg)
	}

	old := time.Now().Unix() - 40*86400
	if err := s.InsertBatch([]Entry{{RecvTS: UnixSeconds(old), TS: UnixSeconds(old), Kind: "http"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertBatch(sampleEntries()); err != nil {
		t.Fatal(err)
	}
	deleted, err := s.ApplyRetention(30)
	if err != nil || deleted != 1 {
		t.Fatalf("retention deleted=%d err=%v", deleted, err)
	}
	total, _, _ := s.Query(LogQuery{})
	if total != 3 {
		t.Fatalf("after retention total=%d", total)
	}
}

func TestDiskThresholdConfig(t *testing.T) {
	s := openTest(t)
	cfg, _ := s.GetConfig("mongo")
	if cfg.DiskThresholdPct != 0 {
		t.Fatalf("default = %d", cfg.DiskThresholdPct)
	}
	if err := s.SetConfig(Config{HTTPAddr: ":8080", RetentionDays: 30, DiskThresholdPct: 85}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = s.GetConfig("mongo")
	if cfg.DiskThresholdPct != 85 {
		t.Fatalf("got %d want 85", cfg.DiskThresholdPct)
	}
	if err := s.SetConfig(Config{HTTPAddr: ":8080", RetentionDays: 30, DiskThresholdPct: 0}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = s.GetConfig("mongo")
	if cfg.DiskThresholdPct != 0 {
		t.Fatalf("disabled got %d", cfg.DiskThresholdPct)
	}
}

func TestDiskUsagePct(t *testing.T) {
	s := openTest(t)
	u, err := s.DiskUsagePct()
	if err != nil || u < 0 || u > 100 {
		t.Fatalf("usage=%f err=%v", u, err)
	}
}

func TestPruneOldest(t *testing.T) {
	s := openTest(t)
	now := time.Now().Unix()
	if err := s.InsertBatch([]Entry{
		{TS: UnixSeconds(now - 7200), Kind: "http"},
		{TS: UnixSeconds(now - 7199), Kind: "http"},
		{TS: UnixSeconds(now), Kind: "http", Domain: "new.example"},
	}); err != nil {
		t.Fatal(err)
	}
	n, err := s.pruneOldest(2)
	if err != nil || n != 2 {
		t.Fatalf("pruned=%d err=%v", n, err)
	}
	_, items, _ := s.Query(LogQuery{Limit: 10})
	if len(items) != 1 || items[0].Domain != "new.example" {
		t.Fatalf("remaining %+v", items)
	}
}

func TestApplyDiskQuotaDisabledDoesNotDelete(t *testing.T) {
	s := openTest(t)
	if err := s.InsertBatch(sampleEntries()); err != nil {
		t.Fatal(err)
	}
	_, deleted, err := s.ApplyDiskQuota(0)
	if err != nil || deleted != 0 {
		t.Fatalf("deleted=%d err=%v", deleted, err)
	}
	total, _, _ := s.Query(LogQuery{})
	if total != 3 {
		t.Fatalf("total=%d", total)
	}
}

func TestApplyDiskQuotaOverThresholdPrunesOldest(t *testing.T) {
	s := openTest(t)
	now := time.Now().Unix()
	if err := s.InsertBatch([]Entry{
		{TS: UnixSeconds(now - 10), Kind: "http"},
		{TS: UnixSeconds(now), Kind: "http"},
	}); err != nil {
		t.Fatal(err)
	}
	_, deleted, err := s.ApplyDiskQuota(1)
	if err != nil || deleted != 2 {
		t.Fatalf("deleted=%d err=%v", deleted, err)
	}
	total, _, _ := s.Query(LogQuery{})
	if total != 0 {
		t.Fatalf("total=%d", total)
	}
}

func TestStats(t *testing.T) {
	s := openTest(t)
	if err := s.InsertBatch(sampleEntries()); err != nil {
		t.Fatal(err)
	}
	st, err := s.Stats(Counters{Packets: 10, Records: 3, ParseErrors: 1}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != 3 || st.Packets != 10 || len(st.Hourly) != 24 {
		t.Fatalf("stats %+v", st)
	}
}

func TestDevices(t *testing.T) {
	s := openTest(t)
	d, err := s.UpsertDevice(Device{Name: "fw-1", Port: 40200, Enabled: true})
	if err != nil || d.ID == 0 {
		t.Fatalf("create: %+v %v", d, err)
	}
	if _, err := s.UpsertDevice(Device{Name: "fw-1", Port: 40201, Enabled: true}); err == nil {
		t.Fatal("duplicate name should fail")
	}
	list, err := s.ListDevices()
	if err != nil || len(list) != 1 {
		t.Fatalf("list=%v %v", list, err)
	}
	en, err := s.ListEnabledDevices()
	if err != nil || len(en) != 1 {
		t.Fatalf("enabled=%v %v", en, err)
	}
	if _, err := s.UpsertDevice(Device{ID: d.ID, Name: "fw-2", Port: 40202, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	name, err := s.DeleteDevice(d.ID)
	if err != nil || name != "fw-2" {
		t.Fatalf("delete: %s %v", name, err)
	}
}

func TestUsers(t *testing.T) {
	s := openTest(t)
	u, err := s.CreateUser(User{Username: "admin", Role: RoleAdmin, Devices: "*"}, "adminpw")
	if err != nil || u.ID == 0 {
		t.Fatalf("create: %+v %v", u, err)
	}
	got, err := s.GetUserByUsername("admin")
	if err != nil || got == nil || !CheckPassword(got.PassHash, "adminpw") {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	// Cannot delete the only admin while it is still an admin.
	if err := s.DeleteUser(u.ID); err == nil {
		t.Fatal("last admin deletion should fail")
	}
	if err := s.UpdateUser(u.ID, RoleUser, "fw-1", "newpass"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetUserByUsername("admin")
	if got.Role != RoleUser || !CheckPassword(got.PassHash, "newpass") {
		t.Fatalf("update: %+v", got)
	}
	// After demotion it is a regular user, so deletion succeeds.
	if err := s.DeleteUser(u.ID); err != nil {
		t.Fatal(err)
	}
}

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("hunter2")
	if err != nil || !CheckPassword(h, "hunter2") || CheckPassword(h, "wrong") {
		t.Fatalf("hash=%s err=%v", h, err)
	}
	if CheckPassword("garbage", "x") {
		t.Fatal("malformed hash accepted")
	}
}

func TestSessions(t *testing.T) {
	s := openTest(t)
	u, _ := s.CreateUser(User{Username: "admin", Role: RoleAdmin}, "pw")
	tok, err := s.CreateSession(u.ID, time.Hour)
	if err != nil || len(tok) < 32 {
		t.Fatalf("token=%s err=%v", tok, err)
	}
	got, err := s.GetUserByToken(tok)
	if err != nil || got == nil || got.ID != u.ID {
		t.Fatalf("by token: %+v %v", got, err)
	}
	if err := s.DeleteSession(tok); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUserByToken(tok); got != nil {
		t.Fatal("deleted token still resolves")
	}
}

func TestConfigTLSAndCaptcha(t *testing.T) {
	s := openTest(t)
	cfg, _ := s.GetConfig("mongo")
	if cfg.TLS || cfg.Captcha {
		t.Fatalf("defaults %+v", cfg)
	}
	if err := s.SetConfig(Config{HTTPAddr: ":8080", RetentionDays: 30, TLS: true, TLSCert: "CERT", TLSKey: "KEY", Captcha: true}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = s.GetConfig("mongo")
	if !cfg.TLS || !cfg.Captcha || cfg.TLSCert != "CERT" || cfg.TLSKey != "KEY" {
		t.Fatalf("round trip %+v", cfg)
	}
	if err := s.SetConfig(Config{HTTPAddr: ":8080", RetentionDays: 30}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = s.GetConfig("mongo")
	if cfg.TLS || cfg.TLSCert != "" {
		t.Fatalf("clear %+v", cfg)
	}
}

func TestRollupTick(t *testing.T) {
	s := openTest(t)
	now := time.Now().Unix()
	if err := s.InsertBatch([]Entry{
		{TS: UnixSeconds(now), Kind: "http", Device: "d1", Domain: "a.test", BytesIn: 10, BytesOut: 5},
		{TS: UnixSeconds(now), Kind: "dnsquery", Device: "d1", SrcIP: "1.2.3.4", Appid: 23},
	}); err != nil {
		t.Fatal(err)
	}
	if lag, err := s.RollupLag(); err != nil || lag != 2 {
		t.Fatalf("lag=%d err=%v", lag, err)
	}
	n, err := s.RollupTick(100)
	if err != nil || n != 2 {
		t.Fatalf("tick=%d err=%v", n, err)
	}
	if lag, err := s.RollupLag(); err != nil || lag != 0 {
		t.Fatalf("lag after=%d err=%v", lag, err)
	}
	count, err := s.db.Collection(s.cfg.AggHour).CountDocuments(context.Background(), bson.D{})
	if err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("agg_hour empty after rollup")
	}
}

func TestOfficialStatsRollupMatchesRaw(t *testing.T) {
	s := openTest(t)
	now := time.Now().Unix()
	entries := []Entry{
		{TS: UnixSeconds(now - 7200), RecvTS: UnixSeconds(now - 7200), Kind: "http", Device: "d1",
			Domain: "a.test", SrcIP: "1.1.1.1", Appid: 23, BytesIn: 100, BytesOut: 50},
		{TS: UnixSeconds(now - 3600), RecvTS: UnixSeconds(now - 3600), Kind: "dnsquery", Device: "d1",
			Domain: "b.test", SrcIP: "2.2.2.2", Appid: -1, BytesIn: 200, BytesOut: 80},
		{TS: UnixSeconds(now), RecvTS: UnixSeconds(now), Kind: "http", Device: "d2",
			Domain: "a.test", DstIP: "3.3.3.3", Appid: 714, BytesIn: 300, BytesOut: 120},
	}
	if err := s.InsertBatch(entries); err != nil {
		t.Fatal(err)
	}
	from, to := now-86400, now

	before, err := s.OfficialStats(Counters{}, nil, from, to, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RollupTick(100); err != nil {
		t.Fatal(err)
	}

	// The derived rollups must agree with the raw logs (core equivalence契约).
	var rawN, rawBytes int64
	cur, err := s.db.Collection(s.cfg.Logs).Aggregate(s.ctx(), mongo.Pipeline{
		bson.D{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: nil},
			{Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}},
			{Key: "b", Value: bson.D{{Key: "$sum", Value: bson.D{{Key: "$add", Value: bson.A{"$bytes_in", "$bytes_out"}}}}}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cur.Next(s.ctx()) {
		var row struct {
			N int64 `bson:"n"`
			B int64 `bson:"b"`
		}
		if err := cur.Decode(&row); err != nil {
			t.Fatal(err)
		}
		rawN, rawBytes = row.N, row.B
	}
	cur.Close(s.ctx())
	var aggN, aggBytes int64
	cur2, err := s.db.Collection(s.cfg.AggHour).Aggregate(s.ctx(), mongo.Pipeline{
		bson.D{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: nil},
			{Key: "n", Value: bson.D{{Key: "$sum", Value: "$n"}}},
			{Key: "b", Value: bson.D{{Key: "$sum", Value: bson.D{{Key: "$add", Value: bson.A{"$bytes_in", "$bytes_out"}}}}}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cur2.Next(s.ctx()) {
		var row struct {
			N int64 `bson:"n"`
			B int64 `bson:"b"`
		}
		if err := cur2.Decode(&row); err != nil {
			t.Fatal(err)
		}
		aggN, aggBytes = row.N, row.B
	}
	cur2.Close(s.ctx())
	if aggN != rawN || aggBytes != rawBytes {
		t.Fatalf("rollup mismatch: agg=%d/%d raw=%d/%d", aggN, aggBytes, rawN, rawBytes)
	}

	after, err := s.OfficialStats(Counters{}, nil, from, to, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(before)
	b, _ := json.Marshal(after)
	if string(a) != string(b) {
		t.Fatalf("official-stats changed after rollup:\nbefore=%s\nafter=%s", a, b)
	}
}

func TestOfficialStats(t *testing.T) {
	s := openTest(t)
	if err := s.InsertBatch(sampleEntries()); err != nil {
		t.Fatal(err)
	}
	out, err := s.OfficialStats(Counters{}, nil, 0, 0, false, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if out.Traffic.TotalRecords != 3 || len(out.Traffic.ByKind) == 0 {
		t.Fatalf("stats %+v", out)
	}
	full, err := s.OfficialStats(Counters{}, nil, 0, 0, true, true, false)
	if err != nil || len(full.Recent) == 0 || len(full.IPRanking) == 0 {
		t.Fatalf("full %+v err=%v", full, err)
	}
}
