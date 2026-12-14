package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func statsFilter(devices []string, from, to int64) bson.D {
	f := bson.D{}
	if len(devices) == 1 {
		f = append(f, bson.E{Key: "device", Value: devices[0]})
	} else if len(devices) > 1 {
		f = append(f, bson.E{Key: "device", Value: bson.D{{Key: "$in", Value: devices}}})
	}
	// Merge both bounds into a single "ts" key. Emitting two "ts" elements in
	// bson.D creates duplicate keys in the BSON document; MongoDB then keeps
	// only the last one, silently dropping the other bound.
	tsRange := bson.D{}
	if from > 0 {
		tsRange = append(tsRange, bson.E{Key: "$gte", Value: unixSeconds(from)})
	}
	if to > 0 {
		tsRange = append(tsRange, bson.E{Key: "$lte", Value: unixSeconds(to)})
	}
	if len(tsRange) > 0 {
		f = append(f, bson.E{Key: "ts", Value: tsRange})
	}
	return f
}

// Stats serves the dashboard: 24 hourly buckets plus near-1h totals.
func (s *Store) Stats(c Counters, uptime time.Duration, devices []string) (*Stats, error) {
	out := &Stats{
		Packets: c.Packets, Records: c.Records, ParseErrors: c.ParseErrors,
		Hourly: []HourCount{}, Devices: []Device{},
	}
	if uptime > 0 {
		out.PPS = float64(c.Packets) / uptime.Seconds()
	}
	if d, err := s.ListDevices(); err == nil {
		out.Devices = d
	}
	now := time.Now().Unix()
	// Stats runs several aggregates; give it a dedicated generous deadline
	// instead of the short per-query timeout used for point lookups.
	ctx, cancel := context.WithTimeout(context.Background(), aggTimeout)
	defer cancel()
	coll := s.db.Collection(s.cfg.Logs)
	lastHourFilter := statsFilter(devices, now-3600, 0)

	var total struct {
		N int64 `bson:"n"`
	}
	curCount, err := coll.Aggregate(ctx, mongo.Pipeline{
		bson.D{{Key: "$match", Value: lastHourFilter}},
		bson.D{{Key: "$count", Value: "n"}},
	})
	if err != nil {
		return nil, err
	}
	if curCount.Next(ctx) {
		if err := curCount.Decode(&total); err != nil {
			curCount.Close(ctx)
			return nil, err
		}
	}
	curCount.Close(ctx)
	out.Total = total.N
	out.LastHour = total.N

	cur, err := coll.Aggregate(ctx, mongo.Pipeline{
		bson.D{{Key: "$match", Value: statsFilter(devices, now-86400, 0)}},
		bson.D{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: bson.D{{Key: "$floor", Value: bson.D{{Key: "$divide", Value: bson.A{
				bson.D{{Key: "$toLong", Value: "$ts"}}, 3600000,
			}}}}}},
			{Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}},
		}}},
	})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	buckets := map[int64]int64{}
	for cur.Next(ctx) {
		var row struct {
			Hour float64 `bson:"_id"`
			N    int64   `bson:"n"`
		}
		if err := cur.Decode(&row); err != nil {
			return nil, err
		}
		buckets[int64(row.Hour)*3600] = row.N
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	base := hourBucket(now) - 23*3600
	for i := 0; i < 24; i++ {
		h := base + int64(i)*3600
		out.Hourly = append(out.Hourly, HourCount{
			Hour: time.Unix(h, 0).UTC().Format(time.RFC3339), Count: buckets[h],
		})
	}

	// Fill the remaining dashboard fields that the SQLite implementation
	// populated over the same near-1h window. Each is an index-bounded group;
	// failures are non-fatal so the core counters always render.
	out.ByKind, _ = groupCounts(ctx, coll, mongo.Pipeline{
		bson.D{{Key: "$match", Value: lastHourFilter}},
		bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$kind"}, {Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
	})
	out.ByDevice, _ = groupCounts(ctx, coll, mongo.Pipeline{
		bson.D{{Key: "$match", Value: lastHourFilter}},
		bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$device"}, {Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
	})
	for _, p := range []struct {
		col string
		dst *[]CountValue
	}{{"domain", &out.TopDomains}, {"src_ip", &out.TopSrcIP}} {
		f := append(bson.D{}, lastHourFilter...)
		f = append(f, bson.E{Key: p.col, Value: bson.D{{Key: "$ne", Value: ""}}})
		m, err := groupCounts(ctx, coll, mongo.Pipeline{
			bson.D{{Key: "$match", Value: f}},
			bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$" + p.col}, {Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
			bson.D{{Key: "$sort", Value: bson.D{{Key: "n", Value: -1}}}},
			bson.D{{Key: "$limit", Value: 10}},
		})
		if err == nil {
			*p.dst = topCounts(m, 10)
		}
	}
	if curRec, err := coll.Find(ctx, lastHourFilter, options.Find().
		SetSort(bson.D{{Key: "ts", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(10)); err == nil {
		var rows []Entry
		if err := curRec.All(ctx, &rows); err == nil {
			for i := range rows {
				normalizeEntry(&rows[i])
			}
			out.Recent = rows
		}
		curRec.Close(ctx)
	}
	if out.ByKind == nil {
		out.ByKind = map[string]int64{}
	}
	if out.ByDevice == nil {
		out.ByDevice = map[string]int64{}
	}
	if out.TopDomains == nil {
		out.TopDomains = []CountValue{}
	}
	if out.TopSrcIP == nil {
		out.TopSrcIP = []CountValue{}
	}
	if out.Recent == nil {
		out.Recent = []Entry{}
	}
	return out, nil
}

type panelResult struct {
	traffic   struct{ Total, BytesIn, BytesOut int64 }
	byKind    map[string]int64
	byDevice  map[string]int64
	ipRank    map[string][2]int64
	appRank   map[string]int64
	domains   map[string]int64
	srcIPs    map[string]int64
	recent    []Entry
	lastHour  int64
}

func groupCounts(ctx context.Context, coll *mongo.Collection, pipeline mongo.Pipeline) (map[string]int64, error) {
	cur, err := coll.Aggregate(ctx, pipeline)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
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

// OfficialStats serves the 绯荤粺姒傚喌 / 娴侀噺鍒嗘瀽 panels. Each panel runs with
// its own deadline; a slow panel is reported in `warnings` instead of failing
// the whole request (same contract as the SQLite implementation).
func (s *Store) OfficialStats(c Counters, devices []string, from, to int64, full, rank, cheap bool) (*OfficialStats, error) {
	out := &OfficialStats{}
	out.Security.ParseErrors = c.ParseErrors
	out.Traffic.ByKind = map[string]int64{}
	out.ByDevice = map[string]int64{}

	now := time.Now().Unix()
	if cheap {
		from = now - 3600
	}
	if !full && !rank && from == 0 && to == 0 {
		from = now - 3600
	}
	filter := statsFilter(devices, from, to)
	coll := s.db.Collection(s.cfg.Logs)

	var r panelResult
	r.byKind = map[string]int64{}
	r.byDevice = map[string]int64{}
	r.ipRank = map[string][2]int64{}
	r.appRank = map[string]int64{}
	r.domains = map[string]int64{}
	r.srcIPs = map[string]int64{}

	lanes := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var warnings []string
	var fail error
	run := func(name string, fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lanes <- struct{}{}
			defer func() { <-lanes }()
			ctx, cancel := context.WithTimeout(context.Background(), aggTimeout)
			defer cancel()
			if err := fn(ctx); err != nil {
				mu.Lock()
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
					warnings = append(warnings, name)
				} else if fail == nil {
					fail = fmt.Errorf("%s: %w", name, err)
				}
				mu.Unlock()
			}
		}()
	}

	run("traffic", func(ctx context.Context) error {
		var row struct {
			Total int64 `bson:"n"`
			In    int64 `bson:"bi"`
			Out   int64 `bson:"bo"`
		}
		cur, err := coll.Aggregate(ctx, mongo.Pipeline{
			bson.D{{Key: "$match", Value: filter}},
			bson.D{{Key: "$group", Value: bson.D{
				{Key: "_id", Value: nil},
				{Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}},
				{Key: "bi", Value: bson.D{{Key: "$sum", Value: "$bytes_in"}}},
				{Key: "bo", Value: bson.D{{Key: "$sum", Value: "$bytes_out"}}},
			}}},
		})
		if err != nil {
			return err
		}
		defer cur.Close(ctx)
		if cur.Next(ctx) {
			if err := cur.Decode(&row); err != nil {
				return err
			}
			r.traffic.Total, r.traffic.BytesIn, r.traffic.BytesOut = row.Total, row.In, row.Out
		}
		return cur.Err()
	})
	run("by_kind", func(ctx context.Context) error {
		m, err := groupCounts(ctx, coll, mongo.Pipeline{
			bson.D{{Key: "$match", Value: filter}},
			bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$kind"}, {Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
		})
		r.byKind = m
		return err
	})
	run("by_device", func(ctx context.Context) error {
		f := append(bson.D{}, filter...)
		f = append(f, bson.E{Key: "device", Value: bson.D{{Key: "$ne", Value: ""}}})
		m, err := groupCounts(ctx, coll, mongo.Pipeline{
			bson.D{{Key: "$match", Value: f}},
			bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$device"}, {Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
			bson.D{{Key: "$sort", Value: bson.D{{Key: "n", Value: -1}}}},
			bson.D{{Key: "$limit", Value: 100}},
		})
		r.byDevice = m
		return err
	})
	if rank || full {
		run("ip_ranking", func(ctx context.Context) error {
			ipKey := bson.M{"$ifNull": bson.A{
				bson.M{"$cond": bson.A{
					bson.M{"$ne": bson.A{"$src_ip", ""}}, "$src_ip", nil,
				}},
				"$dst_ip",
			}}
			cur, err := coll.Aggregate(ctx, mongo.Pipeline{
				bson.D{{Key: "$match", Value: filter}},
				bson.D{{Key: "$group", Value: bson.M{
					"_id": ipKey,
					"n":   bson.M{"$sum": 1},
					"b":   bson.M{"$sum": bson.M{"$add": bson.A{"$bytes_in", "$bytes_out"}}},
				}}},
				bson.D{{Key: "$sort", Value: bson.D{{Key: "b", Value: -1}}}},
				bson.D{{Key: "$limit", Value: 20}},
			})
			if err != nil {
				return err
			}
			defer cur.Close(ctx)
			for cur.Next(ctx) {
				var row struct {
					IP string `bson:"_id"`
					N  int64  `bson:"n"`
					B  int64  `bson:"b"`
				}
				if err := cur.Decode(&row); err != nil {
					return err
				}
				if row.IP == "" {
					continue
				}
				r.ipRank[row.IP] = [2]int64{row.N, row.B}
			}
			return cur.Err()
		})
		run("app_ranking", func(ctx context.Context) error {
			f := append(bson.D{}, filter...)
			f = append(f, bson.E{Key: "appid", Value: bson.D{{Key: "$gte", Value: 0}}})
			cur, err := coll.Aggregate(ctx, mongo.Pipeline{
				bson.D{{Key: "$match", Value: f}},
				bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: bson.D{{Key: "$toString", Value: "$appid"}}}, {Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
				bson.D{{Key: "$sort", Value: bson.D{{Key: "n", Value: -1}}}},
				bson.D{{Key: "$limit", Value: 20}},
			})
			if err != nil {
				return err
			}
			defer cur.Close(ctx)
			for cur.Next(ctx) {
				var row struct {
					ID string `bson:"_id"`
					N  int64  `bson:"n"`
				}
				if err := cur.Decode(&row); err != nil {
					return err
				}
				r.appRank[row.ID] = row.N
			}
			return cur.Err()
		})
	}
	for _, p := range []struct {
		name, col string
		dst       map[string]int64
	}{{"top_domains", "domain", r.domains}, {"top_src_ip", "src_ip", r.srcIPs}} {
		name, col, dst := p.name, p.col, p.dst
		run(name, func(ctx context.Context) error {
			f := append(bson.D{}, filter...)
			f = append(f, bson.E{Key: col, Value: bson.D{{Key: "$ne", Value: ""}}})
			m, err := groupCounts(ctx, coll, mongo.Pipeline{
				bson.D{{Key: "$match", Value: f}},
				bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$" + col}, {Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
				bson.D{{Key: "$sort", Value: bson.D{{Key: "n", Value: -1}}}},
				bson.D{{Key: "$limit", Value: 10}},
			})
			for k, v := range m {
				dst[k] = v
			}
			return err
		})
	}
	if full {
		run("recent", func(ctx context.Context) error {
			cur, err := coll.Find(ctx, filter, options.Find().
				SetSort(bson.D{{Key: "ts", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(10))
			if err != nil {
				return err
			}
			defer cur.Close(ctx)
			var rows []Entry
			if err := cur.All(ctx, &rows); err != nil {
				return err
			}
			for i := range rows {
				normalizeEntry(&rows[i])
			}
			r.recent = rows
			return nil
		})
	}
	wg.Wait()
	if fail != nil {
		return nil, fail
	}
	mu.Lock()
	out.Warnings = warnings
	mu.Unlock()

	out.Traffic.TotalRecords = r.traffic.Total
	out.Traffic.BytesIn = r.traffic.BytesIn
	out.Traffic.BytesOut = r.traffic.BytesOut
	out.Traffic.ByKind = r.byKind
	out.ByDevice = r.byDevice
	out.TopDomains = topCounts(r.domains, 10)
	out.TopSrcIP = topCounts(r.srcIPs, 10)
	out.IPRanking = topPairs(r.ipRank, 20)
	out.AppRanking = appRankingFromCounts(r.appRank, 20)
	out.Recent = r.recent
	// Traffic.LastHour mirrors the current window total for API compatibility;
	// a separately time-based count would jitter at the trailing-hour boundary
	// between rollup ticks. Keep both fields consistent.
	out.Traffic.LastHour = r.traffic.Total
	out.Security.LastHour = r.traffic.Total
	return out, nil
}

