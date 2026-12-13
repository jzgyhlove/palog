package store

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type rollupRow struct {
	ID       int64  `bson:"_id"`
	TS       UnixSeconds `bson:"ts"`
	Device   string `bson:"device"`
	Kind     string `bson:"kind"`
	Domain   string `bson:"domain"`
	SrcIP    string `bson:"src_ip"`
	DstIP    string `bson:"dst_ip"`
	Appid    int    `bson:"appid"`
	BytesIn  int64  `bson:"bytes_in"`
	BytesOut int64  `bson:"bytes_out"`
}

type hourKey struct {
	hour   int64
	device string
	kind   string
}
type dimKey struct {
	dim    string
	device string
	value  string
	hour   int64
}

const (
	rollupChunk      = 2000
	rollupDimDomain  = "domain"
	rollupDimSrcIP   = "src_ip"
	rollupDimIP      = "ip"
	rollupDimAppid   = "appid"
)

func (s *Store) rollupLastID() (int64, error) {
	var st struct {
		LastID int64 `bson:"last_id"`
	}
	err := s.db.Collection(s.cfg.RollupState).FindOne(s.ctx(), bson.D{{Key: "_id", Value: "singleton"}}).Decode(&st)
	if err == mongo.ErrNoDocuments {
		return 0, nil
	}
	return st.LastID, err
}

func (s *Store) RollupLag() (int64, error) {
	last, err := s.rollupLastID()
	if err != nil {
		return 0, err
	}
	var res struct {
		Max int64 `bson:"m"`
	}
	cur, err := s.db.Collection(s.cfg.Logs).Aggregate(s.ctx(), mongo.Pipeline{
		bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: nil}, {Key: "m", Value: bson.D{{Key: "$max", Value: "$_id"}}}}}},
	})
	if err != nil {
		return 0, err
	}
	defer cur.Close(s.ctx())
	if cur.Next(s.ctx()) {
		if err := cur.Decode(&res); err != nil {
			return 0, err
		}
	}
	if err := cur.Err(); err != nil {
		return 0, err
	}
	if res.Max <= last {
		return 0, nil
	}
	return res.Max - last, nil
}

// RollupTick folds up to budget new rows into the derived hour/dim aggregates.
// Batches are additive and idempotent: a crash mid-batch simply replays it.
func (s *Store) RollupTick(budget int) (int, error) {
	if budget <= 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), aggTimeout)
	defer cancel()
	last, err := s.rollupLastID()
	if err != nil {
		return 0, err
	}
	limit := rollupChunk
	if budget < limit {
		limit = budget
	}
	cur, err := s.db.Collection(s.cfg.Logs).Find(ctx,
		bson.D{{Key: "_id", Value: bson.D{{Key: "$gt", Value: last}}}},
		options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(int64(limit)))
	if err != nil {
		return 0, err
	}
	var rows []rollupRow
	if err := cur.All(ctx, &rows); err != nil {
		cur.Close(ctx)
		return 0, err
	}
	cur.Close(ctx)
	if len(rows) == 0 {
		return 0, nil
	}

	hours := map[hourKey][3]int64{}
	dims := map[dimKey][2]int64{}
	for _, r := range rows {
		h := hourBucket(int64(r.TS))
		hk := hourKey{hour: h, device: r.Device, kind: r.Kind}
		v := hours[hk]
		v[0]++
		v[1] += r.BytesIn
		v[2] += r.BytesOut
		hours[hk] = v

		addDim := func(dim, value string, bytes int64) {
			if value == "" {
				return
			}
			dk := dimKey{dim: dim, device: r.Device, value: value, hour: h}
			dv := dims[dk]
			dv[0]++
			dv[1] += bytes
			dims[dk] = dv
		}
		addDim(rollupDimDomain, r.Domain, 0)
		addDim(rollupDimSrcIP, r.SrcIP, 0)
		if r.SrcIP != "" {
			addDim(rollupDimIP, r.SrcIP, r.BytesIn+r.BytesOut)
		} else {
			addDim(rollupDimIP, r.DstIP, r.BytesIn+r.BytesOut)
		}
		if r.Appid >= 0 {
			addDim(rollupDimAppid, strconv.Itoa(r.Appid), 0)
		}
	}

	for k, v := range hours {
		_, err := s.db.Collection(s.cfg.AggHour).UpdateOne(ctx,
			bson.D{
				{Key: "hour", Value: k.hour}, {Key: "device", Value: k.device}, {Key: "kind", Value: k.kind},
			},
			bson.D{{Key: "$inc", Value: bson.D{
				{Key: "n", Value: v[0]}, {Key: "bytes_in", Value: v[1]}, {Key: "bytes_out", Value: v[2]},
			}}},
			options.UpdateOne().SetUpsert(true))
		if err != nil {
			return 0, fmt.Errorf("agg_hour: %w", err)
		}
	}
	for k, v := range dims {
		_, err := s.db.Collection(s.cfg.AggDim).UpdateOne(ctx,
			bson.D{
				{Key: "dim", Value: k.dim}, {Key: "device", Value: k.device},
				{Key: "value", Value: k.value}, {Key: "hour", Value: k.hour},
			},
			bson.D{{Key: "$inc", Value: bson.D{{Key: "n", Value: v[0]}, {Key: "bytes", Value: v[1]}}}},
			options.UpdateOne().SetUpsert(true))
		if err != nil {
			return 0, fmt.Errorf("agg_dim: %w", err)
		}
	}
	newLast := rows[len(rows)-1].ID
	_, err = s.db.Collection(s.cfg.RollupState).UpdateOne(ctx,
		bson.D{{Key: "_id", Value: "singleton"}},
		bson.D{{Key: "$set", Value: bson.D{
			{Key: "last_id", Value: newLast}, {Key: "updated_at", Value: time.Now().Unix()},
		}}},
		options.UpdateOne().SetUpsert(true))
	if err != nil {
		return 0, fmt.Errorf("rollup state: %w", err)
	}
	return len(rows), nil
}


