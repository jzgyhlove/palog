package store

import (
	"context"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// ensureIndexes creates every index the store relies on. It is idempotent:
// existing indexes with the same specification are left untouched.
func ensureIndexes(ctx context.Context, db *mongo.Database, cfg MongoConfig) error {
	ttlSeconds := int32(cfg.RetentionDays * 86400)
	if cfg.RetentionDays <= 0 {
		ttlSeconds = 30 * 86400
	}
	logs := []mongo.IndexModel{
		{Keys: bson.D{{Key: "ts", Value: 1}}, Options: options.Index().
			SetName("ttl_ts").SetExpireAfterSeconds(ttlSeconds)},
		{Keys: bson.D{{Key: "ts", Value: -1}, {Key: "_id", Value: -1}}, Options: options.Index().SetName("idx_ts_id_desc")},
		{Keys: bson.D{{Key: "ts", Value: 1}, {Key: "_id", Value: 1}}, Options: options.Index().SetName("idx_ts_id_asc")},
		{Keys: bson.D{{Key: "device", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetName("idx_device_ts")},
		{Keys: bson.D{{Key: "kind", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetName("idx_kind_ts")},
		{Keys: bson.D{{Key: "src_ip", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetName("idx_src_ts")},
		{Keys: bson.D{{Key: "dst_ip", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetName("idx_dst_ts")},
		{Keys: bson.D{{Key: "domain", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetName("idx_domain_ts")},
		{Keys: bson.D{{Key: "appid", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetName("idx_appid_ts")},
		{Keys: bson.D{{Key: "device", Value: 1}, {Key: "kind", Value: 1}, {Key: "ts", Value: -1}}, Options: options.Index().SetName("idx_device_kind_ts")},
		{Keys: bson.D{
			{Key: "raw", Value: "text"}, {Key: "domain", Value: "text"},
			{Key: "host", Value: "text"}, {Key: "path", Value: "text"},
			{Key: "user", Value: "text"},
		}, Options: options.Index().SetName("idx_fulltext")},
	}
	if _, err := db.Collection(cfg.Logs).Indexes().CreateMany(ctx, logs); err != nil {
		return fmt.Errorf("logs indexes: %w", err)
	}

	common := []struct {
		coll  string
		model mongo.IndexModel
	}{
		{cfg.Users, mongo.IndexModel{Keys: bson.D{{Key: "username", Value: 1}}, Options: options.Index().SetUnique(true).SetName("uq_username")}},
		{cfg.Devices, mongo.IndexModel{Keys: bson.D{{Key: "name", Value: 1}}, Options: options.Index().SetUnique(true).SetName("uq_name")}},
		{cfg.Devices, mongo.IndexModel{Keys: bson.D{{Key: "port", Value: 1}}, Options: options.Index().SetUnique(true).SetName("uq_port")}},
		{cfg.Sessions, mongo.IndexModel{Keys: bson.D{{Key: "token", Value: 1}}, Options: options.Index().SetUnique(true).SetName("uq_token")}},
		{cfg.Sessions, mongo.IndexModel{Keys: bson.D{{Key: "expires", Value: 1}}, Options: options.Index().SetName("ttl_expires").SetExpireAfterSeconds(0)}},
		{cfg.AggHour, mongo.IndexModel{Keys: bson.D{{Key: "hour", Value: -1}, {Key: "device", Value: 1}, {Key: "kind", Value: 1}}, Options: options.Index().SetUnique(true).SetName("uq_hour_device_kind")}},
		{cfg.AggHour, mongo.IndexModel{Keys: bson.D{{Key: "hour", Value: 1}}, Options: options.Index().SetName("idx_hour")}},
		{cfg.AggDim, mongo.IndexModel{Keys: bson.D{{Key: "dim", Value: 1}, {Key: "device", Value: 1}, {Key: "value", Value: 1}, {Key: "hour", Value: 1}}, Options: options.Index().SetUnique(true).SetName("uq_dim")}},
		{cfg.AggDim, mongo.IndexModel{Keys: bson.D{{Key: "hour", Value: 1}}, Options: options.Index().SetName("idx_hour")}},
	}
	for _, c := range common {
		if _, err := db.Collection(c.coll).Indexes().CreateOne(ctx, c.model); err != nil {
			return fmt.Errorf("index %s/%v: %w", c.coll, c.model.Keys, err)
		}
	}
	return nil
}

// UpdateRetentionTTL changes the TTL index expiry in-place so the Web
// "retention days" setting is hot-reloadable without dropping the collection.
func (s *Store) UpdateRetentionTTL(days int) error {
	if days <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := bson.D{
		{Key: "collMod", Value: s.cfg.Logs},
		{Key: "index", Value: bson.D{
			{Key: "keyPattern", Value: bson.D{{Key: "ts", Value: 1}}},
			{Key: "expireAfterSeconds", Value: int32(days * 86400)},
		}},
	}
	return s.db.RunCommand(ctx, cmd).Err()
}

