package store

import (
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// nextIDs atomically reserves n monotonic ids from the counters collection.
// Reserving in batches keeps the global counter from becoming a write hotspot
// under high ingest rates (one $inc per 100-row batch instead of per row).
func (s *Store) nextIDs(n int) (int64, error) {
	if n <= 0 {
		return 0, fmt.Errorf("invalid batch size %d", n)
	}
	var out struct {
		Next int64 `bson:"next"`
	}
	err := s.db.Collection(s.cfg.Counters).FindOneAndUpdate(
		s.ctx(),
		bson.D{{Key: "_id", Value: "logs"}},
		bson.D{{Key: "$inc", Value: bson.D{{Key: "next", Value: int64(n)}}}},
		options.FindOneAndUpdate().
			SetUpsert(true).
			SetReturnDocument(options.After),
	).Decode(&out)
	if err != nil {
		return 0, fmt.Errorf("reserve ids: %w", err)
	}
	if out.Next < int64(n) {
		return 1, nil
	}
	return out.Next - int64(n) + 1, nil
}

// nextValue reserves one id for non-log collections (users, devices).
func (s *Store) nextValue(key string) (int64, error) {
	var out struct {
		Next int64 `bson:"next"`
	}
	err := s.db.Collection(s.cfg.Counters).FindOneAndUpdate(
		s.ctx(),
		bson.D{{Key: "_id", Value: key}},
		bson.D{{Key: "$inc", Value: bson.D{{Key: "next", Value: int64(1)}}}},
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After),
	).Decode(&out)
	if err != nil {
		return 0, err
	}
	return out.Next, nil
}

// AllocateIDs exports nextIDs so external verification tooling can drive the
// same batched counter reservation that InsertBatch uses.
func (s *Store) AllocateIDs(n int) (int64, error) { return s.nextIDs(n) }

