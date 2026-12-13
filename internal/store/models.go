package store

import (
	"encoding/json"
	"strconv"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// UnixSeconds is a Unix timestamp in seconds. It is stored in MongoDB as a
// native BSON datetime (ISODate) so TTL indexes and range queries work, while
// its JSON representation stays a plain integer for API compatibility with
// the existing front-end (which parses `ts` as a number).
type UnixSeconds int64

func (s UnixSeconds) MarshalJSON() ([]byte, error) {
	return []byte(strconv.FormatInt(int64(s), 10)), nil
}

func (s *UnixSeconds) UnmarshalJSON(b []byte) error {
	var v int64
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*s = UnixSeconds(v)
	return nil
}

func (s UnixSeconds) MarshalBSONValue() (byte, []byte, error) {
	t, data, err := bson.MarshalValue(time.Unix(int64(s), 0).UTC())
	return byte(t), data, err
}

func (s *UnixSeconds) UnmarshalBSONValue(t byte, data []byte) error {
	var tm time.Time
	if err := bson.UnmarshalValue(bson.Type(t), data, &tm); err != nil {
		return err
	}
	*s = UnixSeconds(tm.Unix())
	return nil
}

// unixSeconds converts a plain int64 (used throughout parse/receiver/tests)
// into the BSON datetime-backed type.
func unixSeconds(v int64) UnixSeconds { return UnixSeconds(v) }

// hourBucket floors a Unix-second timestamp to its UTC hour.
func hourBucket(ts int64) int64 { return (ts / 3600) * 3600 }

// IndexInfo is one entry from Indexes().List(); ExpireAfter is non-nil for
// TTL indexes and carries the retention in seconds.
type IndexInfo struct {
	Name        string         `bson:"name" json:"name"`
	KeyPattern  map[string]int `bson:"key" json:"key"`
	ExpireAfter *int32        `bson:"expireAfterSeconds" json:"expireAfterSeconds,omitempty"`
}
