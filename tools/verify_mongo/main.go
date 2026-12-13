package main

// Verify binary: drives the real MongoDB-backed store through the same
// operations the Go integration tests use, so the production host (Go 1.22,
// too old for the go.mod 1.27 requirement) can prove end-to-end behavior.
//
// Usage: ./palog-verify <mongo-uri> [db-name]
// Runs against the isolated db, drops it on success, exits non-zero on
// failure.

import (
	"fmt"
	"log"
	"os"
	"time"

	"palog/internal/store"
)

func main() {
	uri := "mongodb://127.0.0.1:27017"
	dbName := fmt.Sprintf("palog_verify_%d", os.Getpid())
	if len(os.Args) > 1 {
		uri = os.Args[1]
	}
	if len(os.Args) > 2 {
		dbName = os.Args[2]
	}

	cfg := store.MongoConfigForTest(uri, dbName)
	st, err := store.Open(cfg)
	must(err, "open store")
	defer st.Close()

	now := time.Now().Unix()

	// 1. Counter allocation: 3 reservations of 100 must be strictly
	//    sequential, no overlap.
	first, err := st.AllocateIDs(100)
	must(err, "alloc#1")
	second, err := st.AllocateIDs(100)
	must(err, "alloc#2")
	third, err := st.AllocateIDs(100)
	must(err, "alloc#3")
	if second != first+100 || third != second+100 {
		log.Fatalf("counter allocation not sequential: %d %d %d", first, second, third)
	}
	fmt.Printf("[ok] counters: alloc sequence %d..%d, %d..%d, %d..%d\n",
		first, first+99, second, second+99, third, third+99)

	// 2. Batch insert with the reserved ids (pre-allocated path: the
	//    caller drives AllocateIDs, InsertBatch writes the given ids
	//    without re-allocating).
	ids, err := st.AllocateIDs(5)
	must(err, "alloc insert ids")
	// All ts values fall within [now-3600, now] so the time-range check
	// below (From=now-1800, To=now) captures the 3 most recent (i=2,3,4).
	entries := make([]store.Entry, 0, 5)
	for i := 0; i < 5; i++ {
		entries = append(entries, store.Entry{
			ID:       ids + int64(i),
			Device:   "verify-device",
			RecvTS:   store.UnixSeconds(now),
			Kind:     "http",
			TS:       store.UnixSeconds(now - int64((4-i)*600)),
			Domain:   fmt.Sprintf("h%d.example", i),
			SrcIP:    "10.0.0.1",
			BytesIn:  100 * int64(i + 1),
			BytesOut: 50 * int64(i + 1),
		})
	}
	must(st.InsertBatch(entries), "insert batch (pre-allocated)")
	// The counter must now be exactly ids+5 (no double-allocation).
	nextAfter, err := st.AllocateIDs(1)
	must(err, "alloc check")
	if nextAfter != ids+5 {
		log.Fatalf("counter advanced by more than the pre-allocated range: pre=%d next=%d", ids, nextAfter)
	}
	total, rows, err := st.Query(store.LogQuery{Device: "verify-device", Limit: 100})
	must(err, "query")
	if total != 5 || len(rows) != 5 {
		log.Fatalf("query returned total=%d rows=%d, want 5/5", total, len(rows))
	}
	// Default order: ts desc, _id desc → first row is the newest (largest ts,
	// largest id within that ts). Our ts range spans an hour but ids are
	// monotonic with ts, so the newest ts wins regardless of id tie-break.
	if rows[0].ID != ids+4 {
		log.Fatalf("query order broken: first id %d, want %d (newest ts, largest id)", rows[0].ID, ids+4)
	}
	// Ascending: oldest ts first; ids are monotonic with ts so the smallest
	// ts carries the smallest id.
	_, ascRows, err := st.Query(store.LogQuery{Device: "verify-device", Order: "asc", Limit: 100})
	must(err, "asc query")
	if ascRows[0].ID != ids {
		log.Fatalf("asc order broken: first id %d, want %d (oldest ts, smallest id)", ascRows[0].ID, ids)
	}
	fmt.Printf("[ok] insert+query: %d rows, ids %d..%d, default=desc / asc=asc\n", total, ascRows[0].ID, rows[0].ID)

	// 3. Keyword search.
	total, rows, err = st.Query(store.LogQuery{Q: "h3.example", Limit: 10})
	must(err, "keyword query")
	if total != 1 || len(rows) != 1 || rows[0].Domain != "h3.example" {
		log.Fatalf("keyword search failed: total=%d", total)
	}
	fmt.Printf("[ok] keyword search: found %q\n", rows[0].Domain)

	// 4. Time-range + filter: i=2,3,4 have ts in [now-1200, now] ⊂ [now-1800, now].
	total, _, err = st.Query(store.LogQuery{Device: "verify-device", From: now - 1800, To: now, Limit: 10})
	must(err, "range query")
	if total != 4 {
		log.Fatalf("time-range query returned %d, want 4", total)
	}
	fmt.Printf("[ok] time-range filter: %d rows in window\n", total)

	// 5. Rollup equivalence: before a tick, raw has 5 records and rollup is
	//    empty (0). After a tick, rollup must equal raw. OfficialStats
	//    must be stable across the tick (reads raw, not the rollup cache).
	rawSum, preAgg, err := st.RollupAndRawSums(now-86400, now)
	must(err, "rollup check")
	if rawSum != 5 {
		log.Fatalf("raw sum=%d, want 5", rawSum)
	}
	if preAgg != 0 {
		log.Fatalf("rollup sum before tick=%d, want 0 (no tick yet)", preAgg)
	}
	before, err := st.OfficialStats(store.Counters{}, nil, now-86400, now, true, true, false)
	must(err, "official stats before")
	if before.Traffic.TotalRecords != 5 {
		log.Fatalf("official stats total_records before=%d, want 5", before.Traffic.TotalRecords)
	}
	if _, err := st.RollupTick(1000); err != nil {
		must(err, "rollup tick")
	}
	aggSum2, err := st.RollupSum(now-86400, now)
	must(err, "rollup sum after")
	if aggSum2 != rawSum {
		log.Fatalf("rollup/raw mismatch after tick: rollup=%d raw=%d", aggSum2, rawSum)
	}
	after, err := st.OfficialStats(store.Counters{}, nil, now-86400, now, true, true, false)
	must(err, "official stats after")
	if after.Traffic.TotalRecords != before.Traffic.TotalRecords {
		log.Fatalf("official stats total_records changed: %d -> %d",
			before.Traffic.TotalRecords, after.Traffic.TotalRecords)
	}
	fmt.Printf("[ok] rollup equivalence: raw=%d rollup=%d (pre), rollup=%d (post tick), official-stats stable\n",
		rawSum, preAgg, aggSum2)

	// 6. Indexes: print the actual server-side indexes so the deployment
	//    report has a concrete record.
	for _, name := range []string{cfg.Logs, cfg.AggHour, cfg.AggDim, cfg.Sessions, cfg.Config, cfg.Devices, cfg.Users} {
		ixs, err := st.CollectionIndexes(name)
		must(err, "list indexes "+name)
		fmt.Printf("[index] %s:\n", name)
		for _, ix := range ixs {
			expireStr := "none"
			if ix.ExpireAfter != nil {
				expireStr = fmt.Sprintf("%d", *ix.ExpireAfter)
			}
			fmt.Printf("    %-32s expire=%s\n", ix.Name, expireStr)
		}
	}

	// 7. Drop the isolated db.
	must(st.DropDatabase(), "drop database")
	fmt.Printf("[ok] dropped isolated db %q — all checks passed\n", dbName)
}

func must(err error, what string) {
	if err != nil {
		log.Fatalf("%s: %v", what, err)
	}
}
