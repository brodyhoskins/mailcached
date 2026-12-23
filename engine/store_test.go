package engine

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "state.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	return db
}

func userVersion(t *testing.T, db *sql.DB) int {
	t.Helper()
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestSchemaVersion checks that a new database gets schemaVersion, and
// that a database of a newer version is refused and left as it is.
func TestSchemaVersion(t *testing.T) {
	db := openTestDB(t)
	if err := initSchema(db); err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, db); v != schemaVersion {
		t.Fatalf("new database has version %d, want %d", v, schemaVersion)
	}
	if err := initSchema(db); err != nil {
		t.Fatalf("second open: %v", err)
	}
	// A database from before a new table gets it on open.
	if _, err := db.Exec(`DROP TABLE reads`); err != nil {
		t.Fatal(err)
	}
	if err := initSchema(db); err != nil {
		t.Fatalf("open without reads: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO reads (key, read_at) VALUES ('k', 1)`); err != nil {
		t.Fatalf("reads not created: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO meta (name, value) VALUES ('x', 'y'); PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	if err := initSchema(db); err == nil {
		t.Fatal("database of a newer version was not refused")
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM meta`).Scan(&n); err != nil || n != 1 || userVersion(t, db) != 99 {
		t.Fatalf("refused database changed: rows=%d version=%d err=%v", n, userVersion(t, db), err)
	}
}

// TestMigrateV1 checks that a version 1 database, from before
// messages.thread, is migrated with its rows kept.
func TestMigrateV1(t *testing.T) {
	v1 := strings.Replace(storeSchema, ",\n\tthread  TEXT NOT NULL\n", "\n", 1)
	if v1 == storeSchema {
		t.Fatal("could not make the version 1 schema")
	}
	db := openTestDB(t)
	if _, err := db.Exec(v1 + `PRAGMA user_version = 1;`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, box, uid, p_box, p_uid, origin, flags, date, key, direct, held)
		VALUES (x'01', 'INBOX', 1, 'INBOX', 1, NULL, '', 0, 'k', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	if err := initSchema(db); err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, db); v != schemaVersion {
		t.Fatalf("migrated database has version %d, want %d", v, schemaVersion)
	}
	var key, thread string
	if err := db.QueryRow(`SELECT key, thread FROM messages`).Scan(&key, &thread); err != nil || key != "k" || thread != "" {
		t.Fatalf("migrated row: key %q thread %q err %v", key, thread, err)
	}
	// A version 1 database that has the column already migrates too.
	if _, err := db.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if err := initSchema(db); err != nil {
		t.Fatalf("second migration: %v", err)
	}
}

// TestMigrateWaits checks that a migration waits for another writer to
// finish, not fail.
func TestMigrateWaits(t *testing.T) {
	file := "file:" + filepath.Join(t.TempDir(), "state.sqlite3") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	open := func() *sql.DB {
		db, err := sql.Open("sqlite", file)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		db.SetMaxOpenConns(1)
		return db
	}
	db := open()
	if err := initSchema(db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	other := open()
	conn, err := other.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = conn.ExecContext(context.Background(), `COMMIT`)
	}()
	if err := initSchema(open()); err != nil {
		t.Fatalf("migration beside a writer: %v", err)
	}
	if v := userVersion(t, db); v != schemaVersion {
		t.Fatalf("version %d, want %d", v, schemaVersion)
	}
}
