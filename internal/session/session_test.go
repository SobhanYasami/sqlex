package session

import (
	"path/filepath"
	"testing"
)

// Init runs on every startup, including runs that are meant to resume. A schema
// that drops its tables therefore throws away the session before anything can
// read it: resumption never fires and --flush-session becomes a no-op because
// every run is already a flush.
func TestInitIsIdempotentAndKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.sqlite")

	s := New()
	if err := s.Init(path); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertResult(path, "banner", "8.4.11", 6); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SavePayload(path, PayloadRecord{
		Title: "AND boolean-based blind", Attempts: 1, Payload: " AND 1=1",
		Vector: " AND [INFERENCE]", Backend: "MySQL", Parameter: `{"Key":"id"}`,
		InjectionType: "GET", PayloadType: "boolean-based blind", Endpoint: "http://t/x",
	}); err != nil {
		t.Fatal(err)
	}

	// A second process opening the same session must not wipe it.
	s2 := New()
	if err := s2.Init(path); err != nil {
		t.Fatal(err)
	}
	val, length, _, ok := s2.FetchStoredResult(path, "banner")
	if !ok {
		t.Fatal("stored result was lost across Init")
	}
	if val != "8.4.11" || length != 6 {
		t.Fatalf("got %q/%d, want %q/%d", val, length, "8.4.11", 6)
	}
	n, err := s2.PayloadCount(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("payload count = %d, want 1", n)
	}
}

// A session file written before prefix/suffix existed must still open, and the
// resumed finding must still be usable -- with an empty break-out rather than a
// scan-aborting error. Users have these files on disk; a migration that fails
// here turns every warm run into a cold one.
func TestInitMigratesPreUnionSessionFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.sqlite")

	s := New()
	db, err := s.db(path)
	if err != nil {
		t.Fatal(err)
	}
	// The schema exactly as it stood before the prefix/suffix columns landed.
	if _, err := db.Exec(`
CREATE TABLE tbl_payload (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, attempts INTEGER NOT NULL,
  payload TEXT NOT NULL, vector TEXT NOT NULL, backend TEXT NOT NULL,
  parameter TEXT NOT NULL, injection_type TEXT NOT NULL, payload_type TEXT NOT NULL,
  endpoint TEXT NOT NULL, parameter_type TEXT, string TEXT, not_string TEXT,
  attack01 TEXT, attack00 TEXT, cases TEXT NOT NULL DEFAULT "");
INSERT INTO tbl_payload
  (title,attempts,payload,vector,backend,parameter,injection_type,payload_type,endpoint,
   parameter_type,string,not_string,attack01,attack00,cases)
VALUES ('AND boolean-based blind',1,"' AND 1=1-- x","' AND [INFERENCE]-- x",'PostgreSQL',
        '{"Key":"category"}','GET','boolean-based blind','http://t/filter',
        '','','','','','Page Ratio');
`); err != nil {
		t.Fatal(err)
	}

	if err := s.Init(path); err != nil {
		t.Fatalf("Init on a pre-migration session file: %v", err)
	}
	rec, err := s.FetchPayload(path)
	if err != nil {
		t.Fatalf("FetchPayload after migration: %v", err)
	}
	if rec == nil {
		t.Fatal("migration lost the stored finding")
	}
	if rec.Backend != "PostgreSQL" || rec.Cases != "Page Ratio" {
		t.Errorf("migration corrupted the record: %+v", rec)
	}
	if rec.Prefix != "" || rec.Suffix != "" {
		t.Errorf("expected empty break-out on an old record, got %q / %q", rec.Prefix, rec.Suffix)
	}

	// A pre-migration record has no stored evidence; the caller substitutes a
	// statement about the target rather than reporting the empty string.
	if rec.Evidence != "" {
		t.Errorf("expected no stored evidence on an old record, got %q", rec.Evidence)
	}

	// And a record written after the migration round-trips all three new columns.
	if _, err := s.SavePayload(path, PayloadRecord{
		Title: "t", Attempts: 1, Payload: "p", Vector: "v", Backend: "PostgreSQL",
		Parameter: `{"Key":"category"}`, InjectionType: "GET", PayloadType: "boolean-based blind",
		Endpoint: "http://t/filter", Prefix: "' ", Suffix: "-- wXyW",
		Evidence: "true/false pair differentiated by Page Ratio",
	}); err != nil {
		t.Fatalf("SavePayload after migration: %v", err)
	}
}

// A warm run reports the evidence recorded when the finding was confirmed, not
// the fact that it resumed. The report is written for someone who has to check
// the claim, and "resumed from session" gives them nothing to check.
func TestEvidenceSurvivesTheSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.sqlite")
	s := New()
	if err := s.Init(path); err != nil {
		t.Fatal(err)
	}
	want := "true/false pair differentiated by Page Ratio; 5 independent arithmetic conditions reproduced the split"
	if _, err := s.SavePayload(path, PayloadRecord{
		Title: "AND boolean-based blind", Attempts: 1, Payload: "' AND 1=1-- x",
		Vector: "' AND [INFERENCE]-- x", Backend: "PostgreSQL",
		Parameter: `{"Key":"category"}`, InjectionType: "GET",
		PayloadType: "boolean-based blind", Endpoint: "http://t/filter",
		Evidence: want,
	}); err != nil {
		t.Fatal(err)
	}
	rec, err := s.FetchPayload(path)
	if err != nil || rec == nil {
		t.Fatalf("FetchPayload: %v", err)
	}
	if rec.Evidence != want {
		t.Errorf("Evidence = %q, want %q", rec.Evidence, want)
	}
}
