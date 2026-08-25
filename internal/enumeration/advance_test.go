package enumeration

import (
	"strings"
	"testing"

	"github.com/SobhanYasami/sqlex/internal/payloads"
)

// The stored payloads pin the first row. Without rewriting that clause every
// iteration re-reads row 0, deduplication collapses the result, and a six
// schema server reports one database.
func TestInsertOffsetPlaceholder(t *testing.T) {
	for _, tc := range []struct{ backend, in, want string }{
		{"MySQL",
			"(SELECT SCHEMA_NAME FROM(INFORMATION_SCHEMA.SCHEMATA)LIMIT 0,1)",
			"(SELECT SCHEMA_NAME FROM(INFORMATION_SCHEMA.SCHEMATA)LIMIT {offset},1)"},
		{"MySQL", // the comment-obfuscated variant
			"(SELECT x FROM y LIMIT/**_**/0,1)",
			"(SELECT x FROM y LIMIT/**_**/{offset},1)"},
		{"PostgreSQL",
			"(SELECT TABLENAME::text FROM pg_tables OFFSET 0 LIMIT 1)",
			"(SELECT TABLENAME::text FROM pg_tables OFFSET {offset} LIMIT 1)"},
		{"Microsoft SQL Server",
			"(SELECT TOP 1 name FROM sysdatabases WHERE name NOT IN (SELECT TOP 0 name FROM sysdatabases))",
			"(SELECT TOP 1 name FROM sysdatabases WHERE name NOT IN (SELECT TOP {offset} name FROM sysdatabases))"},
		{"Oracle",
			"(SELECT OWNER FROM (SELECT OWNER,ROWNUM AS LIMIT FROM SYS.ALL_TABLES) WHERE LIMIT=1)",
			"(SELECT OWNER FROM (SELECT OWNER,ROWNUM AS LIMIT FROM SYS.ALL_TABLES) WHERE LIMIT={offset})"},
	} {
		if got := insertOffsetPlaceholder(tc.in, tc.backend); got != tc.want {
			t.Errorf("%s:\n got  %q\n want %q", tc.backend, got, tc.want)
		}
	}
}

// The loop counts from 0; Oracle's ROWNUM starts at 1.
func TestRenderOffsetIsBackendNative(t *testing.T) {
	if got := renderOffset("LIMIT {offset},1", "MySQL", 3); got != "LIMIT 3,1" {
		t.Errorf("MySQL: got %q", got)
	}
	if got := renderOffset("WHERE LIMIT={offset}", "Oracle", 0); got != "WHERE LIMIT=1" {
		t.Errorf("Oracle: got %q", got)
	}
}

// A name after "=" or LIKE is a string literal; the same name before a "." is an
// identifier. Substituting the bare name everywhere yields "TABLE_SCHEMA=shop",
// which the DBMS reads as a column reference -- the query errors and the
// inference reads false for every probe.
func TestSubstituteTokenPicksLiteralOrIdentifier(t *testing.T) {
	pl := "(SELECT TABLE_NAME FROM(INFORMATION_SCHEMA.TABLES)WHERE(TABLE_SCHEMA={db})LIMIT 0,1)"
	got := substituteToken(pl, "MySQL", "db", "shop")
	if !strings.Contains(got, "TABLE_SCHEMA=0x73686f70") {
		t.Errorf("literal position not hex-encoded: %q", got)
	}

	got = substituteToken("(SELECT COUNT(*) FROM {db}.{tbl})", "MySQL", "db", "shop")
	if !strings.Contains(got, "FROM shop.") {
		t.Errorf("identifier position was quoted: %q", got)
	}

	got = substituteToken("(SELECT x FROM pg_tables WHERE SCHEMANAME={db})", "PostgreSQL", "db", "public")
	if !strings.Contains(got, "SCHEMANAME='public'") {
		t.Errorf("PostgreSQL literal not quoted: %q", got)
	}

	// a template that already supplies the quotes must not gain a second pair
	got = substituteToken("(SELECT x FROM pg_tables WHERE SCHEMANAME LIKE '{db}')", "PostgreSQL", "db", "public")
	if !strings.Contains(got, "LIKE 'public'") {
		t.Errorf("double-quoted literal: %q", got)
	}
}

// Each column of a row is fetched by its own query. Without a shared ORDER BY
// the DBMS may return rows in a different order per column -- MySQL scans a
// unique index for one and the primary key for another -- and the reassembled
// row mixes fields from different records.
func TestApplyRowOrderPinsSharedOrdering(t *testing.T) {
	cols := []string{"id", "username"}
	got := applyRowOrder("(SELECT username FROM shop.users LIMIT {offset},1)", "MySQL", cols)
	if !strings.Contains(got, "ORDER BY id,username LIMIT {offset},1") {
		t.Errorf("MySQL: got %q", got)
	}
	got = applyRowOrder("(SELECT username::text FROM public.users OFFSET {offset} LIMIT 1)", "PostgreSQL", cols)
	if !strings.Contains(got, "ORDER BY id,username OFFSET {offset}") {
		t.Errorf("PostgreSQL: got %q", got)
	}
	got = applyRowOrder("(SELECT c FROM (SELECT c,ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS LIMIT FROM t)x WHERE LIMIT={offset})",
		"Microsoft SQL Server", cols)
	if !strings.Contains(got, "ORDER BY id,username") {
		t.Errorf("MSSQL: got %q", got)
	}
}

// --count reaches CountRecords, which is only useful if the backend actually
// has record-count payloads and they resolve the database/table tokens.
func TestRecordCountPayloadsResolvePerBackend(t *testing.T) {
	for _, backend := range []string{"MySQL", "PostgreSQL", "Microsoft SQL Server", "Oracle"} {
		pls := substituteDBTable(payloads.RecsCountPL[backend], backend, "PETER", "USERS_XRVGLY")
		if len(pls) == 0 {
			t.Fatalf("%s: no record-count payloads", backend)
		}
		for _, pl := range pls {
			if strings.Contains(pl, "{db}") || strings.Contains(pl, "{table}") {
				t.Fatalf("%s: unresolved token in %q", backend, pl)
			}
			// MySQL encodes literals as hex; the others quote them.
			hexTable := "0x55534552535f585256474c59"
			if !strings.Contains(pl, "USERS_XRVGLY") && !strings.Contains(pl, hexTable) {
				t.Fatalf("%s: table name missing from %q", backend, pl)
			}
		}
	}
}
