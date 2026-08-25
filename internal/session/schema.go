package session

// schemaDDL must be idempotent: it runs on every startup, including runs that
// are meant to resume. Dropping the tables here silently discarded the session
// before anything could read it, which disabled resumption entirely and made
// --flush-session a no-op (every run was already a flush). Flushing is handled
// by removing the session file in GenerateFilepath.
const schemaDDL = `
CREATE TABLE IF NOT EXISTS tbl_payload (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  title           TEXT NOT NULL,
  attempts        INTEGER NOT NULL,
  payload         TEXT NOT NULL,
  vector          TEXT NOT NULL,
  backend         TEXT NOT NULL,
  parameter       TEXT NOT NULL,
  injection_type  TEXT NOT NULL,
  payload_type    TEXT NOT NULL,
  endpoint        TEXT NOT NULL,
  parameter_type  TEXT,
  string          TEXT,
  not_string      TEXT,
  attack01        TEXT,
  attack00        TEXT,
  cases           TEXT NOT NULL DEFAULT "",
  prefix          TEXT NOT NULL DEFAULT "",
  suffix          TEXT NOT NULL DEFAULT "",
  evidence        TEXT NOT NULL DEFAULT ""
);
CREATE TABLE IF NOT EXISTS storage (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  value  TEXT,
  length INTEGER,
  type   TEXT
);
CREATE INDEX IF NOT EXISTS idx_type ON storage (type);
`

const sqlInsertPayload = `
INSERT INTO tbl_payload
  (title,attempts,payload,vector,backend,parameter,injection_type,payload_type,endpoint,parameter_type,string,not_string,attack01,attack00,cases,prefix,suffix,evidence)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
`

const sqlInsertStorage = `INSERT INTO storage (value, length, type) VALUES (?,?,?);`
const sqlUpdateStorage = `UPDATE storage SET value=? WHERE id=? AND type=?;`
const sqlSelectPayload = `
SELECT id,title,attempts,payload,vector,backend,parameter,injection_type,payload_type,
       endpoint,parameter_type,string,not_string,attack01,attack00,cases,prefix,suffix,evidence
FROM tbl_payload LIMIT 1;
`
const sqlAddAttack00 = `ALTER TABLE tbl_payload ADD COLUMN attack00 TEXT;`
const sqlAddPrefix = `ALTER TABLE tbl_payload ADD COLUMN prefix TEXT NOT NULL DEFAULT "";`
const sqlAddSuffix = `ALTER TABLE tbl_payload ADD COLUMN suffix TEXT NOT NULL DEFAULT "";`
const sqlAddEvidence = `ALTER TABLE tbl_payload ADD COLUMN evidence TEXT NOT NULL DEFAULT "";`
const sqlSelectStorage = `SELECT id, value, length FROM storage WHERE type=?;`
const sqlCountPayload  = `SELECT COUNT(*) FROM tbl_payload;`
