# Defects found while solving the labs

Every entry below was found by running `sqlex` against a lab whose ground truth
was known, noticing the output disagreed with the database, and tracing the
cause. Each was fixed and re-verified against the same lab.

The labs are ordered by where they bite, not by severity.

## 1. Blind extraction always returned an empty string

`utils/strings.go`, `detection/injection.go`

Detection stored its true/false discriminators with `ToList("Content Length, Page Ratio")`,
which strips **all** spaces, yielding `["ContentLength","PageRatio"]`. The
comparison side (`splitCases`) trims only surrounding whitespace, yielding
`["Content Length","Page Ratio"]`. `slicesEqual` therefore never matched, so
`evalHit` scored **every** inference probe as false.

Detection still worked (it does not consult the stored list), which is why the
tool reported a confirmed injection and then extracted nothing:

```
[SUCCESS] 'id' is vulnerable
[INFO] banner: ''
[INFO] current database: ''
```

Fixed with `SplitCaseList`, a comma split that preserves spaces *inside* an
item, used on both the build and the compare path.

## 2. Nil-pointer dereference in the boolean oracle

`utils/http.go`

`CheckBooleanResponses` dereferences `boolCTT`/`boolCTF` when the detected case
is exactly `"Content Length"`. `CheckOperator` passes `nil` for both. Any target
whose true/false split is content-length-only would panic the scan. Guarded.

## 3. Row pagination was a stub, so enumeration returned one row

`enumeration/advance.go`

```go
func insertOffsetPlaceholder(pl, backend string) string {
	return pl // payloads already use {offset} via prepare_query_payload in Python
}
```

The comment refers to the Python original; the Go payloads pin the first row
(`LIMIT 0,1`, `OFFSET 0`, `TOP 0`, `LIMIT=1`) and contain no `{offset}` token, so
the loop's `ReplaceAll(pl, "{offset}", ...)` did nothing and every iteration
re-read row 0. Deduplication then collapsed the result to a single name:

```
[INFO] available databases:
  [1] mysql            <- six schemas exist
```

Implemented per backend, plus `renderOffset` to convert the 0-based loop index
to the backend's native indexing (Oracle's `ROWNUM` is 1-based).

## 4. Database and table names were injected as identifiers, never as literals

`enumeration/advance.go`

`{db}` was substituted raw everywhere, so `WHERE(TABLE_SCHEMA={db})` became
`WHERE(TABLE_SCHEMA=shop)` — a column reference, not a string. The query errored,
the inference read false, and `--tables` returned blanks.

`substituteToken` now decides per occurrence: a token directly after `=`, `LIKE`
or `IN` is a string literal (hex for MySQL, quoted elsewhere); anywhere else
(`{db}.{tbl}`, `FROM {tbl}`) it stays an identifier.

## 5. The search operators corrupted the payload they were searching with

`extract/binary.go`, `between.go`, `inop.go`

```go
probe := payloads.RenderProbe(dataPL, queryable, pos, mid)
binaryProbe := strings.Replace(probe, "=", ">", 1)   // first "=" in the whole probe
```

The intent is to turn the template's trailing `={char}` into `>{char}`. But the
substituted query carries its own `=`, and it comes first:

```
ORD(MID((SELECT TABLE_NAME FROM(INFORMATION_SCHEMA.TABLES)WHERE(TABLE_SCHEMA>0x73686f70)LIMIT 0,1),1,1))=79
                                                                        ^^ rewritten here
```

Every probe returned false and each character resolved to the binary search's
floor (space). Banner and `current_db` worked only because `VERSION()` and
`DATABASE()` contain no `=`.

Fixed with `RenderProbeLHS`, which splits the *template* before `{query}` is
substituted, so the caller appends its own comparison.

## 6. Dumped rows mixed fields from different records

`enumeration/advance.go`

Each column is extracted by its own `LIMIT n,1` query. Without `ORDER BY`, the
DBMS may return rows in a different order per query — MySQL scans the unique
index for `username` and the primary key for the rest:

```sql
SELECT username FROM users LIMIT 1,1;  -- carlos
SELECT email    FROM users LIMIT 1,1;  -- wiener@shop.local
```

So the dump was silently wrong: `carlos` appeared with `wiener`'s e-mail and
`peter`'s password. `applyRowOrder` now pins the same full-column `ORDER BY` on
every per-column query. (Oracle's `ROWNUM` template has no ordered subquery to
hook and is left alone.)

## 7. Cookie and header payloads never reached the parameter

`utils/params.go`

`PrepareAttackRequest` percent-encoded the entire text it was about to search,
including the raw header block. `Cookie: pid=1` became `Cookie:%20pid=1`, after
which neither the marker path nor the parameter regex matched, and the function
returned the (now mangled) text with no payload in it. Cookie and header
injections were undetectable.

Header/cookie payloads are now escaped only for the container they travel in.
Commas are deliberately *not* escaped: servers deliver cookie values verbatim,
so `%2C` would arrive literally inside `MID(x,1,1)` and break every payload.

## 8. JSON bodies were made invalid by the injection

`utils/params.go`

Injecting into an unquoted scalar produced `{"id": 1) AND 01781=1781-- wXyW}`,
which is not JSON. The application's parser rejected the body and fell back to a
default, so the payload never reached the query. An unquoted scalar is now
re-emitted as a quoted string, which is what the application concatenates anyway:

```
[POC] curl ... --data-raw '{"id": "1 AND 09566=9566"}'
```

## 9. Error-based detection matched its own request echo

`detection/injection.go`, `utils/http.go`

PostgreSQL quotes the failing statement back in its error text. That echo
contains the payload's marker, so the marker search matched and a plain syntax
error was reported as a confirmed error-based injection — attributed to
**MySQL**, because a MySQL payload happened to be the one in flight:

```
Backend  : MySQL          <- target is PostgreSQL
Payload  :  AND UPDATEXML(0,CONCAT_WS('(', '~','r0oth3x49','~'),0)#
```

Evidence is now judged on the response with the payload echo removed
(`StripPayloadEcho`), so only a value the DBMS *computed* counts. PostgreSQL is
now fingerprinted correctly and lands on its own `CAST`/`CHR` payload.

## 10. Eight of ten error-extraction patterns could never match

`payloads/payloads.json`

The regexes are Python syntax. Go's RE2 rejects the `x` flag and backreferences:

```
(?isx)(?:(?:r0oth3x49|START)~(?P<error_based_response>.*?)\~END)
  -> invalid or unsupported Perl syntax: `(?isx`
```

`SearchRegex` skips patterns that fail to compile, silently. Only the two
syntactically valid ones ever ran, which is why MySQL error-based extraction
worked (via `generic_errors`) and PostgreSQL's produced nothing. All ten are
ported to RE2 and match their sample errors.

## 11. Extracted values had every parenthesis stripped

`utils/http.go`

The post-match cleanup ran `[\(\~]+ -> ""` over the whole value, so a real
banner lost its brackets:

```
PostgreSQL 16.14 ... compiled by gcc Alpine 15.2.0) 15.2.0, 64-bit
```

Now only the payload's own wrapper characters are trimmed from the ends.

## 12. Second-order extraction raced against itself

`cmd/sqlex/main.go`

`--second-url` writes a payload to server-side state, then reads a second
endpoint. With `--threads 4` the workers overwrite each other's stored payload
between write and read, so each scores its probe against someone else's payload:

```
[INFO] banner: '..4.11'        (8.4.11)
[INFO] current database: 'qqqq' (shop)
```

The exchange is now forced sequential, with a warning, when `--second-url` is set.

## 13. The versioned tampers broke every MySQL function call

`tamper/scripts.go`, `tamper/tamper.go`

`versionedmorekeywords` produced `/*!50000MID*/(...)`. MySQL only resolves a
builtin when nothing separates the name from its parenthesis, so this became a
call to a user-defined function:

```
ERROR 1630 (42000): FUNCTION shop.MID does not exist
```

When a wrapped keyword is a function call, the opening parenthesis is now folded
into the comment: `/*!50000MID(*/`.

## 14. Tampering switched itself off for breakout payloads

`tamper/tamper.go`

Both quote-tracking helpers assumed a payload starts in code. A payload is
spliced into a value the application already quoted, so `' AND 1=1-- x` starts
*inside* that literal and its first quote leaves it. Assuming the opposite
inverts every region: the SQL after the breakout is mistaken for string data,
every tamper skips it, and the untouched payload walks into the WAF it was
supposed to evade — 79 blocked requests and an aborted scan.

The start state is now derived from whether the payload *opens* with a quote, so
a payload's own literal (` AND name='john doe'`) is still protected.

## 15. `space2comment` disarmed the trailing comment

`tamper/tamper.go`

MySQL only treats `--` as a comment when real whitespace follows, so rewriting
that space revived the commented-out tail as SQL:

```
mysql> SELECT 1 --/**/wXyW;
ERROR 1054 (42S22): Unknown column 'wXyW' in 'field list'
```

Space tampers now stop at the `--` introducer.

## 16. `-r` and `-m` were advertised but not implemented

`cmd/sqlex/main.go`, `cmd/sqlex/requestfile.go` (new)

Both flags were declared, documented in the README, and read by nothing. `-r`
left the target URL empty (`Get "": unsupported protocol scheme ""`) and `-m`
scanned a single empty target. Implemented: `-r` parses a Burp/ZAP request into
target, body, cookies and headers; `-m` scans each line in turn and exits 2 only
if no target yielded a finding.

## 17. Session resumption never resumed, and `--flush-session` did nothing

`session/schema.go`

The schema applied on every startup began with:

```sql
DROP TABLE IF EXISTS tbl_payload;
DROP TABLE IF EXISTS storage;
```

`Init` runs that unconditionally, so each run destroyed the session it was about
to read. Two consequences, both invisible:

- Resumption never fired. A warm run re-extracted every character it already
  knew.
- `--flush-session` had no observable effect, because every run was already a
  flush. Its documented purpose — forcing a cold run — was indistinguishable
  from the default.

Measured on an 88-character PostgreSQL banner:

| | requests |
| --- | --- |
| cold run | 623 |
| warm run, before | 623 |
| warm run, after | 8 |

Flushing was already implemented properly elsewhere (`GenerateFilepath` removes
the session file when `--flush-session` is set), so the DDL only needed to stop
being destructive: `CREATE TABLE IF NOT EXISTS`, no drops.

## 18. Inference answered "true" to every question on a page that echoes the payload

`utils/http.go`, `extract/extractor.go`, `config/config.go`,
`detection/injection.go`, `session/schema.go`

Found on the PortSwigger Oracle lab ([LAB-20](writeups/LAB-20.md)), the first
target here that reflects the injected value back into the response body:

```html
<h1>Pets&apos; AND 1=2--</h1>
```

Detection has three response pages to work with — base, true, false — and asks
whether the true and false pages differ from the base by *different* amounts
(`ratioTrue != ratioFalse`, the "Page Ratio" case). That is a sound detection
test. Inference then reused it per request, comparing each probe response
against the *stored false page* as if it were a fresh detection round. On a
reflecting target the probe's own text is part of the page, so the strict
inequality holds for every request, including probes whose SQL condition is
false. Every character comparison returned true, and extraction produced empty
strings while the run looked healthy:

```
[SUCCESS] 'category' is vulnerable
[INFO] banner: ''
[INFO] current user: ''
[INFO] current database: ''
```

The same code also printed a `[DBG] hit=... ctb=-1 ctr=-1 ctf=-1` line to stderr
for every inference request — left-over instrumentation, roughly two thousand
lines per dump.

Inference now decides by *nearest reference* (`utils.BooleanDecide`): the
response is a hit when it resembles the known-true page more than the
known-false one. The reflected fragment is small next to the structural
difference between a true and a false page, so reflection stops mattering. It
is also direction-agnostic, which the old comparison was not — this lab's vector
is `OR`-based, so the page that matches the *base* is the false one, the
opposite of the `AND`-based labs.

That needed the true page to survive detection, which it did not: only the false
page (`attack01`) was kept. `InjectionResult.BooleanTrueAttack` now carries it,
`RunState.SetBooleanRefs` publishes both to the extractor, and `tbl_payload`
grew an `attack00` column so a resumed session still has both. The column is
added by `ALTER TABLE` on open, so session files written by older builds still
load.

The new decision is deliberately narrow. It takes over only when page
similarity is the *sole* discriminator detection found (`Cases == ["Page Ratio"]`,
which is what a chunked response with no `Content-Length` leaves you with). Every
local lab here splits on content length as well, so all of them keep the original
comparison and their transcripts are unchanged. A literal anchor
(`--string`/`--not-string`/`--code`) still wins over both.

It also refuses to decide when the response's status code matches neither
reference: a page the WAF blocked with 403 carries no answer, and scoring it
against the references would return whichever one the block page happened to
resemble more. Both limits came out of re-running labs 01-19 against the fix,
not out of the PortSwigger lab.

Re-running every command in those transcripts against the patched build
reproduced their stored output: identical banners, schemas, column lists and
dumps. The only differences were the MySQL container's hostname (`--hostname`
returns the container ID, which changes when the stack is recreated) and column
*ordering* in two MySQL dumps, which the build at `HEAD` produces the same way —
those transcripts predate an earlier ordering change and are stale, not wrong.

## 19. `--count` was documented and did nothing

`enumeration/advance.go`, `engine/engine.go`

`--count` was declared in `main.go`, listed in the user guide, and read in
exactly one place — the gate gating whether *any* enumeration runs. Nothing
implemented it, so `--count` produced no output and no error:

```
$ sqlex -u ... -D PETER -T USERS_XRVGLY --columns --count
[INFO] table 'PETER.USERS_XRVGLY' columns:
  [1] USERNAME_TPESVP
  ...
[STATS] 291 requests in 73.2s          <- no count anywhere
```

`Enumerator.CountRecords` now extracts `RecsCountPL` (the same payload
`--dump` already used to size its row loop) and the engine prints it.

## 20. A resumed finding downgraded itself to "tentative"

`detection/injection.go`

The session stores a finding only after it has been differentially confirmed, but the
resume path rebuilt the `InjectionResult` without `Confidence`, and the engine defaults an
empty confidence to `tentative`. Every report produced by a warm run therefore understated
the finding it was reporting:

```
**Confidence:** tentative     <- same finding, confirmed on the cold run
```

The resume path now sets `confirmed` and says so in the evidence line
(`resumed from session: true/false split recorded at detection time`).

## 21. Fingerprinting rejected every DBMS probe on a page that echoes the payload

`utils/http.go`, `detection/injection.go`

Boolean detection on [LAB-21](writeups/LAB-21.md) found the split, confirmed it against
five independent arithmetic conditions, and then threw the finding away:

```
  [BOOL] ' AND 09143=9143-- wXyW    split            Page Ratio
  [BOOL] ' AND 09143=9143-- wXyW    unfingerprinted  no DBMS probe rendered both the true and the false page
```

`fingerprint` accepts a DBMS only when its probe renders the true page *and* the negated
probe renders the false page, compared through `SameResponse`, which requires a similarity
of at least 0.98. The target echoes the injected value back into the page, so the probe
page and the reference page differ by their payloads as well as by their data — and after
tag-stripping the whole page is only 663 characters, of which the payload is 23 to 43. The
similarity came out at **0.972 and 0.956**, just under the floor:

```
pos->T: 0.972   pos->F: 0.809      <- 0.972 < 0.98, probe rejected
neg->F: 0.956   neg->T: 0.803
```

Two causes, both fixed:

- `StripPayloadEcho` knew only the numeric entity forms, because it built its variants
  with Go's `html.EscapeString` (`&#39;`, `&#34;`). The application writes the named forms
  (`&apos;`, `&quot;`), so no variant matched and the echo was never stripped. It now tries
  the named forms too.
- `SameResponse` did not strip the echo at all. `SameResponseEcho` takes each response's
  own payload and removes it before normalising, so the comparison sees the page the query
  produced rather than the payload that produced it. With the echo gone the same probes
  score **1.000 / 1.000**.

The failure was invisible in the output — the run fell through to time-based, reported a
correct finding by a slower route, and never mentioned that boolean had been discarded.
That is what `-v 3` (the `[BOOL]` lines above) was added for. On this lab the fix is the
difference between:

```
  Technique: time-based blind
[STATS] 588 requests in 384.8s
```

and

```
  Technique: boolean-based blind
[STATS] 146 requests in 52.8s
```

## 22. Any value longer than 99 characters was silently truncated

`extract/extractor.go`

`FetchLength` measures a result in two steps: first how many digits its length has, then
each digit. The first step probed one and two digits only, and when neither matched it
assumed one:

```go
noc := 1
for digit := 1; digit <= 2; digit++ {
```

PostgreSQL's `version()` banner is 134 characters. Three digits was never probed, `noc`
stayed at its assumed 1, one digit of the length was read — `1` — and the tool reported
the banner as its first character:

```
[INFO] banner: 'P'                   <- 134 characters exist
[INFO] current user: 'peter'         <- 5 characters, unaffected
```

Short values were correct, which is what made this hard to see: every local lab in this
directory has a banner under 100 characters.

The probe now runs to `maxLengthDigits` (4, so up to 9999 characters), and a run where no
digit count matches returns an error instead of inventing a length — a truncated value
that looks like data is worse than a failure that says so.

---

## 23. A quoted payload token counted as a successful error-based injection

`detection/injection.go`

Found on LAB-26 (PortSwigger "Visible error-based SQL injection", PostgreSQL 12.22).
Cold run against the tracking cookie:

```
[SUCCESS] 'TrackingId' is vulnerable
  Backend  : Microsoft SQL Server
  Technique: error-based
  Payload  :  AND 3082 IN (SELECT ('r0oth3x49~1337~END'))--
```

The backend is PostgreSQL, and the payload never executed. It is an MSSQL string payload
that carries the marker as a literal; PostgreSQL answered with a parse error that quotes
the offending token back:

```
ERROR: syntax error at or near "r0oth3x49"
```

`checkErrorBased` fell through to `strings.Contains(evidence, "r0oth3x49")` whenever no
error regex matched, so any parse error over a marker-carrying payload read as a confirmed
injection — and the reported DBMS was whichever DBMS the payload was written for. A wrong
backend stated as `confirmed` is worse than no detection: everything downstream picks its
payloads from it.

The marker is now required to arrive **delimited** (`…~value~END`), the only shape that
requires the server to have built the string rather than merely repeated it.

## 24. A truncated echo of the payload passed as DBMS output

`utils/http.go`

Same lab, one payload later, same wrong verdict. With a `'` prefix the application stops
raising a bare parse error and instead prints its own failing statement — which contains
the payload, marker included, fully delimited:

```
Unterminated string literal started at position 95 in SQL SELECT * FROM tracking WHERE id =
'XlA8TvgX2RNUXpGP' AND 3082 IN (SELECT ('r0oth3x49~1337~END')'. Expected  char
```

`StripPayloadEcho` (defect 18's fix) exists for this and did not fire: it removes a
**verbatim** copy of the payload, and this echo is truncated — the trailing `)--` is gone.

`StripEchoedMarkers` now judges a marker by what precedes it. In an echo the marker is
preceded by the payload's own SQL; in real DBMS output it is preceded by error prose
(`varchar value '`, `type numeric: "`). Ten characters of context, HTML-unescaped and
whitespace-normalised, separate the two cases.

## 25. Every payload was longer than the target would accept

`payloads/payloads.json`, `config`, `detection/injection.go`, `extract/extractor.go`

With defects 23 and 24 fixed, the same lab reported `no injectable parameters found` —
correct, and useless. The application truncates the statement it builds at 95 characters:

```
total=60 -> ok
total=61 -> TRUNCATED
```

`SELECT * FROM tracking WHERE id = '` is 35 of those, leaving 60. sqlex's PostgreSQL
error payload spells its marker out as a `CHR(114)||CHR(48)||…` chain, about 150
characters, and was cut mid-expression on every request.

Three changes. A **compact cast vector**, `AND 1=[INFERENCE]::INT`, with 10 characters of
overhead instead of ~120, detected by `AND 1=(SELECT 'x'||668*2)::INT` — whose `1336` is
computed by the DBMS and never appears in the request, so it cannot be echoed into defect
23. A `cast_error` regex to read values out of `invalid input syntax for type integer: "…"`.
And **`--max-payload-len N`**, which skips payloads over the budget instead of sending
them: on a truncating target they are guaranteed parse errors, and the resulting
"not injectable" is an artifact of the tool's own payload length rather than a fact about
the target.

## 26. `--count` and `--dump` failed behind the compact cast vector

`extract/extractor.go`, `enumeration/advance.go`

Two separate failures on the same run, both specific to leaking through a failed cast.

`--count` returned nothing: `(SELECT COUNT(*) FROM users)::INT` **succeeds**, because a
count is already a number, and a cast that succeeds prints no error to read.
`expandTextCoercion` now also offers each query payload as `('~'||payload)` behind a bare
cast vector, forcing a numeric result into text so the cast fails; `cast_error` strips the
leading `~`. The plain form is still tried first — it is shorter, and on a truncating
target the shortest form is often the only one that fits.

`--dump` returned `NULL` for every cell: the row-dump query carries
`ORDER BY username,password` so that row *n* of one column is row *n* of the other, and
with it the payload renders at 86 characters — over budget, skipped, no value.
`buildDumpPayloads` now returns the ordered form followed by the unordered one as a
fallback, so the rows arrive; their alignment then rests on the DBMS returning a stable
order rather than on the query demanding one.

## 27. Concurrent threads poisoned every time-based measurement

`engine/engine.go`

On LAB-27's target a 2-second sleep measured 54.8 seconds. The application serialises
sleeping queries: while one request sits inside `PG_SLEEP`, the next one queues behind it
and inherits the wait. With the default thread count every timing in a batch is then
contaminated — and contaminated *upward*, which is exactly what a "true" answer looks
like, so the inference does not fail, it lies.

There is no threshold that fixes this; the measurement itself is invalid. Starting an
enumeration on a `time_vector` with `--threads > 1` now prints

```
[WARNING] --threads N with a time-based vector: concurrent sleeps inflate each other's
timing and corrupt inference; --threads 1 is the reliable setting
```

## 28. A mis-read character was reported as data

`extract/confirm.go` (new), `extract/extractor.go`

`--current-db` on LAB-27 returned `publtc`; the value is `public`. Position 5 read `t`
(0x74) instead of `i` (0x69), and nothing in the output said so. Asked directly, the DBMS
answered correctly — it was the binary **search** that went wrong: one contaminated
comparison moves the walk into the wrong half of the range, and every later comparison for
that character stays consistent with the mistake. The result is a plausible character, not
a visible error. On a deterministic channel this cannot happen; on a stopwatch it happens
whenever the network hiccups.

`extractCharAt` is now a wrapper. The search runs as before, and on a time vector its
answer is put to an **equality probe**: does position *n* equal *c*? Only a delay on that
probe accepts the character. A disagreement re-runs the search (`charResearchAttempts = 2`
retries); if the character still never confirms it is returned anyway — a named guess beats
a silent substitution — with

```
[WARNING] character N ('c') could not be confirmed after 3 searches; the value may be wrong
```

`needsCharConfirmation` gates the whole thing on `VectorType == "time_vector"`, so boolean
and error extraction pay nothing.

## 29. `--dump` without `-D` did nothing and exited 0

`engine/engine.go`

`-T users -C username,password --count --dump` against a target with a confirmed vector
printed the finding, printed `[STATS] 5 requests`, and stopped. No rows, no error, exit
status 0. Every enumeration block is gated on `cfg.DB != ""`, so with no `-D` the run fell
through all of them silently — the worst possible outcome, because the output looks like a
target that had nothing to give rather than a run that never asked.

The database is not information the operator has to supply: the connection is already on
one. When `--tables`, `--columns`, `--count` or `--dump` is requested with no `-D`, sqlex
now resolves the current database first and says which one it picked:

```
[INFO] no -D given, using current database 'public'
```

and if that lookup fails, it says *that* instead of pretending there was nothing to do.

## 30. A 25-minute extraction printed nothing while it ran

`extract/progress.go` (new), `extract/extractor.go`

Extraction had no output at any verbosity. On a boolean channel nobody notices — a value
resolves in seconds. On LAB-28's time channel the credential table took 793
requests and 25 minutes, and for all 25 of them the terminal showed the `[SUCCESS]` block
and nothing else. A working run and a hung one were indistinguishable, and the only way to
tell them apart was to read the session database by hand.

Sequential extraction now redraws the value as it arrives:

```
[INFO] dump_public_users_password_0: kt9b0kfbuk9eu2 (14/20)
```

A redirected run gets each finished value on its own line instead, so a log file does not
become one 700-character blob. `showsProgress` turns the whole thing on for `time_vector`
at any verbosity, and for anything else only at `-v 2` — the fast channels do not need it
and their output stays as it was. The threaded path is deliberately excluded: characters
land out of order there, and a partial value printed out of order is worse than none.

## 31. Every out-of-band callback was decrypted into garbage and dropped

`oast/interactsh.go`

`-t O` could not report a finding under any circumstances. Interactions arrived, were
decrypted with the wrong stream mode, failed `json.Unmarshal`, and were skipped by a bare
`continue`; `Poll` then returned `(nil, nil)`, which the caller reads as "the target stayed
quiet".

The plaintext told the story: `{"protocol":"dns` — one correct AES block — followed by
noise. interactsh sends `IV || AES-CTR(plaintext)` and the client used
`cipher.NewCFBDecrypter`. CFB's first block depends only on the IV, so it matches; after
that CFB feeds ciphertext through the block cipher while CTR counts, and the key streams
diverge permanently. Trying all four stream modes against a live interaction produced valid
JSON for exactly one of them, and the fix is `cipher.NewCTR`.

Two secondary faults kept it hidden and are fixed with it:

- `Poll` now reports `poll: N interaction(s) received but none could be decoded` instead of
  returning an empty result, so a broken client can never again impersonate a quiet target.
- `TestRegisterAndPoll`'s fake interactsh server encrypted with `NewCFBEncrypter` — the
  client's own wrong assumption, restated. Client and test agreed with each other and
  disagreed with the protocol, so the suite passed on a dead feature. The fake now uses
  CTR, and `crypto_test.go` pins the mode independently.

Found on LAB-30, where it turned a genuinely unanswerable question ("did the target call
back?") into a confident "no".

## 32. A silent OOB run could not be told apart from a broken OOB channel

`oast/interactsh.go`, `engine/engine.go`, `detection/oob.go`

`oob: no callback within 25s` has two opposite meanings — the target made no outbound
request, or nothing from this host can reach the collaborator — and the run gave no way to
tell which. The first is a result; the second is a failed experiment.

`Client.SelfTest` now runs once at startup: sqlex resolves a unique subdomain of its own
OOB domain and waits for that lookup to come back through the poll API. One DNS query buys
a readable run:

```
[INFO] OOB channel verified: a lookup from this host reached the collaborator
```

and when it fails, the finding message says `…and the channel self-test also failed —
result is inconclusive, not negative`.

Callbacks that carry none of the run's payload labels are now summarised as noise instead
of being reported as near-misses, with this run's own self-test lookups filtered out first
and the interactions themselves listed at `-v 2`. A shared collaborator domain attracts a
constant trickle of these — bare-domain probes from public resolvers, `_.<domain>` service
lookups — and treating them as evidence would manufacture findings.

## Regression tests

Each fix above has a test, so the behaviour is pinned rather than just currently
working:

| Package | Covers |
| --- | --- |
| `internal/utils` | header/cookie encoding on the default path, header newline escaping, JSON scalar validity, request-echo stripping, case-list round trip |
| `internal/enumeration` | offset rewriting per backend, Oracle's 1-based indexing, literal-vs-identifier substitution, shared row ordering |
| `internal/payloads` | template-level probe splitting, every error regex compiles under RE2 and matches a real error string |
| `internal/tamper` | tampering after a breakout quote, `--` comment introducer, function-call parentheses |
| `internal/session` | `Init` is idempotent and preserves stored results; a session file written before the prefix/suffix columns existed still opens and its finding still resumes |
| `internal/utils` (`booldecide_test.go`) | nearest-reference decision on a payload-reflecting page, both vector directions, refusal when the references are indistinguishable, and the ratio case's inability to decide inference |
| `internal/enumeration` (`--count`) | record-count payloads exist and resolve per backend |
| `internal/extract` | the nearest-reference decision engages only when page similarity is the sole discriminator |
| `cmd/sqlex` | Burp request parsing (CRLF, Host, cookies, Content-Length), bulk target parsing |
| `internal/utils` (echo stripping) | named-entity (`&apos;`) and numeric-entity echoes both stripped; `SameResponseEcho` matches the reference page through a reflected payload and still separates the true page from the false one |
| `internal/detection` (`errorbased_marker_test.go`) | a PostgreSQL parse error quoting the marker token is not evidence; a delimited marker in an MSSQL conversion error or a PostgreSQL cast error still is |
| `internal/utils` (`echomarker_test.go`) | the lab's truncated request echo is stripped, real DBMS output carrying the same marker is kept, and a payload with no marker literal is left untouched |
| `internal/extract` (`confirm_test.go`) | the equality-probe confirmation engages on a time vector and on no other vector type, so deterministic channels keep their request count |
| `internal/extract` (`progress_test.go`) | live progress narrates a time-based run at default verbosity and stays silent on the deterministic channels unless `-v 2` |
| `internal/oast` (`crypto_test.go`) | interactsh's AES-CTR stream round-trips, and the CFB misread that hid the bug is pinned: one correct block, then non-JSON |
| `internal/oast` (`interactsh_test.go`) | the fake interactsh server encrypts the way the real one does, so a client/protocol mismatch fails the suite instead of passing it |
| `internal/union` | padding width and `FROM DUAL` per backend, separator insertion for an empty break-out, comment-terminator detection, both ramps agreeing on a three-column target, the UNION ramp stopping at the first width that parses, and a non-SELECT target reporting nothing rather than the ceiling |

The pre-existing cookie and header tests passed throughout, because they call
`PrepareAttackRequest` with `skipURLEnc=true` and so never exercised the encoding
path that was broken. The new ones use the default.
