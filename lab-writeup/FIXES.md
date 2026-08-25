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
| `internal/union` | padding width and `FROM DUAL` per backend, separator insertion for an empty break-out, comment-terminator detection, both ramps agreeing on a three-column target, the UNION ramp stopping at the first width that parses, and a non-SELECT target reporting nothing rather than the ceiling |

The pre-existing cookie and header tests passed throughout, because they call
`PrepareAttackRequest` with `skipURLEnc=true` and so never exercised the encoding
path that was broken. The new ones use the default.
