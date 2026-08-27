# sqlex

[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.22+-00ADD8?style=flat-square&logo=go)](https://golang.org)

Advanced SQL injection detection and exploitation tool written in Go. Single static binary, no runtime dependencies, true concurrency via goroutine pools.

**→ [Full User Guide & Tool Chaining (nuclei, katana, ffuf, Burp)](docs/USERGUIDE.md)** · **[Changelog](CHANGELOG.md)**

**→ [Lab writeups](lab-writeup/README.md)** — 28 labs solved end to end with full
transcripts and ground-truth checks, plus a negative control and one unsolved target,
across eleven live PortSwigger Web Security Academy labs ([LAB-20](lab-writeup/writeups/LAB-20.md): Oracle, credential table dumped blind;
[LAB-21](lab-writeup/writeups/LAB-21.md): PostgreSQL, UNION column count;
[LAB-22](lab-writeup/writeups/LAB-22.md): PostgreSQL, UNION text column;
[LAB-23](lab-writeup/writeups/LAB-23.md): PostgreSQL, credentials read through a UNION in one
request; [LAB-24](lab-writeup/writeups/LAB-24.md): PostgreSQL, both fields through a single
string-compatible column; [LAB-25](lab-writeup/writeups/LAB-25.md): PostgreSQL, blind through
a tracking cookie with no error and no size signal; [LAB-26](lab-writeup/writeups/LAB-26.md):
PostgreSQL, visible DBMS errors through a tracking cookie whose query is truncated at 95
characters; [LAB-27](lab-writeup/writeups/LAB-27.md): PostgreSQL, blind with time delays,
solved by detection alone; [LAB-28](lab-writeup/writeups/LAB-28.md): PostgreSQL, credentials
read one character at a time off nothing but the clock; [LAB-29](lab-writeup/writeups/LAB-29.md):
an OS command injection target used as a negative control, where a clean "nothing found" is
the right answer; [LAB-30](lab-writeup/writeups/LAB-30.md): out-of-band, unsolved without a
Burp Collaborator domain, and the run that found `-t O` had never been able to read a
callback at all).

## Features

- **Techniques**: boolean-based blind · error-based · time-based blind · stacked queries · out-of-band (DNS/HTTP)
- **DBMS**: MySQL · Microsoft SQL Server · PostgreSQL · Oracle · Microsoft Access
- **WAF evasion**: 47 tamper scripts · WAF fingerprinting (20+ products) · `--auto-tamper` chain selection
- **Out-of-band**: built-in interactsh client (or Burp Collaborator) for fully-blind targets, with a channel self-test at startup so a silent run is never mistaken for a negative result
- **Second-order**: `--second-url` evaluates the response of a *different* endpoint
- **Anti-ban**: jittered pacing · exponential backoff on 403/429 · `Retry-After` · circuit breaker · client-IP rotation
- **Low false positives**: differential confirmation everywhere; error-based evidence is judged only on what the DBMS *computed*, so a payload the application echoes back — even truncated — is not mistaken for a result; time-based detection models endpoint latency noise and refuses to guess
- **Reporting**: JSONL findings · markdown report with a matched control request · curl PoC · pipeline exit codes
- **Tight targets**: `--max-payload-len` keeps every payload inside a target that truncates the statement it builds, with compact per-DBMS vectors to match
- **Extraction operators**: `>` (binary search) · `NOT BETWEEN` · `IN(…)` · `=` (linear)
- **Verified time-based extraction**: every character a time vector returns is re-checked with a direct equality probe, and a value that never confirms is reported as unverified rather than printed as data; slow runs narrate themselves as characters arrive
- **Enumeration**: banner · current user · current DB · hostname · databases · tables · columns · full table dump (CSV) — `-D` is optional and defaults to the database the connection is already on
- **UNION prep**: `--union-cols` counts the columns the vulnerable query returns, cross-checking a `UNION SELECT NULL,…` ramp against an `ORDER BY` ramp; `--union-char` finds which of them carries string data back into the response, and `--union-dump` reads a named table out through it in a single request
- **Session resumption**: SQLite-backed per-target session under `~/.sqlex/<host>/<hash>/`
- **Concurrency**: goroutine pool (`--threads N`) for parallel character extraction — with a warning when it is used on a time-based vector, where concurrent sleeps corrupt each other's timings
- **Injection points**: GET · POST · Cookie · HTTP headers · JSON body · XML body · multipart

## Installation

**One-liner** (requires Go 1.22+):

```sh
go install github.com/SobhanYasami/sqlex/cmd/sqlex@latest
```

**Specific version**:

```sh
go install github.com/SobhanYasami/sqlex/cmd/sqlex@v1.3.0
```

**From source**:

```sh
git clone https://github.com/SobhanYasami/sqlex.git
cd sqlex
go build -o sqlex ./cmd/sqlex/
```

## Quick Start

```sh
# Basic boolean-based detection
sqlex -u "http://target/page?id=1"

# Test POST parameter with error + boolean techniques
sqlex -u "http://target/login" -d "user=admin&pass=test" -t BE

# Force DBMS, enumerate databases
sqlex -u "http://target/page?id=1" --dbms MySQL --dbs

# Dump a specific table
sqlex -u "http://target/page?id=1" -D mydb -T users --dump

# Dump specific columns with row range
sqlex -u "http://target/page?id=1" -D mydb -T users -C "username,password" --start 1 --stop 50 --dump

# Load request from Burp file, use random User-Agent, 5 threads
sqlex -r request.txt --random-agent --threads 5 --dbs

# Target behind a WAF: fingerprint it and pick the tamper chain automatically
sqlex -u "http://target/page?id=1" --auto-tamper --stealth -b

# Fully blind: prove execution out-of-band via interactsh
sqlex -u "http://target/page?id=1" -t O -b

# Second-order: payload stored here, executed there
sqlex -u "http://target/profile/update?nick=bob" --second-url "http://target/profile" -t B -b

# Count the columns the query returns, before writing a UNION payload by hand
sqlex -u "http://target/filter?category=Gifts" -b --union-cols

# ...and find which of them can actually carry a string out
sqlex -u "http://target/filter?category=Gifts" -b --union-char

# ...then read another table through it — one request, not one per bit
sqlex -u "http://target/filter?category=Gifts" -b --union-dump -T users -C 'username,password'

# Machine-readable findings + submission-ready report
sqlex -u "http://target/page?id=1" -b --output-json findings.jsonl --report sqli.md

# Resume a previous session (automatic — session is per-target URL hash)
sqlex -u "http://target/page?id=1" --dump   # continues where it left off

# Flush session and start fresh
sqlex -u "http://target/page?id=1" --flush-session --dbs
```

## All Flags

### Target

| Flag | Short | Description |
| ------ | ------- | ----------- |
| `--url` | `-u` | Target URL |
| `--data` | `-d` | POST body data |
| `--cookie` | | HTTP Cookie header |
| `--headers` | `-H` | Extra headers (newline-separated `Key: Value`) |
| `--proxy` | | HTTP proxy (`http://127.0.0.1:8080`) |
| `--request-file` | `-r` | Load raw HTTP request from file (Burp-style) |
| `--bulk-file` | `-m` | File of target URLs to scan one per line |

### Detection

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ----------- |
| `--technique` | `-t` | `BT` | Techniques: `B`=boolean, `E`=error, `T`=time, `O`=out-of-band |
| `--dbms` | | | Force back-end DBMS |
| `--level` | | `1` | Test depth 1–5 |
| `--test-parameter` | | | Restrict to specific parameter name |
| `--prefix` | | | Payload prefix |
| `--suffix` | | | Payload suffix |
| `--string` | | | String present on true response |
| `--not-string` | | | String present on false response |
| `--code` | | | HTTP status code indicating true |
| `--text-only` | | | Compare text content only (ignore tags) |
| `--max-payload-len` | | `0` | Skip payloads longer than N characters (targets that truncate the query they build); `0` = no cap |

### Request Tuning

| Flag | Default | Description |
| ------ | --------- | ----------- |
| `--delay` | `0` | Seconds between requests |
| `--timeout` | `30` | Connection timeout (seconds) |
| `--time-sec` | `5` | Sleep duration for time-based payloads |
| `--retries` | `3` | Retry count on timeout |
| `--threads` | `1` | Parallel extraction goroutines |
| `--skip-urlencode` | | Skip URL-encoding payloads |
| `--safe-chars` | | Characters to exclude from URL encoding |
| `--random-agent` | | Random User-Agent header |
| `--mobile` | | Mobile User-Agent |
| `--follow-redirect` | | `true`/`false` to override redirect behaviour |
| `--force-ssl` | | Force HTTPS |

### Evasion

| Flag | Description |
| ------ | ----------- |
| `--tamper` | Comma-separated tamper scripts, applied in order |
| `--auto-tamper` | Pick the tamper chain from the detected WAF |
| `--list-tampers` | List all 47 tamper scripts and exit |
| `--identify-waf` | Fingerprint the WAF/IPS in front of the target |
| `--skip-waf` | Skip WAF fingerprinting |
| `--stealth` | Slow, jittered, IP-rotating pacing preset |
| `--delay-jitter` | Random extra delay (0–N seconds) per request |
| `--random-ip` | Spoof `X-Forwarded-For` and friends per request |

### Out-of-Band

| Flag | Default | Description |
| ------ | --------- | ----------- |
| `--oast-server` | public | Self-hosted interactsh server |
| `--oast-token` | | interactsh authorization token |
| `--oast-domain` | | Static collaborator domain (manual correlation) |
| `--oast-timeout` | `25` | Seconds to wait for a callback |

### Second-Order

| Flag | Description |
| ------ | ----------- |
| `--second-url` | URL fetched and evaluated after each injected request |

### Output

| Flag | Description |
| ------ | ----------- |
| `--output-json` | Append findings as JSON lines |
| `--report` | Write a submission-ready markdown report |
| `--time-samples` | Baseline samples for the latency noise model (default 3) |

Exit codes: `0` injection confirmed · `2` nothing found · `1` error.

### Optimisation

| Flag | Description |
| ------ | ----------- |
| `--fetch-using` | Force extraction operator: `greater` / `between` / `in` / `equal` |

### Session

| Flag | Description |
| ------ | ----------- |
| `--session-dir` | Override session directory path |
| `--flush-session` | Delete and recreate session for this target |
| `--fresh-queries` | Ignore cached extraction results, re-run queries |

### Enumeration

| Flag | Short | Description |
| ------ | ------- | ----------- |
| `--banner` | | Retrieve DBMS version banner |
| `--current-user` | | Current database user |
| `--current-db` | | Current database name |
| `--hostname` | | Database server hostname |
| `--dbs` | | List all databases |
| `--tables` | | List tables in `--db` |
| `--columns` | | List columns in `--db` / `--table` |
| `--dump` | | Dump rows from `--db` / `--table` |
| `--count` | | Row count only (no data) |
| `--db` | `-D` | Target database name |
| `--table` | `-T` | Target table name |
| `--col` | `-C` | Comma-separated column list |
| `--start` | | First row offset (1-based) |
| `--stop` | | Last row offset |
| `--union-cols` | | Column count of the vulnerable query (UNION attack step 1) |
| `--union-cols-max` | | Highest width both ramps probe (default 30) |
| `--union-char` | | Which columns carry string data (step 2; implies `--union-cols`) |
| `--union-value` | | Pin the probe string instead of a random token |
| `--union-dump` | | Read `-T`/`-C` out through the UNION in one request (step 3) |

### Misc

| Flag | Short | Description |
| ------ | ------- | ----------- |
| `--batch` | `-b` | Non-interactive mode (accept defaults) |
| `--verbose` | `-v` | Verbosity 0–6 (default 1) |

## Examples

### Full recon in one pass

```sh
sqlex -u "http://target/item?id=5" \
  --banner --current-user --current-db --hostname \
  --dbs --random-agent -b
```

### Dump via Burp request file through proxy

```sh
sqlex -r /tmp/req.txt \
  --proxy http://127.0.0.1:8080 \
  -D shopdb -T orders --dump \
  --threads 4 --batch
```

### JSON POST body injection

```sh
sqlex -u "http://api.target/search" \
  -d '{"query":"test"}' \
  -H "Content-Type: application/json" \
  -t B --current-db
```

### Custom injection marker in cookie

```sh
sqlex -u "http://target/dashboard" \
  --cookie "session=abc123*; lang=en" \
  --dbs
```

Placing `*` in a parameter value forces sqlex to test that specific location.

### Time-based on a blind endpoint

```sh
sqlex -u "http://target/track?uid=1" \
  -t T --dbms MySQL \
  --time-sec 6 --retries 5 \
  --current-db
```

## Session Files

Sessions live at `~/.sqlex/<hostname>/<md5[:8]>/`:

```
~/.sqlex/
└── target.example.com/
    └── a3f2c1b0/
        ├── session.sqlite   # injection fingerprint + partial extraction cache
        └── dump/
            └── mydb/
                └── users.csv
```

Re-running the same URL + data combination automatically resumes from where extraction stopped. Use `--flush-session` to start over.

## Architecture

```
cmd/sqlex/         CLI entry point (cobra)
internal/
  config/           Config + RunState structs
  engine/           Orchestration: injection → enumeration → reporting
  detection/        BasicCheck, CheckInjections (boolean/error/time/OOB), latency model
  tamper/           47 payload mutators for WAF evasion
  waf/              WAF/CDN fingerprinting + tamper chain suggestion
  oast/             interactsh client + DBMS out-of-band vectors
  throttle/         Jitter, adaptive backoff, circuit breaker, IP rotation
  report/           JSONL findings, curl PoC, markdown report
  dbms/             DBMS fingerprinting via boolean expression probes
  extract/          Character extraction: binary / between / in / linear search
  enumeration/      FetchBanner, FetchDBs, FetchTables, FetchColumns, DumpTable
  inject/           Parameter substitution → HTTP dispatch
  payloads/         Embedded payload JSON, render helpers, UA list
  request/          HTTP client + response type
  session/          SQLite WAL session (modernc.org/sqlite, pure Go)
  utils/            FilterHTML, SequenceRatio, CheckBooleanResponses, param parsing
```

## License

MIT — see [LICENSE](LICENSE).
