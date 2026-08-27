# sqlex lab writeups

Labs 01-19 were solved with `sqlex` against a local target whose database contents
were known in advance, so each claim can be checked against ground truth rather
than taken on trust. Labs 20-30 are live PortSwigger Web Security Academy
targets with randomised schemas — LAB-29 excepted, which is an OS command injection
lab carried here as a negative control, and LAB-30, which was not solved — where the ground truth
is instead a hand-driven attack reading the same rows through a different
technique — a UNION query on the UNION labs, a whole-string equality probe against
the clock on the time-based ones. Full stdout for every run is in `transcripts/`,
one file per lab, captured verbatim from a single build — with two exceptions,
both named in their own headers: the LAB-21 instance
was torn down partway through a clean re-capture, so that transcript is the real
sequence of runs made while it was live, each labelled with the code state it was
made on; and the LAB-26 and LAB-27 runs had their tee'd logs written to a stale
scratchpad path and lost, so those two transcripts reproduce the run output as it
was read at the time inside reconstructed shell framing.

Solving them surfaced 32 defects in sqlex, several of which silently produced
*wrong* data rather than failing. Those are written up separately in
[FIXES.md](FIXES.md); the fixes are in the tree. Defects 1-17 were found on the
local labs and every transcript was regenerated after fixing them; 18-20 were
found on LAB-20 and 21-22 on LAB-21, and the local labs were re-run afterwards to
confirm they still produce the output stored here. LAB-22 and LAB-23 surfaced no
new defects; they added the second and third steps of the UNION attack instead.
LAB-24 needed no code at all — it is the case LAB-23's payload shape was general
for, run against a target that actually enforces it. LAB-25 needed none either:
it is a blind cookie target that the pre-existing inference path already covered. LAB-26
surfaced four (defects 23-26): two false positives that reported the wrong backend as
`confirmed`, and two failures to fit inside a target that truncates the query it builds.
LAB-29 is not a SQL injection lab at all — it is an OS command injection target
used as a negative control, and it surfaced nothing because sqlex correctly found
nothing. LAB-30 is the only lab here that was **not** solved — it needs a Burp
Collaborator domain — but it surfaced the worst defect in the set (31: every
out-of-band callback was decrypted with the wrong stream mode and silently
dropped, so `-t O` could never report a hit) along with 32. LAB-27 and LAB-28 are the same time-based channel and surfaced four more
(defects 27-30):
concurrent threads poisoning every timing measurement, a mis-read character reported as
data with no warning, `--dump` without `-D` exiting 0 having asked the target nothing, and
a half-hour extraction that printed nothing at all while it ran.

## Running the labs yourself

```sh
cd lab-writeup/labs
docker compose up -d            # MySQL 8.4, PostgreSQL 16, sqli-labs
python -m venv .venv && .venv/bin/pip install flask pymysql "psycopg[binary]"
.venv/bin/python vulnapp.py 8000
```

Targets:

| Target | Address | Purpose |
| --- | --- | --- |
| `vulnapp.py` | `127.0.0.1:8000` | Purpose-built app, one route per injection context |
| sqli-labs | `127.0.0.1:8081` | Third-party public labs (MySQL 5.5, PHP) |
| MySQL 8.4 | `127.0.0.1:33061` | Ground-truth checks (`root`/`labroot`) |
| PostgreSQL 16 | `127.0.0.1:54321` | Ground-truth checks (`lab`/`labpass`) |

`SQLEX_LAB_TRACE=<file>` makes `vulnapp.py` record the full injection context of
every request — useful for seeing exactly what went on the wire.

> The app is deliberately vulnerable and binds to localhost only. Do not expose it.

## Labs

| # | Lab | Technique / surface | Writeup |
| --- | --- | --- | --- |
| 01 | MySQL boolean-blind, GET | boolean-based blind, full enumeration + dump | [writeups/LAB-01.md](writeups/LAB-01.md) |
| 02 | MySQL error-based | error-based (GTID_SUBSET) | [writeups/LAB-02.md](writeups/LAB-02.md) |
| 03 | MySQL time-based | time-based blind, latency modelling | [writeups/LAB-03.md](writeups/LAB-03.md) |
| 04 | POST body | boolean-blind through a form field | [writeups/LAB-04.md](writeups/LAB-04.md) |
| 05 | Cookie | boolean-blind through a cookie | [writeups/LAB-05.md](writeups/LAB-05.md) |
| 06 | HTTP header | boolean-blind through `X-Client-Id` | [writeups/LAB-06.md](writeups/LAB-06.md) |
| 07 | JSON body | boolean-blind through a JSON field | [writeups/LAB-07.md](writeups/LAB-07.md) |
| 08 | WAF evasion | signature WAF, tamper chains, circuit breaker | [writeups/LAB-08.md](writeups/LAB-08.md) |
| 09 | Second-order | payload stored here, executed there | [writeups/LAB-09.md](writeups/LAB-09.md) |
| 10 | PostgreSQL boolean-blind | boolean-based blind, full enumeration + dump | [writeups/LAB-10.md](writeups/LAB-10.md) |
| 11 | PostgreSQL error-based | error-based (`CAST`/`CHR`) | [writeups/LAB-11.md](writeups/LAB-11.md) |
| 12 | PostgreSQL time-based | time-based blind (`PG_SLEEP`) | [writeups/LAB-12.md](writeups/LAB-12.md) |
| 13 | sqli-labs Less-1 | error/boolean, third-party lab | [writeups/LAB-13.md](writeups/LAB-13.md) |
| 14 | sqli-labs Less-8 | pure boolean-blind, row ranges | [writeups/LAB-14.md](writeups/LAB-14.md) |
| 15 | sqli-labs Less-9 | time-based blind, no visible difference | [writeups/LAB-15.md](writeups/LAB-15.md) |
| 16 | sqli-labs Less-11 | POST login form | [writeups/LAB-16.md](writeups/LAB-16.md) |
| 17 | Burp request file | `-r`, header/body preservation | [writeups/LAB-17.md](writeups/LAB-17.md) |
| 18 | Bulk scan | `-m`, mixed backends in one run | [writeups/LAB-18.md](writeups/LAB-18.md) |
| 19 | Session resumption | `--flush-session`, warm-run cost | [writeups/LAB-19.md](writeups/LAB-19.md) |
| 20 | PortSwigger Academy (Oracle) | live remote target, reflected payload, blind dump of the credential table | [writeups/LAB-20.md](writeups/LAB-20.md) |
| 21 | PortSwigger Academy (PostgreSQL) | live remote target, `--union-cols` column count, boolean fingerprint through a reflected page | [writeups/LAB-21.md](writeups/LAB-21.md) |
| 22 | PortSwigger Academy (PostgreSQL) | live remote target, `--union-char` text-column search, lab solved by the tool outright | [writeups/LAB-22.md](writeups/LAB-22.md) |
| 23 | PortSwigger Academy (PostgreSQL) | live remote target, `--union-dump` reads the credential table in one request; administrator login | [writeups/LAB-23.md](writeups/LAB-23.md) |
| 24 | PortSwigger Academy (PostgreSQL) | live remote target, only one string-compatible column; both fields through a single slot | [writeups/LAB-24.md](writeups/LAB-24.md) |
| 25 | PortSwigger Academy (PostgreSQL) | live remote target, blind through a tracking cookie, `--string` oracle, credentials inferred a bit at a time | [writeups/LAB-25.md](writeups/LAB-25.md) |
| 26 | PortSwigger Academy (PostgreSQL) | live remote target, visible DBMS errors through a tracking cookie, a 95-character query cap, `--max-payload-len`; administrator login | [writeups/LAB-26.md](writeups/LAB-26.md) |
| 27 | PortSwigger Academy (PostgreSQL) | live remote target, blind with time delays, no oracle but the clock; detection *is* the solve | [writeups/LAB-27.md](writeups/LAB-27.md) |
| 28 | PortSwigger Academy (PostgreSQL) | live remote target, credentials read character by character off `PG_SLEEP` timing; administrator login | [writeups/LAB-28.md](writeups/LAB-28.md) |
| 29 | PortSwigger Academy (OS command injection) | **not a SQLi lab** — negative control: solved by hand, sqlex correctly reports nothing on 483 requests | [writeups/LAB-29.md](writeups/LAB-29.md) |
| 30 | PortSwigger Academy (out-of-band) | **not solved** — needs a Burp Collaborator domain; found and fixed the OOB client's AES-CTR/CFB defect and made a silent OOB run readable | [writeups/LAB-30.md](writeups/LAB-30.md) |

## Not covered

**Microsoft SQL Server.** No instance was available. The payload set exists, and
the enumeration fixes cover its pagination and quoting forms, but it was never
exercised — treat it as untested. Oracle was untested until LAB-20, which now
covers it end to end (fingerprint, `all_tables`/`all_tab_columns` enumeration,
`ROWNUM` pagination, dump) against a real Oracle 11g XE.

**The rest of the PortSwigger Academy.** Only the eleven labs in LAB-20 through
LAB-30 were attempted. Labs whose flow needs a browser session were not.

**UNION as an extraction technique.** `--union-cols` (LAB-21), `--union-char`
(LAB-22) and `--union-dump` (LAB-23) are the three steps of a UNION attack, and
`--union-dump` reads a named table out in a single request. It is a separate path
from `-t`, which remains `B`/`E`/`T`/`O`: schema *enumeration* (`--dbs`,
`--tables`, `--columns`) is still inferential, so a UNION dump needs the table
and column names supplied or discovered blind first.

**Out-of-band (`-t O`).** Not exercised; it needs an external interactsh
callback, which is a network dependency the rest of the suite deliberately avoids.
