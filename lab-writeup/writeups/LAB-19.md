# LAB-19 — Session resumption and `--flush-session`

**Target** `http://127.0.0.1:8000/pg/product?id=1`
**Transcript** [`../transcripts/LAB-19-session-resumption.txt`](../transcripts/LAB-19-session-resumption.txt)

Blind extraction is expensive — LAB-10 spends thousands of requests to read a
table one character at a time. A run that is interrupted, rate-limited, or
blocked halfway must not start over: every request repeated is another entry in
someone's log and another chance to be cut off.

sqlex keeps a per-target SQLite session under
`~/.sqlex/<host>/<url-hash>/session.sqlite` holding the confirmed injection
fingerprint and every value extracted so far, checkpointed **per character**.

## The run

The same command three times, differing only in `--flush-session`. The
PostgreSQL banner is 88 characters, so the difference is unmistakable:

```sh
sqlex -u "http://127.0.0.1:8000/pg/product?id=1" -t B -b --flush-session --banner --current-user
sqlex -u "http://127.0.0.1:8000/pg/product?id=1" -t B -b               --banner --current-user
sqlex -u "http://127.0.0.1:8000/pg/product?id=1" -t B -b --flush-session --banner --current-user
```

## Result

| run | requests | wall |
| --- | --- | --- |
| cold (`--flush-session`) | 654 | 6.4s |
| warm (no flag) | **10** | 0.1s |
| cold again (`--flush-session`) | 654 | 6.2s |

All three print the identical banner and user:

```
[INFO] banner: 'PostgreSQL 16.14 on x86_64-pc-linux-musl, compiled by gcc (Alpine 15.2.0) 15.2.0, 64-bit'
[INFO] current user: 'lab'
```

The warm run's 10 requests are the re-validation of the stored injection
fingerprint — it confirms the target is still vulnerable rather than trusting the
session blindly — after which both values come straight from storage.

## Defect this lab exposed

None of this worked. The schema applied at startup began with:

```sql
DROP TABLE IF EXISTS tbl_payload;
DROP TABLE IF EXISTS storage;
```

and `Init` runs on **every** invocation, including the ones meant to resume. Each
run therefore destroyed the session it was about to read. Before the fix the
middle row of that table read 623 requests, exactly the same as a cold run.

The second consequence is subtler: `--flush-session` was a no-op. Its entire
purpose is to force a cold run, and every run was already cold, so the flag
appeared to work perfectly while doing nothing. That is why this went unnoticed —
both the feature and its opt-out looked correct from the outside, and only
counting requests across two runs shows otherwise ([FIXES.md #17](../FIXES.md)).

Every other lab in this suite passes `--flush-session`, so their transcripts
measure real extraction work rather than cache hits.
