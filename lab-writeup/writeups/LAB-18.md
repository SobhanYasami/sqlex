# LAB-18 — Bulk scanning a target list (`-m`)

**Target** `labs/bulk-targets.txt`
**Transcript** [`../transcripts/LAB-18-bulk-scan.txt`](../transcripts/LAB-18-bulk-scan.txt)

```
http://127.0.0.1:8000/mysql/product?id=1
http://127.0.0.1:8000/pg/product?id=1
http://127.0.0.1:8081/Less-1/?id=1
http://127.0.0.1:8000/mysql/error?id=1
```

Four targets, three applications, two database engines, one invocation.

## The run

```sh
sqlex -m lab-writeup/labs/bulk-targets.txt -b --flush-session --threads 4 --current-db
```

## Result

```
[INFO] target 1/4: http://127.0.0.1:8000/mysql/product?id=1
[SUCCESS] 'id' is vulnerable
  Backend  : MySQL
[INFO] current database: 'shop'

[INFO] target 2/4: http://127.0.0.1:8000/pg/product?id=1
[SUCCESS] 'id' is vulnerable
  Backend  : PostgreSQL
[INFO] current database: 'public'

[INFO] target 3/4: http://127.0.0.1:8081/Less-1/?id=1
[SUCCESS] 'id' is vulnerable
  Backend  : MySQL
[INFO] current database: 'security'

[INFO] target 4/4: http://127.0.0.1:8000/mysql/error?id=1
[SUCCESS] 'id' is vulnerable
  Backend  : MySQL
[INFO] current database: 'shop'
```

Each target gets its own engine instance and its own session directory, so state
from one does not leak into the next; the DBMS is re-fingerprinted per target
rather than assumed from the first hit.

## Exit codes

The batch exits `0` if **any** target yielded a confirmed finding and `2` if none
did, which keeps the pipeline contract from single-target mode (`0` = found,
`2` = clean) usable from a shell:

```sh
sqlex -m targets.txt -b || echo "nothing found"
```

A target that errors is reported and skipped rather than aborting the batch; a
Ctrl-C stops the whole run.

## Defect this lab exposed

Like `-r`, `-m` was a declared flag that nothing consumed. The scan ran once
against an empty URL and reported a clean result:

```
[CRITICAL] no injectable parameters found
[STATS] 1 requests in 0.0s
```

A "clean" verdict from a target list that was never read is the worst possible
failure mode for this flag — it is indistinguishable from a real all-clear.
Implemented in `cmd/sqlex/main.go` ([FIXES.md #16](../FIXES.md)).
