# LAB-27 — PortSwigger Web Security Academy, blind SQL injection with time delays

**Target** `https://0ab2007f0322a723805b58ec002900dd.web-security-academy.net/`, `Cookie: TrackingId=…`
**Lab** "Blind SQL injection with time delays"
**Objective** — "The results of the SQL query are not returned, and the application does
not respond any differently based on whether the query returns any rows or causes an
error. However, since the query is executed synchronously, it is possible to trigger
conditional time delays to infer information. To solve the lab, exploit the SQL injection
vulnerability to cause a 10 second delay."
Backend: **PostgreSQL**.
**Transcript** [`../transcripts/LAB-27-portswigger-time-delays.txt`](../transcripts/LAB-27-portswigger-time-delays.txt)
**Instance** ephemeral, and it expired part-way through the follow-up work; see
"What the follow-up run cost" below.

This is the only lab in the set where the **solve condition is the detection step**. There
is nothing to read out: the lab is marked solved the moment one response is held open for
ten seconds. So this lab tests exactly one thing — whether sqlex's time-based detector
fires on a real target, on the first cold run, without hints.

It did, with no code change. What the lab *did* break was everything after detection, and
that produced two fixes.

## The injection point

Every response is identical whatever the cookie says: same status, same length, same body.
`TrackingId=x'`, `TrackingId=x''`, `TrackingId=x' AND '1'='2` — all 200, all the same page.
There is no boolean oracle and no error surface. The only observable left is the clock.

## The run that solved it

```sh
sqlex -u "https://…/" --cookie "TrackingId=…" -t T -b --flush-session \
      --time-sec 10 --threads 1
```

`-t T` restricts to the time technique (the boolean tests are guaranteed to be silent
here, so they are only wasted requests), `--time-sec 10` is the lab's own number, and
`--threads 1` matters for a reason the next section explains.

```
[INFO] testing 'COOKIE' parameter 'TrackingId'
[SUCCESS] 'TrackingId' is vulnerable
  Backend  : PostgreSQL
  Technique: time-based blind
  Title    : PostgreSQL > 8.1 AND time-based blind (comment)
  Payload  : ' AND 4564=(SELECT 4564 FROM PG_SLEEP(10))--
  Evidence : baseline mean=1.41s stddev=0.46s threshold=9.40s; sleep(0) avg 1.09s,
             sleep(10) 11.61s, sleep(20) 21.13s — delay scales with the injected value

[STATS] 118 requests in 225.1s
```

The lab page then carries `widgetcontainer-lab-status is-solved` and the
"Congratulations, you solved the lab!" banner. The delay itself is the solve.

## Why the evidence line is built the way it is

A slow response is not evidence. Networks are slow at random, and this target sits behind
a proxy with a ~1.4 s mean and a 0.46 s standard deviation, so a single 11-second response
proves nothing on its own. sqlex confirms a time vector in three parts, all of which are
printed:

1. **A modelled baseline.** `--time-samples` (3 by default) unpayloaded requests give the
   mean and standard deviation; the decision threshold is derived from both, not from a
   fixed constant. Here `mean=1.41s stddev=0.46s` gave `threshold=9.40s`, i.e. a response
   has to be nearly 8 s beyond the noise floor before it counts.
2. **A zero-delay control.** The same payload with `PG_SLEEP(0)` must come back *below*
   the threshold — 1.09 s. This is what separates "the injection delayed it" from "this
   request was slow".
3. **Scaling.** `PG_SLEEP(10)` → 11.61 s and `PG_SLEEP(20)` → 21.13 s. The response time
   tracks the number in the payload, which no amount of network jitter reproduces.

That third check is the one that makes the finding trustworthy, and it is why the run
costs 118 requests rather than 3: each candidate prefix/suffix pair is probed, and the
survivor is then put through the control and the two scaling samples.

## What the follow-up run cost — and the two defects it exposed

The lab is solved at detection, but a time vector is only useful if it can also *read*.
So the same target was pushed further, `--current-user --current-db --banner`, to see the
inference path work on a live channel. That is where it went wrong.

### Defect A — concurrent sleeps inflate each other

Run with the default thread count, individual probes started measuring 30 s, 54.8 s for a
2-second sleep. The target serialises sleeping queries: while one request is parked inside
`PG_SLEEP`, the next one queues behind it and inherits the wait. Every timing measurement
in an overlapping batch is then contaminated, and the inference reads garbage — not
randomly, but *systematically*, because the contamination looks exactly like a "true"
answer.

Hand-checking the target needed ~15 s of drain time between requests before the timings
were stable again.

sqlex now refuses to let that happen silently: starting an enumeration on a time vector
with `--threads > 1` prints

```
[WARNING] --threads N with a time-based vector: concurrent sleeps inflate each other's
timing and corrupt inference; --threads 1 is the reliable setting
```

### Defect B — a mis-read character was reported as data

`--current-db` came back as `publtc`. The real value is `public`. One character —
position 5, `i` (0x69) → `t` (0x74) — was wrong, and nothing in the output suggested it.

Ground truth, taken by hand with 15 s gaps so no two sleeps overlapped:

```
' AND (SELECT CASE WHEN (CURRENT_SCHEMA()::text='public') THEN PG_SLEEP(5) ELSE PG_SLEEP(0) END)::text=''--   → 5.6s   (true)
' AND (SELECT CASE WHEN (SUBSTR(CURRENT_SCHEMA()::text,5,1)='i') THEN PG_SLEEP(5) ELSE PG_SLEEP(0) END)::text=''--  → 5.6s   (true)
```

So the database answered `i` correctly when asked directly; the binary **search** got it
wrong. That is the failure mode a time channel produces: the search walks a range with one
probe per bit, and a single contaminated probe sends the walk down the wrong half. Every
subsequent probe in that character is answered consistently with the wrong half, so the
result is a plausible-looking character rather than an obvious error. On a boolean or
error channel the same walk is deterministic and this cannot happen.

The fix is verification, not a better threshold. `internal/extract/confirm.go` adds an
**equality probe** after every character a time-based search returns: having concluded the
character at position *n* is `c`, sqlex asks the target directly whether position *n*
equals `c`, and only accepts the character if that probe delays too. A failed confirmation
re-runs the search (up to `charResearchAttempts = 2`); if it still cannot be confirmed,
the character is returned but flagged:

```
[WARNING] character 5 ('t') could not be confirmed after 3 searches; the value may be wrong
```

Cost: one extra request per character, only on `time_vector` (`needsCharConfirmation`
returns false for every other vector type, so the boolean and error paths are untouched).
For a channel where one bad probe silently corrupts a value, one request per character is
cheap.

### Why the fix is not verified on *this* lab

The instance expired before the fixed build could be re-run against it — sleeps stopped
firing entirely, then the homepage started returning `code=000`. The fix was therefore
carried forward and verified end to end on the next lab in the set,
[LAB-28](LAB-28.md), which is the same time channel with an actual value to read.

## What this lab did *not* need

No `--dbms`. No `--prefix`/`--suffix`. No `--level`, no tampering, no `--string`, no
`--code`. The cookie value was passed through unchanged. Detection picked PostgreSQL and
the comment-terminated `AND` form on its own.

## Cost

| Step | Requests | Wall time |
| --- | --- | --- |
| Detection (solves the lab) | 118 | 225.1 s |

225 s for 118 requests is 1.9 s per request on average, on a channel where the successful
probes are *deliberately* 10 and 20 seconds long. That is the price of a time-based
technique, and it is why `-t T` should be the last technique tried rather than the first
one reached for.
