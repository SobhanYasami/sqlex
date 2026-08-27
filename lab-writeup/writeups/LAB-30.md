# LAB-30 — PortSwigger Web Security Academy, blind SQL injection with out-of-band interaction

**Target** `https://0a2300f4045eb30a804f0d5c004900cf.web-security-academy.net/`, `Cookie: TrackingId=…`
**Lab** "Blind SQL injection with out-of-band interaction"
**Objective** — "The SQL query is executed asynchronously and has no effect on the
application's response. However, you can trigger out-of-band interactions with an external
domain. To solve the lab, exploit the SQL injection vulnerability to cause a DNS lookup to
Burp Collaborator."
**Transcript** [`../transcripts/LAB-30-portswigger-oob-interaction.txt`](../transcripts/LAB-30-portswigger-oob-interaction.txt)
**Instance** ephemeral.
**Status: not solved.** The lab requires a callback to *Burp Collaborator*, and no
Collaborator domain was available on this machine (Burp Professional only). Every callback
sent to three independent public collaborators went unanswered by the target.

The lab was still worth running, because pointing sqlex at it uncovered the most serious
defect in the tree so far: **the out-of-band technique could never have worked.** Callbacks
were arriving and being thrown away undecoded, and the test suite was pinning the bug in
place.

## The injection point

The tracking cookie again, and this time the application gives back nothing at all —
`is-notsolved` on the lab header is the only state that ever changes.

```
TrackingId=DkIN9rJ3MW4TcjNT              200  11428B  0.89s
TrackingId=DkIN9rJ3MW4TcjNT'             200  11428B  0.59s
TrackingId=DkIN9rJ3MW4TcjNT''            200  11428B  0.59s
TrackingId=DkIN9rJ3MW4TcjNT' AND '1'='1  200  11428B  0.61s
```

No rows signal, no error text, no timing signal — the query is asynchronous, so even a
`PG_SLEEP`-shaped payload cannot move the clock. Out-of-band is the only channel, which is
what makes this lab the one that tests `-t O` honestly.

Two things about the cookie are worth recording, because they decide whether a payload
arrives intact:

| Cookie value | code | why |
| --- | --- | --- |
| `abc%zz` | **500** | the value is URL-decoded server-side, and `%zz` is not a valid escape |
| `abc%41` | 200 | decodes to `abcA` |
| `abc;x` | 200 | but the `;` ends the cookie — everything after it is a *different* cookie |

So an OOB payload has to be URL-encoded (`;` in `%remote;` will otherwise truncate it), and
a bare `%` will 500 the request rather than reach the database.

## Defect 31 — every OOB callback was silently discarded

First run, stock build:

```
[INFO] OOB domain: cowk8f4ysk0zlmconri9s143tm5elxtiv.oast.pro
[INFO] testing 'COOKIE' parameter 'TrackingId'
[WARNING] oob: no callback within 25s
[WARNING] parameter 'TrackingId' does not appear to be injectable
[STATS] 118 requests in 114.9s
```

Reasonable-looking. It is also what sqlex prints when the target is screaming down the
wire, because the client could not read a single interaction.

Isolating it took a five-line harness against the same client: register, resolve one
subdomain of the registered domain, poll.

```
domain: k3g1xeej1at5emhekzl5kwotet7tqikcz.oast.pro
lookup probe1.k3g1xeej1at5emhekzl5kwotet7tqikcz.oast.pro [178.128.212.209] <nil>
[oastdbg] poll id=k3g1xeej1at5emhekzl5 items=77 aeskey=344
poll 0: 0 interactions err=<nil>
```

**77 interactions came back and zero were reported.** The AES key decrypted (an RSA-OAEP
failure would have errored), so the payloads were being decrypted and then dropped. Adding
the plaintext to the debug output showed exactly where:

```
[oastdbg] unmarshal error: invalid character '\b' in string literal
plain[0:120]="{\"protocol\":\"dns\x9b\x1a\xd4Z/\xefDb…"
```

The first 16 bytes — `{"protocol":"dns` — are correct and everything after them is noise.
One correct AES block followed by garbage is the signature of a **stream-mode mismatch**:
interactsh sends `IV || AES-CTR(plaintext)`, and the client was reading it with
`cipher.NewCFBDecrypter`. CFB's first block only depends on the IV, so it matches; from the
second block on, CFB feeds ciphertext through the block cipher while CTR counts, and the
two key streams diverge for good.

Trying all four stream modes against a real interaction settled it in one run:

```
[oastdbg] mode=cfb-dec -> "{\"protocol\":\"dns\x9b\x1a\xd4Z/\xefDb…"
[oastdbg] mode=cfb-enc -> "{\"protocol\":\"dns\x84\xae\x13\x9a\xb3k…"
[oastdbg] mode=ofb     -> "{\"protocol\":\"dns\x90\xa6\xdd\xd0\xf1…"
[oastdbg] mode=ctr     -> "{\"protocol\":\"dns\",\"unique-id\":\"a30pqb3kbp5qskukxhpivxzvybh8x"
```

One character in `internal/oast/interactsh.go` — `NewCFBDecrypter` → `NewCTR` — and the
same harness reports 89 interactions.

Two things made this bug survivable for so long, and both are now fixed as well:

- **`Poll` swallowed the failures.** Undecodable items hit a bare `continue`, so a poll
  that received 77 unreadable interactions returned `(nil, nil)` — indistinguishable from a
  quiet target. It now returns
  `poll: N interaction(s) received but none could be decoded` when everything fails.
- **The test suite pinned the bug.** `TestRegisterAndPoll` stands up a fake interactsh
  server, and that fake encrypted with `NewCFBEncrypter` — the same wrong assumption as the
  client. Client and test agreed with each other and disagreed with interactsh, so the
  suite passed while the feature was dead. The fake now encrypts with CTR, and
  `crypto_test.go` pins the mode against a hand-built CTR stream plus the exact
  one-block-then-garbage shape of the CFB misread.

## Defect 32 — "no callback" did not distinguish "target stayed quiet" from "channel is broken"

The same run raises the question the old output could not answer: was the silence about the
target or about the network between sqlex and the collaborator? Those lead to opposite
conclusions and looked identical.

`Client.SelfTest` now runs once at startup: sqlex resolves a unique subdomain of its own
OOB domain and waits for that lookup to come back through the poll API. One DNS query,
and the whole run's silence becomes readable:

```
[INFO] OOB domain: ihjq1134en8860ykctidogf8zhajmv60g.oast.pro
[INFO] OOB channel verified: a lookup from this host reached the collaborator
```

If the self-test fails, the finding message says so instead of pretending to be a negative
result: `oob: no callback within 40s, and the channel self-test also failed — result is
inconclusive, not negative`.

Uncorrelated callbacks are now printed rather than counted, with two filters: this run's own
self-test lookups are excluded, and lookups of the *bare* collaborator domain are counted
separately as resolver noise — no payload sqlex sends targets the bare domain, and public
resolvers probe these domains constantly.

## The lab itself

With a working client, the run is finally meaningful:

```
[INFO] OOB domain: aj0m58vdm67kd6jkz8obgbq0vukwgr4ih.oast.pro
[INFO] OOB channel verified: a lookup from this host reached the collaborator
[INFO] testing 'COOKIE' parameter 'TrackingId'
[WARNING] oob: no callback carried a payload label within 25s (channel verified;
          41 unrelated lookup(s) of the collaborator domain ignored as noise, -v 2 lists them)
[WARNING] parameter 'TrackingId' does not appear to be injectable
[STATS] 118 requests in 98.2s
```

Those 41 lookups are what a shared collaborator domain always carries: bare-domain probes
from public resolvers, `_.<domain>` service queries, and the tail of sqlex's own channel
self-test. An intermediate build printed them as "uncorrelated callbacks", which reads like
a near miss; only a callback carrying one of the run's payload labels can have come from a
payload, so they are now summarised as noise and listed only at `-v 2`.

The same answer came back from every hand-driven attempt:

| Attempt | Channel | Result |
| --- | --- | --- |
| Oracle `XMLTYPE`/XXE (PortSwigger's own solution shape), URL-encoded | DNS + HTTP to `oast.site` | no callback |
| Same payload, `oast.fun` | DNS + HTTP | no callback |
| Same payload, `webhook.site` (HTTP, unique path) | HTTP | no callback |
| `UTL_INADDR.GET_HOST_ADDRESS`, `UTL_HTTP.REQUEST`, `DBMS_LDAP` | DNS / HTTP | no callback |
| PostgreSQL `COPY … TO PROGRAM`, `dblink_connect`; MySQL `LOAD_FILE` UNC | DNS | no callback |
| Concatenation (`'||(SELECT …)||'`), `AND`, and `UNION SELECT … FROM dual` breakouts | — | no callback |

Meanwhile a self-test lookup against each of those same three services registered within
seconds, so the collaborators and the local network were never the problem.

The remaining explanation the evidence supports is that **the lab environment does not let
the database reach an arbitrary external host** — consistent with the lab's own wording,
which does not say "an external domain of your choice" but "Burp Collaborator". Solving it
therefore needs a Collaborator payload, which is Burp Professional only and was not
available here. sqlex has the flag for exactly that workflow:

```sh
sqlex -u "https://…/" --cookie "TrackingId=…" -t O -b --threads 1 \
      --oast-domain <your-subdomain>.oastify.com
```

With `--oast-domain`, sqlex delivers the payload batch and reports which payloads went out;
correlation is done in Burp's Collaborator tab, because nothing but Burp can poll that
server.

## What this lab produced

| | |
| --- | --- |
| Lab solved | **no** — needs a Burp Collaborator domain |
| Defects found | 2 (31: OOB callbacks never decoded; 32: silence was unreadable) |
| Tests added | `internal/oast/crypto_test.go`, plus `TestRegisterAndPoll` corrected to the real protocol |
| Requests spent | 118 per scan × 4 scans, plus ~25 hand-driven probes |

The honest summary is that sqlex could not solve this lab and can now, for the first time,
actually report an out-of-band hit when one happens.
