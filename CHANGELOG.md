# Changelog

All notable changes to sqlex are recorded here. Dates are release dates; the
lab that exposed each defect is named, and the full write-up lives in
[`lab-writeup/FIXES.md`](lab-writeup/FIXES.md).

## [1.3.0] — 2026-08-27

Five live PortSwigger Web Security Academy labs (LAB-26 … LAB-30) run end to
end. Two of the fixes below are silent-wrong-answer bugs: the tool reported a
confident result that was not true.

### Added

- `--max-payload-len N` — skip any payload longer than N characters, for targets
  that truncate the statement they build. Compact per-DBMS error vectors are
  chosen to fit (PostgreSQL: `AND 1=[INFERENCE]::INT`, ~10 characters of
  overhead instead of ~120). (LAB-26)
- `-D` is now optional: `--tables`, `--columns`, `--count` and `--dump` fall back
  to the database the connection is already on and print which one they picked.
  Previously the run exited 0 having asked the target nothing. (LAB-28)
- Character confirmation on time-based extraction. Every character a time vector
  returns is re-checked with a direct equality probe; a character that never
  confirms after three searches is still returned but flagged
  `[WARNING] character N ('c') could not be confirmed`. Costs one request per
  character, and only on `-t T`. (LAB-27)
- Live extraction progress. Sequential extraction prints the value as it arrives
  (`[INFO] current_db: publi (5/6)`), redrawn in place on a terminal and printed
  once per finished value when redirected. On by default for time vectors, at
  `-v 2` for everything else. (LAB-28)
- Out-of-band channel self-test. Before any payload is judged, sqlex resolves a
  unique subdomain of its own collaborator domain and confirms the lookup comes
  back, so a silent run reads as a fact about the target rather than about the
  network. (LAB-30)
- `--version` prints the version and exits.
- Warning when an enumeration starts on a time vector with `--threads > 1`:
  concurrent sleeps queue behind one another and corrupt every measurement.
  (LAB-27)

### Fixed

- **Out-of-band callbacks were decrypted with the wrong stream mode and silently
  dropped.** interactsh sends `IV || AES-CTR(plaintext)`; the client read it as
  CFB, which decodes exactly one correct block and then garbage, so every
  interaction failed `json.Unmarshal` and was skipped. `-t O` could never report
  a finding. The test suite's fake interactsh server encrypted with CFB too, so
  client and test agreed with each other and disagreed with the protocol.
  (LAB-30)
- `Poll` no longer returns "nothing happened" when interactions arrive and none
  of them can be decoded — a broken client can no longer impersonate a quiet
  target.
- A quoted fragment of the payload no longer counts as error-based evidence. A
  PostgreSQL parse error quoting the marker token (`syntax error at or near
  "r0oth3x49"`) was reported as a confirmed Microsoft SQL Server injection. The
  marker must now arrive fully delimited (`marker~value~END`). (LAB-26)
- An application that prints its own truncated failing statement no longer
  passes as DBMS output: markers preceded by a copy of the payload's own context
  are stripped before the evidence is judged. (LAB-26)
- `--count` and `--dump` work behind the compact cast vector: a numeric result is
  coerced to text so the cast still fails and prints, and the row dump falls back
  to an unordered form when `ORDER BY` does not fit the payload budget. (LAB-26)
- Mis-read characters on a time channel are no longer reported as data. (LAB-27)

### Changed

- Out-of-band callbacks that carry none of the run's payload labels are
  summarised as noise rather than reported as near-misses — a shared
  collaborator domain always carries bare-domain probes and `_.<domain>` service
  lookups — with the run's own self-test filtered out and the interactions
  listed at `-v 2`.

### Repository

- `LICENSE` added (MIT, matching the badge the README already carried).
- `CHANGELOG.md` (this file).
- `.github/workflows/ci.yml` — gofmt check, `go vet`, `go test ./... -race`,
  build, and a binary smoke check on every push and pull request.
- `go mod tidy`; the `go` directive is now `1.22`, which is the real minimum the
  code compiles under, instead of pinning the toolchain that happened to build
  it. README and the guide say 1.22+ to match.

### Documentation

- `docs/USERGUIDE.md`: error-based against a truncating target; time-based
  extraction reliability (`--threads 1`, sizing `--time-sec` off the printed
  baseline, character confirmation); reading a silent OOB run; what a clean
  result does and does not mean; optional `-D`.
- `lab-writeup/`: LAB-26 … LAB-30 write-ups and transcripts; defects 23-32 in
  `FIXES.md`.

## [1.2.0] and earlier

See `lab-writeup/FIXES.md` defects 1-22 and the git history: local lab suite
(LAB-01 … LAB-19), the first live Academy targets (LAB-20 … LAB-25), the UNION
attack steps (`--union-cols`, `--union-char`, `--union-dump`), session
resumption, tamper chain and WAF fingerprinting work.
