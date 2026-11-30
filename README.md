# BBKit

[![CI](https://img.shields.io/github/actions/workflow/status/heluvaa/bbkit/ci.yml?branch=main&label=CI&logo=github)](https://github.com/heluvaa/bbkit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/heluvaa/bbkit?color=orange&logo=github)](https://github.com/heluvaa/bbkit/releases)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-44-brightgreen)](tests/test_bbkit.py)

**A bug bounty findings tracker that refuses to let you file a bad report.**

Most bounty tooling helps you *find* things. BBKit solves the other half: it stops
a finding from becoming a report until it actually earns one. Every finding is
scored against four gates, and the report generator is hard-wired to refuse when
any gate fails. There is no `--force`.

```
$ bbkit add "IDOR leaks email" --asset ... --bounty-eligible
                              Gate evaluation
┏━━━┳━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ # ┃ Gate      ┃ Result ┃ Reason                                            ┃
┡━━━╇━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 1 │ reachable │  PASS  │ reachable, status 200                             │
│ 2 │ sensitive │  PASS  │ sensitive data present: email address             │
│ 3 │ impact    │  PASS  │ impact stated and proved: Attacker can read ...   │
│ 4 │ in_scope  │  PASS  │ in scope: Acme / api.target.tld                   │
└───┴───────────┴────────┴───────────────────────────────────────────────────┘
  REPORTABLE - severity MEDIUM
```

## Why four gates

Bounty programs reject findings for the same handful of reasons: the path returns
a version header but no data, CORS reflects an origin but there are no credentials,
`/robots.txt` exists, an OpenAPI spec is public, or the asset was never in scope.
Each of those scored as a "finding" in a tracker, then burned a submission slot.

The gates make those failures visible *before* you write the report:

| # | Gate | Question | Fails when |
|---|---|---|---|
| 1 | **reachable** | Is it actually open? | No request recorded, no literal status code, a 5xx, a 401/403 with no session declared, or auth needed but the role is unnamed |
| 2 | **sensitive** | Is the data actually sensitive? | No recognisable marker (email, JWT, hash, key, tenant data). `robots.txt`, sitemaps, Swagger with no data, and version headers are rejected by name |
| 3 | **impact** | Can an attacker do something that matters? | No proof request, or the sentence describes existence ("the file exists") instead of a capability |
| 4 | **in_scope** | Is the asset listed and bounty-eligible? | No program, no scope asset, or `bounty_eligible` is false |

A finding failing **one** gate is filed as `info` and the report generator
refuses to produce a draft. A downgraded truthful finding costs nothing. An
inflated one costs credibility and signal ratio.

## Install

```bash
git clone https://github.com/heluvaa/bbkit.git
cd bbkit
pip install -e ".[dev]"
```

Python 3.10+. Only depends on `typer` and `rich`.

## Usage

### Record a finding

```bash
bbkit add "IDOR on /api/v1/users/{id}" \
  --asset "https://api.target.tld/api/v1/users/1002" \
  --class idor \
  --request "GET /api/v1/users/1002 HTTP/1.1" \
  --status 200 \
  --headers "Content-Type: application/json" \
  --body '{"id":1002,"email":"victim@example.com","role":"user"}' \
  --leaks "email address and role of any user" \
  --impact "Attacker can read the email of every user by incrementing the id" \
  --impact-proof "GET /api/v1/users/1003 returns a different user's email" \
  --program Acme \
  --scope-asset api.target.tld \
  --bounty-eligible
```

The gate table prints immediately. Read a large body from disk with
`--body-file response.json`.

### Generate the report

```bash
bbkit report 1                 # refused if any gate fails (exit code 2)
bbkit report 1 --out report.md
```

When a gate fails:

```
╭───────────────── No report draft produced ─────────────────╮
│ REFUSED                                                    │
│                                                            │
│ finding fails 2 gate(s): gate 2 (sensitive): no            │
│ recognisable sensitive marker ...; gate 3 (impact): 'The   │
│ file exists' describes existence, not impact.              │
╰────────────────────────────────────────────────────────────╯
```

### Track your signal ratio

```bash
bbkit stats
```

```
Total findings: 12
Reportable:     3
Info:           9
Signal ratio:  25.0% (reportable / total)
```

This is the number that matters. If most of what you record fails the gates,
the recording process is too loose, not the gates too strict.

### Everything else

| Command | Purpose |
|---|---|
| `bbkit gates` | Explain the four gates |
| `bbkit list --only reportable` | Filter by verdict (`reportable`/`info`/`incomplete`) |
| `bbkit list --program Acme` | Filter by program |
| `bbkit gate <id>` | Re-evaluate a stored finding |
| `bbkit show <id>` | Full record as JSON |
| `bbkit export findings.json` | Everything, with gate results and stats |

State lives in SQLite (`--db` or `$BBKIT_DB`, default `bbkit.db`), so a hunt
across several sessions resumes where it stopped.

## Design notes

- **Severity follows evidence, not labels.** The severity is computed from the
  gates: any failed gate forces `info`, a private key or live secret in the body
  forces `critical`, and a demonstrated data read tops out at `medium` unless the
  leaked value is account-takeover grade (JWT, session id).
- **The refusal is structural.** `build_report()` raises `GateFailure`; the CLI
  turns that into exit code 2. There is no environment variable or flag that
  makes it skip the check, so a script cannot accidentally produce a report for
  an unproven finding.
- **Evidence round-trips.** Request, headers and body are stored with the finding,
  so re-evaluating a week later sees the same evidence the first run did.
- **Conservative by default.** Sitemaps, docs, marketing JSON and version headers
  are explicitly rejected by gate 2, because each of these is the most common
  self-inflicted N/A.

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```

43 tests covering every gate's pass and fail path, the severity ladder, report
refusal, store round-trips and schema migration.

## Legal

This is a workflow tool. It does not scan, exploit or contact anything. Use it on
programs you are authorised to test under their published policy.

## License

MIT - see [LICENSE](LICENSE).
