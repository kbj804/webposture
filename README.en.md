# naecheck

**Check only what is yours.** An open source Python tool that checks web security and post-quantum (PQC) readiness, only for domains whose ownership you have verified, and writes a Korean report mapped to KISA and ISMS-P criteria.

[한국어](README.md)

> **Early development.** Ownership verification, all 18 checks, the post-quantum readiness score, a Korean report with per-server fixes, and a Claude skill work today. naecheck is not on PyPI yet; the first public release (v0.1) is planned for February 2027.

The name is short for "내 것만 체크" (*nae geot-man check*), Korean for "check only mine".

## What it does

1. **Verify ownership:** proves the domain is yours with a DNS TXT record. Unverified domains are refused.
2. **Check:** TLS configuration, security headers, cookies and post-quantum readiness, using only TLS handshakes and read-only GET requests.
3. **Report:** a Korean report that links each result to KISA check items and ISMS-P criteria, with configuration examples for nginx, Apache and Caddy.

## Principles

What naecheck refuses to do is what makes it trustworthy.

- **No scanning of unverified domains.** There is no flag to skip verification.
- **No offensive testing.** No SQL injection or XSS payloads, no login attempts, no path brute forcing, no port scans.
- **No leaderboards of other people's sites.**
- **Not a substitute for a certification audit.** Reports are self-assessment material.

## What works today

| Feature | Status |
| --- | --- |
| DNS TXT ownership verification (`verify start`, `verify check`, `domains`) | Works |
| Refusing unverified domains (`scan`, exit code 2) | Works |
| HTTPS redirect, HSTS, six security headers, three cookie checks | Works |
| TLS versions, weak suites, forward secrecy, certificate checks | Works |
| Hybrid ML-KEM key exchange checks and readiness score | Works |
| Korean Markdown report, JSON output, `--fail-under` | Works |
| Fixes for nginx, Apache and Caddy (`explain` and the report) | Works |
| Audit log (`~/.naecheck/audit.log`) and request budget | Works |
| Claude skill ([`skills/naecheck`](skills/naecheck/SKILL.md)) | Works; not yet exercised end to end on a real domain |
| KISA and ISMS-P mapping | Checked against secondary sources; not yet against the original documents |

Reports and command output are in Korean. An English report is not planned for v0.1.

## Install

naecheck is not on PyPI yet. Run it from a checkout with [uv](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/kbj804/naecheck.git
cd naecheck
uv sync
uv run naecheck --help
```

From v0.1 the plan is a one-line `uvx naecheck`.

## Usage

```bash
naecheck verify start example.com    # create a token and show the TXT record to add
naecheck verify check example.com    # check DNS and record the verification
naecheck scan example.com            # scan and write report.md
naecheck scan example.com --format json -o -   # print JSON to stdout
naecheck scan example.com --fail-under B       # exit 1 below grade B (for CI)
naecheck domains                     # list verified domains
naecheck explain TLS-07              # explain a check and how to fix it
```

### How a scan works

`naecheck scan example.com` re-checks ownership, makes about 25 connections and writes `report.md`.

1. One request to `http://example.com/` to see whether it redirects to HTTPS.
2. One request to `https://example.com/` to read the response headers and cookie attributes of the first page. It follows up to three redirects on the same host.
3. One more request with an `Origin` header to see how CORS answers.
4. About fifteen TLS ClientHellos, each shaped to ask one question (a protocol version, weak suites, RSA key exchange, one key exchange group). It reads the server's first answer and hangs up.
5. One ordinary TLS handshake to check the certificate and its key.

What it keeps to:

- It connects only to the IP addresses that were checked during verification, and never follows a redirect to another host.
- It connects directly, without a proxy, so that it sees the server and not a proxy's view of it.
- It does not read response bodies. For cookies it keeps names and attributes, never values.
- A scan is limited to 100 connections and 5 per second.
- HTTP requests carry a `naecheck/<version>` User-Agent, and every request and TLS connection is listed in the report.
- Each scan is logged to `~/.naecheck/audit.log` on your machine.
- When it is not sure, the verdict is "could not check", not "vulnerable". For example, if the first page answers 403, missing headers are not reported as failures.

See [docs/sample-report.md](docs/sample-report.md) for a report made from a test fixture.

### How ownership verification works

1. `naecheck verify start example.com` prints a TXT record:

   ```text
   Name:  _naecheck.example.com
   Value: naecheck-verify=<token>
   ```

2. Add that record at your DNS provider.
3. `naecheck verify check example.com` asks two public resolvers (Cloudflare and Google) over DNS over HTTPS. Both must return the expected value.
4. `naecheck scan` re-checks the record every time it starts. Remove the record and scanning stops.

Good to know:

- Verification is per registrable domain (`example.com`, `example.co.kr`). Subdomains of a verified domain need no separate verification.
- The token is stored only on your machine (`~/.naecheck/domains.json`). Nothing is sent to a naecheck server; there is none.
- The resolvers cannot be changed with an option, so a fake resolver cannot pass verification.
- Only hosts with public IP addresses are scanned. Private, loopback and link-local addresses are refused.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan finished and met the threshold |
| 1 | Scan finished but is below `--fail-under` |
| 2 | Domain not verified; nothing was scanned |
| 3 | Scan could not run (for example a network error) |

## Checks

Eighteen checks, all decided from TLS handshakes and requests for the first page. The full list and the mapping to standards are in [`checks.yaml`](src/naecheck/standards/checks.yaml).

| Family | Checks |
| --- | --- |
| TLS (7) | HTTPS redirect, protocol versions, weak cipher suites, forward secrecy, certificate validity, certificate key, HSTS |
| Headers (6) | CSP, MIME sniffing, clickjacking, referrer policy, server banner, CORS |
| Cookies (3) | Secure, HttpOnly, SameSite |
| Post-quantum (2) | Hybrid ML-KEM key exchange supported, hybrid preferred |

Each check is linked to web items of KISA's vulnerability assessment guide for critical information infrastructure (SN plaintext transmission, XS cross-site scripting, IL information leakage, CC cookie tampering) and to ISMS-P certification criteria. The KISA codes and ISMS-P numbers were checked against secondary sources; the original KISA PDF and the official notice have not been compared directly yet, so the mapping version still says `draft`. The ISMS-P links are naecheck's reading and do not replace an auditor's judgment.

## Post-quantum readiness

Hybrid ML-KEM key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) is detected without implementing ML-KEM: naecheck offers one group in `supported_groups` with an empty `key_share`, which RFC 8446 allows, and a TLS 1.3 server that supports the group answers with a HelloRetryRequest naming it. The result does not depend on your local OpenSSL. This is tested against OpenSSL 3.5 servers started in several configurations, where the right answer is known (`tests/unit/test_tls_probes_local.py`).

The score is 0 to 100, with 60 points on key exchange, because "harvest now, decrypt later" attacks target key exchange. Without hybrid key exchange the best possible score is 50, which is grade C.

| Item | Points |
| --- | --- |
| TLS 1.3 supported | 10 |
| Hybrid key exchange supported (PQC-01) | 40 |
| Hybrid preferred (PQC-02) | 10 |
| TLS 1.0 and 1.1 disabled | 10 |
| RSA key exchange disabled | 10 |
| Weak cipher suites disabled | 5 |
| Certificate key length sufficient | 5 |
| Certificate lifetime of 100 days or less | 10 |

Grades are A (85 or more), B (70 or more), C (50 or more) and D. When an input could not be determined, no score is reported rather than a guessed one.

## Fixes

For each failed check the report says what to do and gives configuration examples for nginx, Apache and Caddy. `naecheck explain <check ID>` shows the same text. Checks that must be fixed in the application, such as cookie attributes and CORS, have no server example. The examples follow each server's official documentation. `tests/lab/test_examples.py` applies them to a running nginx, Apache and Caddy and scans again to see the checks turn green (done on nginx 1.24, Apache 2.4.58 and Caddy 2.6.2). The hybrid key exchange examples need OpenSSL 3.5 or Caddy 2.10 and have not been tried on a running server yet.

## Use it from Claude

[`skills/naecheck`](skills/naecheck/SKILL.md) is an agent skill (written in Korean) that tells Claude Code and similar agents how to use naecheck: confirm ownership, scan, summarize the result, and suggest the fix for your web server.

```bash
uv tool install .                     # install the naecheck command from the checkout
mkdir -p ~/.claude/skills
cp -r skills/naecheck ~/.claude/skills/
```

The skill also refuses unverified domains, and tells the agent not to fall back to other tools to scan them.

## Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| M0 | Repository skeleton, ownership gate, CLI, CI | Done |
| M1 | HTTP probe, header and cookie checks, first Markdown report | Done |
| M2 | TLS probes, readiness score, Docker test servers | Done (the Docker lab has not been run yet) |
| M3 | Korean report, standards mapping, per-server fixes, Claude skill, English README | Done (the original KISA PDF has not been compared yet) |
| v0.1 | PyPI release | Next, planned for February 2027 |
| v0.2 | MCP server, HTML report, exposure checks, DNS checks | |

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

The structure and design rules are in [docs/architecture.md](docs/architecture.md) (Korean).

## Caveats

- Use naecheck only on domains you own or are authorized to test.
- Being able to edit DNS is not the same as being authorized to test. A company domain may need separate approval from your security team.
- The report is an automated result, and automated checks miss things.

To report a vulnerability or misuse, see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
