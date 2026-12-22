# webposture

[![CI](https://github.com/kbj804/webposture/actions/workflows/ci.yml/badge.svg)](https://github.com/kbj804/webposture/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/webposture?label=PyPI)](https://pypi.org/project/webposture/)
[![Python](https://img.shields.io/pypi/pyversions/webposture?label=Python)](https://pypi.org/project/webposture/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Check only what is yours.** An open source Python tool that checks web security and post-quantum (PQC) readiness, only for domains whose ownership you have verified, and writes a Korean report mapped to KISA and ISMS-P criteria.

[한국어](README.md)

> In a December 2026 survey, Censys found that 20.1% of internet-facing TLS services support post-quantum key exchange. In South Korea, the second-largest country by TLS services, it was 2.3%. ([Censys blog](https://censys.com/blog/how-ready-is-the-internet-for-the-post-quantum-transition/)) webposture tells you which side your own server is on.

## Quick start

With [uv](https://docs.astral.sh/uv/) there is nothing to install. Put your own domain in place of `example.com`.

```bash
uvx webposture verify start example.com   # shows the TXT record to add to DNS
uvx webposture verify check example.com   # checks the record and records the verification
uvx webposture scan example.com           # scans and writes report.md
```

The report lists each verdict with the value it rests on, the KISA and ISMS-P items, the three things to fix first, and configuration examples for nginx, Apache and Caddy. See the [sample report](docs/sample-report.md), which is made from a test fixture. Reports and command output are in Korean.

> **v0.1 is the first public release.** Verdicts were checked against test servers, but few real services have been scanned so far. If a result looks wrong, please open an [issue](https://github.com/kbj804/webposture/issues). What has not been verified yet is listed under [Known limitations](#known-limitations).

## What it does

1. **Verify ownership:** proves the domain is yours with a DNS TXT record. Unverified domains are refused.
2. **Check:** TLS configuration, security headers, cookies and post-quantum readiness, using only TLS handshakes and read-only GET requests.
3. **Report:** a Korean report that links each result to KISA check items and ISMS-P criteria, with configuration examples for nginx, Apache and Caddy.

## Principles

What webposture refuses to do is what makes it trustworthy.

- **No scanning of unverified domains.** There is no flag to skip verification.
- **No offensive testing.** No SQL injection or XSS payloads, no login attempts, no path brute forcing, no port scans.
- **No leaderboards of other people's sites.**
- **Not a substitute for a certification audit.** Reports are self-assessment material.

## Install

Python 3.11 or later.

```bash
uvx webposture --help            # run without installing
uv tool install webposture       # or install the command
pipx install webposture          # if you use pipx
```

From a checkout:

```bash
git clone https://github.com/kbj804/webposture.git
cd webposture
uv sync
uv run webposture --help
```

## Usage

```bash
webposture verify start example.com    # create a token and show the TXT record to add
webposture verify check example.com    # check DNS and record the verification
webposture scan example.com            # scan and write report.md
webposture scan example.com --format json -o -   # print JSON to stdout
webposture scan example.com --fail-under B       # exit 1 below grade B (for CI)
webposture domains                     # list verified domains
webposture explain TLS-07              # explain a check and how to fix it
```

### How a scan works

`webposture scan example.com` re-checks ownership, makes about 25 connections and writes `report.md`.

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
- HTTP requests carry a `webposture/<version>` User-Agent, and every request and TLS connection is listed in the report.
- Each scan is logged to `~/.webposture/audit.log` on your machine.
- When it is not sure, the verdict is "could not check", not "vulnerable". For example, if the first page answers 403, missing headers are not reported as failures.

See [docs/sample-report.md](docs/sample-report.md) for a report made from a test fixture.

### How ownership verification works

1. `webposture verify start example.com` prints a TXT record:

   ```text
   Name:  _webposture.example.com
   Value: webposture-verify=<SHA-256 of the token>
   ```

2. Add that record at your DNS provider.
3. `webposture verify check example.com` asks two public resolvers (Cloudflare and Google) over DNS over HTTPS. Both must return the expected value.
4. `webposture scan` re-checks the record every time it starts. Remove the record and scanning stops.

Good to know:

- Verification is per registrable domain (`example.com`, `example.co.kr`). Subdomains of a verified domain need no separate verification.
- The token is stored only on your machine (`~/.webposture/domains.json`). DNS carries only its SHA-256, so reading the public TXT record does not reveal the token. Nothing is sent to a webposture server; there is none.
- The resolvers cannot be changed with an option, and the lookup ignores proxy and certificate settings from the environment, so a fake resolver cannot pass verification. On a network that blocks DNS over HTTPS, verification and scanning do not work.
- Only hosts with public IP addresses are scanned. Private, loopback and link-local addresses are refused.
- webposture connects to whatever server the verified domain's DNS points at. Whether that server is yours is the responsibility of whoever manages the DNS. For a subdomain that points at someone else's servers (hosted services, CDNs), check that their terms allow testing first.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan finished and met the threshold |
| 1 | Scan finished but is below `--fail-under` |
| 2 | Domain not verified; nothing was scanned |
| 3 | Scan could not run (a network error or an unexpected error) |

## Checks

Eighteen checks, all decided from TLS handshakes and requests for the first page. The full list and the mapping to standards are in [`checks.yaml`](src/webposture/standards/checks.yaml).

| Family | Checks |
| --- | --- |
| TLS (7) | HTTPS redirect, protocol versions, weak cipher suites, forward secrecy, certificate validity, certificate key, HSTS |
| Headers (6) | CSP, MIME sniffing, clickjacking, referrer policy, server banner, CORS |
| Cookies (3) | Secure, HttpOnly, SameSite |
| Post-quantum (2) | Hybrid ML-KEM key exchange supported, hybrid preferred |

Each check is linked to web items of KISA's 2026 vulnerability assessment guide for critical information infrastructure (SN plaintext transmission, XS cross-site scripting, IL information leakage, CC cookie tampering) and to ISMS-P certification criteria. The KISA codes were checked against the guide itself and the ISMS-P numbers against KISA's certification criteria handbook (November 2023). Which check maps to which item is webposture's reading: a check that tests an item's own criterion carries the code, and a setting that only reduces the same risk is marked as related. None of this replaces an auditor's judgment.

## Post-quantum readiness

Hybrid ML-KEM key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) is detected without implementing ML-KEM: webposture offers one group in `supported_groups` with an empty `key_share`, which RFC 8446 allows, and a TLS 1.3 server that supports the group answers with a HelloRetryRequest naming it. The result does not depend on your local OpenSSL. This is tested against OpenSSL 3.5 servers started in several configurations, where the right answer is known (`tests/unit/test_tls_probes_local.py`). Five nginx 1.29 servers gave the same answers, and so did an OpenSSL 3.5.5 client ([tests/lab](tests/lab/README.md)).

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

For each failed check the report says what to do and gives configuration examples for nginx, Apache and Caddy. `webposture explain <check ID>` shows the same text. Checks that must be fixed in the application, such as cookie attributes and CORS, have no server example. The examples follow each server's official documentation. `tests/lab/test_examples.py` applies them to a running nginx, Apache and Caddy and scans again to see the checks turn green (done on nginx 1.24, Apache 2.4.58 and Caddy 2.6.2). The hybrid key exchange example was verified on nginx 1.29 with OpenSSL 3.5.5 (`tests/lab/test_lab.py`); the Apache and Caddy ones have not been tried on a running server yet.

## Use it from Claude

[`skills/webposture`](skills/webposture/SKILL.md) is an agent skill (written in Korean) that tells Claude Code and similar agents how to use webposture: confirm ownership, scan, summarize the result, and suggest the fix for your web server.

```bash
uv tool install webposture
git clone https://github.com/kbj804/webposture.git
mkdir -p ~/.claude/skills
cp -r webposture/skills/webposture ~/.claude/skills/
```

The skill also refuses unverified domains, and tells the agent not to fall back to other tools to scan them.

## Known limitations

What has not been verified is not described as verified. Still open in v0.1:

- **Few real services scanned.** Verdicts were checked against OpenSSL 3.5 servers and against nginx, Apache and Caddy in several configurations. One real domain, behind a CDN, has been run from ownership verification through to the report. Behind a firewall or CDN, expect more "could not check" results.
- **The hybrid key exchange examples** were verified on nginx 1.29 (OpenSSL 3.5.5) only. The Apache and Caddy examples need OpenSSL 3.5 or Caddy 2.10 and have not been tried on a running server yet.
- **A comparison with testssl.sh** has not been done. Probe results were compared with `openssl s_client` from OpenSSL 3.5.5 ([tests/lab](tests/lab/README.md)).
- **Only the first page is read.** Cookies set after a login and headers on other paths are not seen.
- **Behind a CDN**, the CDN's TLS configuration is measured, not the origin's. The report says so when it can tell.
- **Reports are in Korean only.**
- **The official ISMS-P notice** has not been compared directly; numbers and titles come from KISA's handbook.

## Roadmap

| Version | Scope | Status |
| --- | --- | --- |
| v0.1 | Ownership verification, 18 checks, readiness score, Korean report, per-server fixes, Claude skill | Released |
| v0.2 | MCP server, HTML report, exposure checks, DNS checks | Next |

Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Contributing

Bug reports, more fixes and configuration examples, and results from real servers are all welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) (Korean, with an English summary).

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

The structure and design rules are in [docs/architecture.md](docs/architecture.md) (Korean).

## Caveats

- Use webposture only on domains you own or are authorized to test.
- Being able to edit DNS is not the same as being authorized to test. A company domain may need separate approval from your security team.
- The report is an automated result, and automated checks miss things.
- This is not legal advice. Testing systems without authorization can be a crime, in Korea under the Network Act among others.

To report a vulnerability or misuse, see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
