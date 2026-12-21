# naecheck

**Check only what is yours.** An open source Python tool that checks web security and post-quantum (PQC) readiness, only for domains whose ownership you have verified, and writes a Korean report mapped to KISA and ISMS-P criteria.

[한국어](README.md)

> **Early development.** Ownership verification, all 18 checks, the post-quantum readiness score and the Korean Markdown report work today. The mapping to Korean standards is still a draft; the first public release (v0.1) is planned for February 2027.

## What it does

1. **Verify ownership:** proves the domain is yours with a DNS TXT record. Unverified domains are refused.
2. **Check:** TLS configuration, security headers, cookies and post-quantum readiness, using only a TLS handshake and read-only GET/HEAD requests.
3. **Report:** a Korean report that links each result to KISA check items and ISMS-P criteria.

## Principles

- **No scanning of unverified domains.** There is no flag to skip verification.
- **No offensive testing.** No SQL injection or XSS payloads, no login attempts, no path brute forcing, no port scans.
- **No leaderboards of other people's sites.**
- **Not a substitute for a certification audit.** Reports are self-assessment material.

## Try it

naecheck is not on PyPI yet. Run it from a checkout with [uv](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/kbj804/naecheck.git
cd naecheck
uv sync
uv run naecheck --help
```

```bash
naecheck verify start example.com    # create a token and show the TXT record to add
naecheck verify check example.com    # check DNS and record the verification
naecheck scan example.com            # scan and write report.md
naecheck scan example.com --format json -o -   # print JSON to stdout
naecheck domains                     # list verified domains
naecheck explain TLS-07              # explain a check and how to fix it
```

A scan makes about 25 connections. It sends a handful of read-only GET requests: one to `http://`, one to `https://` (following up to three redirects on the same host), and one more with an `Origin` header to see how CORS answers. It then sends about fifteen TLS ClientHellos, each shaped to ask one question (a protocol version, weak suites, RSA key exchange, one key exchange group), reads the server's first answer and hangs up, and finishes with one ordinary handshake to check the certificate. It connects directly, without a proxy, and only to the IP addresses that were checked during verification, never follows a redirect to another host, does not read response bodies and does not store cookie values. A scan is limited to 100 connections and 5 per second, identifies itself with a `naecheck/<version>` User-Agent, lists every request it sent in the report, and logs each scan to `~/.naecheck/audit.log` on your machine. See [docs/sample-report.md](docs/sample-report.md) for a report made from a test fixture.

Verification asks two public resolvers (Cloudflare and Google) over DNS over HTTPS, and both must return the expected value. `scan` re-checks the record every time it starts.

| Exit code | Meaning |
| --- | --- |
| 0 | Scan finished and met the threshold |
| 1 | Scan finished but is below `--fail-under` |
| 2 | Domain not verified; nothing was scanned |
| 3 | Scan could not run (for example a network error) |

## Post-quantum readiness

Hybrid ML-KEM key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) is detected without implementing ML-KEM: naecheck offers one group in `supported_groups` with an empty `key_share`, which RFC 8446 allows, and a TLS 1.3 server that supports the group answers with a HelloRetryRequest naming it. The result does not depend on your local OpenSSL. The score is 0 to 100, with 60 points on key exchange, and is not reported at all when an input could not be determined. `--fail-under B` makes the command exit with 1 below grade B, for CI.

## License

[Apache-2.0](LICENSE)
