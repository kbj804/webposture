# naecheck

**Check only what is yours.** An open source Python tool that checks web security and post-quantum (PQC) readiness, only for domains whose ownership you have verified, and writes a Korean report mapped to KISA and ISMS-P criteria.

[한국어](README.md)

> **Early development.** Domain ownership verification works today. Checks and reports are in progress; the first public release (v0.1) is planned for February 2027.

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
naecheck scan example.com            # scan and write a report (in progress)
naecheck domains                     # list verified domains
naecheck explain PQC-01              # explain a check
```

Verification asks two public resolvers (Cloudflare and Google) over DNS over HTTPS, and both must return the expected value. `scan` re-checks the record every time it starts.

| Exit code | Meaning |
| --- | --- |
| 0 | Scan finished and met the threshold |
| 1 | Scan finished but is below `--fail-under` |
| 2 | Domain not verified; nothing was scanned |
| 3 | Scan could not run (for example a network error) |

## License

[Apache-2.0](LICENSE)
