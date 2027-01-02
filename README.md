# webposture

[![CI](https://github.com/kbj804/webposture/actions/workflows/ci.yml/badge.svg)](https://github.com/kbj804/webposture/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/webposture?label=PyPI)](https://pypi.org/project/webposture/)
[![Python](https://img.shields.io/pypi/pyversions/webposture?label=Python)](https://pypi.org/project/webposture/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/kbj804/webposture/blob/main/LICENSE)

English | [한국어](https://github.com/kbj804/webposture/blob/main/README.ko.md)

webposture is an open source Python tool that checks only domains whose ownership you have verified. It checks web security settings and post-quantum (PQC) readiness, and writes a report, in English or Korean, that maps the results to KISA and ISMS-P criteria. Beyond the web checks, it also audits a server's own configuration — the Unix, Windows, DBMS and network-device chapters of the KISA guide — from files on the machine, sending no network request.

The project's site, with the checks explained and a rendered example report, is at [webposture.aloui.kr](https://webposture.aloui.kr).

![Example of the output of webposture scan and a summary of its report](https://raw.githubusercontent.com/kbj804/webposture/main/docs/assets/scan-example.svg)

## Try it without a domain

A full `scan` checks only a domain whose ownership you have verified, but several commands need no domain and no setup:

- `uvx webposture demo` — print a full example report to the terminal. It is built from mock responses used in tests, so it is not the result of scanning a real site; add `--format html -o demo.html` for the HTML version. This is the quickest way to see what a report looks like.
- `uvx webposture explain TLS-07` — print a check's criterion and the KISA and ISMS-P items it maps to (any machine).
- `uvx webposture audit` — on a Linux host, judge that machine's operating-system settings against the KISA Unix server items, read-only and with no network request.
- `uvx webposture net-audit running-config.txt` — judge a saved network-device configuration (a Cisco IOS `show running-config`).

To see a finished report before installing, run `uvx webposture demo`, or open the [rendered example report](https://webposture.aloui.kr/en/sample-report).

## What a scan produces

`webposture scan` prints a one-line summary and writes a report in Markdown, JSON or HTML. The picture above and the excerpts below come from the [sample report](https://github.com/kbj804/webposture/blob/main/docs/sample-report.md) ([Korean version](https://github.com/kbj804/webposture/blob/main/docs/sample-report.ko.md)). The sample is generated from mock responses used in tests and is not the result of scanning a real site.

```text
$ webposture scan www.example.com
Scan of www.example.com finished. Fail 13 (High 1, Medium 5, Low 7), pass 10, could not check 0, not applicable 2. Post-quantum readiness: 40 points (grade D).
Report: report.md
```

The report answers four questions.

**What was found?** Each of the 25 checks gets a verdict, the observed value, and the KISA and ISMS-P items it maps to. Four of the 25 rows:

<!-- sample-report:begin -->

| ID | Check | Verdict | Severity | Observed | KISA | ISMS-P |
| --- | --- | --- | --- | --- | --- | --- |
| TLS-02 | Protocol versions | Pass | High | Accepted versions: TLS 1.2, TLS 1.3. | WEB-20 (related), SN (related) | 2.7.1 |
| TLS-07 | HSTS | Fail | Medium | max-age is 86400 seconds (about 1 day), which is less than six months (180 days). | SN (related) | 2.10.3 |
| HDR-05 | Server banner | Fail | Low | The response headers expose a version: `server: nginx/1.24.0`. | WEB-16, IL | 2.10.3 |
| PQC-01 | Hybrid key exchange | Fail | High | No hybrid group is supported. Supported classical groups: x25519, secp256r1, secp384r1. |  | 2.7.1 |

<!-- sample-report:end -->

**What should be fixed first?** The three failed checks of the highest severity, each with the action to take.

<!-- sample-report:begin -->

1. [PQC-01] Hybrid key exchange (severity High): No hybrid group is supported. Supported classical groups: x25519, secp256r1, secp384r1.
   Enable a hybrid ML-KEM group (X25519MLKEM768) for TLS 1.3 key exchange. nginx and Apache need OpenSSL 3.5 or later, and Caddy needs 2.10 or later.
2. [TLS-04] Forward secrecy (severity Medium): RSA key exchange suites are accepted: `TLS_RSA_WITH_AES_128_GCM_SHA256`.
   Disable RSA key exchange suites and keep only ECDHE key exchange suites.
3. [TLS-07] HSTS (severity Medium): max-age is 86400 seconds (about 1 day), which is less than six months (180 days).
   Add the Strict-Transport-Security header to HTTPS responses with a max-age of six months or more.

<!-- sample-report:end -->

**How is it fixed?** Each failed check that is fixed in the server configuration has examples for nginx, Apache and Caddy. The nginx example for the HSTS finding above:

<!-- sample-report:begin -->

```nginx
add_header Strict-Transport-Security "max-age=31536000" always;
```

<!-- sample-report:end -->

**How ready is the server for post-quantum cryptography?** A score from 0 to 100 with the points earned per item, followed in the report by a table of the key exchange groups the server accepts.

<!-- sample-report:begin -->

| Item | Points | Earned |
| --- | --- | --- |
| TLS 1.3 supported | 10 | 10 |
| Hybrid key exchange supported (PQC-01) | 40 | 0 |
| Hybrid preferred (PQC-02) | 10 | 0 |
| TLS 1.0 and 1.1 disabled (TLS-02) | 10 | 10 |
| RSA key exchange disabled (TLS-04) | 10 | 0 |
| Weak cipher suites disabled (TLS-03) | 5 | 5 |
| Certificate key length sufficient (TLS-06) | 5 | 5 |
| Certificate lifetime of 100 days or less | 10 | 10 |
| Total | 100 | 40 |

<!-- sample-report:end -->

The appendix of the report lists every request that was sent, the method with its limits, and the criteria behind the verdicts. `--format json` writes the same result with language-neutral codes, for use in scripts. `--format html` writes it as one HTML file laid out as a check result document: the results by KISA guide item and by ISMS-P control, the observed values behind each verdict, a remediation plan to fill in and, with `--baseline`, a comparison with an earlier scan ([docs/html-report.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.md)). What to do with the result is described under [Use cases](#use-cases).

## Background

A December 2026 Censys survey found that 2.3% of the roughly 15.19 million TLS services in South Korea support post-quantum key exchange. Worldwide the figure is 20.1%. ([Censys blog](https://censys.com/blog/how-ready-is-the-internet-for-the-post-quantum-transition/)) webposture was written to check where a running service stands.

## Quick start

With [uv](https://docs.astral.sh/uv/) installed there is nothing else to install. Put the domain to check in place of `example.com`.

```bash
uvx webposture verify start example.com   # prints the TXT record to add to DNS
uvx webposture verify check example.com   # checks the record and records the verification
uvx webposture scan example.com           # scans and writes report.md
```

The output of the last command and the content of the report are shown under [What a scan produces](#what-a-scan-produces).

webposture is at an early stage (0.x). The verdict logic was checked against test servers, but few real services have been scanned so far. If a result is not what you expect, please open an [issue](https://github.com/kbj804/webposture/issues). What has not been verified is listed under [Known limitations](#known-limitations).

## Use cases

| Setting | What webposture provides |
| --- | --- |
| Evidence for an ISMS-P audit | Dated reports whose verdicts carry KISA item codes and ISMS-P criterion numbers, and an HTML report after the fix that compares the two scans and shows each finding closed |
| A check in a delivery pipeline | Exit codes and JSON output that fail a job when readiness is below a grade or a check of high severity fails |
| Tracking the migration to post-quantum cryptography | The readiness score, its breakdown and the supported key exchange groups as JSON, collected on a schedule |

The commands, a GitHub Actions workflow and the limits of each case are in [docs/use-cases.md](https://github.com/kbj804/webposture/blob/main/docs/use-cases.md). How one site that the author runs was checked and fixed is recorded in [docs/case-study.md](https://github.com/kbj804/webposture/blob/main/docs/case-study.md).

## What it does

1. Ownership verification: confirms that the domain is yours with a DNS TXT record. Unverified domains are refused.
2. Checks: TLS configuration, security headers, cookies, post-quantum readiness and DNS settings (CAA, DNSSEC). When asked, also files and pages that are exposed to the outside, and whether the name servers allow zone transfers. Only TLS handshakes and read-only requests such as GET and HEAD are sent to the server, and the DNS settings are looked up at public DNS resolvers.
3. Report: a report, in English or Korean, that maps the results to KISA check items and ISMS-P certification criteria, as Markdown, JSON or HTML.
4. The rest of the KISA guide: of the items that cannot be judged from outside, the 19 server-side items are judged on the server by reading the configuration of Nginx, Apache, Tomcat and IIS (`webposture inspect`); five input-handling items are judged against a verified domain, when asked for, by sending a benign marker (`webposture scan --active`); and for the others the assessor records the outcome and the grounds in an assessment worksheet (`webposture assess init`). All appear in the report.

## Principles

webposture does not do the following.

- It does not scan unverified domains. There is no option to skip verification.
- The default scan runs no offensive tests. It sends no SQL injection or XSS payloads, makes no login attempts, and does no path brute forcing or port scanning. Requests for paths beyond the first page are sent only when the exposure checks are asked for, and only to a fixed list of 32 paths that the documentation publishes. Under the same condition two OPTIONS requests and one TRACE request are sent; a request that changes what is stored on the server, such as PUT or DELETE, is never sent. Zone transfer requests to the name servers of the domain are sent under the same condition only, once per name server. The active checks (`--active`) are the one exception: run only when asked for and only against a domain whose ownership was verified, they send benign markers shaped like such input (a single quote, an inert marker, a parent-path sequence, a harmless expression) into the inputs the site exposes — on the home page and a few same-host pages it links to — to look for a signal in the answer. Even then they send no destructive or state-changing request, make no login attempt, use only GET, and store no response body.
- It does not build rankings of other people's sites.
- It does not replace a certification audit. The report is self-assessment material.

## Install

Python 3.11 or later is required.

```bash
uvx webposture --help            # run without installing
uv tool install webposture       # install the command
pipx install webposture          # with pipx
```

To run from a checkout:

```bash
git clone https://github.com/kbj804/webposture.git
cd webposture
uv sync
uv run webposture --help
```

## Usage

```bash
webposture verify start example.com    # create a token and print the TXT record to add
webposture verify check example.com    # check DNS and record the verification
webposture scan example.com            # scan and write report.md
webposture scan example.com --format json -o -   # write JSON to standard output
webposture scan example.com --format html        # write report.html, a check result document
webposture scan example.com --format html --baseline before.json   # compare with an earlier JSON result
webposture report result.json          # write the HTML report again from a saved JSON result
webposture demo                        # print a full example report with no domain (an example, not a real scan)
webposture inspect                     # judge the KISA server-side items from this server's Nginx, Apache, Tomcat and IIS configuration
webposture audit                       # judge the KISA Unix server items from this host's OS settings (the whole Unix chapter, U-01 to U-67, Linux)
webposture db-audit --product postgres --user <dba>   # judge the KISA DBMS items read-only over a connection (PostgreSQL and MySQL)
webposture windows-audit               # judge the KISA Windows server items from this host's settings (the whole chapter, W-01 to W-64)
webposture net-audit running-config.txt   # judge the KISA network-device items from a saved Cisco IOS config (N-01 to N-38)
webposture assess init                 # write the worksheet (assessment.yaml) for the assessor to fill in
webposture report result.json --inspection inspection.json --assessment assessment.yaml   # all three in one report
webposture scan example.com --fail-under B       # exit code 1 when readiness is below B (for CI)
webposture scan example.com --exposure          # include the exposure and zone transfer checks (more requests)
webposture scan example.com --active            # include the active checks (verified domain only, benign markers)
webposture domains                     # list verified domains
webposture explain TLS-07              # describe a check and how to fix it
webposture scan example.com --lang ko  # choose the output language (ko or en)
webposture mcp                         # run the MCP server (needs the mcp extra)
```

### How a scan works

`webposture scan example.com` checks ownership again, sends the requests below and writes `report.md`. In total it makes about 30 connections. With `--exposure`, the [exposure checks](#exposure-checks) add at most 51 requests, and the zone transfer check at most 8 requests to name servers.

1. One request to `http://example.com/` to see whether it redirects to HTTPS.
2. A request to `https://example.com/` to read the response headers and cookie attributes of the first page. It follows up to three redirects, on the same host only.
3. One more request to the same address with an `Origin` header, to see the CORS response.
4. About 25 TLS ClientHellos, each changing one condition, to see which TLS versions, weak suites, RSA key exchange and key exchange groups the server accepts. It reads the server's first answer and closes the connection.
5. One ordinary TLS handshake to check the validity of the certificate and its key type.
6. Lookups over DNS over HTTPS at two public DNS resolvers (Cloudflare, Google) for the CAA records and the state of DNSSEC. They are not requests to the server and are not part of the connection count above.

During a scan the following rules apply.

- It connects only to the IP addresses confirmed during ownership verification. Redirects to another host are not followed and are recorded in the report.
- The lookups of the DNS checks go only to the two public resolvers that ownership verification uses. The default scan does not contact the domain's name servers and requests no zone transfer. Only with `--exposure` is each name server of the verified domain asked once for a zone transfer; the header of the answer is read and the connection is closed.
- It connects to the server directly, without a proxy, so that it sees the server's own configuration and not a proxy's view of it. On a network with no direct outbound connections, scanning does not work.
- It does not read the response body of the first page. For cookies it reads names and attributes and does not store values. The exposure checks read only the start of a response body, compare it with fixed marks, and do not store what was read.
- A scan is limited to 100 connections, at no more than 5 per second.
- HTTP requests carry the User-Agent `webposture/<version> (+repository URL)`. Every request and TLS connection sent is listed in the report appendix.
- The time and target domain of each scan are logged to `~/.webposture/audit.log` on your machine.
- When the basis for a verdict is uncertain, the verdict is "could not check", not "fail". For example, if the first page answers 403, missing headers are not recorded as failures.

### Exposure checks

`webposture scan example.com --exposure` goes on, after the checks above, to see whether files and pages that should not be visible from outside can be opened, whether the error page shows details of the server, and whether WebDAV and the TRACE method are enabled. It sends requests to paths the site did not link to, and three requests with the OPTIONS and TRACE methods, so a firewall or a security operations team may record them as probing for vulnerabilities. For that reason they are not part of the default scan, and the report of a scan without the option lists the eight checks, and the zone transfer check below, as not run.

| ID | Check | What it looks at |
| --- | --- | --- |
| EXP-01 | Directory listing | Whether a file listing is shown on 6 directory paths |
| EXP-02 | Repository and environment files | Whether `/.git/HEAD`, `/.svn/wc.db`, `/.env` and `/.DS_Store` can be downloaded from outside |
| EXP-03 | Default and status pages | Whether the Apache status and information pages and manual, phpinfo, and the Tomcat documentation and examples are shown, or a Vite development server answers |
| EXP-04 | Administrator pages | Whether a login form or an authentication prompt answers on 14 administrator paths that are easy to guess |
| EXP-05 | Default error page | Whether an address that does not exist is answered with the error page built into the server software |
| EXP-06 | Information in error pages | Whether that error page shows a server version, a file path or a stack trace |
| EXP-07 | WebDAV enabled | Whether an answer to OPTIONS announces WebDAV |
| EXP-08 | Unneeded HTTP methods | Whether the server sends a TRACE request back |

One GET request goes to each of 32 fixed paths and to one path that cannot exist, which is used for comparison and read as the error page of the site. Two OPTIONS requests and one TRACE request follow. With one same-host redirect followed for an administrator path the total never exceeds 51. No word list is tried, no file names are guessed, no links are followed, no login is attempted, and no method that writes (PUT, DELETE and the like) is sent. The checks stop when the server answers 429 or does not answer three times in a row, and a check that could not be completed gets the verdict "could not check". A pass means nothing was found on those paths. It does not mean that no other path has the same problem. Every path requested, and how the verdicts are reached, is set out in the [check guide: exposure](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.md).

The same option also runs the zone transfer check (DNS-04). Each name server of the verified domain, at most 8 of them, is contacted on TCP port 53 and asked once for a transfer (AXFR) of that domain's zone, to see whether the request is refused. The only zone asked for is the domain whose ownership was verified, and a name server whose address is not public is not contacted. Only the header of the answer (response code and number of records) is read; even when a transfer is allowed, the records of the zone are not read or stored. Name servers are often run by a DNS provider, which is why the check is not part of the default scan. How the request is made and how the verdict is reached is set out in the [check guide: DNS](https://github.com/kbj804/webposture/blob/main/docs/checks/dns.md#dns-04-dns-zone-transfer-restriction).

### How ownership verification works

1. `webposture verify start example.com` prints the TXT record to add.

   ```text
   Name:  _webposture.example.com
   Value: webposture-verify=<SHA-256 of the token>
   ```

2. Add the record at your DNS provider.
3. Run `webposture verify check example.com`. It queries two public resolvers (Cloudflare and Google) over DNS over HTTPS, and both must return the expected value.
4. `webposture scan` checks the TXT record again every time it runs. If the record is removed, scanning stops.

Notes:

- Verification is per registrable domain, such as `example.com` or `example.co.kr`. Subdomains of a verified domain (`www`, `api`) need no separate verification.
- The token is stored only on your machine (`~/.webposture/domains.json`), and DNS carries only its SHA-256. The public TXT record does not reveal the token. webposture runs no server and sends no information anywhere.
- The DNS resolvers cannot be changed with an option, and lookups ignore proxy and certificate settings from the environment. This closes the path of passing verification with forged DNS answers. As a result, verification and scanning do not work on a network that blocks DNS over HTTPS.
- Only hosts that point to public IP addresses are scanned. Private, loopback and link-local addresses are refused.
- webposture connects to the server that the verified domain's DNS points to. Confirming authority over that server is the responsibility of whoever manages the DNS. For a subdomain that points to someone else's servers (external hosting, a CDN), first check that the service's terms allow testing.

### Fixes

For each failed check the report gives what to do and configuration examples for nginx, Apache and Caddy. `webposture explain <check ID>` shows the same text.

```text
$ webposture explain TLS-07
[TLS-07] HSTS
  ...
  Fix: Add the Strict-Transport-Security header to HTTPS responses with a max-age of six months or more.
  nginx example:
    add_header Strict-Transport-Security "max-age=31536000" always;
  Apache example:
    Header always set Strict-Transport-Security "max-age=31536000"
  Caddy example:
    header Strict-Transport-Security "max-age=31536000"
```

Checks that must be fixed in the application, such as cookie attributes and CORS, have no server configuration example. The examples follow each server's official documentation. `tests/lab/test_examples.py` applies them to nginx, Apache and Caddy and scans again to confirm that the verdicts change to pass (confirmed on nginx 1.24, Apache 2.4.58 and Caddy 2.6.2). The hybrid key exchange example was confirmed on nginx 1.29 with OpenSSL 3.5.5 (`tests/lab/test_lab.py`). The Apache and Caddy examples for it have not been confirmed on a running server.

### HTML report

`webposture scan example.com --format html` writes `report.html`, one file with no script and no external resource that can be read in a browser, printed on A4 or saved as a PDF. It arranges the results by KISA guide item (with the guide's importance, the gist of its criterion and what remains to be confirmed by a person) and by ISMS-P control, shows the observed values each verdict rests on, and ends with a remediation plan whose cells can be filled in. `--baseline <earlier JSON result>` adds a comparison with an earlier scan of the same host: fixed, still failing or newly failing, check by check. `webposture report <JSON result>` writes the report again from a saved result without scanning. The layout, what it was based on and the limits are described in [docs/html-report.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.md).

### Covering the KISA guide

The KISA guide has 47 web items. The outside checks (`scan --exposure`) judge 13, the active checks (`scan --active`, verified domain only) judge up to 5, the server-side inspection (`inspect`) judges 19, and the assessor records the rest in the assessment worksheet (`assess init`). `webposture inspect` runs on the server; it only reads configuration files, file modes and process accounts and sends no network request. It does not scan a domain, so ownership verification is not used. `webposture report --inspection --assessment` puts the three results together under the KISA results of the HTML report, with the verdicts over the 47 items. The criterion for each item, the format of the worksheet and the limits are in [docs/kisa-guide.md](https://github.com/kbj804/webposture/blob/main/docs/kisa-guide.md).

### Output language

Reports and command output are available in English and Korean. The language is chosen, in this order, by the `--lang ko` or `--lang en` option, by the `WEBPOSTURE_LANG` environment variable, and by the system locale: Korean for a Korean locale, English otherwise.

In JSON output the codes are the same in both languages: `status` is `pass`, `fail`, `unknown` (could not check) or `not_applicable`, and `severity` is `high`, `medium` or `low`. Sentences such as `summary` follow the chosen language, which is recorded in `language`. English reports give times in UTC and Korean reports in KST.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan finished and met the threshold |
| 1 | Scan finished but is below the `--fail-under` threshold |
| 2 | The domain is not verified, so nothing was scanned |
| 3 | The scan failed because of a network error or an unexpected error |

## Claude skill

[`skills/webposture`](https://github.com/kbj804/webposture/blob/main/skills/webposture/SKILL.md) is a skill that describes how agents such as Claude Code use webposture. It is written in Korean and tells the agent to answer in the user's language. With the skill installed, a request such as "check my site" leads the agent to confirm ownership, scan, summarize the result and give the fix for your web server, in that order.

```bash
# install the webposture command
uv tool install webposture

# copy the skill into Claude Code's skills folder
git clone https://github.com/kbj804/webposture.git
mkdir -p ~/.claude/skills
cp -r webposture/skills/webposture ~/.claude/skills/
```

The skill also refuses unverified domains. It includes a rule against scanning them with other tools instead.

## MCP server

<!-- mcp-name: io.github.kbj804/webposture -->

`webposture mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io/) server, so that an MCP client such as Claude Code or Claude Desktop can call the checks as tools. It is available from 0.4.0 and needs the `mcp` extra.

```bash
# Claude Code
claude mcp add webposture -- uvx --from "webposture[mcp]" webposture mcp
```

Six tools scan a host from outside: `list_domains`, `start_verification`, `check_verification`, `scan`, `list_checks` and `explain_check`. They go through the same ownership gate, request limits and scan log as the command line, and no tool or argument skips verification. The exposure checks run only when the `exposure` argument of the `scan` tool is set.

Eight tools, available from 0.14.0, offer the local checks: `inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit`, `assess_init`, `report` and `demo`. They read the machine the server runs on, a file on it or a database, and return the same results as the commands of the same name, with the same masking of secrets. Because a model chooses their arguments, a path is accepted only inside a directory listed in the `WEBPOSTURE_MCP_PATHS` environment variable and a check that was given a path reads nothing outside those directories, `db_audit` connects only to this machine or to a host listed in `WEBPOSTURE_MCP_DB_HOSTS`, and the database password is read from `WEBPOSTURE_DB_PASSWORD` and is never an argument.

The server communicates over standard input and output only and opens no network port. Releases from 0.14.0 are registered on the official [MCP Registry](https://registry.modelcontextprotocol.io/) under the name `io.github.kbj804/webposture`. The configuration for Claude Desktop, the arguments of each tool and the safeguards are described in [docs/mcp.md](https://github.com/kbj804/webposture/blob/main/docs/mcp.md).

The server is also listed in the [Glama MCP server directory](https://glama.ai/mcp/servers/kbj804/webposture). The listing shows the definition of each tool and the quality score that Glama assigns to the server.

[![kbj804/webposture MCP server](https://glama.ai/mcp/servers/kbj804/webposture/badges/score.svg)](https://glama.ai/mcp/servers/kbj804/webposture)

## Checks

The default scan has 25 checks. Twenty-two are decided from TLS handshakes and requests for the first page only, and the three DNS checks from lookups at public DNS resolvers. The eight exposure checks and the zone transfer check run only when asked for (`--exposure`) and send requests to a fixed list of paths beyond the first page, with the OPTIONS and TRACE methods, and to the name servers of the domain. The five active checks run only when asked for (`--active`), against a verified domain, sending a benign marker into the inputs the site exposes on the home page and a few same-host pages it links to. TLS-09 and EXP-05 to EXP-08 are available from 0.5.0. The full list and the mapping to standards are in [`checks.yaml`](https://github.com/kbj804/webposture/blob/main/src/webposture/standards/checks.yaml). The [check guide](https://github.com/kbj804/webposture/blob/main/docs/checks/README.md) explains each check for readers without specialist security knowledge: what the setting is, why it is needed, what the fix can affect, and wording that can be carried into a report.

| Family | Checks |
| --- | --- |
| TLS (9) | HTTPS redirect, protocol versions, weak cipher suites, forward secrecy, certificate validity, certificate key, HSTS, CA keys in the certificate chain, TLS enabled |
| Headers (8) | CSP, MIME sniffing protection, clickjacking protection, referrer policy, server banner, CORS, permissions policy, cross-origin opener policy |
| Cookies (3) | Secure, HttpOnly, SameSite |
| Post-quantum (2) | Hybrid ML-KEM key exchange supported, hybrid preferred |
| DNS (3) | CAA records, DNSSEC signing, DNSSEC algorithms |
| DNS (1, on request) | Zone transfer restriction |
| Exposure (8, on request) | Directory listing, repository and environment files, default and status pages, administrator pages, default error page, information in error pages, WebDAV enabled, unneeded HTTP methods |

The KISA item codes were confirmed in the text of KISA's 2026 detailed guide to technical vulnerability analysis and assessment for critical information infrastructure, and the ISMS-P numbers in KISA's certification criteria handbook (November 2023). The codes come from two chapters of the guide: web service (WEB-04 directory listing, WEB-07 unnecessary files, WEB-13 exposure of configuration files, WEB-16 server information in response headers, WEB-18 WebDAV, WEB-20 SSL/TLS enabled, WEB-21 HTTP redirection, WEB-22 error page management) and web application (DI directory indexing, EP error pages, IL information leakage, XS cross-site scripting, CF cross-site request forgery, SN plaintext transmission, CC cookie tampering, AE administrator page exposure, WM unnecessary methods). Of these, WEB-04, WEB-07, WEB-13, WEB-18, WEB-22, DI, EP, AE and WM are covered only when the exposure checks are run. The two chapters have 47 items. Thirteen of them are judged by a check from outside, within the limits each check states. The other 34 need a look inside the server (19 items) or an active test (15 items). The server-side items are judged by `inspect`; of the active-test items, five (SI, XS, FD, SF, CI) are judged by `scan --active` against a verified domain, within the limits that check states, and the other 10 need an account. For the items this tool does not judge automatically, the HTML report lists each of them with the gist of the guide's criterion, the way it is confirmed and what to look at. The guide has no item that corresponds to DNS-01 to DNS-03, which are judged on the basis of internet standards (RFC 8659, RFC 9904, RFC 9905). The zone transfer check (DNS-04) maps to two items outside the web chapters, the DNS zone transfer settings of U-50 (Unix server) and W-25 (Windows server); these two items were read in a public copy of the guide's PDF. The mapping between checks and those items is webposture's reading. A check that tests an item's own criterion carries the code alone, and a setting that only reduces the same risk is marked "related". The mapping does not replace an auditor's judgment.

## Post-quantum readiness score

The score runs from 0 to 100, with 60 points on key exchange, because attacks that collect ciphertext now and decrypt it later target key exchange. Without hybrid key exchange the highest possible score is 50, so the grade cannot exceed C.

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

Grades are A (85 or more), B (70 or more), C (50 or more) and D (below 50). If any item could not be checked, no score is calculated and no estimate is used in its place.

Support for a hybrid group is checked with a hand-built TLS ClientHello. webposture sends a single group in `supported_groups` with an empty `key_share`, and a TLS 1.3 server that supports the group selects it in a HelloRetryRequest. This needs no implementation of the post-quantum arithmetic and does not depend on the OpenSSL version on your machine. The groups checked are `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, the three groups of [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024). They are the groups that PQC-01, PQC-02 and the score count.

The same probe also asks about the other ML-KEM and Kyber groups that were in the [IANA registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) in December 2026: ML-KEM on its own (`MLKEM512`, `MLKEM768`, `MLKEM1024`), hybrid groups from individual drafts (`SecP256r1MLKEM512`, `MLKEM512X25519`, `curveSM2MLKEM768`, `MLKEM1024X448`) and the two Kyber draft groups that the registry marks obsolete (`X25519Kyber768Draft00`, `SecP256r1Kyber768Draft00`). The report lists all of them with their code points. They are for reference and change no verdict and no score. When a server still accepts an obsolete draft group, the report says so in a note.

The method is verified by tests that start OpenSSL 3.5 servers in several configurations and compare the results with each configuration (`tests/unit/test_tls_probes_local.py`). Five real nginx 1.29 servers gave the same results, which also matched an OpenSSL 3.5.5 client ([tests/lab](https://github.com/kbj804/webposture/blob/main/tests/lab/README.md)).

## Scope

webposture covers the chapters of the KISA guide listed below. The web checks run against a live site; the server, database and device audits read configuration on the machine and judge it there.

| Area | Items | Command | Verified on |
| --- | --- | --- | --- |
| Web service and application | 47 KISA web items | `scan`, `scan --active`, `inspect`, `assess` | nginx 1.24 and Apache 2.4.58 for some items; test configurations for Tomcat and IIS |
| Unix server | U-01 to U-67 (Linux, Solaris, AIX, HP-UX) | `audit` | Crafted file trees in tests; not a server in operation |
| Windows server | W-01 to W-64 | `windows-audit` | A Windows CI runner; not a server in operation |
| DBMS | D-01 to D-26 (PostgreSQL, MySQL) | `db-audit` | PostgreSQL 16 and MySQL 8 |
| Network device | N-01 to N-38 (Cisco IOS) | `net-audit` | Crafted configurations in tests; not a device in operation |
| Security equipment | S-01 to S-23 | assessment worksheet | Recorded by the assessor; the guide gives no device configuration format |

## Known limitations

Not verified or not supported as of v0.16.0:

- Few real services have been scanned. Verdicts were checked against OpenSSL 3.5 servers and against nginx, Apache and Caddy started in several configurations. One real domain, behind a CDN, was run from ownership verification through to the report. For servers behind a firewall or CDN, more "could not check" verdicts are likely.
- The hybrid key exchange configuration example was confirmed on nginx 1.29 (OpenSSL 3.5.5) only. The Apache and Caddy examples need OpenSSL 3.5 or later and Caddy 2.10 or later, and have not been confirmed on a running server.
- The probes for ML-KEM on its own were checked against OpenSSL 3.5 servers. The probes for the obsolete Kyber draft groups and for the hybrid groups from individual drafts were checked only against a test server that answers as the specification says, because OpenSSL does not serve those groups. No real server that offers them has been scanned.
- A comparison with testssl.sh has not been done. Probe results were compared with `openssl s_client` from OpenSSL 3.5.5 ([tests/lab](https://github.com/kbj804/webposture/blob/main/tests/lab/README.md)).
- The header and cookie checks look at the first page only. Cookies set after a login and headers on other paths are not seen.
- The exposure checks look at 32 fixed paths only. Other directories the site actually uses, backup files under other names, and administrator pages at other addresses and ports are not seen. EXP-04 cannot tell whether access restrictions or a second authentication factor apply.
- EXP-05 and EXP-06 look at the page for one address that does not exist. The pages for other error codes, and the pages shown when wrong input causes a server error, are not seen. EXP-07 cannot see a WebDAV setting that does not show in an answer to OPTIONS, such as `dav_methods` in nginx, and EXP-08 does not send PUT or DELETE, so whether those methods work is not checked.
- The error pages and the answers to OPTIONS and TRACE were confirmed on nginx 1.24, Apache 2.4.58, Caddy 2.6.2 and the built-in server of Python 3.13 on a local machine. The marks of the Tomcat and IIS error pages were not confirmed on a running server.
- The marks the exposure checks judge by were confirmed against the real output and the distributed files of nginx 1.24, Apache 2.4.58, Caddy 2.6.2, PHP 8.3 and Tomcat 10.1, and the checks were run against nginx, Apache and Caddy servers on a local machine (`tests/lab`). The listing pages of IIS, lighttpd and later versions of Caddy were not confirmed on real servers, and the exposure checks have not yet been run against a service in operation.
- The DNS checks are judged from the answers of two public resolvers (Cloudflare, Google). The authorities named in the CAA records are not compared with the authority that issued the certificate the server uses. Mail records (SPF, DMARC and the like) are not checked.
- The zone transfer check (DNS-04) is the view from the address the scan ran on. The list of hosts allowed to transfer, and servers that are not in the list of name servers, cannot be checked, and on a network that blocks outbound connections to TCP port 53 the verdict is "could not check". It was tested with in-memory name servers and a local TCP server, and has not yet been run against real name servers.
- The DNS checks were tested with in-memory resolvers and with mock answers in DNS over HTTPS format. They have not yet been run against the answers of the real public resolvers.
- The check of the CA keys in the certificate chain (TLS-08) was tested against TLS servers started with certificates from a certification authority created locally. It has not yet been run against a site in operation that uses a public certificate.
- When the target is behind a CDN, the CDN's TLS configuration is measured, not the origin server's. The report says so when it identifies a CDN.
- The HTML report was checked by tests for structure and escaping and by rendering it to PDF pages. It has not been checked by hand in each browser.
- Of the verdicts of the server-side inspection (`inspect`), 8 of the 13 for each of Nginx and Apache were compared on running Nginx 1.24 and Apache 2.4.58 servers; the others, and those for Tomcat and IIS, are covered by tests on test configurations. It was not confirmed on a running Tomcat, a running IIS or the server of a service in operation. JEUS and WebtoB are not inspected yet: their configuration formats are known, but a verifiable inspection needs a real sample of each (a real `http.m` and `domain.xml`) to check the verdicts against, so they are recorded in the assessment worksheet for now. When part of a configuration cannot be read, a pass that part could change is reported as "could not check"; for IIS, a server-wide pass a site's unread `web.config` could override is reported the same way. Items that cannot be judged from configuration files alone, such as WEB-24 and WEB-25, stay "needs review".
- The Unix server audit (`webposture audit`) judges the KISA Unix chapter (U-01 to U-67): on Linux, all five categories; on Solaris, AIX and HP-UX, the whole chapter (U-01 to U-67) read from each operating system's own files, with service-state items left "needs review" where a manager it cannot read (SMF, lssrc, rc.config.d) could still have the service on; on any other operating system every item is "could not check". A copied tree of settings given with `--root` is judged by the operating system its `/etc/os-release` names (Linux or Solaris), also on a computer that runs another operating system when that computer is a POSIX system, and a pass that rests on a file every host has but the copy lacks is held back to "could not check". It only reads files and changes nothing, and it never reads the shadow file's contents or any other secret (SNMP community strings are judged for strength without being stored). A service's enabled state is read from configuration (inetd, xinetd, systemd `.wants`), not the live process list, so where that matters the operator confirms with the service manager. Items that turn on operational policy or an up-to-date version are left "needs review" (U-07, U-08, U-09, U-23, U-25, U-28, U-33, U-45, U-49, U-64, U-66), and a config file that exists but cannot be read holds a pass back to "could not check". The whole-filesystem scans (ownerless files, world-writable files) are bounded and report when they saw only part. The verdicts were checked against crafted `/etc` and home trees in tests; the audit has not been run on a server in operation.
- The DBMS audit (`webposture db-audit`) judges the KISA DBMS chapter (D-01 to D-26) for PostgreSQL and MySQL only; the other products the guide covers (Oracle, MS-SQL, Altibase, Tibero, Cubrid) need a real server or a sample to verify and are left "not applicable" for now. It connects read-only and never writes, and it never reads a password hash, connection string or other secret into the result — for D-08 it reads only whether a stored hash uses a strong algorithm, never the hash itself. Because it works over a connection, items that rest on file permissions (D-14), the OS account that runs the server (D-07) or operational and version policy (D-02, D-04, D-06, D-11, D-20, D-21, D-25, D-26) are left "needs review" with the facts that were read; D-01, D-03 (MySQL), D-08 and D-10 are judged pass or fail. Most items need a DBA-level account to read the server's catalogs. The verdicts were checked against a running PostgreSQL 16 and MySQL 8, and by unit tests with a fake read-only client.
- The Windows audit (`webposture windows-audit`) runs on Windows only and judges the whole KISA Windows server chapter (W-01 to W-64): account, service, patch, log and security management. It reads only — the security policy through a `secedit` export, registry values, the services and shares, and the local accounts and group members through PowerShell — and changes nothing. It never reads a password hash, an SNMP community string or any other secret into the result (for the SNMP item it reports only whether a default community string is set). Concrete registry, service and policy settings are judged pass or fail; items that turn on business judgement, a file or folder ACL, a per-user setting or domain membership are left "needs review" with the facts. A network service that is not installed (IIS, FTP, DNS, SNMP, Telnet) makes its items a pass. The judging logic is covered by unit tests with a fake collector, and the audit is smoke-run against a real Windows runner in CI; it has not been run on a production server.
- The network-device audit (`webposture net-audit`) reads a saved `show running-config` and judges the KISA network-device chapter (N-01 to N-38) for Cisco IOS; the other device families the guide covers (Alteon, Passport, Juniper, PIOLINK) are given no configuration keys in the guide, so they need their own parser and are not judged yet. It reads only the file and connects to no device, and it never copies a password or SNMP community string into the result (for the SNMP community item it judges length and character classes without storing the value). A running-config omits most defaults, so a feature on by default is judged a fail when its disabling line is absent; items that turn on an organisation's policy, the network topology, whether a service is needed, or an up-to-date version are left "needs review" (N-01, N-02, N-05, N-09, N-12, N-13, N-14, N-17, N-22, N-23, N-24). The verdicts were checked with crafted Cisco configurations in unit tests; the audit has not been run against a device in operation. The guide's security-equipment chapter (S-01 to S-23) is not automated: the guide gives no device configuration for it, since its checks are made in each product's admin screen, so those items belong in the assessment worksheet.
- The active checks (`--active`) test the parameters the site exposes on the home page and a few same-host pages it links to (at most four pages, up to 12 inputs), so inputs reachable only after a login or deeper in the site are not tested, and a pass means no signal was found within what was tested. Every request is a GET: input a page sends by POST, such as a form with `method="post"` or the update requests of Livewire components, is not tested. When the pages read have such forms or components, the summary says that they were seen and not tested. SF (SSRF) is not judged automatically: the probe will not make the server reach another address, so its verdict is "could not check". The signatures were confirmed by unit tests with an in-memory transport; the active checks have not yet been run against a service in operation. A reflected secret is never stored: only which signal matched is recorded.
- The verdicts and grounds the assessor records in the worksheet are printed in the report as written; webposture does not verify them. Active tests that send crafted input are not run.
- The criteria of KISA guide items shown in the HTML report are gists written by webposture, not the guide's wording.
- The English names of KISA and ISMS-P items, and of Korean documents in the migration timeline, are webposture's translations, not official ones.
- The official ISMS-P notice (on the Korean Law Information Center) has not been compared directly. Numbers and titles were confirmed in KISA's handbook.

## Roadmap

| Version | Scope | Status |
| --- | --- | --- |
| v0.1 | Ownership verification, 18 checks, post-quantum readiness score, Korean report, per-server fixes, Claude skill | Released |
| v0.2 | English report and command output (`--lang`), language-neutral codes in JSON | Released |
| v0.3 | Wider key exchange group list (ML-KEM alone, draft and obsolete groups), Permissions-Policy and Cross-Origin-Opener-Policy checks, HSTS preload conditions, more product headers | Released |
| v0.4 | MCP server (`webposture mcp`) with six tools, HTML report, exposure checks (`--exposure`), DNS checks (CAA, DNSSEC, zone transfer), check of the CA keys in the certificate chain | Released |
| v0.5 | Five more checks for KISA guide items judged from outside (TLS enabled, error pages, WebDAV, HTTP methods), and for each guide item the tool does not judge, how to confirm it, in the HTML report | Released |
| v0.6 | Judging the 19 server-side items of the KISA guide on the server (`webposture inspect`), five input-handling items against a verified domain (`webposture scan --active`), the assessment worksheet (`webposture assess init`), and an HTML report that carries them | Released |
| v0.7 | IIS added to the server-side inspection, active checks that read a few linked same-host pages, and a new local OS audit (`webposture audit`) that judges the whole KISA Unix server chapter (U-01 to U-67) on Linux | Released |
| v0.8 | A new DBMS audit (`webposture db-audit`) that judges the KISA DBMS chapter (D-01 to D-26) read-only over a connection, for PostgreSQL and MySQL | Released |
| v0.9 | A new local Windows audit (`webposture windows-audit`) that judges the whole KISA Windows server chapter (W-01 to W-64) on Windows | Released |
| v0.10 | Extending the local Unix audit (`webposture audit`) to Solaris, AIX and HP-UX, so the whole KISA Unix chapter (U-01 to U-67) is judged on all four Unix families | Released |
| v0.11 | A new local network-device audit (`webposture net-audit`) that judges the KISA network-device chapter (N-01 to N-38) from a saved Cisco IOS configuration | Released |
| v0.12 | Applying daily security research to the checks: Movable Type administrator and install-wizard paths in the exposure check (EXP-04), and an attachment-level authorization question in the assessment worksheet | Released |
| v0.13 | A `webposture demo` command that prints a full example report with no domain and no setup, so the tool can be tried before verifying a site | Released |
| v0.14 | The local checks through the MCP server (eight more tools, 14 in all) within limits set by the server's configuration, an entry on the official MCP Registry, a Vite development server check in EXP-03, and worksheet questions on inquiry functions that need no login | Released |
| v0.15 | Notes in the active checks on input they saw and did not test (forms submitted by POST, Livewire components), more worksheet questions on file upload, a container image definition for the MCP server, and guidance from December 2026 in the fix texts and check guides (certificate keys, Android's hybrid key exchange and P-256 plans, .NET Framework updates on IIS, demonstration servers and groupware) | Released |
| v0.16 | A copied tree of settings judged by its own operating system in the Unix audit, also on macOS, with passes held back when the copy lacks a file every host has; the results of two runs of the MCP server in Claude Code in the MCP document; commands that check and raise the version text; and guidance from January 2027 in the check guides (LiteSpeed in PQC-01, what to confirm after an exposed key in EXP-02) | Released |

Changes are recorded in [CHANGELOG.md](https://github.com/kbj804/webposture/blob/main/CHANGELOG.md).

## Related tools

webposture covers a narrow area on purpose. The open source tools below go further in theirs, and v0.3 was planned after comparing webposture with them. The descriptions are as of December 2026.

| Tool | Where it goes further | What webposture adds |
| --- | --- | --- |
| [testssl.sh](https://github.com/testssl/testssl.sh) | A full TLS audit: every cipher suite, known TLS vulnerabilities, STARTTLS services, simulated client handshakes | Ownership verification before a scan, fix examples for header and cookie findings, KISA and ISMS-P mapping |
| [Internet.nl](https://github.com/internetstandards/Internet.nl) | IPv6, DNSSEC, RPKI, security.txt and mail tests, run as a public service by the Dutch Internet Standards Platform. Since 1.12 it also tests hybrid ML-KEM key exchange | A command that runs on your own machine or in CI, a readiness score, fix examples for three web servers |
| [MDN HTTP Observatory](https://github.com/mdn/mdn-http-observatory) | A graded score for HTTP headers, including Subresource Integrity | TLS and post-quantum checks, reports in Korean |

None of the three verifies ownership of the domain before a scan. If you need what they cover, use them alongside webposture, on sites you are authorized to test.

## Contributing

Bug reports, additions to the fix wording and configuration examples, and results from scanning real servers are welcome. How to take part is described in [CONTRIBUTING.md](https://github.com/kbj804/webposture/blob/main/CONTRIBUTING.md).

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

The structure and design rules are in [docs/architecture.md](https://github.com/kbj804/webposture/blob/main/docs/architecture.md).

## Caveats

- Use webposture only on domains you own or are authorized to test.
- Permission to edit DNS and permission to test are separate. For a company domain, you may need separate approval from the security team even if you can edit DNS.
- The report is the result of automated checks, and there may be problems that automated checks cannot find.
- This document is not legal advice. Testing systems without authorization can make you liable, in Korea under the Act on Promotion of Information and Communications Network Utilization and Information Protection among others.

To report security vulnerabilities and cases of misuse, see [SECURITY.md](https://github.com/kbj804/webposture/blob/main/SECURITY.md).

## License

[Apache-2.0](https://github.com/kbj804/webposture/blob/main/LICENSE)
