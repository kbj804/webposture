# Architecture

English | [한국어](architecture.ko.md)

Every entry point (the CLI, the Claude skill, the MCP server) uses one core, and the core runs probes only against targets that have passed the ownership gate.

```text
CLI / skill / MCP
      │
      ▼
ownership.guard.require_verified()   ← the only gate
      │  VerifiedTarget
      ▼
probes  (observe: TLS handshakes, GET, public DNS lookups; on request, OPTIONS/TRACE and zone transfer requests)
      │  Observation
      ▼
checks  (decide: pass / fail / not applicable / could not check)
      │  Finding
      ▼
scoring, report  (post-quantum readiness score, report in Korean or English, JSON)
```

## Design rules

- There is one gate. Probes accept only a `VerifiedTarget`, and only `ownership.guard.require_verified()` can create one. Each call to that function checks the TXT record again and confirms that the host points to public IP addresses. Probes are run only through `probes.run_probe()`.
- The server-side inspection (`serverside/`) stands outside this gate. It reads only the configuration files, file modes, process accounts, systemd unit files and Tomcat's `lib/catalina.jar` of the machine it runs on, and runs `nginx -v` and `apache2 -v` (or `httpd -v`) to learn the version. It opens no network connection and uses no probe, so there is no domain being scanned. The package holds no network client, and a test confirms it.
- Observation and decision are separate. Probes collect values, and checks decide pass or fail. The decision logic can be tested without a network.
- Every sentence exists in Korean and English. A sentence in the code is written as `tr("한국어", "English")`, and data files carry the English text under a key with an `_en` suffix. See [Languages](#languages).
- Standards are kept as data. The KISA and ISMS-P mappings and the migration timeline are in the YAML files under `standards/`. When a standard is revised, only the data changes.

## Directories

| Path | Role |
| --- | --- |
| `src/webposture/cli.py` | Typer commands |
| `src/webposture/mcp_server.py` | MCP server: the tools of `webposture mcp` |
| `src/webposture/mcp_local.py` | What the local tools of the MCP server do, and the limits on the paths and database hosts a call may name |
| `src/webposture/confine.py` | Keeps the files a local check reads inside chosen directories, for checks started through the MCP server |
| `src/webposture/scan.py` | Runs probes, decides, assembles the report (`run_scan`) |
| `src/webposture/audit.py` | Scan log (`~/.webposture/audit.log`) |
| `src/webposture/models.py` | Target, Observation, Finding, Report |
| `src/webposture/i18n.py` | Output language: detection, `tr()`, `localize()` |
| `src/webposture/ownership/` | Tokens, DNS checks, store, gate |
| `src/webposture/probes/` | TLS ClientHello, certificate, HTTP, DNS, zone transfer and exposure probes, request limit |
| `src/webposture/checks/` | The decision for each check |
| `src/webposture/scoring/` | Post-quantum readiness score |
| `src/webposture/serverside/` | Server-side inspection (`webposture inspect`): reading Nginx, Apache, Tomcat and IIS configuration and judging the server-side items of the KISA guide |
| `src/webposture/assessment.py` | Assessment worksheet (`webposture assess init`): writing and reading |
| `src/webposture/standards/` | Checks and their mapping to standards, as data |
| `src/webposture/report/` | Report templates and rendering: Markdown (`templates/ko`, `templates/en`), HTML (`templates/report.html.j2`, `html.py`), and reading a saved result (`load.py`) |
| `skills/webposture/` | Claude skill |
| `tests/unit/` | Unit tests that run without a network |
| `tests/lab/` | Verification against real nginx, Apache and Caddy (run by hand, not in CI) |

## Constraints on the HTTP probe

- It connects only to `target.addresses`. The URL uses the IP address, and the host name is passed in the `Host` header and the TLS SNI. The certificate is verified against the host name.
- It follows only HTTPS redirects on the same host, up to three. Redirects to another host, another port or HTTP are not followed and are recorded in `external_redirect`.
- It does not read response bodies. Cookie values are removed at the observation stage, and only the headers used for decisions are kept. Only the exposure probe reads the start of a body.
- Every connection goes through `probes.limits.RequestBudget`. The limit is 100 connections per scan and 5 per second.

## Constraints on the exposure probe

- The `exposure` probe runs only for `run_scan(exposure_checks=True)` (`--exposure` on the command line, the `exposure` argument of the MCP `scan` tool). The report of a scan without it lists EXP-01 to EXP-08 under `skipped`, with the reason.
- The paths it requests are fixed in `PATHS` in `probes/exposure.py` (32 of them). Changing the list changes what a scan sends, so a test checks that it matches the table in `docs/checks/exposure.md`.
- It first requests one path that cannot exist, to see how the site answers a missing page. An administrator path that answers the same way is not taken as an administrator page. The body of that answer, when it is an error response, is compared with `ERROR_PAGE_MARKS` and `ERROR_LEAK_MARKS` for EXP-05 and EXP-06.
- After the paths it sends two `OPTIONS` requests (the first page and the path that cannot exist) and one `TRACE` request (the first page) for EXP-07 and EXP-08. These are the only requests of a scan that are not `GET`. A method that writes, such as `PUT`, `DELETE` or a WebDAV method, is never sent, and a unit test checks the methods the probe uses.
- No request of the probe carries a cookie. The client's cookie jar is cleared after each answer, so a cookie the site sets does not come back in a later request or in a `TRACE` echo. From an `Allow` header only the method names in `KNOWN_METHODS` are kept.
- It never sends more than `MAX_REQUESTS` (52) and uses the same `RequestBudget` as the other probes. It stops on a 429 answer or after three unanswered requests in a row, and paths it did not reach become "could not check" in the decision.
- It reads only the start of a body: of a 2xx answer for the fixed paths (512 bytes for a file, 64 KB for a page), of the error answer for the path that cannot exist and for the development-server path (64 KB), and of the answer to `TRACE` (2 KB). The bytes are compared in memory with the marks in `MARKS` and then discarded, and the observation keeps only the name of the mark that matched. A gzip body is inflated with a cap, and other content codings are left unread.
- It runs last, after the other probes. A server that blocks its requests cannot affect the earlier decisions.

## Constraints on the DNS probe

- The `dns` probe makes no connection to the scanned server. Every question goes to two public resolvers (Cloudflare, Google) over DNS over HTTPS. It uses the resolver list of ownership verification (`ownership.dns_verify.DOH_RESOLVERS`) as it is, and no option changes the resolvers. The lookups ignore proxy and certificate settings from the environment.
- A question asks for DNSSEC data (the DO bit) and for the validation result (the AD bit). When a resolver answers SERVFAIL to the address question, the question is sent once more with checking disabled (the CD bit), to tell a failure of the name servers from a failure of DNSSEC validation.
- CAA records are looked up from the host name up to the top-level domain, until a name has records. That is the order RFC 8659 sets for a certification authority to find the records that apply.
- One resolver is asked at most `MAX_LOOKUPS` (12) questions. The lookups are not connections to the server, so they are outside `RequestBudget` and the list of requests in the report.
- An observation keeps only the values a verdict needs (CAA properties, key tags, algorithm numbers, the length of RSA keys). Strings received from the DNS are stored with a length limit and go into summary sentences through `checks.quote()`.
- A verdict is given only when every resolver that answered says the same. When the answers differ, the verdict is "could not check" (`checks/dns.py`).
- When a `ProbeSet` has no `dns` probe, DNS-01 to DNS-03 are listed under `skipped`.

## Constraints on the zone transfer probe

- The `zone_transfer` probe runs, like the `exposure` probe, only for `run_scan(exposure_checks=True)`. It is the only probe that connects to the name servers of the domain and not to the scanned server, and name servers are often run by a DNS provider. The report of a scan without it lists DNS-04 under `skipped`, with the reason.
- Like every probe it takes only a `VerifiedTarget`. The one zone name it asks for is `target.domain`, which the gate has verified; no code path asks for a parent zone or another name.
- The list of name servers (NS) and the address of each are looked up at the first public resolver of ownership verification that answers. At most `MAX_NAME_SERVERS` (8) are asked, and names that point to the same address are asked once.
- Before connecting, the address goes through `ownership.guard.is_public_address()`. When an NS record points to a private, loopback or link-local address, no connection is made and the fact is recorded. The owner of a domain can put anything in its NS records, and this keeps a scan from connecting into the internal network of the machine it runs on.
- One TCP connection and one AXFR question per name server, with no retry. The connections come out of the same `RequestBudget` as the other probes and are listed in the report's requests as `AXFR`.
- Of the answer, only the two length bytes and the 12-byte header are parsed (response code, number of records). When the first message carries one record, the rest of it is skipped unparsed and the header of the next message is read as well. The records of the zone are not parsed or kept, so the contents of a zone that allows transfers do not end up in an observation, a report or the JSON.
- The verdict is fail when any name server starts a transfer, pass when every name server asked refuses, and "could not check" when a name server cannot be reached or its answer is unclear (`checks/dns.py`).

## Constraints on the TLS probes

- `tls_hello` sends a hand-built ClientHello, reads only the server's first answer (ServerHello, HelloRetryRequest or an alert) and closes the connection. It does not complete the handshake, so it is not affected by what the OpenSSL on the user's machine supports. The code that builds and parses the bytes is in `probes/tls_wire.py`.
- For a hybrid group it sends one group in `supported_groups` with an empty `key_share`, and decides by whether the HelloRetryRequest selects that group.
- The same question is asked about every post-quantum group in `tls_wire.PROBED_GROUPS`. Only the three RFC 10024 groups (`HYBRID_GROUPS`) feed PQC-01, PQC-02 and the score. The others (`INVENTORY_GROUPS`: ML-KEM alone, hybrids from individual drafts, obsolete Kyber drafts) are listed in the report and decide nothing.
- Answers fall into three classes: accepted, explicitly refused (an alert or a closed connection) and unknown (a timeout or an answer that is not TLS). Unknown becomes "could not check" in the decision.
- If any "refused" came from a closed connection, a control check runs at the end. The ClientHello that was answered at the start is sent again, and if there is no answer the probe treats this as rate limiting and marks all of those results as unknown.
- `tls_cert` verifies the certificate with an ordinary handshake. The trust store is the Mozilla root list from `certifi`. If verification fails, it reads the certificate with an unverified handshake.
- All probes share one request limit (`scan.default_probes`).

## Decision rules

- When the basis for a verdict is uncertain, the verdict is "could not check", not fail. If the first page does not answer 2xx, a missing header alone does not produce a fail (`checks/page.py`).
- Strings received from the server are wrapped with `checks.quote()` before they go into a summary sentence. The report is Markdown, and this keeps header values from breaking tables or links.
- Checks that are not implemented yet go into `Report.skipped`. A missing check must not read as a pass.
- The post-quantum readiness score is not calculated if any of its inputs is unknown (`scan.pqc_inputs`).

## Standards data

The YAML files in `src/webposture/standards/` hold what changes independently of the decision code. When a standard is revised, these files change, not the code.

| File | Contents |
| --- | --- |
| `checks.yaml` | Title, pass criterion, severity, KISA and ISMS-P mapping and fix key for the 34 checks |
| `kisa_web.yaml`, `isms_p.yaml` | Item names shown in the report. `kisa_web.yaml` also holds the guide's two web chapters (codes, importance) and, for each of their 47 items, the page, the gist of the criterion, the way the item is confirmed (`method`: a check from outside, an active test, or a look inside the server) and what to look at (`how`). For the items a check points at it also records what the scan can and cannot confirm (`scope`). The source of each is recorded in comments |
| `remediation.yaml` | Fix wording and configuration examples for nginx, Apache and Caddy |
| `pqc_timeline.yaml` | Migration timeline. Each entry records whether it was confirmed in the original text or in press coverage |

Server configuration examples exist only for checks that can be fixed in server configuration, and where they exist they are given for all three servers (`tests/unit/test_standards.py`). A value that was not confirmed in the original text is marked as such in comments and in the report appendix.

## Languages

- The language is chosen once per run: `--lang`, then the `WEBPOSTURE_LANG` environment variable, then the system locale (`i18n.detect_language`). Korean is used for a Korean locale and English otherwise.
- Sentences in the code are `tr(korean, english)` calls evaluated when they are needed, never at import time, because the language is not known until the command line has been read.
- Data files hold both languages side by side: `title` and `title_en`, `action` and `action_en`. `i18n.localize()` picks one when the file is loaded. A configuration example has an `_en` twin only when it contains comments, and the two may differ in comments only.
- The Markdown report has one template per language, with the same logic and layout. The HTML report has one template for both languages, in which every sentence is a `tr()` call.
- Codes are not translated. In JSON, `status` and `severity` are the same in both languages, and labels such as 양호 or Pass are produced by `models.status_label()` and `models.severity_label()`.
- The MCP server answers each call in the language the call names. It does not fix the language for the process: `i18n.use_language()` sets it for one thread or task, so calls that overlap do not affect each other. Tool names, tool descriptions and the server instructions are English only, like codes, because the model reads them.
- `tests/unit/test_i18n.py` checks all of the above: no Korean sentence without an English one, the same values in both, matching data keys, matching templates, and an English report with no Korean in it.

## HTML report

- `report/html.py` renders the same `Report` as the Markdown report. It adds views that are computed, not stored: the results by KISA guide item (`kisa_rows`, `kisa_coverage`), the results by ISMS-P control (`isms_rows`) and the comparison with an earlier result (`compare`). The JSON format does not change.
- A guide item gets an automated result only from the checks that test its own criterion (`kisa_web`). Checks that reduce the same risk (`kisa_web_related`) are listed beside it and do not decide it.
- The file is self-contained. It has no script, no inline style attribute and no external resource, and its Content-Security-Policy allows only the style sheet inside it, by hash (`style_hash`). The cells a reviewer fills in are `contenteditable`, which needs no script.
- The template is rendered with autoescaping on. Summaries, notes and remediation texts mark values with backticks, and the `rich` filter escapes the whole text before it turns those spans into `<code>`, so no markup from the scanned server can reach the page. Control characters and bidi marks are shown as `\uXXXX` (`clean`).
- `report/load.py` reads a saved JSON result for `webposture report` and `--baseline`. It maps the Korean labels that results before 0.2.0 carry to the codes used since. A baseline for another host, or one that is not earlier, is refused (`ComparisonError`), and the `scan` command reads the baseline before it sends any request.

## Server-side inspection and the assessment worksheet

- `serverside/nginx.py`, `apache.py` and `tomcat.py` each consist of a part that reads the configuration and one function per item. An item function returns a `Verdict` (status, summary, grounds) and takes only files and a list of processes as input, so it is tested with configurations in a temporary directory.
- `serverside/run.py` finds the servers, runs the inspection and saves and reads the result (`Inspection`) as JSON. A server the guide does not name as a target of an item is recorded as "not applicable", and a server whose configuration could not be read as "could not check". When only part of a configuration was read, each server module reports what was missed, and `hold_back` in `serverside/model.py` turns the passes that part could change into "could not check". The guide's target servers are listed in `GUIDE_TARGETS` in `serverside/model.py`.
- There are five verdict values: the four of a check plus "needs review" (`review`), used for an item whose configuration was read but which still turns on a judgment only the operator can make.
- `assessment.py` writes the worksheet (YAML) from the guide items no automated check judges directly and reads only the entries that were filled in. Verdict words are accepted in both languages.
- `kisa_extra` in `report/html.py` merges the three results. An item an outside check judges directly keeps that result; for the others the assessor's record comes first, then the server-side inspection. The JSON format of `Report` does not change: the two results are passed as files of their own (`inspection.json`, `assessment.yaml`).

## MCP server

- `mcp_server.py` is a second entry point beside `cli.py`, not a second core. `scan` calls `require_verified()`, writes the scan log and calls `run_scan()`, in the order the `scan` command does. The tool has no argument that changes the gate, the resolvers or the request limits.
- The server uses standard input and output only. It has no network transport, because the verification record is on the user's machine.
- Blocking work (DNS lookups, a scan) runs on a worker thread. One lock allows one scan at a time, and it is taken before the gate, so the addresses the gate confirms are still fresh when the probes start.
- A verification token never appears in a result. Tools return the TXT record value, which is the digest of the token.
- Failures the caller can act on (a refused scan, a broken store, an unknown check) are returned as tool errors with the same sentences as the command line. The `mcp` package is imported only by this module and `mcp_local.py`, so the command line works without it.
- The local tools (`inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit`, `assess_init`, `report`, `demo`) are in `mcp_local.py`. Each calls the function its command calls (`run_inspection()`, `run_audit()`, `run_windows_audit()`, `run_db_audit()`, `run_net_audit()`, `render_worksheet()`, `render_html()`) and returns the result object rendered as a summary or as the JSON document of the command. Secrets are masked where a finding is built, so no second masking step exists that the server could miss.
- A model chooses the arguments of a tool, so `mcp_local.py` decides what a call may reach before anything is read: `allowed_path()` resolves a path and accepts it only inside a directory of `WEBPOSTURE_MCP_PATHS`, `allowed_db_target()` limits `db_audit` to this machine and the hosts and ports of `WEBPOSTURE_MCP_DB_HOSTS`, and the database password is read from the environment inside `connect_database()` and passed to the driver only. Each call that reads a file or connects is written to the scan log first.
- A check that was given a path runs inside `confine.confined()`. The modules that read configuration call `confine.check()` where they open a file or list a directory (`_read()` in `nginx.py` and `apache.py`, the XML readers of `tomcat.py` and `iis.py`, `files.entry()`, `Facts.text()` and `Facts.stat()`, and `confine.walk()` in place of `os.walk()`), so a file an `include` line names or a link points to outside the allowed directories is reported as not read, in the way a permission error is. Nothing is confined on the command line.
- In a summary, evidence lines go through `span()` and the sentences and notes through `plain()`, because both can carry text that was read. Messages of the file loaders go through `file_problem()`, which keeps the first line only, so a parser's quotation of the file is not passed on.
- How the tools are used is described in [mcp.md](mcp.md).

## Adding a probe

1. Create a class in `probes/` and implement `run(self, target: VerifiedTarget) -> Observation`.
2. Connect to `target.addresses` without resolving the host name again. These are the addresses confirmed during verification.
3. Send only read-only requests. Put `webposture.USER_AGENT` in the request. Write every message a reader may see with `tr()`.
4. Confirm that `tests/unit/test_probes_gate.py` passes.
