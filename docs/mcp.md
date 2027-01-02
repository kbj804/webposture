# MCP server

English | [한국어](mcp.ko.md)

`webposture mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server. An MCP client such as Claude Code or Claude Desktop starts the command and calls webposture's checks as tools, so a request such as "check the security settings of example.com" can be answered inside the conversation. The server is available from webposture 0.4.0.

The server adds no new way to scan. Every tool goes through the same ownership gate, request limits and scan log as the command line.

From 0.14.0 the server also offers the local checks: the inspection of web server configuration, the Unix, Windows and DBMS audits, the audit of a saved network device configuration, the assessment worksheet, the report from a saved result and the example report. These tools read the machine the server runs on. Which files and databases a call may reach is decided by the person who configures the server, not by the model, as [Local tools](#local-tools) sets out.

## Tools

| Tool | What it does | Network access |
| --- | --- | --- |
| `list_domains` | Lists the domains whose ownership verification was started or completed on this machine | None |
| `start_verification` | Creates the verification token for a domain, or returns the existing one, and gives the DNS TXT record to add | None |
| `check_verification` | Looks up the TXT record at two public DNS resolvers and records the domain as verified when both confirm it | The two resolvers |
| `scan` | Scans a host of a verified domain and returns the report | The verified host |
| `list_checks` | Lists every check with its ID, title, severity and pass criterion | None |
| `explain_check` | Explains one check: criterion, mapping to KISA and ISMS-P, and the fix with configuration examples | None |
| `demo` | Returns an example report built from mock responses, with no domain and no setup | None |
| `inspect` | Reads the Nginx, Apache, Tomcat and IIS configuration of this machine and judges the server-side KISA web items | None |
| `audit` | Reads the operating system settings of this machine and judges the KISA Unix server items (U-01 to U-67) | None |
| `windows_audit` | Reads the settings of this Windows machine and judges the KISA Windows server items (W-01 to W-64) | None |
| `db_audit` | Connects read-only to a PostgreSQL or MySQL database and judges the KISA DBMS items (D-01 to D-26) | The database, on this machine or on a listed host |
| `net_audit` | Reads a saved Cisco IOS configuration file and judges the KISA network device items (N-01 to N-38) | None |
| `assess_init` | Returns the blank assessment worksheet for the guide items no automated check can judge | None |
| `report` | Makes the Markdown or HTML report again from a saved JSON result | None |

Each tool accepts `lang` (`ko` or `en`) for the language of the sentences in its result.

## Installation

Python 3.11 or later is required. The server needs the `mcp` extra, which installs the MCP Python SDK (2.0 or later). The default installation of webposture does not include it.

```bash
uvx --from "webposture[mcp]" webposture mcp    # run without installing
uv tool install "webposture[mcp]"              # install the command
pipx install "webposture[mcp]"                 # with pipx
```

Without the extra, `webposture mcp` prints the installation command and exits with code 3.

Releases from 0.14.0 are registered on the official [MCP Registry](https://registry.modelcontextprotocol.io/) under the name `io.github.kbj804/webposture`. The entry is `server.json` in the repository. It tells a client to start the server with `uvx`, with the MCP Python SDK added (`--with`), which is the first command above in another form. A client that ignores that part of the entry and runs the package on its own gets the installation message and exit code 3.

The server communicates over standard input and output only. It is started by the client, not by hand: when it is run in a terminal it waits for MCP messages until it is stopped with Ctrl+C.

## Connecting a client

### Claude Code

```bash
claude mcp add webposture -- uvx --from "webposture[mcp]" webposture mcp
```

### Claude Desktop

Open **Settings**, then **Developer**, and select **Edit Config**. This opens `claude_desktop_config.json`. Add the entry below, then quit Claude Desktop completely and start it again.

```json
{
  "mcpServers": {
    "webposture": {
      "command": "uvx",
      "args": ["--from", "webposture[mcp]", "webposture", "mcp"]
    }
  }
}
```

If the client cannot find `uvx`, write the absolute path that `which uvx` prints in `command`.

### Other clients

Any client that starts an MCP server over standard input and output can use the same command and arguments. The following environment variables may be set in the client's configuration.

| Variable | Meaning |
| --- | --- |
| `WEBPOSTURE_LANG` | Language of results when a call does not pass `lang` (`ko` or `en`). Without it the system locale decides |
| `WEBPOSTURE_HOME` | Directory of the verification record and the scan log. The default is `~/.webposture` |
| `WEBPOSTURE_MCP_PATHS` | Directories that a path argument of a local tool may point into, separated by `:` (by `;` on Windows). Without it every path argument is refused |
| `WEBPOSTURE_MCP_DB_HOSTS` | Database hosts `db_audit` may connect to besides this machine, separated by commas. An entry is `host` or `host:port` |
| `WEBPOSTURE_DB_PASSWORD` | Password for `db_audit`, the same variable `webposture db-audit` reads |

The command line and the server share this directory. A domain verified with `webposture verify check` can be scanned through the server, and the reverse.

## Order of use

1. `list_domains` shows whether the domain is verified.
2. For a domain that is not verified, `start_verification` returns the name and value of a TXT record. The user adds the record at the DNS provider. The server cannot change DNS.
3. `check_verification` confirms the record. A DNS change can take a few minutes to appear, and until then the outcome is `not_confirmed`.
4. `scan` returns the report.
5. `explain_check` gives the fix for a failed check, with examples for nginx, Apache and Caddy where the fix is a server setting.

The server instructions, which the client passes to the model, describe this order and the rules in [Safeguards](#safeguards).

The local tools need no domain and no verification, because they send nothing to a web site. `demo` shows what a report looks like before any domain is verified.

## Local tools

The local tools are the commands `inspect`, `audit`, `windows-audit`, `db-audit`, `net-audit`, `assess init`, `report` and `demo` of the command line. Each calls the same code as its command, so the verdicts and the masking of secrets are the same. `inspect`, `audit`, `windows_audit` and `net_audit` judge the machine the server runs on, or a file on it, and `db_audit` judges the database it connects to. None of them changes a setting.

On the command line a person chooses the file to read and the database to connect to. Through MCP a model chooses them, and a model can be misled by text it has read. The server therefore accepts a path or a database host only when the person who configures the server has listed it.

| What a call names | Accepted when |
| --- | --- |
| A path (`nginx`, `apache`, `tomcat`, `iis`, `root`, `config`, `result`, `baseline`, `inspection`, `assessment`, `output`) | The path, after symbolic links and `..` are resolved, is inside a directory listed in `WEBPOSTURE_MCP_PATHS` |
| A database host (`host` of `db_audit`) | The host is `localhost`, `127.0.0.1` or `::1`, or is listed in `WEBPOSTURE_MCP_DB_HOSTS`. On a listed host the port must be the one listed with it (`host:port`) or the default port of the product |
| A database password | Never. The password is read from `WEBPOSTURE_DB_PASSWORD` and is not an argument of any tool |

Without `WEBPOSTURE_MCP_PATHS` the tools still work where they need no path: `inspect` looks for servers in the usual places, `audit` reads this machine from `/`, and `windows_audit`, `demo` and `assess_init` take no path. A refused call returns an error result that names the variable to set, and no file is opened. An entry of `WEBPOSTURE_MCP_PATHS` that is not an absolute path is ignored, because it would depend on the directory the client starts the server in.

The variables are set where the client starts the server. For Claude Code:

```bash
claude mcp add webposture --env WEBPOSTURE_MCP_PATHS=/srv/audit -- uvx --from "webposture[mcp]" webposture mcp
```

For Claude Desktop and other clients that use a JSON configuration, `db_audit` also needs the `dbaudit` extra for the database driver:

```json
{
  "mcpServers": {
    "webposture": {
      "command": "uvx",
      "args": ["--from", "webposture[mcp,dbaudit]", "webposture", "mcp"],
      "env": {
        "WEBPOSTURE_MCP_PATHS": "/srv/audit",
        "WEBPOSTURE_DB_PASSWORD": "the password of the audit account"
      }
    }
  }
}
```

A password written in a configuration file can be read by anyone who can read that file. An account made for the audit, with read rights only, limits what the password is worth.

In Claude Code the extra is named in the same way, in the command that adds the server:

```bash
claude mcp add webposture --env WEBPOSTURE_MCP_PATHS=/srv/audit -- uvx --from "webposture[mcp,dbaudit]" webposture mcp
```

A server that was started without the extra returns an error result from `db_audit` before any connection is made. The result says that the database driver is not installed, names `pip install 'webposture[dbaudit]'` and adds that a command run with `uvx` names the extra in `--from`. The `pip` command applies to an installation made with `pip`. When the client starts the server with `uvx`, the extra is added by changing the `--from` argument as above and adding the server again.

The database driver of the extra is published for particular Python versions. Where the Python that `uvx` selects has no file of the driver, `uvx` can select an older release of webposture that has no `dbaudit` extra, and it prints only a warning. In one run, on a computer where `uvx` selected a free-threaded build of Python 3.14, the arguments above started version 0.7.0. Naming a Python version (`uvx --python 3.13 --from "webposture[mcp,dbaudit]" webposture mcp`) started the current version, and naming the webposture version in the `--from` argument (`webposture[mcp,dbaudit]==<version>`) ended in an error in place of an older release. `webposture --version` with the same arguments shows which version `uvx` starts.

## Running in a container

The repository holds a `Dockerfile` that builds an image of the server. No image is published to a registry, so the image is built from the repository. The build installs the dependency versions recorded in `uv.lock`, and the server runs in the container under an account without root rights.

```bash
docker build -t webposture-mcp .
```

The client starts the container in place of `uvx`. The `-i` option keeps standard input open, which the server communicates over. The volume keeps the verification record and the scan log, which are otherwise lost when the container ends.

```json
{
  "mcpServers": {
    "webposture": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-v", "webposture-data:/home/webposture/.webposture", "webposture-mcp"]
    }
  }
}
```

A container has its own file system, which changes what the local tools can reach.

| Tools | In a container |
| --- | --- |
| `list_domains`, `start_verification`, `check_verification`, `scan` | The same as outside a container. Without the volume a domain has to be verified again at every start |
| `list_checks`, `explain_check`, `demo`, `assess_init` without a path | The same as outside a container |
| `inspect`, `audit`, `net_audit` and `assess_init` with a path, `report` | Read only directories that are mounted into the container and listed in `WEBPOSTURE_MCP_PATHS`. The HTML report needs a directory that is mounted writable |
| `audit` without `root`, `inspect` without a path | `audit` reads the file system of the container, not of the host, so its result says nothing about a server. `inspect` finds no web server and returns an error |
| `db_audit`, `windows_audit` | Not available. The image does not include the database drivers, and it is a Linux image |

The following command mounts a configuration directory of the host read-only and allows the tools to read it.

```bash
docker run -i --rm -v /etc/nginx:/audit/nginx:ro -e WEBPOSTURE_MCP_PATHS=/audit webposture-mcp
```

Two things follow from judging a mounted copy. The items of `audit` that judge the owner of a file use the owner that the container sees. Where the mount does not keep the owner of the host, these items are reported as "fail" whatever the files hold: under Docker Desktop on macOS the mounted files appeared as owned by the account of the container, and U-15, U-16 and U-19 were reported as "fail". An item whose file is not in the copy is judged as on a host that does not have the file, which for the items on the owner and permissions of a file is a pass. Only where the missing file is one that every host has (`/etc/passwd`, `/etc/group`, the shadow file) is the pass held back to "could not check". A copy should therefore hold every file the items read, not a selection.

The image was built and its tools were called with the client of the MCP Python SDK. The image built from version 0.15.0 was also started from Claude Code, and the result is recorded under [Limitations](#limitations). It has not been run from Claude Desktop.

## Tool reference

### `scan`

| Argument | Meaning |
| --- | --- |
| `host` (required) | Host to scan, such as `example.com` or `www.example.com`. A URL is reduced to its host. IP addresses are refused |
| `format` | `markdown` (default) or `json` |
| `exposure` | When `true`, the exposure checks (EXP-01 to EXP-08) and the zone transfer check (DNS-04) run as well. The default is `false` |
| `lang` | `ko` or `en` |

The result is the report as text. `markdown` is the same report that `webposture scan` writes to `report.md`: results by check, the fix for each failed check, the post-quantum readiness score and the list of requests sent. `json` is the same data that `webposture scan --format json` writes, with `schema_version` identifying the format. The JSON form carries the key of each fix, not its text, so `explain_check` supplies the fixes.

With `exposure`, at most 51 more requests are sent: GET requests to a fixed list of 32 paths beyond the first page, and two OPTIONS requests and one TRACE request. No request that writes, such as PUT or DELETE, is sent. A firewall or a security operations team may record these requests as probing for vulnerabilities, so the description of the tool tells the model to set the argument only when the user asked for the exposure checks. The same argument also runs the zone transfer check (DNS-04), which sends one zone transfer request to each name server of the verified domain (at most 8). The report of a scan without it lists the nine checks as not run. The paths requested and how the verdicts are reached are set out in the [check guide: exposure](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.md).

DNS-01 to DNS-03 are judged, as on the command line, from lookups at two public DNS resolvers, and no argument concerns them. How DNS-04 makes its request is set out in the [check guide: DNS](https://github.com/kbj804/webposture/blob/main/docs/checks/dns.md#dns-04-dns-zone-transfer-restriction).

The server does not write the report to a file. Saving it is left to the client.

A scan that did not run is returned as an error result with the reason: the domain is not verified, the TXT record can no longer be confirmed, the host points to a non-public address, the scan log cannot be written, or nothing answered on ports 80 and 443. An error result means that there is no scan result.

While a scan runs, the server sends progress notifications in four steps (ownership check, HTTP headers, TLS handshakes, certificate) to clients that ask for them. A scan opens about 30 connections at no more than 5 per second, so it takes several seconds or more.

### `start_verification` and `check_verification`

Both take `domain`. A host name such as `www.example.com` is reduced to its registrable domain (`example.com`), which is the unit of verification and covers its subdomains.

`start_verification` returns `record_name`, `record_value` and `already_verified`. Calling it again returns the same record, so a TXT record that is already in DNS stays valid.

`check_verification` returns `outcome`, which is `verified`, `not_confirmed` (a resolver answered and the value was not there) or `lookup_failed` (a resolver could not be asked), and the answer of each resolver.

### `list_domains`, `list_checks` and `explain_check`

These read local data only. `explain_check` takes `check_id`, such as `PQC-01`, and returns the pass criterion, the severity, the mapped KISA and ISMS-P items, and the fix (`fix`, `fix_examples`, `fix_note`).

### `inspect`, `audit`, `windows_audit`, `db_audit` and `net_audit`

The five audit tools share the `format` argument.

| `format` | Result |
| --- | --- |
| `summary` (default) | Markdown text: the number of items by result, then every item that is "fail", "needs review" or "could not check" with its evidence lines, then the codes of the other items and the notes |
| `json` | Every item in full, the same document the command writes to its result file (`inspection.json`, `os-audit.json`, `windows-audit.json`, `db-audit.json`, `net-audit.json`) |

The other arguments are those of the command.

| Tool | Arguments | Notes |
| --- | --- | --- |
| `inspect` | `nginx`, `apache`, `tomcat`, `iis` (paths) | Without a path the servers of this machine are found in the usual places, and `nginx -v` or the Apache control program is run for the installed version. With a path only the configuration named is inspected and no program is run |
| `audit` | `root` (path) | Without `root` this machine is read from `/`, which can take a minute. `root` names a directory that holds a copied set of settings. A copy is judged by the operating system that its `/etc/os-release` names (Linux or Solaris), also when the server runs on another operating system such as macOS. The server has to run on a POSIX system for this, because the items read owners and permission bits. A copy without that file is judged by the rules of the operating system the server runs on, so it should come from the same operating system, and where the server runs on an operating system the audit does not judge, every item of such a copy is "could not check". A pass that rests on a file every host has (`/etc/passwd`, `/etc/group`, the shadow file) and the copy lacks is reported as "could not check", and the result of a copy carries a note that says how a copy is judged |
| `windows_audit` | None | Runs only when the server runs on Windows. Elsewhere the result is an error |
| `db_audit` | `product` (`postgres` or `mysql`, required), `user` (required), `host`, `port`, `dbname` | The session is read-only and only statements that read, such as SELECT and SHOW, are run. Needs the `dbaudit` extra |
| `net_audit` | `config` (path, required), `vendor` (`cisco`) | Reads the file only and connects to no device. A file larger than 5 MB is refused |

Every evidence line in a summary is wrapped in a code span, with control characters and backticks removed and long lines cut. The sentence of an item and the notes can quote a name or a value that was read, so they are put on one line with control characters and backticks removed, and cannot start a heading or a list of their own. Both are text read from a configuration file, the host or the database, so the server instructions tell the model to treat them as untrusted data. "Needs review" means that a person has to decide, and "could not check" means that the item could not be read. Neither is a pass or a failure.

What each audit judges, and what it leaves to a person, is set out in the [KISA guide mapping](https://github.com/kbj804/webposture/blob/main/docs/kisa-guide.md).

### `assess_init`, `report` and `demo`

`assess_init` returns the blank assessment worksheet as YAML text. `result` (a saved scan result) and `inspection` (a saved inspection) are optional paths, as for `webposture assess init`. The server writes no file. The client or the user saves the text, a person fills it in, and `report` puts it into the HTML report.

`report` reads a scan result saved as JSON and makes the report again. The report is written in the language of the scan that produced the result, which the saved result records in `language`. `lang` does not change it: `lang` decides only the language of the confirmation and of an error result.

| Argument | Meaning |
| --- | --- |
| `result` (required) | Path of the saved result |
| `format` | `markdown` (default) returns the report as text. `html` writes the report to `output` and returns a confirmation |
| `output` | With `html`: path of the `.html` file to create. An existing file is not overwritten |
| `baseline`, `inspection`, `assessment` | With `html`: an earlier result of the same host, a saved inspection and a filled-in worksheet, as for `webposture report` |

The HTML report is about 130 kB, which is more than a client usually accepts as a tool result. For that reason it is written to a file and not returned.

`demo` returns the example report of `webposture demo` as Markdown. Its first line states that the report is an example built from mock responses and not the result of scanning a real site.

## Language

Tool names, tool descriptions and the server instructions are in English in both languages. Their reader is the model, and they are treated like the codes in JSON. Sentences in a result (messages, the report, check titles and fixes) are written in the language named by `lang`. The one exception is the report that `report` makes from a saved result, which keeps the language of that result. Calls that overlap are each answered in their own language.

## Safeguards

- Ownership gate. `scan` calls the same gate as the command line, and the gate checks the TXT record again at every scan. No tool and no argument skips it. The DNS resolvers used for verification are fixed and cannot be set by an argument or an environment variable.
- Tokens. A verification token never appears in a result. The tools return only the TXT record value, which is the SHA-256 digest of the token and is public in DNS.
- Text from the scanned server. Header values, cookie names and certificate names in a report are text chosen by the scanned server. The report wraps them in code spans and cuts long values, and the server instructions and the description of `scan` tell the model to treat them as untrusted data, not as instructions. This reduces the risk of instructions hidden in a response header. It does not remove it, and the client and its user decide how results are used.
- No network transport. The server has no HTTP transport and opens no listening port. The verification record and the tokens are on the user's machine, and a network transport would let another party start scans from it.
- Request limits. A scan opens at most 100 connections and at most 5 per second, as on the command line. The server runs one scan at a time. A second `scan` call waits for the first to finish.
- Scan log. Each scan is written to `~/.webposture/audit.log` before it starts, with `"via": "mcp"`. A scan that cannot be logged does not run. A call of a local tool that reads a file or connects to a database is written to the same log in the same way, with the paths, or the host, port, database name and account. A password is never written.
- Paths. A path argument is resolved first and is accepted only inside a directory listed in `WEBPOSTURE_MCP_PATHS`. A symbolic link or `..` that leads out of such a directory is refused, and the refusal repeats the path as it was given, not where it leads. A check that was given a path stays confined while it runs: a file that the configuration includes (the `include` lines of nginx and Apache, the application directory of Tomcat, the site directories of IIS), or that a link inside a copied tree points to, is read only when it is inside an allowed directory too. Otherwise it is reported as not read and the items that depend on it are "could not check". The permission bits and owner of such a path are not read either. This limit covers what the checks read and is not a sandbox: a directory that other tools can write to should not be listed.
- Database. `db_audit` connects only to this machine or to a host listed in `WEBPOSTURE_MCP_DB_HOSTS`, and on a listed host only to the port listed with it or the default port of the product, so a model cannot be led to send the password to another host or to another service of a listed host. On this machine any port is accepted. The password is read from `WEBPOSTURE_DB_PASSWORD`. When that variable is not set, no password is passed and the driver's own defaults apply, which for PostgreSQL include `PGPASSWORD`, a password file and peer or trust authentication. No tool has an argument for a password, and the server instructions tell the model never to ask for one in the conversation. `user` and `dbname` are accepted as plain names only, so neither can carry connection options or a URL. The session is set read-only, and a statement that is not a plain read is refused before it is sent.
- Secrets in results. A local tool returns the result object of its command, so secrets are masked where a finding is built, before any output exists: passwords, SNMP community strings and SNMPv3 keys in a device configuration, credentials in URLs, and values of settings whose name contains words such as `password`, `secret`, `token` or `key`. The contents of the shadow file and password hashes of a database are never read. Masking is a net for the known places of a secret and not a guarantee, as on the command line.
- Files. The server writes the verification record and the scan log. `report` with `format` set to `html` creates the one file named by `output`, inside an allowed directory, and never replaces an existing file. The server writes no other file.
- Tool annotations. `list_domains`, `list_checks`, `explain_check`, `demo`, `inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit` and `assess_init` are marked read-only. `start_verification`, `check_verification`, `scan` and `report` are not, so a client that asks for confirmation before tools with side effects asks before a scan and before a report file is written. Whether it asks is the client's decision.

## Limitations

- The server offers tools only. It has no MCP resources and no prompts.
- There is no equivalent of `--fail-under`. Thresholds for CI belong to the command line.
- A scan or an audit that has started runs to its end even if the client cancels the call.
- `db_audit` judges PostgreSQL and MySQL, and `net_audit` judges Cisco IOS, as on the command line. `db_audit` does not prompt for a password.
- `demo` returns Markdown only, and `report` does not return HTML as a result. The JSON and HTML forms of the example report are available from `webposture demo`.
- The server is tested with the client of the MCP Python SDK, in process and over standard input and output (`tests/unit/test_mcp_server.py` and `tests/unit/test_mcp_local.py`). The local tools are tested with configuration files, file trees and database answers prepared for the tests. `windows_audit` has not been run through the server on Windows. `db_audit` has been run through the server against a running database only in the run of 2 January 2027 below, against PostgreSQL and not against MySQL.
- Version 0.15.0 was run in Claude Code 2.1.358 on macOS on 1 January 2027. The server was added with the command under [Claude Code](#claude-code), with `WEBPOSTURE_MCP_PATHS` and `WEBPOSTURE_HOME` set, and a non-interactive session (`claude -p`) called all fourteen tools with files made up for the run. Twelve tools returned the expected result or the expected refusal: `list_domains`, `list_checks`, `explain_check`, `demo`, `assess_init`, `start_verification`, `check_verification`, `scan` (refused for a domain that was not verified), `inspect` (a configuration inside the listed directory was judged and a path outside it was refused), `net_audit` (none of the made-up secrets appeared in the result), `report` (Markdown, and HTML written to a new file) and `windows_audit` (an error result, because the machine was not Windows). `audit` was called with a copy of Linux settings and returned "could not check" for every item, because the server ran on macOS. `db_audit` refused a host that was not listed, and made no connection to this machine because the server had been started without the `dbaudit` extra.
- Version 0.15.0 was run again in Claude Code 2.1.358 on macOS on 2 January 2027, for `audit` and `db_audit`. A non-interactive session (`claude -p`) loaded two servers from a configuration file (`--mcp-config` with `--strict-mcp-config`): the image under [Running in a container](#running-in-a-container), built from the source of 0.15.0, with a copy of Linux settings made up for the run mounted read-only, and a server started with `uvx --python 3.13 --from "webposture[mcp,dbaudit]" webposture mcp`. `audit` with `root` set to the mounted copy judged all 67 items (10 "fail", 13 "needs review", 44 pass) and reported as "fail" the settings written into the copy for the run: root login over SSH, the maximum password age, a second account with UID 0 and a shared UID. `audit` without `root` judged the file system of the container (5 "fail", 16 "needs review", 1 "could not check", 45 pass). `db_audit` was called against a PostgreSQL 17 server that was started for the run and held no data of its own, and returned the summary (1 "fail", 9 "needs review", 2 pass, 14 not applicable) and the JSON form of the result. The password of the run appeared in no result, in the scan log or in the log of the database. A call to a closed port returned the connection failure.
- The judging of a copy by its own operating system, and the holding back of a pass when a copy lacks a file every host has, were added in 0.16.0. They are tested on Linux with file trees made for the tests and with the name of another operating system given to the audit. Before the release the command line was run on macOS, from the source, with a copy of Linux settings made up for the check: the copy was judged as Linux (10 "fail", 13 "needs review", 1 "could not check", 43 pass), with U-18 "could not check" because the copy held no `/etc/shadow`, and the same copy without `/etc/os-release` was "could not check" for all 67 items. After the release, on 2 January 2027, the MCP tool `audit` of 0.16.0 was called in Claude Code 2.1.358 on macOS with the same two copies, from a server started with `uvx --python 3.13 --from "webposture[mcp]==0.16.0" webposture mcp`. Both calls returned the same verdicts as the command line, and the `hostname` of both results was empty.
- Not run in Claude Code: a scan of a verified domain, `audit` on a server in use, `db_audit` against MySQL or against a database in use, `windows_audit` on Windows, and the interactive screen. The server has not been run in Claude Desktop.
