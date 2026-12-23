# MCP server

English | [한국어](mcp.ko.md)

`webposture mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server. An MCP client such as Claude Code or Claude Desktop starts the command and calls webposture's checks as tools, so a request such as "check the security settings of example.com" can be answered inside the conversation. The server is available from webposture 0.4.0.

The server adds no new way to scan. Every tool goes through the same ownership gate, request limits and scan log as the command line.

## Tools

| Tool | What it does | Network access |
| --- | --- | --- |
| `list_domains` | Lists the domains whose ownership verification was started or completed on this machine | None |
| `start_verification` | Creates the verification token for a domain, or returns the existing one, and gives the DNS TXT record to add | None |
| `check_verification` | Looks up the TXT record at two public DNS resolvers and records the domain as verified when both confirm it | The two resolvers |
| `scan` | Scans a host of a verified domain and returns the report | The verified host |
| `list_checks` | Lists every check with its ID, title, severity and pass criterion | None |
| `explain_check` | Explains one check: criterion, mapping to KISA and ISMS-P, and the fix with configuration examples | None |

Each tool accepts `lang` (`ko` or `en`) for the language of the sentences in its result.

## Installation

Python 3.11 or later is required. The server needs the `mcp` extra, which installs the MCP Python SDK (2.0 or later). The default installation of webposture does not include it.

```bash
uvx --from "webposture[mcp]" webposture mcp    # run without installing
uv tool install "webposture[mcp]"              # install the command
pipx install "webposture[mcp]"                 # with pipx
```

Without the extra, `webposture mcp` prints the installation command and exits with code 3.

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

Any client that starts an MCP server over standard input and output can use the same command and arguments. Two environment variables may be set in the client's configuration.

| Variable | Meaning |
| --- | --- |
| `WEBPOSTURE_LANG` | Language of results when a call does not pass `lang` (`ko` or `en`). Without it the system locale decides |
| `WEBPOSTURE_HOME` | Directory of the verification record and the scan log. The default is `~/.webposture` |

The command line and the server share this directory. A domain verified with `webposture verify check` can be scanned through the server, and the reverse.

## Order of use

1. `list_domains` shows whether the domain is verified.
2. For a domain that is not verified, `start_verification` returns the name and value of a TXT record. The user adds the record at the DNS provider. The server cannot change DNS.
3. `check_verification` confirms the record. A DNS change can take a few minutes to appear, and until then the outcome is `not_confirmed`.
4. `scan` returns the report.
5. `explain_check` gives the fix for a failed check, with examples for nginx, Apache and Caddy where the fix is a server setting.

The server instructions, which the client passes to the model, describe this order and the rules in [Safeguards](#safeguards).

## Tool reference

### `scan`

| Argument | Meaning |
| --- | --- |
| `host` (required) | Host to scan, such as `example.com` or `www.example.com`. A URL is reduced to its host. IP addresses are refused |
| `format` | `markdown` (default) or `json` |
| `exposure` | When `true`, the exposure checks (EXP-01 to EXP-08) and the zone transfer check (DNS-04) run as well. The default is `false` |
| `lang` | `ko` or `en` |

The result is the report as text. `markdown` is the same report that `webposture scan` writes to `report.md`: results by check, the fix for each failed check, the post-quantum readiness score and the list of requests sent. `json` is the same data that `webposture scan --format json` writes, with `schema_version` identifying the format. The JSON form carries the key of each fix, not its text, so `explain_check` supplies the fixes.

With `exposure`, at most 40 more requests are sent: GET requests to a fixed list of 25 paths beyond the first page, and two OPTIONS requests and one TRACE request. No request that writes, such as PUT or DELETE, is sent. A firewall or a security operations team may record these requests as probing for vulnerabilities, so the description of the tool tells the model to set the argument only when the user asked for the exposure checks. The same argument also runs the zone transfer check (DNS-04), which sends one zone transfer request to each name server of the verified domain (at most 8). The report of a scan without it lists the nine checks as not run. The paths requested and how the verdicts are reached are set out in the [check guide: exposure](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.md).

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

## Language

Tool names, tool descriptions and the server instructions are in English in both languages. Their reader is the model, and they are treated like the codes in JSON. Sentences in a result (messages, the report, check titles and fixes) are written in the language named by `lang`. Calls that overlap are each answered in their own language.

## Safeguards

- Ownership gate. `scan` calls the same gate as the command line, and the gate checks the TXT record again at every scan. No tool and no argument skips it. The DNS resolvers used for verification are fixed and cannot be set by an argument or an environment variable.
- Tokens. A verification token never appears in a result. The tools return only the TXT record value, which is the SHA-256 digest of the token and is public in DNS.
- Text from the scanned server. Header values, cookie names and certificate names in a report are text chosen by the scanned server. The report wraps them in code spans and cuts long values, and the server instructions and the description of `scan` tell the model to treat them as untrusted data, not as instructions. This reduces the risk of instructions hidden in a response header. It does not remove it, and the client and its user decide how results are used.
- No network transport. The server has no HTTP transport and opens no listening port. The verification record and the tokens are on the user's machine, and a network transport would let another party start scans from it.
- Request limits. A scan opens at most 100 connections and at most 5 per second, as on the command line. The server runs one scan at a time. A second `scan` call waits for the first to finish.
- Scan log. Each scan is written to `~/.webposture/audit.log` before it starts, with `"via": "mcp"`. A scan that cannot be logged does not run.
- Files. The server writes only the verification record and the scan log. It writes no other file.
- Tool annotations. `list_domains`, `list_checks` and `explain_check` are marked read-only. `start_verification`, `check_verification` and `scan` are not, so a client that asks for confirmation before tools with side effects asks before a scan. Whether it asks is the client's decision.

## Limitations

- The server offers tools only. It has no MCP resources and no prompts.
- There is no equivalent of `--fail-under`. Thresholds for CI belong to the command line.
- A scan that has started runs to its end even if the client cancels the call.
- As of 0.4.0 the server is tested with the client of the MCP Python SDK, in process and over standard input and output (`tests/unit/test_mcp_server.py`). It has not been run end to end in Claude Desktop or Claude Code.
