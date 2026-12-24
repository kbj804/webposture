# tests/lab

English | [한국어](README.ko.md)

These tests verify webposture against real web servers. They do not run in CI and are run by hand. There are three kinds.

| File | What it verifies | Requirements | Status |
| --- | --- | --- | --- |
| `test_examples.py` | That the configuration examples in the fixes work on nginx, Apache and Caddy | The servers installed. Docker is not needed | Passes on nginx 1.24, Apache 2.4.58 and Caddy 2.6.2 |
| `test_lab.py` | That TLS probe results match the configuration of nginx servers whose configuration is known | Docker | Passes on five nginx 1.29 (OpenSSL 3.5.5) servers |
| `test_inspect.py` | That the verdicts of the server-side inspection (`webposture inspect`) match the configuration and the behaviour of real nginx and Apache | The servers installed. Docker is not needed | Passes on nginx 1.24 and Apache 2.4.58 |

## Verifying the fix examples (`test_examples.py`)

```bash
uv run pytest tests/lab/test_examples.py -s
```

- Each example is put into a minimal configuration to confirm that it passes the server's configuration test (`nginx -t`, `apache2 -t`, `caddy adapt`).
- A server with all examples applied is started on `127.0.0.1` and a full scan is run, to confirm that the checks the examples address (TLS-01 through TLS-05, TLS-07, TLS-09, HDR-01 through HDR-05, HDR-07 and HDR-08) are decided as pass. The same checks are also confirmed to fail on an nginx without the examples.
- A site with a directory listing, a `.git` directory, a `.env` file and a login page is served by nginx, Apache and Caddy and the exposure checks (`--exposure`) are run, to confirm that EXP-01 through EXP-04 are decided as fail and, once the examples are applied, as pass. nginx and Caddy have none of the pages EXP-03 looks for, so EXP-03 is decided as fail on Apache only. The same runs cover EXP-05 through EXP-08: nginx fails EXP-05 and EXP-06 with its own 404 page, Apache with the version line, WebDAV and TRACE left on fails all four, and Caddy, which answers a missing file without a body, passes all four; with the examples applied every server passes. Two more tests record limits: nginx with `dav_methods` still passes EXP-07, because nothing shows in its answer to OPTIONS, and on Apache a `Dav Off` block that is only added leaves WebDAV on, which is why the example says to change the `Dav On` line itself. A third one shows why EXP-08 does not pass on a redirect: an Apache that redirects its first page answers `TRACE /` with 302 while TRACE is still on, and the verdict is "could not check". An nginx that listens on port 80 only is confirmed to fail TLS-09. The scan connects from `127.0.0.1`, so the test applies the Apache `Require local` example as `Require all denied`.
- Tests for servers that are not installed are skipped. The Caddy test needs ports 80 and 443 on `127.0.0.1` to be available.
- For the hybrid group example, when the server's OpenSSL is older than 3.5 or Caddy is older than 2.10, the test confirms only that the example produces an error on that version. Whether the example actually changes PQC-01 to pass has to be confirmed with the Docker servers below.

## Verifying the server-side inspection (`test_inspect.py`)

```bash
uv run pytest tests/lab/test_inspect.py -s
```

- The default configuration installed on this machine (`/etc/nginx/nginx.conf`, the main configuration file of Apache) is read without an error.
- The configurations the inspection reads are first passed through the server's own configuration check (`nginx -t`, `apache2 -t`), which shows that the parser reads what the server accepts, and the verdicts are then compared with what the configuration says.
- The defaults and behaviours the verdicts rest on are observed on a server running on `127.0.0.1`: that nginx and Apache follow symbolic links by default and answer 403 with `disable_symlinks on` and `Options None`, that on nginx an `alias` whose trailing slash does not match lets a request read a file in the parent directory, that nginx refuses a request body of 2 MiB by default and accepts it with `client_max_body_size 0`, that SSI runs only when it is switched on (on Apache only with `mod_include` loaded and `Options` allowing it), and that Apache refuses a body over `LimitRequestBody` with 413.
- Tomcat is not part of this test. The verdicts for Tomcat are covered by the unit tests (`tests/unit/test_serverside_tomcat.py`); the default configuration files of Tomcat 10.1 were run through the inspection by hand.

## Verifying the TLS probes (`test_lab.py`)

nginx servers with known configurations are started with Docker, and the results of the TLS probes are compared with the configurations.
The unit tests (`tests/unit/test_tls_probes_local.py`) do the same verification against servers that use Python's OpenSSL,
and this does it once more against real nginx.

On 22 December 2026 the tests were run with the nginx 1.29 image (OpenSSL 3.5.5) and all five servers passed. In the first run two expected values were wrong and were corrected.

- nginx's default cipher suite list (`HIGH:!aNULL:!MD5`) accepts RSA key exchange in TLS 1.2. For a server with no `ssl_ciphers` setting, a fail on TLS-04 is correct.
- The order in `ssl_ecdh_curve` is applied as the server's preference only with `ssl_prefer_server_ciphers on`. Without it, the order offered by the client is followed.

### Servers

| Service | Port | Configuration | Expected result |
| --- | --- | --- | --- |
| `modern` | 8441 | TLS 1.2 and 1.3. ECDHE suites only. Groups are the OpenSSL defaults | Hybrid supported and preferred. RSA key exchange not accepted |
| `no-hybrid` | 8442 | `ssl_ecdh_curve X25519:prime256v1` | No hybrid |
| `hybrid-last` | 8443 | `ssl_ecdh_curve X25519:prime256v1:X25519MLKEM768`, `ssl_prefer_server_ciphers on` | Hybrid supported, classical group selected first |
| `legacy` | 8444 | TLS 1.0 and later, `ssl_ciphers ALL:@SECLEVEL=0` | TLS 1.0 and 1.1 accepted, RSA key exchange accepted |
| `hybrid-example` | 8445 | The nginx example that webposture gives as the fix for PQC-01, unchanged | Hybrid supported and preferred |

All servers bind to `127.0.0.1` only.

### Running

```bash
cd tests/lab
./make-certs.sh                 # creates self-signed certificates in certs/
docker compose up -d
docker compose exec modern nginx -V 2>&1 | grep -o 'OpenSSL [0-9.]*'   # must be 3.5 or later
cd ../..
uv run pytest tests/lab
docker compose -f tests/lab/docker-compose.yml down
```

If the OpenSSL in the nginx image is older than 3.5, `hybrid-last` does not start and no hybrid group is found on `modern`.
In that case change the image tag in `docker-compose.yml` to one that includes OpenSSL 3.5 or later.

### Comparison with another client

The same servers were contacted with `openssl s_client` from OpenSSL 3.5.5 to confirm that the results match the probes. The openssl inside the container can be used.

```bash
docker compose exec modern sh -c "echo | openssl s_client -connect no-hybrid:443 -tls1_3 -groups X25519MLKEM768"
docker compose exec modern sh -c "echo | openssl s_client -connect hybrid-last:443 -tls1_3 -groups '*X25519MLKEM768:*X25519'"
```

- Offering only `X25519MLKEM768`: `modern`, `hybrid-last` and `legacy` connect with that group and `no-hybrid` answers handshake_failure. This matches the probe results.
- Offering only `SecP256r1MLKEM768`: all four servers answer handshake_failure. This matches the probe results.
- Sending key shares for two groups together (as browsers do): `modern` selects the hybrid group and `hybrid-last` the classical one. This matches the probe's preference result.
- Offering only `AES128-GCM-SHA256` (RSA key exchange) in TLS 1.2: servers with no `ssl_ciphers` setting accept it. This matches the probe results.

A comparison with testssl.sh has not been done. To do it, scan the same ports with testssl.sh while the servers are running, and confirm that the protocol versions, suites and key exchange groups match the output of `uv run pytest tests/lab -s`.
