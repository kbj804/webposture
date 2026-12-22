# Contributing

English | [한국어](CONTRIBUTING.ko.md)

webposture accepts contributions through issues and pull requests. You can write in Korean or English.

## Contributions that help

- Results from real servers: if a scan of your own domain disagrees with the actual configuration, report it with the "Wrong verdict" issue form. The server type and version and the relevant configuration make the cause easier to find.
- Fix wording and configuration examples: these are in `src/webposture/standards/remediation.yaml`. More accurate wording and examples for other servers (HAProxy, Traefik, IIS and others) or CDNs can be added.
- Verifying the hybrid key exchange examples: someone needs to confirm that applying the examples on nginx or Apache built with OpenSSL 3.5 or later, or on Caddy 2.10 or later, changes PQC-01 to pass. The method is in `tests/lab/README.md`.
- Following changes to the standards: when the KISA guide, the ISMS-P certification criteria or the post-quantum migration timeline changes, the YAML files in `src/webposture/standards/` are updated. Please cite the source document.

## Development environment

The project uses [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/kbj804/webposture.git
cd webposture
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

The structure is described in [docs/architecture.md](docs/architecture.md).

## Rules that do not change

Changes that alter the rules below are not accepted.

- No path that skips ownership verification. This covers options, environment variables and hidden flags. Probes accept only a `VerifiedTarget`, and only `require_verified()` creates one.
- No offensive requests. Injection payloads, login attempts, path brute forcing and port scans are out of scope.
- When the basis for a verdict is uncertain, the verdict is "could not check". A fail or a pass is never assigned by guessing.
- Nothing that was not verified is described as verified. This applies to documents and reports alike.

## Tests

- Tests do not send requests to other people's sites. `tests/unit/conftest.py` blocks connections that are not loopback. Use the local servers (`tests/unit/tls_servers.py`) or mock responses.
- A change to verdict logic comes with a test for that verdict.
- A change to the report template or the standards data comes with a regenerated sample report.

  ```bash
  WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py
  ```

## Pull requests

- One pull request carries one change.
- Every sentence the tool prints or writes into a report exists in Korean and English: `tr("한국어", "English")` in code, and an `_en` key beside the Korean one in the data files. `tests/unit/test_i18n.py` fails when one language is missing. If you can write only one language, say so in the pull request.
- Korean output and the Korean documents use formal Korean endings (합니다체), with "~하십시오" for instructions. Code comments and docstrings are in English.
- Documents are kept in English (`name.md`) and Korean (`name.ko.md`). When you change one, change the other in the same pull request. If you can write only one language, say so in the pull request and a maintainer will bring the other in line. `tests/unit/test_docs_translations.py` checks that the two versions have the same heading structure, number of code blocks and number of table rows.
- Contributed code is distributed under [Apache-2.0](LICENSE).

## Security issues

Do not open a public issue for a problem that lets ownership verification be skipped or deceived, or that sends requests to an unverified target. Report it privately by following [SECURITY.md](SECURITY.md).
