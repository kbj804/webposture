# Release procedure

English | [한국어](RELEASING.ko.md)

This document is for maintainers. Pushing a tag makes GitHub Actions (`.github/workflows/release.yml`) run the tests, build and publish to PyPI, in that order, and then create the GitHub release and register the version on the official [MCP Registry](https://registry.modelcontextprotocol.io/). No PyPI token is kept in the repository; the workflow uses [Trusted Publishing](https://docs.pypi.org/trusted-publishers/). The registration needs no token either, as [Registration on the MCP Registry](#registration-on-the-mcp-registry) explains.

## One-time setup

1. In the PyPI account, register the values below under **Publishing → Add a new pending publisher**.

   | Field | Value |
   | --- | --- |
   | PyPI Project Name | `webposture` |
   | Owner | `kbj804` |
   | Repository name | `webposture` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

2. In the GitHub repository, create the `pypi` environment under **Settings → Environments**. Adding a reviewer gives one more confirmation just before publishing.
3. In the repository, enable **Private vulnerability reporting** under **Settings → Code security**. `SECURITY.md` and `SECURITY.ko.md` point to this feature as the reporting channel.

## Steps for each release

1. Raise `__version__` in `src/webposture/__init__.py`, and the two `version` values in `server.json` to the same number. `server.json` is the entry for the MCP Registry, and a test fails when the numbers differ.
2. Write a `## [version]` section in `CHANGELOG.md`. This section becomes the GitHub release notes. Write the Korean text and the English summary together.
3. Regenerate the sample report and run all checks.

   ```bash
   WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py tests/unit/test_html_report.py
   uv run pytest && uv run ruff check . && uv run ruff format --check . && uv run mypy
   ```

4. Push to `main` and confirm that CI passes.
5. Create and push the tag.

   ```bash
   git tag v0.2.0
   git push origin v0.2.0
   ```

6. When the Release run in Actions has finished, check from a fresh environment. The second command shows the entry on the MCP Registry, which should name the new version.

   ```bash
   uvx webposture@latest --version
   curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.kbj804/webposture"
   ```

A version published to PyPI cannot be deleted and published again under the same number. If something is wrong, raise the version and release again.

## Registration on the MCP Registry

The `mcp-registry` job of the Release workflow calls `.github/workflows/mcp-registry.yml` once the package is on PyPI. That workflow sends `server.json` to the official MCP Registry, where the server is listed publicly under the name `io.github.kbj804/webposture`. The Registry holds only this entry; the package stays on PyPI.

- No setup and no secret are needed. The Registry accepts the OIDC token that GitHub Actions issues to the run as proof that the run belongs to a repository of `kbj804`, the owner of the `io.github.kbj804/` names.
- The Registry confirms the owner of the package by looking for the line `mcp-name: io.github.kbj804/webposture` in the description of that version on PyPI, which is `README.md`. The line has to stay in `README.md`. The workflow waits until PyPI serves the version and checks for the line before it logs in.
- The registration tool, `mcp-publisher`, is pinned to one version in the workflow (`MCP_PUBLISHER_VERSION`), and the signature of the downloaded file is verified before it runs. To upgrade, change that one value.
- The registration and the GitHub release do not depend on each other. A failed registration leaves the PyPI release and the GitHub release as they are.
- To repeat a failed registration, use **Re-run failed jobs** on the Release run. If the workflow file itself had to be corrected, push the correction to `main` and start the workflow by hand under **Actions → MCP Registry → Run workflow**; it registers the version that `server.json` names on the chosen branch or tag, and stops when PyPI does not serve that version.
- An entry cannot be changed once it is registered, and the Registry requires a new version string for each registration. A repeated run for a version that is already registered therefore changes nothing. A mistake in `server.json` is corrected in the next release.
