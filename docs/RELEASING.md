# Release procedure

English | [한국어](RELEASING.ko.md)

This document is for maintainers. Pushing a tag makes GitHub Actions (`.github/workflows/release.yml`) run the tests, build, publish to PyPI and create the GitHub release, in that order. No PyPI token is kept in the repository; the workflow uses [Trusted Publishing](https://docs.pypi.org/trusted-publishers/).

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

6. When the Release run in Actions has finished, check from a fresh environment.

   ```bash
   uvx webposture@latest --version
   ```

A version published to PyPI cannot be deleted and published again under the same number. If something is wrong, raise the version and release again.
