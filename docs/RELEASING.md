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

1. Write the changes of the release under `## [Unreleased]` in `CHANGELOG.md`, the Korean text and the English summary together. This section becomes the entry of the version and the GitHub release notes.
2. Raise the version with `scripts/bump_version.py`. Give the new version, or `major`, `minor` or `patch`. A version whose minor number is new needs a roadmap row in the README, and the two options give its scope in each language. [Version text](#version-text) lists what the command writes.

   ```bash
   uv run python scripts/bump_version.py minor --scope-en "Scope of the release" --scope-ko "릴리스의 범위"
   ```

3. Bring the other documents in line with the changes of the release, in both languages.
4. Run all checks. The last command is described in [Version text](#version-text).

   ```bash
   uv run pytest && uv run ruff check . && uv run ruff format --check . && uv run mypy
   uv run python scripts/check_versions.py
   ```

5. Push to `main` and confirm that CI passes.
6. Confirm that the tag names the version of the package, then create and push the tag.

   ```bash
   uv run python scripts/check_versions.py --tag v0.2.0
   git tag v0.2.0
   git push origin v0.2.0
   ```

7. When the Release run in Actions has finished, check from a fresh environment. The second command shows the entry on the MCP Registry, which should name the new version. [What a tag publishes](#what-a-tag-publishes) lists the places to look at.

   ```bash
   uvx webposture@latest --version
   curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.kbj804/webposture"
   ```

A version published to PyPI cannot be deleted and published again under the same number. If something is wrong, raise the version and release again.

## Version text

The version is defined once, as `__version__` in `src/webposture/__init__.py`, and `pyproject.toml` reads it from there when the package is built. Other files repeat it. Two scripts keep them together, and the second takes its places and patterns from the first.

- `scripts/check_versions.py` reads those files and fails when one of them disagrees. It needs Python 3.11 or later and no installed package, and it opens no network connection. CI runs it on every push to `main` and on every pull request, and `tests/unit/test_version_text.py` runs the same checks with the test suite, which the Release workflow runs before it builds.
- `scripts/bump_version.py` writes the new version into those files and then runs the check. It changes files only: it makes no commit, creates no tag and pushes nothing. `--dry-run` shows the changes and writes nothing.

| Place | What `check_versions.py` checks | What `bump_version.py` writes |
| --- | --- | --- |
| `src/webposture/__init__.py` | The line `__version__` exists once; it is the value the other places are compared with | The new version |
| `pyproject.toml` | It names no version of its own and reads the version from the package | Nothing |
| `server.json` | Both `version` values equal the version of the package | Both values |
| `CHANGELOG.md` | `## [Unreleased]` comes first and the newest entry below it is the version of the package and is not empty. Every entry has the form `## [version] - date` with a date that exists, entries run newest first, and each has its link at the end of the file | The section under `## [Unreleased]` becomes the entry of the new version, dated today (`--date` sets another date), an empty `## [Unreleased]` stays above it, and the link is added. The text of the entry is not written by the command |
| `README.md`, `README.ko.md` | The sentence above the list of limitations names the version, and the roadmap has a row for it with the status `Released` (`공개`) | The version in that sentence. A roadmap row that exists gets the status; a new row is added from `--scope-en` and `--scope-ko` |
| `docs/sample-report` (four files), `src/webposture/demo_data` (two files) | The reports name the version of the package as the tool that wrote them | The files are written again by the tests that keep them up to date, which needs the project environment (`uv run`). `--no-samples` leaves them as they are |
| Every document kept in English and Korean | The two versions name the same version numbers, of webposture and of other software | Nothing |
| The tag, with `--tag` | The tag is `v` followed by the version of the package | Nothing |

`bump_version.py` stops and writes nothing when the new version is not above the current one, when nothing is written under `## [Unreleased]`, or when the roadmap has no row for the new version and no scope was given. When it has written the files and something remains, such as sample reports it could not regenerate, it lists what is left and ends with an error.

Neither script covers the following.

- Whether the text is right. The content of a changelog entry, the scope column of the roadmap and a statement such as "from 0.14.0" are compared between the two languages only, not with the code, and the command writes none of them apart from the scope it is given.
- Files that name no version today, such as `Dockerfile`, `glama.json`, `uv.lock` and the skill. When a version is written into such a file, add the file to the check.
- Anything outside the repository: whether a tag, a package on PyPI, a GitHub release or a Registry entry already exists, and pages elsewhere that quote the version.
- Whether the sample reports match what the current code writes. `tests/unit/test_sample_report.py` checks that.

## What a tag publishes

Pushing the tag `v` followed by the version starts the Release workflow. Its first job runs the tests and stops the release when the built files do not carry the version of the tag or `CHANGELOG.md` has no entry for it.

| Place | What goes out | How |
| --- | --- | --- |
| [PyPI](https://pypi.org/project/webposture/) | The wheel and the source distribution of the version | The `publish` job, with Trusted Publishing |
| [GitHub releases](https://github.com/kbj804/webposture/releases) | A release named after the version, with the entry of `CHANGELOG.md` as its notes and the two files attached | The `github-release` job |
| [MCP Registry](https://registry.modelcontextprotocol.io/) | `server.json` as the entry of the version | The `mcp-registry` job, described below |
| [Glama MCP server directory](https://glama.ai/mcp/servers/kbj804/webposture) | Nothing from this workflow. Glama builds the server and manages the versions of the listing on its own side. This repository holds `glama.json`, which Glama reads to confirm the maintainers | Confirm on the listing whether it shows the new version |

The workflow publishes no container image, and it changes no page outside these places. A page elsewhere that quotes the version or the documents is brought up to date separately.

## Registration on the MCP Registry

The `mcp-registry` job of the Release workflow calls `.github/workflows/mcp-registry.yml` once the package is on PyPI. That workflow sends `server.json` to the official MCP Registry, where the server is listed publicly under the name `io.github.kbj804/webposture`. The Registry holds only this entry; the package stays on PyPI.

- No setup and no secret are needed. The Registry accepts the OIDC token that GitHub Actions issues to the run as proof that the run belongs to a repository of `kbj804`, the owner of the `io.github.kbj804/` names.
- The Registry confirms the owner of the package by looking for the line `mcp-name: io.github.kbj804/webposture` in the description of that version on PyPI, which is `README.md`. The line has to stay in `README.md`. The workflow waits until PyPI serves the version and checks for the line before it logs in.
- The registration tool, `mcp-publisher`, is pinned to one version in the workflow (`MCP_PUBLISHER_VERSION`), and the signature of the downloaded file is verified before it runs. To upgrade, change that one value.
- The registration and the GitHub release do not depend on each other. A failed registration leaves the PyPI release and the GitHub release as they are.
- To repeat a failed registration, use **Re-run failed jobs** on the Release run. If the workflow file itself had to be corrected, push the correction to `main` and start the workflow by hand under **Actions → MCP Registry → Run workflow**; it registers the version that `server.json` names on the chosen branch or tag, and stops when PyPI does not serve that version.
- An entry cannot be changed once it is registered, and the Registry requires a new version string for each registration. A repeated run for a version that is already registered therefore changes nothing. A mistake in `server.json` is corrected in the next release.
