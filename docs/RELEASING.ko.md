# 릴리스 절차

[English](RELEASING.md) | 한국어

관리자용 문서입니다. 태그를 푸시하면 GitHub Actions(`.github/workflows/release.yml`)가 테스트, 빌드, PyPI 배포를 차례로 수행한 뒤 GitHub 릴리스를 생성하고 해당 버전을 공식 [MCP Registry](https://registry.modelcontextprotocol.io/)에 등록합니다. PyPI 토큰은 저장소에 보관하지 않고 [Trusted Publishing](https://docs.pypi.org/trusted-publishers/)을 사용합니다. 등록에도 토큰이 필요하지 않으며, 그 방식은 [MCP Registry 등록](#mcp-registry-등록)에 정리했습니다.

## 최초 1회 설정

1. PyPI 계정의 **Publishing → Add a new pending publisher**에 아래 값을 등록합니다.

   | 항목 | 값 |
   | --- | --- |
   | PyPI Project Name | `webposture` |
   | Owner | `kbj804` |
   | Repository name | `webposture` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

2. GitHub 저장소의 **Settings → Environments**에 `pypi` 환경을 만듭니다. 승인자를 지정하면 배포 직전에 한 번 더 확인할 수 있습니다.
3. 저장소의 **Settings → Code security**에서 **Private vulnerability reporting**을 활성화합니다. `SECURITY.md`와 `SECURITY.ko.md`가 이 기능을 신고 경로로 안내합니다.

## 릴리스마다 수행하는 절차

1. `CHANGELOG.md`의 `## [Unreleased]` 아래에 릴리스의 변경 사항을 한국어 내용과 영어 요약으로 함께 작성합니다. 이 섹션이 해당 버전의 항목이 되고 GitHub 릴리스 노트로 사용됩니다.
2. `scripts/bump_version.py`로 버전을 올립니다. 새 버전을 직접 지정하거나 `major`, `minor`, `patch` 가운데 하나를 지정합니다. 마이너 번호가 바뀌는 버전은 README의 로드맵 표에 행이 필요하며, 두 옵션으로 언어별 범위를 지정합니다. 명령이 수정하는 위치는 [버전 표기](#버전-표기)에 정리되어 있습니다.

   ```bash
   uv run python scripts/bump_version.py minor --scope-en "Scope of the release" --scope-ko "릴리스의 범위"
   ```

3. 그 밖의 문서를 릴리스의 변경 사항에 맞추어 두 언어로 함께 수정합니다.
4. 전체 검사를 실행합니다. 마지막 명령은 [버전 표기](#버전-표기)에서 설명합니다.

   ```bash
   uv run pytest && uv run ruff check . && uv run ruff format --check . && uv run mypy
   uv run python scripts/check_versions.py
   ```

5. `main`에 푸시하고 CI 통과를 확인합니다.
6. 태그가 패키지의 버전을 가리키는지 확인한 뒤 태그를 만들어 푸시합니다.

   ```bash
   uv run python scripts/check_versions.py --tag v0.2.0
   git tag v0.2.0
   git push origin v0.2.0
   ```

7. Actions의 Release 실행이 끝나면 새 환경에서 확인합니다. 두 번째 명령은 MCP Registry의 등록 항목을 보여 주며, 새 버전이 표시되어야 합니다. 확인할 곳은 [태그로 공개되는 것](#태그로-공개되는-것)에 정리되어 있습니다.

   ```bash
   uvx webposture@latest --version
   curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.kbj804/webposture"
   ```

PyPI에 게시한 버전은 삭제한 뒤 같은 번호로 다시 게시할 수 없습니다. 문제가 있으면 버전을 올려 다시 릴리스합니다.

## 버전 표기

버전은 `src/webposture/__init__.py`의 `__version__` 한 곳에서 정의하며, `pyproject.toml`은 패키지를 빌드할 때 이 값을 읽습니다. 다른 파일은 이 값을 옮겨 적습니다. 두 스크립트가 이 파일들을 함께 관리하며, 두 번째 스크립트는 첫 번째 스크립트에 정의된 위치와 패턴을 사용합니다.

- `scripts/check_versions.py`는 그 파일들을 읽어 하나라도 다르면 실패합니다. Python 3.11 이상이면 실행되고 설치된 패키지가 필요하지 않으며, 네트워크에 접속하지 않습니다. CI는 `main`에 대한 푸시와 풀 리퀘스트마다 이 스크립트를 실행합니다. `tests/unit/test_version_text.py`는 같은 검사를 테스트와 함께 실행하며, Release 워크플로는 빌드에 앞서 테스트를 실행합니다.
- `scripts/bump_version.py`는 그 파일들에 새 버전을 기록한 뒤 위 검사를 실행합니다. 파일만 수정하며, 커밋이나 태그를 만들지 않고 푸시하지 않습니다. `--dry-run`을 지정하면 변경 내용만 출력하고 파일은 수정하지 않습니다.

| 위치 | `check_versions.py`가 확인하는 내용 | `bump_version.py`가 기록하는 내용 |
| --- | --- | --- |
| `src/webposture/__init__.py` | `__version__` 행이 하나 있는지 여부. 다른 위치를 이 값과 비교합니다 | 새 버전 |
| `pyproject.toml` | 버전을 직접 적지 않고 패키지에서 읽는지 여부 | 없음 |
| `server.json` | `version` 값 두 곳이 패키지의 버전과 같은지 여부 | 두 값 |
| `CHANGELOG.md` | `## [Unreleased]`가 맨 앞에 있고 그 아래 첫 항목이 패키지의 버전이며 비어 있지 않은지 여부. 모든 항목이 `## [버전] - 날짜` 형식이고 날짜가 실제로 존재하는지, 항목이 최신순인지, 항목마다 파일 끝에 링크가 있는지 여부 | `## [Unreleased]` 아래의 내용을 실행한 날의 날짜(`--date`로 변경 가능)가 붙은 새 버전의 항목으로 바꾸고, 그 위에 빈 `## [Unreleased]`를 남기며, 링크를 추가합니다. 항목의 내용은 명령이 작성하지 않습니다 |
| `README.md`, `README.ko.md` | 한계 목록 위 문장이 해당 버전을 가리키는지, 로드맵 표에 해당 버전의 행이 있고 상태가 `Released`(`공개`)인지 여부 | 해당 문장의 버전. 로드맵 표에 이미 행이 있으면 상태를 기록하고, 없으면 `--scope-en`과 `--scope-ko`의 내용으로 행을 추가합니다 |
| `docs/sample-report`(4개 파일), `src/webposture/demo_data`(2개 파일) | 리포트에 작성 도구로 적힌 버전이 패키지의 버전과 같은지 여부 | 이 파일들을 최신으로 유지하는 테스트를 실행하여 다시 생성합니다. 프로젝트 환경(`uv run`)이 필요하며, `--no-samples`를 지정하면 그대로 둡니다 |
| 영어와 한국어로 관리하는 모든 문서 | 두 언어의 문서에 적힌 버전 번호가 같은지 여부(webposture와 다른 소프트웨어의 버전 포함) | 없음 |
| 태그(`--tag` 지정 시) | 태그가 `v`와 패키지의 버전으로 이루어졌는지 여부 | 없음 |

`bump_version.py`는 새 버전이 현재 버전보다 높지 않은 경우, `## [Unreleased]` 아래에 내용이 없는 경우, 로드맵 표에 새 버전의 행이 없는데 범위를 지정하지 않은 경우에는 아무것도 수정하지 않고 중단합니다. 파일을 수정한 뒤에 남은 작업이 있으면(예: 예시 리포트를 다시 생성하지 못한 경우) 남은 작업을 출력하고 오류로 종료합니다.

두 스크립트가 다루지 않는 사항은 다음과 같습니다.

- 내용의 정확성. 변경 내역 항목의 내용, 로드맵 표의 범위 열, "from 0.14.0"과 같은 기술은 두 언어 사이에서만 비교하며 코드와 대조하지 않습니다. 명령은 지정받은 범위 외에는 이러한 내용을 작성하지 않습니다.
- 현재 버전을 적지 않는 파일. `Dockerfile`, `glama.json`, `uv.lock`, 스킬이 이에 해당합니다. 이러한 파일에 버전을 적게 되면 검사에 해당 파일을 추가합니다.
- 저장소 밖의 사항. 태그, PyPI의 패키지, GitHub 릴리스, Registry 항목이 이미 존재하는지 여부와 버전을 인용한 다른 곳의 페이지는 확인하지 않습니다.
- 예시 리포트가 현재 코드의 출력과 같은지 여부. 이는 `tests/unit/test_sample_report.py`가 확인합니다.

## 태그로 공개되는 것

`v`와 버전으로 이루어진 태그를 푸시하면 Release 워크플로가 시작됩니다. 첫 작업은 테스트를 실행하며, 빌드한 파일의 버전이 태그와 다르거나 `CHANGELOG.md`에 해당 항목이 없으면 릴리스를 중단합니다.

| 위치 | 공개되는 내용 | 방법 |
| --- | --- | --- |
| [PyPI](https://pypi.org/project/webposture/) | 해당 버전의 wheel과 소스 배포본 | `publish` 작업(Trusted Publishing 사용) |
| [GitHub 릴리스](https://github.com/kbj804/webposture/releases) | 버전 이름의 릴리스. `CHANGELOG.md`의 해당 항목이 릴리스 노트가 되고 파일 두 개가 첨부됩니다 | `github-release` 작업 |
| [MCP Registry](https://registry.modelcontextprotocol.io/) | 해당 버전의 등록 항목인 `server.json` | `mcp-registry` 작업(아래에서 설명) |
| [Glama MCP 서버 목록](https://glama.ai/mcp/servers/kbj804/webposture) | 이 워크플로가 보내는 것은 없습니다. 서버의 빌드와 등록 페이지의 버전은 Glama에서 관리합니다. 이 저장소에는 Glama가 관리자를 확인할 때 읽는 `glama.json`이 있습니다 | 등록 페이지에 새 버전이 표시되는지 확인합니다 |

워크플로는 컨테이너 이미지를 게시하지 않으며, 위에 적은 곳 외의 페이지를 변경하지 않습니다. 버전이나 문서를 인용한 다른 곳의 페이지는 별도로 갱신합니다.

## MCP Registry 등록

Release 워크플로의 `mcp-registry` 작업은 패키지가 PyPI에 배포된 뒤 `.github/workflows/mcp-registry.yml`을 호출합니다. 이 워크플로는 `server.json`을 공식 MCP Registry에 보내며, 서버는 `io.github.kbj804/webposture`라는 이름으로 공개 목록에 등록됩니다. Registry는 이 항목만 보관하고, 패키지는 PyPI에 그대로 있습니다.

- 별도의 설정이나 시크릿은 필요하지 않습니다. Registry는 GitHub Actions가 실행마다 발급하는 OIDC 토큰을, 해당 실행이 `io.github.kbj804/` 이름의 소유자인 `kbj804`의 저장소에 속한다는 증명으로 받습니다.
- Registry는 PyPI에 표시되는 해당 버전의 설명, 곧 `README.md`에서 `mcp-name: io.github.kbj804/webposture` 줄을 찾아 패키지의 소유자를 확인합니다. 이 줄은 `README.md`에 유지해야 합니다. 워크플로는 로그인하기 전에 PyPI가 해당 버전을 제공할 때까지 기다리고 이 줄이 있는지 확인합니다.
- 등록 도구인 `mcp-publisher`는 워크플로에서 한 버전으로 고정하며(`MCP_PUBLISHER_VERSION`), 내려받은 파일의 서명을 검증한 뒤 실행합니다. 버전을 올릴 때는 이 값 하나만 바꿉니다.
- 등록과 GitHub 릴리스 생성은 서로 의존하지 않습니다. 등록이 실패해도 PyPI 배포와 GitHub 릴리스는 그대로 유지됩니다.
- 실패한 등록을 다시 실행하려면 Release 실행에서 **Re-run failed jobs**를 사용합니다. 워크플로 파일 자체를 고쳐야 했다면 수정을 `main`에 푸시한 뒤 **Actions → MCP Registry → Run workflow**에서 직접 실행합니다. 이때 선택한 브랜치나 태그의 `server.json`에 적힌 버전을 등록하며, PyPI가 그 버전을 제공하지 않으면 중단합니다.
- 등록한 항목은 변경할 수 없으며, Registry는 등록마다 새 버전 문자열을 요구합니다. 따라서 이미 등록된 버전으로 다시 실행해도 아무것도 바뀌지 않습니다. `server.json`의 오류는 다음 릴리스에서 바로잡습니다.
