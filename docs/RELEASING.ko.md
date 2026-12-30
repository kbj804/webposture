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

1. `src/webposture/__init__.py`의 `__version__`을 올리고, `server.json`의 `version` 값 두 곳을 같은 번호로 올립니다. `server.json`은 MCP Registry에 등록하는 항목이며, 번호가 다르면 테스트가 실패합니다.
2. `CHANGELOG.md`에 `## [버전]` 섹션을 작성합니다. 이 섹션이 GitHub 릴리스 노트로 사용됩니다. 한국어 내용과 영어 요약을 함께 적습니다.
3. 예시 리포트를 다시 생성하고 전체 검사를 실행합니다.

   ```bash
   WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py tests/unit/test_html_report.py
   uv run pytest && uv run ruff check . && uv run ruff format --check . && uv run mypy
   ```

4. `main`에 푸시하고 CI 통과를 확인합니다.
5. 태그를 만들어 푸시합니다.

   ```bash
   git tag v0.2.0
   git push origin v0.2.0
   ```

6. Actions의 Release 실행이 끝나면 새 환경에서 확인합니다. 두 번째 명령은 MCP Registry의 등록 항목을 보여 주며, 새 버전이 표시되어야 합니다.

   ```bash
   uvx webposture@latest --version
   curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.kbj804/webposture"
   ```

PyPI에 배포한 버전은 삭제한 뒤 같은 번호로 다시 배포할 수 없습니다. 문제가 있으면 버전을 올려 다시 릴리스합니다.

## MCP Registry 등록

Release 워크플로의 `mcp-registry` 작업은 패키지가 PyPI에 배포된 뒤 `.github/workflows/mcp-registry.yml`을 호출합니다. 이 워크플로는 `server.json`을 공식 MCP Registry에 보내며, 서버는 `io.github.kbj804/webposture`라는 이름으로 공개 목록에 등록됩니다. Registry는 이 항목만 보관하고, 패키지는 PyPI에 그대로 있습니다.

- 별도의 설정이나 시크릿은 필요하지 않습니다. Registry는 GitHub Actions가 실행마다 발급하는 OIDC 토큰을, 해당 실행이 `io.github.kbj804/` 이름의 소유자인 `kbj804`의 저장소에 속한다는 증명으로 받습니다.
- Registry는 PyPI에 표시되는 해당 버전의 설명, 곧 `README.md`에서 `mcp-name: io.github.kbj804/webposture` 줄을 찾아 패키지의 소유자를 확인합니다. 이 줄은 `README.md`에 유지해야 합니다. 워크플로는 로그인하기 전에 PyPI가 해당 버전을 제공할 때까지 기다리고 이 줄이 있는지 확인합니다.
- 등록 도구인 `mcp-publisher`는 워크플로에서 한 버전으로 고정하며(`MCP_PUBLISHER_VERSION`), 내려받은 파일의 서명을 검증한 뒤 실행합니다. 버전을 올릴 때는 이 값 하나만 바꿉니다.
- 등록과 GitHub 릴리스 생성은 서로 의존하지 않습니다. 등록이 실패해도 PyPI 배포와 GitHub 릴리스는 그대로 유지됩니다.
- 실패한 등록을 다시 실행하려면 Release 실행에서 **Re-run failed jobs**를 사용합니다. 워크플로 파일 자체를 고쳐야 했다면 수정을 `main`에 푸시한 뒤 **Actions → MCP Registry → Run workflow**에서 직접 실행합니다. 이때 선택한 브랜치나 태그의 `server.json`에 적힌 버전을 등록하며, PyPI가 그 버전을 제공하지 않으면 중단합니다.
- 등록한 항목은 변경할 수 없으며, Registry는 등록마다 새 버전 문자열을 요구합니다. 따라서 이미 등록된 버전으로 다시 실행해도 아무것도 바뀌지 않습니다. `server.json`의 오류는 다음 릴리스에서 바로잡습니다.
