# 릴리스 절차

[English](RELEASING.md) | 한국어

관리자용 문서입니다. 태그를 푸시하면 GitHub Actions(`.github/workflows/release.yml`)가 테스트, 빌드, PyPI 배포, GitHub 릴리스 생성을 차례로 수행합니다. PyPI 토큰은 저장소에 보관하지 않고 [Trusted Publishing](https://docs.pypi.org/trusted-publishers/)을 사용합니다.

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

6. Actions의 Release 실행이 끝나면 새 환경에서 확인합니다.

   ```bash
   uvx webposture@latest --version
   ```

PyPI에 배포한 버전은 삭제한 뒤 같은 번호로 다시 배포할 수 없습니다. 문제가 있으면 버전을 올려 다시 릴리스합니다.
