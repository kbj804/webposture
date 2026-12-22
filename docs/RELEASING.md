# 릴리스 방법

관리자를 위한 문서예요. 태그를 푸시하면 GitHub Actions(`.github/workflows/release.yml`)가 테스트, 빌드, PyPI 배포, GitHub 릴리스 생성을 차례로 해요. PyPI 토큰은 저장소에 두지 않고 [Trusted Publishing](https://docs.pypi.org/trusted-publishers/)을 써요.

## 처음 한 번만

1. PyPI 계정에서 **Publishing → Add a new pending publisher**에 아래 값을 등록해요.

   | 항목 | 값 |
   | --- | --- |
   | PyPI Project Name | `webposture` |
   | Owner | `kbj804` |
   | Repository name | `webposture` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

2. GitHub 저장소 **Settings → Environments**에 `pypi` 환경을 만들어요. 승인자를 지정해 두면 배포 직전에 한 번 더 확인할 수 있어요.
3. 저장소 **Settings → Code security**에서 **Private vulnerability reporting**을 켜요. `SECURITY.md`가 이 기능으로 신고받는다고 안내해요.

## 릴리스할 때마다

1. `src/webposture/__init__.py`의 `__version__`을 올려요.
2. `CHANGELOG.md`에 `## [버전]` 섹션을 써요. 이 섹션이 GitHub 릴리스 노트가 돼요.
3. 예시 리포트를 다시 만들고 전체 검사를 돌려요.

   ```bash
   WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py
   uv run pytest && uv run ruff check . && uv run ruff format --check . && uv run mypy
   ```

4. `main`에 올리고 CI가 통과하는지 봐요.
5. 태그를 만들어 푸시해요.

   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

6. Actions의 Release 실행이 끝나면 새 환경에서 확인해요.

   ```bash
   uvx webposture@latest --version
   ```

PyPI에 올라간 버전은 지우고 같은 번호로 다시 올릴 수 없어요. 문제가 있으면 버전을 올려서 다시 릴리스해요.
