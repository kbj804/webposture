# 기여 안내

[English](CONTRIBUTING.md) | 한국어

webposture는 이슈와 풀 리퀘스트를 통한 기여를 받습니다. 한국어와 영어 모두 사용할 수 있습니다.

## 도움이 되는 기여

- 실제 서버 점검 결과: 본인 도메인을 점검한 결과가 실제 설정과 다르면 "판정 오류" 이슈로 알려 주십시오. 서버 종류와 버전, 관련 설정을 함께 적으면 원인을 찾기 쉽습니다.
- 조치 방법 문구와 설정 예시: `src/webposture/standards/remediation.yaml`에 있습니다. 더 정확한 문구나 다른 서버(HAProxy, Traefik, IIS 등), CDN의 예시를 추가할 수 있습니다.
- 하이브리드 키 교환 예시 검증: OpenSSL 3.5 이상으로 빌드한 nginx나 Apache, Caddy 2.10 이상에서 예시를 적용했을 때 PQC-01이 양호로 바뀌는지 확인이 필요합니다. 방법은 `tests/lab/README.ko.md`에 있습니다.
- 기준 개정 반영: KISA 가이드, ISMS-P 인증기준, 양자내성암호 전환 일정이 바뀌면 `src/webposture/standards/`의 YAML을 수정합니다. 근거 문서를 함께 적어 주십시오.

## 개발 환경

[uv](https://docs.astral.sh/uv/)를 사용합니다.

```bash
git clone https://github.com/kbj804/webposture.git
cd webposture
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

구조는 [docs/architecture.ko.md](docs/architecture.ko.md)에 있습니다.

## 지켜야 할 원칙

아래 원칙을 바꾸는 변경은 받지 않습니다.

- 소유 인증을 건너뛰는 경로를 만들지 않습니다. 옵션, 환경 변수, 숨은 플래그 모두 해당합니다. 프로브는 `VerifiedTarget`만 받으며, `VerifiedTarget`은 `require_verified()`만 생성합니다.
- 공격성 요청을 추가하지 않습니다. 인젝션 페이로드, 로그인 시도, 경로 무작위 대입, 포트 스캔은 범위에 포함하지 않습니다.
- 판정 근거가 불확실하면 "점검 불가"로 판정합니다. 추정으로 취약이나 양호를 부여하지 않습니다.
- 확인하지 못한 사항을 확인한 것처럼 기술하지 않습니다. 문서와 리포트 모두 해당합니다.

## 테스트

- 테스트는 타인의 사이트로 요청을 보내지 않습니다. `tests/unit/conftest.py`가 루프백이 아닌 연결을 차단합니다. 로컬 서버(`tests/unit/tls_servers.py`)나 모의 응답을 사용하십시오.
- 판정 로직을 변경하면 해당 판정의 테스트를 함께 추가합니다.
- 리포트 양식이나 기준 데이터를 변경하면 예시 리포트를 다시 생성합니다.

  ```bash
  WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py
  ```

## 풀 리퀘스트

- 풀 리퀘스트 하나에는 한 가지 변경만 담습니다.
- 도구가 출력하거나 리포트에 기록하는 문장은 모두 한국어와 영어로 작성합니다. 코드에서는 `tr("한국어", "English")`를 사용하고, 데이터 파일에서는 한국어 키 옆에 `_en` 키를 둡니다. 한쪽 언어가 빠지면 `tests/unit/test_i18n.py`가 실패합니다. 한 언어로만 작성할 수 있으면 풀 리퀘스트에 그 사실을 적어 주십시오.
- 한국어 출력 문구와 한국어 문서는 합니다체로 작성합니다. 지시가 필요한 문장은 "~하십시오"를 사용합니다. 코드의 주석과 독스트링은 영어로 작성합니다.
- 문서는 영어(`이름.md`)와 한국어(`이름.ko.md`) 두 가지로 관리합니다. 한쪽을 수정하면 다른 쪽도 같은 풀 리퀘스트에서 수정합니다. 한 언어로만 작성할 수 있으면 풀 리퀘스트에 그 사실을 적어 주십시오. 관리자가 나머지를 맞춥니다. `tests/unit/test_docs_translations.py`가 두 문서의 제목 구조, 코드 블록 수, 표의 행 수가 같은지 확인합니다.
- 기여한 코드는 [Apache-2.0](LICENSE)으로 배포됩니다.

## 보안 문제

소유 인증을 건너뛰거나 속일 수 있는 문제, 인증하지 않은 대상으로 요청이 전송되는 문제는 공개 이슈로 등록하지 말고 [SECURITY.ko.md](SECURITY.ko.md)의 절차에 따라 비공개로 신고해 주십시오.
