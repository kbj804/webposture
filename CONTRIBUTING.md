# 기여 안내

webposture에 관심 가져 주셔서 고마워요. 작은 기여도 환영해요.

*English summary: issues and pull requests are welcome in Korean or English. Run `uv sync` then `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .` and `uv run mypy` before opening a pull request. Tests must not send requests to hosts you do not own; use the local servers and fakes in `tests/`. Report security problems privately through the Security tab, not in a public issue.*

## 이런 기여가 특히 도움이 돼요

- **실제 서버에서 돌려 본 결과.** 내 도메인을 점검했는데 판정이 설정과 다르면 "판정이 틀렸어요" 이슈로 알려 주세요. 서버 종류와 버전, 관련 설정을 함께 적어 주시면 빨리 고칠 수 있어요.
- **조치 방법 문구와 설정 예시.** `src/webposture/standards/remediation.yaml`에 있어요. 더 정확한 문구, 다른 서버(HAProxy, Traefik, IIS 등)나 CDN의 예시를 더해 주세요.
- **하이브리드 키 교환 예시 확인.** OpenSSL 3.5 이상으로 빌드한 nginx나 Apache, Caddy 2.10 이상에서 예시가 PQC-01을 양호로 바꾸는지 확인해 주시면 좋아요. `tests/lab/README.md`에 방법이 있어요.
- **기준 개정 반영.** KISA 가이드나 ISMS-P 인증기준, 양자내성암호 전환 일정이 바뀌면 `src/webposture/standards/`의 YAML만 고치면 돼요. 근거 문서를 함께 적어 주세요.

## 개발 환경

[uv](https://docs.astral.sh/uv/)를 써요.

```bash
git clone https://github.com/kbj804/webposture.git
cd webposture
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

구조는 [docs/architecture.md](docs/architecture.md)에 있어요.

## 지켜 주세요

이 도구의 신뢰는 하지 않는 일에서 나와요. 아래를 바꾸는 변경은 받지 않아요.

- **소유 인증을 건너뛰는 길을 만들지 않아요.** 옵션, 환경 변수, 숨은 플래그 모두요. 프로브는 `VerifiedTarget`만 받고, `VerifiedTarget`은 `require_verified()`만 만들어요.
- **공격성 요청을 넣지 않아요.** 인젝션 페이로드, 로그인 시도, 경로 무작위 대입, 포트 스캔은 범위 밖이에요.
- **확실하지 않으면 "점검 불가"로 판정해요.** 추측으로 취약이나 양호를 주지 않아요.
- **확인하지 못한 것은 확인했다고 적지 않아요.** 문서와 리포트 모두요.

## 테스트

- 테스트는 다른 사람의 사이트로 요청을 보내지 않아요. `tests/unit/conftest.py`가 루프백이 아닌 연결을 막아요. 로컬 서버(`tests/unit/tls_servers.py`)나 가짜 응답을 쓰세요.
- 판정 로직을 바꾸면 그 판정의 테스트를 함께 넣어 주세요.
- 리포트 양식이나 기준 데이터를 바꾸면 예시 리포트를 다시 만들어요.

  ```bash
  WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py
  ```

## 풀 리퀘스트

- 한 풀 리퀘스트에는 한 가지 변경만 담아 주세요.
- 사용자에게 보이는 문구는 한국어 해요체로 써요. 코드의 주석과 독스트링은 영어예요.
- 기여한 코드는 [Apache-2.0](LICENSE)으로 배포돼요.

## 보안 문제

소유 인증을 건너뛰거나 속일 수 있는 문제, 인증하지 않은 곳으로 요청이 나가는 문제는 공개 이슈로 올리지 말고 [SECURITY.md](SECURITY.md)의 방법으로 비공개 신고해 주세요.
