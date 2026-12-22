## 변경 내용 (What changed)

## 확인 방법 (How it was checked)

- [ ] `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy`가 통과합니다 (all pass)
- [ ] 소유 인증 관문을 거치지 않는 요청 경로를 만들지 않았습니다 (no request path bypasses the ownership gate)
- [ ] 테스트는 로컬 서버나 모의 응답만 사용하며, 타인의 사이트로 요청을 보내지 않습니다 (tests use only local servers or mock responses)
- [ ] 문서를 수정한 경우 영어(`*.md`)와 한국어(`*.ko.md`) 문서를 함께 수정했습니다 (if documents changed, both the English and Korean versions are updated)
