# 바뀐 내용

이 프로젝트의 눈에 띄는 변경을 적어요. 버전은 [유의적 버전](https://semver.org/lang/ko/)을 따르고, 1.0 전에는 마이너 버전에서 CLI 옵션과 JSON 형식이 바뀔 수 있어요.

## [0.1.1] - 2026-12-22

문서만 고친 버전이에요. 점검 동작은 0.1.0과 같아요.

### 고친 것

- PyPI 페이지에서 README 안의 문서 링크(리포트 예시, 라이선스, 기여 안내 등)가 열리지 않던 문제를 고쳤어요. README의 링크를 저장소의 전체 주소로 바꿨어요.

### English summary

Documentation-only release. Links inside the README now use full repository URLs, so they open from the PyPI project page. No change to the checks.

## [0.1.0] - 2026-12-22

첫 공개 버전이에요. 소유를 인증한 도메인만 점검하고, 결과를 KISA·ISMS-P 항목에 이은 한국어 리포트로 만들어요.

### 들어 있는 것

- **소유 인증.** DNS TXT 레코드(`_webposture.<도메인>`)로 도메인이 내 것인지 확인해요. 공개 DNS 두 곳(Cloudflare, Google)이 모두 값을 확인해야 통과하고, 점검할 때마다 다시 확인해요. 인증하지 않은 도메인은 종료 코드 2로 거부하고, 건너뛰는 옵션은 없어요.
- **점검 18개.** TLS 7개(HTTPS 강제, 프로토콜 버전, 약한 스위트, 전방향 안전성, 인증서 유효성, 인증서 키, HSTS), 보안 헤더 6개, 쿠키 3개, 양자내성 2개. TLS 핸드셰이크와 첫 페이지에 대한 읽기 전용 요청만 써요. 점검 한 번에 연결은 25번 안팎이에요.
- **양자내성 준비도 점수.** 하이브리드 ML-KEM 키 교환 그룹(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) 지원과 우선 선택을 직접 만든 TLS ClientHello로 확인하고, 0~100점과 A~D 등급으로 보여 줘요. 확인하지 못한 항목이 있으면 점수를 내지 않아요.
- **한국어 리포트.** 항목별 판정과 근거, KISA 2026 상세가이드의 웹 항목 코드, ISMS-P 인증기준 번호, 먼저 고칠 것, nginx·Apache·Caddy 설정 예시, 보낸 요청 목록이 들어가요. Markdown과 JSON으로 나와요.
- **CI에서 쓰기.** `--fail-under B`처럼 등급 기준을 주면 못 미칠 때 종료 코드 1로 끝나요.
- **Claude 스킬.** `skills/webposture`를 넣어 두면 Claude Code에서 "내 사이트 점검해줘"로 인증 확인부터 결과 설명까지 이어져요.
- **안전장치.** 인증 때 확인한 공개 IP로만 접속하고, 다른 호스트로 가는 리다이렉트는 따라가지 않아요. 요청은 점검 한 번에 100회, 초당 5회로 제한하고, 점검 기록을 `~/.webposture/audit.log`에 남겨요. 쿠키 값과 응답 본문은 저장하지 않아요.

### 알려진 한계

- 실제 서비스를 점검한 사례가 아직 적어요. 실제 도메인은 CDN 뒤에 있는 한 곳에서만 돌려 봤어요. 판정은 OpenSSL 3.5 서버와 nginx, Apache, Caddy 테스트 서버로 확인했고, TLS 프로브는 OpenSSL 3.5.5 클라이언트의 결과와 맞춰 봤어요.
- 하이브리드 키 교환 설정 예시는 nginx 1.29(OpenSSL 3.5.5)에서만 확인했어요. Apache와 Caddy 예시는 실제 서버로 확인하지 못했어요.
- testssl.sh와의 비교는 아직 하지 못했어요.
- 리포트는 한국어만 나와요.

### English summary

First public release. webposture scans only domains whose ownership was verified with a DNS TXT record, runs 18 read-only checks (TLS, security headers, cookies, hybrid ML-KEM key exchange), computes a post-quantum readiness score, and writes a Korean report mapped to KISA and ISMS-P items with fixes for nginx, Apache and Caddy. Includes a JSON output with `--fail-under` for CI and a Claude skill.

[0.1.1]: https://github.com/kbj804/webposture/releases/tag/v0.1.1
[0.1.0]: https://github.com/kbj804/webposture/releases/tag/v0.1.0
