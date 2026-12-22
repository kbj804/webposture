# 변경 내역 (Changelog)

이 프로젝트의 주요 변경 사항을 기록합니다. 버전은 [유의적 버전](https://semver.org/lang/ko/)을 따르며, 1.0 이전에는 마이너 버전에서 CLI 옵션과 JSON 형식이 바뀔 수 있습니다.

Notable changes to this project. Each release has an English summary below the Korean text. Versions follow [Semantic Versioning](https://semver.org/); before 1.0, CLI options and the JSON format may change in minor versions.

## [0.2.0] - 2026-12-22

리포트와 명령 출력을 영어로도 제공하고, 문서를 영어와 한국어 두 가지로 정비한 버전입니다. 점검 항목과 판정 기준은 0.1.1과 같습니다.

### 추가

- 영어 출력: 리포트, 명령 출력, 도움말, 오류 메시지, 조치 방법을 한국어와 영어로 제공합니다. 언어는 `--lang ko|en` 옵션, `WEBPOSTURE_LANG` 환경 변수, 시스템 언어 순으로 정합니다. 시스템 언어가 한국어이면 한국어로, 그 밖의 경우에는 영어로 출력합니다.
- JSON 출력에 문장의 언어를 나타내는 `language` 필드를 추가했습니다.
- 영어 문서: 기여 안내, 보안 정책, 구조, 릴리스 절차, `tests/lab` 문서와 리포트 예시의 영어판을 추가했습니다.

### 변경

- JSON 형식이 바뀌었습니다(`schema_version` 0.5). `status`는 `pass`, `fail`, `unknown`, `not_applicable`로, `severity`는 `high`, `medium`, `low`로 표기합니다. 이전 버전의 `양호`, `취약`, `점검 불가`, `해당 없음`, `상`, `중`, `하`를 읽던 스크립트는 수정해야 합니다. 한국어 리포트의 표기는 이전과 같습니다.
- 시스템 언어가 한국어가 아닌 환경에서는 기본 출력이 영어로 바뀝니다. 이전과 같은 한국어 출력이 필요하면 `--lang ko`를 지정하거나 `WEBPOSTURE_LANG=ko`를 설정하십시오.
- 문서를 영어(`이름.md`)와 한국어(`이름.ko.md`) 두 가지로 제공합니다. 기본 README(`README.md`)와 PyPI 페이지의 설명은 영어이며, 한국어 README는 `README.ko.md`로 옮겼습니다. 이슈와 풀 리퀘스트 양식은 두 언어를 함께 표기합니다.
- 인증서 키 종류를 식별하지 못한 경우 `observed.key_type`의 값을 `기타`에서 `other`로 변경했습니다.
- Claude 스킬이 사용자의 언어에 맞춰 `--lang`을 지정하고 새 코드 값을 읽도록 수정했습니다.

### 테스트

- 두 언어가 어긋나지 않도록 테스트로 확인합니다. 코드의 모든 한국어 문장에 영어 문장이 있는지, 데이터 파일의 키가 짝을 이루는지, 두 리포트 템플릿과 두 언어의 문서가 같은 구성인지 검사합니다.

### English summary

Reports, command output, help, error messages and fixes are now available in English as well as Korean. The language is chosen by `--lang ko|en`, then the `WEBPOSTURE_LANG` environment variable, then the system locale (Korean for a Korean locale, English otherwise). Breaking change in JSON (`schema_version` 0.5): `status` is now `pass`, `fail`, `unknown` or `not_applicable` and `severity` is `high`, `medium` or `low`, in both languages, and a `language` field names the language of the sentences. On a system whose locale is not Korean the default output is now English; use `--lang ko` or `WEBPOSTURE_LANG=ko` for Korean. Documents exist in English (`name.md`) and Korean (`name.ko.md`), with English as the default README and PyPI description. Tests keep the two languages in step. Checks and verdict criteria are the same as in 0.1.1.

## [0.1.1] - 2026-12-22

문서와 출력 문구를 정비한 버전입니다. 점검 항목과 판정 기준은 0.1.0과 같습니다.

### 변경

- 리포트, 명령 출력, 오류 메시지, 문서의 문체를 합니다체로 통일했습니다. 리포트의 일부 제목이 바뀌었습니다("먼저 고칠 것"은 "우선 조치 항목"으로, "보낸 요청"은 "전송한 요청"으로 변경).
- JSON 출력의 구조는 그대로이며, `summary`처럼 문장으로 된 값의 문구만 바뀌었습니다.

### 수정

- PyPI 페이지에서 README 안의 문서 링크(리포트 예시, 라이선스, 기여 안내 등)가 열리지 않던 문제를 수정했습니다. README의 링크를 저장소의 전체 주소로 변경했습니다.

### English summary

Wording and documentation release. Report text, command output, error messages and documents now use formal Korean endings, and two report headings were renamed. The JSON structure is unchanged; only sentence values such as `summary` read differently. Links inside the README now use full repository URLs, so they open from the PyPI project page. Checks and verdict criteria are the same as in 0.1.0.

## [0.1.0] - 2026-12-22

첫 공개 버전입니다. 소유를 인증한 도메인만 점검하고, 결과를 KISA·ISMS-P 항목에 대응시킨 한국어 리포트로 출력합니다.

### 포함 기능

- 소유 인증: DNS TXT 레코드(`_webposture.<도메인>`)로 도메인 소유를 확인합니다. 공개 DNS 두 곳(Cloudflare, Google)에서 모두 값이 확인되어야 통과하며, 점검할 때마다 다시 확인합니다. 인증하지 않은 도메인은 종료 코드 2로 거부하고, 인증을 건너뛰는 옵션은 없습니다.
- 점검 18개: TLS 7개(HTTPS 강제, 프로토콜 버전, 약한 스위트, 전방향 안전성, 인증서 유효성, 인증서 키, HSTS), 보안 헤더 6개, 쿠키 3개, 양자내성 2개입니다. TLS 핸드셰이크와 첫 페이지에 대한 읽기 전용 요청만 사용합니다. 점검 1회당 연결은 25회 안팎입니다.
- 양자내성 준비도 점수: 하이브리드 ML-KEM 키 교환 그룹(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)의 지원 여부와 우선 선택 여부를 직접 구성한 TLS ClientHello로 확인하고, 0점에서 100점 사이의 점수와 A부터 D까지의 등급으로 표시합니다. 확인하지 못한 항목이 있으면 점수를 산정하지 않습니다.
- 한국어 리포트: 항목별 판정과 근거, KISA 2026 상세가이드의 웹 항목 코드, ISMS-P 인증기준 번호, 우선 조치 항목, nginx·Apache·Caddy 설정 예시, 전송한 요청 목록을 포함합니다. Markdown과 JSON 형식을 지원합니다.
- CI 연동: `--fail-under B`처럼 등급 기준을 지정하면 기준에 미달할 때 종료 코드 1로 종료합니다.
- Claude 스킬: `skills/webposture`를 설치하면 Claude Code에서 "내 사이트 점검해줘"와 같은 요청으로 인증 확인부터 결과 설명까지 수행합니다.
- 안전장치: 인증 시 확인한 공개 IP로만 접속하고, 다른 호스트로 향하는 리다이렉트는 따라가지 않습니다. 요청은 점검 1회당 100회, 초당 5회로 제한하며, 점검 기록을 `~/.webposture/audit.log`에 남깁니다. 쿠키 값과 응답 본문은 저장하지 않습니다.

### 알려진 한계

- 실제 서비스를 점검한 사례가 적습니다. 실제 도메인은 CDN 뒤에 있는 한 곳에서만 점검했습니다. 판정은 OpenSSL 3.5 서버와 nginx, Apache, Caddy 테스트 서버로 확인했고, TLS 프로브는 OpenSSL 3.5.5 클라이언트의 결과와 대조했습니다.
- 하이브리드 키 교환 설정 예시는 nginx 1.29(OpenSSL 3.5.5)에서만 확인했습니다. Apache와 Caddy 예시는 실제 서버에서 확인하지 못했습니다.
- testssl.sh와의 비교는 수행하지 못했습니다.
- 리포트는 한국어로만 제공합니다.

### English summary

First public release. webposture scans only domains whose ownership was verified with a DNS TXT record, runs 18 read-only checks (TLS, security headers, cookies, hybrid ML-KEM key exchange), computes a post-quantum readiness score, and writes a Korean report mapped to KISA and ISMS-P items with fixes for nginx, Apache and Caddy. Includes a JSON output with `--fail-under` for CI and a Claude skill.

[0.1.1]: https://github.com/kbj804/webposture/releases/tag/v0.1.1
[0.1.0]: https://github.com/kbj804/webposture/releases/tag/v0.1.0
