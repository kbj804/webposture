# naecheck

**내 것만 체크.** 소유를 인증한 도메인만 점검해서, 웹 보안 상태와 양자내성(PQC) 준비도를 KISA·ISMS-P 기준의 한국어 리포트로 만들어 주는 오픈소스 파이썬 도구예요.

[English](README.en.md)

> **개발 초기 단계예요.** 지금은 소유 인증, 18개 항목 점검, 양자내성 준비도 점수, 한국어 Markdown 리포트까지 동작해요. 기준 매핑 확정과 조치 방법 보강은 진행 중이고, 첫 공개 버전(v0.1)은 2027년 2월을 목표로 해요.

## 무엇을 하나요

1. **소유 인증:** DNS TXT 레코드로 도메인이 내 것인지 확인해요. 인증하지 않은 도메인은 점검을 거부해요.
2. **점검:** TLS 설정, 보안 헤더, 쿠키, 양자내성 준비도를 확인해요. TLS 핸드셰이크와 GET, HEAD 같은 읽기 전용 요청만 써요.
3. **리포트:** 결과를 KISA 점검 항목과 ISMS-P 인증기준에 연결한 한국어 보고서로 만들어요.

## 원칙

naecheck이 하지 않는 일이에요. 이 도구의 신뢰는 여기서 나와요.

- **인증하지 않은 도메인은 점검하지 않아요.** 건너뛰는 옵션도 없어요.
- **공격성 점검은 하지 않아요.** SQL 인젝션이나 XSS 페이로드 전송, 로그인 시도, 경로 무작위 대입, 포트 스캔은 넣지 않아요.
- **남의 사이트 순위표는 만들지 않아요.**
- **인증 심사를 대신하지 않아요.** 리포트는 자가 점검 자료예요.

## 지금 되는 것

| 기능 | 상태 |
| --- | --- |
| DNS TXT 소유 인증 (`verify start`, `verify check`, `domains`) | 동작 |
| 인증하지 않은 도메인 거부 (`scan`, 종료 코드 2) | 동작 |
| 점검 항목 설명과 조치 방법 (`explain`) | 동작. 조치 예시는 nginx만 |
| HTTPS 강제, HSTS, 보안 헤더 6개, 쿠키 3개 점검 (`scan`) | 동작 |
| TLS 버전, 약한 스위트, 전방향 안전성, 인증서 점검 (`scan`) | 동작 |
| 하이브리드 ML-KEM 키 교환 점검, 양자내성 준비도 점수 | 동작 |
| 한국어 Markdown 리포트, JSON 출력, `--fail-under` | 동작 |
| 점검 기록 (`~/.naecheck/audit.log`), 요청 상한 | 동작 |
| KISA·ISMS-P 매핑 확정, Apache·Caddy 조치 예시, Claude 스킬 | 개발 중 (M3) |

## 설치

아직 PyPI에 올리기 전이라 저장소에서 바로 실행해요. [uv](https://docs.astral.sh/uv/)가 필요해요.

```bash
git clone https://github.com/kbj804/naecheck.git
cd naecheck
uv sync
uv run naecheck --help
```

v0.1부터는 `uvx naecheck` 한 줄로 설치 없이 실행할 수 있게 할 예정이에요.

## 사용법

```bash
naecheck verify start example.com    # 토큰을 만들고 넣을 TXT 레코드를 알려 줘요
naecheck verify check example.com    # DNS를 확인하고 인증을 기록해요
naecheck scan example.com            # 점검하고 report.md를 만들어요
naecheck scan example.com --format json -o -   # JSON을 화면에 출력해요
naecheck scan example.com --fail-under B       # 준비도가 B보다 낮으면 종료 코드 1 (CI용)
naecheck domains                     # 인증한 도메인 목록
naecheck explain TLS-07              # 점검 항목 설명과 조치 방법
```

### 점검은 이렇게 해요

`naecheck scan example.com`은 소유 인증을 다시 확인한 뒤 아래 요청을 보내고 `report.md`를 만들어요. 연결은 모두 합쳐 25번 안팎이에요.

1. `http://example.com/`에 한 번 요청해서 HTTPS로 넘기는지 봐요.
2. `https://example.com/`에 요청해서 첫 페이지의 응답 헤더와 쿠키 속성을 봐요. 같은 호스트 안의 리다이렉트만 3번까지 따라가요.
3. 같은 주소에 `Origin` 헤더를 붙여 한 번 더 요청해서 CORS 응답을 봐요.
4. 조건을 하나씩 바꾼 TLS ClientHello를 15번쯤 보내서 서버가 받는 TLS 버전, 약한 스위트, RSA 키 교환, 키 교환 그룹을 봐요. 서버의 첫 응답만 받고 끊어요.
5. 보통의 TLS 핸드셰이크를 한 번 해서 인증서가 유효한지와 키 종류를 봐요.

지키는 것들이에요.

- 소유 인증 때 확인한 IP 주소로만 접속해요. 다른 호스트로 가는 리다이렉트는 따라가지 않고 리포트에 적어요.
- 프록시를 거치지 않고 서버에 직접 접속해요. 프록시가 본 모습이 아니라 서버 자체를 보기 위해서예요. 직접 나가는 연결이 막힌 네트워크에서는 점검할 수 없어요.
- 응답 본문은 읽지 않아요. 쿠키는 이름과 속성만 보고 값은 저장하지 않아요.
- 점검 한 번에 연결은 100회 이하, 초당 5회 이하예요.
- HTTP 요청의 User-Agent는 `naecheck/<버전> (+저장소 주소)`예요. 보낸 요청과 TLS 연결은 리포트 부록에 그대로 적혀요.
- 언제 어떤 도메인을 점검했는지 내 컴퓨터의 `~/.naecheck/audit.log`에 남겨요.
- 확실하지 않으면 취약이 아니라 점검 불가로 판정해요. 예를 들어 첫 페이지가 403이면 헤더가 없어도 취약으로 적지 않아요.

리포트 예시는 [docs/sample-report.md](docs/sample-report.md)에 있어요. 테스트용 가짜 응답으로 만든 예시예요.

### 소유 인증은 이렇게 해요

1. `naecheck verify start example.com`을 실행하면 TXT 레코드를 알려 줘요.

   ```text
   이름: _naecheck.example.com
   값:   naecheck-verify=<토큰>
   ```

2. DNS 관리 화면에서 그 레코드를 추가해요.
3. `naecheck verify check example.com`을 실행해요. 공개 DNS 두 곳(Cloudflare, Google)에 DNS over HTTPS로 묻고, 두 곳 모두 값이 맞아야 통과해요.
4. `naecheck scan`은 시작할 때마다 TXT 레코드를 다시 확인해요. 레코드를 지우면 점검도 멈춰요.

알아 둘 점이에요.

- 인증 단위는 `example.com`, `example.co.kr` 같은 등록 도메인이에요. 인증한 도메인의 하위 도메인(`www`, `api`)은 따로 인증하지 않아도 돼요.
- 토큰은 내 컴퓨터(`~/.naecheck/domains.json`)에만 저장해요. 서버로 보내는 정보는 없어요.
- DNS 리졸버는 옵션으로 바꿀 수 없어요. 가짜 DNS로 인증을 통과하는 길을 막기 위해서예요.
- 공개 IP를 가리키는 호스트만 점검해요. 사설, 루프백, 링크 로컬 주소는 거부해요.

### 종료 코드

| 코드 | 뜻 |
| --- | --- |
| 0 | 점검을 마쳤고 기준을 넘었어요 |
| 1 | 점검을 마쳤지만 `--fail-under` 기준에 못 미쳐요 |
| 2 | 인증하지 않은 도메인이라 점검하지 않았어요 |
| 3 | 네트워크 오류 등으로 점검하지 못했어요 |

## 점검 항목 (v0.1 계획)

18개 항목을 TLS 핸드셰이크와 첫 페이지 요청만으로 판정해요. 18개 모두 동작해요. 전체 목록과 기준 매핑은 [`checks.yaml`](src/naecheck/standards/checks.yaml)에 있어요.

| 분류 | 항목 |
| --- | --- |
| TLS (7) | HTTPS 강제, 프로토콜 버전, 약한 암호 스위트, 전방향 안전성, 인증서 유효성, 인증서 키, HSTS |
| 헤더 (6) | CSP, MIME 스니핑 방지, 클릭재킹 방지, 리퍼러 정책, 서버 정보 노출, CORS |
| 쿠키 (3) | Secure, HttpOnly, SameSite |
| 양자내성 (2) | 하이브리드 ML-KEM 키 교환 지원, 하이브리드 우선 선택 |

KISA 항목 코드와 ISMS-P 번호 연결은 아직 초안이에요. KISA 가이드 원문과 대조한 뒤 확정해요. ISMS-P 연결은 naecheck의 해석이고 심사 판단을 대신하지 않아요.

## 양자내성 준비도 점수

0~100점으로 매기고 키 교환에 60점을 줘요. 지금 암호문을 모아 두었다가 나중에 해독하는 공격은 키 교환을 노리기 때문이에요. 하이브리드 키 교환이 없으면 50점이 최고라서 C 등급을 넘지 못해요.

| 항목 | 배점 |
| --- | --- |
| TLS 1.3 지원 | 10 |
| 하이브리드 키 교환 지원 (PQC-01) | 40 |
| 하이브리드 우선 선택 (PQC-02) | 10 |
| TLS 1.0, 1.1 꺼짐 | 10 |
| RSA 키 교환 꺼짐 | 10 |
| 약한 암호 스위트 꺼짐 | 5 |
| 인증서 키 길이 충족 | 5 |
| 인증서 유효기간 100일 이하 | 10 |

등급은 A(85점 이상), B(70점 이상), C(50점 이상), D(50점 미만)예요. 확인하지 못한 항목이 있으면 추측으로 채우지 않고 점수를 내지 않아요.

하이브리드 그룹 지원 여부는 직접 만든 TLS ClientHello로 확인해요. `supported_groups`에 그룹 하나만 넣고 `key_share`를 비워서 보내면, 그 그룹을 지원하는 TLS 1.3 서버는 HelloRetryRequest로 그 그룹을 골라요. 양자내성 연산을 구현할 필요가 없고, 내 컴퓨터의 OpenSSL 버전과도 상관없어요. 확인하는 그룹은 `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` 세 개예요.

이 방식은 OpenSSL 3.5 서버를 여러 설정으로 띄워 놓고 결과가 설정과 같은지 테스트로 확인해요(`tests/unit/test_tls_probes_local.py`).

## 로드맵

| 마일스톤 | 내용 | 상태 |
| --- | --- | --- |
| M0 | 저장소 뼈대, 소유 인증 관문, CLI, CI | 완료 |
| M1 | HTTP 프로브, 헤더·쿠키 점검, Markdown 리포트 초판 | 완료 |
| M2 | TLS 프로브, 양자내성 준비도 점수, Docker 테스트 서버 | 완료 (Docker 실험실은 아직 실행 전) |
| M3 | 한국형 리포트, 기준 매핑 확정, Claude 스킬 | 다음 |
| v0.1 | PyPI 배포 | 2027년 2월 목표 |
| v0.2 | MCP 서버, HTML 리포트, 노출 점검, DNS 점검 | |

## 개발

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

구조와 설계 원칙은 [docs/architecture.md](docs/architecture.md)에 있어요.

## 주의

<!-- TODO(출시 전): 아래 고지 문구는 초안이에요. 공개 전에 한 번 검토받기. -->

- naecheck은 본인이 소유하거나 점검 권한이 있는 도메인에만 쓰세요.
- DNS를 고칠 권한과 점검 권한은 달라요. 회사 도메인은 DNS를 고칠 수 있어도 사내 보안 승인이 따로 필요할 수 있어요.
- 리포트는 자동 점검 결과이고, 자동 점검이 못 보는 문제가 있을 수 있어요.

보안 취약점과 악용 사례 신고는 [SECURITY.md](SECURITY.md)를 봐 주세요.

## 라이선스

[Apache-2.0](LICENSE)
