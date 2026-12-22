# webposture

[![CI](https://github.com/kbj804/webposture/actions/workflows/ci.yml/badge.svg)](https://github.com/kbj804/webposture/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/webposture?label=PyPI)](https://pypi.org/project/webposture/)
[![Python](https://img.shields.io/pypi/pyversions/webposture?label=Python)](https://pypi.org/project/webposture/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/kbj804/webposture/blob/main/LICENSE)

소유를 인증한 도메인만 점검해서, 웹 보안 상태와 양자내성(PQC) 준비도를 KISA·ISMS-P 기준의 한국어 리포트로 만들어 주는 오픈소스 파이썬 도구예요.

[English](https://github.com/kbj804/webposture/blob/main/README.en.md)

> Censys가 2026년 12월에 낸 조사에서, 한국에 있는 TLS 서비스 약 1,519만 개 가운데 양자내성 키 교환을 지원하는 곳은 2.3%였어요. 전 세계로는 20.1%예요. ([Censys 블로그](https://censys.com/blog/how-ready-is-the-internet-for-the-post-quantum-transition/)) 내 서비스는 어느 쪽인지 확인해 보세요.

## 바로 써 보기

[uv](https://docs.astral.sh/uv/)가 있으면 설치 없이 실행할 수 있어요. `example.com` 자리에 내 도메인을 넣으세요.

```bash
uvx webposture verify start example.com   # DNS에 넣을 TXT 레코드를 알려 줘요
uvx webposture verify check example.com   # 레코드를 확인하고 소유 인증을 기록해요
uvx webposture scan example.com           # 점검하고 report.md를 만들어요
```

```text
$ webposture scan www.example.com
www.example.com 점검을 마쳤어요. 취약 9개 (상 1, 중 5, 하 3), 양호 8개, 점검 불가 0개, 해당 없음 1개. 양자내성 준비도: 40점 (D 등급).
리포트: report.md
```

리포트에는 항목별 판정과 근거로 본 값, KISA·ISMS-P 항목, 먼저 고칠 것 세 가지, nginx·Apache·Caddy 설정 예시가 들어가요. 어떻게 생겼는지는 [리포트 예시](https://github.com/kbj804/webposture/blob/main/docs/sample-report.md)에서 볼 수 있어요. 테스트용 가짜 응답으로 만든 예시예요.

> **v0.1은 첫 공개 버전이에요.** 테스트 서버로는 판정을 확인했지만, 실제 서비스를 점검한 사례는 아직 적어요. 결과가 이상하면 [이슈](https://github.com/kbj804/webposture/issues)로 알려 주세요. 아직 확인하지 못한 것은 [알려진 한계](#알려진-한계)에 적어 뒀어요.

## 무엇을 하나요

1. **소유 인증:** DNS TXT 레코드로 도메인이 내 것인지 확인해요. 인증하지 않은 도메인은 점검을 거부해요.
2. **점검:** TLS 설정, 보안 헤더, 쿠키, 양자내성 준비도를 확인해요. TLS 핸드셰이크와 GET, HEAD 같은 읽기 전용 요청만 써요.
3. **리포트:** 결과를 KISA 점검 항목과 ISMS-P 인증기준에 연결한 한국어 보고서로 만들어요.

## 원칙

webposture가 하지 않는 일이에요. 이 도구의 신뢰는 여기서 나와요.

- **인증하지 않은 도메인은 점검하지 않아요.** 건너뛰는 옵션도 없어요.
- **공격성 점검은 하지 않아요.** SQL 인젝션이나 XSS 페이로드 전송, 로그인 시도, 경로 무작위 대입, 포트 스캔은 넣지 않아요.
- **남의 사이트 순위표는 만들지 않아요.**
- **인증 심사를 대신하지 않아요.** 리포트는 자가 점검 자료예요.

## 설치

파이썬 3.11 이상이 필요해요.

```bash
uvx webposture --help            # 설치 없이 실행
uv tool install webposture       # 또는 명령으로 설치
pipx install webposture          # pipx를 쓴다면
```

저장소에서 바로 실행하려면 이렇게 해요.

```bash
git clone https://github.com/kbj804/webposture.git
cd webposture
uv sync
uv run webposture --help
```

## 사용법

```bash
webposture verify start example.com    # 토큰을 만들고 넣을 TXT 레코드를 알려 줘요
webposture verify check example.com    # DNS를 확인하고 인증을 기록해요
webposture scan example.com            # 점검하고 report.md를 만들어요
webposture scan example.com --format json -o -   # JSON을 화면에 출력해요
webposture scan example.com --fail-under B       # 준비도가 B보다 낮으면 종료 코드 1 (CI용)
webposture domains                     # 인증한 도메인 목록
webposture explain TLS-07              # 점검 항목 설명과 조치 방법
```

### 점검은 이렇게 해요

`webposture scan example.com`은 소유 인증을 다시 확인한 뒤 아래 요청을 보내고 `report.md`를 만들어요. 연결은 모두 합쳐 25번 안팎이에요.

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
- HTTP 요청의 User-Agent는 `webposture/<버전> (+저장소 주소)`예요. 보낸 요청과 TLS 연결은 리포트 부록에 그대로 적혀요.
- 언제 어떤 도메인을 점검했는지 내 컴퓨터의 `~/.webposture/audit.log`에 남겨요.
- 확실하지 않으면 취약이 아니라 점검 불가로 판정해요. 예를 들어 첫 페이지가 403이면 헤더가 없어도 취약으로 적지 않아요.

리포트 예시는 [docs/sample-report.md](https://github.com/kbj804/webposture/blob/main/docs/sample-report.md)에 있어요. 테스트용 가짜 응답으로 만든 예시예요.

### 소유 인증은 이렇게 해요

1. `webposture verify start example.com`을 실행하면 TXT 레코드를 알려 줘요.

   ```text
   이름: _webposture.example.com
   값:   webposture-verify=<토큰의 SHA-256 값>
   ```

2. DNS 관리 화면에서 그 레코드를 추가해요.
3. `webposture verify check example.com`을 실행해요. 공개 DNS 두 곳(Cloudflare, Google)에 DNS over HTTPS로 묻고, 두 곳 모두 값이 맞아야 통과해요.
4. `webposture scan`은 시작할 때마다 TXT 레코드를 다시 확인해요. 레코드를 지우면 점검도 멈춰요.

알아 둘 점이에요.

- 인증 단위는 `example.com`, `example.co.kr` 같은 등록 도메인이에요. 인증한 도메인의 하위 도메인(`www`, `api`)은 따로 인증하지 않아도 돼요.
- 토큰은 내 컴퓨터(`~/.webposture/domains.json`)에만 저장하고, DNS에는 토큰의 SHA-256 값만 올려요. 공개된 TXT 레코드를 읽어도 토큰은 알 수 없어요. webposture 서버는 없고, 어디로도 정보를 보내지 않아요.
- DNS 리졸버는 옵션으로 바꿀 수 없고, 조회할 때 환경 변수의 프록시와 인증서 설정도 쓰지 않아요. 가짜 DNS로 인증을 통과하는 길을 막기 위해서예요. 그래서 DNS over HTTPS가 막힌 네트워크에서는 인증과 점검을 할 수 없어요.
- 공개 IP를 가리키는 호스트만 점검해요. 사설, 루프백, 링크 로컬 주소는 거부해요.
- 인증한 도메인의 DNS가 가리키는 서버로 접속해요. 그 서버가 내 것인지는 DNS를 관리하는 사람이 책임져요. 남의 서버를 가리키는 하위 도메인(외부 호스팅, CDN 등)은 그 서비스의 약관이 점검을 허용하는지 먼저 확인하세요.

### 조치 방법은 이렇게 나와요

취약으로 판정한 항목마다 무엇을 해야 하는지와 nginx, Apache, Caddy 설정 예시를 리포트에 적어요. `webposture explain <항목 ID>`로도 볼 수 있어요.

```text
$ webposture explain TLS-07
[TLS-07] HSTS
  ...
  조치 방법: HTTPS 응답에 Strict-Transport-Security 헤더를 넣고 max-age를 6개월 이상으로 두세요.
  nginx 예시:
    add_header Strict-Transport-Security "max-age=31536000" always;
  Apache 예시:
    Header always set Strict-Transport-Security "max-age=31536000"
  Caddy 예시:
    header Strict-Transport-Security "max-age=31536000"
```

쿠키 속성이나 CORS처럼 애플리케이션에서 고쳐야 하는 항목에는 서버 설정 예시가 없어요. 설정 예시는 각 서버의 공식 문서를 따랐어요. `tests/lab/test_examples.py`가 예시를 nginx, Apache, Caddy에 실제로 적용한 뒤 다시 점검해서 양호로 바뀌는지 확인해요(nginx 1.24, Apache 2.4.58, Caddy 2.6.2에서 확인했어요). 하이브리드 키 교환 예시는 nginx 1.29(OpenSSL 3.5.5)에서 확인했고(`tests/lab/test_lab.py`), Apache와 Caddy 예시는 아직 실제 서버로 확인하지 못했어요.

## Claude에서 쓰기

[`skills/webposture`](https://github.com/kbj804/webposture/blob/main/skills/webposture/SKILL.md)는 Claude Code 같은 에이전트가 webposture를 쓰는 방법을 적은 스킬이에요. 스킬을 넣어 두면 "내 사이트 점검해줘"라고 말했을 때 소유 인증 확인, 점검, 결과 요약, 서버에 맞는 조치 방법 안내까지 이어서 해요.

```bash
# webposture 명령을 먼저 설치해요
uv tool install webposture

# 스킬을 Claude Code의 스킬 폴더에 복사해요
git clone https://github.com/kbj804/webposture.git
mkdir -p ~/.claude/skills
cp -r webposture/skills/webposture ~/.claude/skills/
```

스킬도 인증하지 않은 도메인은 점검하지 않아요. 다른 도구로 돌려서 점검하지 말라는 규칙이 스킬에 들어 있어요.

### 종료 코드

| 코드 | 뜻 |
| --- | --- |
| 0 | 점검을 마쳤고 기준을 넘었어요 |
| 1 | 점검을 마쳤지만 `--fail-under` 기준에 못 미쳐요 |
| 2 | 인증하지 않은 도메인이라 점검하지 않았어요 |
| 3 | 네트워크 오류나 예상하지 못한 오류로 점검하지 못했어요 |

## 점검 항목

18개 항목을 TLS 핸드셰이크와 첫 페이지 요청만으로 판정해요. 전체 목록과 기준 매핑은 [`checks.yaml`](https://github.com/kbj804/webposture/blob/main/src/webposture/standards/checks.yaml)에 있어요.

| 분류 | 항목 |
| --- | --- |
| TLS (7) | HTTPS 강제, 프로토콜 버전, 약한 암호 스위트, 전방향 안전성, 인증서 유효성, 인증서 키, HSTS |
| 헤더 (6) | CSP, MIME 스니핑 방지, 클릭재킹 방지, 리퍼러 정책, 서버 정보 노출, CORS |
| 쿠키 (3) | Secure, HttpOnly, SameSite |
| 양자내성 (2) | 하이브리드 ML-KEM 키 교환 지원, 하이브리드 우선 선택 |

KISA 항목 코드(SN 데이터 평문 전송, XS 크로스사이트 스크립트, IL 정보 누출, CC 쿠키 변조)는 「2026 주요정보통신기반시설 기술적 취약점 분석·평가방법 상세가이드」 원문에서, ISMS-P 번호는 KISA 인증기준 안내서(2023.11)에서 확인했어요. 어느 점검을 어느 항목에 잇느냐는 webposture의 해석이에요. 항목의 판단 기준을 직접 보는 점검은 코드만 적고, 같은 위험을 줄이는 설정은 "관련"이라고 따로 표시해요. 심사 판단을 대신하지 않아요.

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

이 방식은 OpenSSL 3.5 서버를 여러 설정으로 띄워 놓고 결과가 설정과 같은지 테스트로 확인해요(`tests/unit/test_tls_probes_local.py`). 실제 nginx 1.29 서버 5개에서도 같은 결과가 나왔고, OpenSSL 3.5.5 클라이언트의 결과와도 맞았어요([tests/lab](https://github.com/kbj804/webposture/blob/main/tests/lab/README.md)).

## 알려진 한계

확인하지 못한 것은 확인했다고 적지 않아요. v0.1에서 아직 남아 있는 것들이에요.

- **실제 서비스 사례가 적어요.** 판정은 OpenSSL 3.5 서버와 nginx, Apache, Caddy를 여러 설정으로 띄워 놓고 확인했어요. 실제 도메인은 CDN 뒤에 있는 한 곳에서 소유 인증부터 리포트까지 돌려 봤어요. 방화벽이나 CDN 뒤에 있는 서버에서는 "점검 불가"가 더 많이 나올 수 있어요.
- **하이브리드 키 교환 설정 예시**는 nginx 1.29(OpenSSL 3.5.5)에서만 확인했어요. Apache와 Caddy 예시는 OpenSSL 3.5 이상, Caddy 2.10 이상이 필요해서 실제 서버로는 아직 확인하지 못했어요.
- **testssl.sh와의 비교**는 아직 하지 못했어요. 프로브 결과는 OpenSSL 3.5.5의 `openssl s_client`와 맞춰 봤어요([tests/lab](https://github.com/kbj804/webposture/blob/main/tests/lab/README.md)).
- **첫 페이지만 봐요.** 로그인 뒤에 주는 쿠키나 다른 경로의 헤더는 보지 못해요.
- **CDN 뒤에 있으면** 원본 서버가 아니라 CDN의 TLS 설정이 측정돼요. 알아볼 수 있으면 리포트에 적어요.
- **리포트는 한국어만** 나와요.
- **ISMS-P 고시 원문**(국가법령정보센터)과는 직접 대조하지 못했어요. 번호와 이름은 KISA 안내서로 확인했어요.

## 로드맵

| 버전 | 내용 | 상태 |
| --- | --- | --- |
| v0.1 | 소유 인증, 18개 점검, 양자내성 준비도 점수, 한국어 리포트, 서버별 조치 방법, Claude 스킬 | 공개 |
| v0.2 | MCP 서버, HTML 리포트, 노출 점검, DNS 점검 | 다음 |

바뀐 내용은 [CHANGELOG.md](https://github.com/kbj804/webposture/blob/main/CHANGELOG.md)에 적어요.

## 기여

버그 신고, 조치 방법 문구와 설정 예시 추가, 실제 서버에서 돌려 본 결과 공유 모두 환영해요. 시작하는 방법은 [CONTRIBUTING.md](https://github.com/kbj804/webposture/blob/main/CONTRIBUTING.md)에 있어요.

## 개발

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

구조와 설계 원칙은 [docs/architecture.md](https://github.com/kbj804/webposture/blob/main/docs/architecture.md)에 있어요.

## 주의

- webposture는 본인이 소유하거나 점검 권한이 있는 도메인에만 쓰세요.
- DNS를 고칠 권한과 점검 권한은 달라요. 회사 도메인은 DNS를 고칠 수 있어도 사내 보안 승인이 따로 필요할 수 있어요.
- 리포트는 자동 점검 결과이고, 자동 점검이 못 보는 문제가 있을 수 있어요.
- 이 문서는 법률 자문이 아니에요. 허락받지 않은 시스템을 점검하면 정보통신망법 등에 따라 책임을 질 수 있어요.

보안 취약점과 악용 사례 신고는 [SECURITY.md](https://github.com/kbj804/webposture/blob/main/SECURITY.md)를 봐 주세요.

## 라이선스

[Apache-2.0](https://github.com/kbj804/webposture/blob/main/LICENSE)
