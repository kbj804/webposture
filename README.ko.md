# webposture

[![CI](https://github.com/kbj804/webposture/actions/workflows/ci.yml/badge.svg)](https://github.com/kbj804/webposture/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/webposture?label=PyPI)](https://pypi.org/project/webposture/)
[![Python](https://img.shields.io/pypi/pyversions/webposture?label=Python)](https://pypi.org/project/webposture/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/kbj804/webposture/blob/main/LICENSE)

[English](https://github.com/kbj804/webposture/blob/main/README.md) | 한국어

webposture는 소유를 인증한 도메인만 점검하는 오픈소스 파이썬 도구입니다. 웹 보안 설정과 양자내성(PQC) 준비도를 점검하고, 결과를 KISA·ISMS-P 기준에 대응시킨 리포트를 한국어 또는 영어로 출력합니다. 웹 점검 외에도, 서버가 직접 가진 설정 파일을 읽어 KISA 가이드의 Unix·Windows·DBMS·네트워크 장비 장을 네트워크 요청 없이 판정합니다.

점검 항목 해설과 렌더된 예시 리포트가 있는 프로젝트 사이트는 [webposture.aloui.kr](https://webposture.aloui.kr)입니다.

![webposture scan 실행 화면과 리포트 요약 예시](https://raw.githubusercontent.com/kbj804/webposture/main/docs/assets/scan-example.ko.svg)

## 도메인 없이 써 보기

전체 `scan`은 소유를 인증한 도메인만 점검하지만, 도메인도 준비도 필요 없는 명령이 여럿 있습니다.

- `uvx webposture demo` — 전체 예시 리포트를 터미널에 출력합니다. 테스트용 모의 응답으로 만든 예시이므로 실제 사이트를 점검한 결과가 아닙니다. HTML로 보려면 `--format html -o demo.html`을 붙이십시오. 리포트가 어떻게 생겼는지 보는 가장 빠른 방법입니다.
- `uvx webposture explain TLS-07` — 한 점검의 판단 기준과 대응하는 KISA·ISMS-P 항목을 출력합니다(어느 기기에서나).
- `uvx webposture audit` — 리눅스 호스트에서 그 기기의 운영체제 설정을 KISA Unix 서버 항목으로 판정합니다. 읽기만 하며 네트워크 요청을 보내지 않습니다.
- `uvx webposture net-audit running-config.txt` — 저장한 네트워크 장비 설정(Cisco IOS `show running-config`)을 판정합니다.

설치 전에 완성된 리포트가 어떻게 생겼는지 `uvx webposture demo`로 바로 보거나, [렌더된 예시 리포트](https://webposture.aloui.kr/sample-report)에서 볼 수 있습니다.

## 점검 결과물

`webposture scan`은 한 줄 요약을 출력하고 Markdown, JSON 또는 HTML 형식의 리포트를 생성합니다. 위의 그림과 아래의 발췌는 [리포트 예시](https://github.com/kbj804/webposture/blob/main/docs/sample-report.ko.md)([영어판](https://github.com/kbj804/webposture/blob/main/docs/sample-report.md))에서 가져온 것입니다. 이 예시는 테스트용 모의 응답으로 생성한 것이며 실제 사이트의 점검 결과가 아닙니다.

```text
$ webposture scan www.example.com
www.example.com 점검을 마쳤습니다. 취약 13개 (상 1, 중 5, 하 7), 양호 10개, 점검 불가 0개, 해당 없음 2개. 양자내성 준비도: 40점 (D 등급).
리포트: report.md
```

리포트는 다음 네 가지 질문에 답합니다.

**무엇이 발견되었는가.** 점검 항목 25개 각각에 대해 판정, 관측한 값, 대응하는 KISA·ISMS-P 항목을 제시합니다. 다음은 25개 행 가운데 4개입니다.

<!-- sample-report:begin -->

| ID | 점검 | 판정 | 중요도 | 관측한 값 | KISA | ISMS-P |
| --- | --- | --- | --- | --- | --- | --- |
| TLS-02 | 프로토콜 버전 | 양호 | 상 | 허용 버전: TLS 1.2, TLS 1.3. | WEB-20 (관련), SN (관련) | 2.7.1 |
| TLS-07 | HSTS | 취약 | 중 | max-age가 86400초(약 1일)라 6개월(180일)에 미치지 못합니다. | SN (관련) | 2.10.3 |
| HDR-05 | 서버 정보 노출 | 취약 | 하 | 응답 헤더에 버전이 노출됩니다: `server: nginx/1.24.0`. | WEB-16, IL | 2.10.3 |
| PQC-01 | 하이브리드 키 교환 | 취약 | 상 | 하이브리드 그룹을 하나도 지원하지 않습니다. 지원하는 기존 그룹: x25519, secp256r1, secp384r1. |  | 2.7.1 |

<!-- sample-report:end -->

**무엇을 먼저 조치해야 하는가.** 취약 항목 가운데 중요도가 높은 세 가지와 각각의 조치 방법을 제시합니다.

<!-- sample-report:begin -->

1. [PQC-01] 하이브리드 키 교환 (중요도 상): 하이브리드 그룹을 하나도 지원하지 않습니다. 지원하는 기존 그룹: x25519, secp256r1, secp384r1.
   TLS 1.3 키 교환에 하이브리드 ML-KEM 그룹(X25519MLKEM768)을 켜십시오. nginx와 Apache는 OpenSSL 3.5 이상, Caddy는 2.10 이상이 필요합니다.
2. [TLS-04] 전방향 안전성 (중요도 중): RSA 키 교환 스위트를 허용합니다: `TLS_RSA_WITH_AES_128_GCM_SHA256`.
   RSA 키 교환 스위트를 끄고 ECDHE 키 교환 스위트만 남기십시오.
3. [TLS-07] HSTS (중요도 중): max-age가 86400초(약 1일)라 6개월(180일)에 미치지 못합니다.
   HTTPS 응답에 Strict-Transport-Security 헤더를 넣고 max-age를 6개월 이상으로 두십시오.

<!-- sample-report:end -->

**어떻게 조치하는가.** 서버 설정으로 조치하는 취약 항목에는 nginx, Apache, Caddy 설정 예시가 포함됩니다. 다음은 위 HSTS 항목의 nginx 예시입니다.

<!-- sample-report:begin -->

```nginx
add_header Strict-Transport-Security "max-age=31536000" always;
```

<!-- sample-report:end -->

**양자내성암호 전환에 어느 정도 준비되어 있는가.** 0에서 100 사이의 점수와 항목별 획득 점수를 제시하며, 리포트에는 서버가 허용하는 키 교환 그룹의 표가 이어집니다.

<!-- sample-report:begin -->

| 항목 | 배점 | 득점 |
| --- | --- | --- |
| TLS 1.3 지원 | 10 | 10 |
| 하이브리드 키 교환 지원 (PQC-01) | 40 | 0 |
| 하이브리드 우선 선택 (PQC-02) | 10 | 0 |
| TLS 1.0, 1.1 꺼짐 (TLS-02) | 10 | 10 |
| RSA 키 교환 꺼짐 (TLS-04) | 10 | 0 |
| 약한 암호 스위트 꺼짐 (TLS-03) | 5 | 5 |
| 인증서 키 길이 충족 (TLS-06) | 5 | 5 |
| 인증서 유효기간 100일 이하 | 10 | 10 |
| 합계 | 100 | 40 |

<!-- sample-report:end -->

리포트의 부록에는 전송한 모든 요청, 점검 방법과 한계, 판정에 적용한 기준이 포함됩니다. `--format json`은 같은 결과를 언어 중립 코드와 함께 출력하므로 스크립트에서 사용할 수 있습니다. `--format html`은 같은 결과를 점검 결과보고서 형식의 HTML 파일 하나로 작성합니다. KISA 가이드 항목별 결과와 ISMS-P 인증기준별 결과, 판정의 근거가 된 관측 값, 기입할 수 있는 조치 계획표를 담으며, `--baseline`을 지정하면 이전 점검과의 비교가 추가됩니다([docs/html-report.ko.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.ko.md)). 결과를 활용하는 방법은 [활용 사례](#활용-사례)에서 설명합니다.

## 배경

Censys의 2026년 12월 조사에 따르면 한국에 있는 TLS 서비스 약 1,519만 개 가운데 양자내성 키 교환을 지원하는 비율은 2.3%입니다. 전 세계 기준으로는 20.1%입니다. ([Censys 블로그](https://censys.com/blog/how-ready-is-the-internet-for-the-post-quantum-transition/)) webposture는 운영 중인 서비스가 이 가운데 어디에 해당하는지 확인하는 용도로 만들었습니다.

## 빠른 시작

[uv](https://docs.astral.sh/uv/)가 설치되어 있으면 별도 설치 없이 실행할 수 있습니다. `example.com`은 점검할 도메인으로 바꿉니다.

```bash
uvx webposture verify start example.com   # DNS에 추가할 TXT 레코드 출력
uvx webposture verify check example.com   # 레코드 확인 후 소유 인증 기록
uvx webposture scan example.com           # 점검 후 report.md 생성
```

마지막 명령의 출력과 리포트의 내용은 [점검 결과물](#점검-결과물)에서 확인할 수 있습니다.

webposture는 초기 단계(0.x)의 도구입니다. 판정 로직은 테스트 서버에서 확인했으나 실제 서비스를 점검한 사례는 아직 적습니다. 결과가 예상과 다르면 [이슈](https://github.com/kbj804/webposture/issues)로 알려 주십시오. 확인하지 못한 사항은 [알려진 한계](#알려진-한계)에 정리했습니다.

## 활용 사례

| 상황 | webposture가 제공하는 것 |
| --- | --- |
| ISMS-P 심사 증빙 | 판정에 KISA 항목 코드와 ISMS-P 인증기준 번호가 표기된 날짜별 리포트, 그리고 조치 후 두 점검을 비교하여 발견 사항별 조치 여부를 보여 주는 HTML 리포트 |
| 배포 파이프라인 점검 | 준비도가 기준 등급에 미치지 못하거나 중요도 상인 항목이 취약이면 작업을 실패 처리할 수 있는 종료 코드와 JSON 출력 |
| 양자내성암호 전환 현황 추적 | 준비도 점수, 항목별 점수, 지원하는 키 교환 그룹을 담은 JSON. 정기적으로 수집하여 추이를 확인합니다 |

상황별 명령, GitHub Actions 워크플로, 한계는 [docs/use-cases.ko.md](https://github.com/kbj804/webposture/blob/main/docs/use-cases.ko.md)에 정리했습니다. 직접 운영하는 사이트 한 곳을 점검하고 조치한 과정은 [docs/case-study.ko.md](https://github.com/kbj804/webposture/blob/main/docs/case-study.ko.md)에 기록했습니다.

## 기능

1. 소유 인증: DNS TXT 레코드로 도메인 소유를 확인합니다. 인증하지 않은 도메인은 점검을 거부합니다.
2. 점검: TLS 설정, 보안 헤더, 쿠키, 양자내성 준비도, DNS 설정(CAA, DNSSEC)을 확인합니다. 요청한 경우에는 외부에 노출된 파일과 페이지, 네임서버의 영역 전송 허용 여부도 확인합니다. 서버에는 TLS 핸드셰이크와 GET, HEAD 같은 읽기 전용 요청만 보내며, DNS 설정은 공개 DNS 리졸버에 조회하여 확인합니다.
3. 리포트: 결과를 KISA 점검 항목과 ISMS-P 인증기준에 대응시킨 보고서를 한국어 또는 영어로, Markdown, JSON 또는 HTML 형식으로 출력합니다.
4. KISA 가이드의 나머지 항목: 외부에서 판정할 수 없는 항목 가운데 서버 설정 항목 19개는 서버에서 Nginx, Apache, Tomcat, IIS의 설정 파일을 읽어 판정하고(`webposture inspect`), 입력 처리 결함 5개는 소유를 인증한 도메인에만, 요청한 경우에만 무해한 표시값을 보내 판정하며(`webposture scan --active`), 그 밖의 항목은 담당자가 확인 기록지에 결과와 근거를 기록하여(`webposture assess init`) 리포트에 함께 싣습니다.

## 원칙

webposture는 다음 작업을 수행하지 않습니다.

- 인증하지 않은 도메인은 점검하지 않습니다. 인증을 건너뛰는 옵션은 제공하지 않습니다.
- 기본 점검은 공격성 점검을 수행하지 않습니다. SQL 인젝션이나 XSS 페이로드 전송, 로그인 시도, 경로 무작위 대입, 포트 스캔은 포함하지 않습니다. 첫 페이지 밖의 경로에 대한 요청은 노출 점검을 요청한 경우에만, 문서에 공개한 고정 경로 32개에 한하여 보냅니다. 같은 경우에 OPTIONS 요청 2개와 TRACE 요청 1개를 보내며, PUT이나 DELETE처럼 서버에 저장된 내용을 바꾸는 요청은 보내지 않습니다. 도메인의 네임서버에 대한 영역 전송 요청도 같은 경우에만, 네임서버마다 한 번 보냅니다. 능동 점검(`--active`)만이 예외입니다. 요청한 경우에만, 소유를 인증한 도메인에만 실행하며, 사이트가 드러내는 입력(홈 페이지와 거기서 링크된 같은 호스트 페이지 몇 개)에 그런 입력처럼 보이는 무해한 표시값(작은따옴표, 동작하지 않는 표시값, 상위 경로 표기, 무해한 수식)을 보내 응답의 신호를 봅니다. 그 경우에도 파괴적이거나 상태를 바꾸는 요청은 보내지 않고, 로그인하지 않으며, GET만 사용하고, 응답 본문을 저장하지 않습니다.
- 타인의 사이트를 대상으로 한 순위표를 만들지 않습니다.
- 인증 심사를 대체하지 않습니다. 리포트는 자가 점검 자료입니다.

## 설치

파이썬 3.11 이상이 필요합니다.

```bash
uvx webposture --help            # 설치 없이 실행
uv tool install webposture       # 명령으로 설치
pipx install webposture          # pipx 사용 시
```

저장소에서 직접 실행하려면 다음과 같이 합니다.

```bash
git clone https://github.com/kbj804/webposture.git
cd webposture
uv sync
uv run webposture --help
```

## 사용법

```bash
webposture verify start example.com    # 토큰 생성, 추가할 TXT 레코드 출력
webposture verify check example.com    # DNS 확인 후 인증 기록
webposture scan example.com            # 점검 후 report.md 생성
webposture scan example.com --format json -o -   # JSON을 표준 출력으로 내보냄
webposture scan example.com --format html        # 점검 결과보고서 형식의 report.html 생성
webposture scan example.com --format html --baseline before.json   # 이전 JSON 결과와 비교
webposture report result.json          # 저장해 둔 JSON 결과로 HTML 리포트를 다시 생성
webposture demo                        # 도메인 없이 전체 예시 리포트를 출력(모의 응답으로 만든 예시, 실제 점검 결과 아님)
webposture inspect                     # 이 서버의 Nginx, Apache, Tomcat, IIS 설정을 읽어 KISA 서버 설정 항목 판정
webposture audit                       # 이 호스트의 OS 설정을 읽어 KISA Unix 서버 장 전체(U-01~U-67) 판정(Linux)
webposture db-audit --product postgres --user <dba>   # DB에 읽기 전용으로 접속해 KISA DBMS 항목 판정(PostgreSQL·MySQL)
webposture windows-audit               # 이 호스트의 설정을 읽어 KISA Windows 서버 장 전체(W-01~W-64) 판정
webposture net-audit running-config.txt   # 저장한 Cisco IOS 설정으로 KISA 네트워크 장비 항목 판정(N-01~N-38)
webposture assess init                 # 담당자가 채울 확인 기록지(assessment.yaml) 생성
webposture report result.json --inspection inspection.json --assessment assessment.yaml   # 세 결과를 한 리포트로
webposture scan example.com --fail-under B       # 준비도가 B보다 낮으면 종료 코드 1 (CI용)
webposture scan example.com --exposure          # 노출 점검과 영역 전송 점검 포함 (추가 요청 전송)
webposture scan example.com --active            # 능동 점검 포함 (인증한 도메인에만, 무해한 표시값 전송)
webposture domains                     # 인증한 도메인 목록
webposture explain TLS-07              # 점검 항목 설명과 조치 방법
webposture scan example.com --lang en  # 출력 언어 지정 (ko 또는 en)
webposture mcp                         # MCP 서버 실행 (mcp 추가 의존성 필요)
```

### 점검 방식

`webposture scan example.com`은 소유 인증을 다시 확인한 뒤 아래 요청을 전송하고 `report.md`를 생성합니다. 연결 횟수는 모두 합해 30회 안팎입니다. `--exposure`를 지정하면 [노출 점검](#노출-점검)의 요청이 최대 51회, 네임서버에 보내는 영역 전송 요청이 최대 8회 추가됩니다.

1. `http://example.com/`에 한 번 요청하여 HTTPS로 리다이렉트하는지 확인합니다.
2. `https://example.com/`에 요청하여 첫 페이지의 응답 헤더와 쿠키 속성을 확인합니다. 같은 호스트 안의 리다이렉트만 3회까지 따라갑니다.
3. 같은 주소에 `Origin` 헤더를 추가해 한 번 더 요청하여 CORS 응답을 확인합니다.
4. 조건을 하나씩 바꾼 TLS ClientHello를 25회가량 전송하여 서버가 허용하는 TLS 버전, 약한 스위트, RSA 키 교환, 키 교환 그룹을 확인합니다. 서버의 첫 응답만 받고 연결을 종료합니다.
5. 일반적인 TLS 핸드셰이크를 한 번 수행하여 인증서의 유효성과 키 종류를 확인합니다.
6. 공개 DNS 리졸버 두 곳(Cloudflare, Google)에 DNS over HTTPS로 조회하여 CAA 레코드와 DNSSEC 적용 상태를 확인합니다. 서버에 보내는 요청이 아니므로 위의 연결 횟수에 포함되지 않습니다.

점검 과정에서 다음 사항을 지킵니다.

- 소유 인증 시 확인한 IP 주소로만 접속합니다. 다른 호스트로 향하는 리다이렉트는 따라가지 않고 리포트에 기록합니다.
- DNS 항목의 조회는 소유 인증에 사용하는 공개 리졸버 두 곳으로만 보냅니다. 기본 점검은 도메인의 네임서버에 직접 접속하지 않으며 영역 전송을 요청하지 않습니다. `--exposure`를 지정한 경우에만 인증한 도메인의 네임서버마다 영역 전송을 한 번 요청하고, 응답의 헤더만 읽은 뒤 연결을 종료합니다.
- 프록시를 거치지 않고 서버에 직접 접속합니다. 프록시를 거친 결과가 아니라 서버 자체의 설정을 확인하기 위해서입니다. 외부로 직접 연결할 수 없는 네트워크에서는 점검할 수 없습니다.
- 첫 페이지의 응답 본문은 읽지 않습니다. 쿠키는 이름과 속성만 확인하며 값은 저장하지 않습니다. 노출 점검은 응답 본문의 앞부분만 읽어 정해진 표식과 대조하며, 읽은 내용은 저장하지 않습니다.
- 점검 1회당 연결은 100회 이하, 초당 5회 이하로 제한합니다.
- HTTP 요청의 User-Agent는 `webposture/<버전> (+저장소 주소)`입니다. 전송한 요청과 TLS 연결은 리포트 부록에 모두 기록됩니다.
- 점검 일시와 대상 도메인을 사용자 컴퓨터의 `~/.webposture/audit.log`에 기록합니다.
- 판정 근거가 불확실하면 취약이 아니라 점검 불가로 판정합니다. 예를 들어 첫 페이지가 403 응답이면 헤더가 없더라도 취약으로 기록하지 않습니다.

### 노출 점검

`webposture scan example.com --exposure`는 위의 점검을 마친 뒤 외부에 보이면 안 되는 파일과 페이지가 열려 있는지, 에러 페이지에 서버 내부 정보가 표시되는지, WebDAV와 TRACE 메서드가 활성화되어 있는지 확인합니다. 사이트가 안내하지 않은 경로에 요청을 보내고 OPTIONS와 TRACE 메서드의 요청도 세 개 보내므로, 방화벽이나 보안 관제가 이를 취약점 탐색으로 기록할 수 있습니다. 따라서 기본 점검에는 포함하지 않으며, 지정하지 않은 점검의 리포트에는 여덟 항목과 아래의 영역 전송 점검이 미점검으로 기재됩니다.

| ID | 항목 | 확인하는 것 |
| --- | --- | --- |
| EXP-01 | 디렉터리 목록 노출 | 디렉터리 경로 6개에서 파일 목록 화면이 표시되는지 |
| EXP-02 | 저장소·환경 파일 노출 | `/.git/HEAD`, `/.svn/wc.db`, `/.env`, `/.DS_Store`를 외부에서 내려받을 수 있는지 |
| EXP-03 | 기본 설치 페이지 노출 | Apache 상태·정보 페이지와 매뉴얼, phpinfo, Tomcat 문서와 예제가 표시되는지, Vite 개발 서버가 응답하는지 |
| EXP-04 | 관리자 페이지 노출 | 유추하기 쉬운 관리자 경로 14개에서 로그인 화면이나 인증 요청이 응답하는지 |
| EXP-05 | 기본 에러 페이지 | 존재하지 않는 주소에 서버 소프트웨어의 기본 에러 페이지로 응답하는지 |
| EXP-06 | 에러 페이지의 정보 노출 | 그 에러 페이지에 서버 버전, 파일 경로, 스택 트레이스가 표시되는지 |
| EXP-07 | WebDAV 활성화 | OPTIONS 요청의 응답이 WebDAV를 알리는지 |
| EXP-08 | 불필요한 HTTP 메서드 | 서버가 TRACE 요청의 내용을 돌려주는지 |

GET 요청은 고정된 경로 32개와 존재할 수 없는 경로 1개에 한 번씩 보냅니다. 존재할 수 없는 경로의 응답은 대조에 사용하고 사이트의 에러 페이지로도 확인합니다. 이어서 OPTIONS 요청 2개와 TRACE 요청 1개를 보냅니다. 관리자 경로의 같은 호스트 리다이렉트를 한 번 따라가는 경우를 포함하여 요청은 51회를 넘지 않습니다. 단어 목록 대입, 파일 이름 추측, 링크 추적, 로그인 시도는 수행하지 않으며, PUT, DELETE 같은 쓰기 메서드는 보내지 않습니다. 서버가 429로 응답하거나 연속 3회 응답하지 않으면 중단하고, 확인하지 못한 항목은 점검 불가로 판정합니다. 양호는 해당 경로에서 발견되지 않았다는 뜻이며 다른 경로에 같은 문제가 없다는 뜻이 아닙니다. 요청하는 경로 전체와 판정 방법은 [점검 항목 해설: 노출](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.ko.md)에 정리했습니다.

같은 옵션으로 영역 전송 점검(DNS-04)도 실행합니다. 인증한 도메인의 네임서버(최대 8개)마다 TCP 53번 포트로 연결하여 그 도메인의 영역 전송(AXFR)을 한 번 요청하고, 거부되는지 확인합니다. 요청하는 영역은 소유를 인증한 도메인 하나이며, 공개 주소가 아닌 주소를 가리키는 네임서버에는 연결하지 않습니다. 응답은 DNS 메시지의 헤더(응답 코드와 레코드 수)만 읽으며, 전송이 허용되어 있더라도 영역의 레코드는 읽거나 저장하지 않습니다. 네임서버는 DNS 서비스 업체가 운영하는 경우가 많으므로 기본 점검에는 포함하지 않습니다. 요청 방식과 판정 방법은 [점검 항목 해설: DNS](https://github.com/kbj804/webposture/blob/main/docs/checks/dns.ko.md#dns-04-dns-영역-전송-제한)에 정리했습니다.

### 소유 인증 절차

1. `webposture verify start example.com`을 실행하면 추가할 TXT 레코드가 출력됩니다.

   ```text
   이름: _webposture.example.com
   값:   webposture-verify=<토큰의 SHA-256 값>
   ```

2. DNS 관리 화면에서 해당 레코드를 추가합니다.
3. `webposture verify check example.com`을 실행합니다. 공개 DNS 두 곳(Cloudflare, Google)에 DNS over HTTPS로 조회하며, 두 곳 모두에서 값이 일치해야 통과합니다.
4. `webposture scan`은 실행할 때마다 TXT 레코드를 다시 확인합니다. 레코드를 삭제하면 점검도 중단됩니다.

참고 사항은 다음과 같습니다.

- 인증 단위는 `example.com`, `example.co.kr` 같은 등록 도메인입니다. 인증한 도메인의 하위 도메인(`www`, `api`)은 별도로 인증하지 않아도 됩니다.
- 토큰은 사용자 컴퓨터(`~/.webposture/domains.json`)에만 저장하고, DNS에는 토큰의 SHA-256 값만 게시합니다. 공개된 TXT 레코드로는 토큰을 알 수 없습니다. webposture는 서버를 운영하지 않으며 어떤 정보도 외부로 전송하지 않습니다.
- DNS 리졸버는 옵션으로 변경할 수 없고, 조회 시 환경 변수의 프록시와 인증서 설정도 사용하지 않습니다. 위조한 DNS 응답으로 인증을 통과하는 경로를 차단하기 위해서입니다. 따라서 DNS over HTTPS가 차단된 네트워크에서는 인증과 점검을 수행할 수 없습니다.
- 공개 IP를 가리키는 호스트만 점검합니다. 사설, 루프백, 링크 로컬 주소는 거부합니다.
- 인증한 도메인의 DNS가 가리키는 서버로 접속합니다. 해당 서버에 대한 권한 확인은 DNS 관리자의 책임입니다. 타인의 서버를 가리키는 하위 도메인(외부 호스팅, CDN 등)은 해당 서비스의 약관이 점검을 허용하는지 먼저 확인하십시오.

### 조치 방법 안내

취약으로 판정한 항목마다 조치 내용과 nginx, Apache, Caddy 설정 예시를 리포트에 기록합니다. `webposture explain <항목 ID>`로도 확인할 수 있습니다.

```text
$ webposture explain TLS-07
[TLS-07] HSTS
  ...
  조치 방법: HTTPS 응답에 Strict-Transport-Security 헤더를 넣고 max-age를 6개월 이상으로 두십시오.
  nginx 예시:
    add_header Strict-Transport-Security "max-age=31536000" always;
  Apache 예시:
    Header always set Strict-Transport-Security "max-age=31536000"
  Caddy 예시:
    header Strict-Transport-Security "max-age=31536000"
```

쿠키 속성이나 CORS처럼 애플리케이션에서 조치해야 하는 항목에는 서버 설정 예시가 없습니다. 설정 예시는 각 서버의 공식 문서를 따랐습니다. `tests/lab/test_examples.py`는 예시를 nginx, Apache, Caddy에 적용한 뒤 다시 점검하여 판정이 양호로 바뀌는지 확인합니다(nginx 1.24, Apache 2.4.58, Caddy 2.6.2에서 확인). 하이브리드 키 교환 예시는 nginx 1.29(OpenSSL 3.5.5)에서 확인했으며(`tests/lab/test_lab.py`), Apache와 Caddy 예시는 실제 서버에서 확인하지 못했습니다.

### HTML 리포트

`webposture scan example.com --format html`은 `report.html`을 생성합니다. 스크립트와 외부 자원이 없는 파일 하나이며, 브라우저에서 읽거나 A4로 인쇄하거나 PDF로 저장할 수 있습니다. 결과를 KISA 가이드 항목별(가이드의 중요도, 판단 기준의 요지, 사람이 이어서 확인해야 할 범위 포함)과 ISMS-P 인증기준별로 정리하고, 판정의 근거가 된 관측 값을 제시하며, 칸을 채울 수 있는 조치 계획표로 끝납니다. `--baseline <이전 JSON 결과>`를 지정하면 같은 호스트의 이전 점검과 비교하여 항목별로 조치됨, 계속 취약, 새로 취약을 표기합니다. `webposture report <JSON 결과>`는 저장해 둔 결과로 점검 없이 리포트를 다시 생성합니다. 구성, 구성의 근거, 한계는 [docs/html-report.ko.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.ko.md)에 정리했습니다.

### KISA 가이드 항목 다루기

KISA 가이드의 웹 관련 항목은 47개입니다. 외부 점검(`scan --exposure`)이 13개를, 능동 점검(`scan --active`, 인증한 도메인에만)이 최대 5개를, 서버 설정 점검(`inspect`)이 19개를 판정하며, 나머지는 담당자가 확인 기록지(`assess init`)에 기록합니다. `webposture inspect`는 서버에서 실행하는 명령으로, 설정 파일과 파일 권한, 실행 계정을 읽기만 하며 네트워크 요청을 보내지 않습니다. 도메인을 점검하지 않으므로 소유 인증을 사용하지 않습니다. `webposture report --inspection --assessment`는 세 결과를 HTML 리포트의 KISA 항목별 결과에 함께 싣고 47개 항목의 판정 현황을 제시합니다. 항목별 판정 기준, 확인 기록지의 형식, 한계는 [docs/kisa-guide.ko.md](https://github.com/kbj804/webposture/blob/main/docs/kisa-guide.ko.md)에 정리했습니다.

### 출력 언어

리포트와 명령 출력은 한국어와 영어로 제공합니다. 언어는 `--lang ko` 또는 `--lang en` 옵션, `WEBPOSTURE_LANG` 환경 변수, 시스템 언어 순으로 정합니다. 시스템 언어가 한국어이면 한국어로, 그 밖의 경우에는 영어로 출력합니다.

JSON 출력의 코드 값은 언어와 관계없이 같습니다. `status`는 `pass`(양호), `fail`(취약), `unknown`(점검 불가), `not_applicable`(해당 없음) 가운데 하나이고, `severity`는 `high`(상), `medium`(중), `low`(하)입니다. `summary` 같은 문장은 선택한 언어로 작성되며, 그 언어는 `language`에 기록됩니다. 시각은 한국어 리포트에서 KST로, 영어 리포트에서 UTC로 표기합니다.

### 종료 코드

| 코드 | 의미 |
| --- | --- |
| 0 | 점검 완료, 기준 충족 |
| 1 | 점검 완료, `--fail-under` 기준 미달 |
| 2 | 인증하지 않은 도메인이므로 점검하지 않음 |
| 3 | 네트워크 오류 또는 예상하지 못한 오류로 점검 실패 |

## Claude 스킬

[`skills/webposture`](https://github.com/kbj804/webposture/blob/main/skills/webposture/SKILL.md)는 Claude Code 등의 에이전트가 webposture를 사용하는 절차를 기술한 스킬입니다. 스킬은 한국어로 작성되어 있으며 사용자의 언어로 답하도록 안내합니다. 스킬을 설치하면 "내 사이트 점검해줘"와 같은 요청에 대해 소유 인증 확인, 점검, 결과 요약, 서버별 조치 방법 안내를 차례로 수행합니다.

```bash
# webposture 명령 설치
uv tool install webposture

# 스킬을 Claude Code의 스킬 폴더에 복사
git clone https://github.com/kbj804/webposture.git
mkdir -p ~/.claude/skills
cp -r webposture/skills/webposture ~/.claude/skills/
```

스킬 역시 인증하지 않은 도메인은 점검하지 않습니다. 다른 도구로 우회하여 점검하지 않도록 하는 규칙이 스킬에 포함되어 있습니다.

## MCP 서버

`webposture mcp`는 [Model Context Protocol](https://modelcontextprotocol.io/) 서버를 실행합니다. Claude Code나 Claude Desktop 같은 MCP 클라이언트가 점검을 도구로 호출할 수 있습니다. 0.4.0부터 제공하며 `mcp` 추가 의존성이 필요합니다.

```bash
# Claude Code
claude mcp add webposture -- uvx --from "webposture[mcp]" webposture mcp
```

외부에서 호스트를 점검하는 도구는 `list_domains`, `start_verification`, `check_verification`, `scan`, `list_checks`, `explain_check`의 여섯 가지입니다. 이 도구들은 명령줄과 같은 소유 인증 관문, 요청 제한, 점검 기록을 거치며, 인증을 건너뛰는 도구나 인자는 없습니다. 노출 점검은 `scan` 도구의 `exposure` 인자를 지정한 경우에만 실행합니다.

로컬 점검을 제공하는 도구는 `inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit`, `assess_init`, `report`, `demo`의 여덟 가지이며 0.14.0부터 제공합니다. 이 도구들은 서버가 실행 중인 컴퓨터, 그 컴퓨터의 파일 또는 데이터베이스를 읽으며, 같은 이름의 명령과 동일한 결과를 동일한 비밀 값 가림 처리를 거쳐 반환합니다. 인자를 모델이 정하므로, 경로는 `WEBPOSTURE_MCP_PATHS` 환경 변수에 지정된 디렉터리 안에서만 받고 경로를 지정한 점검은 그 디렉터리 밖의 파일을 읽지 않으며, `db_audit`는 이 컴퓨터 또는 `WEBPOSTURE_MCP_DB_HOSTS`에 지정된 호스트에만 접속하며, 데이터베이스 비밀번호는 `WEBPOSTURE_DB_PASSWORD`에서 읽고 인자로 받지 않습니다.

서버는 표준 입출력으로만 통신하고 네트워크 포트를 열지 않습니다. 0.14.0부터 각 릴리스를 공식 [MCP Registry](https://registry.modelcontextprotocol.io/)에 `io.github.kbj804/webposture`라는 이름으로 등록합니다. Claude Desktop 설정, 도구별 인자, 보호 장치는 [docs/mcp.ko.md](https://github.com/kbj804/webposture/blob/main/docs/mcp.ko.md)에 정리했습니다.

서버는 [Glama MCP 서버 목록](https://glama.ai/mcp/servers/kbj804/webposture)에도 등록되어 있습니다. 해당 페이지에서 도구별 정의와 Glama가 서버에 부여한 품질 점수를 확인할 수 있습니다.

[![kbj804/webposture MCP server](https://glama.ai/mcp/servers/kbj804/webposture/badges/score.svg)](https://glama.ai/mcp/servers/kbj804/webposture)

## 점검 항목

기본 점검은 25개 항목입니다. 22개 항목은 TLS 핸드셰이크와 첫 페이지 요청만으로 판정하고, DNS 항목 3개는 공개 DNS 리졸버에 조회하여 판정합니다. 노출 점검 8개 항목과 영역 전송 점검 1개 항목은 요청한 경우에만(`--exposure`) 실행하며, 첫 페이지 밖의 정해진 경로와 도메인의 네임서버에 요청을 보내고 OPTIONS와 TRACE 메서드의 요청을 보냅니다. 능동 점검 5개 항목은 요청한 경우에만(`--active`), 소유를 인증한 도메인에 사이트가 드러내는 입력(홈 페이지와 거기서 링크된 같은 호스트 페이지 몇 개)으로 무해한 표시값을 보내 판정합니다. TLS-09와 EXP-05부터 EXP-08까지는 0.5.0부터 제공합니다. 전체 목록과 기준 대응은 [`checks.yaml`](https://github.com/kbj804/webposture/blob/main/src/webposture/standards/checks.yaml)에 있습니다. [점검 항목 해설](https://github.com/kbj804/webposture/blob/main/docs/checks/README.ko.md)은 각 항목을 보안 전문 지식이 없는 독자도 이해할 수 있도록 설명합니다. 해당 설정이 무엇인지, 왜 필요한지, 조치가 무엇에 영향을 줄 수 있는지와 보고서에 옮겨 쓸 수 있는 문장을 담았습니다.

| 분류 | 항목 |
| --- | --- |
| TLS (9) | HTTPS 강제, 프로토콜 버전, 약한 암호 스위트, 전방향 안전성, 인증서 유효성, 인증서 키, HSTS, 인증서 체인의 CA 키, TLS 활성화 |
| 헤더 (8) | CSP, MIME 스니핑 방지, 클릭재킹 방지, 리퍼러 정책, 서버 정보 노출, CORS, 브라우저 기능 권한 정책, 교차 출처 창 분리 |
| 쿠키 (3) | Secure, HttpOnly, SameSite |
| 양자내성 (2) | 하이브리드 ML-KEM 키 교환 지원, 하이브리드 우선 선택 |
| DNS (3) | CAA 레코드, DNSSEC 서명, DNSSEC 알고리즘 |
| DNS (1, 요청 시) | 영역 전송 제한 |
| 노출 (8, 요청 시) | 디렉터리 목록, 저장소·환경 파일, 기본 설치 페이지, 관리자 페이지, 기본 에러 페이지, 에러 페이지의 정보 노출, WebDAV 활성화, 불필요한 HTTP 메서드 |

KISA 항목 코드는 「2026 주요정보통신기반시설 기술적 취약점 분석·평가방법 상세가이드」 원문에서, ISMS-P 번호는 KISA 인증기준 안내서(2023.11)에서 확인했습니다. 코드는 가이드의 두 분야에서 가져옵니다. 웹 서비스 분야의 WEB-04(디렉터리 리스팅 방지), WEB-07(불필요한 파일 제거), WEB-13(설정 파일 노출 제한), WEB-16(헤더 정보 노출 제한), WEB-18(WebDAV 비활성화), WEB-20(SSL/TLS 활성화), WEB-21(HTTP 리디렉션), WEB-22(에러 페이지 관리)와 Web Application 분야의 DI(디렉터리 인덱싱), EP(에러 페이지 적용 미흡), IL(정보 누출), XS(크로스사이트 스크립트), CF(크로스사이트 요청 위조), SN(데이터 평문 전송), CC(쿠키 변조), AE(관리자 페이지 노출), WM(불필요한 Method 악용)입니다. 이 가운데 WEB-04, WEB-07, WEB-13, WEB-18, WEB-22, DI, EP, AE, WM은 노출 점검을 실행한 경우에만 다룹니다. 두 분야의 항목은 모두 47개입니다. 이 가운데 13개 항목은 각 점검이 밝힌 범위 안에서 외부 점검으로 판정합니다. 나머지 34개 항목은 서버 내부를 확인하거나(19개) 능동 시험을 수행해야(15개) 확인됩니다. 서버 설정 항목은 `inspect`가 판정하고, 능동 시험 항목 가운데 5개(SI, XS, FD, SF, CI)는 소유를 인증한 도메인에 `scan --active`가 그 점검의 한계 안에서 판정하며, 나머지 10개는 계정이 필요합니다. 이 도구가 자동으로 판정하지 않는 항목은 HTML 리포트가 가이드 판단 기준의 요지, 확인 방식, 확인 방법과 함께 나열합니다. DNS-01부터 DNS-03까지에 대응하는 항목은 가이드에 없으며, 이 항목은 인터넷 표준 문서(RFC 8659, RFC 9904, RFC 9905)를 근거로 판정합니다. 영역 전송 점검(DNS-04)은 웹 분야 밖의 항목인 U-50(Unix 서버)과 W-25(Windows 서버)의 DNS Zone Transfer 설정에 대응하며, 이 두 항목은 가이드 PDF의 공개 사본에서 확인했습니다. 점검 항목과 기준 항목의 대응은 webposture의 해석입니다. 기준 항목의 판단 기준을 직접 확인하는 점검에는 코드만 표기하고, 같은 위험을 줄이는 설정에는 "관련"을 별도로 표기합니다. 이 대응은 심사 판단을 대체하지 않습니다.

## 양자내성 준비도 점수

점수는 0~100점이며 키 교환에 60점을 배정합니다. 암호문을 수집해 두었다가 이후에 해독하는 공격은 키 교환을 대상으로 하기 때문입니다. 하이브리드 키 교환을 지원하지 않으면 최고 50점이므로 C 등급을 넘지 못합니다.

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

등급은 A(85점 이상), B(70점 이상), C(50점 이상), D(50점 미만)입니다. 확인하지 못한 항목이 있으면 추정값을 사용하지 않고 점수를 산정하지 않습니다.

하이브리드 그룹 지원 여부는 직접 구성한 TLS ClientHello로 확인합니다. `supported_groups`에 그룹 하나만 넣고 `key_share`를 비워 전송하면, 해당 그룹을 지원하는 TLS 1.3 서버는 HelloRetryRequest로 그 그룹을 선택합니다. 이 방식은 양자내성 연산을 구현할 필요가 없고 사용자 컴퓨터의 OpenSSL 버전에도 영향을 받지 않습니다. 확인하는 그룹은 [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024)가 정한 `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` 세 개입니다. PQC-01, PQC-02와 점수에는 이 세 그룹만 반영합니다.

같은 방식으로 [IANA 등록부](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)에 2026년 12월 기준으로 등록된 나머지 ML-KEM 및 Kyber 그룹도 확인합니다. 기존 방식과 결합하지 않은 ML-KEM 그룹(`MLKEM512`, `MLKEM768`, `MLKEM1024`), 개인 초안의 하이브리드 그룹(`SecP256r1MLKEM512`, `MLKEM512X25519`, `curveSM2MLKEM768`, `MLKEM1024X448`), 등록부가 폐기로 표시한 Kyber 초안 그룹 두 개(`X25519Kyber768Draft00`, `SecP256r1Kyber768Draft00`)가 대상입니다. 리포트는 이 그룹을 코드포인트와 함께 모두 표로 제시합니다. 이 그룹은 참고용이며 판정과 점수를 바꾸지 않습니다. 서버가 폐기된 초안 그룹을 아직 허용하면 리포트의 안내에 그 사실을 기재합니다.

이 방식은 OpenSSL 3.5 서버를 여러 설정으로 구동한 뒤 결과가 설정과 일치하는지 테스트로 검증합니다(`tests/unit/test_tls_probes_local.py`). 실제 nginx 1.29 서버 5개에서도 같은 결과를 얻었고, OpenSSL 3.5.5 클라이언트의 결과와도 일치했습니다([tests/lab](https://github.com/kbj804/webposture/blob/main/tests/lab/README.ko.md)).

## 범위

webposture는 KISA 가이드의 다음 장을 다룹니다. 웹 점검은 운영 중인 사이트를 대상으로 하고, 서버·데이터베이스·장비 점검은 기기에 있는 설정을 읽어 그 자리에서 판정합니다.

| 영역 | 항목 | 명령 | 확인한 환경 |
| --- | --- | --- | --- |
| 웹 서비스·애플리케이션 | KISA 웹 항목 47개 | `scan`, `scan --active`, `inspect`, `assess` | 일부 항목은 nginx 1.24·Apache 2.4.58, Tomcat·IIS는 테스트 설정 |
| Unix 서버 | U-01~U-67 (Linux, Solaris, AIX, HP-UX) | `audit` | 테스트용 파일 트리, 운영 서버 아님 |
| Windows 서버 | W-01~W-64 | `windows-audit` | Windows CI 러너, 운영 서버 아님 |
| DBMS | D-01~D-26 (PostgreSQL, MySQL) | `db-audit` | PostgreSQL 16·MySQL 8 |
| 네트워크 장비 | N-01~N-38 (Cisco IOS) | `net-audit` | 테스트용 설정, 운영 장비 아님 |
| 보안 장비 | S-01~S-23 | 확인 기록지 | 담당자가 기록, 가이드에 장비 설정 형식 없음 |

## 알려진 한계

v0.16.0 기준으로 확인하지 못했거나 지원하지 않는 사항입니다.

- 실제 서비스 점검 사례가 적습니다. 판정은 OpenSSL 3.5 서버와 nginx, Apache, Caddy를 여러 설정으로 구동하여 확인했습니다. 실제 도메인은 CDN 뒤에 있는 한 곳에서 소유 인증부터 리포트 생성까지 수행했습니다. 방화벽이나 CDN 뒤에 있는 서버에서는 "점검 불가" 판정이 늘어날 수 있습니다.
- 하이브리드 키 교환 설정 예시는 nginx 1.29(OpenSSL 3.5.5)에서만 확인했습니다. Apache와 Caddy 예시는 OpenSSL 3.5 이상, Caddy 2.10 이상이 필요하여 실제 서버에서 확인하지 못했습니다.
- ML-KEM 단독 그룹의 프로브는 OpenSSL 3.5 서버로 확인했습니다. 폐기된 Kyber 초안 그룹과 개인 초안의 하이브리드 그룹은 OpenSSL이 제공하지 않아, 규격대로 응답하는 테스트 서버로만 프로브를 확인했습니다. 이 그룹을 제공하는 실제 서버를 점검한 사례는 없습니다.
- testssl.sh와의 비교는 수행하지 못했습니다. 프로브 결과는 OpenSSL 3.5.5의 `openssl s_client`와 대조했습니다([tests/lab](https://github.com/kbj804/webposture/blob/main/tests/lab/README.ko.md)).
- 헤더와 쿠키 항목은 첫 페이지만 점검합니다. 로그인 이후에 설정되는 쿠키나 다른 경로의 헤더는 확인하지 못합니다.
- 노출 점검은 고정된 경로 32개만 확인합니다. 사이트가 실제로 사용하는 다른 디렉터리, 다른 이름의 백업 파일, 다른 주소와 포트의 관리자 페이지는 확인하지 못합니다. EXP-04는 접근 제한이나 2차 인증의 적용 여부를 확인할 수 없습니다.
- EXP-05와 EXP-06은 존재하지 않는 주소 하나의 페이지만 확인합니다. 다른 에러 코드의 페이지와 잘못된 입력으로 서버 오류가 발생했을 때의 화면은 확인하지 못합니다. EXP-07은 nginx의 `dav_methods`처럼 OPTIONS 응답에 드러나지 않는 WebDAV 설정을 확인할 수 없고, EXP-08은 PUT과 DELETE를 보내지 않으므로 그 메서드가 동작하는지 확인하지 않습니다.
- 에러 페이지와 OPTIONS, TRACE 요청의 응답은 로컬 장비의 nginx 1.24, Apache 2.4.58, Caddy 2.6.2, Python 3.13 내장 서버에서 확인했습니다. Tomcat과 IIS 에러 페이지의 표식은 실행 중인 서버에서 확인하지 못했습니다.
- 노출 점검의 판정 표식은 nginx 1.24, Apache 2.4.58, Caddy 2.6.2, PHP 8.3, Tomcat 10.1의 실제 출력과 배포 파일로 확인했고, 로컬 장비에서 실행한 nginx, Apache, Caddy 서버를 대상으로 점검을 실행했습니다(`tests/lab`). IIS와 lighttpd, Caddy 이후 버전의 목록 화면은 실제 서버에서 확인하지 못했고, 운영 중인 서비스를 대상으로 노출 점검을 실행한 사례는 아직 없습니다.
- DNS 항목은 공개 리졸버 두 곳(Cloudflare, Google)의 응답으로 판정합니다. CAA 레코드에 지정된 인증기관과 서버가 사용 중인 인증서의 발급 인증기관은 대조하지 않습니다. 메일 관련 레코드(SPF, DMARC 등)는 점검하지 않습니다.
- 영역 전송 점검(DNS-04)은 점검을 실행한 주소에서 본 결과입니다. 전송이 허용된 대상의 목록과 네임서버 목록에 등록되지 않은 서버는 확인하지 못하며, 외부의 TCP 53번 포트로 나가는 연결이 차단된 네트워크에서는 점검 불가로 판정됩니다. 모의 네임서버와 로컬 TCP 서버로 테스트했으며, 실제 네임서버를 대상으로 실행한 사례는 아직 없습니다.
- DNS 항목은 모의 리졸버와 DNS over HTTPS 형식의 모의 응답으로 테스트했습니다. 실제 공개 리졸버의 응답으로 실행한 사례는 아직 없습니다.
- 인증서 체인의 CA 키 점검(TLS-08)은 로컬에서 생성한 인증기관의 인증서로 구동한 TLS 서버로 테스트했습니다. 공인 인증서를 사용하는 운영 중인 사이트를 대상으로 실행한 사례는 아직 없습니다.
- 대상이 CDN 뒤에 있으면 원본 서버가 아니라 CDN의 TLS 설정이 측정됩니다. CDN 경유를 식별한 경우 리포트에 표기합니다.
- HTML 리포트는 구조와 이스케이프를 테스트로 확인하고 PDF 쪽으로 변환하여 확인했습니다. 브라우저별 화면은 직접 확인하지 못했습니다.
- 서버 설정 점검(`inspect`)의 판정은 Nginx와 Apache 각각 13개 가운데 8개를 Nginx 1.24와 Apache 2.4.58의 실행 중인 서버에서 대조했고, 나머지 판정과 Tomcat·IIS의 판정은 테스트용 설정을 사용한 테스트로 확인했습니다. 실행 중인 Tomcat, 실행 중인 IIS, 운영 중인 서비스의 서버에서는 확인하지 못했습니다. JEUS와 WebtoB는 아직 점검하지 않습니다. 설정 형식은 알려져 있으나 판정을 대조할 실제 샘플(실제 `http.m`과 `domain.xml`)이 있어야 검증 가능한 점검을 만들 수 있어, 지금은 확인 기록지로 기록합니다. 설정의 일부를 읽지 못한 경우 그 부분이 바꿀 수 있는 양호 판정은 "점검 불가"로 표시하며, IIS에서는 사이트의 읽지 못한 `web.config`가 재정의할 수 있는 서버 전체 양호 판정도 같게 다룹니다. WEB-24, WEB-25처럼 설정 파일만으로 판정할 수 없는 항목은 "확인 필요"로 남습니다.
- Unix 서버 점검(`webposture audit`)은 KISA Unix 장(U-01~U-67)을 판정합니다. Linux에서는 다섯 분야 전체를, Solaris·AIX·HP-UX에서는 Unix 장 전체(U-01–U-67)를 각 OS의 파일에서 읽어 판정하며, 파일로 볼 수 없는 서비스 관리자(SMF·lssrc·rc.config.d)로 서비스가 켜져 있을 수 있는 항목은 "확인 필요"로 둡니다. 그 밖의 OS에서는 모든 항목이 "점검 불가"입니다. `--root`로 지정한 설정 사본은 그 안의 `/etc/os-release`가 나타내는 운영체제(Linux 또는 Solaris)를 기준으로 판정하며, 다른 운영체제를 실행하는 컴퓨터에서도 그 컴퓨터가 POSIX 시스템이면 같습니다. 호스트에 항상 있는 파일이 사본에 없으면 그 파일에 근거한 양호는 "점검 불가"로 보류합니다. 읽기만 하고 아무것도 바꾸지 않으며, 섀도 파일 내용이나 다른 비밀 값은 읽지 않습니다(SNMP 커뮤니티 문자열은 값을 남기지 않고 복잡도만 판정). 서비스 구동 여부는 실행 중인 프로세스가 아니라 설정(inetd·xinetd·systemd `.wants`)에서 읽으므로, 필요하면 서비스 관리자로 운영자가 확인합니다. 운영 정책이나 최신 버전 정보가 있어야 결론이 나는 항목(U-07·08·09, U-23, U-25, U-28, U-33, U-45, U-49, U-64, U-66)은 "확인 필요"로 두고, 있으나 읽지 못한 설정 파일은 양호 판정을 "점검 불가"로 보류합니다. 파일 시스템 전수 스캔(소유자 없는 파일, 누구나 쓸 수 있는 파일)은 상한이 있어 일부만 봤을 때 알립니다. 판정은 테스트용 `/etc`·홈 트리로 확인했고, 운영 중인 서버에서는 점검하지 않았습니다.
- DBMS 점검(`webposture db-audit`)은 KISA DBMS 장(D-01~D-26)을 PostgreSQL과 MySQL만 판정합니다. 가이드가 다루는 다른 제품(Oracle·MS-SQL·Altibase·Tibero·Cubrid)은 실제 서버나 샘플이 있어야 검증할 수 있어 지금은 "해당 없음"으로 둡니다. 읽기 전용으로 접속해 아무것도 바꾸지 않으며, 비밀번호 해시·접속 문자열 등 비밀 값은 결과에 남기지 않습니다(D-08은 저장된 해시가 강한 알고리즘인지 여부만 읽고, 해시 자체는 읽지 않습니다). 연결로 점검하므로 파일 권한(D-14), DBMS를 실행하는 OS 계정(D-07), 운영·버전 정책에 달린 항목(D-02·D-04·D-06·D-11·D-20·D-21·D-25·D-26)은 읽은 내용을 근거로 "확인 필요"로 두고, D-01·D-03(MySQL)·D-08·D-10은 양호·취약으로 판정합니다. 대부분 항목은 서버 카탈로그를 읽기 위해 DBA 권한 계정이 필요합니다. 판정은 실제 PostgreSQL 16과 MySQL 8, 그리고 가짜 읽기 전용 클라이언트를 쓴 단위 테스트로 확인했습니다.
- Windows 점검(`webposture windows-audit`)은 Windows에서만 실행하며 KISA Windows 서버 장 전체(W-01~W-64)를 판정합니다. 계정·서비스·패치·로그·보안 관리를 다룹니다. 읽기만 합니다. 보안 정책은 `secedit` 내보내기로, 레지스트리·서비스·공유·로컬 계정·그룹 구성원은 직접 또는 PowerShell로 읽고 아무것도 바꾸지 않습니다. 비밀번호 해시·SNMP 커뮤니티 문자열 등 비밀 값은 결과에 남기지 않습니다(SNMP 항목은 기본 커뮤니티 문자열인지 여부만 기록). 구체적인 레지스트리·서비스·정책 설정은 양호·취약으로 판정하고, 업무 판단·파일 권한·사용자별 설정·도메인 구성에 달린 항목은 "확인 필요"로 둡니다. 설치되지 않은 네트워크 서비스(IIS·FTP·DNS·SNMP·Telnet)의 항목은 양호로 봅니다. 판정 로직은 가짜 collector로 단위 테스트했고, CI에서 실제 Windows 러너로 점검을 한 번 돌려 확인하며, 운영 서버에서는 점검하지 않았습니다.
- 네트워크 장비 점검(`webposture net-audit`)은 저장한 `show running-config`를 읽어 KISA 네트워크 장비 장(N-01~N-38)을 Cisco IOS에 대해 판정합니다. 가이드가 다루는 다른 장비(Alteon·Passport·Juniper·PIOLINK)는 설정 키가 가이드에 없어 별도 파서가 필요하고 아직 판정하지 않습니다. 파일만 읽고 장비에 접속하지 않으며, 비밀번호와 SNMP community 문자열은 결과에 남기지 않습니다(SNMP community 항목은 값을 저장하지 않고 길이와 문자 종류만 판정). running-config는 기본값 줄을 대부분 생략하므로, 기본이 켜진 기능은 끄는 줄이 없으면 취약으로 봅니다. 기관 정책·망 구성·사용 여부·최신 버전에 달린 항목(N-01·N-02·N-05·N-09·N-12·N-13·N-14·N-17·N-22·N-23·N-24)은 "확인 필요"로 둡니다. 판정은 테스트용 Cisco 설정으로 단위 테스트했고, 운영 중인 장비에서는 점검하지 않았습니다. 가이드의 보안 장비 장(S-01–S-23)은 자동 점검하지 않습니다. 가이드가 장비 설정을 적지 않고 제품 관리 화면에서 확인하도록 해, 이 항목들은 확인 기록지로 다룹니다.
- 능동 점검(`--active`)은 사이트가 드러내는 매개변수(홈 페이지와 거기서 링크된 같은 호스트 페이지 몇 개, 최대 4개 페이지·입력 12개)를 시험하므로, 로그인 이후나 더 깊은 곳에서만 닿는 입력은 시험하지 않으며, 양호는 시험한 범위에서 신호가 나타나지 않았다는 뜻입니다. 요청은 모두 GET이므로 `method="post"` 폼이나 Livewire 컴포넌트의 갱신 요청처럼 페이지가 POST로 보내는 입력은 시험하지 않습니다. 읽은 페이지에 이러한 폼이나 컴포넌트가 있으면 요약에 "확인했으나 시험하지 않았다"는 내용을 기재합니다. SF(서버사이드 요청 위조)는 서버가 다른 주소에 닿게 하지 않으므로 자동으로 판정하지 않고 "점검 불가"로 둡니다. 판정 신호는 메모리 내 전송으로 단위 테스트에서 확인했으며, 운영 중인 서비스를 대상으로 능동 점검을 실행한 사례는 아직 없습니다. 반사된 비밀 값은 저장하지 않고 어떤 신호가 맞았는지만 기록합니다.
- 확인 기록지에 담당자가 기록한 판정과 근거는 그대로 리포트에 실리며, webposture는 그 내용을 검증하지 않습니다. 조작한 입력을 보내는 능동 시험은 수행하지 않습니다.
- HTML 리포트에 표기하는 KISA 가이드 항목의 판단 기준은 webposture가 옮겨 적은 요지이며 가이드의 문장 그대로가 아닙니다.
- 영어 리포트에 표기하는 KISA·ISMS-P 항목과 전환 일정의 국내 문서 이름은 공식 번역이 아니라 webposture가 옮긴 것입니다.
- ISMS-P 고시 원문(국가법령정보센터)과는 직접 대조하지 못했습니다. 번호와 명칭은 KISA 안내서로 확인했습니다.

## 로드맵

| 버전 | 내용 | 상태 |
| --- | --- | --- |
| v0.1 | 소유 인증, 18개 점검, 양자내성 준비도 점수, 한국어 리포트, 서버별 조치 방법, Claude 스킬 | 공개 |
| v0.2 | 영어 리포트와 명령 출력(`--lang`), JSON의 언어 중립 코드 | 공개 |
| v0.3 | 키 교환 그룹 목록 확대(ML-KEM 단독, 초안 및 폐기 그룹), Permissions-Policy와 Cross-Origin-Opener-Policy 점검, HSTS preload 조건 안내, 제품 정보 헤더 확대 | 공개 |
| v0.4 | 여섯 가지 도구를 제공하는 MCP 서버(`webposture mcp`), HTML 리포트, 노출 점검(`--exposure`), DNS 점검(CAA, DNSSEC, 영역 전송), 인증서 체인의 CA 키 점검 | 공개 |
| v0.5 | KISA 가이드 항목 가운데 외부에서 판정하는 점검 5개 추가(TLS 활성화, 에러 페이지, WebDAV, HTTP 메서드), 도구가 판정하지 않는 가이드 항목의 확인 방법을 HTML 리포트에 수록 | 공개 |
| v0.6 | KISA 가이드의 서버 설정 항목 19개를 서버에서 판정하는 점검(`webposture inspect`), 입력 처리 결함 5개를 인증한 도메인에 판정하는 능동 점검(`webposture scan --active`), 담당자 확인 기록지(`webposture assess init`), 결과를 함께 싣는 HTML 리포트 | 공개 |
| v0.7 | 서버 설정 점검에 IIS 추가, 능동 점검이 같은 호스트의 링크된 페이지 몇 개까지 확인, KISA Unix 서버 장 전체(U-01~U-67)를 Linux에서 판정하는 새 로컬 점검(`webposture audit`) | 공개 |
| v0.8 | DB에 읽기 전용으로 접속해 KISA DBMS 장(D-01~D-26)을 판정하는 새 점검(`webposture db-audit`), PostgreSQL·MySQL 대상 | 공개 |
| v0.9 | 이 호스트의 설정을 읽어 KISA Windows 서버 장(W-01~W-64)을 판정하는 새 로컬 점검(`webposture windows-audit`), 장 전체 | 공개 |
| v0.10 | 로컬 Unix 점검(`webposture audit`)을 Solaris·AIX·HP-UX로 확장해, KISA Unix 장 전체(U-01~U-67)를 네 Unix 계열에서 판정 | 공개 |
| v0.11 | 저장한 Cisco IOS 설정에서 KISA 네트워크 장비 장(N-01~N-38)을 판정하는 새 로컬 점검(`webposture net-audit`) | 공개 |
| v0.12 | 매일의 보안 리서치를 점검에 반영: 노출 점검(EXP-04)에 Movable Type 관리자·설치 마법사 경로를 더하고, 확인 기록지에 첨부 단위 권한 검증 질문을 추가 | 공개 |
| v0.13 | 도메인도 설정도 없이 전체 예시 리포트를 출력하는 `webposture demo` 명령. 사이트를 인증하기 전에 도구를 체험 | 공개 |
| v0.14 | MCP 서버에서 로컬 점검 제공(도구 8개 추가, 모두 14개. 접근 범위는 서버 설정으로 제한), 공식 MCP Registry 등록 항목, EXP-03의 Vite 개발 서버 확인, 확인 기록지의 로그인 없는 조회 기능 질문 | 공개 |
| v0.15 | 능동 점검이 확인했으나 시험하지 않은 입력(POST 제출 폼, Livewire 컴포넌트)의 요약 기재, 확인 기록지의 파일 업로드 질문 보강, MCP 서버의 컨테이너 이미지 정의, 2026년 12월의 변경을 반영한 조치 방법 문구와 점검 해설(인증서 키, Android의 하이브리드 키 교환과 P-256 계획, IIS의 .NET Framework 업데이트, 시연 서버와 그룹웨어) | 공개 |
| v0.16 | Unix 서버 점검에서 설정 사본을 사본의 운영체제 기준으로 판정(macOS에서도 판정)하고, 호스트에 항상 있는 파일이 없는 사본의 양호를 보류. MCP 문서에 Claude Code에서 실행한 결과 두 건 기재, 버전 표기를 검사하고 올리는 명령, 2027년 1월의 안내를 점검 해설에 반영(PQC-01의 LiteSpeed, EXP-02의 노출된 키 사후 확인) | 공개 |

변경 내역은 [CHANGELOG.md](https://github.com/kbj804/webposture/blob/main/CHANGELOG.md)에 기록합니다.

## 관련 도구

webposture는 의도적으로 좁은 범위를 다룹니다. 아래 오픈소스 도구는 각자의 영역에서 더 넓은 범위를 다루며, v0.3은 이 도구들과 webposture를 비교한 결과를 바탕으로 계획했습니다. 설명은 2026년 12월 기준입니다.

| 도구 | 더 넓게 다루는 범위 | webposture가 더하는 것 |
| --- | --- | --- |
| [testssl.sh](https://github.com/testssl/testssl.sh) | TLS 전체 점검: 모든 암호 스위트, 알려진 TLS 취약점, STARTTLS 서비스, 클라이언트 핸드셰이크 모의 | 점검 전 소유 인증, 헤더와 쿠키 항목의 조치 예시, KISA·ISMS-P 대응 |
| [Internet.nl](https://github.com/internetstandards/Internet.nl) | IPv6, DNSSEC, RPKI, security.txt, 메일 테스트. 네덜란드 인터넷 표준 플랫폼이 공개 서비스로 운영합니다. 1.12부터 하이브리드 ML-KEM 키 교환도 테스트합니다 | 사용자 컴퓨터나 CI에서 실행하는 명령, 준비도 점수, 웹 서버 세 종의 조치 예시 |
| [MDN HTTP Observatory](https://github.com/mdn/mdn-http-observatory) | HTTP 헤더의 등급 평가. 하위 리소스 무결성(SRI)을 포함합니다 | TLS와 양자내성 점검, 한국어 리포트 |

세 도구 모두 점검 전에 도메인 소유를 인증하지 않습니다. 이 도구들이 다루는 범위가 필요하면 점검 권한이 있는 사이트에 한하여 webposture와 함께 사용하십시오.

## 기여

버그 신고, 조치 방법 문구와 설정 예시 추가, 실제 서버에서 점검한 결과 공유를 환영합니다. 참여 방법은 [CONTRIBUTING.ko.md](https://github.com/kbj804/webposture/blob/main/CONTRIBUTING.ko.md)에 있습니다.

## 개발

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

구조와 설계 원칙은 [docs/architecture.ko.md](https://github.com/kbj804/webposture/blob/main/docs/architecture.ko.md)에 있습니다.

## 유의 사항

- webposture는 본인이 소유하거나 점검 권한이 있는 도메인에만 사용하십시오.
- DNS를 수정할 권한과 점검 권한은 별개입니다. 회사 도메인은 DNS를 수정할 수 있더라도 사내 보안 승인이 별도로 필요할 수 있습니다.
- 리포트는 자동 점검 결과이며, 자동 점검으로 확인할 수 없는 문제가 있을 수 있습니다.
- 이 문서는 법률 자문이 아닙니다. 허가받지 않은 시스템을 점검하면 정보통신망법 등에 따라 책임을 질 수 있습니다.

보안 취약점과 악용 사례 신고는 [SECURITY.ko.md](https://github.com/kbj804/webposture/blob/main/SECURITY.ko.md)를 참고하십시오.

## 라이선스

[Apache-2.0](https://github.com/kbj804/webposture/blob/main/LICENSE)
