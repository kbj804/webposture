# 구조

[English](architecture.md) | 한국어

모든 진입점(CLI, Claude 스킬, MCP 서버)은 하나의 코어를 사용하며, 코어는 소유 인증 관문을 통과한 대상에 대해서만 프로브를 실행합니다.

```text
CLI / 스킬 / MCP
      │
      ▼
ownership.guard.require_verified()   ← 관문은 여기 한 곳
      │  VerifiedTarget
      ▼
probes  (관측: TLS 핸드셰이크, GET, 공개 DNS 조회. 요청 시 OPTIONS/TRACE와 영역 전송 요청)
      │  Observation
      ▼
checks  (판정: 양호 / 취약 / 해당 없음 / 점검 불가)
      │  Finding
      ▼
scoring, report  (양자내성 준비도 점수, 한국어 또는 영어 리포트, JSON)
```

## 설계 원칙

- 관문은 한 곳에 둡니다. 프로브는 `VerifiedTarget`만 받으며, `VerifiedTarget`은 `ownership.guard.require_verified()`만 생성할 수 있습니다. 이 함수는 호출될 때마다 TXT 레코드를 다시 확인하고, 호스트가 공개 IP를 가리키는지도 확인합니다. 프로브는 `probes.run_probe()`로만 실행합니다.
- 서버 설정 점검(`serverside/`)은 이 관문 밖에 있습니다. 실행한 장비의 설정 파일, 파일 권한, 프로세스 계정, systemd 유닛 파일, Tomcat의 `lib/catalina.jar`만 읽고, 버전을 확인하기 위하여 `nginx -v`와 `apache2 -v`(또는 `httpd -v`)를 실행합니다. 네트워크 연결을 열지 않고 프로브를 사용하지 않으므로, 점검 대상 도메인이 없습니다. 이 패키지에는 네트워크 클라이언트를 두지 않으며 테스트가 이를 확인합니다.
- 관측과 판정을 분리합니다. 프로브는 값을 수집하고, 체크가 양호와 취약을 판정합니다. 판정 로직은 네트워크 없이 테스트할 수 있습니다.
- 모든 문장은 한국어와 영어로 함께 둡니다. 코드의 문장은 `tr("한국어", "English")`로 작성하고, 데이터 파일은 `_en`으로 끝나는 키에 영어 문장을 둡니다. [언어](#언어)를 참고하십시오.
- 기준은 데이터로 관리합니다. KISA, ISMS-P 대응과 전환 일정은 `standards/`의 YAML 파일에 있습니다. 기준이 개정되면 데이터만 수정합니다.

## 디렉터리

| 경로 | 역할 |
| --- | --- |
| `src/webposture/cli.py` | Typer 명령 |
| `src/webposture/mcp_server.py` | MCP 서버: `webposture mcp`의 도구 |
| `src/webposture/mcp_local.py` | MCP 서버의 로컬 도구가 수행하는 작업과, 호출이 지정할 수 있는 경로·데이터베이스 호스트의 제한 |
| `src/webposture/confine.py` | MCP 서버를 통해 시작한 로컬 점검이 읽는 파일을 지정된 디렉터리 안으로 제한 |
| `src/webposture/scan.py` | 프로브 실행, 판정, 리포트 조립 (`run_scan`) |
| `src/webposture/audit.py` | 점검 기록 (`~/.webposture/audit.log`) |
| `src/webposture/models.py` | Target, Observation, Finding, Report |
| `src/webposture/i18n.py` | 출력 언어: 감지, `tr()`, `localize()` |
| `src/webposture/ownership/` | 토큰, DNS 확인, 저장소, 관문 |
| `src/webposture/probes/` | TLS ClientHello, 인증서, HTTP 프로브, DNS 프로브, 영역 전송 프로브, 노출 프로브, 요청 상한 |
| `src/webposture/checks/` | 항목별 판정 |
| `src/webposture/scoring/` | 양자내성 준비도 점수 |
| `src/webposture/serverside/` | 서버 설정 점검(`webposture inspect`): Nginx, Apache, Tomcat, IIS 설정 읽기와 KISA 서버 설정 항목의 판정 |
| `src/webposture/assessment.py` | 확인 기록지(`webposture assess init`): 생성과 읽기 |
| `src/webposture/standards/` | 점검 항목과 기준 대응 데이터 |
| `src/webposture/report/` | 리포트 템플릿과 렌더링: Markdown(`templates/ko`, `templates/en`), HTML(`templates/report.html.j2`, `html.py`), 저장한 결과 읽기(`load.py`) |
| `skills/webposture/` | Claude 스킬 |
| `tests/unit/` | 네트워크 없이 실행하는 단위 테스트 |
| `tests/lab/` | 실제 nginx, Apache, Caddy를 사용하는 검증 (수동 실행, CI에서는 실행하지 않음) |

## HTTP 프로브의 제약

- `target.addresses`로만 접속합니다. URL에는 IP 주소를 사용하고, 호스트 이름은 `Host` 헤더와 TLS SNI로 전달합니다. 인증서는 호스트 이름으로 검증합니다.
- 같은 호스트의 HTTPS 리다이렉트만 3회까지 따라갑니다. 다른 호스트, 다른 포트, HTTP로 향하는 리다이렉트는 따라가지 않고 `external_redirect`에 기록합니다.
- 응답 본문을 읽지 않습니다. 쿠키 값은 관측 단계에서 제거하고, 헤더는 판정에 사용하는 것만 보관합니다. 본문의 앞부분을 읽는 것은 노출 프로브뿐입니다.
- 모든 연결은 `probes.limits.RequestBudget`을 거칩니다. 상한은 점검 1회당 100회, 초당 5회입니다.

## 노출 프로브의 제약

- `exposure` 프로브는 `run_scan(exposure_checks=True)`일 때만 실행합니다(명령줄 `--exposure`, MCP `scan`의 `exposure` 인자). 실행하지 않은 점검의 리포트에는 EXP-01부터 EXP-08까지가 `skipped`에 사유와 함께 기재됩니다.
- 요청하는 경로는 `probes/exposure.py`의 `PATHS`에 고정되어 있습니다(32개). 목록을 바꾸면 점검이 전송하는 요청이 바뀌므로, `docs/checks/exposure.md`의 표와 일치하는지 테스트가 확인합니다.
- 존재할 수 없는 경로 하나에 먼저 요청하여 사이트가 없는 페이지에 보내는 응답을 확인하고, 관리자 경로의 응답이 그와 같으면 관리자 페이지로 보지 않습니다. 이 응답이 에러 응답이면 본문을 `ERROR_PAGE_MARKS`, `ERROR_LEAK_MARKS`와 대조하여 EXP-05와 EXP-06을 판정합니다.
- 경로 요청을 마친 뒤 EXP-07과 EXP-08을 위해 `OPTIONS` 요청 두 개(첫 페이지와 존재할 수 없는 경로)와 `TRACE` 요청 하나(첫 페이지)를 보냅니다. 점검 전체에서 `GET`이 아닌 요청은 이 세 개뿐입니다. `PUT`, `DELETE`, WebDAV 메서드처럼 쓰기를 수행하는 메서드는 보내지 않으며, 프로브가 사용하는 메서드를 단위 테스트가 확인합니다.
- 프로브의 요청에는 쿠키를 넣지 않습니다. 응답을 받을 때마다 클라이언트의 쿠키 저장소를 비우므로, 사이트가 설정한 쿠키가 이후 요청이나 `TRACE`의 응답에 실려 돌아오지 않습니다. `Allow` 헤더에서는 `KNOWN_METHODS`에 있는 메서드 이름만 남깁니다.
- 요청은 `MAX_REQUESTS`(52회)를 넘지 않으며 다른 프로브와 같은 `RequestBudget`을 사용합니다. 429 응답을 받거나 연속 3회 응답이 없으면 중단하고, 전송하지 못한 경로는 판정에서 점검 불가가 됩니다.
- 본문은 앞부분만 읽습니다. 정해진 경로는 2xx 응답의 본문(파일 512바이트, 페이지 64KB), 존재할 수 없는 경로와 개발 서버 경로는 에러 응답의 본문(64KB), `TRACE`는 응답의 본문(2KB)입니다. 읽은 바이트는 `MARKS`의 표식과 메모리에서 대조한 뒤 버리며, 관측 결과에는 일치한 표식의 이름만 남습니다. gzip 본문은 상한을 두고 풀고, 그 밖의 부호화는 읽지 않습니다.
- 다른 프로브가 끝난 뒤 마지막에 실행합니다. 서버가 이 프로브의 요청을 차단하더라도 앞선 판정에 영향을 주지 않습니다.

## DNS 프로브의 제약

- `dns` 프로브는 점검 대상 서버에 연결하지 않습니다. 모든 질문은 공개 리졸버 두 곳(Cloudflare, Google)에 DNS over HTTPS로 보냅니다. 소유 인증이 사용하는 리졸버 목록(`ownership.dns_verify.DOH_RESOLVERS`)을 그대로 사용하며, 리졸버를 변경하는 옵션은 없습니다. 조회에는 환경 변수의 프록시와 인증서 설정을 사용하지 않습니다.
- 질문에는 DNSSEC 데이터 요청(DO 비트)과 검증 결과 요청(AD 비트)을 넣습니다. 주소 질문에 리졸버가 SERVFAIL로 응답하면 검증을 끈 질문(CD 비트)을 한 번 더 보내어 네임서버의 장애와 DNSSEC 검증 실패를 구분합니다.
- CAA 레코드는 호스트 이름에서 최상위 도메인까지 올라가며 레코드가 있는 이름이 나올 때까지 조회합니다. RFC 8659가 정한, 인증기관이 적용할 레코드를 찾는 순서입니다.
- 리졸버 한 곳에 보내는 질문은 `MAX_LOOKUPS`(12개)를 넘지 않습니다. 이 조회는 서버에 대한 연결이 아니므로 `RequestBudget`과 리포트의 요청 목록에 포함되지 않습니다.
- 관측 결과에는 판정에 필요한 값만 남깁니다(CAA 속성, 키 태그, 알고리즘 번호, RSA 키의 길이). DNS에서 받은 문자열은 길이를 제한하여 보관하고, 요약 문장에는 `checks.quote()`로 감싸 넣습니다.
- 판정은 응답한 리졸버의 답이 모두 같을 때에만 내립니다. 답이 서로 다르면 점검 불가로 판정합니다(`checks/dns.py`).
- `ProbeSet`에 `dns` 프로브가 없으면 DNS-01부터 DNS-03까지는 `skipped`에 기재됩니다.

## 영역 전송 프로브의 제약

- `zone_transfer` 프로브는 `exposure` 프로브와 같이 `run_scan(exposure_checks=True)`일 때만 실행합니다. 점검 대상 서버가 아니라 도메인의 네임서버에 직접 연결하는 유일한 프로브이며, 네임서버는 DNS 서비스 업체가 운영하는 경우가 많기 때문입니다. 실행하지 않은 점검의 리포트에는 DNS-04가 `skipped`에 사유와 함께 기재됩니다.
- 다른 프로브와 같이 `VerifiedTarget`만 받습니다. 요청하는 영역 이름은 관문이 인증을 확인한 `target.domain` 하나이며, 상위 영역이나 다른 이름을 요청하는 경로는 없습니다.
- 네임서버 목록(NS)과 각 네임서버의 주소는 소유 인증의 공개 리졸버 가운데 먼저 응답한 한 곳에서 조회합니다. 네임서버는 `MAX_NAME_SERVERS`(8개)까지 요청하며, 같은 주소를 가리키는 이름은 한 번만 요청합니다.
- 연결 전에 주소를 `ownership.guard.is_public_address()`로 확인합니다. NS 레코드가 사설, 루프백, 링크 로컬 주소를 가리키면 연결하지 않고 그 사실을 기록합니다. NS 레코드는 도메인 소유자가 임의로 정할 수 있으므로, 점검을 실행하는 장비의 내부망으로 연결이 향하지 않게 하기 위한 제약입니다.
- 네임서버 한 곳에 TCP 연결 한 번, AXFR 질문 한 번을 보내며 재시도하지 않습니다. 연결은 다른 프로브와 같은 `RequestBudget`에서 차감하고 리포트의 요청 목록에 `AXFR`로 기록합니다.
- 응답은 길이 2바이트와 헤더 12바이트만 해석합니다(응답 코드, 레코드 수). 첫 메시지의 레코드가 1개이면 나머지를 해석하지 않고 건너뛴 뒤 다음 메시지의 헤더까지 확인합니다. 영역의 레코드는 해석하거나 보관하지 않으므로, 전송이 허용된 영역의 내용이 관측 결과, 리포트, JSON에 남지 않습니다.
- 한 곳이라도 전송을 시작하면 취약, 요청한 네임서버가 모두 거부하면 양호, 연결되지 않거나 판별할 수 없는 네임서버가 있으면 점검 불가로 판정합니다(`checks/dns.py`).

## TLS 프로브의 제약

- `tls_hello`는 직접 구성한 ClientHello를 전송하고 서버의 첫 응답(ServerHello, HelloRetryRequest, alert)만 읽은 뒤 연결을 종료합니다. 핸드셰이크를 완료하지 않으므로 사용자 컴퓨터의 OpenSSL이 지원하는 기능에 영향을 받지 않습니다. 바이트를 구성하고 해석하는 코드는 `probes/tls_wire.py`에 있습니다.
- 하이브리드 그룹은 `supported_groups`에 그룹 하나, 빈 `key_share`를 넣어 전송하고 HelloRetryRequest가 해당 그룹을 선택하는지로 판단합니다.
- 같은 질문을 `tls_wire.PROBED_GROUPS`의 모든 양자내성 그룹에 대해 보냅니다. PQC-01, PQC-02와 점수에는 RFC 10024의 그룹 세 개(`HYBRID_GROUPS`)만 반영합니다. 나머지(`INVENTORY_GROUPS`: ML-KEM 단독, 개인 초안의 하이브리드, 폐기된 Kyber 초안)는 리포트에 표로 제시할 뿐 판정에 쓰지 않습니다.
- 응답은 세 가지로 분류합니다. 허용, 명시적 거절(alert 또는 연결 종료), 알 수 없음(시간 초과, TLS가 아닌 응답)입니다. 알 수 없음은 판정에서 점검 불가가 됩니다.
- 연결 종료로 얻은 "거절"이 하나라도 있으면 마지막에 대조 확인을 수행합니다. 처음에 응답을 받았던 ClientHello를 다시 전송하여 응답이 없으면 접속 제한이 적용된 것으로 보고, 해당 판정을 모두 알 수 없음으로 처리합니다.
- `tls_cert`는 일반적인 핸드셰이크로 인증서를 검증합니다. 신뢰 목록은 `certifi`의 Mozilla 루트 목록입니다. 검증에 실패하면 검증 없는 핸드셰이크로 인증서만 읽습니다.
- 모든 프로브는 요청 상한 하나를 공유합니다(`scan.default_probes`).

## 판정 원칙

- 판정 근거가 불확실하면 취약이 아니라 점검 불가로 판정합니다. 첫 페이지가 2xx 응답이 아니면 헤더가 없다는 사실만으로 취약을 부여하지 않습니다(`checks/page.py`).
- 서버에서 받은 문자열을 요약 문장에 넣을 때는 `checks.quote()`로 감쌉니다. 리포트가 Markdown이므로 헤더 값이 표나 링크를 깨뜨리지 않게 하기 위해서입니다.
- 아직 구현하지 않은 항목은 `Report.skipped`에 넣습니다. 누락된 항목이 양호로 읽혀서는 안 됩니다.
- 양자내성 준비도 점수는 입력 가운데 하나라도 알 수 없음이면 산정하지 않습니다(`scan.pqc_inputs`).

## 기준 데이터

`src/webposture/standards/`의 YAML은 판정 코드와 별개로 변경되는 내용을 담습니다. 기준이 개정되면 코드가 아니라 이 파일을 수정합니다.

| 파일 | 내용 |
| --- | --- |
| `checks.yaml` | 34개 항목의 제목, 양호 기준, 중요도, KISA·ISMS-P 대응, 조치 방법 키 |
| `kisa_web.yaml`, `isms_p.yaml` | 리포트에 표기할 항목 이름. `kisa_web.yaml`에는 가이드의 웹 관련 두 분야(코드, 중요도)와, 두 분야의 47개 항목 각각의 쪽 번호, 판단 기준의 요지, 확인 방식(`method`: 외부 점검, 능동 시험, 서버 내부 확인), 확인 방법(`how`)도 기록. 점검이 참조하는 항목에는 점검으로 확인할 수 있는 범위(`scope`)도 기록. 확인 근거를 주석에 기록 |
| `remediation.yaml` | 조치 방법 문구와 nginx, Apache, Caddy 설정 예시 |
| `pqc_timeline.yaml` | 전환 일정. 항목마다 원문 확인인지 보도 확인인지 기록 |

서버 설정 예시는 서버 설정으로 조치할 수 있는 항목에만 있으며, 있는 경우 세 서버 모두에 대해 제공합니다(`tests/unit/test_standards.py`). 원문을 직접 확인하지 못한 값은 주석과 리포트 부록에 그 사실을 기록합니다.

## 언어

- 언어는 실행할 때 한 번 정합니다. `--lang`, `WEBPOSTURE_LANG` 환경 변수, 시스템 언어 순으로 확인합니다(`i18n.detect_language`). 시스템 언어가 한국어이면 한국어를, 그 밖의 경우에는 영어를 사용합니다.
- 코드의 문장은 `tr(korean, english)` 호출이며, 임포트 시점이 아니라 필요한 시점에 평가합니다. 명령줄을 읽기 전에는 언어를 알 수 없기 때문입니다.
- 데이터 파일은 두 언어를 나란히 둡니다. `title`과 `title_en`, `action`과 `action_en`입니다. 파일을 읽을 때 `i18n.localize()`가 하나를 선택합니다. 설정 예시는 주석이 있는 경우에만 `_en` 키를 두며, 두 예시는 주석만 다를 수 있습니다.
- Markdown 리포트의 템플릿은 언어마다 하나씩 있으며 로직과 구성이 같습니다. HTML 리포트는 두 언어가 템플릿 하나를 함께 쓰며, 템플릿의 모든 문장은 `tr()` 호출입니다.
- 코드 값은 번역하지 않습니다. JSON의 `status`와 `severity`는 두 언어에서 같고, 양호나 Pass 같은 표시 문구는 `models.status_label()`과 `models.severity_label()`이 생성합니다.
- MCP 서버는 호출이 지정한 언어로 각 호출에 응답합니다. 프로세스 전체의 언어를 고정하지 않으며, `i18n.use_language()`가 스레드 또는 태스크 하나에 대해서만 언어를 정하므로 동시에 처리되는 호출이 서로 영향을 주지 않습니다. 도구 이름, 도구 설명, 서버 안내문은 모델이 읽는 문구이므로 코드 값과 같이 영어로만 둡니다.
- `tests/unit/test_i18n.py`가 위 사항을 모두 확인합니다. 영어 문장이 없는 한국어 문장, 두 문장에 들어가는 값의 차이, 데이터 키의 짝, 템플릿의 일치, 영어 리포트에 남은 한국어를 검사합니다.

## HTML 리포트

- `report/html.py`는 Markdown 리포트와 같은 `Report`를 렌더링합니다. 저장된 값이 아니라 계산한 값인 KISA 가이드 항목별 결과(`kisa_rows`, `kisa_coverage`), ISMS-P 인증기준별 결과(`isms_rows`), 이전 결과와의 비교(`compare`)를 추가합니다. JSON 형식은 바뀌지 않습니다.
- 가이드 항목의 자동 점검 결과는 그 항목의 판단 기준을 직접 확인하는 점검(`kisa_web`)만으로 정합니다. 같은 위험을 줄이는 점검(`kisa_web_related`)은 옆에 나열할 뿐 결과를 정하지 않습니다.
- 파일은 다른 자원이 필요하지 않습니다. 스크립트, 인라인 style 속성, 외부 자원이 없으며, Content-Security-Policy는 파일 안의 스타일시트만 해시로 허용합니다(`style_hash`). 확인자가 기입하는 칸은 스크립트가 필요 없는 `contenteditable`입니다.
- 템플릿은 자동 이스케이프를 켠 상태로 렌더링합니다. 요약 문장, 참고 사항, 조치 방법은 값을 백틱으로 표시하며, `rich` 필터는 전체 문자열을 먼저 이스케이프한 뒤 그 구간만 `<code>`로 바꿉니다. 따라서 점검 대상 서버에서 온 마크업은 페이지에 들어갈 수 없습니다. 제어 문자와 방향 전환 문자는 `\uXXXX`로 표기합니다(`clean`).
- `report/load.py`는 `webposture report`와 `--baseline`을 위해 저장된 JSON 결과를 읽습니다. 0.2.0 이전 결과에 들어 있는 한국어 판정 라벨은 이후에 쓰는 코드로 바꿉니다. 다른 호스트의 결과나 더 이르지 않은 결과는 기준 결과로 받지 않으며(`ComparisonError`), `scan` 명령은 요청을 보내기 전에 기준 결과를 먼저 읽습니다.

## 서버 설정 점검과 확인 기록지

- `serverside/nginx.py`, `apache.py`, `tomcat.py`는 각각 설정을 읽는 부분과 항목별 판정 함수로 구성됩니다. 판정 함수는 항목 하나에 대한 `Verdict`(판정 값, 요약, 근거)를 반환하며, 파일과 프로세스 목록만 입력으로 받으므로 임시 디렉터리의 설정으로 테스트합니다.
- `serverside/run.py`는 서버를 찾아 점검을 실행하고 결과(`Inspection`)를 JSON으로 저장하고 읽습니다. 가이드가 항목의 대상으로 두지 않는 서버에는 "해당 없음"을, 설정을 읽지 못한 서버에는 "점검 불가"를 기록합니다. 설정의 일부만 읽은 경우에는 서버별 모듈이 읽지 못한 부분을 보고하고, `serverside/model.py`의 `hold_back`이 그 부분이 바꿀 수 있는 양호 판정을 "점검 불가"로 바꿉니다. 가이드의 대상 서버 목록은 `serverside/model.py`의 `GUIDE_TARGETS`에 있습니다.
- 판정 값은 점검 항목의 네 값에 "확인 필요"(`review`)를 더한 다섯 가지입니다. 설정은 읽었으나 운영자만 판단할 수 있는 부분이 남은 항목에 사용합니다.
- `assessment.py`는 자동 점검이 직접 판정하지 않는 가이드 항목으로 확인 기록지(YAML)를 생성하고, 채워진 항목만 읽습니다. 판정 값의 표기는 두 언어를 모두 받습니다.
- `report/html.py`의 `kisa_extra`가 세 결과를 합칩니다. 외부 점검이 직접 판정한 항목은 그 결과를 따르고, 그 밖의 항목은 담당자의 기록, 서버 설정 점검의 순으로 결과를 정합니다. `Report`의 JSON 형식은 바뀌지 않으며, 두 결과는 각각의 파일(`inspection.json`, `assessment.yaml`)로 전달됩니다.

## MCP 서버

- `mcp_server.py`는 `cli.py`와 나란히 있는 두 번째 진입점이며, 두 번째 코어가 아닙니다. `scan`은 `scan` 명령과 같은 순서로 `require_verified()`를 호출하고, 점검 기록을 남긴 뒤, `run_scan()`을 호출합니다. 관문, 리졸버, 요청 제한을 바꾸는 인자는 없습니다.
- 서버는 표준 입출력만 사용합니다. 인증 기록이 사용자의 컴퓨터에 있으므로 네트워크 전송은 제공하지 않습니다.
- 대기가 발생하는 작업(DNS 조회, 점검)은 작업 스레드에서 실행합니다. 잠금 하나로 점검을 한 번에 하나만 허용하며, 관문보다 먼저 잠금을 획득하므로 프로브가 시작될 때 관문이 확인한 주소가 최신 상태로 유지됩니다.
- 인증 토큰은 결과에 포함되지 않습니다. 도구는 토큰의 해시인 TXT 레코드 값을 반환합니다.
- 호출자가 대응할 수 있는 실패(거부된 점검, 손상된 인증 기록, 존재하지 않는 항목)는 명령줄과 같은 문장을 담은 도구 오류로 반환합니다. `mcp` 패키지는 이 모듈과 `mcp_local.py`만 임포트하므로 명령줄은 이 패키지 없이 동작합니다.
- 로컬 도구(`inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit`, `assess_init`, `report`, `demo`)는 `mcp_local.py`에 있습니다. 각 도구는 해당 명령이 호출하는 함수(`run_inspection()`, `run_audit()`, `run_windows_audit()`, `run_db_audit()`, `run_net_audit()`, `render_worksheet()`, `render_html()`)를 호출하고, 결과 객체를 요약 또는 명령의 JSON 문서로 렌더링하여 반환합니다. 비밀 값은 판정을 생성하는 시점에 가려지므로, 서버가 누락할 수 있는 별도의 가림 단계는 없습니다.
- 도구의 인자는 모델이 정하므로, `mcp_local.py`는 어떤 것도 읽기 전에 호출이 접근할 수 있는 범위를 결정합니다. `allowed_path()`는 경로를 해석한 뒤 `WEBPOSTURE_MCP_PATHS`의 디렉터리 안에 있는 경우에만 받고, `allowed_db_target()`은 `db_audit`의 접속 대상을 이 컴퓨터와 `WEBPOSTURE_MCP_DB_HOSTS`의 호스트·포트로 제한하며, 데이터베이스 비밀번호는 `connect_database()` 안에서 환경 변수로부터 읽어 드라이버에만 전달합니다. 파일을 읽거나 접속하는 호출은 먼저 점검 기록에 남깁니다.
- 경로를 지정한 점검은 `confine.confined()` 안에서 실행합니다. 설정을 읽는 모듈은 파일을 열거나 디렉터리를 나열하는 지점에서 `confine.check()`를 호출합니다(`nginx.py`와 `apache.py`의 `_read()`, `tomcat.py`와 `iis.py`의 XML 판독 함수, `files.entry()`, `Facts.text()`와 `Facts.stat()`, `os.walk()`를 대신하는 `confine.walk()`). 따라서 `include` 줄이 가리키거나 링크가 가리키는 파일이 허용된 디렉터리 밖에 있으면 권한 오류와 같은 방식으로 읽지 않은 것으로 기재합니다. 명령줄에서는 제한하지 않습니다.
- 요약에서 근거 줄은 `span()`을, 설명 문장과 참고 사항은 `plain()`을 거칩니다. 두 가지 모두 읽은 글을 담을 수 있기 때문입니다. 파일 판독 함수의 메시지는 첫 줄만 남기는 `file_problem()`을 거치므로, 파서가 인용한 파일의 내용은 전달되지 않습니다.
- 도구의 사용 방법은 [mcp.ko.md](mcp.ko.md)에 정리했습니다.

## 새 프로브 추가 절차

1. `probes/`에 클래스를 만들고 `run(self, target: VerifiedTarget) -> Observation`을 구현합니다.
2. 호스트 이름을 다시 조회하지 않고 `target.addresses`로 연결합니다. 인증 시 확인한 주소입니다.
3. 읽기 전용 요청만 전송합니다. 요청에는 `webposture.USER_AGENT`를 넣습니다. 사용자에게 보일 수 있는 문구는 모두 `tr()`로 작성합니다.
4. `tests/unit/test_probes_gate.py`가 통과하는지 확인합니다.
