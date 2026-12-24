# MCP 서버

[English](mcp.md) | 한국어

`webposture mcp`는 [Model Context Protocol](https://modelcontextprotocol.io/)(MCP) 서버를 실행합니다. Claude Code나 Claude Desktop 같은 MCP 클라이언트가 이 명령을 실행하고 webposture의 점검을 도구로 호출하므로, "example.com의 보안 설정을 점검해 줘"와 같은 요청을 대화 안에서 처리할 수 있습니다. 서버는 webposture 0.4.0부터 제공합니다.

서버는 새로운 점검 경로를 추가하지 않습니다. 모든 도구는 명령줄과 같은 소유 인증 관문, 요청 제한, 점검 기록을 거칩니다.

## 도구

| 도구 | 기능 | 네트워크 접속 |
| --- | --- | --- |
| `list_domains` | 이 컴퓨터에서 소유 인증을 시작했거나 마친 도메인의 목록을 제공합니다 | 없음 |
| `start_verification` | 도메인의 인증 토큰을 생성하거나 기존 토큰을 사용하여, DNS에 추가할 TXT 레코드를 제공합니다 | 없음 |
| `check_verification` | 공개 DNS 리졸버 두 곳에서 TXT 레코드를 조회하고, 두 곳 모두 확인되면 도메인을 인증된 것으로 기록합니다 | 리졸버 두 곳 |
| `scan` | 인증된 도메인의 호스트를 점검하고 리포트를 반환합니다 | 인증된 호스트 |
| `list_checks` | 모든 점검 항목의 ID, 제목, 중요도, 양호 기준을 제공합니다 | 없음 |
| `explain_check` | 점검 항목 하나의 기준, KISA·ISMS-P 대응 항목, 조치 방법과 설정 예시를 제공합니다 | 없음 |

모든 도구는 결과 문장의 언어를 지정하는 `lang`(`ko` 또는 `en`) 인자를 받습니다.

## 설치

파이썬 3.11 이상이 필요합니다. 서버에는 MCP 파이썬 SDK(2.0 이상)를 설치하는 `mcp` 추가 의존성이 필요합니다. webposture의 기본 설치에는 포함되지 않습니다.

```bash
uvx --from "webposture[mcp]" webposture mcp    # 설치 없이 실행
uv tool install "webposture[mcp]"              # 명령으로 설치
pipx install "webposture[mcp]"                 # pipx 사용 시
```

추가 의존성 없이 `webposture mcp`를 실행하면 설치 명령을 안내하고 종료 코드 3으로 종료합니다.

서버는 표준 입출력으로만 통신합니다. 사용자가 직접 실행하는 명령이 아니라 클라이언트가 실행하는 명령이며, 터미널에서 실행하면 Ctrl+C로 종료할 때까지 MCP 메시지를 기다립니다.

## 클라이언트 연결

### Claude Code

```bash
claude mcp add webposture -- uvx --from "webposture[mcp]" webposture mcp
```

### Claude Desktop

**Settings**의 **Developer**에서 **Edit Config**를 선택하면 `claude_desktop_config.json`이 열립니다. 아래 항목을 추가한 뒤 Claude Desktop을 완전히 종료하고 다시 시작합니다.

```json
{
  "mcpServers": {
    "webposture": {
      "command": "uvx",
      "args": ["--from", "webposture[mcp]", "webposture", "mcp"]
    }
  }
}
```

클라이언트가 `uvx`를 찾지 못하면 `command`에 `which uvx`가 출력하는 절대 경로를 기재합니다.

### 그 밖의 클라이언트

표준 입출력으로 MCP 서버를 실행하는 클라이언트는 같은 명령과 인자를 사용할 수 있습니다. 클라이언트 설정에서 다음 두 환경 변수를 지정할 수 있습니다.

| 변수 | 의미 |
| --- | --- |
| `WEBPOSTURE_LANG` | 호출이 `lang`을 지정하지 않았을 때의 결과 언어(`ko` 또는 `en`). 지정하지 않으면 시스템 언어에 따릅니다 |
| `WEBPOSTURE_HOME` | 인증 기록과 점검 기록을 두는 디렉터리. 기본값은 `~/.webposture`입니다 |

명령줄과 서버는 이 디렉터리를 함께 사용합니다. `webposture verify check`로 인증한 도메인은 서버를 통해 점검할 수 있으며, 그 반대도 같습니다.

## 사용 순서

1. `list_domains`로 도메인의 인증 여부를 확인합니다.
2. 인증하지 않은 도메인에 대해서는 `start_verification`이 TXT 레코드의 이름과 값을 반환합니다. 레코드는 사용자가 DNS 관리 화면에서 추가합니다. 서버는 DNS를 변경할 수 없습니다.
3. `check_verification`으로 레코드를 확인합니다. DNS 변경이 반영되는 데 몇 분이 걸릴 수 있으며, 그동안의 결과는 `not_confirmed`입니다.
4. `scan`이 리포트를 반환합니다.
5. `explain_check`가 취약 항목의 조치 방법을 제공합니다. 서버 설정으로 조치하는 항목에는 nginx, Apache, Caddy 예시가 포함됩니다.

클라이언트가 모델에 전달하는 서버 안내문에는 이 순서와 [보호 장치](#보호-장치)의 규칙이 기술되어 있습니다.

## 도구 설명

### `scan`

| 인자 | 의미 |
| --- | --- |
| `host` (필수) | 점검할 호스트. 예: `example.com`, `www.example.com`. URL을 입력하면 호스트만 사용합니다. IP 주소는 거부합니다 |
| `format` | `markdown`(기본값) 또는 `json` |
| `exposure` | `true`이면 노출 점검(EXP-01부터 EXP-08까지)과 영역 전송 점검(DNS-04)을 함께 실행합니다. 기본값은 `false`입니다 |
| `lang` | `ko` 또는 `en` |

결과는 리포트 본문입니다. `markdown`은 `webposture scan`이 `report.md`에 기록하는 리포트와 같으며, 항목별 결과, 취약 항목의 조치 방법, 양자내성 준비도 점수, 전송한 요청 목록을 포함합니다. `json`은 `webposture scan --format json`이 출력하는 데이터와 같으며, `schema_version`으로 형식을 식별합니다. JSON에는 조치 방법의 본문이 아니라 키가 포함되므로, 조치 방법은 `explain_check`로 확인합니다.

`exposure`를 지정하면 요청이 최대 40회 추가됩니다. 첫 페이지 밖의 정해진 경로 25개에 보내는 GET 요청과 OPTIONS 요청 2개, TRACE 요청 1개이며, PUT이나 DELETE처럼 쓰기를 수행하는 요청은 보내지 않습니다. 방화벽이나 보안 관제가 이 요청을 취약점 탐색으로 기록할 수 있으므로, 도구의 설명은 사용자가 노출 점검을 요청한 경우에만 이 인자를 지정하도록 모델에 알립니다. 같은 인자로 영역 전송 점검(DNS-04)도 실행되어, 인증한 도메인의 네임서버(최대 8개)마다 영역 전송 요청이 한 번 전송됩니다. 지정하지 않은 점검의 리포트에는 아홉 항목이 미점검으로 기재됩니다. 요청하는 경로와 판정 방법은 [점검 항목 해설: 노출](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.ko.md)에 정리했습니다.

DNS-01부터 DNS-03까지는 명령줄 점검과 같이 공개 DNS 리졸버 두 곳에 조회하여 판정하며, 이를 위한 인자는 없습니다. DNS-04의 요청 방식은 [점검 항목 해설: DNS](https://github.com/kbj804/webposture/blob/main/docs/checks/dns.ko.md#dns-04-dns-영역-전송-제한)에 정리했습니다.

서버는 리포트를 파일로 저장하지 않습니다. 저장은 클라이언트가 수행합니다.

실행되지 않은 점검은 사유와 함께 오류 결과로 반환됩니다. 사유는 인증하지 않은 도메인, TXT 레코드를 더 이상 확인할 수 없음, 호스트가 공개 주소가 아닌 주소를 가리킴, 점검 기록을 쓸 수 없음, 80번과 443번 포트에서 응답이 없음 가운데 하나입니다. 오류 결과는 점검 결과가 없음을 의미합니다.

점검이 진행되는 동안 서버는 진행 알림을 요청한 클라이언트에 네 단계(소유 인증 확인, HTTP 헤더, TLS 핸드셰이크, 인증서)의 진행 상황을 전송합니다. 점검 1회는 초당 5회 이하로 30회 안팎의 연결을 사용하므로 수 초 이상이 소요됩니다.

### `start_verification`과 `check_verification`

두 도구 모두 `domain` 인자를 받습니다. `www.example.com` 같은 호스트 이름은 등록 도메인(`example.com`)으로 바꾸어 처리합니다. 인증 단위는 등록 도메인이며 하위 도메인이 함께 포함됩니다.

`start_verification`은 `record_name`, `record_value`, `already_verified`를 반환합니다. 다시 호출해도 같은 레코드를 반환하므로, 이미 DNS에 추가한 TXT 레코드는 그대로 유효합니다.

`check_verification`은 `outcome`과 리졸버별 응답을 반환합니다. `outcome`은 `verified`, `not_confirmed`(리졸버가 응답했으나 값이 없음), `lookup_failed`(리졸버에 조회하지 못함) 가운데 하나입니다.

### `list_domains`, `list_checks`, `explain_check`

세 도구는 로컬 데이터만 읽습니다. `explain_check`는 `PQC-01`과 같은 `check_id`를 받아 양호 기준, 중요도, 대응하는 KISA·ISMS-P 항목, 조치 방법(`fix`, `fix_examples`, `fix_note`)을 반환합니다.

## 언어

도구 이름, 도구 설명, 서버 안내문은 두 언어 모두에서 영어로 제공합니다. 이 문구는 모델이 읽는 대상이므로 JSON의 코드 값과 같이 취급합니다. 결과에 포함되는 문장(메시지, 리포트, 점검 항목 제목, 조치 방법)은 `lang`으로 지정한 언어로 작성됩니다. 동시에 처리되는 호출도 각각 지정한 언어로 응답합니다.

## 보호 장치

- 소유 인증 관문: `scan`은 명령줄과 같은 관문을 호출하며, 관문은 점검할 때마다 TXT 레코드를 다시 확인합니다. 이 과정을 건너뛰는 도구나 인자는 없습니다. 인증에 사용하는 DNS 리졸버는 고정되어 있으며 인자나 환경 변수로 변경할 수 없습니다.
- 토큰: 인증 토큰은 결과에 포함되지 않습니다. 도구는 TXT 레코드 값만 반환합니다. 이 값은 토큰의 SHA-256 해시이며 DNS에 공개되는 값입니다.
- 점검 대상 서버가 보낸 문자열: 리포트에 포함되는 헤더 값, 쿠키 이름, 인증서의 이름은 점검 대상 서버가 정한 문자열입니다. 리포트는 이 값을 코드 표기로 감싸고 긴 값을 잘라서 기재하며, 서버 안내문과 `scan`의 설명은 이 값을 지시가 아닌 신뢰할 수 없는 데이터로 취급하도록 모델에 알립니다. 이 조치는 응답 헤더에 숨긴 지시문의 위험을 줄이지만 제거하지는 못하며, 결과의 사용 방식은 클라이언트와 사용자가 결정합니다.
- 네트워크 전송 미제공: 서버는 HTTP 전송을 제공하지 않으며 수신 포트를 열지 않습니다. 인증 기록과 토큰이 사용자의 컴퓨터에 있으므로, 네트워크 전송을 제공하면 제3자가 이 컴퓨터에서 점검을 실행할 수 있기 때문입니다.
- 요청 제한: 점검 1회당 연결 100회, 초당 5회의 제한은 명령줄과 같습니다. 서버는 점검을 한 번에 하나만 실행합니다. 두 번째 `scan` 호출은 첫 번째 점검이 끝날 때까지 대기합니다.
- 점검 기록: 모든 점검은 시작 전에 `~/.webposture/audit.log`에 `"via": "mcp"`와 함께 기록됩니다. 기록할 수 없는 점검은 실행하지 않습니다.
- 파일: 서버는 인증 기록과 점검 기록만 기록합니다. 그 밖의 파일은 기록하지 않습니다.
- 도구 주석: `list_domains`, `list_checks`, `explain_check`는 읽기 전용으로 표시되어 있습니다. `start_verification`, `check_verification`, `scan`은 읽기 전용이 아니므로, 부작용이 있는 도구의 실행 전에 확인을 요청하는 클라이언트는 점검 전에 확인을 요청합니다. 확인 요청 여부는 클라이언트가 결정합니다.

## 한계

- 서버는 도구만 제공합니다. MCP 리소스와 프롬프트는 제공하지 않습니다.
- `--fail-under`에 해당하는 기능은 없습니다. CI의 기준 판정은 명령줄에서 수행합니다.
- 시작된 점검은 클라이언트가 호출을 취소해도 끝까지 실행됩니다.
- 0.5.1 기준으로 서버는 MCP 파이썬 SDK의 클라이언트를 사용하여 프로세스 내부와 표준 입출력 두 가지 방식으로 테스트했습니다(`tests/unit/test_mcp_server.py`). Claude Desktop과 Claude Code에서 끝까지 실행하는 확인은 수행하지 않았습니다.
