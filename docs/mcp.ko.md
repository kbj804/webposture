# MCP 서버

[English](mcp.md) | 한국어

`webposture mcp`는 [Model Context Protocol](https://modelcontextprotocol.io/)(MCP) 서버를 실행합니다. Claude Code나 Claude Desktop 같은 MCP 클라이언트가 이 명령을 실행하고 webposture의 점검을 도구로 호출하므로, "example.com의 보안 설정을 점검해 줘"와 같은 요청을 대화 안에서 처리할 수 있습니다. 서버는 webposture 0.4.0부터 제공합니다.

서버는 새로운 점검 경로를 추가하지 않습니다. 모든 도구는 명령줄과 같은 소유 인증 관문, 요청 제한, 점검 기록을 거칩니다.

0.14.0부터 서버는 로컬 점검도 제공합니다. 웹 서버 설정 점검, Unix·Windows·DBMS 점검, 저장한 네트워크 장비 설정 점검, 확인 기록지, 저장한 결과로 만드는 리포트, 예시 리포트가 이에 해당합니다. 이 도구들은 서버가 실행 중인 컴퓨터를 읽습니다. 호출이 접근할 수 있는 파일과 데이터베이스는 모델이 아니라 서버를 설정하는 사용자가 정하며, 그 방식은 [로컬 도구](#로컬-도구)에 정리했습니다.

## 도구

| 도구 | 기능 | 네트워크 접속 |
| --- | --- | --- |
| `list_domains` | 이 컴퓨터에서 소유 인증을 시작했거나 마친 도메인의 목록을 제공합니다 | 없음 |
| `start_verification` | 도메인의 인증 토큰을 생성하거나 기존 토큰을 사용하여, DNS에 추가할 TXT 레코드를 제공합니다 | 없음 |
| `check_verification` | 공개 DNS 리졸버 두 곳에서 TXT 레코드를 조회하고, 두 곳 모두 확인되면 도메인을 인증된 것으로 기록합니다 | 리졸버 두 곳 |
| `scan` | 인증된 도메인의 호스트를 점검하고 리포트를 반환합니다 | 인증된 호스트 |
| `list_checks` | 모든 점검 항목의 ID, 제목, 중요도, 양호 기준을 제공합니다 | 없음 |
| `explain_check` | 점검 항목 하나의 기준, KISA·ISMS-P 대응 항목, 조치 방법과 설정 예시를 제공합니다 | 없음 |
| `demo` | 도메인이나 설정 없이, 모의 응답으로 만든 예시 리포트를 반환합니다 | 없음 |
| `inspect` | 이 컴퓨터의 Nginx, Apache, Tomcat, IIS 설정을 읽어 KISA 웹 서비스 항목 가운데 서버 설정 항목을 판정합니다 | 없음 |
| `audit` | 이 컴퓨터의 운영체제 설정을 읽어 KISA Unix 서버 항목(U-01~U-67)을 판정합니다 | 없음 |
| `windows_audit` | 이 Windows 컴퓨터의 설정을 읽어 KISA Windows 서버 항목(W-01~W-64)을 판정합니다 | 없음 |
| `db_audit` | PostgreSQL 또는 MySQL 데이터베이스에 읽기 전용으로 접속하여 KISA DBMS 항목(D-01~D-26)을 판정합니다 | 이 컴퓨터 또는 지정된 호스트의 데이터베이스 |
| `net_audit` | 저장한 Cisco IOS 설정 파일을 읽어 KISA 네트워크 장비 항목(N-01~N-38)을 판정합니다 | 없음 |
| `assess_init` | 자동 점검이 판정하지 못하는 가이드 항목의 빈 확인 기록지를 반환합니다 | 없음 |
| `report` | 저장한 JSON 결과로 Markdown 또는 HTML 리포트를 다시 생성합니다 | 없음 |

모든 도구는 결과 문장의 언어를 지정하는 `lang`(`ko` 또는 `en`) 인자를 받습니다.

## 설치

파이썬 3.11 이상이 필요합니다. 서버에는 MCP 파이썬 SDK(2.0 이상)를 설치하는 `mcp` 추가 의존성이 필요합니다. webposture의 기본 설치에는 포함되지 않습니다.

```bash
uvx --from "webposture[mcp]" webposture mcp    # 설치 없이 실행
uv tool install "webposture[mcp]"              # 명령으로 설치
pipx install "webposture[mcp]"                 # pipx 사용 시
```

추가 의존성 없이 `webposture mcp`를 실행하면 설치 명령을 안내하고 종료 코드 3으로 종료합니다.

0.14.0부터 각 릴리스를 공식 [MCP Registry](https://registry.modelcontextprotocol.io/)에 `io.github.kbj804/webposture`라는 이름으로 등록합니다. 등록 항목은 저장소의 `server.json`입니다. 이 항목은 클라이언트가 서버를 `uvx`로 실행하되 MCP 파이썬 SDK를 함께 설치하도록(`--with`) 지정하며, 이는 위 첫 번째 명령을 다른 형식으로 적은 것입니다. 항목의 이 부분을 따르지 않고 패키지만 실행하는 클라이언트에서는 설치 안내와 함께 종료 코드 3으로 종료합니다.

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

표준 입출력으로 MCP 서버를 실행하는 클라이언트는 같은 명령과 인자를 사용할 수 있습니다. 클라이언트 설정에서 다음 환경 변수를 지정할 수 있습니다.

| 변수 | 의미 |
| --- | --- |
| `WEBPOSTURE_LANG` | 호출이 `lang`을 지정하지 않았을 때의 결과 언어(`ko` 또는 `en`). 지정하지 않으면 시스템 언어에 따릅니다 |
| `WEBPOSTURE_HOME` | 인증 기록과 점검 기록을 두는 디렉터리. 기본값은 `~/.webposture`입니다 |
| `WEBPOSTURE_MCP_PATHS` | 로컬 도구의 경로 인자가 가리킬 수 있는 디렉터리. `:`(Windows에서는 `;`)로 구분합니다. 지정하지 않으면 모든 경로 인자를 거부합니다 |
| `WEBPOSTURE_MCP_DB_HOSTS` | `db_audit`가 이 컴퓨터 외에 접속할 수 있는 데이터베이스 호스트. 쉼표로 구분하며, 항목은 `host` 또는 `host:port` 형식입니다 |
| `WEBPOSTURE_DB_PASSWORD` | `db_audit`가 사용하는 비밀번호. `webposture db-audit`가 읽는 변수와 같습니다 |

명령줄과 서버는 이 디렉터리를 함께 사용합니다. `webposture verify check`로 인증한 도메인은 서버를 통해 점검할 수 있으며, 그 반대도 같습니다.

## 사용 순서

1. `list_domains`로 도메인의 인증 여부를 확인합니다.
2. 인증하지 않은 도메인에 대해서는 `start_verification`이 TXT 레코드의 이름과 값을 반환합니다. 레코드는 사용자가 DNS 관리 화면에서 추가합니다. 서버는 DNS를 변경할 수 없습니다.
3. `check_verification`으로 레코드를 확인합니다. DNS 변경이 반영되는 데 몇 분이 걸릴 수 있으며, 그동안의 결과는 `not_confirmed`입니다.
4. `scan`이 리포트를 반환합니다.
5. `explain_check`가 취약 항목의 조치 방법을 제공합니다. 서버 설정으로 조치하는 항목에는 nginx, Apache, Caddy 예시가 포함됩니다.

클라이언트가 모델에 전달하는 서버 안내문에는 이 순서와 [보호 장치](#보호-장치)의 규칙이 기술되어 있습니다.

로컬 도구는 웹 사이트에 아무것도 보내지 않으므로 도메인과 소유 인증이 필요하지 않습니다. `demo`는 도메인을 인증하기 전에도 리포트의 형태를 보여 줍니다.

## 로컬 도구

로컬 도구는 명령줄의 `inspect`, `audit`, `windows-audit`, `db-audit`, `net-audit`, `assess init`, `report`, `demo` 명령에 해당합니다. 각 도구는 해당 명령과 같은 코드를 호출하므로 판정과 비밀 값 가림 처리가 동일합니다. `inspect`, `audit`, `windows_audit`, `net_audit`의 판정 대상은 서버가 실행 중인 컴퓨터 또는 그 컴퓨터의 파일이며, `db_audit`의 판정 대상은 접속한 데이터베이스입니다. 어떤 도구도 설정을 변경하지 않습니다.

명령줄에서는 읽을 파일과 접속할 데이터베이스를 사용자가 정합니다. MCP에서는 모델이 정하며, 모델은 읽은 글에 의해 잘못 유도될 수 있습니다. 따라서 서버는 서버를 설정하는 사용자가 미리 지정한 경로와 데이터베이스 호스트만 받습니다.

| 호출이 지정하는 대상 | 허용 조건 |
| --- | --- |
| 경로(`nginx`, `apache`, `tomcat`, `iis`, `root`, `config`, `result`, `baseline`, `inspection`, `assessment`, `output`) | 심볼릭 링크와 `..`을 해석한 뒤의 경로가 `WEBPOSTURE_MCP_PATHS`에 지정된 디렉터리 안에 있는 경우 |
| 데이터베이스 호스트(`db_audit`의 `host`) | 호스트가 `localhost`, `127.0.0.1`, `::1`이거나 `WEBPOSTURE_MCP_DB_HOSTS`에 지정된 경우. 지정된 호스트에서는 함께 지정한 포트(`host:port`) 또는 제품의 기본 포트만 허용합니다 |
| 데이터베이스 비밀번호 | 허용하지 않습니다. 비밀번호는 `WEBPOSTURE_DB_PASSWORD`에서 읽으며 어떤 도구의 인자도 아닙니다 |

`WEBPOSTURE_MCP_PATHS`를 지정하지 않아도 경로가 필요하지 않은 호출은 동작합니다. `inspect`는 통상 위치에서 서버를 찾고, `audit`는 이 컴퓨터를 `/`부터 읽으며, `windows_audit`, `demo`, `assess_init`은 경로를 받지 않습니다. 거부된 호출은 설정할 변수의 이름을 담은 오류 결과를 반환하며, 어떤 파일도 열지 않습니다. `WEBPOSTURE_MCP_PATHS`의 항목 가운데 절대 경로가 아닌 것은 무시합니다. 상대 경로는 클라이언트가 서버를 실행한 디렉터리에 따라 달라지기 때문입니다.

변수는 클라이언트가 서버를 실행하는 설정에서 지정합니다. Claude Code의 경우는 다음과 같습니다.

```bash
claude mcp add webposture --env WEBPOSTURE_MCP_PATHS=/srv/audit -- uvx --from "webposture[mcp]" webposture mcp
```

Claude Desktop 등 JSON 설정을 사용하는 클라이언트의 경우는 다음과 같습니다. `db_audit`에는 데이터베이스 드라이버를 설치하는 `dbaudit` 추가 의존성도 필요합니다.

```json
{
  "mcpServers": {
    "webposture": {
      "command": "uvx",
      "args": ["--from", "webposture[mcp,dbaudit]", "webposture", "mcp"],
      "env": {
        "WEBPOSTURE_MCP_PATHS": "/srv/audit",
        "WEBPOSTURE_DB_PASSWORD": "점검용 계정의 비밀번호"
      }
    }
  }
}
```

설정 파일에 기재한 비밀번호는 그 파일을 읽을 수 있는 모든 사용자가 읽을 수 있습니다. 읽기 권한만 가진 점검 전용 계정을 사용하면 비밀번호가 노출되었을 때의 영향을 줄일 수 있습니다.

Claude Code에서도 서버를 추가하는 명령에 같은 방식으로 추가 의존성을 지정합니다.

```bash
claude mcp add webposture --env WEBPOSTURE_MCP_PATHS=/srv/audit -- uvx --from "webposture[mcp,dbaudit]" webposture mcp
```

이 추가 의존성 없이 실행한 서버에서 `db_audit`는 데이터베이스에 접속하기 전에 오류 결과를 반환합니다. 결과는 데이터베이스 드라이버가 설치되지 않았음을 알리고 `pip install 'webposture[dbaudit]'`를 안내하며, `uvx`로 실행하는 명령에서는 `--from`에 추가 의존성을 지정한다는 점을 함께 알립니다. `pip` 명령은 `pip`로 설치한 경우에 해당합니다. 클라이언트가 `uvx`로 서버를 실행하는 경우에는 위와 같이 `--from` 인자를 바꾸어 서버를 다시 추가합니다.

이 추가 의존성의 데이터베이스 드라이버는 특정 파이썬 버전용으로 배포됩니다. `uvx`가 선택한 파이썬에 맞는 드라이버 파일이 없으면 `uvx`는 `dbaudit` 추가 의존성이 없는 이전 버전의 webposture를 선택할 수 있으며, 이때 경고만 출력합니다. `uvx`가 파이썬 3.14의 free-threaded 빌드를 선택한 컴퓨터에서 위 인자를 그대로 사용한 실행에서는 0.7.0이 실행되었습니다. 파이썬 버전을 지정하면(`uvx --python 3.13 --from "webposture[mcp,dbaudit]" webposture mcp`) 현재 버전이 실행되었고, `--from` 인자에 webposture 버전을 지정하면(`webposture[mcp,dbaudit]==<version>`) 이전 버전이 실행되는 대신 오류로 종료되었습니다. 같은 인자로 `webposture --version`을 실행하면 `uvx`가 실행하는 버전을 확인할 수 있습니다.

## 컨테이너에서 실행

저장소에는 서버 이미지를 빌드하는 `Dockerfile`이 있습니다. 레지스트리에 게시된 이미지는 없으므로 이미지는 저장소에서 빌드합니다. 빌드는 `uv.lock`에 기록된 버전의 의존성을 설치하며, 서버는 컨테이너 안에서 루트 권한이 없는 계정으로 실행됩니다.

```bash
docker build -t webposture-mcp .
```

클라이언트는 `uvx` 대신 컨테이너를 실행합니다. `-i` 옵션은 서버가 통신에 사용하는 표준 입력을 열어 둡니다. 볼륨은 인증 기록과 점검 기록을 보존하며, 볼륨이 없으면 이 기록은 컨테이너가 종료될 때 사라집니다.

```json
{
  "mcpServers": {
    "webposture": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-v", "webposture-data:/home/webposture/.webposture", "webposture-mcp"]
    }
  }
}
```

컨테이너는 자체 파일 시스템을 가지므로 로컬 도구가 접근할 수 있는 범위가 달라집니다.

| 도구 | 컨테이너에서의 동작 |
| --- | --- |
| `list_domains`, `start_verification`, `check_verification`, `scan` | 컨테이너 밖에서와 같습니다. 볼륨이 없으면 실행할 때마다 도메인을 다시 인증해야 합니다 |
| `list_checks`, `explain_check`, `demo`, 경로를 지정하지 않은 `assess_init` | 컨테이너 밖에서와 같습니다 |
| 경로를 지정한 `inspect`, `audit`, `net_audit`, `assess_init`, 그리고 `report` | 컨테이너에 마운트하고 `WEBPOSTURE_MCP_PATHS`에 지정한 디렉터리만 읽습니다. HTML 리포트에는 쓰기 가능하게 마운트한 디렉터리가 필요합니다 |
| `root`를 지정하지 않은 `audit`, 경로를 지정하지 않은 `inspect` | `audit`는 호스트가 아닌 컨테이너의 파일 시스템을 읽으므로 그 결과는 서버에 대한 판정이 아닙니다. `inspect`는 웹 서버를 찾지 못하여 오류를 반환합니다 |
| `db_audit`, `windows_audit` | 사용할 수 없습니다. 이미지에는 데이터베이스 드라이버가 포함되지 않으며, 이미지는 Linux 이미지입니다 |

다음 명령은 호스트의 설정 디렉터리를 읽기 전용으로 마운트하고 도구가 그 디렉터리를 읽도록 허용합니다.

```bash
docker run -i --rm -v /etc/nginx:/audit/nginx:ro -e WEBPOSTURE_MCP_PATHS=/audit webposture-mcp
```

마운트한 사본을 판정할 때에는 두 가지를 고려해야 합니다. `audit`에서 파일의 소유자를 판정하는 항목은 컨테이너에 보이는 소유자를 사용합니다. 마운트가 호스트의 소유자를 유지하지 않으면 이 항목은 파일의 내용과 관계없이 "취약"으로 보고됩니다. macOS의 Docker Desktop에서는 마운트한 파일이 컨테이너 계정의 소유로 보였으며, U-15, U-16, U-19가 "취약"으로 보고되었습니다. 사본에 없는 파일이 필요한 항목은 그 파일이 없는 호스트와 같이 판정하며, 파일의 소유자와 권한을 보는 항목에서는 양호가 됩니다. 없는 파일이 호스트에 항상 있는 파일(`/etc/passwd`, `/etc/group`, 섀도 파일)인 경우에만 그 양호를 "점검 불가"로 보류합니다. 따라서 사본에는 일부 파일만이 아니라 항목이 읽는 파일을 모두 포함해야 합니다.

이미지는 빌드한 뒤 MCP 파이썬 SDK의 클라이언트로 도구를 호출하여 확인했습니다. 0.15.0으로 빌드한 이미지는 Claude Code에서도 실행했으며, 그 결과는 [한계](#한계) 절에 기재했습니다. Claude Desktop에서는 실행해 보지 않았습니다.

## 도구 설명

### `scan`

| 인자 | 의미 |
| --- | --- |
| `host` (필수) | 점검할 호스트. 예: `example.com`, `www.example.com`. URL을 입력하면 호스트만 사용합니다. IP 주소는 거부합니다 |
| `format` | `markdown`(기본값) 또는 `json` |
| `exposure` | `true`이면 노출 점검(EXP-01부터 EXP-08까지)과 영역 전송 점검(DNS-04)을 함께 실행합니다. 기본값은 `false`입니다 |
| `lang` | `ko` 또는 `en` |

결과는 리포트 본문입니다. `markdown`은 `webposture scan`이 `report.md`에 기록하는 리포트와 같으며, 항목별 결과, 취약 항목의 조치 방법, 양자내성 준비도 점수, 전송한 요청 목록을 포함합니다. `json`은 `webposture scan --format json`이 출력하는 데이터와 같으며, `schema_version`으로 형식을 식별합니다. JSON에는 조치 방법의 본문이 아니라 키가 포함되므로, 조치 방법은 `explain_check`로 확인합니다.

`exposure`를 지정하면 요청이 최대 51회 추가됩니다. 첫 페이지 밖의 정해진 경로 32개에 보내는 GET 요청과 OPTIONS 요청 2개, TRACE 요청 1개이며, PUT이나 DELETE처럼 쓰기를 수행하는 요청은 보내지 않습니다. 방화벽이나 보안 관제가 이 요청을 취약점 탐색으로 기록할 수 있으므로, 도구의 설명은 사용자가 노출 점검을 요청한 경우에만 이 인자를 지정하도록 모델에 알립니다. 같은 인자로 영역 전송 점검(DNS-04)도 실행되어, 인증한 도메인의 네임서버(최대 8개)마다 영역 전송 요청이 한 번 전송됩니다. 지정하지 않은 점검의 리포트에는 아홉 항목이 미점검으로 기재됩니다. 요청하는 경로와 판정 방법은 [점검 항목 해설: 노출](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.ko.md)에 정리했습니다.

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

### `inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit`

다섯 점검 도구는 `format` 인자를 공통으로 받습니다.

| `format` | 결과 |
| --- | --- |
| `summary`(기본값) | Markdown 본문. 결과별 항목 수, 취약·확인 필요·점검 불가 항목과 그 근거, 그 밖의 항목의 코드, 참고 사항 순으로 기재합니다 |
| `json` | 모든 항목의 전체 내용. 명령이 결과 파일(`inspection.json`, `os-audit.json`, `windows-audit.json`, `db-audit.json`, `net-audit.json`)에 기록하는 문서와 같습니다 |

그 밖의 인자는 해당 명령의 옵션과 같습니다.

| 도구 | 인자 | 비고 |
| --- | --- | --- |
| `inspect` | `nginx`, `apache`, `tomcat`, `iis`(경로) | 경로를 지정하지 않으면 이 컴퓨터의 서버를 통상 위치에서 찾고, 설치된 버전을 확인하기 위해 `nginx -v` 또는 Apache 제어 프로그램을 실행합니다. 경로를 지정하면 지정한 설정만 점검하며 프로그램을 실행하지 않습니다 |
| `audit` | `root`(경로) | `root`를 지정하지 않으면 이 컴퓨터를 `/`부터 읽으며, 1분가량 걸릴 수 있습니다. `root`는 수집한 설정 사본이 있는 디렉터리를 가리킵니다. 사본은 그 안의 `/etc/os-release`가 나타내는 운영체제(Linux 또는 Solaris)를 기준으로 판정하며, 서버가 macOS와 같은 다른 운영체제에서 실행 중이어도 같습니다. 항목이 소유자와 권한 비트를 읽으므로, 이를 위해서는 서버가 POSIX 시스템에서 실행 중이어야 합니다. 이 파일이 없는 사본은 서버가 실행 중인 컴퓨터의 운영체제를 기준으로 판정하므로 같은 운영체제에서 수집한 사본이어야 하며, 서버가 이 점검이 판정하지 않는 운영체제에서 실행 중이면 그러한 사본의 모든 항목이 "점검 불가"입니다. 호스트에 항상 있는 파일(`/etc/passwd`, `/etc/group`, 섀도 파일)이 사본에 없으면 그 파일에 근거한 양호는 "점검 불가"로 보고하며, 사본의 결과에는 사본을 판정하는 방식을 알리는 참고 문장이 포함됩니다 |
| `windows_audit` | 없음 | 서버가 Windows에서 실행 중일 때만 동작합니다. 그 밖의 환경에서는 오류 결과를 반환합니다 |
| `db_audit` | `product`(`postgres` 또는 `mysql`, 필수), `user`(필수), `host`, `port`, `dbname` | 세션을 읽기 전용으로 설정하며 SELECT, SHOW와 같이 조회만 하는 문을 실행합니다. `dbaudit` 추가 의존성이 필요합니다 |
| `net_audit` | `config`(경로, 필수), `vendor`(`cisco`) | 파일만 읽으며 장비에 접속하지 않습니다. 5MB를 넘는 파일은 거부합니다 |

요약에 포함되는 근거 줄은 모두 코드 표기로 감싸며, 제어 문자와 백틱을 제거하고 긴 줄은 잘라서 기재합니다. 항목의 설명 문장과 참고 사항은 읽은 이름이나 값을 인용할 수 있으므로, 제어 문자와 백틱을 제거하고 한 줄로 기재하여 별도의 제목이나 목록을 시작할 수 없게 합니다. 두 가지 모두 설정 파일, 호스트, 데이터베이스에서 읽은 글이므로, 서버 안내문은 이를 신뢰할 수 없는 데이터로 취급하도록 모델에 알립니다. "확인 필요"는 담당자의 판단이 필요함을, "점검 불가"는 항목을 읽지 못했음을 의미합니다. 두 결과 모두 양호도 취약도 아닙니다.

각 점검이 판정하는 범위와 담당자에게 남기는 범위는 [KISA 가이드 대응표](https://github.com/kbj804/webposture/blob/main/docs/kisa-guide.ko.md)에 정리했습니다.

### `assess_init`, `report`, `demo`

`assess_init`은 빈 확인 기록지를 YAML 본문으로 반환합니다. `result`(저장한 점검 결과)와 `inspection`(저장한 서버 설정 점검 결과)은 선택 경로 인자이며 `webposture assess init`의 옵션과 같습니다. 서버는 파일을 기록하지 않습니다. 클라이언트 또는 사용자가 본문을 저장하고, 담당자가 내용을 채운 뒤, `report`가 이를 HTML 리포트에 반영합니다.

`report`는 JSON으로 저장한 점검 결과를 읽어 리포트를 다시 생성합니다. 리포트는 그 결과를 만든 점검의 언어로 작성되며, 이 언어는 저장한 결과의 `language`에 기록되어 있습니다. `lang`은 이 언어를 바꾸지 않으며, 확인 문장과 오류 결과의 언어만 정합니다.

| 인자 | 의미 |
| --- | --- |
| `result`(필수) | 저장한 결과의 경로 |
| `format` | `markdown`(기본값)은 리포트를 본문으로 반환합니다. `html`은 리포트를 `output`에 기록하고 확인 문장을 반환합니다 |
| `output` | `html`인 경우: 생성할 `.html` 파일의 경로. 이미 있는 파일은 덮어쓰지 않습니다 |
| `baseline`, `inspection`, `assessment` | `html`인 경우: 같은 호스트의 이전 결과, 저장한 서버 설정 점검 결과, 작성한 확인 기록지. `webposture report`의 옵션과 같습니다 |

HTML 리포트는 약 130kB로, 클라이언트가 도구 결과로 받는 통상 크기를 넘습니다. 이 때문에 결과로 반환하지 않고 파일에 기록합니다.

`demo`는 `webposture demo`의 예시 리포트를 Markdown으로 반환합니다. 첫 줄에 이 리포트가 모의 응답으로 만든 예시이며 실제 사이트를 점검한 결과가 아님을 명시합니다.

## 언어

도구 이름, 도구 설명, 서버 안내문은 두 언어 모두에서 영어로 제공합니다. 이 문구는 모델이 읽는 대상이므로 JSON의 코드 값과 같이 취급합니다. 결과에 포함되는 문장(메시지, 리포트, 점검 항목 제목, 조치 방법)은 `lang`으로 지정한 언어로 작성됩니다. 다만 `report`가 저장한 결과로 생성하는 리포트는 그 결과의 언어를 유지합니다. 동시에 처리되는 호출도 각각 지정한 언어로 응답합니다.

## 보호 장치

- 소유 인증 관문: `scan`은 명령줄과 같은 관문을 호출하며, 관문은 점검할 때마다 TXT 레코드를 다시 확인합니다. 이 과정을 건너뛰는 도구나 인자는 없습니다. 인증에 사용하는 DNS 리졸버는 고정되어 있으며 인자나 환경 변수로 변경할 수 없습니다.
- 토큰: 인증 토큰은 결과에 포함되지 않습니다. 도구는 TXT 레코드 값만 반환합니다. 이 값은 토큰의 SHA-256 해시이며 DNS에 공개되는 값입니다.
- 점검 대상 서버가 보낸 문자열: 리포트에 포함되는 헤더 값, 쿠키 이름, 인증서의 이름은 점검 대상 서버가 정한 문자열입니다. 리포트는 이 값을 코드 표기로 감싸고 긴 값을 잘라서 기재하며, 서버 안내문과 `scan`의 설명은 이 값을 지시가 아닌 신뢰할 수 없는 데이터로 취급하도록 모델에 알립니다. 이 조치는 응답 헤더에 숨긴 지시문의 위험을 줄이지만 제거하지는 못하며, 결과의 사용 방식은 클라이언트와 사용자가 결정합니다.
- 네트워크 전송 미제공: 서버는 HTTP 전송을 제공하지 않으며 수신 포트를 열지 않습니다. 인증 기록과 토큰이 사용자의 컴퓨터에 있으므로, 네트워크 전송을 제공하면 제3자가 이 컴퓨터에서 점검을 실행할 수 있기 때문입니다.
- 요청 제한: 점검 1회당 연결 100회, 초당 5회의 제한은 명령줄과 같습니다. 서버는 점검을 한 번에 하나만 실행합니다. 두 번째 `scan` 호출은 첫 번째 점검이 끝날 때까지 대기합니다.
- 점검 기록: 모든 점검은 시작 전에 `~/.webposture/audit.log`에 `"via": "mcp"`와 함께 기록됩니다. 기록할 수 없는 점검은 실행하지 않습니다. 파일을 읽거나 데이터베이스에 접속하는 로컬 도구의 호출도 같은 기록에 같은 방식으로 남기며, 경로 또는 호스트·포트·데이터베이스 이름·계정을 기재합니다. 비밀번호는 기록하지 않습니다.
- 경로: 경로 인자는 먼저 해석한 뒤 `WEBPOSTURE_MCP_PATHS`에 지정된 디렉터리 안에 있는 경우에만 받습니다. 심볼릭 링크나 `..`으로 그 디렉터리를 벗어나는 경로는 거부하며, 거부 문장에는 링크가 가리키는 위치가 아니라 입력된 경로를 그대로 기재합니다. 경로를 지정한 점검은 실행 중에도 같은 범위로 제한됩니다. 설정이 포함하는 파일(nginx와 Apache의 `include` 줄, Tomcat의 애플리케이션 디렉터리, IIS의 사이트 디렉터리)과 설정 사본 안의 링크가 가리키는 파일은 허용된 디렉터리 안에 있는 경우에만 읽습니다. 그렇지 않은 파일은 읽지 않은 것으로 기재하고, 그 파일에 의존하는 항목은 "점검 불가"로 둡니다. 그러한 경로의 권한과 소유자도 읽지 않습니다. 이 제한은 점검이 읽는 범위에 적용되며 샌드박스가 아닙니다. 다른 도구가 쓸 수 있는 디렉터리는 지정하지 않는 것이 좋습니다.
- 데이터베이스: `db_audit`는 이 컴퓨터 또는 `WEBPOSTURE_MCP_DB_HOSTS`에 지정된 호스트에만 접속하며, 지정된 호스트에서는 함께 지정한 포트 또는 제품의 기본 포트에만 접속합니다. 따라서 모델이 유도되어 비밀번호를 다른 호스트나 지정된 호스트의 다른 서비스로 보내는 일이 없습니다. 이 컴퓨터에서는 모든 포트를 허용합니다. 비밀번호는 `WEBPOSTURE_DB_PASSWORD`에서 읽습니다. 이 변수를 지정하지 않으면 비밀번호를 전달하지 않으며 드라이버의 기본 동작을 따릅니다. PostgreSQL의 경우 `PGPASSWORD`, 비밀번호 파일, peer 또는 trust 인증이 이에 해당합니다. 비밀번호를 받는 인자를 가진 도구는 없으며, 서버 안내문은 대화에서 비밀번호를 요청하지 않도록 모델에 알립니다. `user`와 `dbname`은 이름만 받으므로 접속 옵션이나 URL을 담을 수 없습니다. 세션을 읽기 전용으로 설정하며, 단순 조회가 아닌 문은 전송 전에 거부합니다.
- 결과의 비밀 값: 로컬 도구는 해당 명령의 결과 객체를 그대로 반환하므로, 비밀 값은 출력이 만들어지기 전인 판정 생성 시점에 가려집니다. 장비 설정의 비밀번호, SNMP community 문자열, SNMPv3 키, URL의 인증 정보, 이름에 `password`, `secret`, `token`, `key` 등의 단어가 포함된 설정의 값이 이에 해당합니다. 섀도 파일의 내용과 데이터베이스의 비밀번호 해시는 읽지 않습니다. 가림 처리는 비밀 값이 놓이는 알려진 위치를 대상으로 하는 안전망이며, 명령줄과 마찬가지로 보증은 아닙니다.
- 파일: 서버는 인증 기록과 점검 기록을 기록합니다. `format`이 `html`인 `report`는 허용된 디렉터리 안에 `output`으로 지정한 파일 하나를 생성하며, 이미 있는 파일은 교체하지 않습니다. 그 밖의 파일은 기록하지 않습니다.
- 도구 주석: `list_domains`, `list_checks`, `explain_check`, `demo`, `inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit`, `assess_init`은 읽기 전용으로 표시되어 있습니다. `start_verification`, `check_verification`, `scan`, `report`는 읽기 전용이 아니므로, 부작용이 있는 도구의 실행 전에 확인을 요청하는 클라이언트는 점검 전과 리포트 파일 기록 전에 확인을 요청합니다. 확인 요청 여부는 클라이언트가 결정합니다.

## 한계

- 서버는 도구만 제공합니다. MCP 리소스와 프롬프트는 제공하지 않습니다.
- `--fail-under`에 해당하는 기능은 없습니다. CI의 기준 판정은 명령줄에서 수행합니다.
- 시작된 점검은 클라이언트가 호출을 취소해도 끝까지 실행됩니다. 로컬 점검도 같습니다.
- `db_audit`는 PostgreSQL과 MySQL을, `net_audit`는 Cisco IOS를 판정하며 이는 명령줄과 같습니다. `db_audit`는 비밀번호 입력을 요청하지 않습니다.
- `demo`는 Markdown만 반환하며, `report`는 HTML을 결과로 반환하지 않습니다. 예시 리포트의 JSON과 HTML 형식은 `webposture demo`로 확인할 수 있습니다.
- 서버는 MCP 파이썬 SDK의 클라이언트를 사용하여 프로세스 내부와 표준 입출력 두 가지 방식으로 테스트했습니다(`tests/unit/test_mcp_server.py`, `tests/unit/test_mcp_local.py`). 로컬 도구는 테스트용으로 준비한 설정 파일, 파일 트리, 데이터베이스 응답으로 테스트했습니다. Windows에서의 `windows_audit`는 서버를 통해 실행해 보지 않았습니다. 실행 중인 데이터베이스에 대한 `db_audit`는 아래의 2027년 1월 2일 실행에서만 서버를 통해 실행했으며, 대상은 PostgreSQL이고 MySQL은 포함하지 않습니다.
- 0.15.0을 2027년 1월 1일에 macOS의 Claude Code 2.1.358에서 실행했습니다. [Claude Code](#claude-code) 절의 명령에 `WEBPOSTURE_MCP_PATHS`와 `WEBPOSTURE_HOME`을 지정하여 서버를 추가하고, 비대화형 실행(`claude -p`)에서 확인용으로 작성한 파일로 도구 14개를 모두 호출했습니다. 12개 도구는 예상한 결과 또는 예상한 거부를 반환했습니다. `list_domains`, `list_checks`, `explain_check`, `demo`, `assess_init`, `start_verification`, `check_verification`, `scan`(인증하지 않은 도메인을 거부), `inspect`(지정된 디렉터리 안의 설정을 판정하고 그 밖의 경로를 거부), `net_audit`(확인용으로 작성한 비밀 값이 결과에 나타나지 않음), `report`(Markdown 반환, HTML은 새 파일로 기록), `windows_audit`(Windows가 아니므로 오류 결과)가 이에 해당합니다. `audit`는 Linux 설정 사본을 지정하여 호출했으나, 서버가 macOS에서 실행 중이었으므로 모든 항목을 "점검 불가"로 반환했습니다. `db_audit`는 지정되지 않은 호스트를 거부했으며, 서버를 `dbaudit` 추가 의존성 없이 실행했으므로 이 컴퓨터에 대한 접속은 이루어지지 않았습니다.
- `audit`와 `db_audit`를 확인하기 위하여 0.15.0을 2027년 1월 2일에 macOS의 Claude Code 2.1.358에서 다시 실행했습니다. 비대화형 실행(`claude -p`)에서 설정 파일(`--mcp-config`와 `--strict-mcp-config`)로 서버 두 개를 불러왔습니다. 하나는 [컨테이너에서 실행](#컨테이너에서-실행) 절의 이미지를 0.15.0의 소스로 빌드하고 확인용으로 작성한 Linux 설정 사본을 읽기 전용으로 마운트한 것이며, 다른 하나는 `uvx --python 3.13 --from "webposture[mcp,dbaudit]" webposture mcp`로 실행한 서버입니다. `root`에 마운트한 사본을 지정한 `audit`는 67개 항목을 모두 판정했으며("취약" 10, "확인 필요" 13, 양호 44), 확인용으로 사본에 넣은 설정인 SSH의 root 로그인 허용, 비밀번호 최대 사용 기간, UID가 0인 두 번째 계정, 같은 UID를 쓰는 계정을 "취약"으로 보고했습니다. `root`를 지정하지 않은 `audit`는 컨테이너의 파일 시스템을 판정했습니다("취약" 5, "확인 필요" 16, "점검 불가" 1, 양호 45). `db_audit`는 이 실행을 위하여 시작했고 자체 데이터가 없는 PostgreSQL 17 서버를 대상으로 호출했으며, 요약("취약" 1, "확인 필요" 9, 양호 2, 해당 없음 14)과 JSON 형식의 결과를 반환했습니다. 이 실행에 사용한 비밀번호는 결과, 점검 기록, 데이터베이스의 로그 어디에도 나타나지 않았습니다. 닫힌 포트에 대한 호출은 접속 실패를 반환했습니다.
- 사본을 그 사본의 운영체제 기준으로 판정하는 동작과, 호스트에 항상 있는 파일이 사본에 없을 때 양호를 보류하는 동작은 0.16.0에서 추가했습니다. 이 동작은 Linux에서 테스트용으로 작성한 파일 트리와 점검에 지정한 다른 운영체제 이름으로 테스트했습니다. 릴리스 전에 macOS에서 소스로 명령줄을 실행하여, 확인용으로 작성한 Linux 설정 사본으로 확인했습니다. 사본은 Linux 기준으로 판정되었고("취약" 10, "확인 필요" 13, "점검 불가" 1, 양호 43), 사본에 `/etc/shadow`가 없으므로 U-18은 "점검 불가"였으며, 같은 사본에서 `/etc/os-release`를 제거하면 67개 항목이 모두 "점검 불가"였습니다. 릴리스 후인 2027년 1월 2일에는 `uvx --python 3.13 --from "webposture[mcp]==0.16.0" webposture mcp`로 실행한 서버를 사용하여, macOS의 Claude Code 2.1.358에서 0.16.0의 MCP 도구 `audit`를 같은 두 사본으로 호출했습니다. 두 호출 모두 명령줄과 같은 판정을 반환했으며, 두 결과의 `hostname`은 빈 값이었습니다.
- Claude Code에서 실행해 보지 않은 것은 인증한 도메인의 점검, 운영 중인 서버에서의 `audit`, MySQL 또는 운영 중인 데이터베이스에 대한 `db_audit`, Windows에서의 `windows_audit`, 대화형 화면입니다. Claude Desktop에서는 서버를 실행해 보지 않았습니다.
