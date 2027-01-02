[English](kisa-guide.md) | 한국어

# KISA 가이드 항목 다루기

KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026)의 웹 관련 항목은 47개입니다(웹 서비스 26개, Web Application 21개). webposture는 이 47개 항목을 네 가지 방법으로 다룹니다. 이 문서는 항목마다 어떤 방법으로 무엇을 확인하는지, 그리고 확인하지 못하는 것이 무엇인지를 기술합니다.

## 네 가지 방법

| 방법 | 명령 | 항목 수 | 판정 주체 |
| --- | --- | --- | --- |
| 외부 점검 | `webposture scan --exposure` | 13 | webposture가 사이트의 응답으로 판정합니다. |
| 능동 점검 | `webposture scan --active` | 최대 5 | webposture가 소유를 인증한 도메인에 무해한 표시값을 보내 응답의 신호로 판정합니다. 기본값은 꺼짐입니다. SF(서버사이드 요청 위조)는 "점검 불가"로 둡니다. |
| 서버 설정 점검 | `webposture inspect` | 19 | webposture가 서버의 설정 파일, 파일 권한, 실행 계정으로 판정합니다. 운영자의 판단이 필요한 부분은 "확인 필요"로 남깁니다. |
| 담당자 확인 | `webposture assess init` | 10 | 담당자가 확인하고 확인 기록지에 결과와 근거를 기록합니다. webposture는 기록을 리포트에 싣습니다. 서버 설정 점검에서 "확인 필요"로 남은 항목에 대한 담당자의 결론도 확인 기록지에 기록합니다. |

네 방법의 결과는 HTML 리포트의 "KISA 가이드 항목별 결과"에 함께 실리며, 47개 항목의 판정 현황이 표로 제시됩니다.

능동 점검은 조작한 입력을 무해하게 유지하여 보냅니다. 작은따옴표, 동작하지 않는 표시값, 상위 경로 표기, 무해한 수식을 GET으로 사이트가 드러내는 입력(홈 페이지와 거기서 링크된 같은 호스트 페이지 몇 개)에 넣고 응답의 신호를 봅니다. 요청한 경우에만(`--active`), 소유를 인증한 도메인에만 실행하며, 파괴적이거나 상태를 바꾸는 요청은 보내지 않고, 로그인하지 않으며, 응답 본문을 저장하지 않습니다. 능동 시험이 필요한 Web Application 항목 15개 가운데 5개(SI, XS, FD, SF, CI)를 이 방법이 그 점검의 한계 안에서 다루고, 나머지 10개는 로그인한 계정과 권한을 받은 진단자가 수행하여 그 결과를 확인 기록지에 기록합니다.

## 실행 순서

```bash
# 1. 외부 점검(--active를 더하면 인증한 도메인에 능동 점검도 실행합니다).
webposture scan www.example.com --exposure --active --format json -o result.json

# 2. 서버 설정 점검: 웹 서버에 로그인하여 실행합니다.
sudo webposture inspect -o inspection.json

# 3. 확인 기록지 생성: 외부 점검이 직접 판정하지 못한 항목이 실립니다.
webposture assess init --result result.json --inspection inspection.json

# 4. 기록지를 채운 뒤 리포트를 생성합니다.
webposture report result.json --inspection inspection.json --assessment assessment.yaml
```

2단계와 3단계는 각각 생략할 수 있습니다. 생략한 방법이 다루는 항목은 리포트에 판정하지 않은 항목으로 남습니다. 3단계의 확인 기록지에는 서버 설정 점검 대상 19개 항목도 실리며, 담당자가 확인 필요 항목을 확정할 수 있도록 항목마다 서버 설정 점검의 결과가 참고용으로 기재됩니다.

## 서버 설정 점검

`webposture inspect`는 실행한 서버에 있는 Nginx, Apache HTTP Server, Tomcat, IIS의 설정을 읽어 가이드의 서버 설정 항목 19개를 판정합니다.

- 설정 파일을 읽고 파일의 권한과 소유자를 조회하며, `/proc`에서 실행 중인 서버 프로세스의 계정을 확인합니다. 버전을 확인하기 위하여 `nginx -v`, `apache2 -v`(또는 `httpd -v`)를 실행하고, Tomcat은 `lib/catalina.jar`를 읽습니다. Tomcat의 기동 계정을 확인하기 위하여 systemd 유닛 파일을 읽습니다.
- 네트워크 요청을 보내지 않으며 서버의 어떤 파일도 변경하지 않습니다.
- 도메인을 점검하는 명령이 아니므로 소유 인증을 사용하지 않습니다. 이 명령을 실행하려면 그 서버의 설정 파일을 읽을 권한이 있어야 합니다. 점검한 서버가 리포트의 도메인을 서비스하는 서버인지는 webposture가 확인하지 않으며, 리포트에 그 사실을 표기합니다.
- 설정 파일을 읽을 수 있는 계정으로 실행해야 합니다. 읽지 못한 설정은 "점검 불가"로 판정합니다. 일부만 읽은 경우(목록을 볼 수 없는 포함 디렉터리, 값이 없는 변수가 들어 있는 포함 경로, Apache의 매크로, 해석할 수 없는 Tomcat 파일)에는 그 부분이 바꿀 수 있는 항목의 양호 판정과 해당 없음 판정을 "점검 불가"로 보류하고, 읽지 못한 부분을 결과에 기재합니다. 실행 계정에 조회 권한이 없는 파일이나 디렉터리도 그것이 필요한 항목에서 같은 방식으로 처리합니다. 읽은 부분에서 발견한 취약 판정은 그대로 유지합니다.
- 비밀번호는 결과에 기록하지 않습니다. Tomcat 관리자 비밀번호는 복잡도 기준의 충족 여부만 기록하고, DB 연결은 리소스나 Realm의 이름과 종류만 기록합니다. 근거로 기록하는 설정 줄에서는 다음을 가립니다. URL의 계정 정보, URL의 쿼리 문자열, 이름에 `secret`, `password`, `token`, `key` 등이 들어 있는 항목에 주어진 값(`=` 뒤, 명령줄 옵션 뒤, 대문자 이름 뒤), 재작성 규칙이 환경 변수에 넣는 값, 로그를 넘겨받는 프로그램의 인수입니다. 그 밖의 값은 설정에 적힌 대로 기록되므로, 결과 파일을 전달하기 전에 내용을 확인하십시오.
- 결과의 문장은 실행할 때의 언어(`--lang`)로 저장됩니다. 리포트에 함께 실으려면 점검 결과와 같은 언어로 실행합니다.

### 읽는 파일

| 서버 | 찾는 위치 | 읽는 파일 |
| --- | --- | --- |
| Nginx | `/etc/nginx/nginx.conf`, `/usr/local/nginx/conf/nginx.conf` 등. `--nginx`로 지정할 수 있습니다. | `nginx.conf`와 `include`로 포함된 파일 |
| Apache | `/etc/apache2/apache2.conf`, `/etc/httpd/conf/httpd.conf` 등. `--apache`로 지정할 수 있습니다. | 주 설정 파일, `Include`와 `IncludeOptional`로 포함된 파일, 같은 디렉터리의 `envvars` |
| Tomcat | `CATALINA_BASE`, `CATALINA_HOME`, `/opt/tomcat` 등. `--tomcat`으로 지정할 수 있습니다. | `conf/server.xml`, `conf/web.xml`, `conf/context.xml`, 설정이 가리키는 계정 파일(기본값 `conf/tomcat-users.xml`), 호스트별 Context 파일(`xmlBase`로 지정한 위치 포함), 풀려 있는 각 애플리케이션(Context가 `docBase`로 가리키는 것 포함)의 `WEB-INF/web.xml`과 `META-INF/context.xml`, 버전 확인을 위한 `lib/catalina.jar`, Tomcat의 systemd 유닛 파일과 드롭인 파일 |
| IIS | `C:\Windows\System32\inetsrv\config\applicationHost.config` 등. `--iis`로 지정할 수 있습니다(파일 또는 그 파일이 든 디렉터리). | `applicationHost.config`, 그리고 각 사이트의 `web.config`를 사이트의 실제 경로와 지정한 디렉터리에서 읽음. IIS는 Windows에서만 동작하지만, 점검은 어느 플랫폼에서든 이 파일들을 읽음 |

`--no-detect`를 지정하면 경로를 지정한 서버만 점검합니다. 결과는 `inspection.json`(또는 `-o`로 지정한 파일)에 JSON으로 저장되고, 화면에는 항목별 결과와 조치가 필요한 항목의 근거가 출력됩니다. 취약으로 판정된 항목이 있어도 종료 코드는 0입니다. 점검할 서버 설정을 찾지 못한 경우와 `--nginx`, `--apache`, `--tomcat`으로 지정한 경로에 설정 파일이 없는 경우에는 3입니다.

### 판정 값

| 값 | JSON 코드 | 의미 |
| --- | --- | --- |
| 양호 | `pass` | 설정이 가이드의 판단 기준을 충족합니다. 점검한 범위에서의 양호입니다. |
| 취약 | `fail` | 설정이 가이드의 판단 기준을 충족하지 않습니다. 근거가 된 설정 줄이나 파일 권한이 함께 기록됩니다. |
| 확인 필요 | `review` | 설정은 읽었으나 필요 여부처럼 운영자만 판단할 수 있는 부분이 남았습니다. 판단에 필요한 설정이 근거로 기록됩니다. |
| 해당 없음 | `not_applicable` | 가이드가 그 서버를 항목의 대상으로 두지 않거나, 항목이 다루는 기능을 사용하지 않습니다. |
| 점검 불가 | `unknown` | 설정 또는 그 항목이 의존하는 일부를 읽지 못했거나, 판정에 필요한 파일을 찾지 못했습니다. |

서버가 여러 개이면 항목의 결과는 서버별 결과 가운데 가장 나쁜 값입니다(취약, 확인 필요, 점검 불가, 양호, 해당 없음 순).

### 항목별 판정 기준

가이드가 항목의 대상으로 두지 않는 서버는 "대상 아님"으로 표기했습니다. 가이드의 대상 가운데 JEUS와 WebtoB는 아직 점검하지 않습니다("판정의 한계" 참고).

| 항목 | 가이드 중요도 | Nginx | Apache | Tomcat | IIS |
| --- | --- | --- | --- | --- | --- |
| WEB-01 Default 관리자 계정명 변경 | 상 | 대상 아님 | 대상 아님 | 관리자 역할(`manager-*`, `admin-*`)을 직접 또는 그룹으로 받은 계정의 이름이 `tomcat`, `admin` 같은 기본값이면 취약. 그런 계정이 없으면 양호. 계정은 설정이 가리키는 계정 파일에서 읽음 | 대상 아님 |
| WEB-02 취약한 비밀번호 사용 제한 | 상 | 대상 아님 | 대상 아님 | 관리자 비밀번호가 평문이고 복잡도 기준에 못 미치면 취약. 계정 파일을 읽는 Realm이 다이제스트로 저장하는 경우 알고리즘이 SHA-256보다 약하거나, 저장된 값이 다이제스트 형식이 아니면 취약 | IIS 관리자 계정과 비밀번호는 Windows 계정 정책과 IIS 관리자 사용자 저장소(administration.config)에 있어 이 파일로는 확인 불가. 확인 필요 |
| WEB-03 비밀번호 파일 권한 관리 | 상 | 대상 아님 | 대상 아님 | 설정이 가리키는 계정 파일(기본값 `conf/tomcat-users.xml`)의 권한이 600보다 넓으면 취약 | IIS 관리자 사용자 저장소의 접근 권한은 NTFS 권한에 있어 확인 불가. 확인 필요 |
| WEB-05 지정하지 않은 CGI/ISAPI 실행 제한 | 상 | `fastcgi_pass`, `scgi_pass`, `uwsgi_pass`가 있으면 확인 필요 | CGI 모듈을 로드한 경우: `ExecCGI`가 서버 전체, 가상 호스트 전체, `DocumentRoot`를 포함하는 디렉터리(와일드카드 포함)에 허용되어 있거나, `ScriptAlias /` 또는 모든 경로에 해당하는 `ScriptAliasMatch`가 있으면 취약. 적용 범위를 설정만으로 정할 수 없는 구역(`<Files>`, `<If>`, 패턴 구역)에 허용되어 있으면 확인 필요. 지정한 디렉터리로 한정되어 있으면 양호 | CGI 서블릿이 매핑되어 있으면 확인 필요. `conf/web.xml`에 선언하고 애플리케이션에서 매핑한 경우 포함 | `isapiCgiRestriction`의 `notListedIsapisAllowed` 또는 `notListedCgisAllowed`가 `true`이면 취약. 둘 다 기본값이 false(미등록 모듈 차단)이므로 그 외에는 양호 |
| WEB-06 웹 서비스 상위 디렉터리 접근 제한 설정 | 상 | `location` 경로는 `/`로 끝나지 않는데 `alias`는 `/`로 끝나면 취약. 그 밖에는 확인 필요 | 확인 필요(`AllowOverride`와 인증 설정을 근거로 제시) | `allowLinking="true"`가 있으면 취약 | `requestFiltering`에 `allowDoubleEscaping="true"`가 있으면 취약. 기본값이 false이므로 그 외에는 양호 |
| WEB-08 웹 서비스 파일 업로드 및 다운로드 용량 제한 | 하 | `client_max_body_size 0`이면 취약. 지정하지 않으면 기본값 1m이 적용되어 양호 | `LimitRequestBody`가 0인 설정이 하나라도 있으면 취약. 서버 전체에 적용되는 제한(최상위 또는 모든 가상 호스트)이 없거나, `AllowOverride All`이 `.htaccess` 파일에서 이를 바꾸도록 허용하면 확인 필요 | `maxPostSize`가 음수이면 취약. 0이거나 숫자가 아니면 확인 필요. 지정하지 않으면 기본값 2MiB가 적용되어 양호 | `requestFiltering`의 `requestLimits maxAllowedContentLength`가 설정되어 있으면 양호. 설정이 없으면 기본값(30,000,000바이트)이 적용되므로 확인 필요 |
| WEB-09 웹 서비스 프로세스 권한 제한 | 상 | `user root`(또는 `0`)이거나 worker 프로세스가 root이면 취약 | `User root`(또는 `#0`)이거나 모든 프로세스가 root이면 취약 | 실행 중인 프로세스가 root이거나, systemd 유닛(드롭인 파일 포함)에 `User=`가 없거나 root이면 취약. 둘 다 찾지 못하면 확인 필요 | 응용 프로그램 풀이 `LocalSystem`으로 실행되면 취약. 지정 계정(`SpecificUser`)으로 실행되면 그 권한이 파일에 없으므로 확인 필요. 그 외에는 양호 |
| WEB-10 불필요한 프록시 설정 제한 | 상 | `proxy_pass`가 있으면 확인 필요 | `ProxyRequests On`이면 취약. `ProxyPass`, `P` 플래그가 있는 `RewriteRule`, `SetHandler "proxy:..."`가 있거나, `AllowOverride`(`All`, `FileInfo`)가 `.htaccess` 파일에서 이를 추가하도록 허용하면 확인 필요 | Connector에 `proxyName`, `proxyPort`가 있으면 확인 필요 | ARR `proxy`가 켜져 있으면 확인 필요. 그 외에는 양호 |
| WEB-11 웹 서비스 경로 설정 | 중 | `root`가 설치 시 기본 경로(설치 위치의 `html` 디렉터리 포함)나 시스템 디렉터리이면 취약. `root`가 없어 기본 경로의 파일을 제공할 수 있는 server가 있으면 확인 필요. 파일을 직접 제공하는 server가 없으면 양호 | `DocumentRoot`(상대 경로는 `ServerRoot` 기준)가 설치 시 기본 경로나 시스템 디렉터리이면 취약. `DocumentRoot`가 없으면 확인 필요 | 문서·예제 애플리케이션(`docs`, `examples`)이 남아 있으면 취약. `appBase`가 기본값이고 루트 애플리케이션(`server.xml`의 `path=""` 또는 `ROOT.xml`)에 별도의 `docBase`가 없으면 확인 필요 | 기본 경로(`inetpub\wwwroot`)에서 제공하는 사이트가 있거나 사이트 실제 경로를 찾지 못하면 확인 필요. 모든 사이트가 별도 경로에서 제공되면 양호 |
| WEB-12 웹 서비스 링크 사용 금지 | 중 | `disable_symlinks`가 `on`이나 `if_not_owner`가 아닌 server가 있으면 취약 | `Options`가 `FollowSymLinks`를 켜거나, 모든 사이트에 적용되도록(최상위 또는 최상위의 `<Directory />`에서) `Options`를 다시 정하지 않으면 취약. `AllowOverride`나 `AllowOverrideList`가 `.htaccess` 파일에서 `Options`를 바꾸도록 허용하면 확인 필요 | `allowLinking="true"`가 있으면 취약 | IIS에는 심볼릭 링크를 따라가는 설정이 없어 확인 불가(정션 등은 Windows 사안). 확인 필요 |
| WEB-13 웹 서비스 설정 파일 노출 제한 | 상 | 대상 아님 | 대상 아님 | DB 연결(데이터 소스 `Resource` 또는 DB에 직접 연결하는 `Realm`)이 있는 설정 파일의 권한이 600보다 넓으면 취약 | 요청 필터링이 약화되어 `web.config`나 숨김 경로(`bin`, `App_Data`)가 노출될 수 있으면 취약(거부 확장자를 다시 허용하거나 제거, 숨김 경로 제거). 기본값은 차단하므로 그 외에는 양호 |
| WEB-14 웹 서비스 경로 내 파일의 접근 통제 | 상 | 설정 파일, 설정 디렉터리, `root` 경로에 일반 사용자(other) 권한이 있으면 취약. `root`가 상대 경로이거나 변수가 들어 있거나 없는 디렉터리이면 점검 불가 | 설정 파일, 설정 디렉터리, `DocumentRoot`에 일반 사용자 권한이 있으면 취약. `DocumentRoot` 디렉터리를 찾지 못하면 점검 불가 | `conf` 디렉터리와 그 안의 파일, `appBase`에 일반 사용자 권한이 있으면 취약 | 웹 경로 파일의 접근 권한은 NTFS 권한에 있어 확인 불가. 확인 필요 |
| WEB-15 웹 서비스의 불필요한 스크립트 매핑 제거 | 상 | 대상 아님 | 대상 아님 | `conf/web.xml`에 `invoker` 매핑이 있으면 취약. `default`, `jsp` 외의 매핑이 있으면 확인 필요 | 서비스가 쓰지 않을 수 있는 확장자(`.printer`, `.htr` 등) 핸들러 매핑이 있으면 확인 필요. 그 외에는 양호 |
| WEB-17 웹 서비스 가상 디렉토리 삭제 | 중 | `alias`가 있으면 확인 필요 | `Alias`, `ScriptAlias`가 있으면 확인 필요 | `docBase`를 지정하거나 `PreResources`, `PostResources`, `JarResources`로 경로를 연결한 Context가 있으면 확인 필요 | 대상 아님 |
| WEB-19 웹 서비스 SSI(Server Side Includes) 사용 제한 | 중 | `ssi on`이 있으면 취약 | `Options`에 `Includes`가 있고 `mod_include`를 로드하면 취약. `mod_include`를 로드한 상태에서 `AllowOverride`나 `AllowOverrideList`가 `.htaccess` 파일에서 `Options`를 바꾸도록 허용하면 확인 필요 | SSI 서블릿이나 필터가 매핑되어 있으면 취약. `conf/web.xml`에 선언하고 애플리케이션에서 매핑한 경우 포함 | SSI 핸들러(`.stm`, `.shtm`) 매핑이 있으면 확인 필요. 그 외에는 양호 |
| WEB-23 LDAP 알고리즘 적절하게 구성 | 중 | 대상 아님 | 대상 아님 | `JNDIRealm`의 다이제스트 알고리즘이 SHA-256보다 약하면 취약. `JNDIRealm`에 알고리즘 설정이 없으면 확인 필요. `JNDIRealm`을 쓰지 않으면 해당 없음 | 대상 아님 |
| WEB-24 별도의 업로드 경로 사용 및 권한 설정 | 중 | 확인 필요(업로드로 보이는 `location`을 근거로 제시) | 확인 필요(업로드로 보이는 디렉터리 설정을 근거로 제시) | 확인 필요(`multipart-config`의 저장 위치를 근거로 제시) | 업로드 경로와 권한은 애플리케이션 설정과 NTFS 권한에 있어 확인 불가. 확인 필요 |
| WEB-25 주기적 보안 패치 및 벤더 권고사항 적용 | 상 | 확인 필요(설치 버전을 근거로 제시) | 확인 필요(설치 버전을 근거로 제시) | 확인 필요(`catalina.jar`의 버전을 근거로 제시) | 보안 패치 적용 여부는 설정 파일로 판정 불가. 확인 필요 |
| WEB-26 로그 디렉터리 및 파일 권한 설정 | 중 | `access_log`, `error_log`의 파일과 디렉터리에 일반 사용자 권한이 있으면 취약 | `ErrorLog`(지정하지 않으면 기본 위치 `logs/error_log`), `CustomLog`의 파일과 디렉터리에 일반 사용자 권한이 있으면 취약 | `logs` 디렉터리, `AccessLogValve`의 디렉터리와 그 안의 파일에 일반 사용자 권한이 있으면 취약 | 사이트의 `logFile` 디렉터리가 설정되어 있으면 확인 필요. 사이트 로그 설정이 없으면 확인 불가 |
 --- |
비밀번호 복잡도 기준은 가이드의 기준을 따릅니다. 8자 이상이면서 영문 대문자, 소문자, 숫자, 특수문자 가운데 3종류 이상이거나, 10자 이상이면서 2종류 이상이어야 합니다. 계정명이 들어 있거나, 같은 문자나 연속된 문자가 4자 이상 이어지거나, 널리 알려진 기본 비밀번호이면 기준에 못 미치는 것으로 봅니다.

### 판정의 한계

- "확인 필요"는 양호도 취약도 아닙니다. WEB-24(업로드 경로)와 WEB-25(패치 적용)는 설정 파일만으로 판정할 수 없어 항상 확인 필요입니다. Nginx와 Apache의 WEB-06은 접근을 제한할 디렉터리를 운영자가 정해야 하므로, 취약이 발견되지 않으면 확인 필요입니다. 이 항목들은 확인 기록지에 결과를 기록하면 리포트에 담당자 확인으로 실립니다.
- 가이드의 사례를 그대로 적용하면 대부분의 기본 설치가 취약으로 판정됩니다. 예를 들어 배포판 패키지의 설정 파일은 권한이 644이므로 WEB-14가 취약이고, Nginx의 `disable_symlinks`는 기본값이 off이므로 WEB-12가 취약입니다. 판정은 가이드의 판단 기준과 조치 사례를 따른 것이며, 조직의 기준에 따라 예외로 처리할 항목은 확인 기록지에 근거와 함께 기록합니다.
- Apache의 `<IfModule>`, `<IfDefine>` 같은 조건 구역은 조건을 평가하지 않고 그 안의 설정을 적용되는 것으로 읽습니다. `Options`의 상속은 구역별로 계산하지 않고, `FollowSymLinks`나 `Includes`를 켜는 지시어가 하나라도 있는지로 판정합니다. `.htaccess` 파일은 읽지 않으며, `AllowOverride`나 `AllowOverrideList`가 `.htaccess`에서 항목이 다루는 설정을 바꾸도록 허용하면 WEB-05, WEB-08, WEB-10, WEB-12, WEB-19의 양호 판정은 "확인 필요"가 됩니다. `<Macro>`의 본문은 읽지 않으며, `Use`로 매크로를 사용하는 설정에서는 양호 판정을 "점검 불가"로 보류합니다.
- 정적으로 컴파일된 Apache 모듈은 `LoadModule`에 나타나지 않습니다. `LoadModule`이 하나도 없는 설정에서는 CGI와 SSI 모듈이 있을 수 있는 것으로 봅니다. `LoadModule`을 사용하는 설정에서는 거기에 없는 모듈을 적재되지 않은 것으로 보므로, 적재형 모듈과 함께 정적으로 컴파일해 넣은 CGI·SSI 모듈은 감지하지 못하여 WEB-05나 WEB-15가 양호로 나올 수 있습니다. 가이드가 대상으로 두는 주요 배포판에서는 이 모듈들이 적재형입니다.
- WEB-26은 로그 파일이나 디렉터리를 찾지 못한 경우, 그리고 설정만으로 위치를 알 수 없는 로그가 있는 경우에 점검 불가로 판정합니다. 상대 경로, 변수가 들어 있는 경로, 지정하지 않은 `access_log`나 `error_log`(Nginx), 프로그램으로 넘기는 로그와 찾지 못한 기본 에러 로그(Apache), 확인하는 한도(5,000개)를 넘는 로그 파일(Tomcat)이 이에 해당합니다. 확인한 파일에서 발견한 취약 판정은 그대로 유지합니다.
- 값이 없는 변수가 있으면 양호 판정을 보류합니다. Apache에서 `User`와 로그 지시어의 `${VAR}`는 해당 항목이 처리하고, 그 밖의 지시어에 있으면 모든 양호 판정이 "점검 불가"가 됩니다. Tomcat에서는 `${catalina.base}`와 `${catalina.home}`을 채워 읽고, 그 밖의 속성이 들어 있는 경로는 읽지 못한 것으로 처리합니다.
- Tomcat의 XML 파일에 엔티티 정의가 있으면 읽지 않습니다. DTD의 이름만 적은 문서 형식 선언은 허용합니다. EUC-KR처럼 파서가 지원하지 않는 인코딩의 파일도 읽지 못합니다. `conf/server.xml`이 그런 파일이면 Tomcat 항목 전체가 점검 불가이고, 그 밖의 파일이면 그 파일이 결정하는 항목만 점검 불가입니다. 풀리지 않은 WAR 파일로 남아 있는 애플리케이션은 읽지 않으며 같은 방식으로 처리합니다.
- 애플리케이션이 자체 설정 파일에 두는 DB 접속 정보, 업로드 경로, 인증 설정은 읽지 않습니다.
- 파일 권한은 POSIX 권한 비트로만 판정합니다. ACL과 SELinux 설정은 반영하지 않으며, Windows에서는 권한 항목을 점검 불가로 판정합니다.
- IIS는 사이트의 `web.config`가 서버 전체 `system.webServer` 설정을 재정의할 수 있습니다. 점검은 각 사이트의 `web.config`를 사이트의 실제 경로에서, 그리고 지정한 디렉터리 아래에서 읽습니다. 사이트는 자신의 `web.config`를 읽었을 때에만 "확인됨"으로 간주하며, 지정한 디렉터리 아래에서 찾은 `web.config`는 설정을 읽어 약화된 부분은 잡아내지만 어느 사이트의 것인지는 연결하지 못합니다. 어떤 사이트가 확인되지 않으면(실 서버에서는 사이트 경로가 다른 곳에 있어 보통 그러하며, 실제 경로가 해석되지 않을 때도 마찬가지입니다) 사이트가 재정의할 수 있는 항목(WEB-06, WEB-08, WEB-10, WEB-13, WEB-15, WEB-19)의 서버 전체 양호 판정은 양호가 아니라 확인 필요로 보고합니다. 여러 IIS 항목은 Windows 파일 권한이나 IIS 관리자 계정에 달려 있어 이 파일에 없으므로 항상 확인 필요입니다(WEB-02, WEB-03, WEB-12, WEB-14, WEB-24). 문서 형식(DTD)을 선언한 `applicationHost.config`나 `web.config`는 읽지 않으므로 엔티티 기반 공격은 들어올 수 없습니다. IIS 판정은 테스트용 설정과 IIS 설정 레퍼런스의 문서화된 기본값으로 확인했으며, 실행 중인 IIS 서버에서는 확인하지 않았습니다.
- IIS의 WEB-25는 버전을 근거로 제시하지 않고 "확인 필요"로 판정합니다. `applicationHost.config`와 `web.config`에는 설치된 업데이트가 기록되지 않기 때문입니다. ASP.NET 애플리케이션을 운영하는 서버는 Windows와 IIS의 업데이트와 함께 .NET Framework의 보안 업데이트도 확인해야 합니다. Microsoft가 2026년 12월 8일에 업데이트를 배포한 CVE-2026-142748이 그 이유를 보여 줍니다. 이 취약점은 .NET Framework 3.5와 4.x의 ASP.NET 런타임 컴파일 과정에 있는 결함으로, 로그인하지 않은 사용자의 요청으로 코드가 실행될 수 있고, .NET Framework의 보안 업데이트로 수정되며, Microsoft와 Rapid7, Unit 42는 2026년 12월부터 실제 공격에 악용되고 있다고 보고했습니다. Microsoft의 2026년 12월 11일 안내에 따르면, 업데이트 후에는 IIS를 다시 시작하거나 애플리케이션 풀을 재활용하는 것으로는 충분하지 않고 서버를 다시 시작해야 하며, 침해가 의심되거나 확인된 서버는 ASP.NET 머신 키를 교체해야 합니다. 패치만으로는 탈취된 키로 얻은 접근이 제거되지 않기 때문입니다. Rapid7과 Unit 42는 공격자가 침입한 서버에서 머신 키를 수집한 사례를 보고했으며, Unit 42는 이에 더하여 머신 키의 교체를 권고합니다. webposture는 설치된 .NET Framework의 빌드와 머신 키를 읽지 않으며, Windows 점검도 패치 항목(W-38)을 "확인 필요"로 남기므로, 이 사항은 운영자가 Microsoft의 공지로 확인하여 확인 기록지에 기록합니다.
- Nginx, Apache HTTP Server, Tomcat, IIS 이외의 서버는 설정을 읽지 않습니다. LiteSpeed Web Server와 OpenLiteSpeed가 이에 해당합니다. LiteSpeed Web Server는 Apache 설정 파일과 `.htaccess`에 적은 Apache 형식의 지시어를 사용하므로, 그런 서버에서 "읽는 파일"의 위치에 Apache 설정 파일이 있으면 점검은 그 파일을 Apache HTTP Server의 설정으로 판정합니다. 이 판정은 Apache HTTP Server의 동작과 기본값을 기준으로 한 것이며, LiteSpeed가 각 지시어를 같은 방식으로 처리하는지는 확인하지 않았습니다. LiteSpeed의 자체 설정은 읽지 않으므로, 이 서버의 항목은 확인 기록지로 기록합니다.
- JEUS와 WebtoB는 아직 점검하지 않습니다. 설정 형식은 알려져 있으나(JEUS는 `domain.xml`과 `jeus-web-dd.xml`, WebtoB는 `http.m`), 판정의 근거가 되는 기본값까지 담긴 TmaxSoft의 디렉티브 수준 레퍼런스를 공개 자료로 안정적으로 확인하기 어렵고, 검증 가능한 점검을 만들려면 판정을 대조할 실제 샘플(실제 `http.m`과 `domain.xml`, 제품 버전 포함)이 필요합니다. 그때까지 이 서버의 항목은 확인 기록지로 기록합니다.

## Unix 서버 점검

가이드에는 위의 웹 항목과 별개로 운영체제 자체를 다루는 Unix 서버 장 67개 항목(U-01 ~ U-67)이 있습니다. 계정, 파일 권한, 구동 중인 서비스, 패치 수준, 로그에 관한 항목입니다. `webposture audit`는 실행한 서버에서 이 설정을 읽어 판정할 수 있는 항목을 판정합니다. 아직 초기 단계이며 점차 넓혀 갑니다.

- Unix 서버 장(U-01–U-67 67개 항목: 계정 관리, 파일·디렉터리 관리, 서비스 관리, 패치 관리, 로그 관리)을 판정합니다. Linux 호스트에서는 다섯 분야 전체를, Solaris·AIX·HP-UX에서는 Unix 장 전체(U-01–U-67)를 각 OS의 파일(예: 섀도 파일은 AIX의 `/etc/security/passwd`)에서 읽어 판정합니다. 다만 파일로 볼 수 없는 서비스 관리자(SMF·inetadm, SRC·lssrc, rc.config.d)로 서비스가 켜져 있을 수 있는 항목은 양호로 두지 않고 확인 필요로 둡니다. 그 밖의 OS에서는 모든 항목을 점검 불가로 둡니다.
- 서버 설정 점검과 마찬가지로 읽기만 합니다. 네트워크 연결을 열지 않고, 요청을 보내지 않으며, 아무것도 바꾸지 않습니다. 섀도 비밀번호 파일의 내용이나 다른 비밀 값은 읽지 않습니다. 파일 권한과 설정만 보고 저장된 비밀번호 해시는 보지 않으며, U-13은 해시 알고리즘을 `login.defs`와 PAM에서 판정합니다.
- 계정 항목에서는 `/etc/passwd`와 `/etc/group`(섀도 파일 내용은 제외), `/etc/ssh/sshd_config`, `/etc/login.defs`, `/etc/security/pwquality.conf`와 `faillock.conf`, PAM 파일(`/etc/pam.d/system-auth`, `password-auth`, `common-password`, `common-auth`, `su`), `/etc/securetty`, `/etc/profile` 등을 읽습니다. 없는 파일은 가이드가 다루는 대로 처리하고, 있으나 권한이 없어 읽지 못한 파일은 그 항목의 양호 판정을 점검 불가로 보류합니다.
- 파일·디렉터리 항목에서는 가이드가 지정한 파일(`/etc/passwd`, `/etc/shadow`는 권한 비트만, `/etc/hosts`, inetd/xinetd·syslog 설정, `/etc/services`, 시작 스크립트, 사용자 환경변수 파일과 홈 디렉터리, `/etc/hosts.lpd`)의 소유자와 권한 비트, `PATH`와 `umask` 설정, `.rhosts`·`hosts.equiv`를 확인합니다. 권한은 비트로 비교하므로 "644 이하"는 644를 넘는 비트가 없다는 뜻입니다. 일부 항목(소유자 없는 파일, 누구나 쓸 수 있는 파일, `/dev`의 일반 파일)은 파일 시스템을 훑어야 하며, 이 훑기는 상한이 있어 아주 큰 호스트에서는 일부만 봤다고 알리고 `find`로 직접 확인하도록 안내합니다.
- 서비스 항목에서는 불필요한 네트워크 서비스가 꺼져 있는지, 쓰는 서비스의 설정이 안전한지 봅니다. 서비스 상태는 `/etc/inetd.conf`의 주석 없는 줄, `disable = yes`가 없는 xinetd 파일, systemd `.wants` 심볼릭 링크 같은 설정에서 읽으며, 실행 중인 프로세스 목록이 아니라 설정으로 판단하므로 필요하면 서비스 관리자로 운영자가 확인합니다. FTP·SNMP·메일(Sendmail·Postfix·Exim)·DNS(BIND)·cron·sudoers 설정도 읽습니다. SNMP 커뮤니티 문자열은 비밀에 준하여, 값을 근거에 남기지 않고 복잡도만 판정합니다.
- 패치·로그 항목에서는 OS 버전(`/etc/os-release`)과 커널, 시각 동기화 설정(NTP·Chrony·systemd-timesyncd), syslog 설정, `/var/log` 아래 파일의 소유자와 권한을 읽습니다.
- `--root`로 `/` 대신 설정 사본 트리를 가리키면 오프라인으로 점검할 수 있습니다. 사본은 그 안의 `/etc/os-release`가 나타내는 운영체제(Linux 또는 Solaris)를 기준으로 판정하며, 다른 운영체제를 실행하는 컴퓨터에서도 그 컴퓨터가 POSIX 시스템이면 같습니다. 이 파일이 없는 사본은 점검을 실행하는 컴퓨터의 운영체제를 기준으로 판정합니다. 사본에 없는 파일은 호스트에 없는 것으로 판정하므로 사본에는 항목이 읽는 파일을 모두 포함해야 합니다. 호스트에 항상 있는 파일(`/etc/passwd`, `/etc/group`, 섀도 파일)이 사본에 없으면 그 파일에 근거한 양호를 "점검 불가"로 보류합니다. 소유자를 보는 항목은 사본에 보이는 소유자를 사용하므로, 복사하면서 소유자가 바뀐 사본에서는 그 항목의 판정이 호스트와 다를 수 있습니다. 사본의 결과에는 이를 알리는 참고 문장이 포함됩니다. 결과는 `os-audit.json`(또는 `-o`로 지정한 파일)에 JSON으로 저장되며, 항목이 취약이어도 종료 코드는 0입니다.
- 판정 값은 서버 설정 점검과 같습니다. 운영 정책에 달린 항목은 자동으로 양호·취약을 정하지 않고 항상 확인 필요로 두며 근거를 함께 보여 줍니다. U-07 불필요한 계정, U-08 관리자 그룹 구성, U-09 쓰지 않는 그룹, U-23 SUID/SGID 파일, U-25 누구나 쓸 수 있는 파일, U-28 접속 IP·포트 제한, U-33 숨김 파일, 메일·DNS 버전 항목 U-45·U-49, U-64 패치 정책, U-66 로그 정책이 그렇습니다.

## DBMS 점검

가이드에는 데이터베이스 서버를 다루는 DBMS 장 26개 항목(D-01 ~ D-26)이 있습니다. 계정, 접근 관리, 옵션, 패치 수준에 관한 항목입니다. `webposture db-audit`는 데이터베이스에 읽기 전용으로 접속해 그 제품을 대상으로 하는 항목을 판정합니다. 아직 초기 단계이며 점차 넓혀 갑니다.

- 지금은 PostgreSQL과 MySQL을 판정합니다. 가이드는 Oracle·MS-SQL·Altibase·Tibero·Cubrid도 다루지만, 이들은 실제 서버나 샘플이 있어야 검증할 수 있어 그때까지 항목을 "해당 없음"으로 둡니다. 접속한 제품을 가이드가 대상으로 적지 않은 항목도 "해당 없음"입니다.
- 읽기 전용으로 접속해 `SELECT`와 `SHOW`만 실행하므로 데이터베이스를 바꾸지 않습니다. 비밀번호 해시·접속 문자열 등 비밀 값은 결과에 남기지 않습니다. 해시 알고리즘 항목(D-08)은 저장된 해시가 강한 알고리즘인지 여부만 읽고, 해시 자체는 읽지 않습니다.
- 연결로 점검하므로 파일 권한(D-14), 서버를 실행하는 OS 계정(D-07), 운영·버전 정책에 달린 항목(D-02·D-04·D-06·D-11·D-20·D-21·D-25·D-26)은 읽은 내용을 근거로 "확인 필요"로 둡니다. 기본 계정 비밀번호, 비밀번호 정책, 해시 알고리즘, 원격 접속 항목은 양호·취약으로 판정합니다.
- 대부분 항목은 서버 카탈로그를 읽기 위해 DBA 권한 계정이 필요합니다. 비밀번호는 `WEBPOSTURE_DB_PASSWORD` 환경 변수로 주거나 물어볼 때 입력하며, 결과나 로그에 남기지 않습니다. 결과는 `db-audit.json`(또는 `-o`로 지정한 파일)에 JSON으로 저장하고, 항목이 취약이어도 종료 코드는 0입니다.
- 판정은 실제 PostgreSQL 16과 MySQL 8, 그리고 가짜 읽기 전용 클라이언트를 쓴 단위 테스트로 확인했으며, 운영 중인 데이터베이스에서는 점검하지 않았습니다.

## Windows 서버 점검

가이드에는 Windows 호스트를 다루는 Windows 서버 장 64개 항목(W-01~W-64)이 있습니다. 계정, 서비스, 패치 수준, 로그, 보안 설정에 관한 항목입니다. `webposture windows-audit`는 이 호스트의 설정을 읽어 webposture가 만든 항목을 판정합니다. 아직 초기 단계이며 점차 넓혀 갑니다.

- Windows에서만 실행하며 장 전체(W-01~W-64)를 판정합니다. 계정·서비스·패치·로그·보안 관리를 다룹니다. IIS·FTP·DNS·SNMP·Telnet처럼 설치되지 않은 서비스의 항목은 양호로 봅니다.
- 읽기만 하고 아무것도 바꾸지 않습니다. 보안 정책은 `secedit` 내보내기로, 레지스트리 값은 직접, 로컬 계정·그룹 구성원은 PowerShell로 읽습니다. 비밀번호 해시·SNMP 커뮤니티 문자열 등 비밀 값은 결과에 남기지 않습니다.
- 어떤 계정이 필요한지, 로그온 권한을 누가 가져야 하는지처럼 사람이 판단해야 하는 항목은 읽은 내용을 근거로 "확인 필요"로 둡니다. 구체적인 정책·레지스트리 설정(Guest 계정, 잠금·비밀번호 정책, 익명 접근 설정)은 양호·취약으로 판정합니다.
- 결과는 `windows-audit.json`(또는 `-o`로 지정한 파일)에 JSON으로 저장하고, 항목이 취약이어도 종료 코드는 0입니다.
- 판정 로직은 가짜 collector로 단위 테스트했고 CI에서 실제 Windows 러너로 한 번 돌려 확인하며, 운영 중인 서버에서는 점검하지 않았습니다.

## 네트워크 장비 점검

가이드에는 위 웹 항목과 별개로, 라우터·스위치 같은 네트워크 장비에 대한 장(N-01~N-38, 38개 항목)이 있습니다. 계정, 원격 접근, 패치, 로그, 구동 서비스를 다룹니다. `webposture net-audit <설정파일>`은 저장한 `show running-config`를 읽어 판정할 수 있는 항목을 판정합니다. 파일만 읽고 장비에 접속하지 않습니다. 아직 초기 단계이며 계속 넓혀 갑니다.

- Cisco IOS만 판정합니다. 가이드는 Alteon·Passport·Juniper·PIOLINK도 다루지만 설정 키를 적지 않아, 별도 파서가 필요하고 "점검 불가"로 둡니다.
- `show running-config`는 기본값으로 둔 설정을 대부분 생략합니다. 기본이 켜진 기능(CDP, source routing, Proxy ARP, ICMP unreachable·redirect, domain lookup, PAD)은 끄는 줄이 없으면 취약으로, 기본이 꺼진 기능(finger, small 서비스, identd, directed broadcast, mask-reply)은 줄이 없으면 양호로 봅니다. 항목별 기본값은 가이드를 따르며, `show running-config all`로 뽑으면 입력이 분명해집니다.
- 기관 정책, 망 구성, 사용 여부, 최신 버전에 달린 항목(N-01·N-02·N-05·N-09·N-12·N-13·N-14·N-17·N-22·N-23·N-24)은 "확인 필요"로 둡니다.
- 비밀번호와 SNMP community 문자열은 결과에 남기지 않습니다. community 항목(N-18)은 값을 저장하지 않고 길이와 문자 종류만 판정하며, 가이드의 제조사 기본값 목록은 옮기지 않아 복잡성에 못 미치는 알려진 기본값은 이름이 아니라 길이·종류 기준으로 걸러집니다.
- 판정은 테스트용 Cisco 설정으로 단위 테스트했고, 운영 중인 장비에서는 점검하지 않았습니다.

가이드의 보안 장비 장(S-01–S-23, 방화벽·VPN·IDS/IPS 등)은 자동 점검하지 않습니다. 가이드가 장비 설정을 적지 않고 제품의 관리 화면이나 운영 문서에서 확인하도록 하며, 제조사별 설정 키가 없습니다. 이 항목들은 확인 기록지에서 담당자가 결과와 근거를 기록합니다.

## 확인 기록지

`webposture assess init`은 외부 점검이 직접 판정하지 못하는 항목을 YAML 파일로 생성합니다. `--result`가 없으면 34개입니다. 항목마다 가이드의 판단 기준과 확인 방법이 기재되어 있으며, 담당자가 `status`와 `evidence`를 채웁니다.

```yaml
kind: webposture-assessment
schema_version: '0.1'
target: www.example.com
assessor: 김보안
assessed_on: '2027-01-05'
items:
- code: SI
  name: SQL 인젝션
  importance: 상
  criterion: (가이드의 판단 기준 요지)
  how: (확인 방법)
  status: 양호
  evidence: 로그인, 검색, 게시판 입력값을 시험함. 모든 질의가 바인드 변수를 사용함(코드 검토).
```

- `status`에는 양호, 취약, 해당 없음 가운데 하나를 기재합니다(영어로는 pass, fail, not applicable). 비워 둔 항목은 리포트에 판정하지 않은 항목으로 남습니다. `assessed_on`은 YYYY-MM-DD 형식의 실제 날짜여야 합니다.
- `evidence`는 리포트에 그대로 실립니다. 비밀번호나 인증 토큰 같은 비밀 값을 기재하지 않습니다.
- `--result`를 지정하면 그 점검이 직접 판정한 항목을 기록지에서 제외합니다. `--inspection`을 지정하면 항목마다 서버 설정 점검의 결과가 참고용으로 기재됩니다. 서버 설정 점검이 판정한 항목도 기록지에 남으며, 기록지에 기록한 결과는 리포트에서 서버 설정 점검의 결과를 대신합니다.
- 이미 있는 파일은 덮어쓰지 않습니다. 덮어쓰려면 `--force`를 지정합니다.

### 담당자 확인으로만 다루는 항목

가이드의 Web Application 항목 가운데 다음 15개는 조작한 입력을 보내거나 로그인한 계정으로 수행하는 시험이 필요합니다. 중요도는 모두 상입니다. 이 가운데 5개(CI, SI, XS, SF, FD)는 소유를 인증한 도메인에 `webposture scan --active`가 판정하며(SF는 "점검 불가"로 남습니다), 그 점검을 실행하면 확인 기록지에서 빠집니다. 나머지 10개는 로그인한 계정이 필요하여 담당자가 기록합니다.

| 코드 | 항목 | 확인 방식 |
| --- | --- | --- |
| CI | 코드 인젝션 | 능동 시험(입력값 조작); `scan --active` |
| SI | SQL 인젝션 | 능동 시험(입력값 조작); `scan --active` |
| XS | 크로스사이트 스크립트 | 능동 시험(입력값 조작); `scan --active` |
| SF | 서버사이드 요청 위조(SSRF) | 능동 시험(입력값 조작); `scan --active` |
| FD | 파일 다운로드 | 능동 시험(입력값 조작); `scan --active` |
| CF | 크로스사이트 요청 위조(CSRF) | 능동 시험(계정 필요) |
| BF | 약한 비밀번호 정책 | 능동 시험(계정 필요) |
| IA | 불충분한 인증 절차 | 능동 시험(계정 필요) |
| IN | 불충분한 권한 검증 | 능동 시험(계정 필요) |
| PR | 취약한 비밀번호 복구 절차 | 능동 시험(계정 필요) |
| PV | 프로세스 검증 누락 | 능동 시험(계정 필요) |
| FU | 악성 파일 업로드 | 능동 시험(계정 필요) |
| IS | 불충분한 세션 관리 | 능동 시험(계정 필요) |
| CC | 쿠키 변조 | 능동 시험(계정 필요) |
| AU | 자동화 공격 | 능동 시험(계정 필요) |

확인 기록지는 항목마다 확인 방법을 짧게 안내합니다. FU(악성 파일 업로드)의 안내는 가이드의 두 가지(실행 가능한 확장자의 파일이 거부되는지, 올라간 파일이 업로드 경로에서 실행되지 않는지)에 더하여, 확장자 검증을 서버에서 허용 목록으로 수행하며 우회되지 않는지, 업로드 디렉터리에서 웹 서버가 스크립트를 실행하지 않도록 설정되어 있는지, 업로드한 파일을 웹 문서 경로 밖에 저장하거나 서버가 정한 이름으로 저장하는지, 업로드를 받는 기능을 모두 확인했는지를 묻습니다. 2026년 12월에 공개된 사고가 이 항목이 다루는 유형의 사례입니다. 노컷뉴스의 2026년 12월 29일 보도에 따르면, 교육부 관계자는 공격자가 12월 24일에 보안 취약점을 이용하여 한국교육학술정보원(KERIS)이 운영하는 학술연구정보서비스(RISS) 홈페이지에 웹 셸을 업로드했으며 회원 약 55만 명의 개인정보가 유출되었다고 설명했습니다. 보도는 어떤 기능의 어떤 취약점이 이용되었는지 밝히지 않았고, 기관의 공지 원문은 이 문서를 작성하면서 확인하지 못했습니다.

## 리포트에 반영

`webposture report result.json --inspection inspection.json --assessment assessment.yaml`은 HTML 리포트의 "KISA 가이드 항목별 결과"에 다음 내용을 추가합니다. 두 옵션은 각각 단독으로 지정할 수 있으며 HTML 형식에서만 사용합니다.

- 서버 설정 점검과 담당자 확인으로 판정한 항목의 표. 항목마다 판단 기준, 판정 근거(서버별 결과와 근거가 된 설정, 담당자가 기록한 근거), 결과를 제시합니다. 서버 설정 점검이 점검 불가로 판정한 항목은 이 표에 실리고, 리포트가 다루지 않는 항목의 목록에도 그대로 남습니다.
- 가이드 웹 항목 47개의 판정 현황. 판정 방법(외부 점검, 능동 점검, 서버 설정 점검, 담당자 확인, 판정 없음)별로 양호, 취약, 확인 필요, 점검 불가, 해당 없음의 수를 제시합니다.
- 서버 설정 점검을 실행한 서버의 이름과 시각, 확인자와 확인일.

결과가 겹치는 경우의 처리는 다음과 같습니다.

- 외부 점검이 직접 판정한 항목은 외부 점검의 결과를 따릅니다. 그 항목에 대한 담당자의 기록은 결과에 반영하지 않으며, 반영하지 않은 항목을 리포트에 표기합니다.
- 한 항목에 서버 설정 점검의 결과와 담당자의 기록이 모두 있으면 담당자의 기록을 결과로 삼고 서버 설정 점검의 결과를 함께 제시합니다.
- 담당자의 기록은 기록된 그대로 실립니다. webposture는 그 내용을 검증하지 않으며 리포트에 그 사실을 표기합니다.

## 검증한 범위

- Nginx와 Apache는 `tests/lab/test_inspect.py`가 Nginx 1.24.0과 Apache 2.4.58(Ubuntu 24.04)에서 점검이 읽는 설정을 서버의 설정 검사(`nginx -t`, `apache2 -t`)에 통과시킨 뒤, 서버마다 13개 판정 가운데 8개를 대조합니다. Nginx는 WEB-05, 06, 08, 10, 11, 12, 17, 19이고 Apache는 WEB-05, 08, 09, 10, 11, 12, 17, 19입니다. 판정 네 가지가 근거로 삼는 동작은 실행 중인 서버에서 관측합니다. 심볼릭 링크를 기본으로 따라가는 것(Nginx, Apache), `alias`의 끝 슬래시 불일치로 상위 디렉터리가 읽히는 것(Nginx), 2MiB의 요청 본문을 기본 설정에서는 거부하고 `client_max_body_size 0`에서는 받는 것(Nginx), SSI가 켠 경우에만 동작하는 것(Nginx, Apache)입니다. 그 밖의 판정과 일부만 읽은 설정에 대한 규칙은 테스트용 설정을 사용한 단위 테스트로 확인했습니다.
- Ubuntu 패키지의 기본 설정(`/etc/nginx`, `/etc/apache2`)을 오류 없이 읽는 것을 확인했습니다. RHEL 계열의 배치(`/etc/httpd`)와 소스 설치의 배치는 테스트용 설정으로만 확인했습니다.
- Tomcat의 판정은 테스트용 설정을 사용한 단위 테스트로 확인했습니다. Tomcat 10.1 소스 저장소의 기본 설정 파일(`conf/server.xml`, `conf/web.xml`, `conf/tomcat-users.xml`, `conf/context.xml`)은 점검을 직접 실행하여 확인했으며, 이 실행은 테스트 묶음에 포함되어 있지 않습니다. 실행 중인 Tomcat에서는 확인하지 못했습니다.
- Apache의 `LimitRequestBody` 기본값이 2.4.54에서 0에서 1GiB로 바뀐 것은 Red Hat의 안내 문서와 해당 수정(CVE-2022-29404)으로 확인했으며, 실행 중인 서버에서 기본값을 측정하지는 않았습니다.
- 능동 점검(`scan --active`)은 메모리 내 전송을 사용한 단위 테스트로 확인했습니다. 링크된 같은 호스트 페이지의 입력까지 찾아 시험하는지, 크롤이 다른 호스트로 나가지 않고 정적 파일 링크를 따라가지 않는지, 인증한 호스트에만 GET으로 보내고 본문을 저장하지 않는지, 데이터베이스 오류·반사·경로 조작·계산된 수식을 취약으로 판정하는지, 반사된 비밀 값을 저장하지 않는지, 서버가 429로 멈추면 양호로 판정하지 않는지, 읽은 페이지에 있는 POST 제출 폼과 Livewire 컴포넌트를 요청을 추가로 보내지 않고 "확인했으나 시험하지 않음"으로 기재하는지를 대조합니다. 운영 중인 서비스를 대상으로 실행한 사례는 아직 없습니다.
- 운영 중인 서비스의 서버에서 실행한 사례는 아직 없습니다.

## 참고 자료

- KISA, 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026), 3장 웹 서비스, 10장 Web Application
- Nginx 문서: [Core functionality](https://nginx.org/en/docs/ngx_core_module.html)(`user`), [ngx_http_core_module](https://nginx.org/en/docs/http/ngx_http_core_module.html)(`client_max_body_size`, `disable_symlinks`, `alias`, `root`)
- Apache HTTP Server 문서: [core](https://httpd.apache.org/docs/2.4/mod/core.html)(`Options`, `LimitRequestBody`, `AllowOverride`)
- Apache Tomcat 10.1 문서: [The HTTP Connector](https://tomcat.apache.org/tomcat-10.1-doc/config/http.html)(`maxPostSize`), [The Resources Component](https://tomcat.apache.org/tomcat-10.1-doc/config/resources.html)(`allowLinking`)
- LiteSpeed Web Server 문서: [Configuration](https://docs.litespeedtech.com/lsws/configuration)(Apache 설정 파일과 `.htaccess`에 적는 Apache 형식의 지시어)
- Red Hat, [A new default for the LimitRequestBody directive in httpd configuration](https://access.redhat.com/node/6975397)
- CVE-2026-142748(IIS의 WEB-25): [Microsoft 보안 블로그의 안내](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)(2026년 12월 11일, 12월 17일 갱신), [Rapid7의 분석](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/)(2026년 12월 9일, 12월 22일 갱신), [Unit 42의 분석](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)(2026년 12월 11일, 12월 17일 갱신). Microsoft 보안 업데이트 가이드의 해당 CVE 항목은 확인하지 못했습니다
- RISS 사고(FU): [노컷뉴스 보도](https://m.nocutnews.co.kr/news/amp/6628515)(2026년 12월 29일). 언론 보도로만 확인했습니다
