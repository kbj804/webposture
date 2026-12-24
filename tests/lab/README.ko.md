# tests/lab

[English](README.md) | 한국어

실제 웹 서버로 검증하는 테스트입니다. CI에서는 실행하지 않으며 수동으로 실행합니다. 세 종류가 있습니다.

| 파일 | 검증 내용 | 필요 환경 | 상태 |
| --- | --- | --- | --- |
| `test_examples.py` | 조치 방법의 설정 예시가 nginx, Apache, Caddy에서 동작하는지 | 해당 서버 설치. Docker 불필요 | nginx 1.24, Apache 2.4.58, Caddy 2.6.2에서 통과 |
| `test_lab.py` | 설정을 알고 있는 nginx 서버에서 TLS 프로브 결과가 설정과 일치하는지 | Docker | nginx 1.29(OpenSSL 3.5.5) 서버 5개에서 통과 |
| `test_inspect.py` | 서버 설정 점검(`webposture inspect`)의 판정이 실제 nginx와 Apache의 설정 및 동작과 일치하는지 | 해당 서버 설치. Docker 불필요 | nginx 1.24, Apache 2.4.58에서 통과 |

## 조치 방법 예시 검증 (`test_examples.py`)

```bash
uv run pytest tests/lab/test_examples.py -s
```

- 예시를 하나씩 최소 설정에 넣어 서버의 설정 검사(`nginx -t`, `apache2 -t`, `caddy adapt`)를 통과하는지 확인합니다.
- 예시를 모두 적용한 서버를 `127.0.0.1`에 구동하고 전체 점검을 실행하여, 조치 대상 항목(TLS-01부터 TLS-05, TLS-07, TLS-09, HDR-01부터 HDR-05, HDR-07, HDR-08)이 양호로 판정되는지 확인합니다. 예시를 적용하지 않은 nginx에서 같은 항목이 취약으로 판정되는지도 함께 확인합니다.
- 디렉터리 목록, `.git` 디렉터리, `.env` 파일, 로그인 화면이 있는 사이트를 nginx, Apache, Caddy로 구동하고 노출 점검(`--exposure`)을 실행하여, EXP-01부터 EXP-04가 취약으로 판정되고 예시를 적용하면 양호로 판정되는지 확인합니다. nginx와 Caddy에는 EXP-03이 확인하는 페이지가 없으므로 EXP-03은 Apache에서만 취약으로 판정됩니다. 같은 실행에서 EXP-05부터 EXP-08도 확인합니다. nginx는 자체 404 페이지 때문에 EXP-05와 EXP-06이 취약으로 판정되고, 버전 표시와 WebDAV, TRACE를 켜 둔 Apache는 네 항목이 모두 취약으로 판정되며, 없는 파일에 본문 없이 응답하는 Caddy는 네 항목이 모두 양호로 판정됩니다. 예시를 적용하면 세 서버 모두 양호로 판정됩니다. 한계를 기록하는 테스트도 두 개 있습니다. `dav_methods`를 설정한 nginx는 OPTIONS 응답에 아무것도 드러나지 않아 EXP-07이 양호로 판정되며, Apache에서는 `Dav Off` 블록을 추가하기만 해서는 WebDAV가 꺼지지 않습니다. 예시가 `Dav On` 줄 자체를 고치도록 안내하는 이유입니다. EXP-08이 리다이렉트 응답을 양호로 판정하지 않는 이유를 보여 주는 테스트도 있습니다. 첫 페이지를 리다이렉트하는 Apache는 TRACE가 켜져 있어도 `TRACE /`에 302로 응답하며, 이 경우 점검 불가로 판정됩니다. 80번 포트만 여는 nginx는 TLS-09가 취약으로 판정되는지 확인합니다. 점검이 `127.0.0.1`에서 접속하므로, Apache의 `Require local` 예시는 테스트에서 `Require all denied`로 바꾸어 적용합니다.
- 설치되지 않은 서버의 테스트는 건너뜁니다. Caddy 테스트는 `127.0.0.1`의 80, 443번 포트를 사용할 수 있어야 합니다.
- 하이브리드 그룹 예시는 서버의 OpenSSL이 3.5 미만이거나 Caddy가 2.10 미만이면 해당 버전에서 오류가 발생한다는 것까지만 확인합니다. 예시가 실제로 PQC-01을 양호로 바꾸는지는 아래 Docker 서버로 확인해야 합니다.

## 서버 설정 점검 검증 (`test_inspect.py`)

```bash
uv run pytest tests/lab/test_inspect.py -s
```

- 이 장비에 설치된 기본 설정(`/etc/nginx/nginx.conf`, Apache의 주 설정 파일)을 오류 없이 읽는지 확인합니다.
- 점검이 읽는 설정을 먼저 서버의 설정 검사(`nginx -t`, `apache2 -t`)에 통과시켜 파서가 서버가 받아들이는 설정을 읽는다는 것을 확인한 뒤, 판정을 설정 내용과 대조합니다.
- 판정이 근거로 삼는 기본값과 동작을 `127.0.0.1`에서 실행한 서버로 관측합니다. nginx와 Apache가 심볼릭 링크를 기본으로 따라가고 `disable_symlinks on`, `Options None`에서는 403으로 응답하는 것, nginx에서 끝 슬래시가 맞지 않는 `alias`로 상위 디렉터리의 파일이 읽히는 것, nginx가 2MiB의 요청 본문을 기본 설정에서는 거부하고 `client_max_body_size 0`에서는 받는 것, SSI가 켠 경우에만 실행되는 것(Apache는 `mod_include`를 로드한 경우에만), Apache가 `LimitRequestBody`를 넘는 본문을 413으로 거부하는 것을 확인합니다.
- Tomcat은 이 테스트에 포함되지 않습니다. Tomcat의 판정은 단위 테스트(`tests/unit/test_serverside_tomcat.py`)로 확인했으며, Tomcat 10.1의 기본 설정 파일은 점검을 직접 실행하여 확인했습니다.

## TLS 프로브 검증 (`test_lab.py`)

설정을 알고 있는 nginx 서버를 Docker로 구동하고 TLS 프로브의 결과가 설정과 일치하는지 확인합니다.
단위 테스트(`tests/unit/test_tls_probes_local.py`)는 같은 검증을 파이썬이 사용하는 OpenSSL 서버로 수행하며,
여기서는 실제 nginx로 한 번 더 수행합니다.

2026년 12월 22일에 nginx 1.29 이미지(OpenSSL 3.5.5)로 실행하여 5개 서버 모두 통과했습니다. 최초 실행에서 기대값 두 가지가 잘못되어 있어 수정했습니다.

- nginx의 기본 암호 스위트 목록(`HIGH:!aNULL:!MD5`)은 TLS 1.2에서 RSA 키 교환을 허용합니다. `ssl_ciphers`를 지정하지 않은 서버는 TLS-04가 취약으로 판정되는 것이 맞습니다.
- `ssl_ecdh_curve`의 순서는 `ssl_prefer_server_ciphers on`이 있어야 서버의 우선순위로 적용됩니다. 없으면 클라이언트가 제안한 순서를 따릅니다.

### 서버

| 서비스 | 포트 | 설정 | 기대 결과 |
| --- | --- | --- | --- |
| `modern` | 8441 | TLS 1.2, 1.3. ECDHE 스위트만. 그룹은 OpenSSL 기본값 | 하이브리드 지원, 우선 선택. RSA 키 교환 허용하지 않음 |
| `no-hybrid` | 8442 | `ssl_ecdh_curve X25519:prime256v1` | 하이브리드 없음 |
| `hybrid-last` | 8443 | `ssl_ecdh_curve X25519:prime256v1:X25519MLKEM768`, `ssl_prefer_server_ciphers on` | 하이브리드 지원, 기존 그룹을 먼저 선택 |
| `legacy` | 8444 | TLS 1.0부터, `ssl_ciphers ALL:@SECLEVEL=0` | TLS 1.0, 1.1 허용, RSA 키 교환 허용 |
| `hybrid-example` | 8445 | webposture가 PQC-01 조치 방법으로 제시하는 nginx 예시 그대로 | 하이브리드 지원, 우선 선택 |

모든 서버는 `127.0.0.1`에만 바인딩됩니다.

### 실행

```bash
cd tests/lab
./make-certs.sh                 # 자체 서명 인증서를 certs/에 생성
docker compose up -d
docker compose exec modern nginx -V 2>&1 | grep -o 'OpenSSL [0-9.]*'   # 3.5 이상이어야 함
cd ../..
uv run pytest tests/lab
docker compose -f tests/lab/docker-compose.yml down
```

nginx 이미지의 OpenSSL이 3.5 미만이면 `hybrid-last`가 구동되지 않고 `modern`에서 하이브리드 그룹이 확인되지 않습니다.
이 경우 `docker-compose.yml`의 이미지 태그를 OpenSSL 3.5 이상이 포함된 것으로 변경하십시오.

### 다른 클라이언트와의 비교

같은 서버에 OpenSSL 3.5.5의 `openssl s_client`로 접속하여 프로브 결과와 일치하는지 확인했습니다. 컨테이너 안의 openssl을 사용할 수 있습니다.

```bash
docker compose exec modern sh -c "echo | openssl s_client -connect no-hybrid:443 -tls1_3 -groups X25519MLKEM768"
docker compose exec modern sh -c "echo | openssl s_client -connect hybrid-last:443 -tls1_3 -groups '*X25519MLKEM768:*X25519'"
```

- `X25519MLKEM768`만 제안: `modern`, `hybrid-last`, `legacy`는 해당 그룹으로 연결되고 `no-hybrid`는 handshake_failure. 프로브 결과와 일치합니다.
- `SecP256r1MLKEM768`만 제안: 네 서버 모두 handshake_failure. 프로브 결과와 일치합니다.
- 두 그룹의 키 공유를 함께 전송(브라우저와 같은 방식): `modern`은 하이브리드를, `hybrid-last`는 기존 그룹을 선택합니다. 프로브의 우선 선택 결과와 일치합니다.
- TLS 1.2에서 `AES128-GCM-SHA256`(RSA 키 교환)만 제안: `ssl_ciphers`를 지정하지 않은 서버가 허용합니다. 프로브 결과와 일치합니다.

testssl.sh와의 비교는 수행하지 못했습니다. 서버를 구동한 상태에서 testssl.sh로 같은 포트를 점검하고, 프로토콜 버전, 스위트, 키 교환 그룹이 `uv run pytest tests/lab -s`의 출력과 일치하는지 확인하면 됩니다.
