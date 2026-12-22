# tests/lab

실제 웹 서버로 확인하는 테스트예요. CI에서는 돌지 않고 직접 실행해요. 두 가지가 있어요.

| 파일 | 무엇을 확인하나요 | 필요한 것 | 상태 |
| --- | --- | --- | --- |
| `test_examples.py` | 조치 방법의 설정 예시가 nginx, Apache, Caddy에서 통하는지 | 서버가 설치돼 있으면 돼요. Docker는 필요 없어요 | nginx 1.24, Apache 2.4.58, Caddy 2.6.2에서 통과 |
| `test_lab.py` | 정답을 아는 nginx 서버에서 TLS 프로브 결과가 설정과 같은지 | Docker | nginx 1.29(OpenSSL 3.5.5) 서버 5개에서 통과 |

## 조치 방법 예시 확인 (`test_examples.py`)

```bash
uv run pytest tests/lab/test_examples.py -s
```

- 예시를 하나씩 최소 설정에 넣어 서버의 설정 검사(`nginx -t`, `apache2 -t`, `caddy adapt`)에 통과하는지 봐요.
- 예시를 한꺼번에 적용한 서버를 `127.0.0.1`에 띄우고 전체 점검을 돌려서, 고치려던 항목(TLS-01~05, TLS-07, HDR-01~05)이 양호로 나오는지 봐요. 예시가 없는 nginx에서는 같은 항목이 취약으로 나오는 것도 함께 확인해요.
- 설치되지 않은 서버의 테스트는 건너뛰어요. Caddy 테스트는 `127.0.0.1`의 80, 443번 포트를 쓸 수 있어야 해요.
- 하이브리드 그룹 예시는 서버의 OpenSSL이 3.5보다 낮거나 Caddy가 2.10보다 낮으면 "그 버전에서는 오류가 난다"는 것까지만 확인해요. 그 예시가 실제로 PQC-01을 양호로 바꾸는지는 아래 Docker 서버로 봐야 해요.

## TLS 프로브 확인 (`test_lab.py`)

정답을 아는 nginx 서버를 Docker로 띄워 놓고 TLS 프로브의 결과가 설정과 같은지 확인해요.
단위 테스트(`tests/unit/test_tls_probes_local.py`)는 같은 확인을 파이썬이 쓰는 OpenSSL 서버로 하고,
여기서는 실제 nginx로 한 번 더 해요.

2026년 12월 22일에 nginx 1.29 이미지(OpenSSL 3.5.5)로 돌려서 5개 서버 모두 통과했어요. 처음 돌렸을 때 기대값 두 가지가 틀려 있어서 고쳤어요.

- nginx의 기본 암호 스위트 목록(`HIGH:!aNULL:!MD5`)은 TLS 1.2에서 RSA 키 교환을 받아요. `ssl_ciphers`를 적지 않은 서버는 TLS-04가 취약으로 나오는 것이 맞아요.
- `ssl_ecdh_curve`의 순서는 `ssl_prefer_server_ciphers on`이 있어야 서버의 우선순위가 돼요. 없으면 클라이언트가 제안한 순서를 따라요.

### 서버

| 서비스 | 포트 | 설정 | 기대 결과 |
| --- | --- | --- | --- |
| `modern` | 8441 | TLS 1.2, 1.3. ECDHE 스위트만. 그룹은 OpenSSL 기본값 | 하이브리드 지원, 우선 선택. RSA 키 교환 안 받음 |
| `no-hybrid` | 8442 | `ssl_ecdh_curve X25519:prime256v1` | 하이브리드 없음 |
| `hybrid-last` | 8443 | `ssl_ecdh_curve X25519:prime256v1:X25519MLKEM768`, `ssl_prefer_server_ciphers on` | 하이브리드 지원, 기존 그룹을 먼저 고름 |
| `legacy` | 8444 | TLS 1.0부터, `ssl_ciphers ALL:@SECLEVEL=0` | TLS 1.0, 1.1 받음, RSA 키 교환 받음 |
| `hybrid-example` | 8445 | webposture가 PQC-01 조치 방법으로 알려 주는 nginx 예시 그대로 | 하이브리드 지원, 우선 선택 |

모두 `127.0.0.1`에만 열려요.

### 실행

```bash
cd tests/lab
./make-certs.sh                 # 자체 서명 인증서를 certs/에 만들어요
docker compose up -d
docker compose exec modern nginx -V 2>&1 | grep -o 'OpenSSL [0-9.]*'   # 3.5 이상이어야 해요
cd ../..
uv run pytest tests/lab
docker compose -f tests/lab/docker-compose.yml down
```

nginx 이미지의 OpenSSL이 3.5보다 낮으면 `hybrid-last`가 뜨지 않고 `modern`에서 하이브리드가 나오지 않아요.
그때는 `docker-compose.yml`의 이미지 태그를 OpenSSL 3.5 이상이 들어 있는 것으로 바꾸세요.

### 다른 클라이언트와 비교

같은 서버에 OpenSSL 3.5.5의 `openssl s_client`로 접속해서 프로브 결과와 맞는지 확인했어요. 컨테이너 안의 openssl을 쓰면 돼요.

```bash
docker compose exec modern sh -c "echo | openssl s_client -connect no-hybrid:443 -tls1_3 -groups X25519MLKEM768"
docker compose exec modern sh -c "echo | openssl s_client -connect hybrid-last:443 -tls1_3 -groups '*X25519MLKEM768:*X25519'"
```

- `X25519MLKEM768`만 제안: `modern`, `hybrid-last`, `legacy`는 그 그룹으로 연결되고 `no-hybrid`는 handshake_failure. 프로브 결과와 같아요.
- `SecP256r1MLKEM768`만 제안: 네 서버 모두 handshake_failure. 프로브 결과와 같아요.
- 두 그룹의 키 공유를 함께 보내면(브라우저가 하는 방식) `modern`은 하이브리드를, `hybrid-last`는 기존 그룹을 골라요. 프로브의 우선 선택 결과와 같아요.
- TLS 1.2에서 `AES128-GCM-SHA256`(RSA 키 교환)만 제안하면 `ssl_ciphers`를 적지 않은 서버가 받아요. 프로브 결과와 같아요.

testssl.sh와의 비교는 아직 하지 못했어요. 서버를 띄운 상태에서 testssl.sh로 같은 포트를 점검하고 프로토콜 버전, 스위트, 키 교환 그룹이 `uv run pytest tests/lab -s`가 보여 주는 결과와 같은지 보면 돼요.
