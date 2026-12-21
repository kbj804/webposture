# tests/lab

정답을 아는 nginx 서버를 Docker로 띄워 놓고 TLS 프로브의 결과가 설정과 같은지 확인하는 곳이에요.
단위 테스트(`tests/unit/test_tls_probes_local.py`)는 같은 확인을 파이썬이 쓰는 OpenSSL 서버로 하고,
여기서는 실제 nginx로 한 번 더 해요.

> **아직 실행해 보지 못했어요.** 이 파일들을 만든 환경에서는 Docker를 쓸 수 없었어요.
> 처음 돌릴 때 설정 오류가 나올 수 있어요. 나오면 고쳐서 이 안내를 지워 주세요.

## 서버

| 서비스 | 포트 | 설정 | 기대 결과 |
| --- | --- | --- | --- |
| `modern` | 8441 | TLS 1.2, 1.3. 그룹은 OpenSSL 기본값 | 하이브리드 지원, 우선 선택 |
| `no-hybrid` | 8442 | `ssl_ecdh_curve X25519:prime256v1` | 하이브리드 없음 |
| `hybrid-last` | 8443 | `ssl_ecdh_curve X25519:prime256v1:X25519MLKEM768` | 하이브리드 지원, 기존 그룹을 먼저 고름 |
| `legacy` | 8444 | TLS 1.0부터, `ssl_ciphers ALL:@SECLEVEL=0` | TLS 1.0, 1.1 받음, RSA 키 교환 받음 |

모두 `127.0.0.1`에만 열려요.

## 실행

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

## testssl.sh와 비교

로드맵의 M2 완료 기준에는 testssl.sh 결과와 맞는지도 들어 있어요. 아직 비교하지 못했어요.
서버를 띄운 상태에서 testssl.sh로 같은 포트를 점검하고 프로토콜 버전, 스위트, 키 교환 그룹이
`uv run pytest tests/lab -s`가 보여 주는 결과와 같은지 보면 돼요.
