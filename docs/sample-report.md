> 테스트용 가짜 응답으로 만든 예시예요. 실제 사이트를 점검한 결과가 아니에요. `tests/unit/sample.py`가 만들어요.

# www.example.com 보안 점검 결과

- 점검 대상: `www.example.com` (인증한 도메인 `example.com`)
- 점검 일시: 2027-01-04 10:45 (KST)
- 소유 인증: DNS TXT 확인됨 (2027-01-04 10:30 KST)
- 양자내성 준비도: 40점 (D 등급)
- 도구: naecheck 0.1.0.dev0 (점검 기준 0.1-draft)

> 자동으로 돌린 자가 점검 결과예요. 인증 심사를 대신하지 않고, 자동 점검이 보지 못하는 문제가 있을 수 있어요.

## 요약

| 판정 | 항목 수 |
| --- | --- |
| 취약 | 9 (상 1, 중 5, 하 3) |
| 양호 | 8 |
| 점검 불가 | 0 |
| 해당 없음 | 1 |

### 먼저 고칠 것

1. [PQC-01] 하이브리드 키 교환 (중요도 상): 하이브리드 그룹을 하나도 지원하지 않아요. 지원하는 기존 그룹: x25519, secp256r1, secp384r1.
   TLS 1.3 키 교환에 하이브리드 ML-KEM 그룹(X25519MLKEM768)을 켜세요. OpenSSL 3.5 이상이 필요해요.
2. [TLS-04] 전방향 안전성 (중요도 중): RSA 키 교환 스위트를 받아요: `TLS_RSA_WITH_AES_128_GCM_SHA256`.
   RSA 키 교환 스위트를 끄고 ECDHE 키 교환 스위트만 남기세요.
3. [TLS-07] HSTS (중요도 중): max-age가 86400초(약 1일)라 6개월(180일)에 못 미쳐요.
   HTTPS 응답에 Strict-Transport-Security 헤더를 넣고 max-age를 6개월 이상으로 두세요.

## 항목별 결과

| ID | 점검 | 판정 | 중요도 | 관측한 값 | KISA | ISMS-P |
| --- | --- | --- | --- | --- | --- | --- |
| TLS-01 | HTTPS 강제 | 양호 | 상 | HTTP 요청을 301 응답으로 `https://www.example.com/`에 넘겨요. | CI-17 | 2.7.1 |
| TLS-02 | 프로토콜 버전 | 양호 | 상 | 받는 버전: TLS 1.2, TLS 1.3. | CI-17 | 2.7.1 |
| TLS-03 | 약한 암호 스위트 | 양호 | 상 | RC4, DES, 3DES, NULL, EXPORT 스위트를 받지 않아요. | CI-17 | 2.7.1 |
| TLS-04 | 전방향 안전성 | 취약 | 중 | RSA 키 교환 스위트를 받아요: `TLS_RSA_WITH_AES_128_GCM_SHA256`. | CI-17 | 2.7.1 |
| TLS-05 | 인증서 유효성 | 양호 | 상 | 체인과 호스트 이름이 맞아요. 만료일 2027-03-25(79일 남음), 발급자 `Example CA`. | CI-17 | 2.7.2 |
| TLS-06 | 인증서 키 | 양호 | 중 | RSA 2048비트 키예요. 서명 알고리즘은 `sha256WithRSAEncryption`예요. |  | 2.7.2 |
| TLS-07 | HSTS | 취약 | 중 | max-age가 86400초(약 1일)라 6개월(180일)에 못 미쳐요. | CI-17 (관련) | 2.10.3 |
| HDR-01 | 콘텐츠 보안 정책 | 취약 | 중 | 정책은 있지만 스크립트에 'unsafe-inline'을 허용해요. | CI-06 (관련) | 2.10.3 |
| HDR-02 | MIME 스니핑 방지 | 양호 | 하 | X-Content-Type-Options: nosniff가 있어요. |  | 2.10.3 |
| HDR-03 | 클릭재킹 방지 | 취약 | 중 | X-Frame-Options도 CSP frame-ancestors도 없어요. |  | 2.10.3 |
| HDR-04 | 리퍼러 정책 | 취약 | 하 | Referrer-Policy 헤더가 없어서 브라우저 기본값에 맡겨져 있어요. | CI-05 (관련) | 2.10.3 |
| HDR-05 | 서버 정보 노출 | 취약 | 하 | 응답 헤더에 버전이 보여요: `server: nginx/1.24.0`. | CI-05 | 2.10.3 |
| HDR-06 | CORS | 양호 | 중 | 다른 출처의 요청에 Access-Control-Allow-Origin을 주지 않아요. |  | 2.10.3 |
| CKY-01 | 쿠키 Secure | 취약 | 중 | Secure 속성이 없는 쿠키가 있어요: `lang`. | CI-17 (관련) | 2.10.3 |
| CKY-02 | 쿠키 HttpOnly | 양호 | 중 | 세션 쿠키로 보이는 쿠키(`sessionid`)에 HttpOnly 속성이 있어요. | CI-18 (관련) | 2.10.3 |
| CKY-03 | 쿠키 SameSite | 취약 | 하 | SameSite가 Lax나 Strict가 아닌 쿠키가 있어요: `sessionid`(SameSite 없음). | CI-18 (관련) | 2.10.3 |
| PQC-01 | 하이브리드 키 교환 | 취약 | 상 | 하이브리드 그룹을 하나도 지원하지 않아요. 지원하는 기존 그룹: x25519, secp256r1, secp384r1. |  | 2.7.1 |
| PQC-02 | 하이브리드 우선 선택 | 해당 없음 | 중 | 하이브리드 그룹을 지원하지 않아서 우선순위를 볼 것이 없어요. PQC-01을 먼저 조치하세요. |  | 2.7.1 |

## 양자내성 준비도

**40점, D 등급**이에요. A는 85점 이상, B는 70점 이상, C는 50점 이상, D는 50점 미만이에요.

| 항목 | 배점 | 받은 점수 |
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

- 지원하는 하이브리드 그룹: 없음
- 지원하는 기존 그룹: x25519, secp256r1, secp384r1
- 인증서 서명 알고리즘: `sha256WithRSAEncryption`. 점수에는 넣지 않고 알려만 드려요.
- 인증서 유효기간: 90일

키 교환에 60점을 줘요. 지금 암호문을 모아 두었다가 나중에 양자컴퓨터로 푸는 공격은 키 교환을 노리기 때문이에요. 하이브리드 키 교환이 없으면 50점이 최고라서 C 등급을 넘지 못해요. 인증서 유효기간은 자동 갱신을 쓰는지 짐작하는 간접 지표예요.

### 전환 일정

2026-12-21 기준으로 정리한 일정이에요. 아직 1차 자료와 대조하기 전인 초안이니 인용하기 전에 원문을 확인하세요.

| 출처 | 발표 | 내용 |
| --- | --- | --- |
| 국정원·과기정통부 양자내성암호 전환 마스터플랜 | 2023-07 | 2035년까지 국내 암호체계 전환 |
| 국정원 암호 전환 지침 초안 | 2026-11 | 국가 기밀과 기반시설 같은 중요 시스템은 2031년. 2027년 상반기 확정 예정 |
| NIST IR 8547 | 2026-10 | RSA, ECDSA, ECDH는 2030년 이후 사용 자제, 2035년 이후 금지 |

## 조치 방법

취약으로 판정한 항목을 중요도 순서로 적었어요. 설정 예시는 nginx 기준이에요.

### [PQC-01] 하이브리드 키 교환

TLS 1.3 키 교환에 하이브리드 ML-KEM 그룹(X25519MLKEM768)을 켜세요. OpenSSL 3.5 이상이 필요해요.

```nginx
# OpenSSL 3.5 이상으로 빌드한 nginx는 이 줄이 없어도 하이브리드 그룹을 써요.
# ssl_ecdh_curve를 직접 적었다면 하이브리드 그룹이 빠지지 않게 맨 앞에 넣으세요.
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
```

nginx -V 로 nginx가 어떤 OpenSSL로 빌드됐는지 확인하세요. 3.5보다 낮으면 위 설정에서 오류가 나요. CDN이나 로드밸런서를 쓰면 그쪽에서 양자내성 키 교환을 켜는 설정을 찾아보세요.

### [TLS-04] 전방향 안전성

RSA 키 교환 스위트를 끄고 ECDHE 키 교환 스위트만 남기세요.

```nginx
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
```

RSA 키 교환은 서버 개인키가 나중에 유출되면 예전에 오간 통신까지 풀려요. 아주 오래된 클라이언트를 지원해야 한다면 접속 기록에서 실제로 쓰이는지 먼저 확인하세요.

### [TLS-07] HSTS

HTTPS 응답에 Strict-Transport-Security 헤더를 넣고 max-age를 6개월 이상으로 두세요.

```nginx
add_header Strict-Transport-Security "max-age=31536000" always;
```

includeSubDomains는 모든 하위 도메인이 HTTPS로 서비스될 때만 붙이세요. 한 번 내보내면 브라우저가 max-age 동안 기억하니 짧은 값으로 먼저 시험해 보는 것도 방법이에요.

### [HDR-01] 콘텐츠 보안 정책

Content-Security-Policy 헤더로 스크립트를 불러올 출처를 제한하세요. 인라인 스크립트는 nonce나 해시로 허용하고 'unsafe-inline'은 빼세요.

```nginx
# 1단계: 보고만 하도록 넣고 브라우저 콘솔에서 막히는 것을 확인해요.
add_header Content-Security-Policy-Report-Only "default-src 'self'" always;
# 2단계: 정책을 다듬은 뒤 실제로 적용해요.
# add_header Content-Security-Policy "default-src 'self'" always;
```

사이트마다 필요한 출처가 달라요. 위 값은 출발점이고 그대로 적용하면 화면이 깨질 수 있어요.

### [HDR-03] 클릭재킹 방지

다른 사이트가 이 페이지를 프레임에 넣지 못하게 X-Frame-Options나 CSP frame-ancestors를 넣으세요.

```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
```

다른 사이트에 넣어서 써야 하는 페이지라면 CSP frame-ancestors에 그 사이트만 적으세요.

### [CKY-01] 쿠키 Secure

쿠키를 만들 때 Secure 속성을 넣어 HTTPS로만 전송되게 하세요.

쿠키는 애플리케이션이나 프레임워크의 세션 설정에서 만들어요. 그 설정에서 Secure를 켜세요.

### [HDR-04] 리퍼러 정책

Referrer-Policy 헤더를 넣어 다른 사이트로 나갈 때 전체 주소가 전달되지 않게 하세요.

```nginx
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

### [HDR-05] 서버 정보 노출

Server, X-Powered-By 같은 응답 헤더에서 제품 버전을 빼세요.

```nginx
server_tokens off;
# 뒤에 있는 애플리케이션이 붙이는 헤더는 이렇게 지워요.
proxy_hide_header X-Powered-By;
```

X-Powered-By는 애플리케이션 설정에서 끄는 편이 확실해요. 예를 들어 PHP는 expose_php = Off예요.

### [CKY-03] 쿠키 SameSite

쿠키에 SameSite=Lax나 SameSite=Strict를 넣으세요.

다른 사이트에 넣어서 쓰는 기능 때문에 SameSite=None이 꼭 필요한 쿠키는 예외로 두고 이유를 기록하세요.

nginx의 `add_header`는 하위 블록(`location` 등)에 `add_header`가 하나라도 있으면 상위 블록 것이 적용되지 않아요. 헤더를 넣은 뒤 다시 점검해서 확인하세요.

## 부록

### 보낸 요청

HTTP는 읽기 전용 GET 요청만 보냈고 응답 본문은 읽지 않았어요. TLS는 핸드셰이크만 시작했다가 서버의 첫 응답을 받고 끊었어요. HTTP 요청은 서버 접속 기록에서 User-Agent `naecheck/0.1.0.dev0 (+https://github.com/kbj804/naecheck)`로 찾을 수 있어요.

| 순서 | 요청 | 접속한 주소 | 결과 |
| --- | --- | --- | --- |
| 1 | GET `http://www.example.com/` | `93.184.216.34` | 301 |
| 2 | GET `https://www.example.com/` | `93.184.216.34` | 200 |
| 3 | GET `https://www.example.com/` | `93.184.216.34` | 200 |
| 4 | TLS `www.example.com:443 ClientHello (TLS 1.3)` | `93.184.216.34` | HelloRetryRequest (TLS 1.3, TLS_AES_256_GCM_SHA384, x25519) |
| 5 | TLS `www.example.com:443 ClientHello (TLS 1.2)` | `93.184.216.34` | ServerHello (TLS 1.2, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) |
| 6 | TLS `www.example.com:443 ClientHello (TLS 1.1)` | `93.184.216.34` | alert protocol_version |
| 7 | TLS `www.example.com:443 ClientHello (TLS 1.0)` | `93.184.216.34` | alert protocol_version |
| 8 | TLS `www.example.com:443 ClientHello (약한 스위트만, TLS 1.2)` | `93.184.216.34` | alert handshake_failure |
| 9 | TLS `www.example.com:443 ClientHello (RSA 키 교환 스위트만)` | `93.184.216.34` | ServerHello (TLS 1.2, TLS_RSA_WITH_AES_128_GCM_SHA256) |
| 10 | TLS `www.example.com:443 ClientHello (그룹 x25519만)` | `93.184.216.34` | HelloRetryRequest (TLS 1.3, TLS_AES_256_GCM_SHA384, x25519) |
| 11 | TLS `www.example.com:443 ClientHello (그룹 X25519MLKEM768만)` | `93.184.216.34` | alert handshake_failure |
| 12 | TLS `www.example.com:443 핸드셰이크 (인증서 검증)` | `93.184.216.34` | 성공 (TLSv1.3) |

### 점검 방법과 한계

- 첫 페이지의 응답 헤더로 판정해요. 로그인 뒤 페이지, 다른 경로, 다른 하위 도메인은 보지 않았어요.
- 다른 호스트로 가는 리다이렉트는 따라가지 않아요. 소유 인증을 확인한 호스트에만 요청을 보내요.
- 쿠키는 이름과 속성만 봤어요. 쿠키 값은 저장하지 않아요. CKY-02의 세션 쿠키는 쿠키 이름으로 추정해요.
- HDR-06은 요청에 `Origin` 헤더로 존재하지 않는 출처를 넣어 서버가 어떻게 답하는지 봤어요.
- HTML 안의 `meta` 태그로 정한 정책은 보지 않아요.
- TLS 항목은 조건을 하나씩 바꾼 ClientHello를 보내고 서버가 ServerHello로 답하는지, 경고(alert)로 거절하는지 봤어요. 접속한 주소 한 곳의 결과예요. 주소마다 설정이 다르면 결과도 다를 수 있어요.
- 하이브리드 그룹은 키 공유를 비운 TLS 1.3 ClientHello에 서버가 HelloRetryRequest로 그 그룹을 고르는지로 판단해요. 실제 브라우저의 선택은 브라우저가 보내는 키 공유에 따라 다를 수 있어요.
- 인증서는 Mozilla 루트 인증서 목록으로 검증했어요. 서버가 보내는 인증서 한 장만 봤어요. RSA와 ECDSA 인증서를 함께 쓰는 서버라면 다른 인증서가 더 있을 수 있어요.
- SSL 3.0 이하는 따로 묻지 않아요.
- 확실하지 않은 항목은 취약이 아니라 점검 불가로 적어요.

### 기준

- 판정 기준과 기준 매핑은 naecheck의 `checks.yaml` 0.1-draft이에요. 매핑은 아직 초안이고 KISA 가이드 원문과 대조하기 전이에요.
- KISA 열은 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」의 웹 항목 코드예요. "(관련)"은 그 항목의 판정 기준은 아니지만 같은 위험을 줄이는 설정이라는 뜻이에요. 이 리포트에 나온 코드: CI-17 데이터평문전송, CI-06 크로스사이트스크립트, CI-05 정보누출, CI-18 쿠키변조.
- ISMS-P 열은 인증기준 번호예요. 이 연결은 naecheck의 해석이고 심사 판단을 대신하지 않아요. 이 리포트에 나온 번호: 2.7.1 암호정책 적용, 2.7.2 암호키 관리, 2.10.3 공개서버 보안.
- 중요도(상, 중, 하)는 naecheck이 정한 값이에요.

### 원본 데이터

같은 결과를 JSON으로 받으려면 `naecheck scan www.example.com --format json`을 실행하세요.
