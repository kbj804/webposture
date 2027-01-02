[English](sample-report.md) | 한국어

> 테스트용 모의 응답으로 생성한 예시입니다. 실제 사이트의 점검 결과가 아닙니다. `tests/unit/sample.py`로 생성합니다.

# www.example.com 보안 점검 결과

- 점검 대상: `www.example.com` (인증한 도메인 `example.com`)
- 점검 일시: 2027-01-04 10:45 (KST)
- 소유 인증: DNS TXT 확인됨 (2027-01-04 10:30 KST)
- 양자내성 준비도: 40점 (D 등급)
- 도구: webposture 0.16.0 (점검 기준 0.5)

> 자동 점검 도구로 수행한 자가 점검 결과입니다. 인증 심사를 대체하지 않으며, 자동 점검으로 확인할 수 없는 문제가 있을 수 있습니다.

## 요약

| 판정 | 항목 수 |
| --- | --- |
| 취약 | 13 (상 1, 중 5, 하 7) |
| 양호 | 10 |
| 점검 불가 | 0 |
| 해당 없음 | 2 |
| 미점검 | 14 |

- 폐기되었거나 다른 헤더로 대체된 응답 헤더가 있습니다: X-XSS-Protection. 판정에는 반영하지 않습니다. X-XSS-Protection의 역할은 Content-Security-Policy가 대신합니다.

### 우선 조치 항목

1. [PQC-01] 하이브리드 키 교환 (중요도 상): 하이브리드 그룹을 하나도 지원하지 않습니다. 지원하는 기존 그룹: x25519, secp256r1, secp384r1.
   TLS 1.3 키 교환에 하이브리드 ML-KEM 그룹(X25519MLKEM768)을 켜십시오. nginx와 Apache는 OpenSSL 3.5 이상, Caddy는 2.10 이상이 필요합니다.
2. [TLS-04] 전방향 안전성 (중요도 중): RSA 키 교환 스위트를 허용합니다: `TLS_RSA_WITH_AES_128_GCM_SHA256`.
   RSA 키 교환 스위트를 끄고 ECDHE 키 교환 스위트만 남기십시오.
3. [TLS-07] HSTS (중요도 중): max-age가 86400초(약 1일)라 6개월(180일)에 미치지 못합니다.
   HTTPS 응답에 Strict-Transport-Security 헤더를 넣고 max-age를 6개월 이상으로 두십시오.

## 항목별 결과

| ID | 점검 | 판정 | 중요도 | 관측한 값 | KISA | ISMS-P |
| --- | --- | --- | --- | --- | --- | --- |
| TLS-01 | HTTPS 강제 | 양호 | 상 | HTTP 요청을 301 응답으로 `https://www.example.com/`에 리다이렉트합니다. | WEB-21, SN | 2.7.1 |
| TLS-02 | 프로토콜 버전 | 양호 | 상 | 허용 버전: TLS 1.2, TLS 1.3. | WEB-20 (관련), SN (관련) | 2.7.1 |
| TLS-03 | 약한 암호 스위트 | 양호 | 상 | RC4, DES, 3DES, NULL, EXPORT 스위트를 허용하지 않습니다. | WEB-20 (관련), SN (관련) | 2.7.1 |
| TLS-04 | 전방향 안전성 | 취약 | 중 | RSA 키 교환 스위트를 허용합니다: `TLS_RSA_WITH_AES_128_GCM_SHA256`. | WEB-20 (관련), SN (관련) | 2.7.1 |
| TLS-05 | 인증서 유효성 | 양호 | 상 | 체인과 호스트 이름이 맞습니다. 만료일 2027-03-25(79일 남음), 발급자 `Example CA`. | WEB-20 (관련), SN (관련) | 2.7.2 |
| TLS-06 | 인증서 키 | 양호 | 중 | RSA 2048비트 키입니다. 서명 알고리즘: `sha256WithRSAEncryption`. |  | 2.7.2 |
| TLS-07 | HSTS | 취약 | 중 | max-age가 86400초(약 1일)라 6개월(180일)에 미치지 못합니다. | SN (관련) | 2.10.3 |
| TLS-08 | 인증서 체인의 CA 키 | 양호 | 상 | 체인의 CA 인증서에 ECDSA P-256 키가 없습니다: `Example CA` (중간, ECDSA P-384), `Example Root` (루트, RSA 4096). |  | 2.7.1 |
| TLS-09 | TLS 활성화 | 양호 | 상 | 443번 포트에서 TLS 연결이 성립합니다. 프로토콜 버전과 인증서의 적정성은 TLS-02부터 TLS-08에서 따로 판정합니다. | WEB-20, SN (관련) | 2.7.1 |
| HDR-01 | 콘텐츠 보안 정책 | 취약 | 중 | 정책은 있지만 스크립트에 'unsafe-inline'을 허용합니다. | XS (관련) | 2.10.3 |
| HDR-02 | MIME 스니핑 방지 | 양호 | 하 | X-Content-Type-Options: nosniff가 있습니다. |  | 2.10.3 |
| HDR-03 | 클릭재킹 방지 | 취약 | 중 | X-Frame-Options도 CSP frame-ancestors도 없습니다. |  | 2.10.3 |
| HDR-04 | 리퍼러 정책 | 취약 | 하 | Referrer-Policy 헤더가 없어서 브라우저 기본값에 맡겨져 있습니다. | IL (관련) | 2.10.3 |
| HDR-05 | 서버 정보 노출 | 취약 | 하 | 응답 헤더에 버전이 노출됩니다: `server: nginx/1.24.0`. | WEB-16, IL | 2.10.3 |
| HDR-06 | CORS | 양호 | 중 | 다른 출처의 요청에 Access-Control-Allow-Origin을 반환하지 않습니다. |  | 2.10.3 |
| HDR-07 | 브라우저 기능 권한 정책 | 취약 | 하 | Permissions-Policy 헤더가 없습니다. |  | 2.10.3 |
| HDR-08 | 교차 출처 창 분리 | 취약 | 하 | Cross-Origin-Opener-Policy 헤더가 없습니다. |  | 2.10.3 |
| CKY-01 | 쿠키 Secure | 취약 | 중 | Secure 속성이 없는 쿠키가 있습니다: `lang`. | SN (관련) | 2.10.3 |
| CKY-02 | 쿠키 HttpOnly | 양호 | 중 | 세션 쿠키로 보이는 쿠키(`sessionid`)에 HttpOnly 속성이 있습니다. | XS (관련), CC (관련) | 2.10.3 |
| CKY-03 | 쿠키 SameSite | 취약 | 하 | SameSite가 Lax나 Strict가 아닌 쿠키가 있습니다: `sessionid`(SameSite 없음). | CF (관련), CC (관련) | 2.10.3 |
| PQC-01 | 하이브리드 키 교환 | 취약 | 상 | 하이브리드 그룹을 하나도 지원하지 않습니다. 지원하는 기존 그룹: x25519, secp256r1, secp384r1. |  | 2.7.1 |
| PQC-02 | 하이브리드 우선 선택 | 해당 없음 | 중 | 하이브리드 그룹을 지원하지 않아서 우선순위를 확인할 대상이 없습니다. PQC-01을 먼저 조치하십시오. |  | 2.7.1 |
| DNS-01 | CAA 레코드 | 취약 | 하 | `www.example.com`부터 `com`까지 CAA 레코드가 없습니다. 이 도메인의 인증서를 발급할 수 있는 인증기관이 제한되어 있지 않습니다. |  | 2.7.2 |
| DNS-02 | DNSSEC 서명 | 취약 | 하 | `example.com`은(는) DNSSEC으로 서명되어 있지 않습니다. 상위 영역에 DS 레코드가 없습니다. |  | 2.10.3 |
| DNS-03 | DNSSEC 알고리즘 | 해당 없음 | 하 | `example.com`이(가) DNSSEC으로 서명되어 있지 않아 확인할 알고리즘이 없습니다. DNS-02를 참고하십시오. |  | 2.7.1 |

### 미점검 항목

아래 항목은 판정하지 않았습니다. 양호를 의미하지 않습니다.

| ID | 점검 | 이유 |
| --- | --- | --- |
| DNS-04 | DNS 영역 전송 제한 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 도메인의 네임서버마다 영역 전송을 한 번 요청하여 확인합니다. |
| EXP-01 | 디렉터리 목록 노출 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다. |
| EXP-02 | 저장소·환경 파일 노출 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다. |
| EXP-03 | 기본 설치 페이지 노출 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다. |
| EXP-04 | 관리자 페이지 노출 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다. |
| EXP-05 | 기본 에러 페이지 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다. |
| EXP-06 | 에러 페이지의 정보 노출 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다. |
| EXP-07 | WebDAV 활성화 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다. |
| EXP-08 | 불필요한 HTTP 메서드 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다. |
| SI | SQL 인젝션 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--active`를 지정하면 사이트가 노출하는 입력에 무해한 표시값을 넣어 처리 방식을 확인합니다. 인증한 도메인에만 보내며, 파괴적인 요청은 보내지 않습니다. |
| XS | 크로스사이트 스크립트 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--active`를 지정하면 사이트가 노출하는 입력에 무해한 표시값을 넣어 처리 방식을 확인합니다. 인증한 도메인에만 보내며, 파괴적인 요청은 보내지 않습니다. |
| FD | 파일 다운로드 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--active`를 지정하면 사이트가 노출하는 입력에 무해한 표시값을 넣어 처리 방식을 확인합니다. 인증한 도메인에만 보내며, 파괴적인 요청은 보내지 않습니다. |
| SF | 서버사이드 요청 위조(SSRF) | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--active`를 지정하면 사이트가 노출하는 입력에 무해한 표시값을 넣어 처리 방식을 확인합니다. 인증한 도메인에만 보내며, 파괴적인 요청은 보내지 않습니다. |
| CI | 코드 인젝션 | 요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--active`를 지정하면 사이트가 노출하는 입력에 무해한 표시값을 넣어 처리 방식을 확인합니다. 인증한 도메인에만 보내며, 파괴적인 요청은 보내지 않습니다. |

## 양자내성 준비도

**40점, D 등급**입니다. A는 85점 이상, B는 70점 이상, C는 50점 이상, D는 50점 미만입니다.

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

- 지원하는 하이브리드 그룹: 없음
- 지원하는 기존 그룹: x25519, secp256r1, secp384r1
- 인증서 서명 알고리즘: `sha256WithRSAEncryption`. 점수에는 반영하지 않으며 참고용으로 표시합니다.
- 인증서 유효기간: 90일

키 교환에 60점을 배정합니다. 암호문을 수집해 두었다가 이후 양자컴퓨터로 해독하는 공격은 키 교환을 대상으로 하기 때문입니다. 하이브리드 키 교환을 지원하지 않으면 최고 50점이므로 C 등급을 넘지 못합니다. 인증서 유효기간은 자동 갱신 여부를 추정하는 간접 지표입니다.

### 키 교환 그룹

그룹마다 TLS 1.3 ClientHello를 한 번씩 전송하여 지원 여부를 확인합니다. 서버가 TLS 1.3을 허용하지 않으면 양자내성 그룹을 쓸 수 없으므로 그룹별 확인은 수행하지 않습니다. PQC-01과 점수에는 브라우저가 제안하는 RFC 10024의 하이브리드 그룹 세 개만 반영합니다. 나머지 양자내성 그룹은 참고용이며 판정을 바꾸지 않습니다. 코드포인트는 IANA "TLS Supported Groups" 등록부의 십진수 값입니다.

| 그룹 | 코드포인트 | 종류 | 지원 여부 |
| --- | --- | --- | --- |
| `X25519MLKEM768` | 4588 | 하이브리드, RFC 10024 (IANA 권장) | 미지원 |
| `SecP256r1MLKEM768` | 4587 | 하이브리드, RFC 10024 | 미지원 |
| `SecP384r1MLKEM1024` | 4589 | 하이브리드, RFC 10024 | 미지원 |
| `MLKEM512` | 512 | ML-KEM 단독, IETF 초안 | 미지원 |
| `MLKEM768` | 513 | ML-KEM 단독, IETF 초안 | 미지원 |
| `MLKEM1024` | 514 | ML-KEM 단독, IETF 초안 | 미지원 |
| `SecP256r1MLKEM512` | 4585 | 하이브리드, 개인 초안 | 미지원 |
| `MLKEM512X25519` | 4586 | 하이브리드, 개인 초안 | 미지원 |
| `curveSM2MLKEM768` | 4590 | 하이브리드, 개인 초안 | 미지원 |
| `MLKEM1024X448` | 4591 | 하이브리드, 개인 초안 | 미지원 |
| `X25519Kyber768Draft00` | 25497 | 폐기된 초안 | 미지원 |
| `SecP256r1Kyber768Draft00` | 25498 | 폐기된 초안 | 미지원 |
| `x25519` | 29 | 기존 방식 | 지원 |
| `secp256r1` | 23 | 기존 방식 | 지원 |
| `secp384r1` | 24 | 기존 방식 | 지원 |

### 전환 일정

2027-01-01 기준으로 정리한 일정입니다. "확인" 열의 "원문"은 발표 기관의 문서를 직접 확인했음을, "보도"는 해당 발표를 다룬 기사로만 확인했음을 뜻합니다. 인용하기 전에 원문을 확인하십시오.

| 출처 | 발표 | 내용 | 확인 |
| --- | --- | --- | --- |
| 국정원·과기정통부 범국가 양자내성암호 전환 마스터플랜 | 2023-07-12 | 2035년까지 국내 암호체계를 양자내성암호로 전환 | 보도 |
| 국정원·국가보안기술연구소 '암호 안전성 기준'과 '양자내성암호 전환 가이드북' 초안 | 2026-11-16 | 초안 공개. 2027년 상반기 확정 예정 | 보도 |
| 국정원 '암호 안전성 기준' 초안의 전환 목표 조정 | 2026-11-16 | 국가 기밀과 기반시설 같은 중요 시스템은 전환 목표를 2035년에서 2031년으로 앞당김(초안 기준, 2027년 상반기 확정 예정) | 보도 |
| RFC 10024 (TLS 1.3 하이브리드 키 교환) | 2026-08 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 그룹을 표준으로 정함 | 원문 |
| NIST IR 8547 최종본 | 2026-10 | RSA, ECDSA, EdDSA, DH·ECDH·MQV 같은 양자에 취약한 공개키 암호는 2030년 이후 사용 자제(deprecated), 2035년 이후 금지(disallowed) | 원문 |
| Google 보안 블로그 'Keeping HTTPS Connections Safe in Chrome' | 2026-12-03 | Chrome은 2027년 3월 15일부터 공인 인증서 체인에서 ECDSA P-256 키의 CA 인증서를 신뢰하지 않을 계획. 인증서의 양자내성 전환은 Merkle Tree Certificates(MTC)로 진행할 예정 | 원문 |
| Microsoft Trusted Root Program 공지 'Microsoft to Remove Trust in ECDSA P-256 Root Certificates' | 2026-12-04 | Microsoft는 ECDSA P-256 키의 루트 인증서의 신뢰를 Windows에서 2027년 2월 23일에, Microsoft Edge에서 2027년 3월 15일에 제거할 계획 | 원문 |
| 미국 5개 기관(ODNI, ONCD, NSA, CISA, NIST) 후속 공동 성명 'USG Follow-Up Joint Statement on Post Quantum Cryptography' | 2026-12-30 | NIST의 양자내성암호 표준으로 전환을 앞당기도록 권고. DSA, 사용 중단된 Diffie-Hellman 그룹, 페어링 기반 타원곡선 암호는 즉시 완화하고, P-384·P-521 외의 소수체 타원곡선 암호(P-256의 ECDH·ECDSA, Ed25519 등)는 신속히 전환하도록 함. 기한은 제시하지 않음 | 원문 |

## 조치 방법

취약으로 판정한 항목을 중요도 순으로 정리했습니다. 설정 예시는 nginx, Apache, Caddy 순서이며, 사용하는 서버의 예시만 참고하면 됩니다. 예시의 `example.com`과 파일 경로는 실제 값으로 바꾸십시오.

### [PQC-01] 하이브리드 키 교환

TLS 1.3 키 교환에 하이브리드 ML-KEM 그룹(X25519MLKEM768)을 켜십시오. nginx와 Apache는 OpenSSL 3.5 이상, Caddy는 2.10 이상이 필요합니다.

nginx:

```nginx
# OpenSSL 3.5 이상으로 빌드한 nginx는 이 줄이 없어도 하이브리드 그룹을 씁니다.
# ssl_ecdh_curve를 직접 적었다면 하이브리드 그룹이 빠지지 않게 맨 앞에 넣으십시오.
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
```

Apache:

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1
```

Caddy:

```caddyfile
# Caddy 2.10 이상은 X25519MLKEM768을 기본으로 맨 앞에 둡니다.
# tls 블록에 curves를 직접 적었다면 그 줄을 지우거나 이렇게 맨 앞에 넣으십시오.
tls {
    curves x25519mlkem768 x25519 secp256r1
}
```

nginx -V 나 Apache의 시작 로그로 서버가 어떤 OpenSSL로 빌드됐는지 확인하십시오. 3.5보다 낮으면 위 설정에서 오류가 납니다. CDN이나 로드밸런서를 쓰면 그쪽에서 양자내성 키 교환을 켜는 설정을 찾아보십시오. Apache가 Certbot이 설치한 options-ssl-apache.conf를 포함하고 있다면 그 파일에 `SSLOpenSSLConfCmd Curves` 줄이 있는지 확인하십시오. Certbot 5.11.0까지의 파일에는 하이브리드 그룹이 없는 Curves 줄이 있고, 5.12.0 이상은 OpenSSL 3.5 이상으로 빌드한 Apache에 이 줄이 없는 파일을 설치합니다. Android 12 이상의 지원 기기는 2027년 1월까지 X25519MLKEM768을 우선 사용하도록 변경됩니다(Android 개발자 블로그, 2026-12-29). 하이브리드 그룹을 켠 뒤에는 여러 TCP 세그먼트로 나뉜 ClientHello를 서버 앞단의 방화벽과 봇 차단 장비가 처리하는지도 확인하십시오.

### [TLS-04] 전방향 안전성

RSA 키 교환 스위트를 끄고 ECDHE 키 교환 스위트만 남기십시오.

nginx:

```nginx
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
```

Apache:

```apache
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
SSLHonorCipherOrder off
```

Caddy:

```caddyfile
# Caddy는 RSA 키 교환 스위트를 지원하지 않습니다. Caddy 앞에 다른 프록시나 CDN이 있는지 확인하십시오.
```

RSA 키 교환은 서버 개인키가 유출되면 과거에 주고받은 통신까지 복호화될 수 있습니다. 아주 오래된 클라이언트를 지원해야 한다면 접속 기록에서 실제로 쓰이는지 먼저 확인하십시오.

### [TLS-07] HSTS

HTTPS 응답에 Strict-Transport-Security 헤더를 넣고 max-age를 6개월 이상으로 두십시오.

nginx:

```nginx
add_header Strict-Transport-Security "max-age=31536000" always;
```

Apache:

```apache
Header always set Strict-Transport-Security "max-age=31536000"
```

Caddy:

```caddyfile
header Strict-Transport-Security "max-age=31536000"
```

includeSubDomains는 모든 하위 도메인이 HTTPS로 서비스될 때만 붙이십시오. 한 번 전송하면 브라우저가 max-age 동안 기억하므로, 짧은 값으로 먼저 시험하는 방법도 있습니다.

### [HDR-01] 콘텐츠 보안 정책

Content-Security-Policy 헤더로 스크립트를 불러올 출처를 제한하십시오. 인라인 스크립트는 nonce나 해시로 허용하고 'unsafe-inline'은 빼십시오.

nginx:

```nginx
# 1단계: 보고만 하도록 넣고 브라우저 콘솔에서 막히는 것을 확인합니다.
add_header Content-Security-Policy-Report-Only "default-src 'self'" always;
# 2단계: 정책을 다듬은 뒤 실제로 적용합니다.
# add_header Content-Security-Policy "default-src 'self'" always;
```

Apache:

```apache
# 1단계: 보고만 하도록 넣고 브라우저 콘솔에서 막히는 것을 확인합니다.
Header always set Content-Security-Policy-Report-Only "default-src 'self'"
# 2단계: 정책을 다듬은 뒤 실제로 적용합니다.
# Header always set Content-Security-Policy "default-src 'self'"
```

Caddy:

```caddyfile
# 1단계: 보고만 하도록 넣고 브라우저 콘솔에서 막히는 것을 확인합니다.
header Content-Security-Policy-Report-Only "default-src 'self'"
# 2단계: 정책을 다듬은 뒤 실제로 적용합니다.
# header Content-Security-Policy "default-src 'self'"
```

사이트마다 필요한 출처가 다릅니다. 위 값은 출발점이고 그대로 적용하면 화면이 깨질 수 있습니다.

### [HDR-03] 클릭재킹 방지

다른 사이트가 이 페이지를 프레임에 넣지 못하게 X-Frame-Options나 CSP frame-ancestors를 넣으십시오.

nginx:

```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
```

Apache:

```apache
Header always set X-Frame-Options "SAMEORIGIN"
```

Caddy:

```caddyfile
header X-Frame-Options "SAMEORIGIN"
```

다른 사이트에 넣어서 써야 하는 페이지라면 CSP frame-ancestors에 그 사이트만 적으십시오.

### [CKY-01] 쿠키 Secure

쿠키를 만들 때 Secure 속성을 넣어 HTTPS로만 전송되게 하십시오.

쿠키는 애플리케이션이나 프레임워크의 세션 설정에서 만듭니다. 그 설정에서 Secure를 켜십시오.

### [HDR-04] 리퍼러 정책

Referrer-Policy 헤더를 넣어 다른 사이트로 나갈 때 전체 주소가 전달되지 않게 하십시오.

nginx:

```nginx
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

Apache:

```apache
Header always set Referrer-Policy "strict-origin-when-cross-origin"
```

Caddy:

```caddyfile
header Referrer-Policy "strict-origin-when-cross-origin"
```

### [HDR-05] 서버 정보 노출

Server, X-Powered-By 같은 응답 헤더에서 제품 버전을 빼십시오.

nginx:

```nginx
server_tokens off;
# 뒤에 있는 애플리케이션이 붙이는 헤더는 이렇게 지웁니다.
proxy_hide_header X-Powered-By;
```

Apache:

```apache
# ServerTokens는 가상 호스트 안이 아니라 전역 설정에 적습니다.
ServerTokens Prod
ServerSignature Off
# 뒤에 있는 애플리케이션이 붙이는 헤더는 이렇게 지웁니다.
Header unset X-Powered-By
Header always unset X-Powered-By
```

Caddy:

```caddyfile
header -Server
# 뒤에 있는 애플리케이션이 붙이는 헤더는 이렇게 지웁니다.
reverse_proxy localhost:8080 {
    header_down -X-Powered-By
}
```

nginx와 Apache는 위처럼 해도 제품 이름(nginx, Apache)은 남고 버전만 빠집니다. X-Powered-By는 애플리케이션 설정에서 끄는 편이 확실합니다. 예를 들어 PHP는 expose_php = Off입니다. 버전을 감추어도 그 버전의 취약점은 남습니다. 노출된 버전이 제품의 보안 공지에 기재된 수정 버전보다 낮으면 업데이트를 함께 검토하십시오. 다만 운영체제 배포판의 패키지는 버전 번호를 그대로 둔 채 보안 수정만 반영하는 경우가 있으므로, 버전 번호만으로는 취약 여부를 판단할 수 없습니다. 배포판 패키지를 사용한다면 배포판의 보안 공지나 패키지 변경 내역에서 수정 여부를 확인하십시오.

### [HDR-07] 브라우저 기능 권한 정책

Permissions-Policy 헤더로 사이트가 쓰지 않는 브라우저 기능을 끄십시오. 쓰는 기능은 허용할 출처만 적으십시오.

nginx:

```nginx
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
```

Apache:

```apache
Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
```

Caddy:

```caddyfile
header Permissions-Policy "camera=(), microphone=(), geolocation=()"
```

빈 괄호 ()는 그 기능을 어디에서도 쓰지 못하게 한다는 뜻입니다. 사이트가 직접 쓰는 기능은 geolocation=(self)처럼 적으십시오. 이전 이름인 Feature-Policy는 문법이 달라서 값을 그대로 옮기면 브라우저가 무시합니다.

### [HDR-08] 교차 출처 창 분리

Cross-Origin-Opener-Policy 헤더를 넣어 다른 출처의 창이 이 페이지의 창을 참조하지 못하게 하십시오.

nginx:

```nginx
add_header Cross-Origin-Opener-Policy "same-origin-allow-popups" always;
```

Apache:

```apache
Header always set Cross-Origin-Opener-Policy "same-origin-allow-popups"
```

Caddy:

```caddyfile
header Cross-Origin-Opener-Policy "same-origin-allow-popups"
```

same-origin-allow-popups는 이 페이지가 연 팝업과의 연결은 유지합니다. 팝업으로 여는 결제 창이나 로그인 창이 없다면 same-origin이 더 엄격합니다. 반대로 이 페이지가 다른 사이트의 팝업으로 열려서 window.opener로 결과를 돌려주는 페이지라면 적용 전에 동작을 확인하십시오.

### [CKY-03] 쿠키 SameSite

쿠키에 SameSite=Lax나 SameSite=Strict를 넣으십시오.

다른 사이트에 넣어서 쓰는 기능 때문에 SameSite=None이 꼭 필요한 쿠키는 예외로 두고 이유를 기록하십시오.

### [DNS-01] CAA 레코드

도메인의 DNS에 CAA 레코드를 추가하여 인증서를 발급받는 인증기관만 지정하십시오.

레코드는 `example.com. CAA 0 issue "ca.example.net"` 형식이며, 값에는 인증기관이 문서로 안내하는 식별 이름을 넣습니다. 현재 인증서를 발급한 인증기관과 자동 갱신에 사용하는 인증기관을 먼저 확인하십시오. 목록에 없는 인증기관은 발급과 갱신을 거부합니다. CDN이나 호스팅 업체가 인증서를 대신 발급하는 경우에는 그 업체가 안내하는 인증기관을 포함해야 합니다. CAA 레코드는 하위 이름에도 적용되므로 하위 도메인이 다른 인증기관을 사용하는지도 확인하십시오.

### [DNS-02] DNSSEC 서명

DNS 서비스에서 DNSSEC 서명을 켜고, 도메인 등록업체를 통해 상위 영역에 DS 레코드를 등록하십시오.

두 단계가 모두 필요합니다. DS 레코드가 영역의 서명 키와 일치하지 않으면 서명을 검증하는 DNS를 사용하는 방문자가 사이트에 접속하지 못하므로, DNS 서비스가 안내하는 값을 그대로 등록하고 등록 후 다시 점검하십시오. DNS 서비스나 등록업체를 변경할 때는 해당 업체의 DNSSEC 이전 절차를 따르십시오. 호스트 이름이 별칭(CNAME)으로 다른 업체의 이름을 가리키면 그 영역의 서명 여부는 해당 업체가 정합니다.

적용 시 유의 사항은 다음과 같습니다.

- nginx의 `add_header`는 하위 블록(`location` 등)에 `add_header`가 하나라도 있으면 상위 블록의 설정이 적용되지 않습니다. nginx 1.29.3 이상이면 `add_header_inherit merge;`로 상위 블록 헤더를 이어받을 수 있습니다.
- Apache의 `Header` 지시어는 `mod_headers` 모듈이, `SSL`로 시작하는 지시어는 `mod_ssl` 모듈이 활성화되어 있어야 합니다.
- Caddy 예시는 Caddyfile의 사이트 블록 안에 넣습니다.
- 설정을 변경한 뒤에는 서버 설정을 다시 불러오고 재점검하여 결과를 확인하십시오.

## 부록

### 전송한 요청

HTTP는 읽기 전용 GET 요청만 전송했으며 응답 본문은 읽지 않았습니다. TLS는 핸드셰이크를 시작한 뒤 서버의 첫 응답을 받고 연결을 종료했습니다. HTTP 요청은 서버 접속 기록에서 User-Agent `webposture/0.16.0 (+https://github.com/kbj804/webposture)`로 찾을 수 있습니다. DNS 항목의 조회는 공개 DNS 리졸버로 보냈으며 이 표에 포함되지 않습니다.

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
| 11 | TLS `www.example.com:443 ClientHello (그룹 secp256r1만)` | `93.184.216.34` | HelloRetryRequest (TLS 1.3, TLS_AES_256_GCM_SHA384, secp256r1) |
| 12 | TLS `www.example.com:443 ClientHello (그룹 secp384r1만)` | `93.184.216.34` | HelloRetryRequest (TLS 1.3, TLS_AES_256_GCM_SHA384, secp384r1) |
| 13 | TLS `www.example.com:443 ClientHello (그룹 X25519MLKEM768만)` | `93.184.216.34` | alert handshake_failure |
| 14 | TLS `www.example.com:443 ClientHello (그룹 SecP256r1MLKEM768만)` | `93.184.216.34` | alert handshake_failure |
| 15 | TLS `www.example.com:443 ClientHello (그룹 SecP384r1MLKEM1024만)` | `93.184.216.34` | alert handshake_failure |
| 16 | TLS `www.example.com:443 ClientHello (그룹 MLKEM512만)` | `93.184.216.34` | alert handshake_failure |
| 17 | TLS `www.example.com:443 ClientHello (그룹 MLKEM768만)` | `93.184.216.34` | alert handshake_failure |
| 18 | TLS `www.example.com:443 ClientHello (그룹 MLKEM1024만)` | `93.184.216.34` | alert handshake_failure |
| 19 | TLS `www.example.com:443 ClientHello (그룹 SecP256r1MLKEM512만)` | `93.184.216.34` | alert handshake_failure |
| 20 | TLS `www.example.com:443 ClientHello (그룹 MLKEM512X25519만)` | `93.184.216.34` | alert handshake_failure |
| 21 | TLS `www.example.com:443 ClientHello (그룹 curveSM2MLKEM768만)` | `93.184.216.34` | alert handshake_failure |
| 22 | TLS `www.example.com:443 ClientHello (그룹 MLKEM1024X448만)` | `93.184.216.34` | alert handshake_failure |
| 23 | TLS `www.example.com:443 ClientHello (그룹 X25519Kyber768Draft00만)` | `93.184.216.34` | alert handshake_failure |
| 24 | TLS `www.example.com:443 ClientHello (그룹 SecP256r1Kyber768Draft00만)` | `93.184.216.34` | alert handshake_failure |
| 25 | TLS `www.example.com:443 핸드셰이크 (인증서 검증)` | `93.184.216.34` | 성공 (TLSv1.3) |

### 점검 방법과 한계

- 첫 페이지의 응답 헤더로 판정합니다. 로그인 이후 페이지, 다른 경로, 다른 하위 도메인은 점검하지 않았습니다.
- 다른 호스트로 가는 리다이렉트는 따라가지 않습니다. 소유 인증을 확인한 호스트에만 요청을 보냅니다.
- DNS 항목(DNS-01부터 DNS-03)은 공개 DNS 리졸버 두 곳(Cloudflare, Google)에 DNS over HTTPS로 조회하여 판정했습니다. 이 항목을 위해 점검 대상 서버나 도메인의 네임서버에 보낸 요청은 없습니다. 두 리졸버의 응답이 다르면 점검 불가로 판정합니다.
- DNS-01은 호스트 이름에서 상위 이름으로 올라가며 처음 나오는 CAA 레코드를 확인했습니다. 서버가 사용 중인 인증서의 발급 인증기관이 레코드에 포함되어 있는지는 대조하지 않았습니다. DNS-02의 검증 여부는 두 리졸버의 판단이며, DNS-03은 등록 도메인의 DS와 DNSKEY 레코드만 확인했습니다. 메일 관련 레코드(SPF, DMARC 등)는 점검하지 않습니다. 영역 전송 허용 여부(DNS-04)는 요청한 경우에만 확인하며(scan --exposure), 이 점검에서는 확인하지 않았습니다.
- 쿠키는 이름과 속성만 확인했습니다. 쿠키 값은 저장하지 않습니다. CKY-02의 세션 쿠키는 쿠키 이름으로 추정합니다.
- HDR-06은 요청에 `Origin` 헤더로 존재하지 않는 출처를 넣어 서버의 응답을 확인했습니다.
- HTML의 `meta` 태그로 지정한 정책은 점검하지 않습니다.
- TLS 항목은 조건을 하나씩 바꾼 ClientHello를 보내고 서버가 ServerHello로 답하는지, 경고(alert)로 거절하는지 확인했습니다. 접속한 주소 한 곳의 결과이며, 주소마다 설정이 다르면 결과도 다를 수 있습니다.
- 하이브리드 그룹은 키 공유를 비운 TLS 1.3 ClientHello에 서버가 HelloRetryRequest로 해당 그룹을 선택하는지로 판단합니다. 실제 브라우저의 선택은 브라우저가 보내는 키 공유에 따라 다를 수 있습니다.
- 인증서는 Mozilla 루트 인증서 목록으로 검증했습니다. 서버가 제시한 인증서 한 장만 확인했습니다. RSA와 ECDSA 인증서를 함께 사용하는 서버에는 다른 인증서가 더 있을 수 있습니다.
- SSL 3.0 이하는 별도로 점검하지 않습니다.
- 판정 근거가 불확실한 항목은 취약이 아니라 점검 불가로 표시합니다.

### 기준

- 판정 기준과 기준 매핑은 webposture의 `checks.yaml` 0.5 버전입니다. KISA 항목 코드는 2026년 상세가이드 원문에서, ISMS-P 번호는 KISA 인증기준 안내서(2023.11)에서 확인했습니다. 점검 항목과 기준 항목의 대응은 webposture의 해석입니다. 제출 자료에 인용하기 전에 원문의 판단 기준을 확인하십시오.
- KISA 열은 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」의 웹 항목 코드입니다. "(관련)"은 해당 항목의 판정 기준은 아니지만 같은 위험을 줄이는 설정임을 뜻합니다. 이 리포트에 사용된 코드: WEB-21 HTTP 리디렉션, SN 데이터 평문 전송, WEB-20 SSL/TLS 활성화, XS 크로스사이트 스크립트, IL 정보 누출, WEB-16 웹 서비스 헤더 정보 노출 제한, CC 쿠키 변조, CF 크로스사이트 요청 위조(CSRF).
- DNS 항목(DNS-01부터 DNS-03)에 대응하는 KISA 가이드 항목은 없습니다. 판정은 RFC 8659(CAA), RFC 9904와 RFC 9905(DNSSEC 알고리즘)를 근거로 합니다.
- ISMS-P 열은 인증기준 번호입니다. 이 대응은 webposture의 해석이며 심사 판단을 대체하지 않습니다. 이 리포트에 사용된 번호: 2.7.1 암호정책 적용, 2.7.2 암호키 관리, 2.10.3 공개서버 보안.
- 중요도(상, 중, 하)는 webposture가 정한 값입니다.

### 원본 데이터

같은 결과를 JSON으로 받으려면 `webposture scan www.example.com --format json`을 실행하십시오.
