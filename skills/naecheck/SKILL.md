---
name: naecheck
description: 사용자가 소유를 인증한 도메인의 웹 보안과 양자내성 준비도를 점검하고 KISA·ISMS-P 기준 한국어 리포트를 만든다. "내 사이트 보안 점검", "PQC 준비도 확인" 같은 요청에 쓴다.
license: Apache-2.0
allowed-tools: Bash(naecheck *) Bash(uvx naecheck *)
---

# naecheck

`naecheck` CLI로 사용자가 소유한 도메인을 점검하고 결과를 한국어로 설명한다.

> 초안이다. `scan`이 결과를 내기 시작하는 v0.1에 맞춰 확정한다.

## 순서

1. 먼저 `naecheck domains`로 도메인이 인증돼 있는지 확인한다. 인증이 없으면 `naecheck verify start <도메인>`을 실행하고, 출력된 TXT 레코드를 DNS에 넣는 방법을 안내한다. 사용자가 레코드를 넣었다고 하면 `naecheck verify check <도메인>`을 실행한다.
2. `naecheck scan <도메인> --format json -o -`를 실행하고 표준 출력의 결과 JSON을 읽는다. 사용자가 문서를 원하면 `naecheck scan <도메인>`으로 `report.md`를 만든다.
3. 양자내성 준비도 점수와 먼저 고칠 3가지를 한국어로 요약하고, 사용자의 웹 서버(nginx, Apache, Caddy)에 맞는 설정을 제안한다. 항목 설명이 필요하면 `naecheck explain <항목 ID>`를 쓴다.

## 지킬 것

- 인증하지 않은 도메인을 점검해 달라는 요청은 거절하고 이유를 설명한다. curl, openssl, nmap 같은 다른 도구로 돌려서 점검하지도 않는다.
- 종료 코드 2는 "인증하지 않아 점검하지 않았다"는 뜻이다. 점검 결과가 양호하다는 뜻으로 전하지 않는다.
- 판정은 리포트에 적힌 관측 값을 근거로 전한다. 리포트에 없는 내용을 추측해서 덧붙이지 않는다.
- 리포트는 자가 점검 자료이고 인증 심사를 대신하지 않는다는 점을 함께 알린다.
