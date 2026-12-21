# 구조

모든 진입점(CLI, Claude 스킬, 나중의 MCP 서버)은 하나의 코어를 쓰고, 코어는 소유 인증 관문을 지나야만 프로브를 실행해요.

```text
CLI / 스킬 / MCP
      │
      ▼
ownership.guard.require_verified()   ← 관문은 여기 한 곳
      │  VerifiedTarget
      ▼
probes  (관측: TLS 핸드셰이크, GET/HEAD)
      │  Observation
      ▼
checks  (판정: 양호 / 취약 / 해당 없음 / 점검 불가)
      │  Finding
      ▼
scoring, report  (양자내성 준비도 점수, 한국어 리포트, JSON)
```

## 설계 원칙

- **관문은 한 곳.** 프로브는 `VerifiedTarget`만 받고, `VerifiedTarget`은 `ownership.guard.require_verified()`만 만들 수 있어요. 이 함수는 부를 때마다 TXT 레코드를 다시 확인하고, 호스트가 공개 IP를 가리키는지도 봐요. 프로브는 `probes.run_probe()`로만 실행해요.
- **관측과 판정을 나눠요.** 프로브는 값만 모으고, 체크가 양호와 취약을 판정해요. 판정 로직은 네트워크 없이 테스트할 수 있어요.
- **기준은 데이터.** KISA, ISMS-P 매핑과 전환 일정은 `standards/`의 YAML 파일이에요. 기준이 바뀌면 데이터만 고쳐요.

## 디렉터리

| 경로 | 역할 |
| --- | --- |
| `src/naecheck/cli.py` | Typer 명령 |
| `src/naecheck/scan.py` | 프로브 실행, 판정, 리포트 조립 (`run_scan`) |
| `src/naecheck/audit.py` | 점검 기록 (`~/.naecheck/audit.log`) |
| `src/naecheck/models.py` | Target, Observation, Finding, Report |
| `src/naecheck/ownership/` | 토큰, DNS 확인, 저장소, 관문 |
| `src/naecheck/probes/` | TLS ClientHello, 인증서, HTTP 프로브 |
| `src/naecheck/checks/` | 항목별 판정 |
| `src/naecheck/scoring/` | 양자내성 준비도 점수 |
| `src/naecheck/standards/` | 점검 항목과 기준 매핑 데이터 |
| `src/naecheck/report/` | 한국어 리포트 템플릿과 렌더링 |
| `skills/naecheck/` | Claude 스킬 |
| `tests/unit/` | 네트워크 없이 도는 단위 테스트 |
| `tests/lab/` | Docker 테스트 서버 (M2) |

## HTTP 프로브가 지키는 것

- `target.addresses`로만 접속해요. URL에는 IP 주소를 넣고, 호스트 이름은 `Host` 헤더와 TLS SNI로 보내요. 인증서는 호스트 이름으로 검증해요.
- 같은 호스트의 HTTPS 리다이렉트만 3번까지 따라가요. 다른 호스트, 다른 포트, HTTP로 가는 리다이렉트는 따라가지 않고 `external_redirect`에 적어요.
- 응답 본문을 읽지 않아요. 쿠키 값은 관측 단계에서 지우고, 헤더는 판정에 쓰는 것만 남겨요.
- 모든 연결은 `probes.limits.RequestBudget`을 거쳐요. 점검 한 번에 100회, 초당 5회가 상한이에요.

## 판정 원칙

- 확실하지 않으면 취약이 아니라 점검 불가예요. 첫 페이지가 2xx가 아니면 "헤더가 없다"는 사실만으로 취약을 주지 않아요(`checks/page.py`).
- 서버에서 온 글자를 요약 문장에 넣을 때는 `checks.quote()`로 감싸요. 리포트가 Markdown이라서 헤더 값이 표나 링크를 깨뜨리지 못하게 하려는 거예요.
- 아직 구현하지 않은 항목은 `Report.skipped`에 넣어요. 빠진 항목이 양호로 읽히면 안 돼요.

## 새 프로브를 추가할 때

1. `probes/`에 클래스를 만들고 `run(self, target: VerifiedTarget) -> Observation`을 구현해요.
2. 호스트 이름을 다시 조회하지 말고 `target.addresses`로 연결해요. 인증할 때 확인한 주소예요.
3. 읽기 전용 요청만 보내요. 요청에는 `naecheck.USER_AGENT`를 넣어요.
4. `tests/unit/test_probes_gate.py`가 통과하는지 확인해요.
