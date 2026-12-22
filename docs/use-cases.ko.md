[English](use-cases.md) | 한국어

# 활용 사례

이 문서는 점검 결과를 활용하는 방법을 세 가지 상황으로 나누어 설명합니다. ISMS-P 심사 증빙 준비, 배포 파이프라인 점검, 양자내성암호 전환 현황 추적입니다. 이 문서의 모든 점검은 소유를 인증한 도메인을 대상으로 합니다([소유 인증 절차](https://github.com/kbj804/webposture/blob/main/README.ko.md#소유-인증-절차) 참고).

## 기본 절차

세 가지 상황은 같은 절차를 따릅니다.

1. 호스트를 점검합니다. 명령은 한 줄 요약을 출력하고 리포트를 생성합니다.
2. 리포트의 "우선 조치 항목"을 확인합니다. 취약 항목 가운데 중요도가 높은 세 가지와 각각의 조치 방법이 제시됩니다.
3. "조치 방법" 절의 설정 예시를 웹 서버, CDN 또는 로드밸런서에 적용합니다.
4. 다시 점검합니다. 조치한 항목의 판정이 "양호"로 바뀌며, 두 리포트가 변경 전후의 상태를 보여 줍니다. `--format html --baseline`을 사용하면 리포트 하나가 두 점검을 항목별로 비교합니다([docs/html-report.ko.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.ko.md)).

```bash
webposture scan www.example.com -o before.md
# before.md에 제시된 조치를 적용합니다
webposture scan www.example.com -o after.md
```

`webposture explain <점검 항목 ID>`는 점검을 수행하지 않고 한 항목의 기준과 조치 방법을 출력합니다.

## ISMS-P 심사 증빙

### 적용 상황

ISMS-P 인증심사나 사후심사를 준비하는 조직은 공개 웹 서버의 암호화 설정을 점검했다는 사실과 발견 사항을 조치했다는 사실을 증빙으로 남겨야 합니다. KISA 상세가이드에 따른 주요정보통신기반시설 취약점 분석·평가도 같습니다.

### 실행 방법

호스트와 날짜별로 HTML 리포트 하나와 JSON 파일 하나를 보관합니다. HTML 리포트는 사람이 읽고 인쇄하여 확인 서명을 남기는 문서이고, JSON 파일은 관측한 값을 보관하며 이후 점검과 비교하는 기준이 됩니다. 조치 후에는 `--baseline`을 지정하여 다시 점검하면 어떤 발견 사항이 조치되었는지 보여 주는 리포트가 생성됩니다. 일반 텍스트 파일이 필요하면 같은 판정을 담은 Markdown 리포트를 사용합니다.

```bash
mkdir -p evidence
webposture scan www.example.com --lang ko --format json -o "evidence/$(date +%F)-www.example.com.json"
webposture report "evidence/$(date +%F)-www.example.com.json" -o "evidence/$(date +%F)-www.example.com.html"

# 조치 후 다른 날: 이전 결과와 비교
webposture scan www.example.com --lang ko --format html \
  --baseline evidence/2027-01-04-www.example.com.json -o "evidence/$(date +%F)-www.example.com-follow-up.html"
```

### 결과 활용

| 리포트의 부분 | 증빙으로서의 용도 |
| --- | --- |
| 점검 개요 | 점검 일시, 대상, 방법, 도구와 점검 기준의 버전, 점검자와 확인자를 적는 칸 |
| KISA 가이드 항목별 결과, ISMS-P 인증기준별 결과 | 가이드 항목 또는 인증기준(2.7.1, 2.7.2, 2.10.3)별로 대응하는 점검 항목과 판정, 사람이 이어서 확인해야 할 범위 |
| 점검 항목별 상세 결과 | 항목별 판정, 판정 기준, 관측 값, 조치 방법과 적용할 설정 |
| 조치 계획 및 이행 확인 | 취약 항목별 조치 구분, 담당자, 완료 예정일, 조치 결과, 비고를 적는 칸 |
| 이전 점검과 비교(`--baseline`) | 발견 사항을 조치했다는 근거. 항목이 "조치됨"으로 표기되고 두 점검의 판정이 함께 제시됩니다 |
| 부록 "전송한 요청" | 점검한 내용과 시각. User-Agent로 서버 접속 기록과 대조할 수 있습니다 |

### 한계

- 리포트는 자가 점검 자료입니다. 심사와 심사원의 판단을 대체하지 않습니다. KISA 가이드도 항목별 최종 판단은 분석·평가 수행자가 한다고 밝히고 있습니다.
- KISA 가이드 항목의 자동 점검 결과는 외부 점검으로 확인할 수 있는 범위에 한정됩니다. 리포트는 다루지 않는 가이드 항목을 나열하므로, 해당 항목은 다른 방법으로 점검해야 합니다.
- 점검 항목과 KISA·ISMS-P 항목의 대응은 webposture의 해석입니다. 제출 자료에 항목 번호를 인용하기 전에 원문의 판단 기준을 확인하십시오.
- 호스트의 첫 페이지만 점검합니다. 로그인 이후의 페이지, 관리자 화면, 내부 시스템은 범위에 포함되지 않으며, 인증기준이 함께 요구하는 관리 체계도 다루지 않습니다.

## 배포 파이프라인 점검

### 적용 상황

웹 서버, CDN, 로드밸런서의 설정을 변경하는 과정에서 보안 헤더가 빠지거나 오래된 프로토콜 버전이 다시 허용되는 경우가 있으며, 이러한 변경은 눈에 잘 띄지 않습니다. 스테이징 호스트에 배포한 뒤 운영 환경에 반영하기 전에 점검하거나 운영 환경을 정기적으로 점검하면, 이러한 변경을 차단하거나 하루 안에 파악할 수 있습니다.

webposture는 공인 주소에만 접속하므로, 러너에서 인터넷을 통해 해당 호스트에 접속할 수 있어야 합니다. 사설 네트워크에 있는 스테이징 호스트는 점검할 수 없습니다.

### 실행 방법

두 가지 조건에서 작업이 0이 아닌 종료 코드로 끝납니다. `--fail-under B`는 양자내성 준비도가 B 등급에 미치지 못하면 종료 코드 1을 반환합니다. `jq` 명령은 JSON 출력의 언어 중립 코드를 사용하여, 중요도 상인 항목이 하나라도 취약이면 실패합니다.

```bash
webposture scan staging.example.com --format json -o report.json --fail-under B
jq -e '[.findings[] | select(.status == "fail" and .severity == "high")] | length == 0' report.json
```

러너에는 `webposture verify check`가 사용자의 컴퓨터에 기록한 인증 기록(`~/.webposture/domains.json`)이 있어야 합니다. 이 파일의 내용을 시크릿으로 저장하고 점검 전에 복원하십시오. 점검은 실행할 때마다 DNS TXT 레코드를 다시 확인하므로, 레코드를 삭제하면 파이프라인의 점검도 중단됩니다.

이 단계를 포함한 GitHub Actions 워크플로는 다음과 같습니다.

```yaml
name: Web posture
on:
  workflow_dispatch:
  schedule:
    - cron: "0 0 * * 1"

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: astral-sh/setup-uv@v5
      - name: Restore the verification record
        env:
          WEBPOSTURE_DOMAINS: ${{ secrets.WEBPOSTURE_DOMAINS }}
        run: |
          mkdir -p "$RUNNER_TEMP/webposture"
          printf '%s' "$WEBPOSTURE_DOMAINS" > "$RUNNER_TEMP/webposture/domains.json"
          echo "WEBPOSTURE_HOME=$RUNNER_TEMP/webposture" >> "$GITHUB_ENV"
      - name: Scan
        run: uvx webposture scan staging.example.com --format json -o report.json --fail-under B
      - name: Fail on high-severity findings
        run: jq -e '[.findings[] | select(.status == "fail" and .severity == "high")] | length == 0' report.json
```

### 결과 활용

| 종료 코드 | 파이프라인에서의 의미 |
| --- | --- |
| 0 | 점검을 마쳤고 기준을 충족했습니다 |
| 1 | 점검을 마쳤으나 준비도가 `--fail-under` 등급에 미치지 못했습니다(또는 `jq` 조건이 실패했습니다) |
| 2 | 러너에서 도메인이 인증되지 않았습니다. 점검하지 않았습니다. 시크릿과 TXT 레코드를 확인하십시오 |
| 3 | 네트워크 오류 등으로 점검을 수행하지 못했습니다. "통과"가 아니라 "알 수 없음"으로 처리하십시오 |

### 한계

- 작업 로그에는 호스트 이름과 취약 항목 수가 담긴 한 줄 요약이 남습니다. 공개 저장소에서는 로그가 공개됩니다. 호스트의 발견 사항을 공개해서는 안 되는 경우 비공개 저장소에서 워크플로를 실행하십시오.
- 시크릿에는 인증 토큰이 들어 있습니다. 토큰을 가진 사람은 TXT 레코드가 있는 동안 해당 도메인을 점검할 수 있으며, 그 밖의 작업은 할 수 없습니다.
- 러너는 해당 호스트와 DNS over HTTPS 리졸버 두 곳에 직접 접속할 수 있어야 합니다. 프록시를 통해서만 인터넷에 접속하는 러너에서는 점검할 수 없습니다.
- 위 워크플로를 그대로 실행하여 확인하지는 않았습니다. 구성 요소는 각각 확인했습니다. 실제 도메인 하나를 GitHub 호스팅 러너에서 인증하고 점검했으며, `WEBPOSTURE_HOME`에서 인증 기록을 읽는 동작과 종료 코드는 단위 테스트로 확인하고, `jq` 표현식은 리포트 예시의 JSON 출력에 실행하여 확인했습니다.

## 양자내성암호 전환 현황 추적

### 적용 상황

범국가 양자내성암호 전환 마스터플랜은 2035년을 전환 목표로 제시하며, NIST IR 8547은 양자에 취약한 공개키 알고리즘의 사용을 2030년 이후 자제하도록 규정합니다. 서비스별 전환 현황을 보고해야 하는 조직에는 한 번의 결과가 아니라 같은 방식으로 반복한 측정값이 필요합니다.

### 실행 방법

인증한 모든 호스트를 정기적으로 점검하고 JSON 파일을 보관합니다. `jq` 명령 하나로 점검 1회당 한 행인 표를 만들 수 있습니다.

```bash
mkdir -p pqc
for host in www.example.com api.example.com; do
  webposture scan "$host" --format json -o "pqc/$(date +%F)-$host.json"
done
jq -r '[.scanned_at[:10], .host, .pqc_score, .pqc_grade, .tls_preferred_group] | @csv' pqc/*.json
```

```text
"2027-01-04","www.example.com",40,"D",
"2027-04-05","www.example.com",90,"A","X25519MLKEM768"
```

### 결과 활용

| JSON 출력의 필드 | 의미 |
| --- | --- |
| `pqc_score`, `pqc_grade` | 0에서 100 사이의 준비도와 등급. 시간에 따른 추이와 호스트 간 비교에 사용합니다 |
| `pqc_breakdown` | 항목별 획득 점수. 다음에 조치할 항목을 보여 줍니다. 하이브리드 키 교환 지원 한 항목이 40점입니다 |
| `tls_groups` | 키 교환 그룹별 지원 여부. 기존 방식과 결합하지 않은 ML-KEM 그룹과 폐기된 Kyber 초안 그룹을 포함합니다 |
| `tls_preferred_group` | 하이브리드 그룹과 기존 그룹을 함께 제안했을 때 서버가 선택하는 그룹 |
| `certificate_signature` | 인증서의 서명 알고리즘. 참고용이며 점수에는 반영하지 않습니다 |

Markdown 리포트의 "전환 일정" 절은 국내외 일정을 출처와 함께 제시하므로, 현황 보고서의 배경 부분에 활용할 수 있습니다.

### 한계

- 점수는 webposture가 자체적으로 정한 지표입니다. 표준에 정의된 값이 아니며 공식 인증이 아닙니다.
- 호스트가 CDN 뒤에 있으면 점수는 원본 서버가 아니라 CDN 접속 지점의 상태를 나타냅니다. CDN을 식별한 경우 리포트에 그 사실을 기재합니다.
- 점수는 접속한 주소 한 곳의 TLS를 대상으로 합니다. 메일, VPN, 내부 서비스, 저장 데이터는 범위에 포함되지 않습니다.
- 위의 출력 두 줄은 형식을 보여 주는 예시이며 실제 사이트의 점검 결과가 아닙니다.
