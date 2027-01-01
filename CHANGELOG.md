# 변경 내역 (Changelog)

이 프로젝트의 주요 변경 사항을 기록합니다. 버전은 [유의적 버전](https://semver.org/lang/ko/)을 따르며, 1.0 이전에는 마이너 버전에서 CLI 옵션과 JSON 형식이 바뀔 수 있습니다.

Notable changes to this project. Each release has an English summary below the Korean text. Versions follow [Semantic Versioning](https://semver.org/); before 1.0, CLI options and the JSON format may change in minor versions.

## [Unreleased]

### 추가
- 저장소에서 현재 버전을 적는 곳이 서로 일치하는지 확인하는 `scripts/check_versions.py`를 추가했습니다. 패키지의 버전을 기준으로 `pyproject.toml`, `server.json`의 두 값, `CHANGELOG.md`의 최신 항목과 형식 및 링크, README(영어·한국어)의 한계 목록 문장과 로드맵 행, 예시 리포트 4개 파일, `webposture demo`의 데이터 2개 파일을 대조하고, 영어와 한국어로 관리하는 모든 문서에 적힌 버전 번호가 두 언어에서 같은지 확인합니다. `--tag` 옵션은 푸시할 태그가 패키지의 버전과 같은지 확인합니다. 표준 라이브러리만 사용하며 네트워크에 접속하지 않습니다. CI가 `main`에 대한 푸시와 풀 리퀘스트마다 실행하고, 같은 검사가 테스트에도 포함됩니다.
- 버전을 적는 곳을 한 번에 수정하는 `scripts/bump_version.py`를 추가했습니다. 새 버전 또는 `major`, `minor`, `patch`를 지정하면 패키지의 버전, `server.json`의 두 값, README(영어·한국어)의 한계 목록 문장과 로드맵 행을 수정하고, `CHANGELOG.md`의 `## [Unreleased]` 아래 내용을 날짜가 붙은 새 버전의 항목으로 바꾸어 링크를 추가하며, 예시 리포트와 `webposture demo`의 데이터를 다시 생성한 뒤 위 검사를 실행합니다. 수정하는 위치와 패턴은 검사 스크립트에 정의된 것을 사용합니다. 새 버전이 현재 버전보다 높지 않거나, `## [Unreleased]` 아래에 내용이 없거나, 로드맵 표에 새 버전의 행이 없는데 범위(`--scope-en`, `--scope-ko`)를 지정하지 않으면 아무것도 수정하지 않고 중단합니다. 파일만 수정하며 커밋, 태그, 푸시는 하지 않습니다. `--dry-run`은 변경 내용만 출력합니다.
- 버전 표기 검사가 변경 내역의 최신 항목이 비어 있지 않은지도 확인합니다. 이 항목이 릴리스 노트가 되기 때문입니다.

### 문서
- 릴리스 절차 문서(영어·한국어)를 위 두 스크립트를 사용하는 절차로 고치고, 검사가 확인하는 위치와 확인하지 않는 사항, 태그를 푸시하면 공개되는 곳(PyPI, GitHub 릴리스, MCP Registry)과 이 워크플로가 갱신하지 않는 곳(Glama 목록)을 정리했습니다.
- 변경 내역 끝의 링크 목록에 빠져 있던 0.14.0과 0.15.0의 링크를 추가했습니다. 위 검사가 찾아낸 누락입니다.
- MCP 문서(영어·한국어)의 한계 절에 0.15.0을 macOS의 Claude Code 2.1.358에서 실행한 결과를 기재했습니다. 비대화형 실행에서 도구 14개를 모두 호출했으며, 12개 도구는 예상한 결과 또는 거부를 반환했습니다. `audit`는 macOS에서 모든 항목을 "점검 불가"로 반환했고, `db_audit`는 `dbaudit` 추가 의존성이 없어 접속하지 않았습니다. Claude Code에서 실행해 보지 않은 범위(인증한 도메인의 점검, 실행 중인 데이터베이스, 지원하는 운영체제에서의 `audit` 판정, Windows, 대화형 화면)와 Claude Desktop에서 실행해 보지 않았다는 점도 함께 기재했습니다.
- 같은 문서에 세 가지 설명을 더했습니다. `audit`의 `root`는 서버가 실행 중인 컴퓨터의 운영체제를 기준으로 판정하므로 지원하지 않는 운영체제에서는 사본을 지정해도 모든 항목이 "점검 불가"라는 점, `uvx`로 실행하는 서버에서 `db_audit`를 사용하려면 `--from "webposture[mcp,dbaudit]"`로 서버를 다시 추가해야 한다는 점과 Claude Code의 해당 명령, `report`가 생성하는 리포트는 `lang`이 아니라 저장한 결과의 언어를 따른다는 점입니다. 동작은 변경되지 않았습니다.

### English summary

Added `scripts/check_versions.py`, which checks that the places in the repository that name the current version agree. Against the version of the package it compares `pyproject.toml`, the two values in `server.json`, the newest entry of `CHANGELOG.md` with the form and links of its entries, the sentence above the list of limitations and the roadmap row in the README (English and Korean), the four sample report files and the two data files of `webposture demo`, and it checks that every document kept in English and Korean names the same version numbers in both languages. The `--tag` option checks a tag that is about to be pushed against the version of the package. The script uses the standard library only and opens no network connection. CI runs it on every push to `main` and on every pull request, and the test suite runs the same checks. Added `scripts/bump_version.py`, which writes a new version into those places with one command. Given a version, or `major`, `minor` or `patch`, it raises the version of the package, the two values in `server.json`, and the sentence and the roadmap row in the README (English and Korean); turns the text under `## [Unreleased]` in `CHANGELOG.md` into the dated entry of the new version and adds its link; regenerates the sample reports and the data of `webposture demo`; and then runs the check. It takes its places and patterns from the check script. It stops and writes nothing when the new version is not above the current one, when nothing is written under `## [Unreleased]`, or when the roadmap has no row for the new version and no scope is given (`--scope-en`, `--scope-ko`). It changes files only and makes no commit, tag or push; `--dry-run` shows the changes. The check now also requires that the newest changelog entry is not empty, because that entry becomes the release notes. The release procedure (English and Korean) now follows these two scripts, lists what each of them covers and what neither does, and sets out what a pushed tag publishes (PyPI, the GitHub release, the MCP Registry) and what the workflow does not update (the Glama listing). Added the links of 0.14.0 and 0.15.0, which were missing from the list at the end of the changelog; the new check found the omission. The limitations of the MCP document (English and Korean) now record a run of 0.15.0 in Claude Code 2.1.358 on macOS: a non-interactive session called all fourteen tools, twelve returned the expected result or refusal, `audit` returned "could not check" for every item on macOS, and `db_audit` made no connection without the `dbaudit` extra. The document also lists what was not run in Claude Code (a scan of a verified domain, a running database, the verdicts of `audit` on a supported operating system, Windows, the interactive screen) and states that the server has not been run in Claude Desktop. The same document now explains that `audit` with `root` follows the operating system the server runs on, so a copy is not judged on an unsupported operating system; that a server started with `uvx` needs `--from "webposture[mcp,dbaudit]"` for `db_audit`, with the command for Claude Code; and that the report made by `report` keeps the language of the saved result whatever `lang` says. No behaviour changed.

## [0.15.0] - 2027-01-01

### 추가
- MCP 서버의 컨테이너 이미지를 빌드하는 `Dockerfile`을 추가했습니다. 이미지는 `uv.lock`에 기록된 버전의 의존성을 설치하고, 루트 권한이 없는 계정으로 `webposture mcp`를 실행합니다. 레지스트리에 게시하는 이미지는 없으며 저장소에서 빌드합니다. 컨테이너에서 각 도구가 접근할 수 있는 범위는 MCP 문서의 "컨테이너에서 실행" 절에 기술했습니다. CI가 이미지를 빌드하고 컨테이너에서 서버를 시작하여 도구 목록을 확인합니다.
- MCP 서버 목록 Glama가 저장소 관리자를 확인할 때 읽는 `glama.json`을 추가했습니다.
- 능동 점검(`scan --active`)이 확인했으나 시험하지 않은 입력을 요약에 기재합니다. 읽은 페이지에서 POST로 제출하는 폼이 확인되면 다섯 항목(CI, SI, XS, SF, FD)의 요약 끝에 그 개수와 POST로 보내는 입력은 시험하지 않는다는 내용을 더합니다. 읽은 페이지에 Livewire 컴포넌트가 있으면 CI(코드 인젝션)의 요약 끝에, 서버에서 설치 버전을 확인하여 Livewire의 보안 권고와 대조하라는 안내를 더합니다. 두 가지 모두 점검이 이미 읽은 페이지에서 확인하므로 요청은 늘지 않습니다. 능동 점검은 이전과 같이 GET만 보내고 폼을 제출하지 않으며, 판정 기준과 점수는 변경되지 않았습니다.
- 확인 기록지의 FU(악성 파일 업로드) 항목 안내에 확인할 사항을 더했습니다. 확장자 검증을 서버에서 허용 목록으로 수행하며 대소문자 변경, 이중 확장자, 이름 끝의 점이나 공백, 브라우저의 검증을 거치지 않은 요청으로 우회되지 않는지, 업로드 디렉터리에서 웹 서버가 스크립트를 실행하지 않는지(WEB-24), 업로드한 파일을 웹 문서 경로 밖에 저장하거나 서버가 정한 이름으로 저장하는지, 업로드를 받는 기능마다 확인했는지입니다.
- 리포트의 양자내성암호 전환 일정에 미국 5개 기관(ODNI, ONCD, NSA, CISA, NIST)의 2026년 12월 30일 후속 공동 성명을 추가했습니다. 성명의 원문에서 확인했습니다.

### 변경
- 조치 방법 문구 세 가지에 안내를 더했습니다. 판정 기준과 점수는 변경되지 않았습니다. TLS-06(인증서 키)의 문구에는 Certbot 5.11.0 이상이 ECDSA 키를 기본값 P-384로 생성한다는 점과 Let's Encrypt가 ACME 클라이언트의 기본값으로 384비트 ECDSA 키 또는 3072비트 RSA 키를 권고한다는 점을, PQC-01(하이브리드 키 교환)의 문구에는 Certbot이 Apache에 설치하는 옵션 파일의 `SSLOpenSSLConfCmd Curves` 줄을 확인하라는 안내를, EXP-04(관리자 페이지 노출)의 문구에는 시연·시험용 서버와 그룹웨어의 로그인 화면에도 같은 접근 제한을 적용하고 시연 서버를 내부 시스템과 분리하라는 안내를 넣었습니다.
- 조치 방법 문구 세 가지와 서버 설정 점검의 안내 두 가지에 2026년 12월 하순에 공개된 내용을 더했습니다. 판정 기준과 점수는 변경되지 않았습니다. TLS-06(인증서 키)의 문구에는 미국 5개 기관의 공동 성명이 P-256의 ECDSA와 Ed25519 같은, P-384·P-521 외의 소수체 타원곡선 암호를 신속히 전환하도록 권고했다는 점을, TLS-08(인증서 체인의 CA 키)의 문구에는 Android가 Chrome의 전환(2027년 3월) 직후에 ECDSA P-256 키의 공인 루트·중간 인증서의 신뢰를 중단할 계획이라는 점을, PQC-01(하이브리드 키 교환)의 문구에는 Android 12 이상의 지원 기기가 2027년 1월까지 `X25519MLKEM768`을 우선 사용하도록 변경된다는 점과 여러 TCP 세그먼트로 나뉜 ClientHello를 서버 앞단의 장비가 처리하는지 확인하라는 안내를 넣었습니다. 서버 설정 점검(`inspect`)의 IIS WEB-25(보안 패치) 안내와 확인 기록지의 WEB-25 안내에는, ASP.NET 애플리케이션을 운영하는 서버는 .NET Framework의 보안 업데이트가 설치되어 있는지와 업데이트 후 서버를 다시 시작했는지를 함께 확인하라는 내용을 넣었습니다.

### 문서
- README(영어·한국어)의 MCP 서버 절에 Glama 목록의 등록 페이지 링크와 점수 배지를 추가했습니다.
- TLS 점검 해설(`docs/checks/tls.md`)의 TLS-06에 2026년 12월에 변경된 인증서 키의 기본값과 권고를 더했습니다. Certbot 5.11.0(12월 8일)의 기본 곡선 변경과 `--reuse-key` 인증서의 예외, Let's Encrypt의 12월 3일 권고가 대상이며, Certbot의 변경 내역과 Let's Encrypt의 글에서 확인했습니다. Certbot이 이유로 든 NSA의 권고문 원문은 확인하지 못했습니다. P-256 키와 RSA 2048비트 키의 서버 인증서는 이전과 같이 양호로 판정합니다.
- 양자내성 점검 해설(`docs/checks/pqc.md`)의 PQC-01에 Certbot이 Apache에 설치하는 TLS 옵션 파일에 관한 안내를 더했습니다. Certbot 5.11.0까지의 파일은 키 교환 그룹을 하이브리드 그룹이 없는 목록으로 지정하고, 5.12.0(12월 15일)부터는 OpenSSL 3.5.0 이상으로 빌드한 Apache에 그 줄이 없는 파일을 설치합니다. Certbot의 변경 내역과 소스에서 확인했으며 실행 중인 서버에서는 확인하지 못했습니다.
- 노출 점검 해설(`docs/checks/exposure.md`)의 EXP-04에 2026년 12월에 공개된 두 사례와 그에 따른 조치 안내를 더했습니다. Apache Software Foundation의 12월 21일 공지(관리자 계정을 제공하던 공개 시연 서버를 통한 내부 인프라 접근)와 KFC코리아의 그룹웨어 침해(12월 31일 보도)가 대상입니다. 앞의 사례는 재단의 공지에서, 뒤의 사례는 언론 보도로 확인했으며 회사의 공지 원문은 확인하지 못했습니다. 시연 서버의 분리와 그룹웨어의 외부 접속 제한은 이 문서의 해석이며 해당 기관의 권고가 아닙니다.
- 능동 점검 해설(`docs/checks/active.md`)에 이 점검이 시험하지 않는 범위를 명시했습니다. 요청은 모두 GET이며, POST로 제출하는 폼과 프런트엔드 프레임워크가 자체적으로 보내는 요청은 시험하지 않습니다. SI(SQL 인젝션)에는 매트릭스클라우드의 사례(2026년 12월 29일 보도)를, CI(코드 인젝션)에는 Livewire의 2026년 12월 29일 보안 권고(GHSA-cj62-77f8-5j8p, 4.3.2부터 4.4.13까지 영향, 4.4.14에서 수정)를 예로 기술하고 참고 자료 절을 추가했습니다. 매트릭스클라우드의 사례는 보도로만 확인했으며, 보도는 경로가 된 입력을 밝히지 않았습니다. Livewire의 권고는 원문에서 확인했고, 설치된 버전이 페이지에 나타나지 않는다는 점은 Livewire의 소스에서 확인했습니다. SQL 인젝션 점검을 POST 폼까지 넓히는 방안은 적용하지 않았습니다. 폼을 제출하면 데이터가 바뀔 수 있으므로, 폼을 제출하지 않는다는 능동 점검의 원칙을 유지했습니다.
- TLS 점검 해설의 TLS-06에 미국 5개 기관의 2026년 12월 30일 후속 공동 성명을, TLS-08에 Android의 계획(Android 개발자 블로그, 2026년 12월 29일)을 더했습니다. 두 문서의 원문에서 확인했습니다. 성명이 안내한 NSA의 사이버보안 권고문 원문은 확인하지 못했으므로, 그 문서가 Certbot이 이유로 든 권고문과 같은 것인지는 확인되지 않았습니다. Android의 글은 신뢰 중단의 정확한 날짜를 제시하지 않습니다.
- 양자내성 점검 해설의 PQC-01에 Android의 하이브리드 키 교환 적용 일정과 서버 쪽 확인 사항을, "필요한 이유"에 미국 5개 기관의 공동 성명을, "인증서의 양자내성 전환"에 Android의 계획을 더했습니다.
- KISA 가이드 대응 문서(`docs/kisa-guide.md`)의 "판정의 한계"에 IIS의 WEB-25에 관한 항목을 추가했습니다. CVE-2026-142748(2026년 12월 8일 업데이트 배포)을 예로, .NET Framework의 보안 업데이트 확인, 업데이트 후 서버 재시작, 침해가 의심되는 서버의 ASP.NET 머신 키 교체를 기술합니다. Microsoft 보안 블로그의 안내와 Rapid7, Unit 42의 분석에서 확인했으며, Microsoft 보안 업데이트 가이드의 해당 항목은 확인하지 못했습니다. 이 취약점이 2026년 12월 국내 한 기업의 침해 사고에 이용되었다는 보도가 있으나, 한 매체의 보도에만 있고 같은 사고를 다룬 다른 매체의 보도에는 없으며 회사의 공지 원문도 확인하지 못하여 문서에 넣지 않았습니다.
- 같은 문서의 "담당자 확인으로만 다루는 항목"에 FU 항목의 안내가 묻는 사항과 RISS(한국교육학술정보원)의 사례(2026년 12월 29일 보도)를 더했습니다. 사례는 보도로만 확인했으며, 보도는 이용된 기능과 취약점을 밝히지 않았습니다.

### English summary

Added a `Dockerfile` that builds a container image of the MCP server. The image installs the dependency versions recorded in `uv.lock` and runs `webposture mcp` under an account without root rights. No image is published to a registry; it is built from the repository. What each tool can reach from inside a container is set out in the section "Running in a container" of the MCP document. CI builds the image, starts the server in a container and checks its list of tools. Added `glama.json`, the file that the MCP server directory Glama reads to confirm the maintainers of a repository. The MCP server section of the README, in English and Korean, links to the server's listing in the Glama directory and shows its score badge.

Three fix texts gain guidance; verdict criteria and scores are unchanged. The text for TLS-06 (certificate key) notes that Certbot 5.11.0 and later generate ECDSA keys on P-384 by default and that Let's Encrypt recommends 384-bit ECDSA keys or 3072-bit RSA keys as the default of ACME clients. The text for PQC-01 (hybrid key exchange) says to check the `SSLOpenSSLConfCmd Curves` line of the options file that Certbot installs for Apache. The text for EXP-04 (administrator pages) says to apply the same access restriction to the login pages of demonstration and test servers and of groupware, and to keep a demonstration server separated from internal systems.

The check guides follow. TLS-06 in `docs/checks/tls.md` describes the defaults and recommendations for certificate keys that changed in December 2026: the new default curve of Certbot 5.11.0 (8 December), the exception for certificates issued with `--reuse-key`, and the recommendation Let's Encrypt made on 3 December. These were confirmed in Certbot's change log and in the post by Let's Encrypt; the NSA advisory that Certbot gives as the reason was not read. A server certificate with a P-256 key or an RSA 2048-bit key passes as before. PQC-01 in `docs/checks/pqc.md` describes the TLS options file that Certbot installs for Apache: up to Certbot 5.11.0 the file sets the key exchange groups to a list without a hybrid group, and from 5.12.0 (15 December) a file without that line is installed on Apache built with OpenSSL 3.5.0 or later. This was confirmed in Certbot's change log and source, not on a running server. EXP-04 in `docs/checks/exposure.md` adds two cases made public in December 2026 and the guidance drawn from them: the notice of the Apache Software Foundation of 21 December (access to internal infrastructure through a public demonstration server that gave out administrator credentials) and the breach of KFC Korea's groupware (reported on 31 December). The first was confirmed in the foundation's notice and the second through press reports; the company's own notice was not read. Separating demonstration servers and restricting outside access to groupware are this document's reading, not recommendations of the organizations concerned.

The active checks (`scan --active`) now say in their summaries what they saw and did not test. When the pages read have forms submitted by POST, the summary of each of the five items (CI, SI, XS, SF, FD) ends with their number and the statement that input sent by POST is not tested. When a page read carries Livewire components, the summary of CI (code injection) ends with a sentence that says to check the installed version on the server against Livewire's security advisories. Both are taken from pages the check had already read, so no request is added. The active checks send GET only and submit no form, as before, and verdict criteria and scores are unchanged.

The assessment worksheet asks more under FU (malicious file upload): whether the extension is validated on the server against an allowlist and is not bypassed by another letter case, a double extension, a trailing dot or space, or a request that does not pass through the browser's validation; whether the web server does not execute scripts in the upload directory (WEB-24); whether uploaded files are stored outside the document path or under a name the server chooses; and whether every function that accepts uploads was checked. The post-quantum timeline in the report gains the follow-up joint statement of five US agencies (ODNI, ONCD, NSA, CISA, NIST) of 30 December 2026, confirmed in the statement itself.

Three more fix texts and two texts of the server-side inspection gain guidance from late December 2026; verdict criteria and scores are unchanged. TLS-06 notes that the joint statement recommends a quick transition away from cryptography on prime-field elliptic curves other than P-384 and P-521, such as ECDSA on P-256 and Ed25519. TLS-08 notes that Android plans to distrust public root and intermediate certificates with ECDSA P-256 keys shortly after Chrome's transition in March 2027. PQC-01 notes that supported devices running Android 12 and higher are moving to prefer `X25519MLKEM768` through January 2027, and says to check that the equipment in front of the server handles a ClientHello split across several TCP segments. The text of WEB-25 (security patches) for IIS in `inspect`, and the worksheet's text for WEB-25, say that on a server running ASP.NET applications the security updates of .NET Framework have to be checked as well, along with whether the server was restarted after the update.

The documents follow. The active check guide (`docs/checks/active.md`) states what the checks do not test: every request is a GET, and forms submitted by POST and the requests a front-end framework sends on its own are not tested. SI describes the MatrixCloud breach (reported on 29 December 2026) and CI describes Livewire's advisory of 29 December 2026 (GHSA-cj62-77f8-5j8p: versions 4.3.2 to 4.4.13 affected, fixed in 4.4.14), and the guide gains a references section. The MatrixCloud case was confirmed from one press report, which does not name the input that was used; Livewire's advisory was read, and that the installed version is not shown in the page was confirmed in Livewire's source. Widening the SQL injection check to POST forms was considered and not applied: submitting a form can change data, so the rule that the active checks submit no form is kept. TLS-06 and TLS-08 in the TLS guide describe the joint statement and Android's plan (Android Developers Blog, 29 December 2026), both confirmed in the original texts. The NSA Cybersecurity Advisory the statement refers to was not read, so it is not confirmed that it is the advisory Certbot cites, and the Android post gives no exact date for the distrust. The post-quantum guide adds Android's schedule for hybrid key exchange and what it asks operators to verify, the joint statement, and Android's plan for certificates. `docs/kisa-guide.md` gains an entry on WEB-25 for IIS under "Limits of the verdicts", with CVE-2026-142748 (updates released on 8 December 2026) as the example: checking the security updates of .NET Framework, rebooting the server after the update, and replacing the ASP.NET machine keys on a server where compromise is suspected. It was confirmed in Microsoft's guidance on its security blog and in the analyses by Rapid7 and Unit 42; the entry in Microsoft's Security Update Guide was not read. One press report says that this flaw was used in a breach at a Korean company in December 2026; another outlet's report on the same breach does not, and the company's notice was not read, so the case is left out of the document. The same document describes what the worksheet asks under FU and the RISS incident (reported on 29 December 2026), confirmed from press reports only; the report names neither the function nor the vulnerability that was used.

## [0.14.0] - 2026-12-30

### 추가
- 노출 점검 EXP-03(기본 설치 페이지 노출)이 Vite 개발 서버도 확인합니다. 경로 `/@vite/client`에 요청 하나를 더 보내, 응답이 Vite 개발 서버의 클라이언트 모듈이거나 개발 서버가 호스트 이름을 거부하는 화면(`server.allowedHosts`)이면 취약으로 판정합니다. 이 거부는 IP 주소로 보낸 요청에는 적용되지 않으므로 개발 서버가 외부에서 닿는 것으로 봅니다. Vite의 버전은 외부에서 확인할 수 없어, 판정은 개발 서버가 응답한다는 뜻이며 취약한 버전이라는 뜻이 아닙니다. 고정 경로가 31개에서 32개로, 노출 점검의 최대 요청 수가 50회에서 51회로 늘었습니다. 기본 점검은 이전과 같이 첫 페이지의 응답 본문을 읽지 않습니다. 표식은 Vite 2.9부터 8.3.7까지 일곱 개 버전의 배포본과 로컬에서 실행한 8.3.7 개발 서버에서 확인했으며, 실제 운영 사이트를 대상으로는 실행하지 않았습니다.
- 확인 기록지의 "불충분한 권한 검증"(IN) 항목에 로그인 없이 이용하는 조회 기능이 추측하거나 차례로 대입할 수 있는 값만으로 다른 사람의 정보를 반환하지 않는지와 응답에 화면에 표시하는 항목 외의 정보가 없는지를, "자동화 공격"(AU) 항목에 그런 조회 기능의 반복 요청이 제한되는지를 확인하는 질문을 더했습니다.
- MCP 서버에 로컬 점검 도구 여덟 가지를 추가했습니다: `inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit`, `assess_init`, `report`, `demo`. 0.6.0 이후 명령줄에만 있던 웹 서버 설정 점검, Unix·Windows·DBMS 점검, 네트워크 장비 설정 점검, 확인 기록지, 저장한 결과의 리포트, 예시 리포트를 MCP 클라이언트에서 호출할 수 있습니다. 각 도구는 해당 명령과 같은 코드를 호출하여 같은 결과를 반환하므로, 비밀 값 가림 처리도 명령줄과 같습니다. 점검 도구는 `format` 인자로 요약(`summary`, 기본값) 또는 명령의 JSON 문서(`json`)를 반환합니다.
- 도구의 인자는 모델이 정하므로 호출이 접근할 수 있는 범위를 서버 설정으로 제한했습니다. 경로 인자는 `WEBPOSTURE_MCP_PATHS` 환경 변수에 지정한 디렉터리 안에서만 받으며(지정하지 않으면 모든 경로 인자를 거부), 경로를 지정한 점검은 실행 중에도 같은 범위로 제한되어 설정의 `include` 줄이나 링크가 가리키는 디렉터리 밖의 파일을 읽지 않고 해당 항목을 "점검 불가"로 둡니다. `db_audit`는 이 컴퓨터 또는 `WEBPOSTURE_MCP_DB_HOSTS`에 지정한 호스트에만 접속하며, 지정한 호스트에서는 함께 지정한 포트(`host:port`) 또는 제품의 기본 포트에만 접속합니다. 데이터베이스 비밀번호는 `WEBPOSTURE_DB_PASSWORD`에서만 읽으며 어떤 도구의 인자도 아닙니다. 파일을 읽거나 데이터베이스에 접속하는 호출은 실행 전에 점검 기록(`audit.log`)에 `"via": "mcp"`와 함께 남깁니다.
- 공식 MCP Registry에 등록할 항목(`server.json`)을 저장소에 추가하고, 소유 확인에 쓰이는 `mcp-name` 표기를 README에 넣었습니다. 서버 이름은 `io.github.kbj804/webposture`입니다.
- 릴리스 워크플로가 PyPI 배포 뒤에 해당 버전을 공식 MCP Registry에 등록합니다(`.github/workflows/mcp-registry.yml`). 등록에 쓰는 토큰은 저장소에 두지 않으며, GitHub Actions가 실행마다 발급하는 OIDC 토큰으로 로그인합니다. 등록 도구(`mcp-publisher`)는 버전을 고정하고 서명을 검증한 뒤 실행합니다. 등록이 실패해도 PyPI 배포와 GitHub 릴리스에는 영향이 없으며, 등록만 다시 실행할 수 있습니다. 이 버전이 이 절차로 등록하는 첫 릴리스입니다.
- `report` 도구는 Markdown 리포트를 본문으로 반환하고, HTML 리포트는 크기(약 130kB) 때문에 `output`으로 지정한 새 `.html` 파일에 기록합니다. 이미 있는 파일은 덮어쓰지 않습니다.

### 수정
- 비밀 값을 가리는 규칙(`redact`)이 비밀 값이 없는 매우 긴 줄에서 줄 길이의 제곱에 비례하는 시간을 쓰던 문제를 고쳤습니다. 수만 자 길이의 줄 하나가 `inspect`와 `net-audit`를 수십 초 이상 멈추게 할 수 있었습니다. 반복 범위를 제한했으며, 가림 결과는 바뀌지 않습니다. 아울러 2,000자를 넘는 근거 줄은 잘라서 기록합니다.
- `webposture report`와 `assess init`이 지나치게 깊이 중첩된 JSON이나 매우 긴 숫자가 든 결과 파일에서 오류 메시지 없이 종료하던 문제를 고쳤습니다. 이제 읽지 못한 사유를 안내합니다.

### 문서
- 양자내성 점검 해설(`docs/checks/pqc.md`)의 국내 전환 일정에 금융위원회가 2026년 12월 28일 간담회에서 제시한 금융권 전환 추진 방안을 더했습니다. 언론 보도로 확인한 내용이며 금융위원회의 보도자료 원문은 확인하지 못했습니다. 판정과 점수에는 변화가 없습니다.
- 구조 문서(`docs/architecture.md`)에 남아 있던 노출 프로브의 경로 수와 요청 상한(25개, 40회)을 실제 값(32개, 52회)으로 바로잡았습니다.
- MCP 문서와 `scan` 도구 설명에 남아 있던 노출 점검의 요청 수 표기("최대 40회", "경로 25개")를 현재 값(최대 51회, 32개)으로 바로잡았습니다. 0.9.0과 0.12.0에서 경로를 추가할 때 함께 갱신되지 않았던 수치이며, 도구 설명의 경로 수는 이제 코드의 경로 목록에서 계산합니다.

### English summary

The EXP-03 exposure check (default and status pages) now also looks for a Vite development server. One more request goes to `/@vite/client`, and the check fails when the answer is the client module of a Vite development server or the page with which a development server refuses a host name (`server.allowedHosts`); that refusal does not apply to requests sent to an IP address, so the server counts as reachable from outside. The Vite version cannot be seen from outside, so the verdict says that a development server answers, not that it is vulnerable. The fixed-path list grows from 31 to 32 and the request ceiling of the exposure checks from 50 to 51. The default scan still does not read the response body of the first page. The marks were confirmed in the distributed files of seven Vite releases from 2.9 to 8.3.7 and against a development server of 8.3.7 started locally; the check was not run against a production site. The assessment worksheet gains questions on inquiry functions that can be used without logging in: under "insufficient authorization" (IN), whether another person's information can be looked up with values that are easy to guess or to enumerate and whether the answer holds more than the page displays; under "automated attacks" (AU), whether repeated requests to such a function are limited. Documentation: the post-quantum guide adds the transition plan for the financial sector that the Financial Services Commission set out on 28 December 2026 (confirmed from press reports; the Commission's own press release was not confirmed; no change to verdicts or score), and the architecture notes now give the real path count and request ceiling of the exposure probe (32 and 52, not 25 and 40). The MCP server gains eight tools for the local checks: `inspect`, `audit`, `windows_audit`, `db_audit`, `net_audit`, `assess_init`, `report` and `demo`. The inspection of web server configuration, the Unix, Windows and DBMS audits, the network-device audit, the assessment worksheet, the report from a saved result and the example report, which had been available on the command line only since 0.6.0, can now be called from an MCP client. Each tool calls the same code as its command and returns the same result, so secrets are masked exactly as on the command line. The audit tools take `format`: `summary` (the default) or `json`, the document the command writes. Because a model chooses the arguments, what a call may reach is limited by the server's configuration: a path argument is accepted only inside a directory listed in the `WEBPOSTURE_MCP_PATHS` environment variable (without it every path argument is refused). A check that was given a path stays confined while it runs: a file that an `include` line or a link points to outside those directories is not read, and the items that depend on it are "could not check". `db_audit` connects only to this machine or to a host listed in `WEBPOSTURE_MCP_DB_HOSTS`, and on a listed host only to the port listed with it (`host:port`) or the default port of the product. The database password is read from `WEBPOSTURE_DB_PASSWORD` only and is not an argument of any tool. A call that reads a file or connects to a database is written to the scan log (`audit.log`) with `"via": "mcp"` before it runs. The `report` tool returns the Markdown report as text and writes the HTML report (about 130 kB) to the new `.html` file named by `output`; an existing file is never overwritten. The repository gains the entry for the official MCP Registry (`server.json`) and the `mcp-name` line in the README that the Registry reads to confirm ownership; the name of the server is `io.github.kbj804/webposture`. The release workflow now registers each version on the official MCP Registry after the package is on PyPI (`.github/workflows/mcp-registry.yml`). No token is stored for this: the login uses the OIDC token that GitHub Actions issues to the run, and the registration tool (`mcp-publisher`) is pinned to a version and its signature is verified before it runs. A failed registration does not affect the PyPI release or the GitHub release, and the registration can be run again by itself. This version is the first to be registered this way. Fixes: the rule that masks secrets (`redact`) took time proportional to the square of the line length on a very long line with no secret in it, so one line of tens of thousands of characters could stall `inspect` and `net-audit` for tens of seconds or more; its repeats are now bounded and what it masks is unchanged. An evidence line longer than 2,000 characters is now cut. `webposture report` and `assess init` ended without a message on a result file with very deeply nested JSON or a very long number; they now say why the file could not be read. Documentation fix: the request counts of the exposure checks in the MCP document and in the description of the `scan` tool ("at most 40", "25 paths") are corrected to the current values (at most 51, 32 paths); they had not been updated when paths were added in 0.9.0 and 0.12.0, and the path count in the tool description is now computed from the path list in the code.

## [0.13.0] - 2026-12-29

### 추가
- `webposture demo` 명령을 추가했습니다. 도메인도 설정도 없이 전체 예시 리포트를 바로 보여 줍니다. README 위의 그림·예시 리포트와 같은 모의 응답 데이터를 패키지에 담아 렌더하며, 테스트용 예시일 뿐 실제 사이트를 점검한 결과가 아닙니다. `--format`(md·json·html)과 `--lang`(ko·en)을 받고, 기본은 표준 출력입니다.

### English summary

Added a `webposture demo` command that shows a full example report with no domain and no setup. It renders bundled mock-response data (the same report as the picture at the top of the README and the sample report), marked as an example and not the result of scanning a real site. It takes `--format` (md, json, html) and `--lang` (ko, en) and prints to standard output by default.

## [0.12.0] - 2026-12-28

### 추가
- 노출 점검 EXP-04(관리자 페이지 노출)에 Movable Type의 관리자 스크립트(`mt.cgi`)와 설치 마법사(`mt-wizard.cgi`) 경로를 흔히 쓰이는 두 설치 위치(`/cgi-bin/mt/`, `/mt/`)에 대해 추가했습니다. 설치 마법사(`mt-wizard.cgi`)는 CVE-2026-125615로 실제 공격이 관측되고 있습니다. 관리자 경로가 10개에서 14개로, 고정 경로가 27개에서 31개로 늘어, 노출 점검의 최대 요청 수를 48회로 조정했습니다.
- 확인 기록지의 "불충분한 권한 검증"(IN) 항목에, 첨부 파일과 내려받는 파일이 식별값이나 URL로 접근할 때 요청자의 권한을 검증하는지, 그리고 첨부를 클라우드 저장소에 두는 경우 저장소 객체의 접근 권한을 확인하는 질문을 더했습니다.

### 문서
- 노출 점검 문서와 CLI 도움말에 남아 있던 경로 수 표기(고정 경로 "25개", 관리자 경로 "8개")를 실제 값(31개, 14개)으로 바로잡았습니다. 0.9.0에서 Adminer 경로를 추가할 때 함께 갱신되지 않았던 수치입니다.

### English summary

Added Movable Type's administrator script (`mt.cgi`) and install-wizard (`mt-wizard.cgi`) paths to the EXP-04 administrator-page exposure check, at the two common install roots (`/cgi-bin/mt/` and `/mt/`). The install wizard (`mt-wizard.cgi`) has been under active exploitation as CVE-2026-125615. The administrator-path list grows from 10 to 14 and the fixed-path list from 27 to 31, so the exposure check's request ceiling is raised to 48. The assessment worksheet's "insufficient authorization" (IN) item gains a question on whether attachments and downloaded files verify the requester's authorization when reached by an identifier or URL, and on the storage-object permissions when attachments are kept in cloud storage. Documentation fix: the path counts in the exposure guide and CLI help ("25 fixed paths", "8 administrator paths") are corrected to the real values (31 and 14); they had not been updated when the Adminer paths were added in 0.9.0.

## [0.11.1] - 2026-12-27

### 수정
- `net-audit`: `snmp-server user` 줄의 SNMPv3 `auth`·`priv` 키가 결과에 남을 수 있던 문제를 고쳤습니다. 키를 가리는 규칙이 아는 알고리즘 표기(`sha`, `md5`, `aes 128` 등)만 처리해, `auth sha-2 256` 뒤나 `priv des56` 뒤처럼 다른 표기가 오면 키가 콘솔과 JSON 결과에 그대로 나왔습니다. 이제 `auth`·`priv` 뒤의 알고리즘과 키를 통째로 가려, 모르는 표기가 와도 키가 새지 않습니다(0.11.0의 `snmp-server host` 처리와 같은 방식).

### English summary

Security fix for `net-audit`: SNMPv3 `auth` and `priv` keys on an `snmp-server user` line could remain in the result. The masker handled only known algorithm spellings (`sha`, `md5`, `aes 128`, and so on), so a different spelling such as `auth sha-2 256` or `priv des56` left the key in the console and JSON output. The masker now redacts the whole algorithm-and-key span after `auth` and `priv`, so an unknown spelling can no longer expose the key, the same fail-closed approach used for `snmp-server host` in 0.11.0.

## [0.11.0] - 2026-12-26

### 추가
- `webposture net-audit`: 저장한 네트워크 장비 설정(`show running-config`)을 읽어 KISA 네트워크 장비 장(N-01~N-38)을 판정하는 새 로컬 점검. 지금은 Cisco IOS만 판정하며, 파일만 읽고 장비에 접속하지 않습니다. 비밀번호와 SNMP community 문자열은 결과에 남기지 않고, running-config가 생략하는 기본값은 항목별로 기본 상태를 정해 판정합니다. 기관 정책·망 구성·사용 여부·최신 버전에 달린 항목은 "확인 필요"로 둡니다. 가이드의 보안 장비 장(S-01–S-23)은 장비 설정 형식이 가이드에 없어 자동 점검하지 않고 확인 기록지로 다룹니다.

### English summary

Added `webposture net-audit`, a new local check that reads a saved network-device configuration (`show running-config`) and judges the KISA network-device chapter (N-01 to N-38). Only Cisco IOS is judged today; it reads only the file and connects to no device. Passwords and SNMP community strings are kept out of the result, and the defaults a running-config omits are judged from a per-item default state. Items that turn on an organisation's policy, the network topology, whether a service is needed, or an up-to-date version are left "needs review". The guide's security-equipment chapter (S-01 to S-23) is not automated, because the guide gives no device configuration format for it; those items are handled through the assessment worksheet.

## [0.10.1] - 2026-12-26

### 문서
- `webposture audit`의 도움말과 설명 문구를 실제 동작에 맞게 고쳤습니다. 0.10.0에서 Unix 점검을 Solaris·AIX·HP-UX로 넓혔는데도 `audit --help`와 일부 모듈 설명이 "Solaris·AIX·HP-UX는 아직 판정하지 않습니다"라고 남아 있었습니다. 기능 변화는 없고 문구만 바로잡았으며, README 로드맵의 v0.10 상태도 "공개"로 바꿨습니다.

### English summary

Documentation only: corrected the help and docstrings of `webposture audit` to match its behaviour. Version 0.10.0 extended the Unix audit to Solaris, AIX and HP-UX, but `audit --help` and a few module docstrings still said those operating systems were not judged yet. No behaviour changed; only the wording was fixed, and the README roadmap's v0.10 status is now "Released".

## [0.10.0] - 2026-12-26

Unix 서버 점검을 Solaris·AIX·HP-UX로 넓혔습니다. Unix 장 전체(U-01~U-67)를 각 OS의 파일에서 읽어 판정합니다. 파일로 볼 수 없는 서비스 관리자(SMF·lssrc·rc.config.d)로 켜져 있을 수 있는 항목은 양호로 두지 않고 "확인 필요"로 둡니다.

### 추가
- `webposture audit`가 Solaris·AIX·HP-UX에서도 Unix 장 전체(U-01~U-67)를 판정합니다. OS 계열을 판별하고 각 OS의 설정 파일(Solaris `/etc/default/*`·`/etc/inet/ntp.conf`, AIX `/etc/security/*` 스탠자, HP-UX `/etc/default/security`·`/etc/securetty`)을 읽으며, AIX 스탠자 파서를 더했습니다. 섀도 파일 경로(AIX `/etc/security/passwd`, HP-UX 트러스트 모드 `/tcb`), 시작 스크립트와 로그 디렉터리(`/var/adm` 포함) 위치를 OS별로 처리합니다. 파일 기반이라 실제 장비 없이 OS별 가짜 트리로 단위 테스트하고, 서비스 구동처럼 명령으로만 확인되는 항목은 "확인 필요"로 둡니다.

### 문서
- 적용 사례 문서([docs/case-study.ko.md](https://github.com/kbj804/webposture/blob/main/docs/case-study.ko.md))를 추가했습니다. 작성자가 직접 운영하는 사이트 한 곳을 2026년 12월 22일부터 25일까지 다섯 차례 점검하고 조치한 과정(CDN 설정, CAA 레코드, DNSSEC)과 남은 항목, 한계를 기록했습니다. 도메인은 밝히지 않습니다. README의 활용 사례 절에 링크를 추가했습니다.

### English summary

Extended the Unix server audit to Solaris, AIX and HP-UX. `webposture audit` now judges the whole Unix chapter (U-01 to U-67) on those families, reading each operating system's own files (Solaris `/etc/default/*` and `/etc/inet/ntp.conf`, AIX `/etc/security/*` stanzas, HP-UX `/etc/default/security` and `/etc/securetty`; the shadow file at AIX's `/etc/security/passwd`, and per-OS start-up script and log directories including `/var/adm`). The guide treats the four Unix families as one chapter, so the item codes are shared. The logic is file-based, so it is unit-tested with per-OS fixture trees rather than a live host; where a service could still be enabled through a manager this audit cannot read (SMF/inetadm, SRC/lssrc, rc.config.d), that item is left "needs review" rather than passed.

Documentation: a new document, [docs/case-study.md](https://github.com/kbj804/webposture/blob/main/docs/case-study.md), records how one site that the author runs was scanned five times from December 22 to 25, 2026 and fixed (CDN settings, a CAA record, DNSSEC), with what remains and the limits. The domain is not named. The README links to it from the use cases section.

## [0.9.0] - 2026-12-25

이 호스트의 Windows 설정을 읽어 KISA 가이드의 Windows 서버 장 전체(W-01~W-64)를 판정하는 새 점검 `webposture windows-audit`를 추가했습니다. 읽기만 하며 비밀 값은 결과에 남기지 않습니다.

### 추가
- `webposture windows-audit`: Windows에서만 실행하며 보안 정책(`secedit`), 레지스트리, 서비스·공유, 로컬 계정·그룹(PowerShell)을 읽어 KISA Windows 서버 계정·서비스·패치·로그·보안 관리 64개 항목을 판정합니다. 구체적인 레지스트리·서비스·정책 설정은 양호·취약으로 판정하고, 업무 판단·파일 권한·도메인 구성에 달린 항목은 "확인 필요"로 둡니다. 읽기만 하고, 비밀번호 해시·SNMP 커뮤니티 문자열 등 비밀 값은 결과에 남기지 않습니다.

### 문서
- README와 KISA 안내 문서(영어·한국어)에 `windows-audit`의 범위와 한계를 적었습니다.

### 검증
- 판정 로직은 가짜 collector로 단위 테스트합니다. CI는 실제 windows-latest 러너에서 점검을 한 번 돌려 64개 항목이 모두 판정되는지 확인합니다.

### 개선
- 노출 점검 EXP-04의 관리자 경로에 데이터베이스 관리 도구 경로(`/adminer.php`, `/adminer/`)를 추가했습니다.
- 점검 항목 해설에 안내를 보강했습니다. HDR-01(CSP)은 공용 CDN 전체 허용에 대한 주의와 CSP의 한계를, EXP-04는 배포 직후 재점검을 설명합니다.

### English summary

Added `webposture windows-audit`, a local Windows audit for the whole KISA Windows server chapter (W-01 to W-64): account, service, patch, log and security management. It runs on Windows only and reads the security policy (`secedit`), the registry, the services and shares, and the local accounts and groups (PowerShell) to judge the items. Concrete registry, service and policy settings are judged pass or fail; items that turn on business judgement, a file ACL or domain membership are left "needs review". It reads only and keeps no secret value (password hash, SNMP community string) in the result. The judging logic is covered by unit tests with a fake collector, and the audit is smoke-run on a real windows-latest runner in CI.

Also expanded the exposure check EXP-04 with database-administration tool paths (`/adminer.php`, `/adminer/`), and added guidance to the check docs: HDR-01 (CSP) on the risk of allowing a whole shared public CDN and on the limits of a CSP, and EXP-04 on re-checking right after a deployment.

## [0.8.0] - 2026-12-25

데이터베이스에 읽기 전용으로 접속해 KISA 가이드의 DBMS 장(D-01~D-26)을 판정하는 새 점검 `webposture db-audit`를 추가했습니다. PostgreSQL과 MySQL을 대상으로 하며, 비밀번호 해시·접속 문자열 등 비밀 값은 결과에 남기지 않습니다.

### 추가
- `webposture db-audit`: DB에 읽기 전용(SELECT·SHOW만)으로 접속해 KISA DBMS 항목을 판정합니다. PostgreSQL·MySQL을 대상으로 하고, 대상이 아닌 제품(Oracle·MS-SQL·Altibase·Tibero·Cubrid)의 항목은 "해당 없음"으로 둡니다. 비밀번호는 `WEBPOSTURE_DB_PASSWORD` 환경 변수로 받아 결과·로그에 남기지 않고, 해시 알고리즘 항목은 저장된 해시가 강한 알고리즘인지 여부만 읽습니다. 드라이버는 추가 구성으로 설치합니다: `pip install 'webposture[dbaudit]'`.

### 문서
- README와 KISA 안내 문서(영어·한국어)에 `db-audit`의 범위와 한계(대상 제품, 읽기 전용, 비밀값 비노출, 확인 필요 항목)를 적었습니다.

### 검증
- 단위 테스트가 가짜 읽기 전용 클라이언트로 전 항목을 점검합니다(전체 단위 테스트 1,339개). 실제 PostgreSQL 16과 MySQL 8에서도 판정과 비밀값 비노출을 확인했습니다.

### English summary

Added `webposture db-audit`, a read-only DBMS audit for the KISA DBMS chapter (D-01 to D-26) that judges PostgreSQL and MySQL. It connects read-only (SELECT and SHOW only), never records a password hash, connection string or other secret, and for the hash-algorithm item reads only whether a stored hash uses a strong algorithm. Items not in scope for the connected product, and the other products the guide covers (Oracle, MS-SQL, Altibase, Tibero, Cubrid), are left "not applicable". The database drivers install with the `dbaudit` extra. Verdicts were checked against a running PostgreSQL 16 and MySQL 8 and by unit tests with a fake client; the English and Korean docs state the scope and limits.

## [0.7.0] - 2026-12-25

서버 설정 점검(`webposture inspect`)이 IIS를 다루고, 새 명령 `webposture audit`가 KISA Unix 서버 장 전체(U-01~U-67)를 Linux에서 판정합니다. 능동 점검의 입력 탐색은 홈 페이지 너머 내부 페이지까지 넓혔습니다. 점검 결과 JSON 형식은 0.6.0과 같습니다.

### 추가

- 새 명령 `webposture audit`가 이 호스트의 운영체제 설정을 읽어 KISA 가이드 Unix 서버 장(U-01–U-67)의 항목을 판정합니다. 지금은 Unix 서버 장 전체 67개 항목(계정 U-01–U-13, 파일·디렉터리 U-14–U-33, 서비스 U-34–U-63, 패치 U-64, 로그 U-65–U-67)을 Linux에서 점검합니다. 계정 항목은 `/etc/passwd`·`/etc/group`(섀도 파일 내용 제외), `sshd_config`, `login.defs`, `pwquality.conf`·`faillock.conf`, PAM 파일, `securetty`, `profile` 등을 읽어 원격 root 로그인, 비밀번호 정책·잠금, UID 0 중복, 로그인 셸, 세션 종료 시간, 해시 알고리즘 등을 판정합니다. 파일·디렉터리 항목은 가이드가 지정한 파일(`/etc/passwd`, `/etc/shadow`는 권한 비트만, `/etc/hosts`, inetd/xinetd·syslog 설정, `/etc/services`, 시작 스크립트, 환경변수 파일과 홈 디렉터리, `/etc/hosts.lpd`)의 소유자·권한, `PATH`와 `umask`, `.rhosts`·`hosts.equiv`를 확인합니다. 권한은 비트로 비교합니다. 서비스 항목은 불필요한 서비스(finger·r 계열·telnet·tftp·NFS·RPC·SNMP 등)가 꺼져 있는지를 설정(`/etc/inetd.conf`, xinetd `disable`, systemd `.wants`)에서 보고, FTP·SNMP·메일(Sendmail·Postfix·Exim)·DNS(BIND)·cron·sudoers 설정을 확인합니다. SNMP 커뮤니티 문자열은 비밀에 준하여 값을 근거에 남기지 않고 복잡도만 판정합니다. 서비스 상태는 실행 중인 프로세스가 아니라 설정으로 판단합니다. 읽기만 하고 네트워크 요청이나 변경은 하지 않으며, 섀도 파일 내용 등 비밀 값은 읽지 않습니다(U-13은 해시 알고리즘을 `login.defs`와 PAM에서 판정). 운영 정책에 달린 항목(U-07·08·09, U-23 SUID/SGID, U-28 접속 IP·포트, U-33 숨김 파일, 메일·DNS 버전 U-45·U-49)은 확인 필요로 둡니다. 소유자 없는 파일·누구나 쓸 수 있는 파일처럼 파일 시스템을 훑는 항목은 상한이 있어, 아주 큰 호스트에서는 일부만 봤다고 알립니다. 패치·로그 항목은 OS·커널 버전(`/etc/os-release`), 시각 동기화(NTP·Chrony·timesyncd), syslog 설정, `/var/log` 파일의 소유자·권한을 봅니다. 결과는 `os-audit.json`에 저장되고, `--root`로 설정 사본 트리를 점검할 수 있습니다. 다른 OS(Solaris·AIX·HP-UX)는 차차 추가합니다.
- `webposture inspect`가 IIS 설정(`applicationHost.config`와 각 사이트의 `web.config`)을 읽어 가이드가 IIS를 대상으로 두는 16개 항목(WEB-02, 03, 05, 06, 08, 09, 10, 11, 12, 13, 14, 15, 19, 24, 25, 26)을 판정합니다. `--iis`로 `applicationHost.config` 파일이나 그 파일이 든 디렉터리를 지정합니다. 설정 파일을 읽기만 하고 네트워크 요청을 보내거나 서버에 쓰지 않으며, IIS는 Windows 전용이지만 점검은 어느 플랫폼에서든 파일을 읽습니다. WEB-05(미등록 ISAPI/CGI 허용), WEB-06(이중 인코딩), WEB-09(LocalSystem 응용 프로그램 풀), WEB-13(설정 파일 노출)은 설정에서 취약을 판정하고, 나머지는 Windows 권한이나 IIS 관리자 저장소 등 파일 밖 사안이라 확인 필요입니다.
- 사이트의 `web.config`가 서버 전체 설정을 재정의할 수 있는 항목(WEB-06, 08, 10, 13, 15, 19)은, 그 사이트의 `web.config`를 읽지 못하면(실 서버에서 흔한 경우) 서버 전체 양호 판정을 양호가 아니라 확인 필요로 보고합니다. WEB-09는 지정 계정(`SpecificUser`)으로 실행되는 풀을 확인 필요로 둡니다. 문서 형식(DTD)을 선언한 설정 파일은 읽지 않아 엔티티 기반 공격을 막습니다.

### 변경

- 능동 점검(`webposture scan --active`)이 홈 페이지뿐 아니라 홈 페이지가 링크한 같은 호스트의 페이지 몇 개(최대 4개)까지 읽어 입력을 찾습니다. 내부 페이지에만 있는 입력(예: 상세 페이지의 매개변수)도 SI·XS·FD·CI 점검의 대상이 됩니다. 입력을 최대 12개 찾을 때까지만 페이지를 읽고, 모든 요청은 소유를 인증한 호스트에만 GET으로 보내며, 정적 파일 링크는 따라가지 않습니다. 공유 예산과 429 중단 규칙은 그대로이고, SF는 여전히 점검 불가입니다.
- 능동 점검이 예산이나 429로 중간에 멈추면, 아직 시험하지 못한 입력이 남으므로 그때까지 징후가 없던 항목을 양호가 아니라 점검 불가로 판정합니다. 이전에는 일부만 시험하고도 양호로 나올 수 있었습니다(페이지를 더 읽게 되면서 드러난 문제).

### 문서

- KISA 가이드 문서(docs/kisa-guide)의 첫 문장이 "세 가지 방법"이라고 되어 있던 것을 제목·표와 같이 "네 가지 방법"으로 고쳤습니다.

### 검증

- 능동 점검, IIS 점검, Unix 계정·파일·디렉터리·서비스·패치·로그 점검의 단위 테스트를 더했습니다(단위 전체 1,318개, lab 94개). Unix 점검은 테스트용 `/etc`·홈 트리로 양호·취약·확인 필요를 대조하고, 비밀번호 필드 취약(U-04)에서 해시 값이, 섀도 파일 내용이, SNMP 커뮤니티 문자열이 근거에 남지 않는지, 읽지 못한 파일이 양호 판정을 점검 불가로 보류하는지도 확인합니다. 파일·디렉터리 점검은 독립 검토에서 드러난 거짓 양호·거짓 취약을 바로잡고 회귀 테스트를 더했습니다. U-14가 `MANPATH`·`CLASSPATH` 같은 다른 변수를 `PATH`로 오인하지 않도록 변수명을 정확히 비교하고, U-15가 소유자 없는 디렉터리도 찾으며, U-26이 `/dev/shm` 등 정상적인 tmpfs 파일을 취약으로 보지 않고, U-24·U-31이 그룹 쓰기 권한도 취약으로 보도록 고쳤습니다. 서비스 점검도 독립 검토를 거쳐, inetd의 RPC 항목(`rstatd/1-3`처럼 버전이 붙은 줄)을 인식하고, U-48은 EXPN과 VRFY가 둘 다 막혀야 양호로 보며, DNS의 모든 `allow-transfer`·`allow-update` 블록을 검사하고, 못 읽는 설정 파일(흔히 root 전용인 `snmpd.conf`)은 양호 대신 점검 불가로 보류하도록 고쳤습니다. 능동 점검은 중간에 멈추면 양호로 판정하지 않는지, 내부 페이지의 입력을 찾아 시험하는지, 크롤이 다른 호스트로 나가지 않고 정적 파일을 따라가지 않는지, 홈 페이지만으로 입력이 다 차면 페이지를 더 읽지 않는지, 읽는 페이지 수가 최대 4개로 제한되는지를 대조합니다. IIS 점검은 테스트용 설정과 IIS 설정 레퍼런스의 문서화된 기본값으로 각 판정을 확인했으며, 독립 검토에서 드러난 거짓 양호(사이트 `web.config`를 다 읽지 못했을 때의 과신, WEB-13의 `remove`로 인한 노출)와 WEB-09의 `SpecificUser` 과소 판정을 바로잡고 그에 대한 회귀 테스트를 더했습니다. 실행 중인 IIS 서버에서는 확인하지 않았고, JEUS·WebtoB는 실제 설정 샘플이 있어야 검증 가능한 점검을 만들 수 있어 아직 다루지 않습니다.

### English summary

A new command, `webposture audit`, reads this host's operating-system settings and judges the items of the KISA guide's Unix server chapter (U-01 to U-67), separate from the web items. It judges the whole Unix server chapter on Linux: all 67 items — account (U-01 to U-13), file and directory (U-14 to U-33), service (U-34 to U-63), patch (U-64) and log (U-65 to U-67). The account items read `/etc/passwd` and `/etc/group` (not the shadow file's contents), `sshd_config`, `login.defs`, `pwquality.conf` and `faillock.conf`, the PAM files, `securetty` and `profile`, and judge remote root login, the password policy and lockout, duplicate UID 0, login shells, the session timeout and the hash algorithm, among others. The file- and directory items check the owner and permission bits of the files the guide names (`/etc/passwd`, `/etc/shadow` by its bits only, `/etc/hosts`, the inetd/xinetd and syslog configuration, `/etc/services`, the start-up scripts, users' environment files and home directories, `/etc/hosts.lpd`), the `PATH` and `umask` settings, and `.rhosts`/`hosts.equiv`; permissions are compared bitwise. The service items read whether unnecessary services (finger, r-services, telnet, tftp, NFS, RPC, SNMP and the like) are turned off — from configuration (`/etc/inetd.conf`, xinetd `disable`, systemd `.wants`), not the live process list — and check the FTP, SNMP, mail (Sendmail, Postfix, Exim), DNS (BIND), cron and sudoers configuration; SNMP community strings are judged for strength without being copied into the result. The patch and log items read the OS and kernel version (`/etc/os-release`), the time-synchronisation configuration (NTP, Chrony, systemd-timesyncd), the syslog configuration, and the owner and permissions of the files under `/var/log`. It only reads, sends no network request and changes nothing, and it never reads the shadow file or other secrets (U-13 judges the hash algorithm from `login.defs` and PAM). Items that turn on operational policy are left "needs review": U-07, U-08, U-09, U-23 (SUID/SGID), U-28 (IP/port restriction), U-33 (hidden files), the mail and DNS version items U-45 and U-49, U-64 (patch policy) and U-66 (logging policy). The full-tree scans (ownerless files, world-writable files) are bounded and report when they saw only part. The result is written to `os-audit.json`, and `--root` audits a copied tree of settings. The other operating systems (Solaris, AIX, HP-UX) are added over time. An independent review of the file/directory and service checks confirmed the secret-safety and fixed would-be mis-verdicts — for the file items matching the `PATH` variable name exactly rather than any `*PATH`, catching ownerless directories, ignoring the tmpfs files under `/dev`, and treating group-write as non-owner write; for the service items recognizing version-suffixed RPC lines in inetd, requiring both EXPN and VRFY blocked, checking every DNS `allow-transfer`/`allow-update` block, and holding a pass back to "could not check" when a root-only config such as `snmpd.conf` cannot be read — each with a regression test.

The server-side inspection (`webposture inspect`) now reads IIS configuration (`applicationHost.config` and each site's `web.config`) and judges the 16 guide items that target IIS (WEB-02, 03, 05, 06, 08, 09, 10, 11, 12, 13, 14, 15, 19, 24, 25, 26). `--iis` names the file or the directory holding it. It only reads the files and sends no network request; IIS runs on Windows but the inspection reads the files on any platform. WEB-05, WEB-06, WEB-09 and WEB-13 are judged from the configuration; items that rest on Windows permissions or the IIS Manager store need review. A site's `web.config` can override the server-wide settings, so for the overridable items (WEB-06, 08, 10, 13, 15, 19) a server-wide pass is reported "needs review" rather than a pass when that site's `web.config` was not read, which is the usual case on a live server. A configuration file that declares a document type (DTD) is not read, closing entity-based attacks. An independent review found and this change fixes two would-be false passes (over-trusting a server-wide pass when a site's `web.config` was not read, and missing a `<remove>` that re-exposes a denied extension in WEB-13) and an under-flag (a `SpecificUser` application pool now needs review), each with a regression test. The IIS verdicts were checked against test configurations and the documented IIS defaults, not on a running IIS server; JEUS and WebtoB are not inspected yet, as a verifiable inspection needs a real configuration sample of each.

The active checks (`webposture scan --active`) now read inputs from a few same-host pages the home page links to (at most four), not just the home page, so inputs that live only on inner pages, such as a parameter on a detail page, are tested too. Pages are read only until twelve inputs are in hand; every request still goes by GET to the verified host only, static-file links are not followed, and the shared budget and the 429 stop are unchanged. SF is still "could not check". When the active checks stop early (budget or a 429) with inputs still untested, an item that showed no sign is now reported "could not check" rather than a pass; reading more pages made that stop routine, so this closes a would-be false pass. Fixed the KISA guide's opening sentence to say four ways, matching its title and table. The active checks have not yet been run against a service in operation. 1,264 unit tests and 94 lab tests in all. The JSON format is the same as in 0.6.0.

## [0.6.0] - 2026-12-24

KISA 가이드의 웹 관련 47개 항목 가운데 외부에서 판정할 수 없는 34개를 다루는 세 가지 방법을 추가합니다. 서버 설정 항목 19개는 서버에서 설정 파일을 읽어 판정하고(`webposture inspect`), 입력 처리 결함 5개(SQL 인젝션, 크로스사이트 스크립트, 파일 다운로드, 서버사이드 요청 위조, 코드 인젝션)는 소유를 인증한 도메인에만, 요청한 경우에만 무해한 표시값을 보내 판정하며(`webposture scan --active`), 나머지 Web Application 항목과 운영자의 판단이 필요한 항목은 담당자가 확인 기록지에 기록합니다(`webposture assess init`). 세 결과는 HTML 리포트의 KISA 가이드 항목별 결과에 외부 점검 결과와 함께 실립니다. 점검 항목은 39개가 되었으며, 점검 결과의 JSON 형식(`schema_version` 0.6)은 0.5.1과 같습니다.

### 추가

- `webposture inspect`: 실행한 서버의 Nginx, Apache HTTP Server, Tomcat 설정을 읽어 KISA 가이드의 서버 설정 항목 19개(WEB-01, 02, 03, 05, 06, 08, 09, 10, 11, 12, 13, 14, 15, 17, 19, 23, 24, 25, 26)를 서버별로 판정합니다. 설정 파일과 `include`된 파일, 파일의 권한과 소유자, 실행 중인 프로세스의 계정을 읽기만 하며 네트워크 요청을 보내지 않습니다. 도메인을 점검하지 않으므로 소유 인증을 사용하지 않으며, 소유 인증 관문과 프로브는 변경하지 않았습니다. 결과는 `inspection.json`에 저장됩니다(`kind` `webposture-inspection`, `schema_version` 0.1).
- 판정 값은 양호, 취약, 확인 필요(`review`), 해당 없음, 점검 불가입니다. "확인 필요"는 설정은 읽었으나 프록시 설정의 필요 여부처럼 운영자만 판단할 수 있는 부분이 남은 항목이며, 판단에 필요한 설정이 근거로 기록됩니다. WEB-24(업로드 경로)와 WEB-25(패치 적용)는 설정 파일만으로 판정할 수 없어 항상 확인 필요입니다. 가이드가 대상으로 두지 않는 서버는 해당 없음으로, 읽지 못한 설정은 점검 불가로 판정합니다. 설정의 일부만 읽은 경우(목록을 볼 수 없는 포함 디렉터리, 값이 없는 변수가 들어 있는 포함 경로, Apache의 매크로, 해석할 수 없는 Tomcat 파일, 풀리지 않은 WAR 파일)에는 그 부분이 바꿀 수 있는 항목의 양호 판정과 해당 없음 판정을 점검 불가로 보류하고 읽지 못한 부분을 결과에 기재합니다. 실행 계정에 조회 권한이 없는 파일, 값을 알 수 없는 변수가 들어 있는 경로도 같은 방식으로 처리합니다. Apache에서 `AllowOverride`나 `AllowOverrideList`가 `.htaccess`에서 항목이 다루는 설정을 바꾸도록 허용하면 WEB-05, 08, 10, 12, 19의 양호 판정은 확인 필요가 됩니다.
- 비밀번호는 결과에 기록하지 않습니다. Tomcat 관리자 비밀번호는 가이드의 복잡도 기준 충족 여부만, DB 연결은 리소스나 Realm의 이름과 종류만 기록합니다. 근거로 기록하는 설정 줄에서는 URL의 계정 정보와 쿼리 문자열, 이름에 `secret`, `password`, `token`, `key` 등이 들어 있는 항목에 주어진 값, 재작성 규칙이 환경 변수에 넣는 값, 로그를 넘겨받는 프로그램의 인수를 가립니다.
- `--nginx`, `--apache`, `--tomcat`으로 지정한 경로에 설정 파일이 없으면 오류로 종료합니다(종료 코드 3).
- `webposture assess init`: 자동 점검이 직접 판정하지 않는 가이드 항목을 판단 기준, 확인 방법과 함께 YAML 확인 기록지(`assessment.yaml`)로 생성합니다. 담당자가 항목마다 판정(양호, 취약, 해당 없음)과 근거를 기재합니다. `--result`는 그 점검이 직접 판정한 항목을 제외하고, `--inspection`은 서버 설정 점검의 결과를 참고용으로 기재합니다. 이미 있는 파일은 `--force` 없이 덮어쓰지 않습니다.
- `webposture report --inspection <파일> --assessment <파일>`: HTML 리포트의 KISA 가이드 항목별 결과에 서버 설정 점검과 담당자 확인으로 판정한 항목의 표(판단 기준, 서버별 결과와 근거, 담당자가 기록한 근거)와 가이드 웹 항목 47개의 판정 현황(판정 방법별 양호, 취약, 확인 필요, 점검 불가, 해당 없음의 수)을 추가합니다. 외부 점검이 직접 판정한 항목은 외부 점검의 결과를 따르며, 그 밖의 항목은 담당자의 기록, 서버 설정 점검의 순으로 결과를 정합니다. 서버 설정 점검이 점검 불가로 판정한 항목은 리포트가 다루지 않는 항목의 목록에 그대로 남습니다. 리포트는 서버 설정 점검이 리포트의 도메인과 대조되지 않았다는 점과 담당자의 기록이 검증된 내용이 아니라는 점을 표기합니다.
- `webposture scan --active`: 소유를 인증한 도메인에만, 요청한 경우에만 실행하는 능동 점검 5개(SI SQL 인젝션, XS 크로스사이트 스크립트, FD 파일 다운로드, SF 서버사이드 요청 위조, CI 코드 인젝션)를 추가합니다. 기본값은 꺼짐이며, `--active` 없이는 실행하지 않고 미점검으로 기재합니다. 점검은 홈 페이지가 드러내는 입력(링크·폼·입력 칸의 매개변수, 최대 12개)에만 무해한 표시값을 GET으로 보내 응답에 특정 신호가 나타나는지 봅니다. SI는 작은따옴표로 데이터베이스 오류를, XS는 인코딩되지 않은 반사를, FD는 웹 루트 밖 파일의 시작을, CI는 서버가 계산한 수식을 확인합니다. SF는 서버가 다른 주소에 닿게 하지 않으므로 URL로 보이는 매개변수만 단서로 제시하고 판정은 점검 불가로 둡니다. 운영체제 명령, SQL 조작 구문, 내부 주소로 가는 요청 등 파괴적이거나 상태를 바꾸는 요청은 보내지 않으며, 로그인·POST를 하지 않습니다. 응답은 앞부분만 읽고, 어떤 신호가 맞았는지만 기록하며 응답 본문은 저장하지 않습니다. 요청은 공유 예산(초당 5건, 스캔당 100건)을 따르고 서버가 429로 응답하면 멈춥니다. 소유 인증 관문은 변경하지 않았습니다.

### 변경

- HTML 리포트의 "이 점검이 다루지 않는 가이드 항목"에 세 방법(`webposture inspect`, `webposture scan --active`, `webposture assess init`)의 안내를 추가했습니다. 능동 점검을 실행하지 않은 리포트에는 어떤 항목이 `--active`로 확인되는지를 적습니다. 확인 기록지는 능동 점검이 판정한 항목을 제외하되, 점검 불가(SF, 입력 없음 등)인 항목은 그대로 남깁니다. 세 옵션을 지정하지 않은 리포트의 나머지 내용은 이전과 같습니다.

### 문서

- [KISA 가이드 항목 다루기](https://github.com/kbj804/webposture/blob/main/docs/kisa-guide.ko.md)를 추가했습니다. 세 가지 방법과 실행 순서, 서버 설정 항목 19개의 서버별 판정 기준, 능동 점검 5개의 판정 기준과 한계, 확인 기록지의 형식, 리포트에 반영하는 규칙, 검증한 범위를 기술합니다.
- [점검 항목 안내: 능동 점검](https://github.com/kbj804/webposture/blob/main/docs/checks/active.ko.md)을 추가했습니다. 능동 점검 5개 항목마다 판단 기준, 확인 방법, 보내는 요청과 저장하는 내용, 리포트 문구를 기술합니다.
- README, [HTML 리포트](https://github.com/kbj804/webposture/blob/main/docs/html-report.ko.md), [구조](https://github.com/kbj804/webposture/blob/main/docs/architecture.ko.md), [tests/lab](https://github.com/kbj804/webposture/blob/main/tests/lab/README.ko.md) 문서에 새 명령과 테스트를 반영했습니다.

### 검증

- 단위 테스트를 추가했습니다(전체 1,205개). 능동 점검은 전용 단위 테스트 16개로 확인했습니다. 홈 페이지가 드러내는 입력만 시험하는지, 페이지의 조작된 링크로 다른 호스트에 요청이 나가지 않는지, 인증한 호스트에만 쿠키 없이 보내는지, GET만 보내고 본문을 저장하지 않는지, 데이터베이스 오류·반사·경로 조작·계산된 수식을 각 항목이 취약으로 판정하는지, 반사된 비밀 값을 저장하지 않는지, 서버가 429로 멈추면 양호로 판정하지 않는지, `--active` 없이는 5개 항목을 미점검으로 두는지를 대조합니다. 운영 중인 서비스의 서버에 능동 점검을 실행한 사례는 아직 없습니다. `tests/lab/test_inspect.py`의 테스트 11개는 Nginx 1.24.0과 Apache 2.4.58에서 설정을 서버의 설정 검사에 통과시킨 뒤 서버마다 13개 판정 가운데 8개를 대조하고, 판정 네 가지가 근거로 삼는 동작(심볼릭 링크를 기본으로 따라가는 것, `alias`의 끝 슬래시 불일치, 2MiB 요청 본문의 거부와 허용, SSI가 켠 경우에만 동작하는 것)을 실행 중인 서버에서 관측합니다. 그 밖의 판정은 테스트용 설정을 사용한 단위 테스트로 확인했습니다.
- 판정 규칙은 독립 검토를 두 차례 받았습니다. 양호로 잘못 판정하는 설정 40여 건과 근거에 비밀 값이 남는 경우 6건이 확인되어 수정했으며, 사례마다 테스트를 추가했습니다. 배포 전 세 번째 검토에서는 블로커가 없었고, 압축된 샘플 WAR(docs.war, examples.war)를 Tomcat WEB-11이 잡지 못하던 점(테스트와 함께 수정)과 적재형 모듈과 함께 정적으로 컴파일해 넣은 CGI·SSI 모듈을 감지하지 못하는 점(문서에 명기)을 지적했습니다. 같은 종류의 사례가 더 남아 있을 수 있으므로, 양호 판정은 점검한 범위에서의 결과로 다루어야 합니다.
- Tomcat의 판정은 단위 테스트로 확인했고, Tomcat 10.1 소스 저장소의 기본 설정 파일은 점검을 직접 실행하여 확인했습니다. 실행 중인 Tomcat에서는 확인하지 못했습니다. IIS, JEUS, WebtoB는 지원하지 않습니다. 운영 중인 서비스의 서버에서 실행한 사례는 아직 없습니다.

### English summary

Three ways to cover the 34 of the KISA guide's 47 web items that cannot be judged from outside.

- `webposture inspect` runs on the server, reads the configuration of Nginx, Apache HTTP Server and Tomcat (the configuration files and what they include, file modes and owners, the accounts of the running processes) and judges the 19 server-side items per server. It sends no network request and changes nothing. It does not scan a domain, so ownership verification is not involved, and the ownership gate and the probes are unchanged. The result is saved as `inspection.json` (`kind` `webposture-inspection`, `schema_version` 0.1). A path given with `--nginx`, `--apache` or `--tomcat` that holds no configuration file ends the command with exit code 3.
- Verdicts are pass, fail, needs review (`review`), not applicable and could not check. "Needs review" marks an item whose configuration was read but which turns on a judgment only the operator can make, with the relevant settings recorded as grounds. WEB-24 and WEB-25 always need review. A configuration that could not be read is "could not check". When only part of it was read (an included directory that cannot be listed, an include path with a variable that has no value, an Apache macro, a Tomcat file that cannot be parsed, a WAR file that is not unpacked), a pass or "not applicable" that part could change is held back to "could not check" and the result names what was not read. A file this account may not look at and a path with a variable that has no known value are treated the same way. On Apache, a pass on WEB-05, 08, 10, 12 and 19 becomes "needs review" where `AllowOverride` or `AllowOverrideList` lets `.htaccess` files change the setting the item is about.
- Passwords are never recorded. In the configuration lines kept as grounds, credentials and query strings in URLs, the value given to a name with `secret`, `password`, `token`, `key` or the like in it, the value a rewrite rule puts into the environment and the arguments of a program a log is piped to are masked.
- `webposture assess init` writes a YAML worksheet (`assessment.yaml`) of the guide items the outside check does not judge directly, with the criterion and what to look at; the assessor fills in a verdict and the grounds. `--result` leaves out the items that scan judged directly, `--inspection` notes the result of the inspection for reference, and an existing file is not overwritten without `--force`.
- `webposture report --inspection <file> --assessment <file>` adds to the HTML report a table of the items judged on the server and by the assessor and the verdicts over the 47 items by way of judging. An item an outside check judges directly keeps that result; otherwise the assessor's record comes first, then the inspection. An item the inspection could not check stays in the list of items the report does not cover. The report states that the inspected server was not matched to the domain and that the assessor's record is not verified.
- `webposture scan --active` adds five active checks (SI SQL injection, XS cross-site scripting, FD file download, SF server-side request forgery, CI code injection) that run only against a domain whose ownership was verified, and only when asked for. They are off by default; without `--active` they are listed as not run. Each sends a benign marker by GET into the inputs the home page exposes (parameters of links, forms and input fields, up to 12) and looks for a signal in the answer: a database error from a single quote (SI), an unencoded reflection (XS), the start of a file outside the web root (FD), a number the server computed (CI). SF does not make the server reach another address, so it only points out a parameter that looks like a URL and its verdict is "could not check". No destructive or state-changing request is sent (no operating system commands, no SQL manipulation, no request to an internal address), and nothing logs in or uses POST. Only the start of each answer is read; only which signal matched is recorded, never the body. Requests follow the shared budget (5 per second, 100 per scan) and stop when the server answers 429. The ownership gate is unchanged.
- Changed: the section "Guide items this scan does not cover" of the HTML report now points to the three ways (`webposture inspect`, `webposture scan --active`, `webposture assess init`). A report made without the active checks notes which items `--active` would confirm, and the assessment worksheet leaves out the items the active checks judged while keeping those that were "could not check" (SF, no inputs). The rest of a report made without the options is as before. The JSON format of a scan result (`schema_version` 0.6) is the same as in 0.5.1; the check count is now 39.
- Documents: new [Covering the KISA guide](https://github.com/kbj804/webposture/blob/main/docs/kisa-guide.md) and a new [check guide for the active checks](https://github.com/kbj804/webposture/blob/main/docs/checks/active.md); the README and the HTML report, architecture and tests/lab documents describe the new commands and tests.
- Verification: unit tests were added (1,205 in all). The active checks are covered by 16 dedicated unit tests: that only the inputs the home page exposes are tested, that a crafted link on the page cannot send a request off the verified host, that requests go only to the verified host with no cookie, that only GET is used and no body is stored, that each item judges a database error, a reflection, a path traversal and a computed expression as a fail, that a reflected secret is not stored, that a 429 stop is not read as a pass, and that without `--active` the five items are left as not run. The active checks have not yet been run against the server of a service in operation. 11 lab tests on Nginx 1.24.0 and Apache 2.4.58 pass the configurations through the server's own check, compare 8 of the 13 verdicts of each server and observe on a running server that symbolic links are followed by default, that an `alias` whose trailing slash does not match reads the parent directory, that a 2 MiB request body is refused by default and accepted with `client_max_body_size 0`, and that SSI runs only when it is on. The other verdicts are covered by unit tests on test configurations. The verdict rules went through two independent reviews, which found about 40 configurations wrongly judged a pass and 6 cases of a secret left in the grounds; all were fixed, each with a test. A third review before this release found no blocker; it noted that a packed sample WAR (docs.war, examples.war) was not flagged by Tomcat WEB-11, now fixed with a test, and that a CGI or SSI module compiled in statically alongside loadable modules is not detected, noted in the docs. More cases of the same kind may remain, so a pass is to be read as a result within what was checked. Tomcat is covered by unit tests, and the default configuration files of the Tomcat 10.1 source repository were run through the inspection by hand; nothing was confirmed on a running Tomcat. IIS, JEUS and WebtoB are not supported, and the inspection has not yet been run on the server of a service in operation.

## [0.5.1] - 2026-12-24

점검 항목의 판정 기준과 JSON 형식은 0.5.0과 같으며, TLS-08과 HDR-05의 안내 문구를 보완했습니다.

### 변경

- TLS-08(인증서 체인의 CA 키): 체인의 루트 인증서가 ECDSA P-256 키이면 취약 요약에 Microsoft가 Windows에 대해 공지한 날짜(2027-02-23)를 함께 기재합니다. Microsoft Trusted Root Program은 2026년 12월 4일에 ECDSA P-256 키의 루트 인증서의 신뢰를 Windows에서 2027년 2월 23일에, Microsoft Edge에서 2027년 3월 15일에 제거하겠다고 공지했습니다. 이 공지가 명시한 대상은 루트 인증서이므로, 중간 인증서만 해당하는 체인의 요약은 이전과 같습니다. 판정은 바뀌지 않습니다.
- TLS-08의 조치 방법(`webposture explain TLS-08`)에 루트 인증서가 해당하는 경우의 기한(2027-02-23)을 추가했고, 리포트의 양자내성암호 전환 일정에 Microsoft의 공지를 추가했습니다(기준일 2026-12-24).
- HDR-05(서버 정보 노출)의 조치 방법 참고 사항에 다음 내용을 추가했습니다. 버전을 감추어도 그 버전의 취약점은 남으므로, 노출된 버전이 제품 보안 공지의 수정 버전보다 낮으면 업데이트를 함께 검토합니다. 운영체제 배포판의 패키지는 버전 번호를 그대로 둔 채 보안 수정만 반영하는 경우가 있으므로, 배포판의 보안 공지나 패키지 변경 내역에서 수정 여부를 확인합니다.

### 문서

- [점검 항목 해설: TLS](https://github.com/kbj804/webposture/blob/main/docs/checks/tls.ko.md#tls-08-인증서-체인의-ca-키)의 TLS-08에 Microsoft Trusted Root Program의 공지와 Microsoft Edge 팀의 공지(2027년 3월 15일까지 ECDSA P-256 키의 CA로 이어지는 사이트 인증서의 신뢰 중단)를 추가하고, 루트 인증서가 해당하는 경우의 보고서용 문장을 추가했습니다.
- [점검 항목 해설: 헤더](https://github.com/kbj804/webposture/blob/main/docs/checks/headers.ko.md#hdr-05-서버-정보-노출)의 HDR-05의 "조치와 영향"에 노출된 버전이 오래된 경우의 안내를 추가했습니다. 예시로 nginx 보안 공지에 기재된, 1.30.9와 1.31.11(2026년 12월 9일 배포)에서 수정된 취약점 6건을 제시합니다. 배포판이 이 6건을 수정했는지는 확인하지 않았습니다.
- 날짜와 버전은 Microsoft, nginx의 원문에서 확인했으며, 원문의 주소는 각 해설 문서의 참고 자료에 있습니다.

### English summary

The verdict rules and the JSON format are the same as in 0.5.0; the guidance of TLS-08 and HDR-05 was extended. TLS-08: when the root certificate of the chain has an ECDSA P-256 key, the fail summary now also gives the date Microsoft announced for Windows. On 4 December 2026 the Microsoft Trusted Root Program announced that it will remove trust in ECDSA P-256 root certificates on Windows on 23 February 2027 and in Microsoft Edge on 15 March 2027. That announcement names root certificates, so the summary of a chain in which only an intermediate certificate is affected is unchanged, and no verdict changes. The fix for TLS-08 states the earlier deadline for an affected root, and the migration timeline in the reports lists the announcement (as of 2026-12-24). HDR-05: the note of the fix now says that hiding the version leaves the vulnerabilities of that version in place, that an update should be considered when the exposed version is lower than the fixed version in the product's security advisories, and that distribution packages can carry security fixes without a new version number, so the distribution's advisories or the package changelog decide. Documents: the check guide for TLS-08 describes the two Microsoft announcements (the root program's, and the Edge team's plan to stop trusting site certificates that chain to a CA with an ECDSA P-256 key by 15 March 2027) and adds report wording for an affected root; the guide for HDR-05 has a new paragraph under "Fix and impact" on an old exposed version, with the six nginx vulnerabilities fixed in 1.30.9 and 1.31.11 (released 9 December 2026) as the example. Whether distributions have fixed those six was not checked. Dates and versions were confirmed in the announcements and advisories themselves, which the references of each guide link.

## [0.5.0] - 2026-12-24

KISA 가이드의 웹 관련 47개 항목(웹 서비스 26개, Web Application 21개) 가운데 외부에서 판정하는 항목을 8개에서 13개로 늘리고, 나머지 항목의 확인 방법을 HTML 리포트에 싣습니다. 점검 항목은 29개에서 34개(기본 점검 25개, 요청한 경우에만 실행하는 점검 9개)가 됩니다. 기존 29개 항목의 판정 기준과 JSON 형식(`schema_version` 0.6)은 0.4.0과 같으며, 점검 기준 버전은 0.5가 됩니다. 기본 점검의 `findings`에 TLS-09가 추가되고, `--exposure`를 지정하지 않은 결과의 `skipped`에 네 항목이 추가됩니다.

### 추가

- TLS-09 TLS 활성화(중요도 상): 443번 포트에서 TLS 연결이 성립하는지 확인합니다. KISA 가이드의 WEB-20(SSL/TLS 활성화)을 직접 판정하는 항목이며, 이전에는 TLS-02부터 TLS-05까지가 이 항목의 관련 점검으로만 표기되었습니다. 연결을 새로 만들지 않고 기존 프로브의 결과로 판정합니다. 80번 포트가 HTTP로 응답하는데 443번 포트가 연결을 거부하면 취약, 443번 포트가 다른 이유로 응답하지 않으면 점검 불가로 판정합니다.
- EXP-05 기본 에러 페이지(중요도 하)와 EXP-06 에러 페이지의 정보 노출(중요도 중): 노출 점검이 이미 요청하는 존재할 수 없는 경로의 응답을 사이트의 에러 페이지로 확인합니다. EXP-05는 nginx, Apache HTTP Server, Tomcat, IIS, Python 내장 서버의 기본 에러 페이지인지, EXP-06은 서버 버전, 스택 트레이스, 서버의 파일 경로, 프레임워크의 디버그 페이지가 표시되는지 확인합니다. KISA 가이드의 WEB-22(에러 페이지 관리)와 EP(에러 페이지 적용 미흡)에 대응합니다. 이 두 항목을 위해 추가로 보내는 요청은 없으며, 표시된 내용은 리포트에 기록하지 않습니다.
- EXP-07 WebDAV 활성화(중요도 중)와 EXP-08 불필요한 HTTP 메서드(중요도 하): 노출 점검이 경로 요청을 마친 뒤 OPTIONS 요청 두 개(첫 페이지와 존재할 수 없는 경로)와 TRACE 요청 하나(첫 페이지)를 보냅니다. EXP-07은 OPTIONS 응답에 WebDAV를 알리는 헤더가 있는지, EXP-08은 서버가 TRACE 요청의 내용을 돌려주는지 확인하며, OPTIONS 응답의 `Allow` 헤더에 적힌 쓰기 메서드를 요약에 기재합니다. KISA 가이드의 WEB-18(웹 서비스 WebDAV 비활성화)과 WM(불필요한 Method 악용)에 대응합니다. PUT, DELETE처럼 서버에 저장된 내용을 바꾸는 요청은 보내지 않습니다.
- 다섯 항목의 조치 방법과 nginx, Apache, Caddy 설정 예시를 추가했습니다(`webposture explain EXP-07` 등).
- HTML 리포트의 "이 점검이 다루지 않는 가이드 항목"이 항목 이름의 목록에서 표로 바뀌었습니다. 항목마다 가이드 판단 기준의 요지와 쪽 번호, 확인 방식(외부 점검, 능동 시험(입력값 조작), 능동 시험(계정 필요), 서버 내부 확인), 확인 방법을 제시합니다. 대응 점검 없이 관련 점검만 있는 항목에는 "직접 확인하는 방법"을 함께 표시합니다.
- `kisa_web.yaml`에 47개 항목 전부의 쪽 번호, 판단 기준의 요지, 확인 방식, 확인 방법을 한국어와 영어로 기록했습니다. 확인 방식의 분류는 가이드의 판단 기준과 점검 방법을 읽고 webposture가 정한 것입니다(외부 점검 13개, 입력값을 조작하는 능동 시험 5개, 계정이 필요한 능동 시험 10개, 서버 내부 확인 19개).

### 변경

- 노출 점검은 GET 이외에 OPTIONS 요청 두 개와 TRACE 요청 하나를 보냅니다. 요청 상한(40회)은 이전과 같습니다. 리포트의 요청 목록에는 메서드가 그대로 기록됩니다. 명령줄의 `--exposure` 도움말, MCP `scan` 도구의 설명, 리포트의 점검 방법 문장에 이 요청을 기재했습니다.
- 노출 점검은 존재할 수 없는 경로의 응답이 에러 응답이면 그 본문의 앞부분(64KB 이내)을 읽어 정해진 표식과 대조합니다. 이전에는 2xx 응답의 본문만 읽었습니다. 읽은 내용은 저장하지 않습니다.
- 노출 점검의 요청에는 쿠키를 넣지 않습니다. 이전에는 사이트가 응답에서 설정한 쿠키가 같은 점검의 이후 요청에 함께 전송되었습니다. 이제 응답을 받을 때마다 쿠키를 버리므로, TRACE 요청을 포함한 모든 요청이 쿠키 없이 전송됩니다.
- OPTIONS 응답의 `Allow` 헤더에서는 알려진 메서드 이름만 기록합니다. 그 밖의 문자열은 서버가 보낸 값이므로 결과에 남기지 않습니다.
- 리포트의 점검 방법 문장은 실제로 전송한 OPTIONS와 TRACE 요청의 수를 기재합니다. 노출 점검이 중단되어 이 요청을 보내지 못했거나 0.4.0의 결과로 리포트를 다시 생성한 경우에는 GET 요청만 보냈다고 기재합니다.
- WEB-20(SSL/TLS 활성화)은 TLS-09가 직접 판정하므로 HTML 리포트에서 이 항목에 자동 점검 결과가 표시됩니다. SN(데이터 평문 전송)에는 TLS-09가 관련 점검으로 추가됩니다.
- 가이드 원문 안의 불일치는 항목표를 따랐습니다. 자동화 공격은 항목표(678쪽)에서 AU이고 항목 상세(777쪽)에는 CC로 인쇄되어 있으나, CC는 쿠키 변조의 코드이므로 AU로 표기합니다. WEB-24는 항목표와 항목 상세의 소분류가 다르나, webposture는 소분류를 사용하지 않습니다.

### 문서

- [점검 항목 해설: 노출](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.ko.md)에 EXP-05부터 EXP-08까지를, [점검 항목 해설: TLS](https://github.com/kbj804/webposture/blob/main/docs/checks/tls.ko.md#tls-09-tls-활성화)에 TLS-09를 추가했습니다. 노출 점검이 보내는 요청의 범위에 OPTIONS와 TRACE를 기재했습니다.
- README, 아키텍처 문서, MCP 문서, HTML 리포트 설계 문서, 점검 예시 리포트를 새 항목에 맞게 수정했습니다.

### 테스트

- 새 항목의 판정과 프로브가 사용하는 메서드(GET, OPTIONS, TRACE뿐인지)를 메모리 안의 모의 서버로 확인했습니다. 에러 페이지의 표식은 nginx 1.24, Apache 2.4.58, Python 3.13 내장 서버가 실제로 보낸 본문으로 확인했습니다. Tomcat의 표식은 에러 리포트 밸브의 소스(10.1)를 따랐으며 실행 중인 서버에서 확인하지 못했고, IIS의 표식은 실제 서버에서 확인하지 못했습니다.
- 로컬 장비의 nginx 1.24, Apache 2.4.58, Caddy 2.6.2를 대상으로 새 항목이 취약으로 판정되고 조치 예시를 적용하면 양호로 판정되는지 확인했습니다(`tests/lab`). 이 과정에서 두 가지를 확인했습니다. Apache는 WebDAV를 켠 상태에서도 시작 페이지가 있는 디렉터리의 OPTIONS 응답에는 DAV 헤더를 넣지 않으므로 프로브는 존재할 수 없는 경로에도 OPTIONS를 보냅니다. Apache에서는 `Dav On`이 남아 있으면 다른 블록의 `Dav Off`로 WebDAV가 꺼지지 않으므로 조치 예시는 그 줄 자체를 고치도록 안내합니다.
- `dav_methods`를 설정한 nginx는 OPTIONS 응답에 WebDAV가 드러나지 않아 EXP-07이 양호로 판정됩니다. 이 한계를 점검 요약과 해설 문서에 기재했습니다. 첫 페이지를 리다이렉트하는 Apache는 TRACE가 켜져 있어도 `TRACE /`에 302로 응답하므로, EXP-07과 EXP-08은 리다이렉트, 429, 서버 오류 응답을 서버의 답으로 보지 않고 점검 불가로 판정합니다. EXP-05는 식별 대상(nginx 계열, Apache HTTP Server, Tomcat, IIS, Python 내장 서버) 이외의 소프트웨어의 기본 에러 페이지를 식별하지 못하며, 양호 요약에 이 점을 기재합니다. 운영 중인 서비스를 대상으로 새 항목을 실행한 사례는 아직 없습니다.

### English summary

Of the 47 web items of the KISA guide (26 web service, 21 web application), the number judged from outside goes from eight to thirteen, and the HTML report now says how each of the other items is confirmed. There are 34 checks instead of 29: 25 in the default scan and nine that run only when asked for. The verdict rules of the existing 29 checks and the JSON format (`schema_version` 0.6) are the same as in 0.4.0; the check criteria version becomes 0.5. `findings` of a default scan gains TLS-09, and `skipped` of a scan without `--exposure` gains four checks. New checks: TLS-09 (TLS enabled, high) judges the guide's WEB-20 directly from what the existing probes saw, with no new connection: a fail when port 80 answers over HTTP while port 443 refuses the connection, "could not check" when port 443 is silent for another reason. EXP-05 (default error page, low) and EXP-06 (information in error pages, medium) read the answer to the path that cannot exist, which the exposure checks already request, as the error page of the site, and map to WEB-22 and EP; what the page shows is not recorded. EXP-07 (WebDAV, medium) and EXP-08 (unneeded HTTP methods, low) add two OPTIONS requests (the first page and the path that cannot exist) and one TRACE request to the exposure checks and map to WEB-18 and WM; the writing methods an `Allow` header lists are named in the summary. No request that changes what is stored on the server, such as PUT or DELETE, is sent, and the limit of 40 requests is unchanged. All five have fixes with configuration examples for nginx, Apache and Caddy. In the HTML report, the list of guide items the scan does not cover is now a table with the gist of each criterion, its page, the way the item is confirmed (a check from outside, an active test with manipulated input, an active test that needs an account, or a look inside the server) and what to look at, and an item with only related checks shows how to confirm the item itself. `kisa_web.yaml` records this for all 47 items in Korean and English; the sorting (13 outside, 5 and 10 active, 19 inside) is webposture's reading of the guide. Where the guide disagrees with itself, the item tables were followed: automated attack is AU in the table on page 678 and printed as CC on its detail page, and is recorded as AU. The error page marks were confirmed against what nginx 1.24, Apache 2.4.58 and Python 3.13 send; the Tomcat mark follows the source of its error report valve and the IIS mark was not confirmed on a real server. The new checks and their examples were run against nginx 1.24, Apache 2.4.58 and Caddy 2.6.2 on a local machine. Two findings from that: Apache with WebDAV on does not show the DAV header for a directory that has an index page, so the probe also asks a path that cannot exist; and on Apache a `Dav Off` in another block does not turn WebDAV off while a `Dav On` remains, so the example says to change that line. nginx with `dav_methods` shows nothing in its answer to OPTIONS and passes EXP-07, a limit the summary of the check and the guide state. An Apache that redirects its first page answers `TRACE /` with 302 while TRACE is still on, so EXP-07 and EXP-08 do not take a redirect, a 429 or a server error for the server's answer and say "could not check". EXP-05 does not recognize the default error pages of software other than nginx and servers built on it, Apache HTTP Server, Tomcat, IIS and Python's built-in server, and its pass summary says so. Also changed: the requests of the exposure checks carry no cookie (before, a cookie the site set in an answer was sent with the later requests of the same probe; it is now dropped after each answer, so every request, TRACE included, goes out without one); only known method names are kept from an `Allow` header; and the reports state the number of OPTIONS and TRACE requests actually sent, or GET only when the probe stopped before them or a result of 0.4.0 is rendered again. The new checks have not yet been run against a service in operation.

## [0.4.0] - 2026-12-23

MCP 서버와 HTML 리포트, 요청한 경우에만 실행하는 다섯 항목(노출 점검 네 항목과 DNS 영역 전송 점검), 그리고 기본 점검에 포함되는 네 항목(인증서 체인의 CA 키를 확인하는 TLS-08과 DNS 점검 세 항목)을 추가한 버전입니다. 기본 점검은 20개에서 24개 항목이 되었으며, 기존 20개 항목의 판정 기준과 JSON 형식(`schema_version` 0.6)은 0.3.0과 같습니다. 결과의 `findings`에 네 항목이 추가되므로, 기존 사이트를 다시 점검하면 취약 개수가 늘어날 수 있습니다. `--exposure`를 지정하지 않은 결과에는 노출 점검 네 항목과 영역 전송 점검이 미점검(`skipped`)으로 기재됩니다. KISA 가이드 항목과의 대응에 웹 서비스 분야를 추가하여 점검 기준 버전이 0.4가 되었으며, 리포트와 JSON에 표기되는 KISA 코드가 일부 항목에서 늘어납니다.

### 추가

- MCP 서버: `webposture mcp` 명령이 [Model Context Protocol](https://modelcontextprotocol.io/) 서버를 표준 입출력으로 실행합니다. Claude Code, Claude Desktop 등의 MCP 클라이언트가 점검을 도구로 호출할 수 있습니다. 도구는 `list_domains`, `start_verification`, `check_verification`, `scan`, `list_checks`, `explain_check`의 여섯 가지입니다. 설치, 클라이언트 설정, 도구별 인자는 [docs/mcp.ko.md](https://github.com/kbj804/webposture/blob/main/docs/mcp.ko.md)에 정리했습니다.
- `scan` 도구는 명령줄과 같은 소유 인증 관문, 요청 제한, 점검 기록을 거칩니다. 인증을 건너뛰는 도구나 인자는 없으며, 인증하지 않은 도메인은 오류 결과로 거부합니다. 결과는 Markdown 리포트(기본값) 또는 `--format json`과 같은 JSON입니다. 서버는 점검을 한 번에 하나만 실행하고, 진행 알림을 요청한 클라이언트에 네 단계의 진행 상황을 전송합니다.
- 서버는 표준 입출력으로만 통신하며 네트워크 포트를 열지 않습니다. 인증 토큰은 도구의 결과에 포함되지 않습니다.
- 모든 도구는 결과 문장의 언어를 지정하는 `lang`(`ko` 또는 `en`) 인자를 받습니다. 동시에 처리되는 호출도 각각 지정한 언어로 응답합니다. 도구 이름, 도구 설명, 서버 안내문은 영어로 제공합니다.
- 선택 설치 항목 `webposture[mcp]`를 추가했습니다. MCP 파이썬 SDK(2.0 이상)를 설치합니다. 기본 설치의 의존성은 이전과 같으며, 이 항목 없이 `webposture mcp`를 실행하면 설치 명령을 안내하고 종료 코드 3으로 종료합니다.
- MCP 서버를 통한 점검은 점검 기록(`~/.webposture/audit.log`)에 `"via": "mcp"`와 함께 기록됩니다. 명령줄 점검의 기록 형식은 이전과 같습니다.
- TLS-08 인증서 체인의 CA 키(중요도 상): 서버 인증서부터 신뢰 목록의 루트까지 검증된 경로의 CA 인증서(중간 인증서와 루트 인증서)에 ECDSA P-256 키가 있으면 취약으로 판정합니다. Chrome Root Program과 Mozilla가 2027년 3월 15일부터 이러한 CA 키가 포함된 공인 인증서 체인을 신뢰하지 않겠다고 공지한 데 따른 항목입니다(2026년 12월). 서버 인증서의 키는 공지된 조치의 대상이 아니므로 확인하지 않습니다. 인증서 검증에 실패하면 점검 불가로 판정합니다. 추가 연결 없이 기존 인증서 검증 연결에서 경로를 읽습니다. KISA 가이드에 대응 항목은 없고 ISMS-P 2.7.1에 대응시켰습니다. 양자내성 준비도 점수의 산정 방식은 바꾸지 않았으며, 이 항목은 점수에 포함되지 않습니다. 근거와 조치 방법은 [점검 항목 해설: TLS](https://github.com/kbj804/webposture/blob/main/docs/checks/tls.ko.md#tls-08-인증서-체인의-ca-키)에 정리했습니다.
- 리포트의 양자내성암호 전환 일정에 Chrome의 ECDSA P-256 CA 키 신뢰 중단 계획(2027년 3월 15일)을 추가했습니다.
- 노출 점검: `webposture scan --exposure`가 기본 점검을 마친 뒤 외부에 보이면 안 되는 파일과 페이지가 열려 있는지 확인합니다. EXP-01 디렉터리 목록 노출(중요도 중), EXP-02 저장소·환경 파일 노출(상), EXP-03 기본 설치 페이지 노출(중), EXP-04 관리자 페이지 노출(중)의 네 항목입니다. 사이트가 안내하지 않은 경로에 요청을 보내므로 기본 점검에는 포함하지 않습니다. 요청하는 경로와 판정 방법은 [점검 항목 해설: 노출](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.ko.md)에 정리했습니다.
- 노출 점검은 고정된 경로 25개와 대조용 경로 1개에 GET 요청을 한 번씩 보내고, 관리자 경로의 같은 호스트 리다이렉트를 한 번 따라갑니다. 요청은 40회를 넘지 않으며 점검 전체의 제한(연결 100회, 초당 5회)을 함께 사용합니다. 단어 목록 대입, 파일 이름 추측, 링크 추적, 로그인 시도는 수행하지 않습니다. 서버가 429로 응답하거나 연속 3회 응답하지 않으면 중단하며, 확인하지 못한 경로가 있는 항목은 점검 불가로 판정합니다. 다른 점검이 끝난 뒤 마지막에 실행합니다.
- 노출 점검은 2xx 응답의 본문 앞부분만 읽어(파일 512바이트, 페이지 64KB) 정해진 표식과 대조합니다. 읽은 내용은 저장하지 않으며, 리포트와 JSON에는 일치한 표식의 이름만 기록합니다. 첫 페이지의 응답 본문은 이전과 같이 읽지 않습니다.
- 노출 점검 항목에 대한 조치 방법과 nginx, Apache, Caddy 설정 예시를 추가했습니다(`webposture explain EXP-01` 등).
- MCP 서버의 `scan` 도구에 `exposure` 인자를 추가했습니다. 기본값은 `false`이며, 지정하면 진행 알림이 다섯 단계가 됩니다. 점검 기록(`~/.webposture/audit.log`)에는 노출 점검의 실행 여부가 `exposure`로 기록됩니다.
- DNS 점검: 기본 점검에 DNS-01 CAA 레코드, DNS-02 DNSSEC 서명, DNS-03 DNSSEC 알고리즘의 세 항목을 추가했습니다(중요도는 모두 하). 점검 항목은 아래의 영역 전송 점검을 포함하여 모두 29개(기본 점검 24개, 요청한 경우에만 실행하는 점검 5개)가 되었습니다. DNS-01은 호스트 이름에 적용되는 CAA 레코드가 인증서를 발급할 수 있는 인증기관을 지정하는지, DNS-02는 도메인이 DNSSEC으로 서명되어 있고 호스트의 주소 응답이 검증되는지, DNS-03은 서명과 위임에 사용하지 않도록 정해진 알고리즘(RFC 9904, RFC 9905)이 사용되고 있지 않은지 확인합니다. 조회하는 레코드와 판정 방법은 [점검 항목 해설: DNS](https://github.com/kbj804/webposture/blob/main/docs/checks/dns.ko.md)에 정리했습니다.
- DNS-01부터 DNS-03까지는 점검 대상 서버에 요청을 보내지 않습니다. 소유 인증에 사용하는 공개 리졸버 두 곳(Cloudflare, Google)에 DNS over HTTPS로 조회하며, 리졸버는 변경할 수 없습니다. 도메인의 네임서버에는 직접 접속하지 않습니다. 리졸버 한 곳에 보내는 질문은 12개 이하이며, 이 조회는 요청 횟수 제한과 리포트의 요청 목록에 포함되지 않습니다. 두 리졸버의 응답이 다르면 점검 불가로 판정합니다.
- DNS 점검 항목의 조치 방법을 추가했습니다(`webposture explain DNS-01` 등). DNS 서비스와 도메인 등록업체에서 조치하는 항목이므로 웹 서버 설정 예시는 없습니다.
- DNS-04 DNS 영역 전송 제한(중요도 중): `webposture scan --exposure`가 인증한 도메인의 네임서버가 외부에서 보낸 영역 전송(AXFR) 요청을 거부하는지 확인합니다. 도메인의 네임서버에 직접 요청을 보내는 유일한 항목이며, 네임서버는 DNS 서비스 업체가 운영하는 경우가 많으므로 기본 점검에는 포함하지 않습니다. 네임서버(최대 8개)마다 TCP 53번 포트로 연결하여 영역 전송을 한 번 요청하며 재시도하지 않습니다. 요청하는 영역은 소유를 인증한 도메인 하나이고, 공개 주소가 아닌 주소를 가리키는 네임서버에는 연결하지 않습니다. 연결은 점검 전체의 제한(연결 100회, 초당 5회)에 포함되며 리포트의 요청 목록에 기록됩니다. 응답은 DNS 메시지의 헤더 12바이트(응답 코드와 레코드 수)만 해석하며, 전송이 허용되어 있더라도 영역의 레코드는 해석하거나 저장하지 않습니다. 한 곳이라도 전송을 시작하면 취약, 요청한 네임서버가 모두 거부하면 양호, 연결되지 않거나 응답하지 않는 네임서버가 있으면 점검 불가로 판정합니다. 요청 방식과 판정 방법은 [점검 항목 해설: DNS](https://github.com/kbj804/webposture/blob/main/docs/checks/dns.ko.md#dns-04-dns-영역-전송-제한)에 정리했습니다.
- MCP 서버의 `scan` 도구는 `exposure` 인자를 지정하면 DNS-04도 함께 실행합니다. 명령줄의 `--exposure` 도움말과 도구 설명에 이 요청을 기재했습니다.
- HTML 리포트: `webposture scan --format html`이 점검 결과보고서 형식의 HTML 파일 하나(`report.html`)를 생성합니다. 점검 개요(대상, 일시, 방법, 기준, 점검자·확인자 칸), 결과 요약, KISA 가이드 항목별 결과, ISMS-P 인증기준별 결과, 항목별 상세 결과(판정 기준, 관측 값, 조치 방법), 기입할 수 있는 조치 계획표, 양자내성 준비도, 부록으로 구성됩니다. 구성과 그 근거는 [docs/html-report.ko.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.ko.md)에 정리했습니다.
- HTML 리포트의 KISA 가이드 항목별 결과는 항목마다 가이드의 중요도, 판단 기준의 요지와 쪽 번호, 판단 기준을 직접 확인하는 대응 점검, 관련 점검, 자동 점검 결과, 사람이 이어서 확인해야 할 범위를 제시합니다. 자동 점검 결과는 대응 점검만으로 정합니다. 점검이 다루지 않는 가이드 항목(웹 서비스 23개, Web Application 16개. 노출 점검을 함께 실행하면 20개와 14개)도 나열합니다.
- 이전 점검과의 비교: `--baseline <이전 JSON 결과>`를 지정하면 HTML 리포트에 항목별 이전 판정, 이번 판정, 변화(조치됨, 계속 취약, 새로 취약)가 추가됩니다. 같은 호스트의 더 이른 결과만 받으며, 사용할 수 없는 결과를 지정하면 요청을 보내기 전에 중단합니다. 도구 버전이나 점검 기준이 다른 결과와 비교하면 리포트에 그 사실을 표기합니다.
- `webposture report <JSON 결과>` 명령: 저장해 둔 JSON 결과로 HTML(기본값)이나 Markdown 리포트를 다시 생성합니다. 네트워크에 접속하지 않습니다. 리포트는 결과를 만든 점검의 언어로 작성됩니다. 0.2.0 이전 버전이 저장한 결과(판정이 한국어 라벨로 기록된 형식)도 읽습니다.
- HTML 파일은 스크립트와 외부 자원이 없으며, Content-Security-Policy가 파일 안의 스타일시트 하나만 해시로 허용합니다. 점검 대상 서버에서 받은 문자열은 이스케이프하여 기록합니다.

### 변경

- KISA 가이드 항목과의 대응에 3장 웹 서비스 분야를 추가했습니다(점검 기준 0.4). TLS-01은 WEB-21(HTTP 리디렉션), HDR-05는 WEB-16(웹 서비스 헤더 정보 노출 제한)에 대응하고, TLS-02부터 TLS-05는 WEB-20(SSL/TLS 활성화)의 관련 항목입니다. 쿠키 속성은 가이드가 조치 방법에 제시하는 항목에 따라 CKY-02를 XS, CKY-03을 CF의 관련 항목으로 추가했습니다. 판정은 바뀌지 않으며, Markdown 리포트의 KISA 열과 JSON의 `kisa_web`, `kisa_web_related` 값이 해당 항목에서 늘어납니다.
- 노출 점검 항목을 KISA 가이드와 ISMS-P 인증기준에 대응시켰습니다. EXP-01은 WEB-04(웹 서비스 디렉터리 리스팅 방지 설정)와 DI(디렉터리 인덱싱), EXP-02는 IL(정보 누출), EXP-03은 WEB-07(웹 서비스 경로 내 불필요한 파일 제거)과 IL, EXP-04는 AE(관리자 페이지 노출)에 대응합니다. EXP-02는 WEB-07과 WEB-13(웹 서비스 설정 파일 노출 제한)의 관련 항목입니다. ISMS-P는 2.10.3(공개서버 보안)에, EXP-04는 2.6.3(응용프로그램 접근)에도 대응시켰습니다. 2.6.3의 내용은 KISA 인증기준 안내서를 인용한 2차 자료로 확인했습니다.
- DNS-01부터 DNS-03까지에 대응하는 KISA 가이드 항목은 없습니다. 가이드의 DNS 관련 항목(U-49, U-50, U-51, W-25, W-32)은 서버 분야에서 DNS 서버 내부의 설정을 확인하는 항목이며, 가이드 본문에 CAA와 DNSSEC은 나오지 않습니다. ISMS-P는 기존 항목과 같은 방식으로 DNS-01을 2.7.2(암호키 관리), DNS-02를 2.10.3(공개서버 보안), DNS-03을 2.7.1(암호정책 적용)에 대응시켰으며, 이 대응은 webposture의 해석입니다.
- DNS-04는 KISA 가이드의 서버 분야 항목 U-50(Unix 서버, 121쪽)과 W-25(Windows 서버, 214쪽)의 DNS Zone Transfer 설정에 대응시켰고, ISMS-P는 2.10.3(공개서버 보안)에 대응시켰습니다. 가이드는 서버 내부의 설정을 확인하고 이 점검은 외부에서 보낸 요청이 거부되는지를 확인합니다. `kisa_web.yaml`에는 두 항목만 웹 분야 밖의 항목으로 기록했으며, HTML 리포트의 "다루지 않은 항목" 집계에는 포함하지 않습니다. 두 항목의 이름, 중요도, 판단 기준은 가이드 PDF의 공개 사본에서 확인했습니다.
- `kisa_web.yaml`에 가이드의 웹 서비스 26개 항목과 Web Application 21개 항목의 코드, 이름, 중요도를 원문 항목표(272~273쪽, 678쪽)에서 확인하여 기록했습니다.

### 문서

- 구조 문서에 MCP 서버 절과 HTML 리포트 절을 추가했습니다.
- HTML 리포트 문서([docs/html-report.ko.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.ko.md))를 추가했습니다. 생성 방법, 구성, KISA 가이드와 ISMS-P 인증기준에서 읽은 내용과 그 반영 방식, 확인하지 못한 사항, 한계를 정리했습니다. 모의 응답으로 생성한 HTML 예시(`docs/sample-report.ko.html`, `docs/sample-report.html`)를 추가했으며, 테스트가 예시와 코드의 일치 여부를 확인합니다.

- README 앞부분에 "점검 결과물" 절을 추가했습니다. 명령의 출력, 리포트 발췌(항목별 결과, 우선 조치 항목, 설정 예시, 양자내성 준비도 점수), 실행 화면과 리포트 요약을 담은 그림을 제시합니다. 그림과 발췌는 리포트 예시와 같은 모의 응답에서 생성하며, 테스트가 README와 리포트 예시의 일치 여부를 확인합니다.
- 점검 항목 해설([docs/checks/README.ko.md](https://github.com/kbj804/webposture/blob/main/docs/checks/README.ko.md))을 추가했습니다. 29개 점검 항목을 보안 전문 지식이 없는 독자도 이해할 수 있도록 TLS, 헤더, 쿠키, 양자내성, DNS, 노출의 여섯 문서로 나누어 설명합니다. 항목마다 개념, 필요한 이유, 예시, 점검 범위, 조치와 영향, 보고서에 옮겨 쓸 수 있는 문장을 제시하며, 기본 용어 설명을 함께 실었습니다. 테스트가 해설의 중요도, 양호 기준, KISA·ISMS-P 대응이 `checks.yaml`과 일치하는지 확인합니다.
- 활용 사례 문서([docs/use-cases.ko.md](https://github.com/kbj804/webposture/blob/main/docs/use-cases.ko.md))를 추가했습니다. ISMS-P 심사 증빙, 배포 파이프라인 점검, 양자내성암호 전환 현황 추적의 세 가지 상황에 대해 명령, 결과 활용 방법, 한계를 정리했습니다. README에는 요약 표를 추가했습니다.

### 테스트

- TLS-08은 로컬에서 생성한 인증기관(루트와 중간 인증서)으로 구동한 TLS 서버에서 체인 판독과 판정을 테스트로 확인했습니다(Python 3.11, 3.12, 3.13). Python 3.11과 3.12에서는 표준 라이브러리의 공개 API가 없어 내부 메서드로 경로를 읽으며, 읽지 못하면 점검 불가로 판정합니다. 공인 인증서를 사용하는 운영 중인 사이트를 대상으로는 실행하지 않았습니다.
- MCP 서버는 MCP 파이썬 SDK의 클라이언트를 사용하여 프로세스 내부와 표준 입출력 두 가지 방식으로 테스트했습니다. SDK 2.0.0과 2.4.0에서 확인했습니다. Claude Desktop과 Claude Code에서 끝까지 실행하는 확인은 수행하지 않았습니다.
- 노출 점검은 메모리 안의 모의 서버로 요청 목록과 횟수, 중단 조건, 판정, 노출된 파일의 내용이 결과에 남지 않는지를 테스트로 확인했습니다. 판정 표식은 nginx 1.24, Apache 2.4.58, Caddy 2.6.2, PHP 8.3의 실제 출력과 Tomcat 10.1의 배포 파일로 확인했습니다. 로컬 장비에서 실행한 nginx, Apache, Caddy 서버에 노출된 파일과 페이지를 두고 점검하여, 네 항목이 취약으로 판정되고 조치 방법의 설정 예시를 적용하면 양호로 판정되는 것을 확인했습니다(`tests/lab/test_examples.py`). IIS와 lighttpd, Caddy 이후 버전의 목록 화면은 실제 서버에서 확인하지 못했으며, 운영 중인 서비스를 대상으로 노출 점검을 실행한 사례는 없습니다.
- DNS 점검은 메모리 안의 모의 리졸버로 조회 순서와 횟수, 검증 실패의 구분, 판정, 두 리졸버의 응답이 다른 경우를 테스트로 확인했습니다. DNS over HTTPS 질문의 형식(DO, AD, CD 비트)과 응답 해석은 DNS 메시지 형식의 모의 응답으로 확인했습니다. 실제 공개 리졸버의 응답으로 실행한 사례는 아직 없습니다.
- DNS-04는 메모리 안의 모의 네임서버로 요청 형식과 횟수, 응답의 판별(거부, 전송 시작, 한 메시지에 레코드 하나씩 보내는 전송, 판별할 수 없는 응답), 공개 주소가 아닌 네임서버를 건너뛰는지, 영역의 내용이 결과에 남지 않는지를 테스트로 확인했고, 로컬 TCP 서버로 실제 소켓의 송수신을 확인했습니다. 실제 네임서버(BIND, Windows DNS, 관리형 DNS 서비스)를 대상으로 실행한 사례는 아직 없습니다.
- HTML 리포트는 문서 구조, 서버에서 받은 값의 이스케이프, Content-Security-Policy의 해시, 이전 결과와의 비교, 두 언어의 문장 일치를 테스트로 확인했습니다. 인쇄 지면은 PDF로 변환하여 확인했습니다. 브라우저별 화면은 직접 확인하지 않았습니다.

### English summary

This release adds an MCP server, an HTML report, five checks that run only when asked for (four exposure checks and a DNS zone transfer check), and four checks in the default scan: one for the CA keys of the certificate chain (TLS-08) and three DNS checks. The default scan goes from twenty checks to 24; the verdict rules of the existing twenty and the JSON format (`schema_version` 0.6) are the same as in 0.3.0. `findings` gains the four checks, so a site that is scanned again can show more failed checks. `webposture mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io/) server on standard input and output, so that an MCP client such as Claude Code or Claude Desktop can call the checks as tools. There are six tools: `list_domains`, `start_verification`, `check_verification`, `scan`, `list_checks` and `explain_check`. `scan` goes through the same ownership gate, request limits and scan log as the command line; no tool or argument skips verification, and an unverified domain is refused with an error result. It returns the Markdown report (the default) or the same JSON as `--format json`, runs one scan at a time and sends progress notifications in four steps to clients that ask for them. The server opens no network port, and a verification token never appears in a result. Every tool accepts `lang` (`ko` or `en`) for the sentences in its result, and calls that overlap are each answered in their own language; tool names, tool descriptions and the server instructions are in English. The server needs the new `webposture[mcp]` extra, which installs the MCP Python SDK (2.0 or later). The dependencies of the default installation are unchanged, and without the extra `webposture mcp` prints the installation command and exits with code 3. Scans made through the server are written to the scan log with `"via": "mcp"`. Installation, client configuration and the arguments of each tool are in [docs/mcp.md](https://github.com/kbj804/webposture/blob/main/docs/mcp.md), and the architecture document has a new section on the server. The server is tested with the client of the MCP Python SDK, in process and over standard input and output, on SDK 2.0.0 and 2.4.0. It has not been run end to end in Claude Desktop or Claude Code.

HTML report: `webposture scan --format html` writes one HTML file (`report.html`) laid out as a check result document: a scan overview (target, time, method, criteria, cells for who performed and who reviewed the check), a summary, the results by KISA guide item and by ISMS-P control, detailed results by check (criterion, observed values, fix), a remediation plan with cells to fill in, post-quantum readiness and an appendix. For each guide item it shows the guide's importance, the gist of its criterion with the page, the checks that test the criterion directly, the related checks, an automated result decided by the direct checks alone, and what remains to be confirmed by a person; the guide items no check bears on (23 web service items and 16 web application items, or 20 and 14 when the exposure checks are run) are listed too. `--baseline <earlier JSON result>` adds a comparison with an earlier scan of the same host (fixed, still failing, newly failing); a result that cannot be used stops the command before any request is sent. The new `webposture report <JSON result>` command writes an HTML or Markdown report again from a saved result, without the network and in the language of the scan that made the result, and reads results saved before 0.2.0 as well. The file has no script and no external resource, its Content-Security-Policy allows only its own style sheet by hash, and text from the scanned server is escaped. The layout, what it was based on and what was not confirmed are in [docs/html-report.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.md), and HTML samples generated from mock responses are in `docs/sample-report.html` and `docs/sample-report.ko.html`. The report was checked by tests and by rendering it to PDF pages, not by hand in each browser.

TLS-08, CA keys in the certificate chain (high): the check fails when a CA certificate (intermediate or root) on the verified path from the server certificate to a root in the trust list has an ECDSA P-256 key. The Chrome Root Program and Mozilla announced in December 2026 that from 15 March 2027 they will not trust public certificate chains that contain such a CA key. The key of the server certificate is outside that action and is not looked at; when certificate verification fails the verdict is "could not check". The path is read from the existing verifying handshake, with no extra connection. There is no matching KISA item, and the check maps to ISMS-P 2.7.1. The way the post-quantum readiness score is calculated is unchanged, and this check is not part of it. It was tested against local TLS servers with a throwaway root and intermediate on Python 3.11 to 3.13, and has not been run against a site with a public certificate. The post-quantum timeline in the report gains Chrome's plan for P-256 CA keys.

Exposure checks: `webposture scan --exposure` goes on, after the default checks, to see whether files and pages that should not be visible from outside can be opened. There are four checks: EXP-01 directory listing (medium), EXP-02 repository and environment files (high), EXP-03 default and status pages (medium) and EXP-04 administrator pages (medium). They send requests to paths the site did not link to, so they are not part of the default scan, and a result without them lists the four under `skipped`. One GET request goes to each of 25 fixed paths and to one path used for comparison, and one same-host redirect is followed for an administrator path; the total never exceeds 40 and counts against the limits of the whole scan. No word list is tried, no file names are guessed, no links are followed and no login is attempted. The checks stop on a 429 answer or after three unanswered requests in a row, a check with a path that could not be confirmed is "could not check", and they run after every other check. Only the start of a 2xx body is read (512 bytes for a file, 64 KB for a page) and compared with fixed marks; what was read is not stored, and the report and the JSON keep only the name of the mark that matched. The response body of the first page is still not read. Fixes with nginx, Apache and Caddy examples were added for the four checks. The `scan` tool of the MCP server gained an `exposure` argument (default `false`), and the scan log records whether the exposure checks ran. The checks map to the KISA items WEB-04 and DI (EXP-01), IL (EXP-02, with WEB-07 and WEB-13 as related), WEB-07 and IL (EXP-03) and AE (EXP-04), and to ISMS-P 2.10.3, with 2.6.3 for EXP-04; the content of 2.6.3 was confirmed through a secondary source. The marks were confirmed against the real output of nginx 1.24, Apache 2.4.58, Caddy 2.6.2 and PHP 8.3 and the distributed files of Tomcat 10.1. The checks were run against nginx, Apache and Caddy servers on a local machine that served exposed files and pages: the four checks failed there and passed once the configuration examples in the fixes were applied (`tests/lab/test_examples.py`). The listing pages of IIS, lighttpd and later versions of Caddy were not confirmed on real servers, and the exposure checks have not been run against a service in operation. The paths and the way verdicts are reached are in the [check guide: exposure](https://github.com/kbj804/webposture/blob/main/docs/checks/exposure.md).

DNS checks: the default scan gains three checks, all of low severity, which, with the zone transfer check below, brings the total to 29 (24 in the default scan and five that run only when asked for). DNS-01 (CAA records) passes when the CAA records that apply to the host name say which certification authorities may issue certificates. DNS-02 (DNSSEC signing) passes when the domain is signed and the address answer for the host validates. DNS-03 (DNSSEC algorithms) fails when an algorithm that RFC 9904 and RFC 9905 rule out for signing or delegation is in use, and is not applicable to an unsigned domain. These three checks send nothing to the scanned server. They ask the two public resolvers that ownership verification uses (Cloudflare and Google, over DNS over HTTPS), which cannot be changed; the domain's name servers are not contacted. One resolver is asked at most 12 questions, and the lookups are outside the request limit and the list of requests in the report. When the two resolvers answer differently, the verdict is "could not check". Fixes were added for the three checks (`webposture explain DNS-01` and so on); they are made at the DNS service and the registrar, so there are no web server examples. No item of the KISA guide corresponds to these three checks: its DNS items (U-49, U-50, U-51, W-25, W-32) are in the server chapters and look at settings inside a DNS server, and the guide does not mention CAA or DNSSEC. The checks map to ISMS-P 2.7.2 (DNS-01), 2.10.3 (DNS-02) and 2.7.1 (DNS-03), which is webposture's reading in line with the other checks. They were tested with in-memory resolvers and with mock answers in DNS message format for the DNS over HTTPS exchange, and have not yet been run against the answers of the real public resolvers. The records looked up and the way verdicts are reached are in the [check guide: DNS](https://github.com/kbj804/webposture/blob/main/docs/checks/dns.md).

DNS-04, DNS zone transfer restriction (medium): with `--exposure`, the scan also checks that the name servers of the verified domain refuse a zone transfer (AXFR) request from outside. It is the only check that sends a request to the domain's name servers, which are often run by a DNS provider, so it is not part of the default scan; the `exposure` argument of the MCP `scan` tool runs it too. Each name server, at most 8, gets one TCP connection to port 53 and one request, with no retry. The only zone asked for is the domain whose ownership was verified, and a name server whose address is not public is not contacted. The connections count against the limits of the whole scan and are listed among the requests in the report. Only the 12-byte header of the answer (response code and number of records) is parsed; even when a transfer is allowed, the records of the zone are not parsed or stored. The check fails when any name server starts a transfer, passes when every name server asked refuses, and is "could not check" when a name server cannot be reached or does not answer. It maps to the items U-50 (Unix server, page 121) and W-25 (Windows server, page 214) of the server chapters of the KISA guide, and to ISMS-P 2.10.3. The guide looks at the settings inside the server and this check at whether a request from outside is refused; the two items are recorded in `kisa_web.yaml` as items outside the web chapters and were read in a public copy of the guide's PDF. The check was tested with in-memory name servers and a local TCP server, and has not yet been run against real name servers (BIND, Windows DNS, managed DNS services). How the request is made is in the [check guide: DNS](https://github.com/kbj804/webposture/blob/main/docs/checks/dns.md#dns-04-dns-zone-transfer-restriction).

Changed: the mapping to KISA guide items now includes the guide's web service chapter (check criteria 0.4). TLS-01 maps to WEB-21 (HTTP redirection) and HDR-05 to WEB-16 (server information in response headers); TLS-02 to TLS-05 are related to WEB-20 (SSL/TLS enabled); CKY-02 is related to XS and CKY-03 to CF, where the guide lists the cookie attributes among the remediation steps. Verdicts do not change. The KISA column of the Markdown report and the `kisa_web` and `kisa_web_related` values in JSON gain codes for these checks. `kisa_web.yaml` now records the codes, names and importance of the 26 web service items and the 21 web application items, confirmed in the item tables of the guide (pages 272 to 273 and 678).

Documentation: the README now opens with a section, "What a scan produces", that shows the command's output, excerpts of the report (results by check, fix first, a configuration example, the readiness score) and a picture of a run with a summary of its report. The picture and the excerpts are generated from the same mock responses as the sample report, and tests check that the README matches it. A new document, [docs/use-cases.md](https://github.com/kbj804/webposture/blob/main/docs/use-cases.md), describes three settings (evidence for an ISMS-P audit, a check in a delivery pipeline, tracking the migration to post-quantum cryptography) with the commands, how to use the result and the limits of each. The README has a summary table that links to it. A new [check guide](https://github.com/kbj804/webposture/blob/main/docs/checks/README.md) explains the 29 checks for readers without specialist security knowledge, in six documents (TLS, headers, cookies, post-quantum, DNS, exposure): for each check the concept, why it matters, an example, what is checked, the fix and its impact, and wording that can be carried into a report, together with a table of basic terms. A test checks that the severity, pass criterion and KISA and ISMS-P mapping in the guide agree with `checks.yaml`.

## [0.3.0] - 2026-12-22

비슷한 목적의 해외 오픈소스 도구(testssl.sh, Internet.nl, MDN HTTP Observatory, OWASP Secure Headers Project 등)와 비교하여 부족한 부분을 보완한 버전입니다. 점검 항목이 18개에서 20개로 늘었습니다. 양자내성 준비도 점수의 산정 방식은 0.2.0과 같습니다.

### 추가

- 키 교환 그룹 목록 확대: RFC 10024의 하이브리드 그룹 세 개 외에, 기존 방식과 결합하지 않은 ML-KEM 그룹(`MLKEM512`, `MLKEM768`, `MLKEM1024`), 개인 초안의 하이브리드 그룹(`SecP256r1MLKEM512`, `MLKEM512X25519`, `curveSM2MLKEM768`, `MLKEM1024X448`), IANA 등록부가 폐기로 표시한 Kyber 초안 그룹(`X25519Kyber768Draft00`, `SecP256r1Kyber768Draft00`)의 지원 여부를 확인합니다. 리포트의 "키 교환 그룹" 표에 그룹별 코드포인트, 종류, 지원 여부를 제시합니다. 이 그룹은 참고용이며 PQC-01, PQC-02의 판정과 점수에는 반영하지 않습니다.
- 서버가 폐기된 초안 그룹을 아직 허용하면 리포트의 안내와 PQC-01의 관측 내용에 기재합니다.
- HDR-07 브라우저 기능 권한 정책: `Permissions-Policy` 헤더가 있는지, 카메라·마이크·위치 같은 기능을 모든 출처(`*`)에 허용하지 않는지 확인합니다. `Feature-Policy`만 있는 경우와, 값이 형식에 맞지 않아 브라우저가 헤더 전체를 무시하는 경우(이전 문법을 그대로 쓴 경우 등)도 식별합니다. 중요도는 하입니다.
- HDR-08 교차 출처 창 분리: `Cross-Origin-Opener-Policy` 헤더의 값이 `same-origin`, `same-origin-allow-popups`, `noopener-allow-popups` 가운데 하나인지 확인합니다. 중요도는 하입니다.
- 두 항목의 nginx, Apache, Caddy 설정 예시를 추가했습니다. 예시는 nginx 1.24, Apache 2.4.58, Caddy 2.6.2에 적용한 뒤 다시 점검하여 양호로 바뀌는 것을 확인했습니다.
- 폐기되었거나 다른 헤더로 대체된 응답 헤더(`X-XSS-Protection`, `Expect-CT`, `Public-Key-Pins`, `Public-Key-Pins-Report-Only`, `Feature-Policy`)가 있으면 리포트의 안내에 기재합니다. 판정에는 반영하지 않습니다.
- TLS-07(HSTS)의 관측 내용에 HSTS preload 목록이 헤더에 요구하는 조건(1년 이상의 `max-age`, `includeSubDomains`, `preload`)의 충족 여부를 기재합니다. `preload` 지시어만 있고 나머지 조건이 빠진 경우를 알립니다. 판정 기준은 이전과 같습니다.
- README에 관련 도구와의 차이를 정리한 절을 추가했습니다.

### 변경

- HDR-05(서버 정보 노출)가 확인하는 헤더를 확대했습니다. `Server`, `X-Powered-By` 외에 `X-Generator`, `X-Powered-CMS`, `X-Php-Version`, `X-Joomla-Version` 등 제품이나 버전을 알리는 헤더를 함께 확인합니다. 헤더 이름은 OWASP Secure Headers Project의 제거 권장 목록에서 선별했습니다.
- 점검 1회당 연결 횟수가 25회 안팎에서 30회 안팎으로 늘었습니다. 확인하는 키 교환 그룹이 6개에서 15개로 늘었기 때문입니다. 점검 1회당 100회, 초당 5회의 제한은 이전과 같습니다.
- JSON 형식이 바뀌었습니다(`schema_version` 0.6). `findings`에 `HDR-07`, `HDR-08`이 추가되었고, `tls_groups`에 그룹 9개가 추가되었으며, `TLS-07`의 `observed`에 `preload_ready`가 추가되었습니다. 기존 필드는 이름과 형식이 그대로입니다.
- 기존 사이트를 다시 점검하면 새 항목 두 개와 HDR-05의 확인 범위 확대로 인해 취약 개수가 늘어날 수 있습니다. TLS-07과 HDR-05의 관측 문구도 일부 바뀌었습니다.

### 수정

- 연결 종료로 얻은 "TLS 1.3 미지원" 판정이 대조 확인에서 철회될 때, 그 판정에서 유도한 양자내성 그룹의 "미지원"도 함께 "점검 불가"로 처리합니다. 이전 버전에서는 이 경우 PQC-01이 취약으로 남을 수 있었습니다.

### 테스트

- ML-KEM 단독 그룹의 프로브는 OpenSSL 3.5 서버로 확인했습니다. 폐기된 Kyber 초안 그룹과 개인 초안의 하이브리드 그룹은 OpenSSL이 제공하지 않아, 규격(RFC 8446 4.1.1절)대로 응답하는 테스트 서버로 코드포인트를 확인했습니다.

### English summary

This release fills gaps found by comparing webposture with similar open source tools (testssl.sh, Internet.nl, MDN HTTP Observatory, the OWASP Secure Headers Project and others). There are now 20 checks instead of 18. The post-quantum readiness score is calculated as in 0.2.0. The probe now asks about the other ML-KEM and Kyber key exchange groups in the IANA registry as of December 2026: besides the three RFC 10024 hybrids, ML-KEM on its own, hybrids from individual drafts and the two obsolete Kyber draft groups. The report lists them in a "Key exchange groups" table with code points; they are for reference and change no verdict and no score, and a note says when a server still accepts an obsolete draft group. New checks: HDR-07 (`Permissions-Policy` present, parseable and not open to every origin for features such as camera, microphone and geolocation) and HDR-08 (`Cross-Origin-Opener-Policy`), both of low severity, with configuration examples confirmed on nginx 1.24, Apache 2.4.58 and Caddy 2.6.2. HDR-05 reads more headers that name a product or its version, selected from the OWASP Secure Headers Project's list of headers to remove. Headers that are deprecated or have been replaced (`X-XSS-Protection`, `Expect-CT`, `Public-Key-Pins`, `Public-Key-Pins-Report-Only`, `Feature-Policy`) are mentioned in a note without a verdict. TLS-07 reports whether the header meets the conditions of the HSTS preload list; its verdict is unchanged. A scan makes about 30 connections instead of about 25. JSON `schema_version` is 0.6: two more findings, nine more entries in `tls_groups` and `preload_ready` in the observed data of TLS-07. Existing fields keep their names and formats. Because HDR-05 reads more headers and two checks are new, a site scanned before may show more failed checks. A fix: when "no TLS 1.3" was read from a dropped connection and is withdrawn by the control check, the "not supported" answers for post-quantum groups that followed from it are withdrawn too; before, PQC-01 could stay a fail in that case. The README has a new section on related tools.

## [0.2.0] - 2026-12-22

리포트와 명령 출력을 영어로도 제공하고, 문서를 영어와 한국어 두 가지로 정비한 버전입니다. 점검 항목과 판정 기준은 0.1.1과 같습니다.

### 추가

- 영어 출력: 리포트, 명령 출력, 도움말, 오류 메시지, 조치 방법을 한국어와 영어로 제공합니다. 언어는 `--lang ko|en` 옵션, `WEBPOSTURE_LANG` 환경 변수, 시스템 언어 순으로 정합니다. 시스템 언어가 한국어이면 한국어로, 그 밖의 경우에는 영어로 출력합니다.
- JSON 출력에 문장의 언어를 나타내는 `language` 필드를 추가했습니다.
- 영어 문서: 기여 안내, 보안 정책, 구조, 릴리스 절차, `tests/lab` 문서와 리포트 예시의 영어판을 추가했습니다.

### 변경

- JSON 형식이 바뀌었습니다(`schema_version` 0.5). `status`는 `pass`, `fail`, `unknown`, `not_applicable`로, `severity`는 `high`, `medium`, `low`로 표기합니다. 이전 버전의 `양호`, `취약`, `점검 불가`, `해당 없음`, `상`, `중`, `하`를 읽던 스크립트는 수정해야 합니다. 한국어 리포트의 표기는 이전과 같습니다.
- 시스템 언어가 한국어가 아닌 환경에서는 기본 출력이 영어로 바뀝니다. 이전과 같은 한국어 출력이 필요하면 `--lang ko`를 지정하거나 `WEBPOSTURE_LANG=ko`를 설정하십시오.
- 문서를 영어(`이름.md`)와 한국어(`이름.ko.md`) 두 가지로 제공합니다. 기본 README(`README.md`)와 PyPI 페이지의 설명은 영어이며, 한국어 README는 `README.ko.md`로 옮겼습니다. 이슈와 풀 리퀘스트 양식은 두 언어를 함께 표기합니다.
- 인증서 키 종류를 식별하지 못한 경우 `observed.key_type`의 값을 `기타`에서 `other`로 변경했습니다.
- Claude 스킬이 사용자의 언어에 맞춰 `--lang`을 지정하고 새 코드 값을 읽도록 수정했습니다.

### 테스트

- 두 언어가 어긋나지 않도록 테스트로 확인합니다. 코드의 모든 한국어 문장에 영어 문장이 있는지, 데이터 파일의 키가 짝을 이루는지, 두 리포트 템플릿과 두 언어의 문서가 같은 구성인지 검사합니다.

### English summary

Reports, command output, help, error messages and fixes are now available in English as well as Korean. The language is chosen by `--lang ko|en`, then the `WEBPOSTURE_LANG` environment variable, then the system locale (Korean for a Korean locale, English otherwise). Breaking change in JSON (`schema_version` 0.5): `status` is now `pass`, `fail`, `unknown` or `not_applicable` and `severity` is `high`, `medium` or `low`, in both languages, and a `language` field names the language of the sentences. On a system whose locale is not Korean the default output is now English; use `--lang ko` or `WEBPOSTURE_LANG=ko` for Korean. Documents exist in English (`name.md`) and Korean (`name.ko.md`), with English as the default README and PyPI description. Tests keep the two languages in step. Checks and verdict criteria are the same as in 0.1.1.

## [0.1.1] - 2026-12-22

문서와 출력 문구를 정비한 버전입니다. 점검 항목과 판정 기준은 0.1.0과 같습니다.

### 변경

- 리포트, 명령 출력, 오류 메시지, 문서의 문체를 합니다체로 통일했습니다. 리포트의 일부 제목이 바뀌었습니다("먼저 고칠 것"은 "우선 조치 항목"으로, "보낸 요청"은 "전송한 요청"으로 변경).
- JSON 출력의 구조는 그대로이며, `summary`처럼 문장으로 된 값의 문구만 바뀌었습니다.

### 수정

- PyPI 페이지에서 README 안의 문서 링크(리포트 예시, 라이선스, 기여 안내 등)가 열리지 않던 문제를 수정했습니다. README의 링크를 저장소의 전체 주소로 변경했습니다.

### English summary

Wording and documentation release. Report text, command output, error messages and documents now use formal Korean endings, and two report headings were renamed. The JSON structure is unchanged; only sentence values such as `summary` read differently. Links inside the README now use full repository URLs, so they open from the PyPI project page. Checks and verdict criteria are the same as in 0.1.0.

## [0.1.0] - 2026-12-22

첫 공개 버전입니다. 소유를 인증한 도메인만 점검하고, 결과를 KISA·ISMS-P 항목에 대응시킨 한국어 리포트로 출력합니다.

### 포함 기능

- 소유 인증: DNS TXT 레코드(`_webposture.<도메인>`)로 도메인 소유를 확인합니다. 공개 DNS 두 곳(Cloudflare, Google)에서 모두 값이 확인되어야 통과하며, 점검할 때마다 다시 확인합니다. 인증하지 않은 도메인은 종료 코드 2로 거부하고, 인증을 건너뛰는 옵션은 없습니다.
- 점검 18개: TLS 7개(HTTPS 강제, 프로토콜 버전, 약한 스위트, 전방향 안전성, 인증서 유효성, 인증서 키, HSTS), 보안 헤더 6개, 쿠키 3개, 양자내성 2개입니다. TLS 핸드셰이크와 첫 페이지에 대한 읽기 전용 요청만 사용합니다. 점검 1회당 연결은 25회 안팎입니다.
- 양자내성 준비도 점수: 하이브리드 ML-KEM 키 교환 그룹(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)의 지원 여부와 우선 선택 여부를 직접 구성한 TLS ClientHello로 확인하고, 0점에서 100점 사이의 점수와 A부터 D까지의 등급으로 표시합니다. 확인하지 못한 항목이 있으면 점수를 산정하지 않습니다.
- 한국어 리포트: 항목별 판정과 근거, KISA 2026 상세가이드의 웹 항목 코드, ISMS-P 인증기준 번호, 우선 조치 항목, nginx·Apache·Caddy 설정 예시, 전송한 요청 목록을 포함합니다. Markdown과 JSON 형식을 지원합니다.
- CI 연동: `--fail-under B`처럼 등급 기준을 지정하면 기준에 미달할 때 종료 코드 1로 종료합니다.
- Claude 스킬: `skills/webposture`를 설치하면 Claude Code에서 "내 사이트 점검해줘"와 같은 요청으로 인증 확인부터 결과 설명까지 수행합니다.
- 안전장치: 인증 시 확인한 공개 IP로만 접속하고, 다른 호스트로 향하는 리다이렉트는 따라가지 않습니다. 요청은 점검 1회당 100회, 초당 5회로 제한하며, 점검 기록을 `~/.webposture/audit.log`에 남깁니다. 쿠키 값과 응답 본문은 저장하지 않습니다.

### 알려진 한계

- 실제 서비스를 점검한 사례가 적습니다. 실제 도메인은 CDN 뒤에 있는 한 곳에서만 점검했습니다. 판정은 OpenSSL 3.5 서버와 nginx, Apache, Caddy 테스트 서버로 확인했고, TLS 프로브는 OpenSSL 3.5.5 클라이언트의 결과와 대조했습니다.
- 하이브리드 키 교환 설정 예시는 nginx 1.29(OpenSSL 3.5.5)에서만 확인했습니다. Apache와 Caddy 예시는 실제 서버에서 확인하지 못했습니다.
- testssl.sh와의 비교는 수행하지 못했습니다.
- 리포트는 한국어로만 제공합니다.

### English summary

First public release. webposture scans only domains whose ownership was verified with a DNS TXT record, runs 18 read-only checks (TLS, security headers, cookies, hybrid ML-KEM key exchange), computes a post-quantum readiness score, and writes a Korean report mapped to KISA and ISMS-P items with fixes for nginx, Apache and Caddy. Includes a JSON output with `--fail-under` for CI and a Claude skill.

[0.15.0]: https://github.com/kbj804/webposture/releases/tag/v0.15.0
[0.14.0]: https://github.com/kbj804/webposture/releases/tag/v0.14.0
[0.13.0]: https://github.com/kbj804/webposture/releases/tag/v0.13.0
[0.12.0]: https://github.com/kbj804/webposture/releases/tag/v0.12.0
[0.11.1]: https://github.com/kbj804/webposture/releases/tag/v0.11.1
[0.11.0]: https://github.com/kbj804/webposture/releases/tag/v0.11.0
[0.10.1]: https://github.com/kbj804/webposture/releases/tag/v0.10.1
[0.10.0]: https://github.com/kbj804/webposture/releases/tag/v0.10.0
[0.9.0]: https://github.com/kbj804/webposture/releases/tag/v0.9.0
[0.8.0]: https://github.com/kbj804/webposture/releases/tag/v0.8.0
[0.7.0]: https://github.com/kbj804/webposture/releases/tag/v0.7.0
[0.6.0]: https://github.com/kbj804/webposture/releases/tag/v0.6.0
[0.5.1]: https://github.com/kbj804/webposture/releases/tag/v0.5.1
[0.5.0]: https://github.com/kbj804/webposture/releases/tag/v0.5.0
[0.4.0]: https://github.com/kbj804/webposture/releases/tag/v0.4.0
[0.3.0]: https://github.com/kbj804/webposture/releases/tag/v0.3.0
[0.2.0]: https://github.com/kbj804/webposture/releases/tag/v0.2.0
[0.1.1]: https://github.com/kbj804/webposture/releases/tag/v0.1.1
[0.1.0]: https://github.com/kbj804/webposture/releases/tag/v0.1.0
