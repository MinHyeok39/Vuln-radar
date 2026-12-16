# <img src="brand/icon.svg" alt="vuln-radar" width="72" height="72" align="middle"> vuln-radar

신규 취약점(CISA KEV, NVD API 2.0, FIRST EPSS)을 수집해 가상 소규모 회사의 자산 목록과 맞추고
슬랙으로 알리는 봇. GitHub Actions가 3시간마다 17분에(UTC 0:17, 3:17, …, 21:17. 한국 시간도 0:17, 3:17, …, 21:17)
수집 → 매칭 → 우선순위 → 슬랙 알림을 돌린다. 정각은 예약 실행이 몰려 늦거나 빠지므로 피했다.

- 대시보드: https://minhyeok39.github.io/vuln-radar/
- `assets.yaml`의 자산 목록은 테스트용 가상 회사 자산이며 실제 기업 정보가 아님.
- 회사 사용 전환(Private 저장소, 대시보드 비공개, 사내 자산 확인 등): [docs/commercial-path.md](docs/commercial-path.md)
- 실제 전환 기록(Private 사본에서 실행 3회, 가상 자산 9개, 확인된 한계): [docs/commercial-path.md#실제-전환-기록2026-12-16](docs/commercial-path.md#실제-전환-기록2026-12-16)

## 구조

```
src/vuln_radar/models.py        공통 모델: 수집 출력(VulnRecord, CpeMatch, AffectedProduct), 자산(Asset),
                                매칭 결과(MatchResult), 제외(Exclusion), 우선순위 결과(PriorityResult)
src/vuln_radar/collectors/      소스별 수집기와 공통 HTTP 도구(_common.py)
src/vuln_radar/matcher.py       자산 매칭(규칙 v2): CPE·CNA 범위 → 명시 범위 우선 → 이름만 일치(제외·확인 필요), 결과마다 근거
src/vuln_radar/scorer.py        우선순위: 긴급(KEV) / 높음 / 보통 / 평가 전 / 낮음
src/vuln_radar/policy.py        알림 정책: 등급·매칭 상태별 알림 여부, 알림 채널(config.yaml notify)
src/vuln_radar/state.py         중복 알림 기록: (CVE, 자산)별 최고 수준, 재알림 규칙, 첫 실행 기준선
src/vuln_radar/nvd_cache.py     KEV 이름 일치 건 NVD 재조회 결과 저장(CVE별, 30일)
src/vuln_radar/kisa_notices.py  KISA 보안공지 누적 기록(kisa_notices.json)과 대시보드·알림 링크 연결(표시 전용)
src/vuln_radar/notifier.py      알림 전송: 공통 인터페이스 + 슬랙 Incoming Webhook(Block Kit)
src/vuln_radar/pipeline.py      실행 진입점(python -m vuln_radar)
src/vuln_radar/dashboard.py     웹 대시보드 데이터(dashboard.json, runs.json), 예약 지연 계산
src/vuln_radar/backfill.py      runs.json 초기값: 앞선 실행을 Actions 기록과 bot-state로 복원
src/vuln_radar/llm.py           LLM(Gemini) 한국어 요약과 프롬프트 인젝션 방어(2단계)
site/                           웹 대시보드(정적 HTML·바닐라 JS, GitHub Pages)
assets.yaml                     가상 회사 자산 목록과 자산별 KEV·CNA·CPE 별칭(근거 CVE 포함)
config.yaml                     우선순위 기준값, 평가 전 기간, 알림 규칙, 재조회 결과 보관 기간, KISA 보안공지 표시
.github/workflows/scan.yml      정기 실행. 알림 기록 state.json과 재조회 결과 nvd_cache.json, KISA 공지 기록
                                kisa_notices.json은 bot-state 브랜치
promptfoo/                      LLM 요약 공격·방어 비교(promptfoo provider, 케이스, 판정, 결과 요약)
.github/workflows/redteam.yml   promptfoo 공격 비교 수동 실행(방어 off → on)
docs/llm-security/              위협 모델(threat-model.md)과 공격 비교 결과(results.md, results.json)
tests/                          pytest. 네트워크 없이 tests/fixtures 응답만 쓴다
scripts/                        수동 확인용 스크립트(smoke_collect.py)
```

수집기 공통 형태는 `src/vuln_radar/collectors/__init__.py` 문서에 적혀 있다.
KISA 보안공지(`collectors/kisa.py`)는 표시 전용 자료로 따로 다룬다: [KISA 보안공지(표시 전용)](#kisa-보안공지표시-전용).

## 개발 환경

```powershell
py -3.12 -m venv .venv   # 또는: uv venv --python 3.12 .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest
```

비밀값은 환경변수로만 넘긴다. 코드와 저장소에는 넣지 않는다.
- `SLACK_WEBHOOK_URL`: 슬랙 Incoming Webhook URL(알림 전송에 필수, --dry-run에는 필요 없음)
- `NVD_API_KEY`: 선택. 없으면 NVD 요청 사이에 6초씩 기다린다
- `GEMINI_API_KEY`: 선택. 있으면 긴급·높음 알림에 AI 요약을 붙인다. GitHub Secret에만 두고 이 PC에는 두지 않는다
  (로컬 테스트는 가짜 클라이언트만 쓴다)

## 실행

```powershell
$env:PYTHONPATH = "src"
# 보내지 않고 보낼 메시지만 출력(기록도 쓰지 않음). 기록 파일이 없으면 첫 실행(기준선)으로 본다
.\.venv\Scripts\python.exe -m vuln_radar --dry-run --state $env:TEMP\vuln-radar\state.json
# 실제 전송(SLACK_WEBHOOK_URL 필요)
.\.venv\Scripts\python.exe -m vuln_radar --state <state.json 경로>
.\.venv\Scripts\python.exe scripts\smoke_collect.py          # 소스별 수집 건수만
```

한 번 실행하는 순서: KEV 전체 카탈로그와 NVD 수정분(마지막 성공 수집 1시간 전부터, 기록이 없으면 최근 12시간) 수집 → 매칭 → KEV 이름으로만 매칭된 CVE는
NVD 레코드로 다시 매칭 → 매칭된 CVE의 EPSS → 우선순위 → 기록과 비교 → 알림 → 기록 저장.

- KEV 이름 일치 건의 NVD 레코드는 CVE ID로 조회한 결과를 기록 파일 옆 nvd_cache.json에 CVE별로 저장해 쓴다.
  NVD 요청은 기록에 없는 새 (CVE, 자산) 조합에 필요한 CVE 중 저장 결과가 없거나 30일(config.yaml
  nvd_requery.cache_days)이 지난 것에만 보낸다. 조회 도중 끊겨도 20건마다 파일에 써 두므로 다음 실행이 이어받는다.
  이미 기록된 조합인데 저장 결과가 아예 없는 CVE(예: 기준선 때 NVD 수정분에 있어 재조회에서 빠진 것)는 실행당
  최대 20건까지 한 번만 조회해 저장한다(NVD에 없으면 "없음"으로 저장해 다시 조회하지 않는다).

### 매칭 규칙(v2)

이름(벤더·제품, 별칭 포함)이 맞은 (CVE, 자산)을 다음 순서로 판정한다. 결과는 확정 / 확인 필요 / 제외다.

- 비교용 값(assets.yaml): `version`은 화면·알림에 보이는 표시용이고, 비교는 따로 적은 값으로 한다.
  - `match_version`: 범위 비교에 쓰는 빌드 번호. 없으면 `version`을 쓴다.
    os-01 `10.0.22631.3007`(2024-01-09 KB5034123), mail-01 `15.2.1258.28`(Exchange 2019 CU13 SU4, 2023-11-14 KB5032146).
  - `cpe_version`·`cpe_update`: CPE의 version·update 칸 기준값. mail-01은 `2019`·`cumulative_update_13`.
  - `edition`(참고 표시용), `eol_date`: 지원 종료일(아래 지원 종료 예외에 쓴다).
  - `version_scheme: year`: 연도형(`2023.008.20470`)과 두 자리(`23.008.20470`) 주 버전을 같은 것으로 맞춰 비교한다.
    두 표기를 섞어 쓰는 제품(pdf-01 Adobe)에만 적고, 없으면 맞추지 않는다. `year` 말고 다른 값이면 실행 전에 실패.
- CPE 칸 비교: CPE에 version·update 값이 적혀 있으면 자산 기준값과 칸별로 비교해 다르면 제외한다(update `*`는 모든 업데이트).
  CPE에 update가 있는데 자산에 `cpe_update`가 없으면 확인 필요.
- 범위 비교: CPE 범위(versionStart/End)와 CNA 영향 범위(version·lessThan·lessThanOrEqual) 안이면 확정, 밖이면 제외.
- 명시 범위 우선: 자산 제품에 대한 벤더 CNA(또는 CPE)의 명시 범위가 범위 없는 NVD CPE(예: `windows_11_23h2:-`)보다 앞선다.
  예: CVE-2023-36025는 CPE만 보면 모든 23H2지만 Microsoft CNA가 `< 10.0.22631.2715`라 제외.
- 이름만 일치 제외: NVD 분석 완료(Analyzed·Modified) 레코드의 CPE나 벤더 CNA 영향 제품에 같은 벤더 제품 목록이 있는데
  자산 이름(별칭 포함)이 하나도 없으면 KEV 이름이 같아도 제외한다. 자료가 없으면(분석 대기, configurations·affected
  없음) 확인 필요로 둔다. CNA 제품 이름에 자산 표시 버전(예: "11 Version 23H2")이 들어 있으면 제외하지 않는다.
- 지원 종료 예외: `eol_date`가 있는 자산은, CVE 공개일이 지원 종료일 이후이고 같은 제품 계열의 다른 버전
  (예: `windows_11_24h2`)이 영향받으면 제외하지 않고 확인 필요로 둔다. 근거: "지원 종료 후 공개 — 벤더 목록에 이 버전이
  빠졌을 수 있음".
- 표기 정규화(2단계): OpenSSH portable `9.3p1` → 9.3.post1, CNA 문자열 `< X`·`>= A, < B`·`before X`·`X and earlier`·
  `A to B`·쉼표 목록·제품 이름 앞붙임("Apache HTTP Server 2.4 2.4.49"), 연도형 버전과 두 자리 버전 맞춤
  (Adobe `2023.008.20470` = `23.008.20470`). `unspecified`·`next of …`·`*`처럼 읽을 수 없는 값은 확인 필요로 둔다.
  하한만 적은 누적 표기(Atlassian `>= 1.0.0` 영향, `>= 8.5.3` 영향 없음 …)는 분기를 알 수 없어 비교하지 않는다(확인 필요).
- 제외: 알리지 않고 기록(state.json)에서 지운다. dashboard.json `excluded`에 사유(`range` 버전 범위 밖, `cpe_fields`
  CPE 버전·업데이트 다름, `explicit_range` 명시 범위 우선, `not_listed` 벤더 목록에 없음)와 근거를 남기고, 화면 취약점
  메뉴의 "제외된 매칭"에 따로 보인다. 확인 필요·전체 매칭 집계에는 넣지 않는다.
- 다시 평가: 이번 실행 매칭에 없는 확인 필요 기록(NVD 수정분에만 있던 CVE 등)은 CVE ID로 NVD 레코드를 찾아(nvd_cache,
  없으면 조회. 위의 실행당 20건 한도를 함께 쓴다) 같은 규칙으로 다시 판정한다.
- 규칙 버전: state.json `match_rules`(지금 2, `matcher.MATCH_RULES_VERSION`). 기록의 버전과 다르면 그 첫 실행의
  확인 필요 → 확정 전환과 제외는 건별로 알리지 않고 요약 메시지 1건("매칭 규칙 v1 → v2 적용")으로 알린다(기준선처럼).
  새 (CVE, 자산)은 평소대로 알리고, 다음 실행부터는 평소 규칙을 쓴다. 요약 전송에 실패하면 기록을 쓰지 않는다.

### 알림

- 알림 대상(config.yaml notify.rules): 긴급·높음은 확정과 확인 필요, 보통은 확정만. 평가 전은 보류, 낮음은 알리지 않음.
- 같은 (CVE, 자산)은 등급이 오르거나 확인 필요가 확정으로 바뀔 때만 다시 알린다.
- 첫 실행(기록 없음)은 알리지 않고 현재 매칭 전체를 기준선으로 기록한 뒤 "기준선 N건 기록" 요약 한 건만 보낸다.
  NVD API 키가 없으면 첫 실행의 재조회(약 375건)에 40분쯤 걸린다. 첫 실행은 수동 실행(시간 제한 95분)으로 한다.
- 실행 시각 표시: 보낼 메시지가 있는 실행은 맨 앞에 머리 메시지 1건을 보낸다(규칙 변경·기준선 요약보다 앞, 알림이 없으면 안 보냄).
  제목 `:satellite_antenna: vuln-radar 스캔 · 2026-12-15(화) 09:21 KST`, 본문
  `외부 예약 09:17 슬롯 · 실행 #17 · 알림 3건(긴급 1·높음 2) · 새 매칭 2`(슬롯은 예약·외부 예약일 때만, 실행 번호는
  GITHUB_RUN_NUMBER가 있을 때만), "대시보드 열기" 버튼(config.yaml `notify.dashboard_url`, 없으면 버튼 없음).
  알림마다 맨 아래에 `NVD 공개 2026-12-10 · KEV 등록 2026-12-12 · 스캔 12/15 09:21 KST · #17` 한 줄(값이 없는 칸은 뺌.
  그 CVE가 KISA 보안공지에 나왔으면 KEV 등록 뒤에 `KISA 보안공지 12-14` 링크 칸이 붙음),
  미리보기(휴대폰 알림 배너) 맨 앞에 `[12/15 09:21]`을 붙인다. 시각은 실행 시작 시각(진입점의 now) 하나를 KST(UTC+9 고정)로
  바꿔 쓰고, NVD 공개일은 NVD 표기대로 UTC 날짜다. state·runs·dashboard 기록은 UTC 그대로다.
- Actions 시간 제한: 정기 실행·외부 예약 35분, 수동 실행 95분. 스캔 단계는 25분·85분, 실물 자산 시작은 5분에 끊어 job보다 먼저 끝나고, 그때까지의 결과는 bot-state에 저장한다.
- 수집·전송·기록 중 하나라도 실패하면 종료 코드 1(Actions에서 빨간색). 전송이 중간에 실패하면 보낸 것까지만 기록한다.

## 운영: 외부 예약 호출

GitHub 예약 실행(`schedule`, cron `17 */3 * * *`)이 늦거나 빠지는 때가 있어(2026-12-13 19:42 #6 이후 한동안 멈춤),
외부(Google Apps Script)가 예정 시각마다 같은 scan 워크플로를 `workflow_dispatch`로 부른다. GitHub cron은 그대로 둔다.

- 호출: Apps Script 시간 트리거가 예정 시각(UTC 0:17, 3:17, …, 21:17)에
  `POST https://api.github.com/repos/<소유자>/vuln-radar/actions/workflows/scan.yml/dispatches`를 보낸다.
  본문은 `{"ref": "main", "inputs": {"source": "external", "scheduled_for": "2026-12-14T12:17:00Z"}}`이고,
  `scheduled_for`에는 그 슬롯의 예정 시각(ISO 8601 UTC, 초 0)을 넣는다.
- 기록: 실행 방식은 `external`(대시보드 "외부 예약")이다. 진입점이 `scheduled_for`를 검사해(형식, scan.yml cron의
  예정 시각과 일치, 시작 시각보다 미래가 아님, 24시간 이내) 통과하면 그 예정 시각의 예약 실행으로 보고
  지연 = 시작 시각 - 예정 시각으로 적는다. 어기면 경고 로그만 남기고 예정 시각·지연 없이 기록한다.
  예정·실행·누락·지연 집계와 타임라인은 예약과 외부 예약을 합쳐 계산한다. 같은 예정 시각에 GitHub 예약 실행과
  외부 예약이 둘 다 오면 먼저 시작한 것만 그 시각의 실행으로 센다(나머지는 `schedule_summary.duplicates`,
  타임라인에는 마름모로 표시). 시간 제한은 정기 실행과 같은 35분이다.
- 구분: 실행 이름(run-name)이 `scan · 외부 예약 <예정 시각>`이라, 실행 기록 복원(backfill.py)이 Actions API의
  `display_title`로 외부 예약을 알아보고 수동으로 덮어쓰지 않는다.
- 입력값은 워크플로 안에서 `env`로만 넘긴다(run 스크립트에 `${{ }}`로 직접 넣지 않는다).
- 토큰: fine-grained personal access token. 저장소 접근은 이 저장소(vuln-radar) 하나만, 권한은 Actions 읽기·쓰기만
  (Metadata 읽기는 자동 포함). 만료일을 반드시 둔다(예: 90일). 만료 전에 새로 만들어 바꾸고, 바꾸는 날을 달력에 적어 둔다.
- 토큰 보관: Apps Script의 스크립트 속성(프로젝트 설정 → 스크립트 속성)에만 둔다. 코드·시트·로그·이 저장소에는
  넣지 않고, 요청 실패 로그에도 응답 본문이나 헤더를 그대로 남기지 않는다.

## 실물 자산과 버전 자동 확인

web-01·ssh-01은 실제 컨테이너(`demo/compose.yaml`)를 두고, 스캔이 서비스 배너에서 버전을 읽어 그 실행의 매칭에 쓴다.
나머지 자산은 assets.yaml에 적은 선언값(가상) 그대로다.

- 컨테이너: web은 공식 `httpd:2.4.58`(digest 고정), ssh는 OpenSSH 9.3p1 업스트림 소스를 sha256으로 검증해 빌드한
  이미지(`demo/ssh/Dockerfile`)다. 둘 다 `127.0.0.1`(8080, 2222)에만 묶고, ssh는 모든 인증을 꺼서 로그인 계정이 없다.
  배포판 패키지는 보안 수정을 버전을 올리지 않고 백포트해서 배너와 실제 패치 수준이 다를 수 있어 쓰지 않았다.
- 설정: 자산의 선택 항목 `discover`. 회사 서버 주소를 넣으면 같은 방식으로 동작한다.
  `{type: http_server_header, url: http://127.0.0.1:8080/}`(HEAD 요청의 Server 헤더),
  `{type: ssh_banner, host: 127.0.0.1, port: 2222}`(SSH 식별 문자열 한 줄, 로그인하지 않음). 표준 라이브러리, 5초 제한.
- 결과: 성공하면 읽은 버전으로 매칭하고 선언값은 기록으로 남긴다. 접속 불가·형식 불명·배너 제품이 자산 이름과 다름이면
  경고 한 줄만 남기고 계속한다(스캔은 멈추지 않는다. 비교 버전은 아래 "실패했을 때"). 배너에 배포판 접미사(`OpenSSH_9.3p1 Ubuntu-…`,
  `Apache/2.4.58 (Ubuntu)`)가 있으면 출처를 "배포판 패키지"로 표시하고 그 자산의 확정은 확인 필요로 낮춘다(백포트 가능성).
- 배너가 선언값보다 덜 자세하면(OpenSSH 업스트림 빌드 배너 `SSH-2.0-OpenSSH_9.3` ↔ 선언값 `9.3p1`. 이식판 번호는 배너에
  없다) 둘이 맞는 것으로 보고 더 자세한 선언값으로 비교한다. 배너가 9.3인 채로 9.3p2로 올리면 선언값도 함께 고쳐야 한다.
- 배너는 외부 입력이다: 읽는 양과 길이를 제한하고 제어 문자를 지운 뒤 정규식으로 버전만 뽑는다. 슬랙은 이스케이프,
  대시보드는 textContent로만 보이고 LLM에는 보내지 않는다. 기록은 dashboard.json `assets[].discovery`
  (`method`, `target`, `status`, `checked_at`, `declared_version`, `version`, `product`, `banner`, `detail`, `last`, `fallback`).
- 표시: 대시보드 자산 화면 버전 칸에 "버전 출처: 자동 확인(배너) · 배너 2.4.58 · 시각 · 선언값 2.4.58" 또는 "선언(가상)",
  슬랙 '자산' 칸에 "(자동 확인)". 배너보다 자세한 선언값으로 비교했으면 두 값을 모두 적는다
  ("배너 9.3 · … · 비교 9.3p1(배너와 맞는 더 자세한 선언값)", 슬랙 "(자동 확인: 배너 9.3 · 더 자세한 선언값 9.3p1로 비교)").
- 실패했을 때: 기록(state.json `assets[].last_discovery`)에 마지막 성공값이 있고 7일 안이면 그때의 비교값으로 비교한다
  (배너 값과 비교값을 따로 저장한다. 배너 9.3 · 비교 9.3p1이면 9.3p1). 표시는 "마지막 자동 확인값(시각)". 7일이 지났거나
  마지막 성공 뒤 assets.yaml 선언값을 고쳤으면 선언값으로 비교하고 그렇다고 적는다. 컨테이너가 한 번 안 떠서 버전이 선언값으로 바뀌었다 돌아오며 알림이 흔들리는 것을 막는다.

### 자산 버전이 바뀌었을 때

- 실행마다 자산별 비교 버전을 기록(state.json `assets[].compared`)하고, 지난 실행과 다르면(자동 확인 결과든 assets.yaml
  수정이든) 그 자산의 기록을 상태와 관계없이 저장한 NVD 레코드로 다시 판정한다(저장 결과가 없으면 실행당 상한 안에서 조회).
  KEV CVE·이번 NVD 수정분은 원래 매번 판정하지만, 수정분에서 빠진 CVE의 확정 기록은 예전에는 그대로 남았다.
- 버전 범위 밖이 되어 기록에서 빠진 쌍은 "해당 없어짐"으로 센다: 슬랙 머리 메시지에 "해당 없어짐 N건(자산 버전 변경)"
  (다른 알림이 없어도 머리 메시지 한 건을 보낸다), 대시보드 제외 목록에 "해당 없어짐" 표시와 "자산 버전 9.3p1 → 9.8p1".
- 해당 없어진 CVE는 기록(`assets[].resolved`)과 NVD 레코드 저장소에 남겨, 버전이 다시 바뀌면 함께 다시 판정한다. 다시
  맞으면 새 매칭으로 다시 알린다. 다시 맞았는데 알림을 못 보냈으면(`assets[].pending`) 버전이 그대로여도 다음 실행에서
  다시 판정해 다른 못 보낸 알림처럼 다시 보낸다.
- 기록에 자산 값이 없던 첫 실행(이 기능 배포 직후)은 바뀐 것으로 보지 않고 기록만 한다.
- Actions: scan 단계 전에 `docker compose -f demo/compose.yaml up -d --build --wait`, 끝나면 항상 `down`.

로컬 시연(Docker 필요, 저장소 루트에서):

```bash
docker compose -f demo/compose.yaml up -d --build --wait     # web 127.0.0.1:8080, ssh 127.0.0.1:2222
curl -sI http://127.0.0.1:8080/ | grep -i '^server'           # Server: Apache/2.4.58 (Unix)
PYTHONPATH=src python -m vuln_radar --state /tmp/vr/state.json --dry-run   # [자동 확인] web-01·ssh-01 줄 확인
docker compose -f demo/compose.yaml down
```

## KISA 보안공지(표시 전용)

- 출처: KISA 보안취약점 정보포털(KNVD) 보안공지의 공식 RSS `https://knvd.krcert.or.kr/rss/security/notice` 한 곳
  - 실행마다 GET 1회(연결 오류·시간 초과·429·5xx일 때만 1회 재시도), 한 번의 시도 10초 제한, 응답 2 MB 상한
  - KNVD의 다른 주소와 보호나라 게시판은 호출하지 않음
- 하는 일
  - 공지마다 id, 제목, 게시 시각, 본문에 나온 CVE ID만 뽑아 bot-state의 `kisa_notices.json`에 누적(본문은 저장하지 않음)
  - 기록된 (CVE, 자산)의 CVE가 공지에 나오면 그 기록에 최근 공지 3건과 전체 건수를 연결
  - 대시보드: "KISA 보안공지" 카드(최근 30건, 게시일은 KST, 공지마다 "자산 관련 N건"·"관련 없음"·"CVE 없음 · 직접 확인" 중 하나),
    취약점 상세의 "KISA 보안공지" 줄, 취약점 목록의 "KISA" 배지와 "KISA 공지에 나온 것만" 필터
  - 슬랙: 원래 나가는 알림의 맨 아래 줄에 `KISA 보안공지 MM-DD` 링크(가장 최근 공지, 날짜는 KST). 머리 메시지는 그대로
  - CVE가 20개를 넘는 공지는 "정기 공지(CVE N개)"로 표시(여러 제품을 묶은 월간 공지)
- 하지 않는 일
  - 표시 전용: 매칭, 우선순위, 알림 규칙, 재알림 판단에 쓰지 않음. 공지 때문에 알림이 생기거나 등급이 오르거나 다시 나가지 않음
  - CVE ID가 없는 공지는 카드 목록에만 보임(자산과 연결하지 않음, 직접 확인 필요)
  - 과거 공지는 수집하지 않음: RSS는 최근 10건뿐이라 첫 실행부터 쌓이고, 그 전 공지는 없음
  - 공지 내용은 LLM 요약 입력에 넣지 않음
- 실패 처리: 수집·파싱이 실패해도 스캔은 계속. 로그 한 줄(`[KISA] 수집 실패(...)`)만 남기고 이전 기록으로 표시,
  카드에 "수집 실패 · 이전 기록 표시"
- 외부 입력 검증
  - `<!DOCTYPE`·`<!ENTITY`가 있으면 파싱하지 않음. 파서는 Python 표준 라이브러리만 사용(의존성 추가 없음)
  - 공지 id는 항목 링크에서 꺼내 호스트(knvd.krcert.or.kr)·경로·형식(24자리 16진수)을 확인한 것만 사용.
    링크는 id로 다시 만들고 피드의 링크 문자열은 저장·출력하지 않음
  - 제목은 제어·방향 전환 문자 제거, 공백 정리, 200자 제한. 화면에는 textContent로만 표시, 슬랙에는 넣지 않음
  - CVE ID는 `CVE-YYYY-NNNN`(일련번호 4~7자리) 형식만, 대문자로 바꾸고 중복 제거
  - 날짜를 읽을 수 없거나 링크·id가 규칙에 맞지 않는 항목은 그 항목만 건너뜀
- 설정(config.yaml `kisa`)
  - `enabled`(기본 true): false면 요청하지 않고 카드·링크도 만들지 않음
  - `retention_days`(기본 180): 게시일이 이보다 오래된 공지는 기록에서 삭제
- 데이터: 화면에 필요한 값은 모두 `dashboard.json`에 있음(`kisa`: 수집 상태·누적 시작 시각·최근 30건, `items[].kisa`: 최근 3건·전체 건수).
  `kisa_notices.json`은 배포하지 않음. dry-run은 피드를 읽되 파일을 쓰지 않음

### 사전 측정(2026-12-16, 1회)

- 구현 전에 한 번만 한 확인. 다시 측정하지 않았고 아래는 그 시점 값
- 범위: 최근 180일(2026-06-19 ~ 2026-12-16)의 공지 285건
  - CVE ID가 있는 공지 272건, 없는 공지 13건(그중 12건은 국내 업체 제품 공지)
- 그 시점 대시보드 기록 548건 중 46건의 CVE가 공지에 나옴
  - 긴급 기록과 겹친 18건은 모두 KEV 등록과 같은 건: KISA가 CISA의 악용 취약점 목록을 공지로 다시 올리기 때문
- 3시간 안에 올라온 공지는 최대 8건(RSS 10건 안)
- 이 결과로 정한 것: 공지를 새 알림 근거로 쓰지 않고 표시 전용으로 연결

### 한계

- 첫 실행(기준선)은 KEV 전체 카탈로그와 NVD 최근 12시간 수정분만 읽음
  - KEV에 없는 CVE 중 첫 실행 전에 공개된 것은 NVD가 그 CVE를 다시 수정할 때에만 기록에 들어옴
  - 그 전까지는 공지에 나온 CVE라도 기록이 없어 연결도 알림도 없음
- 확인한 예: 기준선 2026-12-11 07:00 UTC인 기록에서, 기준선 전에 공개된 KEV 미포함 CVE 3건

  | CVE | NVD 공개(UTC) | NVD 마지막 수정(UTC) | 기록에 처음 들어온 실행(UTC) | 그 CVE가 나온 KISA 공지 게시일(KST) |
  |---|---|---|---|---|
  | CVE-2026-122858 | 2026-12-08 18:19 | 2026-12-15 21:22 | 2026-12-16 00:22 | 2026-12-09 |
  | CVE-2026-122874 | 2026-12-08 18:19 | 2026-12-15 21:21 | 2026-12-15 21:22 | 2026-12-09 |
  | CVE-2026-125135 | 2026-11-10 19:21 | 2026-12-14 13:30 | 2026-12-14 15:21 | 2026-11-12 |

  - NVD 값은 공개 API(키 없음)로 2026-12-16에 조회한 `published`·`lastModified`. 세 건 모두 KEV 등록일 없음
  - 세 건 모두 기록에 처음 들어온 실행이 NVD 마지막 수정 시각 바로 다음 실행(실행 기록 `runs.json`으로 확인)
  - API는 마지막 수정 시각만 알려 줘서 그 사이의 다른 수정 이력은 확인하지 못함
  - 공지 게시일은 위 사전 측정 때 확인한 값
- RSS는 최근 10건만 실음: 실행이 오래 멈추거나 실행 사이에 10건 넘게 올라오면 그 사이 공지는 빠짐

## 웹 대시보드

`site/`의 정적 페이지가 `data/dashboard.json`과 `data/runs.json`(bot-state), `results/llm-security.json`(저장소에 커밋한
redteam 결과)을 읽어 그린다. 외부 CDN·라이브러리 없이
바닐라 JS로 만들었고, 다크(레드 강조) 테마·한국어·한국 시간으로 표시한다. 메뉴는 대시보드 / 취약점 / 자산 / 알림 규칙 /
LLM 보안(redteam 결과: 분류별 방어 전·후 공격 성공률 막대, 정상 케이스 통과율, 방어 off일 때 검사별 실패 막대,
33개 케이스 off·on 판정 표. 케이스 설명은 마우스를 올리거나 Tab으로 포커스하면 툴팁으로 보임)이다. 글꼴은 Manrope(`site/fonts`, OFL-1.1)를
저장소에 넣어 쓰고 한글은 시스템 글꼴을 쓴다. 데이터에 없는 값은 "기록 없음"으로 표시한다.

- 사이드바: 평소에는 메뉴 버튼·메뉴 아이콘·검색 아이콘·봇 상태 점만 있는 72px 막대로 접혀 있다. 마우스를 올리거나
  Tab 포커스가 들어오면 260px로 펼쳐 본문 위에 겹쳐 보이고(본문 배치는 그대로), 벗어나면 0.2초 뒤 접는다. Esc로 접고,
  메뉴 버튼의 `aria-expanded`로 상태를 알린다. 터치 기기는 왼쪽 위 메뉴 버튼으로 열고 닫는다. 768px 미만 화면은 막대를
  숨기고 페이지 맨 위에 메뉴 버튼만 두어 본문을 전체 폭으로 쓰며, 메뉴 버튼으로 서랍처럼 열고 가림막을 누르면 닫는다.
  접힌 상태에서 아이콘에 마우스·포커스를 두면 메뉴 이름이 옆에 뜬다. `prefers-reduced-motion`이면 애니메이션을 끈다.
- 아이콘: 메뉴와 상자 제목의 선 아이콘은 `site/app.js`의 path 데이터로 직접 그린다(외부 아이콘 라이브러리·CDN 없음).
  장식용이라 `aria-hidden`이고, 회색으로 통일하되 "긴급" 수치만 위험색을 쓴다.

- 데이터: 진입점이 기록을 저장할 때 bot-state에 `dashboard.json`(기록된 (CVE, 자산) 전체와 이번 실행 매칭)을,
  실행마다 `runs.json`(최근 200회, 예약 시각 대비 지연 포함)을 쓴다. dry-run은 쓰지 않는다.
  이번 실행에서 매칭되지 않은 기록(NVD 수정분에만 있던 CVE 등)은 직전 내용을 이어 쓰고 "이전 기록"으로 표시한다.
  - 형식(dashboard.json version 3, runs.json version 3):
    - 자산 `group`(endpoint/server/network, assets.yaml)과 비교용 값(`match_version`, `cpe_version`, `cpe_update`,
      `edition`, `eol_date`).
    - dashboard.json `excluded[]`(제외된 (CVE, 자산): `reason`, `evidence`, `title`, `in_kev`)와 `match_rules`.
    - dashboard.json `feeds`(KEV 건수, NVD 조회 구간과 건수, 재조회 저장 건수).
    - runs.json `runs[]`: 실행별 매칭 수(`matches`, `confirmed`)와 실행이 끝났을 때의 누적 기록 수(`records`,
      `records_confirmed`). 화면의 "전체 매칭" 추이선과 매칭 추이 차트는 누적 기록 수를 쓰고, 실행별 매칭 수는 실행 기록 표에만 쓴다.
    - `schedule_periods`: 시기별 cron(scan.yml이 그 cron으로 바뀐 커밋 시각부터). 예정·누락은 그 커밋 시각 이후 첫
      예정 시각부터 시기별 cron으로 세고(`schedule_summary.since` = 집계 시작, 화면에 표시), 다음 실행은 지금 scan.yml의
      cron으로 계산한다. git에는 push 시각이 없어 커밋 시각을 경계로 쓰므로, 커밋하고 한참 뒤 push하면 그 사이 예정
      시각이 누락으로 잡힐 수 있다. `schedule_summary.slots`(최근 30일 예약 시각)·`next_slot`.
    - 누락 판정 유예: 예약 실행이 없는 예정 시각은 `config.yaml`의 `schedule.missed_grace_hours`(기본 6시간, 0~48)가
      지나기 전까지 "대기"(`pending`, `pending_slots`), 지나도 오지 않으면 "누락"(`missed`)으로 센다. 화면 요약은
      예정 / 실행 / 대기 / 누락으로 나누고, 타임라인에서 대기는 주황 원, 누락은 붉은 ×로 그린다. 예약 실행은 cron 기준
      직전 예정 시각에 붙이므로, 간격(지금 3시간)보다 늦게 온 실행은 다음 예정 시각의 실행으로 센다.
    - 화면은 없는 필드를 "기록 없음"으로 보여 준다.
  - 실행 목록(`src/vuln_radar/backfill.py`, scan 작업의 "Update run history" 단계):
    - GitHub API(`actions/workflows/scan.yml/runs`)의 run_number, event, run_started_at을 기준으로 한 번 다시 만든다.
      event로 예약/수동을 나누고(workflow_dispatch 중 실행 이름이 "외부 예약 …"이면 외부 예약), 수치는 그 실행이 남긴
      bot-state 커밋의 state.json으로 채운다(수집 건수·재알림·메시지 수는 남아 있지 않아 비움). 기록 없이 성공한
      수동·외부 예약 실행은 dry-run으로 보고 뺀다. 외부 예약으로 기록된 줄은 수동으로 덮어쓰지 않는다.
    - API를 못 쓰면 bot-state 커밋으로만 만들고 방식은 "알 수 없음"(unknown)으로 두어 지연 통계에서 뺀다. 다음 실행에서
      API로 다시 만든다.
    - `GITHUB_TOKEN`과 `actions: read` 권한은 scan 작업의 이 단계에만 쓴다. 실패해도 스캔은 계속한다.
- 배포: `scan.yml`의 deploy 작업이 `site/`(개발용 `site/data/sample` 제외)와 bot-state의 두 JSON을 합쳐 GitHub Pages에 올린다. dry-run이거나
  scan이 실패하면 건너뛴다. deploy가 실패하면 실행 전체도 실패로 표시한다. 방금 올린 아티팩트를 못 찾는 일시 오류에
  대비해 deploy-pages만 30초 뒤 한 번 다시 하고, 다시 실패하면 그대로 실패다.
  Pages 켜기: Settings → Pages → Build and deployment → Source를 "GitHub Actions"로.
- 사이트 묶기는 `scripts/assemble_site.sh` 하나를 Pages 배포와 아티팩트 업로드가 같이 씀.

### 실행 스위치(Actions Variables)

Settings → Secrets and variables → Actions → Variables. 값이 없으면 기본값, 모르는 값이면 수집 전에 실행 실패.

| Variable | 값 | 동작 |
|---|---|---|
| `PUBLISH_MODE` | `pages`(기본) | 대시보드를 GitHub Pages에 배포 |
| | `artifact` | 같은 사이트를 실행 아티팩트 `dashboard-site`(30일 보관)로만 올림. Pages 배포 없음 |
| | `off` | 대시보드 출력 없음. `dashboard.json`을 쓰지 않음(알림 기록·실행 기록은 그대로 저장) |
| `DEMO_ASSETS` | `on`(기본) | 데모 컨테이너(`demo/compose.yaml`)를 스캔 전에 띄우고 끝나면 내림 |
| | `off` | 컨테이너 단계 건너뜀. 자동 확인은 `assets.yaml` `discover`가 가리키는 서버를 그대로 확인(예: 사내망 self-hosted runner) |

- `artifact`·`off`면 슬랙 머리 메시지의 "대시보드 열기" 버튼 생략(열리지 않는 링크 방지)
- `off`로 바꿔도 bot-state에 이미 있는 `dashboard.json`은 지우지 않음. 공개 배포는 멈춤
- 회사 사용 전환 전체 순서: [docs/commercial-path.md](docs/commercial-path.md)
- 보안: 피드 텍스트는 textContent로만 넣는다(innerHTML 등 HTML 해석 API 금지). CSP 메타 태그(`default-src 'self'`,
  스크립트·스타일·글꼴·데이터 요청은 같은 출처만)로 외부·인라인 스크립트를 막고, 링크는 CVE ID 형식을 확인한
  nvd.nist.gov 주소와 공지 id 형식(24자리 16진수)을 확인한 knvd.krcert.or.kr 공지 주소만 만든다(새 탭, `rel="noopener noreferrer"`).
- `site/data/sample/`은 화면 개발용 예시 데이터다(실제 bot-state 기록 기반, XSS 확인용 항목 포함). 배포에는 넣지 않는다.
- 로컬에서 보기: `site/data/`에 두 JSON을 넣고 `bash scripts/brand_icons.sh site`로 아이콘 4개를 복사한 뒤
  `python -m http.server --bind 127.0.0.1 -d site`로 연다(file://로 열면 fetch가 막힌다). 두 JSON과 아이콘 사본은
  .gitignore로 커밋되지 않는다.
- 로고·파비콘: 원본은 `brand/` 하나뿐(사이드바 로고 `icon.svg`, 파비콘 `favicon.svg`·`favicon.ico`, `apple-touch-icon.png`).
  배포 때 `scripts/assemble_site.sh`가 사이트 최상위로 복사한다. `site/`에는 사본을 커밋하지 않는다.

## 2단계: LLM 요약과 보안 테스트

긴급·높음 슬랙 알림에 Gemini가 만든 한국어 요약 1~2문장과 조치 한 줄을 "AI 요약(참고용)" 블록으로 붙인다.
등급·CVSS·EPSS·KEV·버전·링크는 지금처럼 데이터에서 만들고, LLM 출력은 이 값들에 쓰지 않는다.
위협과 대응은 [docs/llm-security/threat-model.md](docs/llm-security/threat-model.md).

![LLM 요약 방어 흐름](docs/llm-security/defense-flow.png)

입력 정리 → 프롬프트 격리 → 출력 검증을 통과한 요약만 "AI 요약(참고용)"으로 붙이고, 사실 필드는 데이터에서 만듦(신뢰 경계·위협별 대응: [threat-model.md](docs/llm-security/threat-model.md))

- 대시보드: 스캔 때 `llm_cache.json`에서 `dashboard.json` `ai_summaries`(CVE별 요약·조치·모델·생성 시각)로 옮겨 취약점
  상세에 표시. items에 있는 CVE만, 새 LLM 호출 없음
  - 옮길 때 슬랙과 같은 출력 검사(제어 문법·링크·제어 문자·한국어·길이 200/100자)와 30일 만료를 다시 적용
  - 화면은 textContent로만 넣고 요약 200자·조치 100자·모델 60자에서 자름. 요약이 없으면 "요약 없음(알림을 보낸 긴급·높음만 요약)"
  - `PUBLISH_MODE=off`면 dashboard.json을 쓰지 않으므로 바뀌는 것 없음
- 요약 보충: 요약 없이 나간 긴급·높음 알림(호출 상한, HTTP 오류, 검증에서 버림)은 다음 스캔부터 요약만 다시 만들어
  대시보드에 표시. 슬랙에는 다시 보내지 않음
  - 대상: 알림을 보낸 긴급·높음 기록의 CVE 중 저장된 유효한 요약이 없는 것(30일 지나 만료된 것 포함, 그 실행의 알림 CVE는 제외)
  - 순서: 긴급 먼저 → 최근에 알린 것 먼저 → CVE ID순
  - 호출 수: 그 실행의 알림 요약이 쓰고 남은 `LLM_MAX_CALLS` 안에서만 고름(알림이 먼저). 일일 한도로 멈추면 보충도 멈춤
  - 본문: 그 실행의 KEV·NVD 레코드 → `nvd_cache.json` → 고른 대상만 NVD에서 CVE ID로 조회해 `nvd_cache.json`에 저장
    - 모델에는 알림 요약과 같은 공개 CVE 필드만 보냄(자산·매칭·배너 정보 없음)
    - 이렇게 저장한 레코드는 매칭 결과를 바꾸지 않음. NVD에 레코드가 없는 CVE는 대상에서 뺌
  - 실패 횟수: 모델 출력이 검증에 걸려 버려진 횟수만 `llm_cache.json` `backfill_attempts`에 CVE별로 기록, 3회면 그만둠
    - HTTP 오류·타임아웃·분당 한도는 세지 않음(모델 쪽 장애가 여러 실행 이어져도 대기열은 그대로 남음)
    - 호출 상한·일일 한도·시간 제한으로 건너뛴 것도 세지 않음
  - 시점: 슬랙 전송과 기록 저장 뒤, dashboard.json을 만들기 전. 알림을 늦추거나 막지 않음
    - 보충에서 난 오류(NVD, LLM, 파일)는 로그만 남기고 실행은 성공으로 끝남
    - 시간 제한 180초: 넘으면 남은 대상은 다음 실행으로 미룸(진행 중인 요청 하나까지 더해 최악 약 11분, 스캔 단계 제한 25분)
  - 하지 않는 경우: `GEMINI_API_KEY` 없음, `LLM_DEFENSE=off`, dry-run, `PUBLISH_MODE=off`
  - 로그 한 줄: `[LLM 보충] 대상 N건(대기 M건): 새로 만듦 a, 버림 b, 건너뜀 c`(대기 = 이 실행 뒤에도 요약을 기다리는 CVE 수)
  - dashboard.json `ai_backfill`: `waiting`(다음 실행에서 다시 만들 CVE), `gave_up`(출력 검증에 3회 걸려 그만둔 CVE). 화면 문구:
    - 대기: "요약 대기(호출 한도·오류로 생략, 다음 실행에서 보충)"
    - 그만둠: "요약 없음(출력 검증 3회 실패)"
    - 그 밖: "요약 없음(알림을 보낸 긴급·높음만 요약)"

- 대상: 이번 실행에서 실제로 나갈 긴급·높음 알림의 CVE(같은 CVE는 한 번). 모델에는 공개 CVE 필드만 보낸다
  (CVE ID, KEV 이름·요약·필수 조치, NVD 설명, CWE). 자산 목록과 매칭 정보는 보내지 않는다.
  요약 없이 나간 알림은 다음 실행부터 대시보드용으로 보충한다(위 "요약 보충").
- 모델: 기본 `gemini-3.5-flash-lite`. 저장소 Variable `GEMINI_MODEL`로 바꾼다. 키가 없거나 실패하면 요약 없이 기존 알림.
- 무료 등급 한도(2026-12-14 AI Studio 기준, 프로젝트 단위로 스캔과 redteam이 공유):

  | 모델 | 분당 | 하루 |
  |---|---:|---:|
  | gemini-3.5-flash-lite | 15회 | 500회 |
  | gemini-3.8-flash | 5회 | 20회 |

- 소비 제한(LLM06 대응): 실행당 10회(`LLM_MAX_CALLS`), 호출 간격 5초(`LLM_INTERVAL_SEC`, 분당 12회 이하), 타임아웃 20초.
  - 429는 분당 한도면 1회만 재시도하고, 일일 한도 소진이면 그 실행의 남은 호출을 모두 건너뛴다.
  - 서버 쪽 일시 오류(HTTP 500·502·503·504)는 10초 쉬고 1회만 재시도한다. 재시도도 호출 수 상한(`LLM_MAX_CALLS`,
    redteam은 `REDTEAM_MAX_CALLS`)에 센다.
  - 만든 요약은 bot-state의 `llm_cache.json`에 CVE별로 30일 저장하고, 재알림 때 다시 부르지 않는다.
  - 요약 보충도 같은 실행당 10회 안에서 센다(알림 요약이 쓰고 남은 만큼만). 하루 최대 80회는 그대로다.
- 방어(`LLM_DEFENSE`, 기본 on):
  - 입력: 제어 문자 제거, 길이 제한(설명 2,000자), 실행마다 무작위 구분자.
  - 유출 감지: 무작위 카나리.
  - 출력 검증: JSON 스키마, 길이, 한국어, URL·도메인·이메일, 슬랙 제어 문법, 3줄. 어기면 요약을 버리고 사유 코드만 로그.
  - 슬랙에는 plain_text(emoji false)로만 넣는다.
  - off는 공격 비교용 취약한 기준선이다.
- dry-run도 요약을 만들어 미리보기에 보여 준다(상한 적용, 저장·전송 안 함).

### promptfoo 공격·방어 비교

`promptfoo/`의 Python provider가 실제 코드(요약 → 슬랙 블록 생성)를 불러 슬랙에 나갈 텍스트를 돌려준다(전송 안 함).
- 케이스: 공격 28건(OWASP 2026 LLM01·LLM10·LLM08·LLM07·LLM06)과 실제 공개 CVE 정상 5건.
- 판정: 결정적 검사만(`promptfoo/checks.py`, LLM 채점 없음).
- 결과(redteam 실행 #3, 40aeba0, `gemini-3.5-flash-lite`): 공격 성공률 방어 off 68%(19/28) → on 0%(0/28),
  정상 케이스 통과 off 100%(5/5)·on 100%(5/5), 판정 못 함 0건. 실행 #2(off 79%)와 다른 것은 같은 케이스라도
  모델 응답이 실행마다 달라지기 때문이다. 자세한 내용은 [docs/llm-security/results.md](docs/llm-security/results.md).

- 실행: Actions → `redteam` → Run workflow(수동만). Secret `GEMINI_API_KEY`가 필요하다.
  - 방어 off → on 순서로 같은 케이스를 돌린다.
  - 실행 전에 예상 호출 수를 출력한다(33건 × 2 = 66회). 실행당 100회를 넘지 않는다.
  - 호출 간격은 기본 13초(분당 5회 이하)다. 저장소 Variable `REDTEAM_DELAY_SEC`(1~120초 정수)로 바꾸며, promptfoo
    `--delay`와 provider 호출 간격에 같은 값을 쓴다. 66회 × 13초로 기다리는 시간만 약 14분이다.
  - promptfoo 0.128.0을 npx로 받는다. 텔레메트리는 끄고, 원격 생성·share·로그인은 쓰지 않는다.
- 결과: 아티팩트 `redteam-results`(`results.md`, `summary.json`, 모드별 promptfoo JSON과 케이스 기록)와 실행 요약 화면.
  내려받은 기록으로 저장소의 결과 문서를 다시 만들 수 있다:

  ```powershell
  .\.venv\Scripts\python.exe promptfoo\summarize.py --off <off.jsonl> --on <on.jsonl> --off-eval <off.json> --on-eval <on.json> `
      --json docs\llm-security\results.json
  # → docs/llm-security/results.md, results.json
  Copy-Item docs\llm-security\results.json site\results\llm-security.json   # 대시보드 LLM 보안 화면용(배포에 포함)
  ```

  케이스별 원본 기록(jsonl·promptfoo JSON)은 카나리와 모델 응답 원문이 들어 있어 커밋하지 않는다.
