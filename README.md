# vuln-radar

신규 취약점(CISA KEV, NVD API 2.0, FIRST EPSS)을 수집해 가상 소규모 회사의 자산 목록과 맞추고
슬랙으로 알리는 봇. GitHub Actions가 3시간마다 17분에(UTC 0:17, 3:17, …, 21:17. 한국 시간도 0:17, 3:17, …, 21:17)
수집 → 매칭 → 우선순위 → 슬랙 알림을 돌린다. 정각은 예약 실행이 몰려 늦거나 빠지므로 피했다.

## 구조

```
src/vuln_radar/models.py        공통 모델: 수집 출력(VulnRecord, CpeMatch, AffectedProduct), 자산(Asset),
                                매칭 결과(MatchResult), 우선순위 결과(PriorityResult)
src/vuln_radar/collectors/      소스별 수집기와 공통 HTTP 도구(_common.py)
src/vuln_radar/matcher.py       자산 매칭: CPE 범위 → CNA 범위 → 이름만 일치(확인 필요) 순, 결과마다 근거
src/vuln_radar/scorer.py        우선순위: 긴급(KEV) / 높음 / 보통 / 평가 전 / 낮음
src/vuln_radar/policy.py        알림 정책: 등급·매칭 상태별 알림 여부, 알림 채널(config.yaml notify)
src/vuln_radar/state.py         중복 알림 기록: (CVE, 자산)별 최고 수준, 재알림 규칙, 첫 실행 기준선
src/vuln_radar/nvd_cache.py     KEV 이름 일치 건 NVD 재조회 결과 저장(CVE별, 30일)
src/vuln_radar/notifier.py      알림 전송: 공통 인터페이스 + 슬랙 Incoming Webhook(Block Kit)
src/vuln_radar/pipeline.py      실행 진입점(python -m vuln_radar)
src/vuln_radar/dashboard.py     웹 대시보드 데이터(dashboard.json, runs.json), 예약 지연 계산
site/                           웹 대시보드(정적 HTML·바닐라 JS, GitHub Pages)
assets.yaml                     가상 회사 자산 목록과 자산별 KEV·CNA·CPE 별칭(근거 CVE 포함)
config.yaml                     우선순위 기준값, 평가 전 기간, 알림 규칙, 재조회 결과 보관 기간
.github/workflows/scan.yml      정기 실행. 알림 기록 state.json과 재조회 결과 nvd_cache.json은 bot-state 브랜치
tests/                          pytest. 네트워크 없이 tests/fixtures 응답만 쓴다
scripts/                        수동 확인용 스크립트(smoke_collect.py)
```

수집기 공통 형태는 `src/vuln_radar/collectors/__init__.py` 문서에 적혀 있다.

## 개발 환경

```powershell
py -3.12 -m venv .venv   # 또는: uv venv --python 3.12 .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest
```

비밀값은 환경변수로만 넘긴다. 코드와 저장소에는 넣지 않는다.
- `SLACK_WEBHOOK_URL`: 슬랙 Incoming Webhook URL(알림 전송에 필수, --dry-run에는 필요 없음)
- `NVD_API_KEY`: 선택. 없으면 NVD 요청 사이에 6초씩 기다린다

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

- 알림 대상(config.yaml notify.rules): 긴급·높음은 확정과 확인 필요, 보통은 확정만. 평가 전은 보류, 낮음은 알리지 않음.
- 같은 (CVE, 자산)은 등급이 오르거나 확인 필요가 확정으로 바뀔 때만 다시 알린다.
- 첫 실행(기록 없음)은 알리지 않고 현재 매칭 전체를 기준선으로 기록한 뒤 "기준선 N건 기록" 요약 한 건만 보낸다.
  NVD API 키가 없으면 첫 실행의 재조회(약 375건)에 40분쯤 걸린다. 첫 실행은 수동 실행(시간 제한 90분)으로 한다.
- Actions 시간 제한: 정기 실행 30분, 수동 실행 90분. 스캔 단계는 5분 먼저 끊고, 그때까지의 결과는 bot-state에 저장한다.
- 수집·전송·기록 중 하나라도 실패하면 종료 코드 1(Actions에서 빨간색). 전송이 중간에 실패하면 보낸 것까지만 기록한다.

## 웹 대시보드

`site/`의 정적 페이지가 `data/dashboard.json`과 `data/runs.json`을 읽어 그린다. 외부 CDN·라이브러리 없이
바닐라 JS로 만들었고, 다크 테마·한국어·한국 시간으로 표시한다. 탭은 개요 / 취약점 목록 / 실행 기록 /
LLM 보안 테스트(2단계 예정)다.

- 데이터: 진입점이 기록을 저장할 때 bot-state에 `dashboard.json`(기록된 (CVE, 자산) 전체와 이번 실행 매칭)을,
  실행마다 `runs.json`(최근 200회, 예약 시각 대비 지연 포함)을 쓴다. dry-run은 쓰지 않는다.
  이번 실행에서 매칭되지 않은 기록(NVD 수정분에만 있던 CVE 등)은 직전 내용을 이어 쓰고 "이전 기록"으로 표시한다.
- 배포: `scan.yml`의 deploy 작업이 `site/`와 bot-state의 두 JSON을 합쳐 GitHub Pages에 올린다. dry-run이거나
  scan이 실패하면 건너뛴다. Pages를 켜기 전에는 deploy가 실패하지만 실행 전체는 실패로 표시하지 않는다.
  Pages 켜기: Settings → Pages → Build and deployment → Source를 "GitHub Actions"로.
- 보안: 피드 텍스트는 textContent로만 넣는다(innerHTML 등 HTML 해석 API 금지). CSP 메타 태그로 외부·인라인
  스크립트를 막고, 링크는 CVE ID 형식을 확인한 nvd.nist.gov 주소만 만든다.
- 로컬에서 보기: `site/`를 복사한 폴더에 `data/`로 두 JSON을 넣고 `python -m http.server --bind 127.0.0.1`로 연다
  (file://로 열면 fetch가 막힌다).
