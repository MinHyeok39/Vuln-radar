# vuln-radar

신규 취약점(CISA KEV, NVD API 2.0, FIRST EPSS)을 수집해 가상 소규모 회사의 자산 목록과 맞추고
디스코드로 알리는 봇. 지금은 수집 → 매칭 → 우선순위 단계까지 만들어져 있다(디스코드 알림은 아직 없음).

## 구조

```
src/vuln_radar/models.py        공통 모델: 수집 출력(VulnRecord, CpeMatch, AffectedProduct), 자산(Asset),
                                매칭 결과(MatchResult), 우선순위 결과(PriorityResult)
src/vuln_radar/collectors/      소스별 수집기와 공통 HTTP 도구(_common.py)
src/vuln_radar/matcher.py       자산 매칭: CPE 범위 → CNA 범위 → 이름만 일치(확인 필요) 순, 결과마다 근거
src/vuln_radar/scorer.py        우선순위: 긴급(KEV) / 높음 / 보통 / 평가 전 / 낮음
assets.yaml                     가상 회사 자산 목록과 자산별 KEV·CNA·CPE 별칭(근거 CVE 포함)
config.yaml                     우선순위 기준값(EPSS, CVSS)
tests/                          pytest. 네트워크 없이 tests/fixtures 응답만 쓴다
scripts/                        수동 확인용 스크립트(smoke_collect.py, dry_run.py)
```

수집기 공통 형태는 `src/vuln_radar/collectors/__init__.py` 문서에 적혀 있다.

## 개발 환경

```powershell
py -3.12 -m venv .venv   # 또는: uv venv --python 3.12 .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest
```

NVD API 키는 환경변수 `NVD_API_KEY`로만 넘긴다. 코드와 저장소에는 넣지 않는다.

## 수동 확인

```powershell
.\.venv\Scripts\python.exe scripts\smoke_collect.py          # 소스별 수집 건수만
.\.venv\Scripts\python.exe scripts\dry_run.py                # 수집 → 매칭 → 우선순위, 상위 10건 출력
```

두 스크립트 모두 실제 API를 부른다. 테스트에서는 부르지 않는다.
