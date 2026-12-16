# 회사 사용 전환 경로

지금 저장소는 무료 계정으로 돌리는 데모 구성임. 같은 코드를 회사 안에서 쓸 때 바꿀 곳을 정리함.

## 데모 구성과 회사 사용 비교

| 항목 | 지금(무료 데모) | 회사 사용 | 바꾸는 곳 |
|---|---|---|---|
| 저장소 공개 범위 | Public. 자산 목록·알림 기록·대시보드가 모두 공개됨 | Private. 자산 목록과 매칭 결과는 내부 정보로 취급 | 저장소 Settings → General → Danger Zone. Private은 요금제 포함 사용량(GitHub Free: 월 $12 상당 실행 시간, 표준 Linux 러너로 약 2,000분 · 아티팩트 저장 500MB)을 넘는 부분만 과금 |
| 대시보드 | GitHub Pages 공개 배포(`PUBLISH_MODE=pages`) | `artifact`: 같은 사이트를 실행 아티팩트(`dashboard-site`)로만 올림. 저장소 읽기 권한자만 받음. `off`: 대시보드 출력 없음. 무료 계정은 Public 저장소에서만 Pages 사용 가능. Pro·Team에서 Private 저장소로 Pages를 열어도 사이트는 공개됨. 읽기 권한자만 보는 비공개 Pages는 Enterprise Cloud 조직만 가능 → 회사 자산이면 artifact 권장 | Actions Variable `PUBLISH_MODE`. `artifact`·`off`면 슬랙 대시보드 버튼 자동 생략 |
| 자산 버전 확인 | 데모 컨테이너 2개(httpd, OpenSSH)를 Actions 러너의 127.0.0.1에 띄우고 배너 확인(`DEMO_ASSETS=on`) | 사내망 self-hosted runner에서 실제 서버 배너 확인. 데모 컨테이너는 띄우지 않음(`DEMO_ASSETS=off`) | `assets.yaml` 자산과 `discover` 대상, Variable `DEMO_ASSETS`, `scan.yml` scan 작업의 `runs-on` |
| LLM 요약 | Gemini 무료 등급(선택). 무료 등급 입력은 제공사 서비스 개선에 쓰일 수 있음 | 결제가 활성화된 Cloud 프로젝트로 호출(유료 서비스로 취급, 입력을 제품 개선에 쓰지 않음) 또는 사내 모델. 입력 경계는 그대로: CVE 공개 정보만 보내고 자산 목록·배너·버전은 보내지 않음 | Secret `GEMINI_API_KEY`, Variable `GEMINI_MODEL`. 사내 모델은 `llm.py`의 클라이언트 교체 |
| 알림 채널 | Slack Incoming Webhook | Teams, 메일, 티켓 시스템 | `notifier.py`의 `Notifier`를 상속한 구현 추가, `policy.py` `CHANNELS`와 `config.yaml` `notify.channel` |
| 기록 저장 | git 브랜치 `bot-state`의 JSON 파일(알림 기록, NVD 재조회 결과, 대시보드 데이터, 실행 기록, LLM 요약 캐시) | 사내 DB. 동시 실행 잠금과 백업 필요 | `state.py`·`nvd_cache.py`·`dashboard.py`의 읽기·쓰기 함수, `scan.yml`의 bot-state 읽기·저장 단계 |
| 비밀값과 토큰 | 개인 저장소 Secrets(`SLACK_WEBHOOK_URL`, `NVD_API_KEY`, `GEMINI_API_KEY`). `GITHUB_TOKEN`은 작업별 최소 권한 | 조직 Secrets 또는 사내 비밀 저장소, 담당자·교체 주기 지정. self-hosted runner는 Private 저장소에서만 사용 | Settings → Secrets and variables → Actions. 값은 환경변수로만 읽고 로그·예외에 남기지 않는 규칙 유지 |
| KISA 보안공지 표시 | 켜짐(`kisa.enabled: true`). KNVD 공식 RSS를 실행마다 1회 읽어 대시보드와 알림 맨 아래 줄에 링크만 표시 | 외부 요청을 줄이거나 국내 공지가 필요 없으면 `false`. 요청·카드·링크가 모두 없어지고 매칭·알림은 그대로 | `config.yaml` `kisa.enabled` |

- 확인일 2026-12-15, 요금·약관은 바뀔 수 있음: [GitHub Actions 요금](https://docs.github.com/en/billing/concepts/product-billing/github-actions),
  [GitHub 요금제](https://docs.github.com/en/get-started/learning-about-github/githubs-plans),
  [Gemini API 추가 약관](https://aistudio.google.com/docs/terms)

## 포크 후 전환 순서

- [ ] 저장소 복제 후 Private으로 전환. "Use this template"으로 만들면 처음부터 Private 사본으로 생성 가능(기본 설정은 기본 브랜치만 복사: `bot-state`와 커밋 기록은 따라오지 않음)
- [ ] Actions Variables 설정: `PUBLISH_MODE=artifact`(또는 `off`), `DEMO_ASSETS=off`
- [ ] `assets.yaml`을 회사 자산으로 교체. 배너 확인할 서버만 `discover`에 내부 주소 기입
- [ ] 사내망 self-hosted runner 등록, `scan.yml` scan 작업의 `runs-on`을 그 러너 라벨로 변경
- [ ] Secrets 등록: `SLACK_WEBHOOK_URL`(또는 바꾼 채널 설정), `NVD_API_KEY`, 필요하면 유료 LLM 키
- [ ] `config.yaml` `notify.dashboard_url` 정리(`artifact`·`off`면 버튼은 이미 빠짐)
- [ ] 이전 `bot-state` 브랜치 삭제. 첫 실행은 기준선 기록이라 수동 실행(시간 제한 95분) 권장
- [ ] 수동 실행 `dry_run=true`로 메시지·자동 확인 줄 확인 후 예약 실행 사용
- [ ] 외부 예약 호출(Apps Script)을 쓰면 호출 대상 저장소와 토큰 교체

## 실제 전환 기록(2026-12-16)

위 순서를 Private 사본에서 실제로 실행한 기록임(2026-12-16 KST, Actions 로그·슬랙 채널·내려받은 아티팩트로 확인).
사본의 자산은 두 번째 가상 회사의 것이며 실제 회사가 아님.

### 바꾼 것과 그대로 둔 것

- 사본 생성: 이 저장소의 "Use this template"으로 Private 저장소를 바로 만듦(Template repository 설정을 켬)
- 바꾼 파일 2개: `assets.yaml`(가상 자산으로 교체), `config.yaml`(`notify.dashboard_url` 삭제)
- 그대로 둔 것: 코드(`src/`), 워크플로(`.github/workflows/`), 테스트
- Variables: `PUBLISH_MODE=artifact`, `DEMO_ASSETS=off`
- Secrets: `SLACK_WEBHOOK_URL`(새 비공개 채널), `GEMINI_API_KEY`. `NVD_API_KEY`는 넣지 않음
- 실행은 모두 수동 실행. 기록을 마친 뒤 사본의 워크플로는 비활성화함

### 실행 3회

| 실행 | 목적 | 소요 | 결과 |
|---|---|---|---|
| #1 | 미리 보기(`dry_run=true`), 자산 8개 | 7분 20초 | 성공. KEV 1,828건·NVD 수정분 1,185건 수집, 매칭 34쌍. 전송·기록·아티팩트 없음 |
| #2 | 기준선 기록, 같은 자산 8개 | 7분 48초 | 성공. 기준선 34건(모두 긴급). 슬랙 2건(실행 머리 + 기준선 요약). `bot-state` 브랜치 생성, `dashboard-site` 아티팩트(125KB) 업로드, Pages 배포 작업은 건너뜀 |
| #4 | 자산 1개(ci-01 TeamCity) 추가 뒤 알림 확인 | 1분 32초 | 성공. 매칭 38쌍, 새 매칭 4, 알림 4/4 전송(모두 긴급: CVE-2024-27198, CVE-2024-27199, CVE-2026-63077, CVE-2026-136858). AI 요약 4건 생성(호출 5/10회). 슬랙 머리 "알림 4건(긴급 4) · 새 매칭 4", 알림마다 AI 요약 포함, 대시보드 버튼 없음. 아티팩트(126KB): 자산 9개, 항목 38건(확정 31·확인 필요 7), AI 요약 4건 |

- 실행 #3은 작업이 시작되기 전에 취소해 표에서 뺌
- `DEMO_ASSETS=off`라 데모 컨테이너 단계는 건너뜀
- 기준선 실행이 7분대인 이유: NVD API 키 없이 CVE별 재조회를 6초 간격으로 함(같은 자산 파일의 로컬 dry-run: 재조회 65건, 7분 21초)
- 로컬 dry-run으로 미리 본 값과 일치: 기준선 34건, 추가 자산의 알림 4건(같은 CVE)
- 실행 시간 합계 약 17분. GitHub Free 포함 사용량 안이라 비용 0

### 체크리스트 진행(9개 중 7개)

- 한 것: Private 사본 생성, Variables 설정, `assets.yaml` 교체, Secrets 등록, `notify.dashboard_url` 정리, 새 `bot-state`로 수동 첫 실행(기준선), `dry_run=true`로 먼저 확인
- 하지 않은 것
  - 사내망 self-hosted runner: 가상 회사라 배너를 확인할 실제 서버와 사내망이 없음. 자산에 `discover`를 두지 않고 GitHub 호스팅 러너로 실행
  - 외부 예약 호출 교체: 수동 실행만 하고 워크플로를 비활성화해 예약 운영을 하지 않음

### 두 번째 가상 회사 자산 9개

실제 회사가 아닌 가상 목록임. 이 저장소의 자산 14개와 겹치는 제품 없음.
전체 파일(별칭 포함): [examples/assets.second-company.yaml](../examples/assets.second-company.yaml)

| id | 제조사 · 제품 | 버전 | 그룹 |
|---|---|---|---|
| vpn-01 | Cisco Adaptive Security Appliance (ASA) | 9.18.4.22 | 네트워크 |
| utm-01 | Sophos Firewall | 19.0.1 | 네트워크 |
| adc-01 | F5 BIG-IP | 16.1.4 | 네트워크 |
| mx-01 | Synacor Zimbra Collaboration Suite (ZCS) | 10.0.7 | 서버 |
| vc-01 | VMware vCenter Server | 8.0 U2 | 서버 |
| ci-01 | JetBrains TeamCity | 2023.05.4 | 서버 |
| arc-01 | RARLAB WinRAR | 6.22 | 엔드포인트 |
| arc-02 | 7-Zip | 23.01 | 엔드포인트 |
| edit-01 | Notepad++ | 8.6.2 | 엔드포인트 |

- ci-01을 뺀 8개로 기준선을 잡고, ci-01을 나중에 추가해 새 매칭 알림을 확인함
- 자산 파일 작성에 든 품: 9개에 19분, NVD 조회 171회(후보 제품 19개의 KEV CVE를 CVE ID로 조회), 별칭 35개(각각 근거 CVE 확인)
  - 조회와 근거 확인을 임시 스크립트로 돌린 기준. 대부분은 NVD 응답 대기(키 없이 6초 간격)이고, 손으로 찾으면 더 걸림

### 화면

추가 자산 실행(#4)의 `dashboard-site` 아티팩트를 내려받아 로컬에서 연 화면(1440x900).

![자산 화면: 두 번째 가상 회사 자산 9개](commercial-path-assets.png)

![취약점 상세: CVE-2024-27198과 AI 요약](commercial-path-cve-detail.png)

### 확인된 한계

- 별칭을 빠뜨리면 매칭이 조용히 줄어듦
  - 같은 자산 9개로 별칭을 모두 넣으면 38건, 모두 빼면 16건
  - NVD 레코드에 같은 벤더의 제품 표기가 있는데 자산 표기(별칭 포함)와 하나도 맞지 않으면 KEV 이름이 맞아도 "벤더 목록에 없음"으로 제외됨. 알림은 없고 대시보드 제외 목록에 "벤더 목록에 없음" 사유로만 남음(예: Zimbra 확정 6건 → 0건)
- 자산 파일 작성 안내(README, `assets.yaml` 머리 주석)가 부족한 지점
  - KEV에 같은 제품 표기가 여러 개일 때(ASA 6개, BIG-IP 5개, vCenter 4개) 어느 것을 `vendor`/`product`로 쓸지 기준 없음. 묶음 표기("A and B"), 벤더 칸이 n/a이거나 제보 기관 이름인 CNA 표기, 오타 표기를 별칭에 넣을지도 기준 없음
  - 별칭이 필요한 경우를 알 수 없음: 이름 비교 방식(대소문자 무시, 공백·밑줄·하이픈을 같게 봄)이 문서에 없어 코드를 읽어야 함
  - 별칭의 영향이 문서에 없음: 빠뜨리면 위처럼 제외되고, 반대로 버전 표기를 읽을 수 없는 CNA 별칭("unspecified", "n/a")을 넣으면 범위 밖 제외가 확인 필요로 바뀜(확인 필요 7건 중 2건)
  - CNA·CPE 표기를 찾는 명령이 없음: KEV CVE마다 NVD를 조회해 직접 뽑아야 하고, 별칭의 근거 CVE가 실제 데이터와 맞는지 검사하는 명령도 없음
  - 버전을 비교할 수 있는 제품인지 미리 알 수 없음: `match_version`은 자산 쪽 값만 맞춤. NVD 범위 표기가 읽히지 않는 제품(NetScaler `13.1-49.15`)은 전부 확인 필요가 되고, CPE에 패치 수준이 없는 제품(Trend Micro Apex One `apex_one:2019`)은 비교할 수 없어 둘 다 후보에서 뺌. vCenter는 비교용 빌드 번호를 벤더 KB에서 따로 찾아야 했고, 모듈별 CPE로 나뉘는 제품군(BIG-IP는 CPE 제품 이름 20개 이상)은 어느 모듈을 적을지 기준 없음
- 테스트가 저장소의 `assets.yaml`을 읽음
  - 자산을 바꾼 사본에서는 전체 810건 중 4개 파일(185건)이 수집 단계에서 오류로 실행되지 않고, 나머지 625건 중 46건 실패(579건 통과)
  - 사본에서는 테스트를 회귀 검사로 쓸 수 없음
- 위 한계는 개선 과제로 남김

## 범위 밖

- 웹 가입형 SaaS: 회원 가입·인증, 서버 운영비, 고객 자산 정보 보관 책임이 따로 필요해 다루지 않음
