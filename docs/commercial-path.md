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

- 확인일 2026-12-15, 요금·약관은 바뀔 수 있음: [GitHub Actions 요금](https://docs.github.com/en/billing/concepts/product-billing/github-actions),
  [GitHub 요금제](https://docs.github.com/en/get-started/learning-about-github/githubs-plans),
  [Gemini API 추가 약관](https://aistudio.google.com/docs/terms)

## 포크 후 전환 순서

- [ ] 저장소 복제 후 Private으로 전환
- [ ] Actions Variables 설정: `PUBLISH_MODE=artifact`(또는 `off`), `DEMO_ASSETS=off`
- [ ] `assets.yaml`을 회사 자산으로 교체. 배너 확인할 서버만 `discover`에 내부 주소 기입
- [ ] 사내망 self-hosted runner 등록, `scan.yml` scan 작업의 `runs-on`을 그 러너 라벨로 변경
- [ ] Secrets 등록: `SLACK_WEBHOOK_URL`(또는 바꾼 채널 설정), `NVD_API_KEY`, 필요하면 유료 LLM 키
- [ ] `config.yaml` `notify.dashboard_url` 정리(`artifact`·`off`면 버튼은 이미 빠짐)
- [ ] 이전 `bot-state` 브랜치 삭제. 첫 실행은 기준선 기록이라 수동 실행(시간 제한 95분) 권장
- [ ] 수동 실행 `dry_run=true`로 메시지·자동 확인 줄 확인 후 예약 실행 사용
- [ ] 외부 예약 호출(Apps Script)을 쓰면 호출 대상 저장소와 토큰 교체

## 범위 밖

- 웹 가입형 SaaS: 회원 가입·인증, 서버 운영비, 고객 자산 정보 보관 책임이 따로 필요해 다루지 않음
