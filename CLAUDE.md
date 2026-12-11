# vuln-radar 작업 규칙

## 언어
- 응답은 한국어로 한다. 사용자에게 하는 보고와 중간 설명, 워커에게 보내는 작업 명세도 모두 한국어로 쓴다.

## 커밋
- 커밋 메시지에 `Co-Authored-By` 줄을 넣지 않는다.
- 커밋 메시지에 Claude, Codex, Gemini, Antigravity 등 에이전트·모델 이름을 넣지 않는다.
- 작성자는 저장소의 git 설정(user.name, user.email)을 그대로 쓴다. 설정을 바꾸지 않는다.
- 워커에게 일을 맡길 때도 이 규칙을 그대로 전달한다.

## push
- push하지 않는다. push는 사용자가 직접 한다. 로컬 커밋과 병합까지만 한다.

## 비밀값
- `SLACK_WEBHOOK_URL`, `NVD_API_KEY`는 GitHub Secrets에서 환경변수로만 읽는다.
- 코드, 설정 파일, fixture, 커밋, 로그, 예외 메시지, 출력 어디에도 값을 남기지 않는다.
- 예외나 HTTP 라이브러리 로그에 URL·헤더가 섞여 나올 수 있으니 숨긴 뒤 내보낸다.

## 개발
- Python 3.12와 requirements.txt의 기존 의존성만 쓴다. 추가가 필요하면 먼저 묻는다.
- 테스트는 네트워크 없이 tests/fixtures와 가짜 세션으로만 돌린다. 슬랙 전송도 테스트에서는 가짜로 처리한다.
