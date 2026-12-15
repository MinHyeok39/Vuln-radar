#!/usr/bin/env bash
# 대시보드 사이트 묶기: site/, brand/의 아이콘 4개, bot-state의 dashboard.json·runs.json을 _site/에 모음
# scan.yml의 Pages 배포(PUBLISH_MODE=pages)와 아티팩트 업로드(PUBLISH_MODE=artifact)가 같이 씀
# bot-state에서는 두 JSON(dashboard·runs)만 가져옴. 알림 기록·LLM 캐시 등은 넣지 않음
set -euo pipefail
mkdir -p _site/data
cp -R site/. _site/
rm -rf _site/data/sample   # 화면 개발용 예시 데이터는 올리지 않음
bash scripts/brand_icons.sh _site   # 파비콘·사이드바 로고는 brand/에서만 가져옴
if git ls-remote --exit-code --heads origin bot-state > /dev/null; then
  git fetch --depth=1 origin +refs/heads/bot-state:refs/remotes/origin/bot-state
  for f in dashboard.json runs.json; do
    if git cat-file -e "origin/bot-state:$f" 2> /dev/null; then
      git show "origin/bot-state:$f" > "_site/data/$f"
    fi
  done
fi
ls -la _site _site/data
