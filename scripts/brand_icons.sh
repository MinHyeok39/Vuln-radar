#!/usr/bin/env bash
# 대시보드 아이콘 4개(favicon.svg·favicon.ico·apple-touch-icon.png·icon.svg)를 brand/에서 지정한 폴더 최상위로 복사
# 원본은 brand/ 하나뿐. 배포 묶기(assemble_site.sh → _site)와 로컬 미리보기(site/, .gitignore로 커밋 안 됨)가 같이 씀
set -euo pipefail
dest="${1:?복사할 폴더를 인자로 줘야 함(예: _site, site)}"
root="$(cd "$(dirname "$0")/.." && pwd)"
for f in favicon.svg favicon.ico apple-touch-icon.png icon.svg; do
  cp "$root/brand/$f" "$dest/$f"
done
