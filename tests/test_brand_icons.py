"""로고·파비콘: 원본은 brand/ 하나. 배포 묶기(_site)에 4개가 들어가고, index.html이 링크하고, 다른 곳에 사본이 없다.

네트워크 없음: assemble_site.sh는 origin이 없는 임시 git 저장소에서 돌려 bot-state를 가져오지 않게 한다.
"""

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BRAND = ROOT / "brand"
SITE = ROOT / "site"
SITE_ICONS = ["favicon.svg", "favicon.ico", "apple-touch-icon.png", "icon.svg"]
BRAND_FILES = ["icon.svg", "icon-red.svg", "icon-mono.svg", "icon-fullbleed.svg", "favicon.svg", "favicon.ico",
               "apple-touch-icon.png", "icon-512.png", "icon-1024.png", "slack-icon-1024.png", "social-preview.png"]
NEEDS_TOOLS = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("git") is None, reason="bash·git 없음")


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git_files(*args):
    done = subprocess.run(["git", "ls-files", "-z", *args], cwd=ROOT, capture_output=True, check=True)
    return [name for name in done.stdout.decode("utf-8").split("\0") if name]


def test_brand_folder_has_every_asset():
    assert sorted(path.name for path in BRAND.iterdir()) == sorted(BRAND_FILES)
    assert all((BRAND / name).stat().st_size > 0 for name in BRAND_FILES)


def test_index_links_icons_and_sidebar_uses_brand_logo():
    html = (SITE / "index.html").read_text(encoding="utf-8")
    links = re.findall(r'<link rel="(?:icon|apple-touch-icon)"[^>]*>', html)
    assert links == [
        '<link rel="icon" href="favicon.ico" sizes="any">',
        '<link rel="icon" type="image/svg+xml" href="favicon.svg">',
        '<link rel="apple-touch-icon" href="apple-touch-icon.png">',
    ]
    assert 'href="data:,"' not in html
    # 사이드바 로고: 장식용 img, 크기는 예전 svg 로고와 같은 30px
    assert '<img class="brand-mark" src="icon.svg" alt="" width="30" height="30">' in html
    assert "bm-ring" not in html and "bm-sweep" not in html
    css = (SITE / "style.css").read_text(encoding="utf-8")
    assert re.search(r"\.brand-mark \{\s+display: block;\s+width: 30px;\s+height: 30px;", css)
    assert ".bm-" not in css
    # 선 아이콘의 SVG 이름공간은 로고가 아니라 빈 svg 요소에서 읽는다
    js = (SITE / "app.js").read_text(encoding="utf-8")
    assert 'const SVG_NS = document.querySelector("svg.ns-probe").namespaceURI;' in js
    assert '<svg class="ns-probe" aria-hidden="true" focusable="false"></svg>' in html
    assert re.search(r"\.ns-probe \{\s+display: none;", css)


@NEEDS_TOOLS
def test_assembled_site_contains_the_four_icons(tmp_path):
    work = tmp_path / "repo"
    # site/의 미리보기용 아이콘 사본(.gitignore 대상)은 빼고 복사해 brand/에서 오는지 확인
    shutil.copytree(SITE, work / "site", ignore=shutil.ignore_patterns(*SITE_ICONS))
    shutil.copytree(BRAND, work / "brand")
    shutil.copytree(ROOT / "scripts", work / "scripts")
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    subprocess.run(["git", "init", "-q"], cwd=work, check=True, env=env)
    done = subprocess.run(["bash", "scripts/assemble_site.sh"], cwd=work, capture_output=True, env=env)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    out = work / "_site"
    for name in SITE_ICONS:
        assert _digest(out / name) == _digest(BRAND / name), name
    assert (out / "index.html").read_bytes() == (SITE / "index.html").read_bytes()
    assert not (out / "data" / "sample").exists()
    # brand/의 나머지(슬랙·소셜 미리보기 등)는 사이트에 넣지 않는다
    assert not {path.name for path in out.iterdir()} & (set(BRAND_FILES) - set(SITE_ICONS))


@NEEDS_TOOLS
def test_brand_icons_script_copies_into_any_folder(tmp_path):
    done = subprocess.run(["bash", str(ROOT / "scripts" / "brand_icons.sh"), str(tmp_path)], capture_output=True)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert sorted(path.name for path in tmp_path.iterdir()) == sorted(SITE_ICONS)
    missing = subprocess.run(["bash", str(ROOT / "scripts" / "brand_icons.sh")], capture_output=True)
    assert missing.returncode != 0


def test_assemble_script_uses_brand_icons_for_both_publish_jobs():
    script = (ROOT / "scripts" / "assemble_site.sh").read_text(encoding="utf-8")
    assert "bash scripts/brand_icons.sh _site" in script
    assert script.index("cp -R site/. _site/") < script.index("bash scripts/brand_icons.sh _site")


@pytest.mark.skipif(shutil.which("git") is None, reason="git 없음")
def test_no_copy_of_brand_files_outside_brand():
    brand = {_digest(BRAND / name): name for name in BRAND_FILES}
    names = set(BRAND_FILES)
    # 커밋된 파일 + 아직 커밋 안 된 새 파일(.gitignore에 걸린 미리보기 사본은 제외)
    for rel in set(_git_files()) | set(_git_files("-o", "--exclude-standard")):
        if rel.startswith("brand/") or not (ROOT / rel).is_file():
            continue
        path = ROOT / rel
        assert path.name not in names, rel
        assert _digest(path) not in brand, (rel, brand.get(_digest(path)))
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert {f"/site/{name}" for name in SITE_ICONS} <= set(ignore)


def test_readme_shows_logo_next_to_title():
    first = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()[0]
    assert first == '# <img src="brand/icon.svg" alt="vuln-radar" width="72" height="72" align="middle"> vuln-radar'
