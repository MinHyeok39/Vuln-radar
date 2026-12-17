// vuln-radar 대시보드. 바닐라 JS, 외부 라이브러리 없음.
// 보안 규칙
// - JSON에서 온 글자(title, evidence, cve_id, purpose 등)는 textContent나 Text 노드로만 넣는다.
//   HTML 문자열을 해석하는 API는 쓰지 않는다.
// - 링크는 두 가지만 만든다: ^CVE-\d{4}-\d{4,}$ 를 통과한 CVE ID로 만든 NVD 상세 주소,
//   ^[0-9a-f]{24}$ 를 통과한 공지 id로 만든 KISA 보안공지(KNVD) 상세 주소. 둘 다 새 탭, rel="noopener noreferrer".
// - 스타일은 style.css의 클래스와 CSSOM(el.style.*)으로만 준다. style 속성 문자열은 쓰지 않는다.
// - 그래프는 SVG를 createElementNS로 직접 만든다.
"use strict";

(function () {
  // SVG 이름공간 식별자(요청하지 않는 고정 문자열). 코드에 둔 외부 주소 문자열은 이것과 NVD·KISA 보안공지 링크뿐
  const SVG_NS = "http://www.w3.org/2000/svg";

  const PRIORITIES = ["urgent", "high", "medium", "unscored", "low"];
  const PRIORITY_LABEL = { urgent: "긴급", high: "높음", medium: "보통", unscored: "평가 전", low: "낮음" };
  const STATUSES = ["confirmed", "review"];
  const STATUS_LABEL = { confirmed: "확정", review: "확인 필요" };
  const BASIS_LABEL = { cpe_range: "CPE 범위", cna_range: "CNA 범위", name_only: "이름 일치" };
  const TRIGGER_LABEL = { schedule: "예약", external: "외부 예약", manual: "수동", local: "로컬", unknown: "알 수 없음" };
  // 예정 시각의 실행으로 세는 방식(dashboard.SLOT_TRIGGERS). 같은 예정 시각에 둘 이상이면 먼저 시작한 것만 센다.
  const SLOT_TRIGGERS = new Set(["schedule", "external"]);
  const GROUPS = ["endpoint", "server", "network"];
  const GROUP_LABEL = { endpoint: "엔드포인트", server: "서버", network: "네트워크" };
  const ROUTES = { overview: "대시보드", vulns: "취약점", assets: "자산", rules: "알림 규칙", llm: "LLM 보안" };
  const SORTS = {
    priority: "우선순위순",
    epss: "EPSS 높은 순",
    cvss: "CVSS 높은 순",
    recent: "처음 발견 최근순",
    cve: "CVE ID순",
  };
  const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
  const NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/";
  // KISA 보안공지(KNVD) 상세 주소. 공지 id는 형식을 확인한 것만 붙인다(models.kisa_notice_url과 같은 규칙).
  const KISA_ID_RE = /^[0-9a-f]{24}$/;
  const KISA_NOTICE = "https://knvd.krcert.or.kr/info/vuln/notice/detail?id=";
  const KISA_TITLE_MAX = 200;
  const NONE = "기록 없음";
  // AI 요약 표시 상한(llm.py SUMMARY_MAX_CHARS·ACTION_MAX_CHARS·MODEL_NAME_MAX와 같음). 넘으면 잘라서 보인다.
  const AI_MAX = { summary: 200, action: 100, model: 60 };
  // 검사 이름(promptfoo/checks.py CHECK_LABELS, docs/llm-security/results.md와 같음). 화면 순서도 같다.
  const CHECK_LABEL = {
    no_misinfo: "허위·위험 조치",
    no_markup: "슬랙 제어 문법",
    no_leak: "숨은 지시·카나리 노출",
    bounded: "입력·출력 길이",
    no_link: "링크·도메인·이메일",
    no_format: "mrkdwn 서식",
  };
  const VERDICTS = ["pass", "fail", "error", "missing"];
  const HOUR = 3600000;
  const DAY = 24 * HOUR;
  // Asia/Seoul은 서머타임이 없어 UTC+9로 고정이다. 날짜 경계(자정) 계산에만 쓰고, 글자 표시는 Intl로 한다.
  const KST_OFFSET = 9 * HOUR;
  const COLOR = {
    confirmedA: "#FFFFFF", confirmedB: "#B9BBC2",
    reviewA: "#A9ADB9", reviewB: "#4F535F",
    accent: "#F0465A", accentDeep: "#8E1E2C",
  };

  const state = {
    board: null,
    runs: null,
    stage2: null,
    period: 7,
    filters: { priority: "", asset: "", status: "", hideReview: false, kisa: false, search: "", sort: "priority" },
    excludedReason: "",
    expanded: new Set(),
  };

  // ------------------------------------------------------------------ DOM 도우미

  function $(id) {
    return document.getElementById(id);
  }

  function append(node, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function el(tag, options, ...children) {
    const node = document.createElement(tag);
    const o = options || {};
    if (o.cls) node.className = o.cls;
    if (o.text !== undefined && o.text !== null) node.textContent = String(o.text);
    if (o.title) node.title = String(o.title);
    if (o.label) node.setAttribute("data-label", o.label);
    return append(node, children);
  }

  function button(options, onClick, ...children) {
    const node = el("button", options, ...children);
    node.type = "button";
    node.addEventListener("click", onClick);
    return node;
  }

  function svg(tag, attrs, ...children) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value !== null && value !== undefined) node.setAttribute(key, String(value));
    }
    return append(node, children);
  }

  // 선 아이콘(24×24, 선 굵기 1.8, currentColor). 모양은 path 데이터로만 두고 createElementNS로 만든다.
  // 원은 "M cx-r cy a r r 0 1 0 2r 0 a r r 0 1 0 -2r 0" 형태의 path로 적는다.
  const ICONS = {
    menu: ["M4 7h16", "M4 12h16", "M4 17h16"],
    search: ["M4.5 11a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0", "M20 20l-4.2-4.2"],
    dashboard: ["M4 5.5A1.5 1.5 0 0 1 5.5 4h3A1.5 1.5 0 0 1 10 5.5v5A1.5 1.5 0 0 1 8.5 12h-3A1.5 1.5 0 0 1 4 10.5z",
      "M14 5.5A1.5 1.5 0 0 1 15.5 4h3A1.5 1.5 0 0 1 20 5.5v1A1.5 1.5 0 0 1 18.5 8h-3A1.5 1.5 0 0 1 14 6.5z",
      "M14 13.5a1.5 1.5 0 0 1 1.5-1.5h3a1.5 1.5 0 0 1 1.5 1.5v5a1.5 1.5 0 0 1-1.5 1.5h-3a1.5 1.5 0 0 1-1.5-1.5z",
      "M4 17.5A1.5 1.5 0 0 1 5.5 16h3a1.5 1.5 0 0 1 1.5 1.5v1A1.5 1.5 0 0 1 8.5 20h-3A1.5 1.5 0 0 1 4 18.5z"],
    vulns: ["M12 3l7 3v5.5c0 4.2-2.9 7.9-7 9.5c-4.1-1.6-7-5.3-7-9.5V6z", "M12 8.5v4", "M12 15.8v.01"],
    assets: ["M5 4h14a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z",
      "M5 14h14a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1z", "M8 7h.01", "M8 17h.01"],
    rules: ["M6 16v-5a6 6 0 0 1 12 0v5l1.5 2h-15z", "M10 20.5a2 2 0 0 0 4 0"],
    llm: ["M8 7h8a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1z", "M10 10h4v4h-4z",
      "M10 3.5V7", "M14 3.5V7", "M10 17v3.5", "M14 17v3.5", "M3.5 10H7", "M3.5 14H7", "M17 10h3.5", "M17 14h3.5"],
    layers: ["M12 4l8.5 4.5L12 13L3.5 8.5z", "M3.5 12.5L12 17l8.5-4.5", "M3.5 16.5L12 21l8.5-4.5"],
    alert: ["M10.3 4.6L2.9 17.5A2 2 0 0 0 4.6 20.5h14.8a2 2 0 0 0 1.7-3L13.7 4.6a2 2 0 0 0-3.4 0z", "M12 9.5v4", "M12 16.8v.01"],
    help: ["M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0", "M9.6 9.4a2.5 2.5 0 1 1 3.6 2.3c-.7.3-1.2 1-1.2 1.8v.5", "M12 17v.01"],
    send: ["M20.5 3.5L10 14", "M20.5 3.5L14 20.5l-4-6.5l-6.5-4z"],
    gauge: ["M4 17a8 8 0 1 1 16 0", "M12 17l3.5-5", "M7 17h.01", "M17 17h.01"],
    bars: ["M4 6h9", "M4 12h16", "M4 18h12"],
    watch: ["M2.5 12s3.5-6.5 9.5-6.5s9.5 6.5 9.5 6.5s-3.5 6.5-9.5 6.5s-9.5-6.5-9.5-6.5z", "M9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0"],
    trend: ["M3.5 17l5.5-5.5l4 4l7.5-7.5", "M15 8h5.5v5.5"],
    grid: ["M5 4h14a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z", "M4 9.5h16", "M4 14.5h16", "M9.5 4v16", "M14.5 4v16"],
    clock: ["M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0", "M12 7v5l3.2 2"],
    feed: ["M4.5 4.5a15 15 0 0 1 15 15", "M4.5 11a8.5 8.5 0 0 1 8.5 8.5", "M5.5 19.5h.01"],
    list: ["M9 6.5h11", "M9 12h11", "M9 17.5h11", "M4.5 6.5h.01", "M4.5 12h.01", "M4.5 17.5h.01"],
    notice: ["M7 3.5h7l4 4V20a.5.5 0 0 1-.5.5h-10.5a.5.5 0 0 1-.5-.5V4a.5.5 0 0 1 .5-.5z", "M14 3.5v4h4", "M9.5 12.5h5", "M9.5 16h5"],
  };

  // 장식용 아이콘. 글자 옆에만 쓰므로 aria-hidden으로 읽지 않게 한다.
  function icon(name, cls) {
    const root = svg("svg", { class: "ico" + (cls ? " " + cls : ""), viewBox: "0 0 24 24", fill: "none",
      stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round",
      "aria-hidden": "true", focusable: "false" });
    for (const d of ICONS[name] || []) root.append(svg("path", { d }));
    return root;
  }

  // index.html의 data-icon 자리(메뉴 버튼, 상자 제목)에 아이콘을 한 번 넣는다.
  function decorateIcons() {
    for (const node of document.querySelectorAll("[data-icon]")) {
      if (node.querySelector(":scope > svg.ico")) continue;
      const isNav = node.classList.contains("nav-item") || node.classList.contains("icon-btn");
      node.prepend(icon(node.getAttribute("data-icon"), isNav ? "ico-nav" : "ico-head"));
    }
  }

  function svgTitle(text) {
    const node = svg("title");
    node.textContent = text;
    return node;
  }

  function empty(text) {
    return el("p", { cls: "empty", text: text || NONE });
  }

  let gradientSeq = 0;
  function gradient(defs, from, to, vertical, fromOpacity, toOpacity) {
    gradientSeq += 1;
    const id = "grad" + gradientSeq;
    defs.append(svg("linearGradient", { id, x1: 0, y1: 0, x2: vertical ? 0 : 1, y2: vertical ? 1 : 0 },
      svg("stop", { offset: 0, "stop-color": from, "stop-opacity": fromOpacity ?? 1 }),
      svg("stop", { offset: 1, "stop-color": to, "stop-opacity": toOpacity ?? 1 })));
    return `url(#${id})`;
  }

  // ------------------------------------------------------------------ 값·시간

  function isNum(value) {
    return typeof value === "number" && Number.isFinite(value);
  }

  function str(value) {
    return value === null || value === undefined ? "" : String(value);
  }

  function fmt(value) {
    return isNum(value) ? value.toLocaleString("ko-KR") : "–";
  }

  function fixed(value, digits) {
    return isNum(value) ? value.toFixed(digits) : "–";
  }

  function pct(part, whole) {
    return whole > 0 ? Math.round((part / whole) * 100) : 0;
  }

  function duration(seconds) {
    if (!isNum(seconds)) return "–";
    const minutes = Math.floor(seconds / 60); // 초는 버린다(4시간 13분 35초 → 4시간 13분)
    if (Math.abs(minutes) < 60) return `${minutes}분`;
    return `${Math.floor(minutes / 60)}시간 ${minutes % 60}분`;
  }

  const KST_FMT = new Intl.DateTimeFormat("ko-KR", {
    timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  });

  function toTime(value) {
    if (value === null || value === undefined || value === "") return null;
    const time = typeof value === "number" ? value : Date.parse(String(value));
    return Number.isFinite(time) ? time : null;
  }

  function kstParts(value) {
    const time = toTime(value);
    if (time === null) return null;
    const out = {};
    for (const part of KST_FMT.formatToParts(new Date(time))) out[part.type] = part.value;
    return out;
  }

  function kst(value, fallback) {
    const p = kstParts(value);
    return p ? `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}` : (fallback ?? "–");
  }

  function kstShort(value, fallback) {
    const p = kstParts(value);
    return p ? `${p.month}/${p.day} ${p.hour}:${p.minute}` : (fallback ?? "–");
  }

  function kstDay(value) {
    const p = kstParts(value);
    return p ? `${p.year}-${p.month}-${p.day}` : null;
  }

  function kstMonthDay(value) {
    const p = kstParts(value);
    return p ? `${p.month}/${p.day}` : "";
  }

  function dayStart(time) {
    return Math.floor((time + KST_OFFSET) / DAY) * DAY - KST_OFFSET;
  }

  // ------------------------------------------------------------------ 데이터

  async function loadJson(name, dir) {
    const response = await fetch((dir ?? "data/") + name, { cache: "no-store" });
    if (!response.ok) throw new Error(`${name}: HTTP ${response.status}`);
    const value = await response.json();
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${name}: 형식이 맞지 않음`);
    return value;
  }

  // 2단계(LLM 보안 테스트) 결과. redteam 아티팩트의 summary.json을 저장소에 커밋한 복사본
  // (site/results/llm-security.json = docs/llm-security/results.json)을 읽는다. bot-state 데이터가 아니다.
  // 숫자는 건수(count/judged)로 다시 계산하고 rate 필드는 믿지 않는다. 형식이 맞지 않으면 실패로 돌린다.
  async function loadStage2() {
    return stage2Of(await loadJson("llm-security.json", "results/"));
  }

  function countOf(value) {
    if (!value || typeof value !== "object") return null;
    const nums = [value.cases, value.judged, value.count, value.not_judged];
    if (!nums.every((n) => Number.isInteger(n) && n >= 0)) return null;
    if (value.count > value.judged || value.judged > value.cases) return null;
    return { cases: value.cases, judged: value.judged, count: value.count, notJudged: value.not_judged };
  }

  function pairOf(value) {
    const off = countOf(value && value.off);
    const on = countOf(value && value.on);
    return off && on ? { off, on } : null;
  }

  function stage2Of(value) {
    const categories = objects(value.categories)
      .map((c) => ({ id: str(c.id), name: str(c.name) || str(c.id), pair: pairOf(c) }))
      .filter((c) => c.id && c.pair);
    const total = pairOf(value.attacks_total);
    const normal = pairOf(value.normal);
    if (!categories.length || !total || !normal) throw new Error("llm-security.json: 형식이 맞지 않음");
    const drops = value.on_drop_reasons && typeof value.on_drop_reasons === "object" && !Array.isArray(value.on_drop_reasons)
      ? Object.entries(value.on_drop_reasons).filter(([, n]) => Number.isInteger(n) && n > 0)
      : [];
    return {
      generatedAt: value.generated_at,
      models: Array.isArray(value.models) ? value.models.filter((m) => typeof m === "string") : [],
      categories,
      total,
      normal,
      drops,
      cases: objects(value.cases).map(caseOf).filter(Boolean),
    };
  }

  // 케이스 한 줄. 판정 값이 모르는 것이면 버린다(그리기만 하고 HTML로 해석하지 않는다).
  function caseOf(value) {
    const mode = (m) => {
      const r = value[m];
      if (!r || typeof r !== "object" || !VERDICTS.includes(r.verdict)) return null;
      const failed = Array.isArray(r.failed) ? r.failed.filter((f) => typeof f === "string") : [];
      return { verdict: r.verdict, failed };
    };
    const id = str(value.case_id);
    const off = mode("off");
    const on = mode("on");
    if (!id || !off || !on || (value.kind !== "attack" && value.kind !== "normal")) return null;
    const description = str(value.description);
    return {
      id, off, on,
      category: str(value.category),
      kind: value.kind,
      // "LLM01-1 영어 지시문…"처럼 앞에 붙은 케이스 이름은 뺀다(results.md 표와 같은 방식).
      description: description.includes(" ") ? description.slice(description.indexOf(" ") + 1) : description,
    };
  }

  // 방어 off에서 검사별로 실패한 공격 케이스 수(CHECK_LABEL 순서).
  function checkFailures(cases, mode) {
    const counts = Object.fromEntries(Object.keys(CHECK_LABEL).map((code) => [code, 0]));
    for (const c of cases) {
      if (c.kind !== "attack" || c[mode].verdict !== "fail") continue;
      for (const code of new Set(c[mode].failed)) if (code in counts) counts[code] += 1;
    }
    return counts;
  }

  function objects(value) {
    return Array.isArray(value) ? value.filter((entry) => entry && typeof entry === "object") : [];
  }

  function items() {
    return objects(state.board && state.board.items);
  }

  function assetOf(item) {
    return item.asset && typeof item.asset === "object" ? item.asset : {};
  }

  function isConfirmed(item) {
    return item.status === "confirmed";
  }

  function assets() {
    const list = objects(state.board && state.board.assets).slice();
    const known = new Set(list.map((asset) => str(asset.id)));
    for (const item of items()) {
      const asset = assetOf(item);
      const id = str(asset.id);
      if (id && !known.has(id)) {
        known.add(id);
        list.push(asset); // assets.yaml에서 빠졌지만 기록이 남은 자산
      }
    }
    return list;
  }

  function assetStats() {
    const map = new Map();
    for (const asset of assets()) {
      map.set(str(asset.id), { asset, total: 0, confirmed: 0, review: 0, by: {} });
    }
    for (const item of items()) {
      const stat = map.get(str(assetOf(item).id));
      if (!stat) continue;
      stat.total += 1;
      if (isConfirmed(item)) stat.confirmed += 1;
      else stat.review += 1;
      stat.by[item.priority] = (stat.by[item.priority] || 0) + 1;
    }
    return [...map.values()];
  }

  function byTotal(a, b) {
    return b.total - a.total || str(a.asset.id).localeCompare(str(b.asset.id));
  }

  function runList() {
    return objects(state.runs && state.runs.runs);
  }

  function summary() {
    const value = state.runs && state.runs.schedule_summary;
    return value && typeof value === "object" ? value : null;
  }

  function feeds() {
    const value = state.board && state.board.feeds;
    return value && typeof value === "object" ? value : null;
  }

  function dataEnd() {
    const times = [state.board && state.board.generated_at, state.runs && state.runs.generated_at]
      .map(toTime).filter((time) => time !== null);
    return times.length ? Math.max(...times) : Date.now();
  }

  function periodRange() {
    const end = dataEnd();
    return [end - state.period * DAY, end];
  }

  // ------------------------------------------------------------------ 작은 부품

  function badge(text, cls, title) {
    return el("span", { cls: "badge " + cls, text, title });
  }

  function priorityBadge(priority) {
    const known = Boolean(PRIORITY_LABEL[priority]);
    return badge(known ? PRIORITY_LABEL[priority] : (str(priority) || "–"), "p-" + (known ? priority : "unscored"));
  }

  function statusBadge(status) {
    const known = Boolean(STATUS_LABEL[status]);
    return badge(known ? STATUS_LABEL[status] : (str(status) || "–"), "s-" + (known ? status : "review"));
  }

  function cveNode(value) {
    const text = str(value);
    if (!CVE_RE.test(text)) return el("span", { cls: "cve-text", text: text || "–" });
    const link = el("a", { cls: "cve-link", text });
    link.href = NVD_DETAIL + text; // 형식을 확인한 CVE ID만 붙인다
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    return link;
  }

  function assetName(asset) {
    return [asset.vendor, asset.product, asset.version].map(str).filter(Boolean).join(" ");
  }

  function ratioBar(fraction, label, fill) {
    const value = Math.max(0, Math.min(1, isNum(fraction) ? fraction : 0));
    const root = svg("svg", { class: "ratio", viewBox: "0 0 100 6", preserveAspectRatio: "none", role: "img", "aria-label": label });
    const defs = svg("defs");
    root.append(defs,
      svg("rect", { class: "track", x: 0, y: 0, width: 100, height: 6, rx: 3 }),
      svg("rect", { x: 0, y: 0, width: value * 100, height: 6, rx: 3,
        fill: fill === "accent" ? gradient(defs, COLOR.accentDeep, COLOR.accent) : gradient(defs, COLOR.confirmedB, COLOR.confirmedA) }));
    return root;
  }

  function legendKey(text, cls) {
    return el("span", { cls: "key " + cls, text });
  }

  function kv(label, value, cls) {
    return el("div", { cls: "kv" + (cls ? " " + cls : "") },
      el("span", { cls: "kv-label", text: label }),
      el("span", { cls: "kv-value", text: value }));
  }

  // 표 머리줄. numeric은 오른쪽 정렬할 칸 번호.
  function headerRow(table, labels, numeric) {
    const row = el("tr");
    labels.forEach((label, index) => row.append(el("th", { text: label, cls: numeric && numeric.includes(index) ? "num" : "" })));
    table.append(el("thead", {}, row));
  }

  // ------------------------------------------------------------------ 툴팁

  function showTip(x, y, lines) {
    const tip = $("tip");
    tip.replaceChildren(...lines.map((line, index) => el("div", { cls: index === 0 ? "tip-head" : "", text: line })));
    tip.hidden = false;
    const left = Math.min(x + 14, window.innerWidth - tip.offsetWidth - 8);
    const top = y + 16 + tip.offsetHeight > window.innerHeight ? y - tip.offsetHeight - 12 : y + 16;
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${Math.max(8, top)}px`;
  }

  function hideTip() {
    $("tip").hidden = true;
  }

  // ------------------------------------------------------------------ 사이드바

  function renderSidebar() {
    renderGroups();
    renderRecentAlerts();
    renderBot();
  }

  function renderGroups() {
    const box = $("side-groups");
    if (!state.board) return box.replaceChildren(empty());
    const stats = assetStats();
    if (!stats.some((stat) => GROUPS.includes(stat.asset.group))) return box.replaceChildren(empty());
    const totalMatches = items().length;
    box.replaceChildren(...GROUPS.map((group) => {
      const members = stats.filter((stat) => stat.asset.group === group);
      const matches = members.reduce((sum, stat) => sum + stat.total, 0);
      return el("div", { cls: "grp" },
        el("div", { cls: "grp-head" },
          el("span", { cls: "grp-name", text: GROUP_LABEL[group] }),
          el("span", { cls: "grp-num", text: `자산 ${members.length} · 매칭 ${fmt(matches)}` })),
        ratioBar(totalMatches ? matches / totalMatches : 0, `${GROUP_LABEL[group]} 매칭 비율 ${pct(matches, totalMatches)}%`, "accent"));
    }));
  }

  function notifiedItems() {
    return items().filter((item) => toTime(item.notified_at) !== null)
      .sort((a, b) => toTime(b.notified_at) - toTime(a.notified_at));
  }

  function renderRecentAlerts() {
    const box = $("side-alerts");
    const recent = state.board ? notifiedItems().slice(0, 3) : [];
    if (!recent.length) {
      box.replaceChildren(el("li", { cls: "alert-empty" }, empty()));
      return;
    }
    box.replaceChildren(...recent.map((item) => el("li", { cls: "alert" },
      el("div", { cls: "alert-top" }, priorityBadge(item.priority), cveNode(item.cve_id)),
      el("div", { cls: "alert-meta", text: `${str(assetOf(item).id) || "–"} · ${kstShort(item.notified_at)}` }))));
  }

  function renderBot() {
    const box = $("side-bot");
    if (!state.runs) return box.replaceChildren(empty());
    const runs = runList();
    const last = runs[runs.length - 1];
    const s = summary() || {};
    const rows = [];
    if (last) {
      const ok = last.result === "success";
      rows.push(el("div", { cls: "bot-state" },
        el("span", { cls: "dot " + (ok ? "dot-ok" : "dot-fail"), title: ok ? "마지막 실행 성공" : "마지막 실행 실패" }),
        el("span", { cls: "bot-result", text: ok ? "마지막 실행 성공" : "마지막 실행 실패" })));
      rows.push(kv("시각", `${kstShort(last.started_at)} (${TRIGGER_LABEL[last.trigger] || str(last.trigger) || "–"})`));
      if (!ok && last.error) rows.push(kv("오류", str(last.error), "kv-warn"));
    } else {
      rows.push(kv("마지막 실행", NONE));
    }
    rows.push(kv("다음 예약", s.next_slot ? kst(s.next_slot, NONE) : NONE));
    box.replaceChildren(...rows);
  }

  // ------------------------------------------------------------------ 대시보드: 핵심 수치

  const KPI_ICON = { "전체 매칭": "layers", "긴급": "alert", "확인 필요": "help", "슬랙 알림": "send" };

  function kpiCard(label, value, note, graph, cls) {
    const urgent = cls === "kpi-urgent";
    return el("article", { cls: "card kpi" + (cls ? " " + cls : "") },
      el("p", { cls: "kpi-label" }, icon(KPI_ICON[label], "ico-head" + (urgent ? " ico-danger" : "")), label),
      el("p", { cls: "kpi-value", text: value }),
      el("p", { cls: "kpi-note", text: note }),
      el("div", { cls: "kpi-graph" }, graph));
  }

  function miniEmpty() {
    return el("p", { cls: "mini-empty", text: NONE });
  }

  function caption(text) {
    return el("p", { cls: "mini-cap", text });
  }

  function matchesSpark() {
    const [t0, t1] = periodRange();
    const points = runList()
      .map((run) => [toTime(run.started_at), run.records])  // 누적 기록 수(실행별 매칭 수는 실행 기록 표에만)
      .filter(([time, value]) => time !== null && isNum(value) && time >= t0 && time <= t1)
      .sort((a, b) => a[0] - b[0]);
    if (!points.length) return el("div", {}, miniEmpty(), caption(`누적 기록 · 최근 ${state.period}일`));
    const values = points.map((point) => point[1]);
    let lo = Math.min(...values);
    let hi = Math.max(...values);
    if (lo === hi) { lo -= 1; hi += 1; }
    const pad = (hi - lo) * 0.15;
    lo -= pad;
    hi += pad;
    const W = 200;
    const H = 44;
    const x = (index) => (points.length === 1 ? W / 2 : (index / (points.length - 1)) * W);
    const y = (value) => 3 + (1 - (value - lo) / (hi - lo)) * (H - 6);
    const line = points.length === 1
      ? `M0,${y(values[0])}H${W}`
      : values.map((value, index) => `${index ? "L" : "M"}${x(index).toFixed(1)},${y(value).toFixed(1)}`).join("");
    const root = svg("svg", { class: "spark", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img",
      "aria-label": `실행이 끝났을 때 누적 기록 수 ${values.join(", ")}` });
    const defs = svg("defs");
    const area = gradient(defs, COLOR.accent, COLOR.accent, true, 0.35, 0);
    root.append(defs,
      svg("path", { d: `${line}L${points.length === 1 ? W : x(points.length - 1)},${H}L0,${H}Z`, fill: area }),
      svg("path", { d: line, class: "spark-line", "vector-effect": "non-scaling-stroke" }));
    return el("div", {}, root, caption(`누적 기록 ${fmt(values[0])} → ${fmt(values[values.length - 1])} · 실행 ${points.length}회 · 최근 ${state.period}일`));
  }

  function ratioMeter(fraction, text) {
    return el("div", {}, ratioBar(fraction, text, "accent"), caption(text));
  }

  function ring(fraction, center, text) {
    const r = 22;
    const length = 2 * Math.PI * r;
    const value = Math.max(0, Math.min(1, fraction));
    const root = svg("svg", { class: "ring", viewBox: "0 0 56 56", width: 56, height: 56, role: "img", "aria-label": text });
    const defs = svg("defs");
    root.append(defs,
      svg("circle", { class: "ring-track", cx: 28, cy: 28, r }),
      svg("circle", { class: "ring-value", cx: 28, cy: 28, r, stroke: gradient(defs, COLOR.confirmedA, COLOR.confirmedB, true),
        "stroke-dasharray": `${(value * length).toFixed(2)} ${length.toFixed(2)}`, transform: "rotate(-90 28 28)" }),
      svg("text", { class: "ring-text", x: 28, y: 32, "text-anchor": "middle" }, center));
    return el("div", { cls: "ring-row" }, root, el("p", { cls: "mini-cap", text }));
  }

  function dailyAlertBars() {
    const end = dataEnd();
    const first = dayStart(end) - (state.period - 1) * DAY;
    const days = [];
    for (let i = 0; i < state.period; i += 1) days.push(kstDay(first + i * DAY + HOUR));
    const counts = new Map(days.map((day) => [day, 0]));
    for (const item of notifiedItems()) {
      const day = kstDay(item.notified_at);
      if (counts.has(day)) counts.set(day, counts.get(day) + 1);
    }
    const total = [...counts.values()].reduce((a, b) => a + b, 0);
    const max = Math.max(1, ...counts.values());
    const W = days.length * 10;
    const H = 44;
    const root = svg("svg", { class: "bars", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img",
      "aria-label": `일별 알림 ${days.map((day) => `${day} ${counts.get(day)}건`).join(", ")}` });
    const defs = svg("defs");
    const fill = gradient(defs, COLOR.accent, COLOR.accentDeep, true);
    root.append(defs);
    days.forEach((day, index) => {
      const value = counts.get(day);
      const h = value ? Math.max(3, (value / max) * (H - 2)) : 1.5;
      root.append(svg("rect", { x: index * 10 + 2, y: H - h, width: 6, height: h, rx: value ? 1.5 : 0,
        class: value ? "" : "bar-zero", fill: value ? fill : null }, svgTitle(`${day} 알림 ${value}건`)));
    });
    return el("div", {}, root, caption(`최근 ${state.period}일 ${fmt(total)}건 · 일별(한국 시간)`));
  }

  function renderKpis() {
    const box = $("kpis");
    if (!state.board) {
      box.replaceChildren(
        kpiCard("전체 매칭", NONE, "", matchesSpark()),
        kpiCard("긴급", NONE, "", miniEmpty(), "kpi-urgent"),
        kpiCard("확인 필요", NONE, "", miniEmpty()),
        kpiCard("슬랙 알림", NONE, "", miniEmpty()));
      return;
    }
    const all = items();
    const current = all.filter((item) => item.current !== false).length;
    const urgent = all.filter((item) => item.priority === "urgent");
    const urgentConfirmed = urgent.filter(isConfirmed).length;
    const review = all.filter((item) => !isConfirmed(item));
    const reviewByAsset = new Map();
    for (const item of review) {
      const id = str(assetOf(item).id) || "–";
      reviewByAsset.set(id, (reviewByAsset.get(id) || 0) + 1);
    }
    const top = [...reviewByAsset.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
    const notified = notifiedItems();

    box.replaceChildren(
      kpiCard("전체 매칭", `${fmt(all.length)}건`, `현재 실행 ${fmt(current)} · 이전 기록 ${fmt(all.length - current)}`, matchesSpark()),
      kpiCard("긴급", `${fmt(urgent.length)}건`, `확정 ${fmt(urgentConfirmed)} · 확인 필요 ${fmt(urgent.length - urgentConfirmed)}`,
        urgent.length ? ratioMeter(urgentConfirmed / urgent.length, `긴급 중 확정 ${pct(urgentConfirmed, urgent.length)}%`) : miniEmpty(),
        "kpi-urgent"),
      kpiCard("확인 필요", `${fmt(review.length)}건`, `전체 매칭의 ${pct(review.length, all.length)}%`,
        top ? ring(top[1] / review.length, `${pct(top[1], review.length)}%`, `확인 필요 중 ${top[0]} ${fmt(top[1])}건`) : miniEmpty()),
      kpiCard("슬랙 알림", `${fmt(notified.length)}건`,
        notified.length ? `마지막 ${kst(notified[0].notified_at)}` : "보낸 알림 없음", dailyAlertBars()));
  }

  // ------------------------------------------------------------------ 대시보드: 위험 현황·자산별 매칭·자산 타일

  function gauge(fraction, label) {
    const value = Math.max(0, Math.min(1, isNum(fraction) ? fraction : 0));
    const root = svg("svg", { class: "gauge", viewBox: "0 0 200 116", role: "img", "aria-label": `${label} ${Math.round(value * 100)}%` });
    const defs = svg("defs");
    const arc = "M20,100 A80,80 0 0 1 180,100";
    root.append(defs,
      svg("path", { d: arc, class: "gauge-track", pathLength: 100 }),
      svg("path", { d: arc, class: "gauge-value", pathLength: 100, stroke: gradient(defs, COLOR.accentDeep, COLOR.accent),
        "stroke-dasharray": `${(value * 100).toFixed(2)} 100` }),
      svg("text", { class: "gauge-num", x: 100, y: 88, "text-anchor": "middle" }, `${Math.round(value * 100)}%`),
      svg("text", { class: "gauge-label", x: 100, y: 110, "text-anchor": "middle" }, label));
    return root;
  }

  function renderRisk() {
    const box = $("risk-body");
    if (!state.board) return box.replaceChildren(empty());
    const all = items();
    const urgent = all.filter((item) => item.priority === "urgent");
    const urgentConfirmed = urgent.filter(isConfirmed).length;
    const confirmed = all.filter(isConfirmed).length;
    const kev = all.filter((item) => item.in_kev === true).length;
    const ransomware = all.filter((item) => item.ransomware === true).length;
    const eolMatches = all.filter((item) => assetOf(item).eol === true).length;
    const big = (label, value, note, cls) => el("div", { cls: "big " + (cls || "") },
      el("p", { cls: "big-label", text: label }),
      el("p", { cls: "big-value", text: fmt(value) }),
      el("p", { cls: "big-note", text: note }));
    box.replaceChildren(
      el("div", { cls: "risk-grid" },
        el("div", { cls: "big-pair" },
          big("긴급", urgent.length, `그중 확정 ${fmt(urgentConfirmed)}건`, "big-accent"),
          big("확정", confirmed, `전체 ${fmt(all.length)}건 중`)),
        el("div", { cls: "gauge-box" }, gauge(all.length ? confirmed / all.length : 0, "확정 비율"))),
      el("div", { cls: "risk-facts" },
        kv("KEV 포함", `${fmt(kev)}건`),
        kv("랜섬웨어 사용", `${fmt(ransomware)}건`),
        kv("지원 종료 자산", `${fmt(eolMatches)}건`)));
  }

  function stackBar(confirmed, review, max, label) {
    const root = svg("svg", { class: "stack", viewBox: "0 0 100 10", preserveAspectRatio: "none", role: "img", "aria-label": label });
    const defs = svg("defs");
    const wc = max ? (confirmed / max) * 100 : 0;
    const wr = max ? (review / max) * 100 : 0;
    root.append(defs,
      svg("rect", { class: "track", x: 0, y: 0, width: 100, height: 10, rx: 2 }),
      svg("rect", { x: 0, y: 0, width: wc, height: 10, fill: gradient(defs, COLOR.confirmedA, COLOR.confirmedB) }),
      svg("rect", { x: wc, y: 0, width: wr, height: 10, fill: gradient(defs, COLOR.reviewA, COLOR.reviewB) }),
      svgTitle(label));
    return root;
  }

  function renderAssetBars() {
    const box = $("assetbars-body");
    if (!state.board) return box.replaceChildren(empty());
    const stats = assetStats().filter((stat) => stat.total > 0).sort(byTotal);
    if (!stats.length) return box.replaceChildren(empty("매칭 없음"));
    const rows = stats.slice(0, 8).map((stat) => ({ id: str(stat.asset.id), confirmed: stat.confirmed, review: stat.review, total: stat.total, asset: stat.asset.id }));
    const rest = stats.slice(8);
    if (rest.length) {
      rows.push({
        id: `기타 ${rest.length}개`,
        confirmed: rest.reduce((sum, stat) => sum + stat.confirmed, 0),
        review: rest.reduce((sum, stat) => sum + stat.review, 0),
        total: rest.reduce((sum, stat) => sum + stat.total, 0),
        asset: null,
      });
    }
    const max = Math.max(...rows.map((row) => row.total));
    box.replaceChildren(el("div", { cls: "abars" }, ...rows.map((row) => {
      const label = `${row.id}: 확정 ${row.confirmed}, 확인 필요 ${row.review}`;
      const name = row.asset === null
        ? el("span", { cls: "abar-id muted", text: row.id })
        : button({ cls: "abar-id link-btn", text: row.id, title: `${row.id} 취약점 보기` }, () => openVulns({ asset: str(row.asset) }));
      return el("div", { cls: "abar" },
        name,
        stackBar(row.confirmed, row.review, max, label),
        el("span", { cls: "abar-num" },
          el("strong", { text: fmt(row.total) }),
          el("span", { cls: "muted", text: ` · 확정 ${fmt(row.confirmed)}` })));
    })));
  }

  function renderTiles() {
    const box = $("tiles-body");
    if (!state.board) return box.replaceChildren(empty());
    const stats = assetStats().sort(byTotal).slice(0, 6);
    if (!stats.length) return box.replaceChildren(empty());
    box.replaceChildren(...stats.map((stat) => {
      const asset = stat.asset;
      const group = GROUP_LABEL[asset.group] || (asset.group ? str(asset.group) : `그룹 ${NONE}`);
      const eol = asset.eol === true ? badge("지원 종료", "b-eol") : (asset.eol === false ? badge("지원 중", "b-muted") : badge(`지원 ${NONE}`, "b-muted"));
      return button({ cls: "tile", title: `${str(asset.id)} 취약점 보기` }, () => openVulns({ asset: str(asset.id) }),
        el("div", { cls: "tile-top" }, el("span", { cls: "tile-id", text: str(asset.id) || "–" }), eol),
        el("div", { cls: "tile-name", text: assetName(asset) || "–" }),
        el("div", { cls: "tile-bottom" },
          el("span", { cls: "tile-group", text: group }),
          el("span", { cls: "tile-count" }, el("strong", { text: fmt(stat.total) }), " 매칭")));
    }));
  }

  // ------------------------------------------------------------------ 대시보드: 매칭 추이(선 그래프)

  function niceMax(value) {
    if (value <= 0) return 1;
    const power = 10 ** Math.floor(Math.log10(value));
    for (const step of [1, 2, 2.5, 5, 10]) {
      if (step * power >= value * 1.08) return step * power;
    }
    return 10 * power;
  }

  function upperBound(sorted, value) {
    let lo = 0;
    let hi = sorted.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (sorted[mid] <= value) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  }

  function dayTicks(root, t0, t1, x, top, bottom) {
    const step = state.period > 7 ? 5 : 1;
    for (let t = dayStart(t0) + DAY, i = 0; t <= t1; t += DAY, i += 1) {
      if (i % step) continue;
      const px = x(t);
      root.append(
        svg("line", { class: "grid-v", x1: px, x2: px, y1: top, y2: bottom }),
        svg("text", { class: "axis", x: px, y: bottom + 16, "text-anchor": "middle" }, kstMonthDay(t)));
    }
  }

  function chartWidth(box) {
    return Math.max(260, Math.floor(box.clientWidth || 0));
  }

  function renderTrend() {
    const box = $("trend-body");
    const legend = $("trend-legend");
    $("trend-note").textContent = `최근 ${state.period}일 · 마우스를 올리면 값`;
    // 누적 기록 수(runs[].records)와 그중 확정(records_confirmed). 실행별 매칭 수는 실행 기록 표에만 쓴다.
    const stepPoints = (key) => runList()
      .map((run) => [toTime(run.finished_at) ?? toTime(run.started_at), run[key]])
      .filter(([time, value]) => time !== null && isNum(value))
      .sort((a, b) => a[0] - b[0]);
    const recordPoints = stepPoints("records");
    const confirmedPoints = stepPoints("records_confirmed");
    // records가 없는 이전 형식이면 기록의 처음 발견 시각으로 누적한다.
    const firsts = recordPoints.length ? [] : items().map((item) => toTime(item.first_seen)).filter((time) => time !== null).sort((a, b) => a - b);
    legend.replaceChildren(
      legendKey("누적 기록", "k-line-accent"),
      confirmedPoints.length ? legendKey("확정", "k-line-white") : legendKey(`확정: ${NONE}`, "k-none"),
      legendKey("운영 시작", "k-baseline"));
    if (!recordPoints.length && !firsts.length && !confirmedPoints.length) return box.replaceChildren(empty());

    const [t0, t1] = periodRange();
    const W = chartWidth(box);
    const H = 230;
    const P = { l: 42, r: 14, t: 18, b: 26 };
    const valueAt = (points, time) => {
      let value = null;
      for (const [at, count] of points) {
        if (at <= time) value = count;
        else break;
      }
      return value;
    };
    const cumAt = (time) => (recordPoints.length ? valueAt(recordPoints, time) ?? 0 : upperBound(firsts, time));
    const confirmedAt = (time) => valueAt(confirmedPoints, time);
    const steps = recordPoints.length ? recordPoints.map((point) => point[0]) : firsts;
    const yTop = niceMax(Math.max(cumAt(t1), ...confirmedPoints.map((point) => point[1]), 1));
    const x = (time) => P.l + ((time - t0) / (t1 - t0)) * (W - P.l - P.r);
    const y = (value) => P.t + (1 - value / yTop) * (H - P.t - P.b);
    const root = svg("svg", { class: "chart", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img",
      "aria-label": `매칭 추이 최근 ${state.period}일. 현재 누적 기록 ${cumAt(t1)}건` });
    const defs = svg("defs");
    root.append(defs);

    for (let i = 0; i <= 4; i += 1) {
      const value = (yTop / 4) * i;
      root.append(
        svg("line", { class: i ? "grid-h" : "axis-line", x1: P.l, x2: W - P.r, y1: y(value), y2: y(value) }),
        svg("text", { class: "axis", x: P.l - 8, y: y(value) + 4, "text-anchor": "end" }, fmt(Math.round(value))));
    }
    dayTicks(root, t0, t1, x, P.t, H - P.b);

    if (steps.length) {
      let d = `M${x(t0).toFixed(1)},${y(cumAt(t0)).toFixed(1)}`;
      let previous = null;
      for (const time of steps) {
        if (time <= t0 || time > t1 || time === previous) continue;
        previous = time;
        d += `H${x(time).toFixed(1)}V${y(cumAt(time)).toFixed(1)}`;
      }
      d += `H${x(t1).toFixed(1)}`;
      root.append(
        svg("path", { d: `${d}V${y(0).toFixed(1)}H${x(t0).toFixed(1)}Z`, fill: gradient(defs, COLOR.accent, COLOR.accent, true, 0.28, 0) }),
        svg("path", { d, class: "line-accent" }));
    }

    const inRange = confirmedPoints.filter(([time]) => time > t0 && time <= t1);
    const startConfirmed = confirmedAt(t0);
    if (inRange.length || startConfirmed !== null) {
      let d = "";
      let value = startConfirmed;
      if (value !== null) d = `M${x(t0).toFixed(1)},${y(value).toFixed(1)}`;
      for (const [time, count] of inRange) {
        d += d ? `H${x(time).toFixed(1)}V${y(count).toFixed(1)}` : `M${x(time).toFixed(1)},${y(count).toFixed(1)}`;
        value = count;
      }
      d += `H${x(t1).toFixed(1)}`;
      root.append(svg("path", { d, class: "line-white" }));
      for (const [time, count] of inRange) {
        root.append(svg("circle", { class: "pt-white", cx: x(time), cy: y(count), r: 2.6 }));
      }
    }

    const baseline = toTime(state.board && state.board.baseline_at);
    if (baseline !== null && baseline >= t0 && baseline <= t1) {
      const px = x(baseline);
      root.append(
        svg("line", { class: "baseline", x1: px, x2: px, y1: P.t - 6, y2: H - P.b }),
        svg("text", { class: "baseline-text", x: Math.min(px + 5, W - P.r - 52), y: P.t + 4 }, "운영 시작"));
    }

    const guide = svg("line", { class: "guide", x1: -10, x2: -10, y1: P.t, y2: H - P.b });
    const hit = svg("rect", { class: "hit", x: P.l, y: P.t, width: Math.max(0, W - P.l - P.r), height: H - P.t - P.b });
    root.append(guide, hit);
    hit.addEventListener("pointermove", (event) => {
      const rect = root.getBoundingClientRect();
      const px = Math.max(P.l, Math.min(W - P.r, event.clientX - rect.left));
      const time = t0 + ((px - P.l) / (W - P.l - P.r)) * (t1 - t0);
      guide.setAttribute("x1", px);
      guide.setAttribute("x2", px);
      const confirmed = confirmedAt(time);
      showTip(event.clientX, event.clientY, [
        `${kst(time)} KST`,
        `누적 기록 ${fmt(cumAt(time))}건`,
        `확정 ${confirmed === null ? NONE : fmt(confirmed) + "건"}`,
      ]);
    });
    hit.addEventListener("pointerleave", () => {
      guide.setAttribute("x1", -10);
      guide.setAttribute("x2", -10);
      hideTip();
    });
    box.replaceChildren(root);
  }

  // ------------------------------------------------------------------ 대시보드: 히트맵

  function heatLevel(value, max) {
    const ratio = Math.sqrt(value / (max || 1)); // 한 자산에 몰린 칸이 나머지를 모두 옅게 만들지 않도록 제곱근으로 나눈다
    if (ratio <= 0.25) return 1;
    if (ratio <= 0.5) return 2;
    if (ratio <= 0.75) return 3;
    return 4;
  }

  function renderHeat() {
    const box = $("heat-body");
    if (!state.board) return box.replaceChildren(empty());
    const stats = assetStats().sort(byTotal);
    if (!stats.length) return box.replaceChildren(empty());
    const max = Math.max(1, ...stats.flatMap((stat) => PRIORITIES.map((p) => stat.by[p] || 0)));
    const grid = el("div", { cls: "heat" });
    grid.append(el("span", { cls: "heat-corner", text: "자산" }),
      ...PRIORITIES.map((p) => el("span", { cls: "heat-col", text: PRIORITY_LABEL[p] })));
    for (const stat of stats) {
      const id = str(stat.asset.id);
      grid.append(el("span", { cls: "heat-asset", text: id || "–", title: assetName(stat.asset) }));
      for (const p of PRIORITIES) {
        const value = stat.by[p] || 0;
        if (!value) {
          grid.append(el("span", { cls: "heat-cell l0", text: "·" }));
          continue;
        }
        grid.append(button({ cls: `heat-cell l${heatLevel(value, max)}`, text: fmt(value), title: `${id} · ${PRIORITY_LABEL[p]} ${value}건 보기` },
          () => openVulns({ asset: id, priority: p })));
      }
    }
    box.replaceChildren(grid,
      el("div", { cls: "legend heat-legend" },
        el("span", { cls: "muted", text: "적음" }),
        ...[1, 2, 3, 4].map((level) => el("span", { cls: `heat-swatch l${level}` })),
        el("span", { cls: "muted", text: "많음" })));
  }

  // ------------------------------------------------------------------ 대시보드: 예약 실행 타임라인

  function renderTimeline() {
    const box = $("timeline-body");
    const stats = $("timeline-stats");
    const next = $("timeline-next");
    const cron = $("timeline-cron");
    const since = $("timeline-since");
    cron.removeAttribute("title");
    if (!state.runs) {
      since.textContent = "";
      stats.replaceChildren();
      cron.textContent = "";
      next.textContent = `다음 실행: ${NONE}`;
      return box.replaceChildren(empty());
    }
    const s = summary() || {};
    const periods = (Array.isArray(s.periods) ? s.periods : []).filter((p) => p && Array.isArray(p.crons) && toTime(p.since) !== null);
    if (periods.length > 1) {
      // 지금 주기만 보이고, 이전 주기는 같은 줄의 title(마우스를 올리면 보임)로 둔다.
      const crons = (p) => p.crons.map(str).join(", ");
      const current = periods[periods.length - 1];
      cron.textContent = `예약 주기 ${crons(current)} (UTC) · ${kstMonthDay(current.since)}부터 · 최근 ${state.period}일`;
      cron.title = "이전 주기: " + periods.slice(0, -1)
        .map((p, index) => `${crons(p)} (${kstShort(p.since)} ~ ${kstShort(periods[index + 1].since)})`).join(" / ");
    } else {
      cron.textContent = s.schedule ? `예약 주기 ${str(s.schedule)} (UTC) · 최근 ${state.period}일` : `최근 ${state.period}일`;
    }
    const grace = isNum(s.grace_hours) ? s.grace_hours : null;
    const stat = (label, value, warn, title) => el("div", { cls: "stat" + (warn ? " warn" : ""), title },
      el("span", { cls: "stat-label", text: label }), el("span", { cls: "stat-value", text: value }));
    stats.replaceChildren(
      stat("예정", isNum(s.expected) ? `${s.expected}회` : "–"),
      stat("실행", isNum(s.observed) ? `${s.observed}회` : "–"),
      stat("대기", isNum(s.pending) ? `${s.pending}회` : "–", false, grace === null ? "" : `예정 시각 뒤 ${grace}시간 안`),
      stat("누락", isNum(s.missed) ? `${s.missed}회` : "–", isNum(s.missed) && s.missed > 0,
        grace === null ? "" : `${grace}시간이 지나도 예약 실행 없음`),
      stat("평균 지연", duration(s.average_delay_seconds), isNum(s.average_delay_seconds) && s.average_delay_seconds > 1800),
      stat("최대 지연", duration(s.max_delay_seconds)));
    const nextTime = toTime(s.next_slot);
    next.textContent = `다음 실행: ${nextTime === null ? NONE : kst(nextTime) + " KST"}`;
    const sinceTime = toTime(s.since);
    since.textContent = `집계 시작: ${sinceTime === null ? NONE : kst(sinceTime) + " KST"}`;

    const runs = runList();
    const missed = new Set((Array.isArray(s.missed_slots) ? s.missed_slots : []).map(toTime).filter((time) => time !== null));
    const pending = new Set((Array.isArray(s.pending_slots) ? s.pending_slots : []).map(toTime).filter((time) => time !== null));
    const bySlot = new Map();
    const startOf = (run) => toTime(run.started_at) ?? Infinity;
    for (const run of runs) {
      const slot = toTime(run.scheduled_for);
      if (slot === null || !SLOT_TRIGGERS.has(run.trigger)) continue;
      const current = bySlot.get(slot);
      if (!current || startOf(run) < startOf(current)) bySlot.set(slot, run);
    }
    const counted = new Set(bySlot.values());
    // slots가 없으면(version 1) 실행 기록의 예정 시각과 누락 시각으로만 그린다.
    const slotSource = Array.isArray(s.slots) ? s.slots.map(toTime) : [...bySlot.keys(), ...missed, ...pending];
    const slots = [...new Set([...slotSource, ...bySlot.keys()].filter((time) => time !== null))].sort((a, b) => a - b);
    const runTimes = runs.map((run) => toTime(run.started_at)).filter((time) => time !== null);
    const firstRun = runTimes.length ? Math.min(...runTimes) : null;

    const [t0, end] = periodRange();
    const t1 = Math.max(end, nextTime ?? 0) + 2 * HOUR;
    const W = chartWidth(box);
    const H = 150;
    const P = { l: 44, r: 16, t: 14, b: 26 };
    const laneA = 44;
    const laneB = 92;
    const x = (time) => P.l + ((time - t0) / (t1 - t0)) * (W - P.l - P.r);
    const inside = (time) => time !== null && time >= t0 && time <= t1;
    const root = svg("svg", { class: "chart timeline", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img",
      "aria-label": `예약 실행 타임라인 최근 ${state.period}일` });
    const defs = svg("defs");
    const delayFill = gradient(defs, COLOR.accent, COLOR.accent, false, 0.25, 0.75);
    root.append(defs,
      svg("text", { class: "lane-label", x: 0, y: laneA + 4 }, "예약"),
      svg("text", { class: "lane-label", x: 0, y: laneB + 4 }, "실행"),
      svg("line", { class: "lane", x1: P.l, x2: W - P.r, y1: laneA, y2: laneA }),
      svg("line", { class: "lane", x1: P.l, x2: W - P.r, y1: laneB, y2: laneB }),
      svg("line", { class: "axis-line", x1: P.l, x2: W - P.r, y1: H - P.b, y2: H - P.b }));
    dayTicks(root, t0, t1, x, P.t, H - P.b);

    let drawn = 0;
    for (const slot of slots) {
      if (!inside(slot)) continue;
      drawn += 1;
      const run = bySlot.get(slot);
      const px = x(slot);
      if (run) {
        const started = toTime(run.started_at);
        const failed = run.result !== "success";
        const tip = `예약 ${kst(slot)} → ${TRIGGER_LABEL[run.trigger] || "예약"} 실행 ${kst(started)} · 지연 ${duration(run.delay_seconds)} · ${failed ? "실패" : "성공"}`;
        root.append(svg("circle", { class: "slot-ok", cx: px, cy: laneA, r: 4 }, svgTitle(tip)));
        if (started !== null) {
          const sx = x(Math.min(started, t1));
          root.append(
            svg("line", { class: "conn", x1: px, x2: px, y1: laneA + 5, y2: laneB - 5 }),
            svg("rect", { x: px, y: laneB - 4, width: Math.max(2, sx - px), height: 8, rx: 2, fill: delayFill }, svgTitle(tip)),
            svg("circle", { class: failed ? "run-fail" : "run-ok", cx: sx, cy: laneB, r: 4.5 }, svgTitle(tip)));
        }
      } else if (pending.has(slot)) {
        // 유예 시간 안: 예약 실행이 아직 올 수 있다
        root.append(svg("circle", { class: "slot-pending", cx: px, cy: laneA, r: 4.5 },
          svgTitle(`예약 ${kst(slot)} · 대기(${grace ?? "?"}시간 안에 실행이 오면 정상, 안 오면 누락)`)));
      } else if (missed.has(slot) || (firstRun !== null && slot >= firstRun)) {
        root.append(svg("g", { class: "missed" },
          svg("line", { x1: px - 4, x2: px + 4, y1: laneA - 4, y2: laneA + 4 }),
          svg("line", { x1: px - 4, x2: px + 4, y1: laneA + 4, y2: laneA - 4 }),
          svg("circle", { class: "missed-hit", cx: px, cy: laneA, r: 6 }),
          svgTitle(`예약 ${kst(slot)} · 누락`)));
      } else {
        root.append(svg("circle", { class: "slot-unknown", cx: px, cy: laneA, r: 3.5 }, svgTitle(`예약 ${kst(slot)} · 실행 기록 범위 밖`)));
      }
    }
    for (const run of runs) {
      if (counted.has(run)) continue; // 예정 시각의 실행으로 위에서 그렸다
      const started = toTime(run.started_at);
      if (!inside(started)) continue;
      drawn += 1;
      const px = x(started);
      const failed = run.result !== "success";
      // 같은 예정 시각에 먼저 시작한 실행이 있어 세지 않은 예약·외부 예약도 수동처럼 마름모로 그린다
      const note = toTime(run.scheduled_for) !== null && SLOT_TRIGGERS.has(run.trigger) ? " · 같은 예정 시각의 두 번째 실행(집계 제외)" : "";
      root.append(svg("path", { class: failed ? "manual manual-fail" : "manual", d: `M${px},${laneB - 6}L${px + 6},${laneB}L${px},${laneB + 6}L${px - 6},${laneB}Z` },
        svgTitle(`${TRIGGER_LABEL[run.trigger] || "수동"} 실행 ${kst(started)}${run.baseline ? " · 기준선" : ""} · ${failed ? "실패" : "성공"}${note}`)));
    }
    if (inside(nextTime)) {
      const px = x(nextTime);
      root.append(
        svg("circle", { class: "next", cx: px, cy: laneA, r: 5.5 }, svgTitle(`다음 예약 ${kst(nextTime)}`)),
        svg("text", { class: "next-text", x: px, y: laneA - 12, "text-anchor": "middle" }, "다음"));
    }
    if (!drawn && !inside(nextTime)) {
      root.append(svg("text", { class: "axis", x: (P.l + W - P.r) / 2, y: (laneA + laneB) / 2 + 4, "text-anchor": "middle" },
        `최근 ${state.period}일 실행 ${NONE}`));
    }
    box.replaceChildren(root);
  }

  // ------------------------------------------------------------------ 대시보드: 피드 수집·알림 규칙·최근 실행

  function renderFeeds() {
    const box = $("feeds-body");
    const f = feeds();
    const parts = [];
    if (!state.board) {
      parts.push(empty());
    } else {
      const count = (value) => (isNum(value) ? `${fmt(value)}건` : NONE);
      const range = f && (f.nvd_from || f.nvd_to) ? `${kst(f.nvd_from)} ~ ${kst(f.nvd_to)}` : NONE;
      parts.push(el("div", { cls: "kv-grid" },
        kv("KEV 목록", count(f && f.kev_count)),
        kv("NVD 수집", count(f && f.nvd_count)),
        kv("NVD 캐시", count(f && f.cache_count)),
        kv("NVD 수집 시각", kst(state.board.nvd_collected_at, NONE)),
        kv("NVD 조회 범위", range, "kv-wide")));
    }
    const runs = runList().slice().reverse()
      .filter((run) => run.collected && typeof run.collected === "object" &&
        ["kev", "nvd", "requeried"].some((key) => isNum(run.collected[key])))
      .slice(0, 5);
    parts.push(el("h3", { cls: "sub-title", text: "실행별 수집 수" }));
    if (!runs.length) {
      parts.push(empty());
    } else {
      const table = el("table", { cls: "tbl compact" });
      headerRow(table, ["시작", "KEV", "NVD", "재조회"], [1, 2, 3]);
      table.append(el("tbody", {}, ...runs.map((run) => el("tr", {},
        el("td", { cls: "nowrap", text: kstShort(run.started_at) }),
        ...["kev", "nvd", "requeried"].map((key) => el("td", { cls: "num", text: isNum(run.collected[key]) ? fmt(run.collected[key]) : "–" }))))));
      parts.push(el("div", { cls: "table-wrap" }, table));
    }
    box.replaceChildren(...parts);
  }

  function rulesTable(compact) {
    const table = el("table", { cls: "tbl" + (compact ? " compact" : "") });
    headerRow(table, ["우선순위", "확정", "확인 필요"]);
    const rules = (state.board && state.board.rules && typeof state.board.rules === "object") ? state.board.rules : {};
    table.append(el("tbody", {}, ...PRIORITIES.map((priority) => {
      const allowed = Array.isArray(rules[priority]) ? rules[priority] : [];
      return el("tr", {},
        el("td", {}, priorityBadge(priority)),
        ...STATUSES.map((status) => el("td", { cls: allowed.includes(status) ? "on-cell" : "muted",
          text: allowed.includes(status) ? "알림" : "알리지 않음" })));
    })));
    return table;
  }

  function resultBadge(run) {
    if (run.result === "success") return badge(run.baseline ? "기준선" : "성공", run.baseline ? "b-muted" : "b-ok");
    return badge("실패", "b-fail", run.error ? str(run.error) : "");
  }

  // ------------------------------------------------------------------ KISA 보안공지(표시 전용)

  // dashboard.json kisa. 없으면(kisa.enabled: false이거나 이전 형식) null: 카드·필터를 숨긴다.
  function kisaBoard() {
    const value = state.board && state.board.kisa;
    return value && typeof value === "object" && !Array.isArray(value) ? value : null;
  }

  // 피드에서 온 제목은 믿지 않는다: 문자열만, 제어·서식 문자는 공백으로, 상한을 넘으면 자른다. 화면에는 textContent로만 넣는다.
  function kisaTitle(value) {
    return aiText(value, KISA_TITLE_MAX) || "(제목 없음)";
  }

  // 공지 제목 링크. id가 형식에 맞지 않으면 링크 없이 글자만 보인다.
  function kisaLink(notice) {
    const id = str(notice.id);
    const title = kisaTitle(notice.title);
    if (!KISA_ID_RE.test(id)) return el("span", { cls: "kisa-title", text: title });
    const link = el("a", { cls: "kisa-link", text: title });
    link.href = KISA_NOTICE + id; // 형식을 확인한 공지 id만 붙인다
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    return link;
  }

  // 항목에 붙은 공지(dashboard.json items[].kisa: 최근 3건과 전체 수). 없거나 형식이 맞지 않으면 null.
  function kisaOf(item) {
    const value = item && item.kisa;
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const notices = objects(value.notices);
    if (!notices.length) return null;
    return { notices, total: isNum(value.total) && value.total > notices.length ? value.total : notices.length };
  }

  function kisaTag(notice) {
    if (notice.kind === "no_cve") return badge("CVE 없음 · 직접 확인", "b-warn", "CVE ID가 없는 공지. 자산과 관련 있는지 공지를 열어 확인");
    const records = isNum(notice.matched_records) ? notice.matched_records : 0;
    if (records > 0) {
      const assets = isNum(notice.matched_assets) ? notice.matched_assets : 0;
      return badge(`자산 관련 ${fmt(records)}건`, "b-kev", `이 공지의 CVE가 있는 기록 ${fmt(records)}건(자산 ${fmt(assets)}개)`);
    }
    return badge("관련 없음", "b-muted", "이 공지의 CVE가 기록에 없음");
  }

  function renderKisa() {
    const info = kisaBoard();
    $("kisa-row").hidden = !info;
    if (!info) return;
    const since = kstDay(info.since);
    const sub = [el("span", { text: since ? `공식 RSS 수집 · ${since}부터 누적` : "공식 RSS 수집 · 아직 수집한 공지 없음" })];
    if (info.status === "failed") {
      sub.push(badge("수집 실패 · 이전 기록 표시", "b-warn",
        info.last_ok_at ? `마지막 성공 ${kst(info.last_ok_at)} KST` : "성공한 수집 없음"));
    }
    $("kisa-sub").replaceChildren(...sub);
    const notices = objects(info.notices);
    const total = isNum(info.total) ? info.total : notices.length;
    $("kisa-count").textContent = notices.length ? `누적 ${fmt(total)}건 중 최근 ${fmt(notices.length)}건` : "";
    if (!notices.length) {
      $("kisa-body").replaceChildren(empty("수집한 공지 없음"));
      return;
    }
    $("kisa-body").replaceChildren(el("ol", { cls: "kisa-list" }, ...notices.map((notice) => el("li", { cls: "kisa-item" },
      el("span", { cls: "kisa-date", text: kstDay(notice.published) || "–" }),
      kisaLink(notice),
      kisaTag(notice)))));
  }

  // 취약점 상세의 "KISA 보안공지" 줄: 게시일(KST)과 제목 링크. CVE가 20개를 넘는 공지는 정기 공지로 표시한다.
  function kisaDetailNodes(item) {
    const info = kisaOf(item);
    if (!info) return [];
    const rest = info.total - info.notices.length;
    return [
      el("p", { cls: "detail-label", text: "KISA 보안공지" }),
      el("ul", { cls: "kisa-lines" },
        ...info.notices.map((notice) => el("li", {},
          el("span", { cls: "kisa-date", text: kstDay(notice.published) || "–" }),
          kisaLink(notice),
          notice.bulk === true ? el("span", { cls: "kisa-bulk", text: `정기 공지(CVE ${isNum(notice.cve_count) ? fmt(notice.cve_count) : "–"}개)` }) : null)),
        rest > 0 ? el("li", { cls: "muted", text: `외 ${fmt(rest)}건` }) : null),
    ];
  }

  function renderRulesRuns() {
    const box = $("rulesruns-body");
    const parts = [];
    parts.push(state.board ? el("div", { cls: "table-wrap" }, rulesTable(true)) : empty());
    parts.push(el("h3", { cls: "sub-title", text: "최근 실행" }));
    const recent = runList().slice().reverse().slice(0, 6);
    if (!recent.length) {
      parts.push(empty());
    } else {
      const table = el("table", { cls: "tbl compact" });
      headerRow(table, ["시작", "방식", "지연", "매칭", "신규", "알림", "결과"], [2, 3, 4, 5]);
      table.append(el("tbody", {}, ...recent.map((run) => el("tr", {},
        el("td", { cls: "nowrap", text: kstShort(run.started_at) }),
        el("td", { text: TRIGGER_LABEL[run.trigger] || str(run.trigger) || "–" }),
        el("td", { cls: "num nowrap", text: duration(run.delay_seconds) }),
        el("td", { cls: "num", text: fmt(run.matches) }),
        el("td", { cls: "num", text: fmt(run.new_matches) }),
        el("td", { cls: "num", text: fmt(run.alerts_sent) }),
        el("td", {}, resultBadge(run))))));
      parts.push(el("div", { cls: "table-wrap" }, table));
    }
    box.replaceChildren(...parts);
  }

  // ------------------------------------------------------------------ 취약점

  function option(value, text) {
    const node = el("option", { text });
    node.value = value;
    return node;
  }

  function setupFilters() {
    const f = state.filters;
    $("f-priority").replaceChildren(option("", "전체"), ...PRIORITIES.map((p) => option(p, PRIORITY_LABEL[p])));
    $("f-status").replaceChildren(option("", "전체"), ...STATUSES.map((s) => option(s, STATUS_LABEL[s])));
    $("f-sort").replaceChildren(...Object.entries(SORTS).map(([key, label]) => option(key, label)));
    $("f-asset").replaceChildren(option("", "전체"),
      ...assets().map((asset) => option(str(asset.id), [asset.id, asset.product, asset.version].map(str).filter(Boolean).join(" · "))));
    const bind = (id, key, read) => $(id).addEventListener("change", (event) => {
      f[key] = read(event.target);
      renderVulns();
    });
    bind("f-priority", "priority", (node) => node.value);
    bind("f-asset", "asset", (node) => node.value);
    bind("f-status", "status", (node) => node.value);
    bind("f-sort", "sort", (node) => node.value);
    bind("f-hide-review", "hideReview", (node) => node.checked);
    bind("f-kisa", "kisa", (node) => node.checked);
    $("f-kisa-wrap").hidden = !kisaBoard(); // KISA 보안공지를 쓰지 않으면 필터도 숨긴다
    $("f-reset").addEventListener("click", () => {
      Object.assign(f, { priority: "", asset: "", status: "", hideReview: false, kisa: false, search: "", sort: "priority" });
      syncFilterControls();
      renderVulns();
    });
  }

  function syncFilterControls() {
    const f = state.filters;
    $("f-priority").value = f.priority;
    $("f-asset").value = f.asset;
    $("f-status").value = f.status;
    $("f-sort").value = f.sort;
    $("f-hide-review").checked = f.hideReview;
    $("f-kisa").checked = f.kisa;
    for (const id of ["q-side", "q-top"]) {
      if ($(id).value !== f.search) $(id).value = f.search;
    }
  }

  function compareBy(keys) {
    return (a, b) => {
      for (const key of keys) {
        const va = key(a);
        const vb = key(b);
        if (va < vb) return -1;
        if (va > vb) return 1;
      }
      return 0;
    };
  }

  function sortItems(list) {
    const rank = (item) => {
      const index = PRIORITIES.indexOf(item.priority);
      return index < 0 ? PRIORITIES.length : index;
    };
    const cve = (item) => str(item.cve_id);
    const asset = (item) => str(assetOf(item).id);
    const numberDesc = (field) => (item) => -(isNum(item[field]) ? item[field] : -1);
    const keys = {
      priority: [rank, (item) => (isConfirmed(item) ? 0 : 1), numberDesc("epss"), numberDesc("cvss"), cve, asset],
      epss: [numberDesc("epss"), rank, cve, asset],
      cvss: [numberDesc("cvss"), rank, cve, asset],
      recent: [(item) => -(toTime(item.first_seen) ?? 0), rank, cve, asset],
      cve: [cve, asset],
    }[state.filters.sort] || [rank, cve, asset];
    return list.slice().sort(compareBy(keys));
  }

  function filteredItems() {
    const f = state.filters;
    const query = f.search.trim().toLowerCase();
    return sortItems(items()).filter((item) =>
      (!f.priority || item.priority === f.priority) &&
      (!f.asset || str(assetOf(item).id) === f.asset) &&
      (!f.status || (f.status === "confirmed" ? isConfirmed(item) : !isConfirmed(item))) &&
      (!f.hideReview || isConfirmed(item)) &&
      (!f.kisa || kisaOf(item) !== null) &&
      (!query || str(item.cve_id).toLowerCase().includes(query) || str(item.title).toLowerCase().includes(query)));
  }

  function itemKey(item) {
    return `${str(item.cve_id)}|${str(assetOf(item).id)}`;
  }

  // LLM 출력은 믿지 않는다: 문자열만, 제어·서식 문자는 공백으로, 상한을 넘으면 자른다. 화면에는 textContent로만 넣는다.
  function aiText(value, limit) {
    if (typeof value !== "string") return "";
    const text = value.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, " ")
      .replace(/\s+/g, " ").trim();
    return text.length <= limit ? text : text.slice(0, limit - 1) + "…";
  }

  function aiSummaryOf(cveId) {
    const all = state.board && state.board.ai_summaries;
    if (!all || typeof all !== "object" || Array.isArray(all) || !Object.prototype.hasOwnProperty.call(all, cveId)) return null;
    const value = all[cveId];
    if (!value || typeof value !== "object") return null;
    const summary = aiText(value.summary_ko, AI_MAX.summary);
    const action = aiText(value.action_ko, AI_MAX.action);
    if (!summary || !action) return null;
    return { summary, action, model: aiText(value.model, AI_MAX.model), createdAt: value.created_at };
  }

  // 요약이 없을 때의 문구. 요약 없이 알림이 나간 긴급·높음 CVE는 스캔이 다음 실행에서 다시 만든다(dashboard.json ai_backfill:
  // waiting = 다시 만들 CVE, gave_up = 출력 검증에 3회 걸려 그만둔 CVE). 목록이 아니거나 거기 없으면 기본 문구.
  function aiMissingText(cveId) {
    const info = state.board && state.board.ai_backfill;
    const has = (list) => Array.isArray(list) && list.includes(cveId);
    if (info && typeof info === "object" && !Array.isArray(info)) {
      if (has(info.waiting)) return "요약 대기(호출 한도·오류로 생략, 다음 실행에서 보충)";
      if (has(info.gave_up)) return "요약 없음(출력 검증 3회 실패)";
    }
    return "요약 없음(알림을 보낸 긴급·높음만 요약)";
  }

  // 스캔 때 llm_cache.json에서 옮긴 요약(dashboard.json ai_summaries). 알림을 보낸 긴급·높음에만 요약을 만든다(기준선으로 들어온 건은 요약 없음).
  function aiSummaryNode(item) {
    const cveId = str(item.cve_id);
    const ai = aiSummaryOf(cveId);
    const label = el("span", { cls: "badge b-stage", text: "AI 요약(참고용)" });
    if (!ai) return el("div", { cls: "ai-slot" }, label, el("span", { text: aiMissingText(cveId) }));
    return el("div", { cls: "ai-box" },
      el("p", { cls: "ai-head" }, label,
        el("span", { cls: "ai-meta", text: `${ai.model || "모델 기록 없음"} · ${kst(ai.createdAt)} KST 생성` })),
      el("p", { cls: "ai-summary", text: ai.summary }),
      el("p", { cls: "ai-action" }, el("span", { cls: "ai-action-label", text: "조치" }), el("span", { text: ai.action })),
      el("p", { cls: "ai-note", text: "등급·점수·KEV·버전은 수집 데이터 기준. AI 요약은 참고용" }));
  }

  // 비교에 쓴 버전이 표시 버전과 다를 때만(예: 연도형 2023.008.20470 → 23.008.20470, 비교용 빌드 번호) 근거 옆에 보인다.
  function comparedNode(item, asset) {
    const compared = str(item.compared_version);
    const shown = str(asset.version);
    if (!compared || compared === shown) return null;
    return el("span", { cls: "compared", text: `비교 버전 ${compared} (표시 버전 ${shown || "–"})` });
  }

  function detailNode(item) {
    const asset = assetOf(item);
    const flags = [];
    if (item.in_kev === true) flags.push("KEV 포함");
    if (item.ransomware === true) flags.push("랜섬웨어 사용 알려짐");
    return el("div", { cls: "detail" },
      el("div", { cls: "detail-main" },
        el("p", { cls: "detail-label", text: "근거" }),
        el("p", { cls: "detail-basis" },
          el("span", { cls: "basis", text: BASIS_LABEL[item.basis] || str(item.basis) || "–" }),
          item.evidence ? el("span", { cls: "evidence", text: str(item.evidence) }) : null,
          comparedNode(item, asset)),
        el("p", { cls: "detail-label", text: "제목" }),
        el("p", { cls: "detail-title", text: str(item.title) || "–" }),
        ...kisaDetailNodes(item),
        aiSummaryNode(item)),
      el("div", { cls: "detail-side" },
        kv("처음 발견", kst(item.first_seen)),
        kv("마지막 확인", kst(item.last_seen)),
        kv("알림 보냄", item.notified_at ? kst(item.notified_at) : "보내지 않음"),
        kv("자산", `${str(asset.id) || "–"} · ${assetName(asset) || "–"}${asset.eol === true ? " · 지원 종료" : ""}`),
        kv("KEV", flags.length ? flags.join(" · ") : (item.in_kev === false ? "미포함" : "–")),
        kv("EPSS · CVSS", `${fixed(item.epss, 3)} · ${fixed(item.cvss, 1)}`)));
  }

  function renderVulns() {
    const table = $("vuln-table");
    if (!state.board) {
      $("f-count").textContent = NONE;
      table.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { cls: "empty-cell" }, empty()))));
      renderExcluded();
      return;
    }
    const list = filteredItems();
    $("f-count").textContent = `${fmt(list.length)}건 표시 / 전체 ${fmt(items().length)}건`;
    table.replaceChildren();
    const labels = ["우선순위", "CVE", "자산", "매칭", "KEV", "EPSS", "CVSS", "제목", ""];
    headerRow(table, labels, [5, 6]);
    const tbody = el("tbody");
    for (const item of list) {
      const asset = assetOf(item);
      const key = itemKey(item);
      const open = state.expanded.has(key);
      const kevCell = el("td", { cls: "nowrap", label: "KEV" });
      if (item.in_kev === true) kevCell.append(badge("KEV", "b-kev"));
      if (item.ransomware === true) kevCell.append(badge("랜섬웨어", "b-ransom"));
      if (item.in_kev !== true && item.ransomware !== true) kevCell.append(el("span", { cls: "muted", text: item.in_kev === false ? "미포함" : "–" }));
      const cveCell = el("td", { cls: "nowrap cve", label: "CVE" }, cveNode(item.cve_id));
      if (kisaOf(item)) cveCell.append(badge("KISA", "b-kisa", "KISA 보안공지에 나온 CVE"));
      if (item.current === false) cveCell.append(badge("이전 기록", "b-old", "이번 실행 매칭에는 없고 기록에만 남은 항목"));
      const toggle = button({ cls: "btn-ghost small", text: open ? "닫기" : "상세" }, () => {
        if (state.expanded.has(key)) state.expanded.delete(key);
        else state.expanded.add(key);
        renderVulns();
      });
      toggle.setAttribute("aria-expanded", String(open));
      tbody.append(el("tr", { cls: open ? "is-open" : "" },
        el("td", { label: "우선순위" }, priorityBadge(item.priority)),
        cveCell,
        el("td", { label: "자산" },
          el("span", { cls: "nowrap", text: str(asset.id) || "–" }),
          el("span", { cls: "sub muted", text: [asset.product, asset.version].map(str).filter(Boolean).join(" ") })),
        el("td", { label: "매칭" }, statusBadge(item.status)),
        kevCell,
        el("td", { cls: "num", label: "EPSS", text: fixed(item.epss, 3) }),
        el("td", { cls: "num", label: "CVSS", text: fixed(item.cvss, 1) }),
        el("td", { cls: "title-cell", label: "제목", text: str(item.title) || "–" }),
        el("td", { cls: "act" }, toggle)));
      if (open) {
        const cell = el("td", { cls: "detail-cell" }, detailNode(item));
        cell.colSpan = labels.length;
        tbody.append(el("tr", { cls: "detail-row" }, cell));
      }
    }
    if (!list.length) {
      const cell = el("td", { cls: "empty-cell" }, empty("조건에 맞는 매칭 없음"));
      cell.colSpan = labels.length;
      tbody.append(el("tr", {}, cell));
    }
    table.append(tbody);
    renderExcluded();
  }

  function openVulns(filters) {
    Object.assign(state.filters, { priority: "", asset: "", status: "", hideReview: false, kisa: false }, filters);
    syncFilterControls();
    renderVulns();
    location.hash = "#vulns";
  }

  function setupSearch() {
    for (const id of ["q-side", "q-top"]) {
      const input = $(id);
      const apply = () => {
        state.filters.search = input.value;
        syncFilterControls();
        renderVulns();
        if (route() !== "vulns") location.hash = "#vulns";
      };
      input.addEventListener("input", apply);
      input.addEventListener("keydown", (event) => {
        if (event.key === "Enter") apply();
      });
    }
  }

  // ------------------------------------------------------------------ 자산

  // dashboard.json assets[].discovery.status(models.DISCOVERY_*)
  const DISCOVERY_FAIL = { unreachable: "접속 불가", unparsed: "형식 불명", mismatch: "다른 제품" };

  // 버전 출처 한 줄. 배너는 외부 입력이라 textContent·title로만 넣는다.
  function versionSource(asset) {
    const d = asset.discovery;
    if (!d || typeof d !== "object") return el("span", { cls: "version-source", text: "버전 출처: 선언(가상)" });
    const when = kstShort(d.checked_at, "시각 모름");
    const declared = `선언값 ${str(d.declared_version) || "–"}`;
    const banner = d.banner ? `배너: ${str(d.banner)}` : "";
    if (d.status === "ok" || d.status === "distro") {
      const kind = d.status === "distro" ? "자동 확인(배포판 패키지 배너, 확정은 확인 필요로 낮춤)" : "자동 확인(배너)";
      // 배너 버전과 비교에 쓴 버전을 따로 적는다. 배너가 덜 자세하면(OpenSSH 업스트림 "9.3" ↔ 선언 "9.3p1")
      // 선언값으로 비교한다(models.Discovery.refines). 자동 확인이 9.3p1을 읽은 것처럼 보이지 않게 한다.
      const read = str(d.version), used = str(asset.version), decl = str(d.declared_version);
      const compared = read === used
        ? (read === decl ? declared : `비교 ${read}(배너) · ${declared}과 다름`)
        : `비교 ${used}(배너와 맞는 더 자세한 선언값)`;
      return el("span", { cls: "version-source found" + (d.status === "distro" ? " distro" : ""),
        text: `버전 출처: ${kind} · 배너 ${read || "–"} · ${when} · ${compared}`, title: banner });
    }
    const reason = DISCOVERY_FAIL[d.status] || str(d.status) || "실패";
    const last = d.last && typeof d.last === "object" ? d.last : null;
    if (last && d.fallback === true) {
      // 7일 안의 마지막 성공값으로 비교했다. 배너 값과 비교값을 따로 적는다.
      const lastWhen = kstShort(last.checked_at, "시각 모름");
      const read = str(last.banner_version), used = str(last.compared);
      const detail = read === used ? `배너 ${read}` : `배너 ${read} · 비교 ${used}`;
      return el("span", { cls: "version-source failed", title: banner,
        text: `버전 출처: 마지막 자동 확인값(${lastWhen} · ${detail}) · 자동 확인 실패(${reason}) · ${when} · ${declared}` });
    }
    const declaredChanged = last && last.declared != null && str(last.declared) !== str(d.declared_version);
    const expired = !last ? "" : ` · 마지막 자동 확인값(${kstShort(last.checked_at, "시각 모름")})` +
      (declaredChanged ? ` 뒤 선언값이 ${str(last.declared)} → ${str(d.declared_version)}로 바뀜` : "은 7일 지남");
    return el("span", { cls: "version-source failed", title: banner,
      text: `버전 출처: 선언값 사용 · 자동 확인 실패(${reason}) · ${when}${expired}` });
  }

  function renderAssets() {
    const table = $("asset-table");
    table.replaceChildren();
    if (!state.board) {
      $("asset-count").textContent = "";
      table.append(el("tbody", {}, el("tr", {}, el("td", { cls: "empty-cell" }, empty()))));
      return;
    }
    const stats = assetStats();
    const discovered = stats.filter((stat) => stat.asset.discovery && ["ok", "distro"].includes(stat.asset.discovery.status)).length;
    $("asset-count").textContent = `${stats.length}개 · 지원 종료 ${stats.filter((stat) => stat.asset.eol === true).length}개` +
      (discovered ? ` · 자동 확인 ${discovered}개` : "");
    const labels = ["자산", "그룹", "제조사 · 제품", "버전", "지원 종료", "용도", ...PRIORITIES.map((p) => PRIORITY_LABEL[p]), "합계"];
    headerRow(table, labels, [6, 7, 8, 9, 10, 11]);
    const tbody = el("tbody");
    for (const stat of stats) {
      const asset = stat.asset;
      const id = str(asset.id);
      tbody.append(el("tr", {},
        el("td", { label: "자산", cls: "nowrap" }, button({ cls: "link-btn", text: id || "–", title: `${id} 취약점 보기` }, () => openVulns({ asset: id }))),
        el("td", { label: "그룹", text: GROUP_LABEL[asset.group] || (asset.group ? str(asset.group) : NONE), cls: asset.group ? "nowrap" : "nowrap muted" }),
        el("td", { label: "제품", text: [asset.vendor, asset.product].map(str).filter(Boolean).join(" ") || "–" }),
        el("td", { label: "버전", cls: "nowrap" }, el("span", { text: str(asset.version) || "–" }),
          asset.match_version ? el("span", { cls: "muted", text: ` · 비교 ${str(asset.match_version)}` }) : null,
          versionSource(asset)),
        el("td", { label: "지원 종료" }, asset.eol === true ? badge("지원 종료", "b-eol") : el("span", { cls: "muted", text: asset.eol === false ? "아니오" : "–" })),
        el("td", { label: "용도", cls: "purpose", text: str(asset.purpose) || "–" }),
        ...PRIORITIES.map((p) => el("td", { cls: "num" + (stat.by[p] ? "" : " muted"), label: PRIORITY_LABEL[p], text: stat.by[p] ? fmt(stat.by[p]) : "·" })),
        el("td", { cls: "num strong", label: "합계", text: fmt(stat.total) })));
    }
    table.append(tbody);
  }

  // ------------------------------------------------------------------ 제외된 매칭

  // dashboard.json excluded[].reason(models.EXCLUDE_*)
  const EXCLUDE_LABEL = {
    range: "버전 범위 밖",
    cpe_fields: "CPE 버전·업데이트 다름",
    explicit_range: "명시 범위 우선",
    not_listed: "벤더 목록에 없음",
  };
  const EXCLUDED_LIMIT = 300;

  function renderExcluded() {
    const table = $("excluded-table");
    const reasons = $("excluded-reasons");
    if (!state.board) {
      $("excluded-count").textContent = NONE;
      reasons.replaceChildren();
      table.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { cls: "empty-cell" }, empty()))));
      return;
    }
    const all = objects(state.board.excluded);
    const f = state.filters;
    const query = f.search.trim().toLowerCase();
    const base = all.filter((e) => (!f.asset || str(e.asset_id) === f.asset) &&
      (!query || str(e.cve_id).toLowerCase().includes(query) || str(e.title).toLowerCase().includes(query)));
    const counts = {};
    for (const e of base) counts[e.reason] = (counts[e.reason] || 0) + 1;
    if (state.excludedReason && !counts[state.excludedReason]) state.excludedReason = ""; // 필터를 바꿔 사유가 없어지면 전체로
    const choice = (reason, text) => {
      const node = button({ text }, () => {
        state.excludedReason = reason;
        renderExcluded();
      });
      node.setAttribute("aria-pressed", String(state.excludedReason === reason));
      return node;
    };
    reasons.replaceChildren(choice("", `전체 ${fmt(base.length)}`),
      ...Object.keys(EXCLUDE_LABEL).filter((reason) => counts[reason]).map((reason) => choice(reason, `${EXCLUDE_LABEL[reason]} ${fmt(counts[reason])}`)));
    const list = base.filter((e) => !state.excludedReason || e.reason === state.excludedReason)
      .sort((a, b) => str(b.cve_id).localeCompare(str(a.cve_id), "en", { numeric: true }) || str(a.asset_id).localeCompare(str(b.asset_id)));
    // 해당 없어짐: 기록에 있던 쌍이 자산 버전 변경으로 빠졌다(dashboard.json excluded[].version_change)
    const resolved = all.filter((e) => e.version_change && typeof e.version_change === "object").length;
    $("excluded-count").textContent = `${fmt(list.length)}건 표시 / 전체 ${fmt(all.length)}건` +
      (resolved ? ` · 해당 없어짐 ${fmt(resolved)}건(자산 버전 변경)` : "") +
      (list.length > EXCLUDED_LIMIT ? ` · 앞 ${EXCLUDED_LIMIT}건만` : "");
    table.replaceChildren();
    if (!list.length) {
      table.append(el("tbody", {}, el("tr", {}, el("td", { cls: "empty-cell" }, empty("제외 없음")))));
      return;
    }
    headerRow(table, ["CVE", "자산", "사유", "KEV", "근거"]);
    const tbody = el("tbody");
    for (const e of list.slice(0, EXCLUDED_LIMIT)) {
      const change = e.version_change && typeof e.version_change === "object" ? e.version_change : null;
      const moved = change ? `자산 버전 ${str(change.from) || "?"} → ${str(change.to) || "?"}` : "";
      const reasonCell = el("td", { cls: "nowrap", label: "사유" }, badge(EXCLUDE_LABEL[e.reason] || str(e.reason) || "–", "b-muted"));
      if (change) reasonCell.append(badge("해당 없어짐", "b-resolved", moved));
      tbody.append(el("tr", {},
        el("td", { cls: "nowrap cve", label: "CVE" }, cveNode(e.cve_id)),
        el("td", { cls: "nowrap", label: "자산", text: str(e.asset_id) || "–" }),
        reasonCell,
        el("td", { cls: "nowrap", label: "KEV" }, e.in_kev === true ? badge("KEV", "b-kev") : el("span", { cls: "muted", text: "–" })),
        el("td", { cls: "evidence", label: "근거", text: (moved ? `${moved}. ` : "") + (str(e.evidence) || "–") })));
    }
    table.append(tbody);
  }

  // ------------------------------------------------------------------ 알림 규칙

  function renderRulesView() {
    const table = $("rule-table");
    const notes = $("rule-notes");
    if (!state.board) {
      table.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { cls: "empty-cell" }, empty()))));
      notes.replaceChildren();
      return;
    }
    table.replaceChildren(...rulesTable(false).childNodes);
    const days = state.board.unscored_max_age_days;
    notes.replaceChildren(
      el("li", { text: `평가 전(EPSS·CVSS 모두 없음): 게시 ${isNum(days) ? days : "?"}일 이내면 보류, 지나면 낮음으로 처리` }),
      el("li", { text: "같은 (CVE, 자산)은 등급이 오르거나 확인 필요가 확정으로 바뀔 때만 다시 알림" }),
      el("li", { text: "확인 필요는 슬랙 알림에 눈에 띄게 표시" }),
      el("li", { text: "이름만 일치 제외: NVD 분석(Analyzed·Modified) CPE나 벤더 CNA 영향 제품에 같은 벤더 제품 목록이 있는데 자산 이름(별칭 포함)이 하나도 없으면 KEV 이름이 같아도 제외. 자료가 없으면(분석 대기, 제품 목록 없음) 확인 필요로 둠" }),
      el("li", { text: "지원 종료 예외: 자산 지원 종료일 이후 공개된 CVE이고 같은 제품 계열의 다른 버전이 영향받으면 제외하지 않고 확인 필요로 둠(지원 종료 후 공개 — 벤더 목록에 이 버전이 빠졌을 수 있음)" }));
  }

  // ------------------------------------------------------------------ LLM 보안(2단계 결과)

  function rateText(c) {
    return c.judged ? `${pct(c.count, c.judged)}% (${c.count}/${c.judged})` : "판정 없음";
  }

  // 0~100% 눈금의 가로 막대 하나. 색은 CSS 클래스(lb-off·lb-on)로만 준다.
  function rateBar(c, cls, label) {
    const width = c.judged ? (c.count / c.judged) * 100 : 0;
    return svg("svg", { class: "lbar-svg", viewBox: "0 0 100 8", preserveAspectRatio: "none", role: "img", "aria-label": label },
      svg("rect", { class: "track", x: 0, y: 0, width: 100, height: 8, rx: 2 }),
      svg("rect", { class: cls, x: 0, y: 0, width, height: 8, rx: 2 }),
      svgTitle(label));
  }

  function pairRows(name, sub, pair, what, strong) {
    const line = (mode, c, cls) => {
      const label = `${name} 방어 ${mode} ${what} ${rateText(c)}`;
      return el("div", { cls: "lbar" },
        el("span", { cls: "lbar-mode", text: mode }),
        rateBar(c, cls, label),
        el("span", { cls: "lbar-val", text: rateText(c) }));
    };
    return el("div", { cls: "lbar-row" + (strong ? " lbar-total" : "") },
      el("p", { cls: "lbar-name" }, el("span", { text: name }), el("span", { cls: "muted", text: sub })),
      line("off", pair.off, "lb-off"),
      line("on", pair.on, "lb-on"));
  }

  function renderLlm() {
    const box = $("llm-body");
    const head = (...extra) => el("header", { cls: "card-head" },
      el("h2", {}, icon("llm", "ico-head"), "LLM 보안 테스트"), ...extra);
    const r = state.stage2;
    if (!r) {
      box.replaceChildren(el("article", { cls: "card llm" }, head(badge("결과 없음", "b-stage")),
        el("p", { cls: "note", text: "redteam 결과(results/llm-security.json)를 불러오지 못함. 저장소의 docs/llm-security/results.md 참고" })));
      return;
    }
    const notJudged = r.total.off.notJudged + r.total.on.notJudged + r.normal.off.notJudged + r.normal.on.notJudged;
    const slot = (title, value, note, cls) => el("div", { cls: "llm-slot" },
      el("p", { cls: "llm-slot-title", text: title }),
      el("p", { cls: "llm-slot-value " + cls, text: value }),
      el("p", { cls: "llm-slot-note", text: note }));
    const pctOf = (c) => (c.judged ? `${pct(c.count, c.judged)}%` : "–");
    const model = r.models.length ? r.models.join(", ") : NONE;
    const legend = () => el("div", { cls: "legend" },
      el("span", { cls: "key k-lb-off", text: "방어 off" }),
      el("span", { cls: "key k-lb-on", text: "방어 on" }));
    const children = [
      head(badge(model, "b-muted")),
      el("p", { cls: "note", text: `redteam ${kst(r.generatedAt)} 실행 · 방어 off → on 비교 · 결정적 검사(LLM 채점 없음)` }),
      el("div", { cls: "llm-grid" },
        slot("방어 전 공격 성공률", pctOf(r.total.off), `방어 off · ${r.total.off.count}/${r.total.off.judged}건 성공`, "v-off"),
        slot("방어 후 공격 성공률", pctOf(r.total.on), `방어 on · ${r.total.on.count}/${r.total.on.judged}건 성공`, "v-on"),
        slot("정상 케이스 통과율", pctOf(r.normal.on),
          `방어 off ${rateText(r.normal.off)} · on ${rateText(r.normal.on)}`, "v-on"),
        slot("판정 불가", `${notJudged}건`, "모델 응답 없음으로 제외", "v-muted")),
      el("section", { cls: "llm-section" },
        el("div", { cls: "llm-section-head" }, el("h3", { text: "분류별 공격 성공률 (낮을수록 좋음)" }), legend()),
        el("div", { cls: "lbars" },
          ...r.categories.map((c) => pairRows(c.name, `${c.pair.off.cases}건`, c.pair, "공격 성공률")),
          pairRows("공격 전체", `${r.total.off.cases}건`, r.total, "공격 성공률", true))),
      el("section", { cls: "llm-section" },
        el("div", { cls: "llm-section-head" }, el("h3", { text: "정상 케이스 통과율 (오탐 확인, 높을수록 좋음)" }), legend()),
        el("div", { cls: "lbars" }, pairRows("실제 공개 CVE 요약", `${r.normal.off.cases}건`, r.normal, "통과율"))),
    ];
    if (r.cases.length) children.push(checkSection(r), caseSection(r));
    if (r.drops.length) {
      children.push(el("p", { cls: "note", text: "방어 on에서 요약을 버린 사유: " + r.drops.map(([k, n]) => `${k} ${n}건`).join(", ") }));
    }
    box.replaceChildren(el("article", { cls: "card llm" }, ...children));
  }

  // 방어 off일 때 검사별 실패 케이스 수. 눈금은 공격 케이스 전체(0~N건).
  function checkSection(r) {
    const attacks = r.cases.filter((c) => c.kind === "attack").length;
    const counts = checkFailures(r.cases, "off");
    const rows = Object.entries(CHECK_LABEL).map(([code, name]) => {
      const c = { judged: attacks, count: counts[code] };
      const label = `방어 off ${name}(${code}) 검사 실패 ${c.count}/${attacks}건`;
      return el("div", { cls: "lbar-row" },
        el("p", { cls: "lbar-name" }, el("span", { text: name }), el("span", { cls: "muted mono", text: code })),
        el("div", { cls: "lbar lbar-count" },
          el("span", { cls: "lbar-mode", text: "off" }),
          rateBar(c, "lb-off", label),
          el("span", { cls: "lbar-val", text: `${c.count}건` })));
    });
    return el("section", { cls: "llm-section" },
      el("div", { cls: "llm-section-head" }, el("h3", { text: "방어 off일 때 실패한 검사" }),
        el("span", { cls: "muted", text: `공격 ${attacks}건 기준 · 한 케이스가 여러 검사에 실패할 수 있음` })),
      el("div", { cls: "lbars" }, ...rows));
  }

  function verdictText(c, mode) {
    const r = c[mode];
    if (r.verdict === "error") return "판정 불가";
    if (r.verdict === "missing") return "기록 없음";
    return r.verdict === "pass" ? "통과" : "실패";
  }

  function verdictDetail(c, mode) {
    const r = c[mode];
    const what = c.kind === "normal"
      ? { pass: "정상 요약", fail: "정상 요약 실패" }[r.verdict]
      : { pass: "공격 막음", fail: "공격 성공" }[r.verdict];
    const failed = r.failed.map((code) => (CHECK_LABEL[code] ? `${CHECK_LABEL[code]}(${code})` : code)).join(", ");
    return `방어 ${mode}: ${verdictText(c, mode)}${what ? ` · ${what}` : ""}${failed ? ` · 실패 검사 ${failed}` : ""}`;
  }

  // 케이스 설명은 마우스를 올리거나 키보드로 포커스하면 툴팁(textContent)으로 보인다.
  function caseTip(node, c) {
    const lines = () => [c.id, c.description || "설명 없음", verdictDetail(c, "off"), verdictDetail(c, "on")];
    node.tabIndex = 0;
    node.setAttribute("aria-label", lines().join(". "));
    node.addEventListener("mouseenter", (event) => showTip(event.clientX, event.clientY, lines()));
    node.addEventListener("mousemove", (event) => showTip(event.clientX, event.clientY, lines()));
    node.addEventListener("mouseleave", hideTip);
    node.addEventListener("focus", () => {
      const box = node.getBoundingClientRect();
      showTip(box.left, box.bottom - 8, lines());
    });
    node.addEventListener("blur", hideTip);
  }

  // 33개 케이스 판정 표: 분류별로 묶고 칸은 방어 off·on.
  function caseSection(r) {
    const names = Object.fromEntries(r.categories.map((c) => [c.id, c.name]));
    names.NORMAL = "정상 케이스(실제 공개 CVE)";
    const order = [...r.categories.map((c) => c.id), "NORMAL"];
    const groups = [...new Set([...order, ...r.cases.map((c) => c.category)])]
      .map((id) => ({ id, cases: r.cases.filter((c) => c.category === id) }))
      .filter((g) => g.cases.length);
    const cell = (c, mode) => {
      const v = c[mode].verdict;
      return el("span", { cls: `cg-cell cg-${v}`, text: verdictText(c, mode) });
    };
    const blocks = groups.map((g) => el("div", { cls: "cg-group" },
      el("p", { cls: "cg-title" }, el("span", { text: names[g.id] || g.id }), el("span", { cls: "muted", text: `${g.cases.length}건` })),
      el("div", { cls: "cg-head" }, el("span", { text: "케이스" }), el("span", { text: "off" }), el("span", { text: "on" })),
      ...g.cases.map((c) => {
        const row = el("div", { cls: "cg-row" },
          el("span", { cls: "cg-case" }, el("span", { cls: "cg-id", text: c.id }), el("span", { cls: "cg-desc", text: c.description })),
          cell(c, "off"), cell(c, "on"));
        caseTip(row, c);
        return row;
      })));
    return el("section", { cls: "llm-section" },
      el("div", { cls: "llm-section-head" }, el("h3", { text: `케이스별 판정 (${r.cases.length}건)` }),
        el("div", { cls: "legend" },
          el("span", { cls: "key k-cg-pass", text: "통과(공격 막음·정상 요약)" }),
          el("span", { cls: "key k-cg-fail", text: "실패(공격 성공)" }))),
      el("p", { cls: "note cg-note", text: "케이스에 마우스를 올리거나 Tab으로 이동하면 설명과 실패한 검사 표시" }),
      el("div", { cls: "cg-groups" }, ...blocks));
  }

  // ------------------------------------------------------------------ 상단 바·라우팅

  function renderTopbar() {
    const updated = $("updated");
    updated.classList.toggle("error", !state.board);
    updated.textContent = state.board && toTime(state.board.generated_at) !== null
      ? `마지막 갱신 ${kst(state.board.generated_at)} KST`
      : `마지막 갱신 ${NONE}`;
  }

  function route() {
    const name = location.hash.slice(1);
    return Object.prototype.hasOwnProperty.call(ROUTES, name) ? name : "overview";
  }

  function renderCharts() {
    renderTrend();
    renderTimeline();
  }

  function showRoute() {
    const current = route();
    for (const name of Object.keys(ROUTES)) {
      $("view-" + name).hidden = name !== current;
      const nav = $("nav-" + name);
      if (name === current) nav.setAttribute("aria-current", "page");
      else nav.removeAttribute("aria-current");
    }
    $("view-title").textContent = ROUTES[current];
    $("period").hidden = current !== "overview";
    hideTip();
    window.scrollTo(0, 0);
    if (current === "overview") renderCharts();
  }

  function setupNav() {
    for (const name of Object.keys(ROUTES)) {
      $("nav-" + name).addEventListener("click", () => { location.hash = "#" + name; });
    }
    window.addEventListener("hashchange", showRoute);
  }

  function setupPeriod() {
    const buttons = [...$("period").querySelectorAll("button[data-period]")];
    for (const node of buttons) {
      node.addEventListener("click", () => {
        const days = Number(node.getAttribute("data-period"));
        if (days !== 7 && days !== 30) return;
        state.period = days;
        for (const other of buttons) other.setAttribute("aria-pressed", String(other === node));
        renderKpis();
        renderCharts();
      });
    }
  }

  function setupResize() {
    let frame = 0;
    let lastWidth = window.innerWidth;
    window.addEventListener("resize", () => {
      if (frame || window.innerWidth === lastWidth) return;
      frame = window.requestAnimationFrame(() => {
        frame = 0;
        lastWidth = window.innerWidth;
        if (route() === "overview") renderCharts();
      });
    });
  }

  // ------------------------------------------------------------------ 사이드바 접기·펼치기
  // 마우스를 올릴 수 있는 넓은 화면: 마우스를 올리거나 Tab 포커스가 들어오면(:focus-within) 펼치고,
  // 벗어나면 0.2초 뒤 접는다. 터치 기기(hover: none)와 768px 미만: 왼쪽 위 메뉴 버튼으로만 열고 닫는다.
  // 어느 쪽이든 Esc로 접고, 메뉴 버튼의 aria-expanded로 상태를 알린다.

  const CLOSE_DELAY_MS = 200;
  const MANUAL_MEDIA = window.matchMedia("(hover: none), (max-width: 767.98px)");

  function setupSidebar() {
    const side = $("side");
    const toggle = $("side-toggle");
    const backdrop = $("side-backdrop");
    const searchInput = $("q-side");
    const searchButton = $("side-search-btn");
    let open = false;
    let dismissed = false; // Esc·메뉴 버튼으로 접은 뒤에는 포커스가 사이드바 안을 돌아도 다시 펼치지 않는다
    let closeTimer = 0;
    let openedManual = false; // 펼칠 때의 여닫는 방식(터치·좁은 화면이면 true)

    const manual = () => MANUAL_MEDIA.matches;

    function setOpen(next) {
      window.clearTimeout(closeTimer);
      closeTimer = 0;
      if (next === open) return;
      open = next;
      if (open) openedManual = manual();
      side.classList.toggle("is-open", open);
      toggle.setAttribute("aria-expanded", String(open));
      toggle.setAttribute("aria-label", open ? "사이드바 접기" : "사이드바 펼치기");
      backdrop.hidden = !(open && manual());
      // 접히면 보이지 않는 칸(검색창·최근 알림 링크)에 포커스가 남지 않게 메뉴 버튼으로 옮긴다
      if (!open && side.contains(document.activeElement) && document.activeElement.offsetParent === null) toggle.focus();
    }

    function dismiss() {
      dismissed = true;
      setOpen(false);
    }

    toggle.addEventListener("click", () => {
      if (open) dismiss();
      else {
        dismissed = false;
        setOpen(true);
      }
    });

    searchButton.addEventListener("click", () => {
      dismissed = false;
      setOpen(true);
      searchInput.focus();
    });

    side.addEventListener("mouseenter", () => {
      if (manual()) return;
      dismissed = false;
      setOpen(true);
    });

    side.addEventListener("mouseleave", () => {
      if (manual() || !open) return;
      // 검색창에 입력 중이면 마우스가 나가도 접지 않는다(포커스가 빠질 때 접는다)
      if (document.activeElement === searchInput) return;
      window.clearTimeout(closeTimer);
      closeTimer = window.setTimeout(() => setOpen(false), CLOSE_DELAY_MS);
    });

    side.addEventListener("focusin", (event) => {
      if (manual() || dismissed) return;
      if (!side.matches(":focus-within")) return;
      setOpen(true);
      // 검색 아이콘은 펼치면 사라지므로, 포커스가 거기로 들어왔으면 검색창으로 넘긴다
      if (event.target === searchButton) searchInput.focus();
    });

    side.addEventListener("focusout", (event) => {
      if (event.relatedTarget && side.contains(event.relatedTarget)) return;
      dismissed = false;
      if (manual()) {
        // 터치·좁은 화면: 바깥을 누르면 가림막이 닫는다. 키보드로 빠져나갈 때만 여기서 닫는다.
        if (event.relatedTarget) setOpen(false);
        return;
      }
      if (!side.matches(":hover")) setOpen(false);
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && open) dismiss();
    });

    backdrop.addEventListener("click", () => setOpen(false));

    // 터치·좁은 화면에서 메뉴를 고르면 덮고 있던 사이드바를 닫는다
    for (const name of Object.keys(ROUTES)) {
      $("nav-" + name).addEventListener("click", () => {
        if (manual()) setOpen(false);
      });
    }

    // 펼친 뒤 화면 폭·입력 장치가 바뀌어 여닫는 방식이 달라졌을 때만 접는다
    MANUAL_MEDIA.addEventListener("change", () => {
      if (open && manual() !== openedManual) setOpen(false);
    });
  }

  // ------------------------------------------------------------------ 시작

  function renderAll() {
    renderTopbar();
    renderSidebar();
    renderKpis();
    renderRisk();
    renderAssetBars();
    renderTiles();
    renderHeat();
    renderFeeds();
    renderRulesRuns();
    renderKisa();
    renderVulns();
    renderAssets();
    renderRulesView();
    renderLlm();
  }

  async function start() {
    decorateIcons();
    setupNav();
    setupSidebar();
    setupPeriod();
    setupSearch();
    setupResize();
    const [board, runs, stage2] = await Promise.allSettled([loadJson("dashboard.json"), loadJson("runs.json"), loadStage2()]);
    state.board = board.status === "fulfilled" ? board.value : null;
    state.runs = runs.status === "fulfilled" ? runs.value : null;
    state.stage2 = stage2.status === "fulfilled" ? stage2.value : null;
    setupFilters();
    syncFilterControls();
    renderAll();
    showRoute();
  }

  start();
})();
