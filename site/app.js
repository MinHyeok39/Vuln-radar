// vuln-radar 대시보드. 바닐라 JS, 외부 라이브러리 없음.
// 보안 규칙: 데이터에서 온 글자는 textContent(또는 append(문자열) = 텍스트 노드)로만 넣는다.
// HTML 문자열을 해석하는 API는 쓰지 않는다. 링크는 형식을 확인한 CVE ID로 만든 nvd.nist.gov 주소만 쓴다.
"use strict";

(function () {
  const PRIORITIES = ["urgent", "high", "medium", "unscored", "low"];
  const PRIORITY_LABEL = { urgent: "긴급", high: "높음", medium: "보통", unscored: "평가 전", low: "낮음" };
  const STATUSES = ["confirmed", "review"];
  const STATUS_LABEL = { confirmed: "확정", review: "확인 필요" };
  const BASIS_LABEL = { cpe_range: "CPE 범위", cna_range: "CNA 범위", name_only: "이름" };
  const TRIGGER_LABEL = { schedule: "예약", manual: "수동", local: "로컬" };
  const HEAT_RGB = {
    urgent: "248, 81, 73", high: "240, 136, 62", medium: "210, 153, 34", unscored: "139, 148, 158", low: "56, 139, 253",
  };
  const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
  const NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/";
  const DAYS = 14;

  const state = { board: null, runs: null, filters: { priority: "", asset: "", search: "", hideReview: false } };

  // ------------------------------------------------------------------ DOM 도우미

  function el(tag, options, ...children) {
    const node = document.createElement(tag);
    const opts = options || {};
    if (opts.cls) node.className = opts.cls;
    if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
    if (opts.title) node.title = String(opts.title);
    if (opts.label) node.setAttribute("data-label", opts.label);
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function nvdLink(cveId) {
    const text = String(cveId || "");
    if (!CVE_RE.test(text)) return document.createTextNode(text || "—");
    const link = el("a", { text });
    link.href = NVD_DETAIL + text; // 형식을 확인한 CVE ID만 붙인다
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    return link;
  }

  function badge(text, cls, title) {
    return el("span", { cls: "badge " + cls, text, title });
  }

  function priorityBadge(priority) {
    return badge(PRIORITY_LABEL[priority] || String(priority), "p-" + (PRIORITY_LABEL[priority] ? priority : "unscored"));
  }

  function statusBadge(status) {
    return badge(STATUS_LABEL[status] || String(status), "s-" + (STATUS_LABEL[status] ? status : "review"));
  }

  // 휴대폰 폭에서 칸이 "라벨 | 값" 두 칸 격자가 되므로, 자식이 여럿인 칸은 값 쪽 상자 하나로 묶는다.
  function wrapCells(row) {
    for (const td of row.children) {
      if (td.childNodes.length > 1) {
        const box = el("div", { cls: "cv" });
        box.append(...td.childNodes);
        td.append(box);
      }
    }
    return row;
  }

  function headerRow(table, labels, numeric) {
    const thead = el("thead");
    const row = el("tr");
    labels.forEach((label, index) => row.append(el("th", { text: label, cls: numeric && numeric.includes(index) ? "num" : "" })));
    thead.append(row);
    table.append(thead);
  }

  // ------------------------------------------------------------------ 시간(한국 시간)

  const KST_PARTS = new Intl.DateTimeFormat("ko-KR", {
    timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  });

  function parts(iso) {
    if (!iso) return null;
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return null;
    const out = {};
    for (const part of KST_PARTS.formatToParts(date)) out[part.type] = part.value;
    return out;
  }

  function kst(iso) {
    const p = parts(iso);
    return p ? `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}` : "—";
  }

  function kstDay(iso) {
    const p = parts(iso);
    return p ? `${p.year}-${p.month}-${p.day}` : null;
  }

  function duration(seconds) {
    if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return "—";
    const minutes = Math.round(seconds / 60);
    if (Math.abs(minutes) < 60) return `${minutes}분`;
    const hours = Math.floor(minutes / 60);
    return `${hours}시간 ${minutes % 60}분`;
  }

  function number(value, digits) {
    return value === null || value === undefined || !Number.isFinite(value) ? "—" : value.toFixed(digits);
  }

  // ------------------------------------------------------------------ 데이터

  async function loadJson(name) {
    const response = await fetch("data/" + name, { cache: "no-store" });
    if (!response.ok) throw new Error(`${name}: HTTP ${response.status}`);
    return response.json();
  }

  function items() {
    return Array.isArray(state.board && state.board.items) ? state.board.items : [];
  }

  function assets() {
    const list = Array.isArray(state.board && state.board.assets) ? state.board.assets.slice() : [];
    const known = new Set(list.map((asset) => asset.id));
    for (const item of items()) {
      const asset = item.asset || {};
      if (asset.id && !known.has(asset.id)) {
        known.add(asset.id);
        list.push(asset); // assets.yaml에서 빠졌지만 기록이 남은 자산
      }
    }
    return list;
  }

  function isNewSinceBaseline(item) {
    const baseline = state.board && state.board.baseline_at;
    return Boolean(item.first_seen && baseline && new Date(item.first_seen) > new Date(baseline));
  }

  function sortItems(list) {
    const rank = (item) => [
      PRIORITIES.indexOf(item.priority),
      item.status === "confirmed" ? 0 : 1,
      -(item.epss || 0),
      -(item.cvss || 0),
      String(item.cve_id),
      String(item.asset && item.asset.id),
    ];
    return list.slice().sort((a, b) => {
      const ra = rank(a);
      const rb = rank(b);
      for (let i = 0; i < ra.length; i += 1) {
        if (ra[i] < rb[i]) return -1;
        if (ra[i] > rb[i]) return 1;
      }
      return 0;
    });
  }

  // ------------------------------------------------------------------ 개요

  function renderKpis() {
    const all = items();
    const confirmed = all.filter((item) => item.status === "confirmed").length;
    const review = all.length - confirmed;
    const urgent = all.filter((item) => item.priority === "urgent");
    const urgentConfirmed = urgent.filter((item) => item.status === "confirmed").length;
    const fresh = all.filter(isNewSinceBaseline).length;
    const notified = all.filter((item) => item.notified_at).length;
    const assetList = assets();
    const eol = assetList.filter((asset) => asset.eol).length;
    const ratio = all.length ? Math.round((confirmed / all.length) * 1000) / 10 : 0;

    const card = (label, value, note, cls) => el("div", { cls: "kpi " + (cls || "") },
      el("div", { cls: "label", text: label }),
      el("div", { cls: "value", text: value }),
      el("div", { cls: "note", text: note }));

    $("kpis").replaceChildren(
      card("감시 자산", `${assetList.length}개`, `지원 종료 ${eol}개 포함`),
      card("매칭", `${all.length}건`, `확정 ${confirmed} · 확인 필요 ${review}`),
      card("긴급 확정", `${urgentConfirmed}건`, `긴급 전체 ${urgent.length}건 중`, "urgent"),
      card("기준선 이후 신규", `${fresh}건`, `알림 ${notified}건`),
      card("확정 비율", `${ratio}%`, `확정 ${confirmed} / 전체 ${all.length}`),
    );
  }

  function renderHeatmap() {
    const table = $("heatmap");
    table.replaceChildren();
    headerRow(table, ["자산", ...PRIORITIES.map((p) => PRIORITY_LABEL[p]), "합계"], [1, 2, 3, 4, 5, 6]);

    const counts = new Map();
    let max = 0;
    for (const item of items()) {
      const key = `${item.asset && item.asset.id}|${item.priority}`;
      const cell = counts.get(key) || { total: 0, confirmed: 0 };
      cell.total += 1;
      if (item.status === "confirmed") cell.confirmed += 1;
      counts.set(key, cell);
      max = Math.max(max, cell.total);
    }

    const tbody = el("tbody");
    const columnTotals = PRIORITIES.map(() => ({ total: 0, confirmed: 0 }));
    for (const asset of assets()) {
      const row = el("tr");
      row.append(el("td", {},
        el("div", { cls: "asset-name" }, asset.id, asset.eol ? " " : null, asset.eol ? badge("지원 종료", "eol") : null),
        el("div", { cls: "asset-ver", text: [asset.vendor, asset.product, asset.version].filter(Boolean).join(" ") })));
      let rowTotal = 0;
      PRIORITIES.forEach((priority, index) => {
        const cell = counts.get(`${asset.id}|${priority}`);
        if (!cell) {
          row.append(el("td", { cls: "zero", text: "·" }));
          return;
        }
        rowTotal += cell.total;
        columnTotals[index].total += cell.total;
        columnTotals[index].confirmed += cell.confirmed;
        const text = priority === "urgent" ? `${cell.total} (확정 ${cell.confirmed})` : String(cell.total);
        const button = el("button", { text, title: `${asset.id} · ${PRIORITY_LABEL[priority]} 목록 보기` });
        button.type = "button";
        button.addEventListener("click", () => openVulns({ priority, asset: asset.id }));
        const td = el("td", { cls: "cell" }, button);
        const alpha = 0.12 + 0.6 * (cell.total / (max || 1));
        td.style.backgroundColor = `rgba(${HEAT_RGB[priority]}, ${alpha.toFixed(2)})`;
        row.append(td);
      });
      row.append(el("td", { cls: "num", text: rowTotal || "·" }));
      tbody.append(row);
    }
    table.append(tbody);

    const foot = el("tfoot");
    const totalRow = el("tr");
    totalRow.append(el("td", { text: "합계" }));
    columnTotals.forEach((total, index) => totalRow.append(el("td", {
      cls: "num",
      text: PRIORITIES[index] === "urgent" ? `${total.total} (확정 ${total.confirmed})` : total.total,
    })));
    totalRow.append(el("td", { cls: "num", text: items().length }));
    foot.append(totalRow);
    table.append(foot);
  }

  function renderDistribution() {
    const box = $("dist");
    box.replaceChildren();
    const rows = PRIORITIES.map((priority) => {
      const list = items().filter((item) => item.priority === priority);
      const confirmed = list.filter((item) => item.status === "confirmed").length;
      return { priority, confirmed, review: list.length - confirmed, total: list.length };
    });
    const max = Math.max(1, ...rows.map((row) => row.total));
    for (const row of rows) {
      const bar = el("div", { cls: "bar", title: `확정 ${row.confirmed}, 확인 필요 ${row.review}` });
      const solid = el("div", { cls: "seg c-" + row.priority });
      solid.style.width = `${(row.confirmed / max) * 100}%`;
      const light = el("div", { cls: "seg review c-" + row.priority });
      light.style.width = `${(row.review / max) * 100}%`;
      bar.append(solid, light);
      box.append(el("div", { cls: "dist-row" },
        priorityBadge(row.priority),
        bar,
        el("span", { cls: "nums", text: `${row.total} (확정 ${row.confirmed} · 확인 필요 ${row.review})` })));
    }
  }

  function renderDaily() {
    const box = $("daily");
    box.replaceChildren();
    const end = new Date((state.board && state.board.generated_at) || Date.now());
    const days = [];
    for (let i = DAYS - 1; i >= 0; i -= 1) days.push(kstDay(new Date(end.getTime() - i * 86400000).toISOString()));
    const fresh = new Map(days.map((day) => [day, 0]));
    const alerts = new Map(days.map((day) => [day, 0]));
    for (const item of items()) {
      if (isNewSinceBaseline(item)) {
        const day = kstDay(item.first_seen);
        if (fresh.has(day)) fresh.set(day, fresh.get(day) + 1);
      }
      if (item.notified_at) {
        const day = kstDay(item.notified_at);
        if (alerts.has(day)) alerts.set(day, alerts.get(day) + 1);
      }
    }
    const max = Math.max(1, ...fresh.values(), ...alerts.values());
    for (const day of days) {
      const bars = el("div", { cls: "bars" });
      for (const [kind, map, label] of [["new", fresh, "신규 매칭"], ["alert", alerts, "알림"]]) {
        const value = map.get(day);
        const bar = el("div", { cls: `b ${value ? kind : "zero"}`, title: `${day} ${label} ${value}건` });
        bar.style.height = `${(value / max) * 100}%`;
        if (value) bar.append(el("span", { cls: "v", text: value }));
        bars.append(bar);
      }
      box.append(el("div", { cls: "day" }, bars, el("div", { cls: "d", text: day.slice(5) })));
    }
  }

  function runResultBadge(run) {
    if (run.result === "success") return badge(run.baseline ? "성공(기준선)" : "성공", run.baseline ? "base" : "ok");
    return badge(run.error ? `실패: ${run.error}` : "실패", "fail");
  }

  function runList() {
    return Array.isArray(state.runs && state.runs.runs) ? state.runs.runs.slice().reverse() : [];
  }

  function renderSchedule() {
    const box = $("schedule");
    box.replaceChildren();
    const summary = state.runs && state.runs.schedule_summary;
    if (!summary) {
      box.append(el("p", { cls: "muted", text: state.runs ? "아직 예약 실행 기록이 없다." : "실행 기록(runs.json)을 불러오지 못했다." }));
    } else {
      const item = (label, value, warn) => el("div", { cls: "item" + (warn ? " warn" : "") },
        el("div", { cls: "label", text: label }), el("div", { cls: "value", text: value }));
      box.append(
        el("div", { cls: "sched" },
          item("예정", `${summary.expected}회`),
          item("실행", `${summary.observed}회`),
          item("누락", `${summary.missed}회`, summary.missed > 0),
          item("평균 지연", duration(summary.average_delay_seconds), summary.average_delay_seconds > 1800),
          item("최대 지연", duration(summary.max_delay_seconds))),
        el("p", { cls: "missed", text: `cron ${summary.schedule}(UTC) · ${kst(summary.since)}부터 집계` }));
      if (Array.isArray(summary.missed_slots) && summary.missed_slots.length) {
        box.append(el("p", { cls: "missed", text: "누락된 예정 시각: " + summary.missed_slots.map(kst).join(", ") }));
      }
    }

    const table = $("recent-runs");
    table.replaceChildren();
    headerRow(table, ["번호", "방식", "시작", "지연", "신규", "알림", "결과"], [0, 3, 4, 5]);
    const tbody = el("tbody");
    const recent = runList().slice(0, 10);
    for (const run of recent) {
      tbody.append(el("tr", {},
        el("td", { cls: "num", text: run.number === null || run.number === undefined ? "—" : `#${run.number}` }),
        el("td", { text: TRIGGER_LABEL[run.trigger] || run.trigger || "—" }),
        el("td", { cls: "nowrap", text: kst(run.started_at) }),
        el("td", { cls: "num", text: duration(run.delay_seconds) }),
        el("td", { cls: "num", text: run.baseline ? "기준선" : (run.new_matches ?? "—") }),
        el("td", { cls: "num", text: run.alerts_sent ?? "—" }),
        el("td", {}, runResultBadge(run))));
    }
    if (!recent.length) tbody.append(el("tr", {}, el("td", { cls: "empty", text: "기록 없음" })));
    table.append(tbody);
  }

  function renderRules() {
    const table = $("rules");
    table.replaceChildren();
    headerRow(table, ["우선순위", "확정", "확인 필요"]);
    const rules = (state.board && state.board.rules) || {};
    const tbody = el("tbody");
    for (const priority of PRIORITIES) {
      const allowed = Array.isArray(rules[priority]) ? rules[priority] : [];
      const row = el("tr", {}, el("td", {}, priorityBadge(priority)));
      for (const status of STATUSES) {
        row.append(el("td", { cls: allowed.includes(status) ? "" : "muted", text: allowed.includes(status) ? "알림" : "알리지 않음" }));
      }
      tbody.append(row);
    }
    table.append(tbody);
    const days = state.board && state.board.unscored_max_age_days;
    $("rules-note").textContent =
      `평가 전(EPSS·CVSS 모두 없음)은 게시 ${days ?? "?"}일 이내면 보류하고, 지나면 낮음으로 처리한다. ` +
      "같은 (CVE, 자산)은 등급이 오르거나 확인 필요가 확정으로 바뀔 때만 다시 알린다. 확인 필요는 알림에 눈에 띄게 표시한다.";
  }

  // ------------------------------------------------------------------ 취약점 목록

  function setupFilters() {
    const priority = $("f-priority");
    priority.replaceChildren(el("option", { text: "전체" }));
    priority.firstChild.value = "";
    for (const p of PRIORITIES) {
      const option = el("option", { text: PRIORITY_LABEL[p] });
      option.value = p;
      priority.append(option);
    }
    const asset = $("f-asset");
    asset.replaceChildren(el("option", { text: "전체" }));
    asset.firstChild.value = "";
    for (const a of assets()) {
      const option = el("option", { text: [a.id, a.product, a.version].filter(Boolean).join(" · ") });
      option.value = a.id;
      asset.append(option);
    }
    priority.addEventListener("change", () => { state.filters.priority = priority.value; renderVulns(); });
    asset.addEventListener("change", () => { state.filters.asset = asset.value; renderVulns(); });
    $("f-search").addEventListener("input", (event) => { state.filters.search = event.target.value; renderVulns(); });
    $("f-hide-review").addEventListener("change", (event) => { state.filters.hideReview = event.target.checked; renderVulns(); });
  }

  function syncFilterControls() {
    $("f-priority").value = state.filters.priority;
    $("f-asset").value = state.filters.asset;
    $("f-search").value = state.filters.search;
    $("f-hide-review").checked = state.filters.hideReview;
  }

  function renderVulns() {
    const f = state.filters;
    const query = f.search.trim().toLowerCase();
    const list = sortItems(items()).filter((item) =>
      (!f.priority || item.priority === f.priority) &&
      (!f.asset || (item.asset && item.asset.id === f.asset)) &&
      (!f.hideReview || item.status !== "review") &&
      (!query || String(item.cve_id).toLowerCase().includes(query) || String(item.title || "").toLowerCase().includes(query)));
    $("f-count").textContent = `${list.length}건 표시 / 전체 ${items().length}건`;

    const table = $("vulns");
    table.className = "list vulns stack";
    table.replaceChildren();
    const labels = ["우선순위", "CVE", "자산", "매칭", "근거", "KEV", "EPSS", "CVSS", "제목", "처음 발견", "마지막 확인", "알림"];
    headerRow(table, labels, [6, 7]);
    const tbody = el("tbody");
    for (const item of list) {
      const asset = item.asset || {};
      const kevCell = el("td", { cls: "nowrap", label: "KEV" });
      if (item.in_kev) kevCell.append(badge("KEV", "kev"));
      if (item.ransomware) kevCell.append(" ", badge("랜섬웨어", "ransom", "랜섬웨어 캠페인 사용 Known"));
      if (!item.in_kev && !item.ransomware) kevCell.append(el("span", { cls: "muted", text: item.in_kev === false ? "미포함" : "—" }));

      const cveCell = el("td", { cls: "cve nowrap", label: "CVE" }, nvdLink(item.cve_id));
      if (item.current === false) cveCell.append(" ", badge("이전 기록", "old", "이번 실행에서는 매칭되지 않았다(NVD 수정분에만 있던 CVE 등). 마지막으로 본 내용"));

      tbody.append(wrapCells(el("tr", {},
        el("td", { label: "우선순위" }, priorityBadge(item.priority)),
        cveCell,
        el("td", { label: "자산" },
          el("div", { cls: "nowrap", text: asset.id || "—" }),
          el("div", { cls: "small muted", text: [asset.product, asset.version].filter(Boolean).join(" ") }),
          asset.eol ? badge("지원 종료", "eol") : null),
        el("td", { label: "매칭" }, statusBadge(item.status)),
        el("td", { cls: "evidence", label: "근거" },
          el("span", { cls: "basis", text: BASIS_LABEL[item.basis] || (item.basis ? String(item.basis) : "—") }),
          item.evidence ? String(item.evidence) : null),
        kevCell,
        el("td", { cls: "num", label: "EPSS", text: number(item.epss, 3) }),
        el("td", { cls: "num", label: "CVSS", text: number(item.cvss, 1) }),
        el("td", { cls: "title", label: "제목", text: item.title || "—" }),
        el("td", { cls: "nowrap", label: "처음 발견", text: kst(item.first_seen) }),
        el("td", { cls: "nowrap", label: "마지막 확인", text: kst(item.last_seen) }),
        el("td", { cls: "nowrap", label: "알림", text: item.notified_at ? kst(item.notified_at) : "—" }))));
    }
    if (!list.length) tbody.append(el("tr", {}, el("td", { cls: "empty", text: "조건에 맞는 매칭이 없다." })));
    table.append(tbody);
  }

  function openVulns(filters) {
    Object.assign(state.filters, { priority: "", asset: "", search: "", hideReview: false }, filters);
    syncFilterControls();
    renderVulns();
    location.hash = "#vulns";
  }

  // ------------------------------------------------------------------ 실행 기록

  function renderRuns() {
    const table = $("runs");
    table.className = "list runs stack";
    table.replaceChildren();
    const labels = ["번호", "방식", "예정 시각", "시작", "종료", "지연", "수집 KEV/NVD/재조회", "매칭", "신규", "재알림", "알림 전송", "결과"];
    headerRow(table, labels, [0, 5, 7, 8, 9, 10]);
    const tbody = el("tbody");
    for (const run of runList()) {
      const c = run.collected || {};
      const sent = run.alerts_sent === null || run.alerts_sent === undefined
        ? "—" : `${run.alerts_sent}건 (메시지 ${run.messages_sent ?? 0})`;
      tbody.append(el("tr", {},
        el("td", { cls: "num", label: "번호", text: run.number === null || run.number === undefined ? "—" : `#${run.number}` }),
        el("td", { label: "방식", text: TRIGGER_LABEL[run.trigger] || run.trigger || "—" }),
        el("td", { cls: "nowrap", label: "예정 시각", text: run.scheduled_for ? kst(run.scheduled_for) : "—" }),
        el("td", { cls: "nowrap", label: "시작", text: kst(run.started_at) }),
        el("td", { cls: "nowrap", label: "종료", text: kst(run.finished_at) }),
        el("td", { cls: "num", label: "지연", text: duration(run.delay_seconds) }),
        el("td", { cls: "nowrap", label: "수집", text: [c.kev, c.nvd, c.requeried].map((v) => v ?? "—").join(" / ") }),
        el("td", { cls: "num", label: "매칭", text: run.matches ?? "—" }),
        el("td", { cls: "num", label: "신규", text: run.baseline ? "기준선" : (run.new_matches ?? "—") }),
        el("td", { cls: "num", label: "재알림", text: run.realerts ?? "—" }),
        el("td", { cls: "num", label: "알림 전송", text: sent }),
        el("td", { label: "결과" }, runResultBadge(run))));
    }
    if (!tbody.childElementCount) tbody.append(el("tr", {}, el("td", { cls: "empty", text: "실행 기록 없음" })));
    table.append(tbody);
  }

  // ------------------------------------------------------------------ 탭

  const TABS = ["overview", "vulns", "runs", "llm"];

  function showTab() {
    const name = TABS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "overview";
    for (const tab of TABS) {
      const selected = tab === name;
      $("tab-" + tab).setAttribute("aria-selected", String(selected));
      $("panel-" + tab).hidden = !selected;
    }
  }

  function setupTabs() {
    for (const tab of TABS) {
      $("tab-" + tab).addEventListener("click", () => { location.hash = "#" + tab; });
    }
    window.addEventListener("hashchange", showTab);
    showTab();
  }

  // ------------------------------------------------------------------ 시작

  async function start() {
    setupTabs();
    const meta = $("meta");
    const [board, runs] = await Promise.allSettled([loadJson("dashboard.json"), loadJson("runs.json")]);
    if (board.status !== "fulfilled") {
      meta.textContent = "데이터를 불러오지 못했다: " + (board.reason && board.reason.message ? board.reason.message : "알 수 없는 오류");
      meta.classList.add("error");
      return;
    }
    state.board = board.value;
    state.runs = runs.status === "fulfilled" ? runs.value : null;
    meta.textContent = `데이터 생성 ${kst(state.board.generated_at)} (KST)` +
      (state.board.baseline_at ? ` · 기준선 ${kst(state.board.baseline_at)}` : "");

    renderKpis();
    renderHeatmap();
    renderDistribution();
    renderDaily();
    renderSchedule();
    renderRules();
    setupFilters();
    renderVulns();
    renderRuns();
  }

  document.addEventListener("DOMContentLoaded", start);
})();
