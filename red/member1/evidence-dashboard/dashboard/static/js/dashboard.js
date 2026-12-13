import {
  getRuns, getRun, request, runPath,
  getScenarios, launchRun, streamRun, saveDownload,
} from "./api.js";

const $ = id => document.getElementById(id);
const day = 86400000;
const pageSize = 10;
const outcomeColors = { success: "success", failed: "failed", timeout: "timeout", other: "other" };
const number = new Intl.NumberFormat();
const percent = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 });
const stamp = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium", timeZone: "UTC" });
const shortDate = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
const clockTime = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "UTC" });
const localTime = new Intl.DateTimeFormat(undefined, { timeStyle: "short" });
const state = {
  runs: null, error: "", fetching: false, route: "", order: "time", direction: -1, page: 0,
  refreshPending: false,
  bucket: null, detail: null, detailPage: 0, detailRequest: null, opener: null,
};

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function humanize(value) {
  return value.replace(/[_-]+/g, " ").replace(/^./, first => first.toUpperCase());
}

function badge(value) {
  const element = node("span", humanize(value), "status-tag");
  element.dataset.status = value;
  return element;
}

function emptyRow(text, columns) {
  const row = node("tr");
  const cell = node("td", text, "empty");
  cell.colSpan = columns;
  row.append(cell);
  return row;
}

function options(select, values) {
  const previous = select.value;
  select.replaceChildren(select.options[0], ...values.map(value => new Option(humanize(value), value)));
  select.value = values.includes(previous) ? previous : "";
}

function unique(items) {
  return [...new Set(items)].sort();
}

function route() {
  if (location.hash === "#main" && state.route) return;
  const next = location.hash === "#runs" ? "runs" : "overview";
  if (next === state.route) return;
  const initial = !state.route;
  state.route = next;
  state.page = 0;
  state.bucket = null;
  const history = next === "runs";
  $("launch-panel").hidden = history;
  $("status").value = $("search").value = "";
  $("overview-metrics").hidden = history;
  $("table-filters").hidden = !history;
  $("run-pagination").hidden = !history;
  $("all-runs").hidden = history;
  $("page-title").textContent = history ? "Run history" : "Run overview";
  $("page-description").textContent = history
    ? "Search recorded runs, inspect event details, and download logs."
    : "Review recorded lab activity and inspect individual runs.";
  $("breadcrumb").textContent = history ? "Run history" : "Overview";
  $("table-title").textContent = history ? "Run records" : "Recent runs";
  $("table-description").textContent = history
    ? "Select Inspect to open a run and review its events."
    : "Up to five runs by first recorded event. Open Run history to see all records.";
  document.title = `${$("page-title").textContent} | CyberSentinel AI`;
  document.querySelectorAll("[data-route]").forEach(link => {
    if (link.dataset.route === next) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  render();
  if (!initial && location.hash !== "#main") {
    $("main").focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
}

function dateBounds() {
  const range = $("range").value;
  $("start-label").hidden = $("end-label").hidden = range !== "custom";
  if (range === "all") return [-Infinity, Infinity];
  if (range === "custom") {
    const start = $("start").valueAsNumber;
    const end = $("end").valueAsNumber;
    return [Number.isFinite(start) ? start : -Infinity, Number.isFinite(end) ? end + day : Infinity];
  }
  const tomorrow = Math.floor(Date.now() / day) * day + day;
  return [tomorrow - Number(range) * day, tomorrow];
}

function render() {
  const [start, end] = dateBounds();
  const invalid = start >= end || ($("range").value === "custom" &&
    $("start").valueAsNumber > $("end").valueAsNumber);
  const scenario = $("scenario").value;
  const runs = state.runs ?? [];
  const selected = invalid ? [] : runs.filter(run =>
    (!scenario || run.scenario === scenario) &&
    ((start === -Infinity && end === Infinity) || (run.first !== null && run.first >= start && run.first < end)));
  $("filter-error").hidden = !invalid;
  $("filter-error").textContent = invalid ? "The start date must be on or before the end date." : "";
  const notices = [];
  if (state.error) notices.push(state.error + (state.runs ? " Showing the last successful refresh." : ""));
  const unavailable = selected.filter(run => !run.outcomes).length;
  if (unavailable) notices.push(`Event totals are unavailable for ${number.format(unavailable)} ${unavailable === 1 ? "run" : "runs"}. Event metrics use readable logs only.`);
  $("notice").textContent = notices.join(" ");
  $("notice").hidden = !notices.length;
  if (state.route === "overview") {
    renderMetrics(selected, invalid);
    renderActivity(selected, invalid);
  }
  renderRuns(selected, invalid);
}

function datasetMessage(invalid, empty) {
  if (invalid) return "Choose a valid date range.";
  if (state.runs === null) return state.error ? "Run data is unavailable. Use Refresh to retry." : "Loading run data…";
  return empty;
}

function renderMetrics(runs, invalid) {
  const totals = { success: 0, failed: 0, timeout: 0, other: 0 };
  for (const run of runs) {
    for (const [key, value] of Object.entries(run.outcomes ?? {})) totals[key] += value;
  }
  const known = state.runs !== null && !invalid;
  const hasLogs = runs.length === 0 || runs.some(run => run.outcomes);
  const total = Object.values(totals).reduce((sum, value) => sum + value, 0);
  $("run-count").textContent = known ? number.format(runs.length) : "—";
  $("event-count").textContent = known && hasLogs ? number.format(total) : "—";
  $("failed-count").textContent = known && hasLogs ? number.format(totals.failed) : "—";
  $("failure-rate").textContent = known && total ? percent.format(totals.failed / total) : "—";

  const root = $("outcomes");
  root.setAttribute("aria-busy", String(state.runs === null && !state.error));
  if (!total) {
    root.replaceChildren(node("p", datasetMessage(invalid, "No recorded outcomes for this selection."), "empty"));
    return;
  }
  const legend = node("ul", undefined, "legend");
  const segments = [];
  let start = 0;
  for (const [status, value] of Object.entries(totals)) {
    const share = value / total;
    const color = `var(--${outcomeColors[status]})`;
    if (value > 0) segments.push(`${color} ${start * 100}% ${(start + share) * 100}%`);
    start += share;
    const entry = node("li");
    const dot = node("i", undefined, "legend-dot");
    dot.style.background = color;
    dot.setAttribute("aria-hidden", "true");
    entry.append(dot, node("span", humanize(status)), node("strong", percent.format(share)),
      node("span", `${number.format(value)} ${value === 1 ? "event" : "events"}`, "legend-count"));
    legend.append(entry);
  }
  const donut = node("div", undefined, "donut");
  donut.style.background = `conic-gradient(${segments.join(", ")})`;
  const center = node("div");
  center.append(node("strong", number.format(total)), node("span", "events"));
  donut.append(center);
  const layout = node("div", undefined, "outcome-layout");
  layout.append(donut, legend);
  root.replaceChildren(layout);
}

function chartBuckets(runs) {
  const times = runs.map(run => run.first);
  const earliest = times.reduce((min, time) => Math.min(min, time), Infinity);
  const latest = times.reduce((max, time) => Math.max(max, time), -Infinity);
  const intraday = Math.floor(earliest / day) === Math.floor(latest / day);
  const unit = intraday ? 60000 : day;
  const first = Math.floor(earliest / unit) * unit;
  const last = Math.floor(latest / unit) * unit;
  const span = (last - first) / unit + 1;
  const step = Math.ceil(span / 7) * unit;
  const counts = Array(Math.ceil(span * unit / step)).fill(0);
  for (const time of times) counts[Math.floor((time - first) / step)] += 1;
  return counts.map((count, index) => ({
    start: first + index * step, end: first + (index + 1) * step, count, intraday,
  }));
}

function bucketLabel(bucket) {
  if (bucket.intraday) return clockTime.format(bucket.start);
  const from = shortDate.format(bucket.start);
  return bucket.end - bucket.start > day ? `${from} – ${shortDate.format(bucket.end - day)}` : from;
}

function renderActivity(runs, invalid) {
  const root = $("activity");
  root.setAttribute("aria-busy", String(state.runs === null && !state.error));
  const dated = runs.filter(run => run.first !== null);
  if (!dated.length) {
    root.replaceChildren(node("p", datasetMessage(invalid, "No runs with event timestamps in this selection."), "empty"));
    return;
  }
  const buckets = chartBuckets(dated);
  const peak = Math.max(...buckets.map(bucket => bucket.count));
  const tick = Math.max(1, Math.ceil(peak / 4));
  const top = Math.ceil(peak / tick) * tick;
  const chart = node("div", undefined, "activity-chart");
  chart.style.setProperty("--columns", buckets.length);
  chart.style.setProperty("--grid-step", `${100 * tick / top}%`);
  const axis = node("div", undefined, "axis");
  axis.setAttribute("aria-hidden", "true");
  for (let value = top; value >= 0; value -= tick) axis.append(node("span", number.format(value)));
  const plot = node("div", undefined, "plot");
  const labels = node("div", undefined, "plot-labels");
  labels.setAttribute("aria-hidden", "true");
  const defaultDescription = () => state.bucket
    ? `Recent runs filtered to ${bucketLabel(state.bucket)}. Select again to clear.`
    : "Select a bar to filter recent runs.";
  const readout = node("p", defaultDescription(), "chart-readout");
  const updatePressed = () => plot.querySelectorAll("button").forEach((button, index) =>
    button.setAttribute("aria-pressed", String(state.bucket?.start === buckets[index].start)));
  for (const bucket of buckets) {
    const label = bucketLabel(bucket);
    const interval = bucket.intraday
      ? `${shortDate.format(bucket.start)} ${label}–${clockTime.format(bucket.end)}`
      : label;
    const text = `${interval} UTC · ${number.format(bucket.count)} ${bucket.count === 1 ? "run" : "runs"}`;
    const slot = node("div", undefined, "bar-slot");
    const bar = node("button", undefined, bucket.count ? "bar" : "bar zero");
    bar.type = "button";
    bar.disabled = bucket.count === 0;
    bar.title = text;
    bar.setAttribute("aria-label", text);
    bar.style.setProperty("--height", `${100 * bucket.count / top}%`);
    bar.addEventListener("pointerenter", () => { readout.textContent = text; });
    bar.addEventListener("pointerleave", () => { readout.textContent = defaultDescription(); });
    bar.addEventListener("focus", () => { readout.textContent = text; });
    bar.addEventListener("blur", () => { readout.textContent = defaultDescription(); });
    bar.addEventListener("click", () => {
      state.bucket = state.bucket?.start === bucket.start ? null : bucket;
      updatePressed();
      readout.textContent = defaultDescription();
      renderRuns(runs, invalid);
    });
    slot.append(bar);
    plot.append(slot);
    labels.append(node("span", label));
  }
  updatePressed();
  chart.append(axis, plot, labels);
  root.replaceChildren(chart, readout);
}

function orderedRuns(rows) {
  const field = state.order === "time" ? "first" : "count";
  return [...rows].sort((a, b) => {
    if (a[field] === null && b[field] !== null) return 1;
    if (b[field] === null && a[field] !== null) return -1;
    return state.direction * (a[field] - b[field]) || a.id.localeCompare(b.id);
  });
}

function renderRuns(runs, invalid) {
  const history = state.route === "runs";
  const status = $("status").value;
  const query = $("search").value.trim().toLocaleLowerCase();
  const matching = runs.filter(run => {
    if (history) {
      return (!status || run.status === status) &&
        `${run.id} ${run.scenario} ${humanize(run.scenario)}`.toLocaleLowerCase().includes(query);
    }
    return !state.bucket || (run.first !== null && run.first >= state.bucket.start && run.first < state.bucket.end);
  });
  const limit = history ? pageSize : 5;
  const candidates = history ? matching : [...matching]
    .sort((a, b) => (b.first ?? -Infinity) - (a.first ?? -Infinity) || a.id.localeCompare(b.id))
    .slice(0, limit);
  const sorted = orderedRuns(candidates);
  state.page = Math.min(state.page, Math.max(0, Math.ceil(sorted.length / limit) - 1));
  const first = history ? state.page * limit : 0;
  const shown = sorted.slice(first, first + limit);
  $("prev").disabled = first === 0;
  $("next").disabled = first + limit >= sorted.length;
  $("row-count").textContent = shown.length
    ? `${number.format(first + 1)}–${number.format(first + shown.length)} of ${number.format(matching.length)} runs` : "";
  document.querySelectorAll("[data-column]").forEach(heading => {
    const active = heading.dataset.column === state.order;
    if (active) heading.setAttribute("aria-sort", state.direction === 1 ? "ascending" : "descending");
    else heading.removeAttribute("aria-sort");
    let marker = heading.querySelector("span");
    if (!marker) {
      marker = node("span");
      marker.setAttribute("aria-hidden", "true");
      heading.firstElementChild.append(marker);
    }
    marker.textContent = active ? (state.direction === 1 ? "↑" : "↓") : "↕";
  });
  const body = $("runs-body");
  if (!shown.length) {
    body.replaceChildren(emptyRow(datasetMessage(invalid, state.runs?.length
      ? "No runs match the selected filters." : "No runs have been recorded."), 6));
    return;
  }
  body.replaceChildren(...shown.map(run => {
    const row = node("tr");
    const action = node("button", "Inspect", "row-action");
    action.type = "button";
    action.setAttribute("aria-label", `Inspect ${run.id}`);
    action.dataset.runId = run.id;
    action.addEventListener("click", () => openRun(run.id, action));
    const statusCell = node("td");
    statusCell.append(badge(run.status));
    const actionCell = node("td");
    actionCell.append(action);
    row.append(node("td", run.id, "mono"), node("td", humanize(run.scenario)), statusCell,
      node("td", run.first === null ? "—" : stamp.format(run.first)),
      node("td", run.count === null ? "—" : number.format(run.count), "numeric"), actionCell);
    return row;
  }));
}
const eventFields = {
  event_id: "Event ID", run_id: "Run ID", timestamp: "Original timestamp", scenario: "Scenario",
  source_ip: "Source IP", dest_ip: "Destination IP", dest_port: "Destination port",
  protocol: "Protocol", event_type: "Event type", status: "Outcome", payload_size: "Payload (bytes)",
  duration_ms: "Duration (ms)", label: "Lab ground truth", schema_version: "Schema version",
};

function eventValue(value) {
  return typeof value === "string" || Number.isFinite(value) ? String(value) : "—";
}

function outcome(event) {
  return ["success", "failed", "timeout"].includes(event.status) ? event.status : "other";
}

function destination(event) {
  if (typeof event.dest_ip !== "string" || !event.dest_ip) return "—";
  const host = event.dest_ip.includes(":") ? `[${event.dest_ip}]` : event.dest_ip;
  return Number.isInteger(event.dest_port) ? `${host}:${event.dest_port}` : host;
}

function renderEvents() {
  if (!state.detail) return;
  const query = $("event-search").value.trim().toLocaleLowerCase();
  const status = $("event-outcome").value;
  const matches = state.detail.events.filter(event =>
    (!status || outcome(event) === status) &&
    [event.event_id, event.event_type, event.source_ip, destination(event)]
      .some(value => typeof value === "string" && value.toLocaleLowerCase().includes(query)));
  state.detailPage = Math.min(state.detailPage, Math.max(0, Math.ceil(matches.length / pageSize) - 1));
  const start = state.detailPage * pageSize;
  const rows = matches.slice(start, start + pageSize).map(event => {
    const row = node("tr");
    const details = node("tr");
    details.hidden = true;
    const fields = node("dl", undefined, "event-fields");
    for (const [key, label] of Object.entries(eventFields)) {
      fields.append(node("dt", label), node("dd", eventValue(event[key])));
    }
    const detailCell = node("td");
    detailCell.colSpan = 6;
    detailCell.append(fields);
    details.append(detailCell);
    const action = node("button", "Fields", "row-action");
    action.type = "button";
    action.setAttribute("aria-expanded", "false");
    action.addEventListener("click", () => {
      details.hidden = !details.hidden;
      action.setAttribute("aria-expanded", String(!details.hidden));
      action.textContent = details.hidden ? "Fields" : "Hide fields";
    });
    const outcomeCell = node("td");
    outcomeCell.append(badge(outcome(event)));
    const actionCell = node("td");
    actionCell.append(action);
    const time = typeof event.timestamp === "string" ? Date.parse(event.timestamp) : NaN;
    row.append(node("td", Number.isFinite(time) ? stamp.format(time) : "—"),
      node("td", typeof event.event_type === "string" ? humanize(event.event_type) : "—"),
      node("td", destination(event), "mono"), outcomeCell,
      node("td", Number.isFinite(event.duration_ms) ? `${number.format(event.duration_ms)} ms` : "—", "numeric"),
      actionCell);
    return [row, details];
  });
  $("event-body").replaceChildren(...(rows.length ? rows.flat() : [emptyRow(
    state.detail.events.length ? "No events match the selected filters." : "This run has no recorded events.", 6)]));
  $("event-count-label").textContent = rows.length
    ? `${number.format(start + 1)}–${number.format(start + rows.length)} of ${number.format(matches.length)} events` : "";
  $("event-prev").disabled = start === 0;
  $("event-next").disabled = start + pageSize >= matches.length;
}

function evidenceUrl(id) {
  const url = new URL($("launched-evidence").dataset.workspace, location.href);
  url.searchParams.set("experiment", id);
  url.hash = "evidence-title";
  return url;
}

async function openRun(id, opener) {
  state.detailRequest?.abort();
  const controller = new AbortController();
  state.detailRequest = controller;
  state.opener = opener;
  state.detail = null;
  state.detailPage = 0;
  $("detail-id").textContent = id;
  $("detail-evidence").hidden = true;
  $("detail-data").hidden = true;
  $("detail-state").textContent = "Loading run details…";
  $("event-search").value = "";
  $("run-dialog").showModal();
  try {
    const detail = await getRun(id, controller.signal);
    if (controller.signal.aborted) return;
    state.detail = detail;
    const active = ["queued", "running", "analyzing"].includes(detail.status);
    $("detail-state").textContent = active ? "This run is in progress. Reopen its details to check for new events."
      : detail.status === "error" ? detail.error || "This run failed." : "";
    const first = Date.parse(detail.first_event_at);
    const last = Date.parse(detail.last_event_at);
    $("detail-summary").replaceChildren(badge(detail.status),
      node("span", `${number.format(detail.events.length)} recorded events`),
      node("span", Number.isFinite(first) ? `First event ${stamp.format(first)} UTC` : "First event time unavailable"),
      node("span", Number.isFinite(last) ? `Last event ${stamp.format(last)} UTC` : "Last event time unavailable"));
    $("detail-evidence").href = evidenceUrl(id);
    $("detail-evidence").hidden = active;
    $("event-outcome").value = "";
    options($("event-outcome"), unique(detail.events.map(outcome)));
    $("exports").hidden = !["archived", "complete", "error"].includes(detail.status) || detail.events.length === 0;
    $("detail-data").hidden = false;
    renderEvents();
  } catch (error) {
    if (error.name === "AbortError") return;
    $("detail-state").textContent = error.message;
    if (state.runs?.some(run => run.id === id && run.status === "unreadable")) {
      $("detail-evidence").href = evidenceUrl(id);
      $("detail-evidence").hidden = false;
    }
  }
}

async function download(button) {
  const id = state.detail?.run_id;
  if (!id) return;
  const format = button.dataset.export;
  const controller = state.detailRequest;
  button.disabled = true;
  $("detail-state").textContent = "Preparing download…";
  try {
    const blob = await request(`${runPath(id)}/export/${format}`, controller.signal, true);
    if (controller.signal.aborted) return;
    saveDownload(blob, `${id}_export.${format}`);
    $("detail-state").textContent = `${format.toUpperCase()} download started.`;
  } catch (error) {
    if (error.name !== "AbortError") $("detail-state").textContent = error.message;
  } finally {
    button.disabled = false;
  }
}

async function refresh() {
  if (state.fetching) return;
  state.fetching = true;
  $("refresh").disabled = true;
  $("connection").dataset.state = "loading";
  $("connection").textContent = "Refreshing";
  try {
    state.runs = await getRuns();
    state.error = "";
    options($("scenario"), unique(state.runs.map(run => run.scenario)));
    options($("status"), unique(state.runs.map(run => run.status)));
    state.bucket = null;
    $("connection").dataset.state = "ready";
    $("connection").textContent = "API reachable";
    $("updated").textContent = `Last refreshed at ${localTime.format(new Date())}`;
  } catch (error) {
    state.error = error.message;
    $("connection").dataset.state = "error";
    $("connection").textContent = "Refresh failed";
  } finally {
    state.fetching = false;
    $("refresh").disabled = false;
    render();
    if (state.refreshPending) {
      state.refreshPending = false;
      refresh();
    }
  }
}

function resetRuns() {
  state.page = 0;
  state.bucket = null;
  render();
}

for (const id of ["range", "start", "end", "scenario", "status"]) $(id).addEventListener("change", resetRuns);
$("search").addEventListener("input", resetRuns);
$("clear").addEventListener("click", () => {
  $("range").value = "all";
  for (const id of ["start", "end", "scenario", "status", "search"]) $(id).value = "";
  resetRuns();
});
for (const key of ["time", "count"]) {
  $(`sort-${key}`).addEventListener("click", () => {
    state.direction = state.order === key ? -state.direction : -1;
    state.order = key;
    state.page = 0;
    render();
  });
}
$("prev").addEventListener("click", () => { state.page -= 1; render(); });
$("next").addEventListener("click", () => { state.page += 1; render(); });
function resetEvents() {
  state.detailPage = 0;
  renderEvents();
}
$("event-search").addEventListener("input", resetEvents);
$("event-outcome").addEventListener("change", resetEvents);
$("event-prev").addEventListener("click", () => { state.detailPage -= 1; renderEvents(); });
$("event-next").addEventListener("click", () => { state.detailPage += 1; renderEvents(); });
$("run-dialog").addEventListener("close", () => {
  state.detailRequest?.abort();
  state.detail = null;
  const url = new URL(location.href);
  if (url.searchParams.has("run")) {
    url.searchParams.delete("run");
    history.replaceState(null, "", url);
  }
  const opener = state.opener?.isConnected ? state.opener :
    [...$("runs-body").querySelectorAll("button")].find(button => button.dataset.runId === $("detail-id").textContent);
  (opener ?? $("main")).focus({ preventScroll: true });
});
document.querySelectorAll("[data-export]").forEach(button =>
  button.addEventListener("click", () => download(button)));
$("refresh").addEventListener("click", () => {
  refresh();
  if (!launchState.scenarios) loadScenarios();
  if (launchState.disconnected) checkLaunchedRun();
});
window.addEventListener("hashchange", route);

// --- Launch panel ---------------------------------------------------------
const launchState = { scenarios: null, active: false, runId: null, seen: 0, total: 0, disconnected: false };

function scenarioDescription(key) {
  const spec = launchState.scenarios?.[key];
  $("launch-description").textContent = spec ? spec.description : "";
  if (spec) $("launch-n-events").value = spec.default_n_events;
}

async function loadScenarios() {
  try {
    launchState.scenarios = await getScenarios();
    const select = $("launch-scenario");
    select.replaceChildren(...Object.entries(launchState.scenarios).map(
      ([key, spec]) => new Option(spec.label, key)));
    if (launchState.scenarios.baseline) select.value = "baseline";
    scenarioDescription(select.value);
    setLaunchActive(false);
    $("launch-error").hidden = true;
  } catch (error) {
    $("launch-description").textContent = "Scenarios are unavailable. Use Refresh to retry.";
    $("launch-error").hidden = false;
    $("launch-error").textContent = error.message;
  }
}

function setLaunchActive(active) {
  launchState.active = active;
  $("launch-submit").disabled = $("launch-scenario").disabled = $("launch-n-events").disabled =
    active || !Object.keys(launchState.scenarios ?? {}).length;
}

function launchProgress() {
  const progress = Math.min(100, Math.round(100 * launchState.seen / launchState.total));
  $("progress-fill").style.width = `${progress}%`;
  $("progress-bar").setAttribute("aria-valuenow", String(progress));
  $("launch-live-count").textContent = `${launchState.seen} / ${launchState.total} requested events`;
}

function finishLaunch(status, error) {
  launchState.disconnected = false;
  $("launch-live-status").textContent = status === "archived" ? "Run archived"
    : status === "error" ? "Run failed" : "Run complete";
  $("launch-error").textContent = error || "";
  $("launch-error").hidden = !error;
  $("launched-evidence").href = evidenceUrl(launchState.runId);
  $("launched-evidence").hidden = false;
  setLaunchActive(false);
  if (state.fetching) state.refreshPending = true;
  else refresh();
}

async function checkLaunchedRun() {
  const id = launchState.runId;
  try {
    const detail = await getRun(id);
    if (!launchState.disconnected || launchState.runId !== id) return;
    launchState.seen = detail.events.length;
    launchProgress();
    if (["complete", "error", "archived"].includes(detail.status)) {
      finishLaunch(detail.status, detail.error);
      return;
    }
    $("launch-live-status").textContent = "Run is still in progress. Use Refresh to check again.";
  } catch (error) {
    if (!launchState.disconnected || launchState.runId !== id) return;
    if (error.status === 404) {
      launchState.disconnected = false;
      $("launch-live-status").textContent = "The server could not find this run.";
      $("launch-result").hidden = true;
      setLaunchActive(false);
      return;
    }
    $("launch-live-status").textContent = "Run status unavailable. Use Refresh to check again.";
  }
}

$("inspect-launched-run").addEventListener("click", event => openRun(launchState.runId, event.currentTarget));

function feedLine(event) {
  const li = node("li", `${event.event_type ?? "event"} -> ${event.dest_ip ?? ""}:${event.dest_port ?? ""} (${event.status ?? "?"})`);
  li.dataset.status = ["success", "failed", "timeout"].includes(event.status) ? event.status : "other";
  const feed = $("launch-feed");
  feed.append(li);
  while (feed.childElementCount > 30) feed.firstElementChild.remove();
}

$("launch-scenario").addEventListener("change", (event) => scenarioDescription(event.target.value));

$("launch-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (launchState.active) return;
  $("launch-error").hidden = true;
  const scenario = $("launch-scenario").value;
  const spec = launchState.scenarios?.[scenario];
  if (!spec) return;
  const n_events = Number($("launch-n-events").value);
  if (!window.confirm(`Start ${spec.label} on the disposable target ${spec.target} with ${n_events} events?`)) return;
  setLaunchActive(true);
  $("launch-live").hidden = false;
  $("launch-feed").replaceChildren();
  $("launch-result").hidden = true;
  $("launched-evidence").hidden = true;
  $("launch-live-status").textContent = "Starting run…";
  launchState.seen = 0;
  launchState.total = n_events;
  launchProgress();
  try {
    const { run_id } = await launchRun(scenario, n_events, spec.target);
    $("launch-live-status").textContent = "Queued";
    launchState.runId = run_id;
    $("launch-result").hidden = false;
    streamRun(run_id, {
      onEvent: (payload) => {
        if (launchState.seen === 0) $("launch-live-status").textContent = "Collecting events";
        launchState.seen += 1;
        launchProgress();
        feedLine(payload);
      },
      onDone: (payload) => finishLaunch(payload.status, payload.error),
      onError: () => {
        launchState.disconnected = true;
        $("launch-live-status").textContent = "Live feed disconnected. Checking run status…";
        checkLaunchedRun();
      },
    });
  } catch (error) {
    $("launch-error").hidden = false;
    $("launch-error").textContent = error.message;
    $("launch-live").hidden = true;
    setLaunchActive(false);
  }
});

route();
refresh().then(() => {
  const requested = new URLSearchParams(location.search).get("run");
  if (requested) openRun(requested);
});
loadScenarios();
