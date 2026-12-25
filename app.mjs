import { parseNDJSON, analyze } from "./engine.mjs";
import { SAMPLE_NDJSON } from "./sample.mjs";

const LEVELS = ["info", "low", "medium", "high", "critical"];
const KIND_LABELS = {
  auth_failure: "Auth failure",
  auth_success: "Auth success",
  security_event: "Security event",
  system_event: "System event"
};
const PAGE_SIZE = 25;
const ALERT_PAGE_SIZE = 12;
const MAX_IMPORT_BYTES = 1024 * 1024;
const DEFAULT_RULES = { windowMinutes: 10, failureThreshold: 5 };

const lower = value => String(value ?? "").toLowerCase();
const queryText = value => lower(value).trim().slice(0, 250);
const severityOrder = value => LEVELS.indexOf(value);
const chronological = (a, b) => a.ts.localeCompare(b.ts) || a.id.localeCompare(b.id);

export function filterEvents(events, { query = "", kind = "", severity = "" } = {}) {
  const needle = queryText(query);
  return events.filter(event =>
    (!kind || event.kind === kind) &&
    (!severity || event.severity === severity) &&
    (!needle || [event.ts, event.host, event.sourceIp, event.username,
      event.kind, KIND_LABELS[event.kind], event.severity, event.message]
      .some(value => lower(value).includes(needle)))
  ).sort((a, b) => chronological(b, a));
}

export function filterAlerts(alerts, { query = "", severity = "" } = {}) {
  const needle = queryText(query);
  return alerts.filter(alert => (!severity || alert.severity === severity) &&
    (!needle || [alert.title, alert.rule, alert.summary, alert.host,
      alert.sourceIp, alert.username, alert.severity]
      .some(value => lower(value).includes(needle))))
    .sort((a, b) => severityOrder(b.severity) - severityOrder(a.severity) ||
      b.endedAt.localeCompare(a.endedAt) || a.id.localeCompare(b.id));
}

export function deriveMetrics(events, alerts) {
  return {
    events: events.length,
    alerts: alerts.length,
    sources: new Set(events.map(event => event.sourceIp)).size,
    critical: alerts.filter(alert => alert.severity === "critical").length
  };
}

export function bucketActivity(events, bucketCount = 12) {
  if (!Number.isInteger(bucketCount) || bucketCount < 1 || bucketCount > 48)
    throw new RangeError("Bucket count must be 1 to 48.");
  if (!events.length) return [];
  let first = Infinity, last = -Infinity;
  for (const event of events) {
    const t = Date.parse(event.ts);
    first = Math.min(first, t); last = Math.max(last, t);
  }
  // Minimum span yields valid, non-overlapping bins for simultaneous events.
  const width = Math.max(1000, Math.ceil((last - first + 1) / bucketCount));
  const bins = Array.from({ length: bucketCount }, (_, i) => ({
    start: first + i * width, end: first + (i + 1) * width,
    events: 0, failures: 0
  }));
  for (const event of events) {
    const index = Math.min(bucketCount - 1, Math.floor((Date.parse(event.ts) - first) / width));
    bins[index].events += 1;
    if (event.kind === "auth_failure") bins[index].failures += 1;
  }
  return bins;
}

export function paginate(items, page, size) {
  if (!Number.isInteger(size) || size < 1) throw new RangeError("Invalid page size.");
  const totalPages = Math.max(1, Math.ceil(items.length / size));
  const actualPage = Math.max(1, Math.min(totalPages, Number.isInteger(page) ? page : 1));
  const from = (actualPage - 1) * size;
  return {
    page: actualPage, totalPages,
    items: items.slice(from, from + size),
    start: items.length ? from + 1 : 0,
    end: Math.min(from + size, items.length), total: items.length
  };
}

function initialize() {
  const byId = id => {
    const el = document.getElementById(id);
    if (!el) throw new Error("Missing required dashboard element: " + id);
    return el;
  };
  const ui = Object.fromEntries([
    "dataset-label", "file-input", "reload-demo", "clear-dataset",
    "window-minutes", "failure-threshold", "rule-form",
    "events-count", "alerts-count", "sources-count", "critical-count",
    "activity-chart", "severity-chart", "alert-list", "alert-detail",
    "alert-search", "alert-severity-filter", "alert-result-count",
    "alert-prev", "alert-next", "alert-page",
    "event-search", "kind-filter", "severity-filter", "event-rows", "event-count",
    "event-prev", "event-next", "event-page", "status", "error-list"
  ].map(id => [id, byId(id)]));
  const $ = key => ui[key];
  const state = {
    events: [], alerts: [], rules: { ...DEFAULT_RULES }, mode: "No dataset",
    eventPage: 1, alertPage: 1, selected: null, importVersion: 0
  };

  const make = (tag, className = "", label = null) => {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (label !== null) el.textContent = String(label);
    return el;
  };
  const add = (parent, ...children) => { parent.append(...children); return parent; };
  const svg = (tag, attrs = {}, value = null) => {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, val] of Object.entries(attrs)) el.setAttribute(name, val);
    if (value !== null) el.textContent = String(value);
    return el;
  };
  const status = text => { $("status").textContent = text; };
  const severity = level => {
    const el = make("span", "severity", level);
    el.dataset.severity = level;
    return el;
  };
  const formatTime = ts => ts.replace("T", " ").replace(/Z$/, " UTC");
  const axisTime = ms => new Date(ms).toISOString().slice(11, 16);
  const empty = (target, label) => target.replaceChildren(make(["UL", "OL"].includes(target.tagName) ? "li" : "p", "chart-empty", label));

  function showErrors(errors) {
    const target = $("error-list");
    target.replaceChildren();
    // Never echo the input, parser exception text or file name.
    for (const error of errors.slice(0, 12)) {
      const label = (Number.isInteger(error.line) ? "Line " + error.line + ": " : "") + error.reason;
      target.append(make("li", "import-error", label));
    }
    if (errors.length > 12)
      target.append(make("li", "muted", "Plus " + (errors.length - 12) + " additional rejected lines."));
    target.hidden = !errors.length;
  }

  function chart() {
    const target = $("activity-chart");
    const bins = bucketActivity(state.events);
    if (!bins.length) return empty(target, "No events loaded. Import a local NDJSON file or load the fictional demo.");
    const total = bins.reduce((n, bin) => n + bin.events, 0);
    const failures = bins.reduce((n, bin) => n + bin.failures, 0);
    const largest = Math.max(1, ...bins.map(bin => bin.events));
    const height = 130, top = 14;
    const width = 680, left = 40, right = 12, step = (width - left - right) / bins.length;
    const graph = svg("svg", { viewBox: "0 0 680 183", role: "img", "aria-label":
      total + " events across " + bins.length + " time buckets, including " + failures + " authentication failures." });
    graph.append(svg("title", {}, "Event activity, UTC"));
    graph.append(svg("desc", {}, "Total events in silver; authentication failures highlighted in crimson. Each bin is computed from loaded timestamps."));
    const levels = [...new Set([0, Math.ceil(largest / 2), largest])];
    for (const value of levels) {
      const y = top + height - height * value / largest;
      graph.append(svg("line", { x1: left, x2: width - right, y1: y, y2: y, stroke: "#3a3036", "stroke-dasharray": "3 5" }));
      graph.append(svg("text", { x: left - 10, y: y + 4, fill: "#b7aeb4", "font-size": 11, "text-anchor": "end" }, value));
    }
    bins.forEach((bin, i) => {
      const x = left + i * step + 4, w = step - 8;
      const f = height * bin.failures / largest;
      const other = height * (bin.events - bin.failures) / largest;
      const bottom = top + height;
      const group = svg("g");
      group.append(svg("title", {}, new Date(bin.start).toISOString() + " — " + bin.events +
        " events, " + bin.failures + " failures"));
      if (other > 0) group.append(svg("rect", { x, y: bottom - f - other, width: w,
        height: other, rx: 3, fill: "#a9b1bd", opacity: .8 }));
      if (f > 0) group.append(svg("rect", { x, y: bottom - f, width: w,
        height: f, rx: 3, fill: "#ef3252" }));
      graph.append(group);
      if (i === 0 || i === 4 || i === 8 || i === bins.length - 1)
        graph.append(svg("text", { x: x + w / 2, y: 164, fill: "#b7aeb4",
          "font-size": 11, "text-anchor": "middle" }, axisTime(bin.start)));
    });
    graph.append(svg("text", { x: width - right, y: 178, fill: "#a69ba2",
      "font-size": 10, "text-anchor": "end" }, "UTC"));
    target.replaceChildren(graph);
    const legend = make("div", "chart-legend");
    add(legend, make("span", "", "Other events: " + (total - failures)), make("span", "", "Auth failures: " + failures));
    target.append(legend);
  }

  function severityChart() {
    const target = $("severity-chart"), total = state.alerts.length;
    const fragment = document.createDocumentFragment();
    for (const level of [...LEVELS].reverse()) {
      const count = state.alerts.filter(alert => alert.severity === level).length;
      const row = make("div", "severity-row");
      const label = make("div", "severity-row-label");
      add(label, severity(level), make("span", "severity-count", String(count)));
      const progress = make("progress", "severity-bar");
      progress.max = Math.max(1, total);
      progress.value = count;
      progress.dataset.severity = level;
      progress.setAttribute("aria-label", level + " alerts");
      progress.textContent = count + " of " + total;
      add(row, label, progress);
      fragment.append(row);
    }
    target.replaceChildren(fragment);
  }

  function detail() {
    const target = $("alert-detail");
    const alert = state.alerts.find(item => item.id === state.selected);
    if (!alert) return empty(target, "Select an alert to inspect its rule and matching event evidence.");
    const header = make("div", "detail-header");
    add(header, severity(alert.severity), make("h3", "", alert.title));
    const summary = make("p", "detail-summary", alert.summary);
    const fields = [
      ["Rule", alert.rule], ["Host", alert.host], ["Source", alert.sourceIp],
      ["User", alert.username || "—"], ["First event", formatTime(alert.startedAt)],
      ["Last event", formatTime(alert.endedAt)], ["Evidence", String(alert.count)]
    ];
    const meta = make("dl", "detail-meta");
    for (const [key, value] of fields) { add(meta, make("dt", "", key), make("dd", "", value)); }
    const ids = new Set(alert.eventIds);
    const evidence = state.events.filter(event => ids.has(event.id)).sort(chronological);
    const panel = make("ol", "detail-evidence");
    const capped = evidence.length > 50 ? [...evidence.slice(0, 25), ...evidence.slice(-25)] : evidence;
    for (const event of capped) {
      const li = make("li", "detail-evidence-line");
      const lineHeader = make("div", "detail-evidence-header");
      add(lineHeader, make("time", "muted", formatTime(event.ts)), severity(event.severity));
      add(li, lineHeader, make("strong", "", KIND_LABELS[event.kind]), make("p", "", event.message));
      panel.append(li);
    }
    const evidenceTitle = make("h4", "", "Evidence timeline · " + evidence.length + " matched");
    target.replaceChildren(header, summary, meta, evidenceTitle);
    if (evidence.length > 50) target.append(make("p", "muted", "Showing first and last 25 events. Use the event table to review additional evidence."));
    target.append(panel);
  }

  function alertRows() {
    const items = filterAlerts(state.alerts, {
      query: $("alert-search").value, severity: $("alert-severity-filter").value
    });
    const page = paginate(items, state.alertPage, ALERT_PAGE_SIZE);
    state.alertPage = page.page;
    // Selected detail always belongs to the current filtered queue.
    if (!page.items.some(item => item.id === state.selected)) state.selected = page.items[0]?.id ?? null;
    $("alert-result-count").textContent = String(page.total) + " matching alerts";
    $("alert-page").textContent = "Page " + page.page + " / " + page.totalPages;
    $("alert-prev").disabled = page.page <= 1;
    $("alert-next").disabled = page.page >= page.totalPages;
    const target = $("alert-list");
    target.replaceChildren();
    if (!page.total) empty(target, state.alerts.length ? "No alerts match these filters." : "No alerts for the loaded events and current rules.");
    for (const alert of page.items) {
      const button = make("button", "alert-item");
      button.type = "button";
      button.setAttribute("aria-pressed", String(alert.id === state.selected));
      button.dataset.alertId = alert.id;
      const head = make("div", "alert-item-head");
      add(head, severity(alert.severity), make("time", "muted", formatTime(alert.endedAt)));
      add(button, head, make("strong", "", alert.title),
        make("span", "alert-meta muted", alert.host + " · " + alert.sourceIp),
        make("span", "alert-meta muted", String(alert.count) + (alert.count === 1 ? " related event" : " related events")));
      button.addEventListener("click", () => {
        state.selected = alert.id;
        for (const choice of target.querySelectorAll("button[data-alert-id]"))
          choice.setAttribute("aria-pressed", String(choice.dataset.alertId === alert.id));
        detail();
      });
      if (target.tagName === "UL" || target.tagName === "OL") target.append(add(make("li"), button));
      else target.append(button);
    }
    detail();
  }

  function eventRows() {
    const events = filterEvents(state.events, {
      query: $("event-search").value, kind: $("kind-filter").value, severity: $("severity-filter").value
    });
    const page = paginate(events, state.eventPage, PAGE_SIZE);
    state.eventPage = page.page;
    $("event-count").textContent = page.total
      ? "Showing " + page.start + "–" + page.end + " of " + page.total + " events"
      : "0 matching events";
    $("event-page").textContent = "Page " + page.page + " / " + page.totalPages;
    $("event-prev").disabled = page.page <= 1;
    $("event-next").disabled = page.page >= page.totalPages;
    const target = $("event-rows");
    target.replaceChildren();
    if (!page.total) {
      const cell = make("td", "muted", "No matching events.");
      cell.colSpan = 7;
      target.append(add(make("tr"), cell));
      return;
    }
    for (const event of page.items) {
      const row = make("tr");
      add(row,
        make("td", "event-time", formatTime(event.ts)),
        make("td", "event-host", event.host),
        make("td", "event-source", event.sourceIp),
        make("td", "event-user", event.username || "—"),
        add(make("td"), make("span", "event-kind", KIND_LABELS[event.kind])),
        add(make("td"), severity(event.severity)),
        make("td", "event-message", event.message));
      target.append(row);
    }
  }

  function resetFilters() {
    for (const key of ["event-search", "kind-filter", "severity-filter", "alert-search", "alert-severity-filter"])
      $(key).value = "";
    state.eventPage = 1; state.alertPage = 1; state.selected = null;
  }

  function recalculate() {
    state.alerts = analyze(state.events, state.rules);
    const stats = deriveMetrics(state.events, state.alerts);
    $("dataset-label").textContent = state.mode;
    $("events-count").textContent = String(stats.events);
    $("alerts-count").textContent = String(stats.alerts);
    $("sources-count").textContent = String(stats.sources);
    $("critical-count").textContent = String(stats.critical);
    chart(); severityChart(); alertRows(); eventRows();
  }

  function load(text, mode, allowEmpty = false) {
    const result = parseNDJSON(text);
    showErrors(result.errors);
    if (!result.events.length && !allowEmpty) {
      status("No valid events imported. The current dataset is unchanged.");
      return;
    }
    state.events = result.events;
    state.mode = mode;
    resetFilters();
    recalculate();
    status(state.events.length + " events loaded; " + state.alerts.length + " alerts matched." +
      (result.errors.length ? " " + result.errors.length + " invalid lines rejected." : "") +
      " Data remains in this browser session only.");
  }

  function demo() {
    state.importVersion++;
    $("file-input").value = "";
    load(SAMPLE_NDJSON, "Fictional demonstration");
  }

  $("reload-demo").addEventListener("click", demo);
  $("clear-dataset").addEventListener("click", () => {
    state.importVersion++;
    $("file-input").value = "";
    state.events = []; state.mode = "No dataset";
    resetFilters(); showErrors([]); recalculate();
    status("Dataset cleared from application memory.");
  });
  $("file-input").addEventListener("change", async event => {
    const file = event.target.files?.[0];
    if (!file) return;
    const current = ++state.importVersion;
    // The application never sends the file or its name to the local static server.
    if (file.size > MAX_IMPORT_BYTES) {
      showErrors([{line: null, reason: "File exceeds the 1 MiB local import limit."}]);
      status("Import rejected. The current dataset is unchanged.");
      event.target.value = ""; return;
    }
    try {
      const text = await file.text();
      if (current !== state.importVersion) return;
      load(text, "Imported local dataset");
    } catch {
      if (current === state.importVersion) {
        showErrors([{line: null, reason: "The selected file could not be read."}]);
        status("Import failed. The current dataset is unchanged.");
      }
    } finally {
      if (current === state.importVersion) event.target.value = "";
    }
  });

  $("rule-form").addEventListener("submit", event => {
    event.preventDefault();
    const windowMinutes = Number($("window-minutes").value);
    const failureThreshold = Number($("failure-threshold").value);
    if (!Number.isInteger(windowMinutes) || windowMinutes < 1 || windowMinutes > 1440 ||
        !Number.isInteger(failureThreshold) || failureThreshold < 2 || failureThreshold > 100) {
      status("Choose an integer window of 1–1440 minutes and a threshold of 2–100 failures.");
      return;
    }
    state.rules = { windowMinutes, failureThreshold };
    state.alertPage = 1; state.selected = null;
    recalculate();
    status("Rules updated: " + state.alerts.length + " matching alerts. Analysis is deterministic and local.");
  });
  for (const key of ["event-search", "kind-filter", "severity-filter"])
    $(key).addEventListener(key === "event-search" ? "input" : "change", () => { state.eventPage = 1; eventRows(); });
  for (const key of ["alert-search", "alert-severity-filter"])
    $(key).addEventListener(key === "alert-search" ? "input" : "change", () => { state.alertPage = 1; alertRows(); });
  $("event-prev").addEventListener("click", () => { state.eventPage--; eventRows(); });
  $("event-next").addEventListener("click", () => { state.eventPage++; eventRows(); });
  $("alert-prev").addEventListener("click", () => { state.alertPage--; state.selected = null; alertRows(); });
  $("alert-next").addEventListener("click", () => { state.alertPage++; state.selected = null; alertRows(); });
  $("window-minutes").value = String(DEFAULT_RULES.windowMinutes);
  $("failure-threshold").value = String(DEFAULT_RULES.failureThreshold);
  demo();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initialize);
  else initialize();
}