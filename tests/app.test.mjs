import test from "node:test";
import assert from "node:assert/strict";
import { parseNDJSON, analyze } from "../engine.mjs";
import { SAMPLE_NDJSON } from "../sample.mjs";
import { filterEvents, filterAlerts, deriveMetrics, bucketActivity, paginate } from "../app.mjs";

const { events, errors } = parseNDJSON(SAMPLE_NDJSON);
const alerts = analyze(events);

test("KPI counts derive from the actual fictional dataset", () => {
  assert.equal(errors.length, 0);
  assert.deepEqual(deriveMetrics(events, alerts), {
    events: 62, alerts: 5,
    sources: new Set(events.map(e => e.sourceIp)).size,
    critical: 1
  });
  assert.deepEqual(deriveMetrics([], []), { events: 0, alerts: 0, sources: 0, critical: 0 });
});

test("event filters combine kind, severity and text without case sensitivity", () => {
  assert.equal(filterEvents(events, {kind:"auth_failure"}).length, 17);
  const result = filterEvents(events, {query:"DEMO.ADMIN", kind:"auth_failure", severity:"low"});
  assert.ok(result.length >= 5);
  assert.ok(result.every(e => e.username === "demo.admin" && e.kind === "auth_failure" && e.severity === "low"));
  assert.equal(filterEvents(events, {query:"no_matching_fake_needle"}).length, 0);
  const sorted = filterEvents(events);
  assert.ok(sorted.every((e,i) => i === 0 || e.ts <= sorted[i - 1].ts));
});

test("alert filters return real alerts and severity ordering", () => {
  assert.equal(filterAlerts(alerts, {severity:"critical"}).length, 1);
  assert.equal(filterAlerts(alerts, {query:"successful sign-in"}).filter(a => a.rule === "success-after-failures").length, 1);
  assert.equal(filterAlerts(alerts, {query:"nonexistent filter"}).length, 0);
  assert.equal(filterAlerts(alerts)[0].severity,"critical");
});

test("activity bins retain every event and exact authentication failure counts", () => {
  const bins = bucketActivity(events);
  assert.equal(bins.length,12);
  assert.equal(bins.reduce((n,b)=>n+b.events,0),62);
  assert.equal(bins.reduce((n,b)=>n+b.failures,0),17);
  assert.ok(bins.every((b,i) => b.events >= b.failures && b.end > b.start && (i === 0 || b.start === bins[i-1].end)));
  assert.deepEqual(bucketActivity([]),[]);
  const simultaneous = bucketActivity([events[0],events[0]]);
  assert.equal(simultaneous[0].events,2);
  assert.throws(() => bucketActivity(events,0), RangeError);
});

test("pagination caps page size and clamps out-of-range requests", () => {
  assert.equal(paginate(events,1,25).items.length,25);
  assert.equal(paginate(events,2,25).items.length,25);
  const last = paginate(events,99,25);
  assert.equal(last.page,3); assert.equal(last.items.length,12); assert.equal(last.end,62);
  assert.equal(paginate([],9,25).start,0);
  assert.equal(paginate([],9,25).totalPages,1);
});

test("filters treat markup as literal search text", () => {
  const row = {...events[0], message:"<img src=x onerror=alert(1)>"};
  assert.equal(filterEvents([row],{query:"<img"}).length,1);
  assert.equal(filterEvents([row],{query:"<script"}).length,0);
});

test("rule change is deterministic and affects real detection results", () => {
  const strict = analyze(events,{windowMinutes:10,failureThreshold:100});
  assert.equal(strict.length,2);
  assert.ok(strict.every(a=>a.rule==="high-severity-event"));
});