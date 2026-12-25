import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyze, parseNDJSON, MAX_EVENTS, MAX_INPUT_BYTES, DEFAULT_SETTINGS,
} from '../engine.mjs';
import { SAMPLE_NDJSON } from '../sample.mjs';

const base = Date.parse('2026-03-06T08:00:00.000Z');
const record = (minute = 0, overrides = {}) => ({
  ts: new Date(base + minute * 60_000).toISOString(),
  host: 'portal.training.example',
  sourceIp: '192.0.2.44',
  kind: 'auth_failure',
  username: 'demo.user',
  severity: 'low',
  message: 'Synthetic training event.',
  ...overrides,
});
const encode = (...rows) => rows.map((row) => JSON.stringify(row)).join('\n');
function parsed(...rows) {
  const result = parseNDJSON(encode(...rows));
  assert.deepEqual(result.errors, []);
  return result.events;
}
const rules = (events, settings) => analyze(events, settings).map((alert) => alert.rule);
const repeated = 'repeated-auth-failures';
const correlated = 'success-after-failures';
const elevated = 'high-severity-event';

test('default settings are stable and immutable', () => {
  assert.deepEqual(DEFAULT_SETTINGS, { windowMinutes: 10, failureThreshold: 5 });
  assert.ok(Object.isFrozen(DEFAULT_SETTINGS));
});

test('parses CRLF, BOM, blank lines, canonical UTC timestamp and omitted username', () => {
  const row = record(0, { ts: '2026-03-06T08:00:00Z', host: 'PORTAL.training.example' });
  delete row.username;
  const result = parseNDJSON('\uFEFF\r\n' + JSON.stringify(row) + '\r\n\r\n');
  assert.equal(result.errors.length, 0);
  assert.equal(result.events.length, 1);
  assert.deepEqual(result.events[0], {
    id: 'evt-00001',
    ...row,
    username: '',
    host: 'portal.training.example',
    ts: '2026-03-06T08:00:00.000Z',
  });
});

test('rejects malformed and invalid lines without echoing their contents', () => {
  const source = [
    '[', '{"message":"PRIVATE_MARKER"}',
    JSON.stringify(record(0, { sourceIp: '192.0.2.999' })),
    JSON.stringify(record(0, { kind: 'unsupported' })),
    JSON.stringify(record(0, { severity: 'unknown' })),
    JSON.stringify(record(0, { message: 'a'.repeat(513) })),
    JSON.stringify(record(0, { extra: 'PRIVATE_MARKER' })),
    JSON.stringify(record(0, { host: 'bad host' })),
    JSON.stringify(record(0, { username: 4 })),
    '{"message":"PRIVATE_MARKER"',
    JSON.stringify(record(0)),
  ].join('\n');
  const result = parseNDJSON(source);
  assert.equal(result.events.length, 1);
  assert.equal(result.errors.length, 10);
  assert.deepEqual(result.errors.map((e) => e.line), [1,2,3,4,5,6,7,8,9,10]);
  assert.ok(result.errors.every((e) => typeof e.reason === 'string' && !e.reason.includes('PRIVATE_MARKER')));
});

test('rejects invalid dates, timestamp zones, leap seconds and control characters', () => {
  const invalid = [
    record(0, { ts: '2026-02-30T12:00:00Z' }),
    record(0, { ts: '2026-03-06T24:00:00Z' }),
    record(0, { ts: '2026-03-06T08:00:00+00:00' }),
    record(0, { ts: '2026-03-06T08:00:60Z' }),
    record(0, { ts: '2026-03-06T08:00:00Z\n' }),
    record(0, { host: 'portal.example\n' }),
    record(0, { sourceIp: '192.0.2.44\n' }),
    record(0, { sourceIp: '192.0.02.44' }),
    record(0, { message: 'unsafe\u0000control' }),
    record(0, { username: 'unsafe\tcontrol' }),
  ];
  const result = parseNDJSON(encode(...invalid));
  assert.equal(result.events.length, 0);
  assert.equal(result.errors.length, invalid.length);
});

test('rejects explicit bidi controls, separators and formatting controls in evidence without echoing values', () => {
  const codes = [
    ...Array.from({length: 32}, (_, i) => i),
    ...Array.from({length: 33}, (_, i) => 0x7F + i),
    0x061C, 0x200E, 0x200F,
    ...Array.from({length: 7}, (_, i) => 0x2028 + i),
    ...Array.from({length: 10}, (_, i) => 0x2066 + i),
  ];
  for (const field of ['username', 'message']) {
    for (const code of codes) {
      const unsafe = 'EVIDENCE_MARKER' + String.fromCodePoint(code) + 'suffix';
      const input = encode(record(0, {[field]: unsafe}), record(1));
      const result = parseNDJSON(input);
      assert.equal(result.events.length, 1, field + ' U+' + code.toString(16));
      assert.equal(result.errors.length, 1);
      assert.equal(result.errors[0].line, 1);
      assert.ok(!JSON.stringify(result.errors).includes('EVIDENCE_MARKER'));
      assert.equal(result.events[0].message, record(1).message);
    }
  }
});

test('rejects lone UTF-16 surrogates while preserving multilingual and supplementary evidence', () => {
  for (const code of [0xD800, 0xDBFF, 0xDC00, 0xDFFF]) {
    for (const field of ['username','message']) {
      const result = parseNDJSON(encode(record(0, {[field]: 'prefix' + String.fromCharCode(code) + 'suffix'})));
      assert.equal(result.events.length, 0);
      assert.equal(result.errors.length, 1);
    }
  }
  // Ordinary Arabic, Hebrew, Persian ZWNJ, and paired emoji with ZWJ stay intact.
  const username = '\u0645\u062D\u0645\u062F \u05E9\u05DC\u05D5\u05DD \u0645\u06CC\u200C\u0631\u0648\u0645';
  const message = 'Normal evidence: \u{1F469}\u200D\u{1F4BB} \u0627\u0644\u0639\u0631\u0628\u064A\u0629 \u05E2\u05D1\u05E8\u05D9\u05EA \u0939\u093F\u0928\u094D\u0926\u0940';
  const result = parseNDJSON(encode(record(0, {username,message})));
  assert.deepEqual(result.errors, []);
  assert.equal(result.events[0].username, username);
  assert.equal(result.events[0].message, message);
});

test('rejects oversize UTF-8 text, including multibyte content, as a whole', () => {
  const ascii = 'a'.repeat(MAX_INPUT_BYTES + 1);
  const multibyte = 'é'.repeat((MAX_INPUT_BYTES / 2) + 1);
  for (const input of [ascii, multibyte]) {
    const result = parseNDJSON(input);
    assert.equal(result.events.length, 0);
    assert.equal(result.errors.length, 1);
    assert.equal(result.errors[0].line, null);
    assert.match(result.errors[0].reason, /1 MiB/);
  }
});

test('accepts exactly 5000 records and rejects a 5001st nonblank record', () => {
  const row = JSON.stringify(record(0, { message: 'x', host: 'x.example', username: '' }));
  assert.ok(row.length * (MAX_EVENTS + 1) < MAX_INPUT_BYTES);
  const many = Array(MAX_EVENTS).fill(row).join('\n');
  const accepted = parseNDJSON(many + '\n\n');
  assert.equal(accepted.events.length, MAX_EVENTS);
  assert.equal(accepted.errors.length, 0);
  const rejected = parseNDJSON(many + '\n{}');
  assert.equal(rejected.events.length, 0);
  assert.equal(rejected.errors.length, 1);
  assert.match(rejected.errors[0].reason, /5000/);
});

test('handles empty, whitespace-only and nontext input safely', () => {
  for (const input of ['', ' \r\n\t\n']) {
    assert.deepEqual(parseNDJSON(input), { events: [], errors: [] });
  }
  assert.equal(parseNDJSON(null).errors[0].line, null);
  assert.deepEqual(analyze([]), []);
});

test('threshold exact boundary produces one alert; insufficient events do not', () => {
  const four = parsed(record(0), record(1), record(2), record(3));
  assert.deepEqual(analyze(four), []);
  const five = parsed(record(0), record(1), record(2), record(3), record(4));
  const alerts = analyze(five);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].rule, repeated);
  assert.equal(alerts[0].severity, 'medium');
  assert.equal(alerts[0].count, 5);
  assert.deepEqual(alerts[0].eventIds, five.map((e) => e.id));
  assert.equal(alerts[0].startedAt, five[0].ts);
  assert.equal(alerts[0].endedAt, five.at(-1).ts);
});

test('inclusive rolling-window boundary and one millisecond outside', () => {
  const exact = parsed(record(0), record(1));
  assert.deepEqual(rules(exact, { windowMinutes: 1, failureThreshold: 2 }), [repeated]);
  const outside = parsed(record(0), record(1, { ts: new Date(base + 60_001).toISOString() }));
  assert.deepEqual(rules(outside, { windowMinutes: 1, failureThreshold: 2 }), []);
});

test('auth correlation isolates source, host and account; host normalized case', () => {
  const different = parsed(
    record(0, { sourceIp: '192.0.2.1' }),
    record(1, { sourceIp: '192.0.2.2' }),
    record(2, { host: 'other.training.example' }),
    record(3, { username: 'another.user' }),
    record(4),
  );
  assert.deepEqual(analyze(different, { failureThreshold: 2 }), []);
  const sameHost = parsed(record(0), record(1, { host: 'PORTAL.TRAINING.EXAMPLE' }));
  assert.deepEqual(rules(sameHost, { failureThreshold: 2 }), [repeated]);
});

test('success after a threshold consumes failure evidence and is not double correlated', () => {
  const events = parsed(
    record(0), record(1), record(2, { kind: 'auth_success', severity: 'info' }),
    record(3, { kind: 'auth_success', severity: 'info' }),
  );
  const alerts = analyze(events, { failureThreshold: 2 });
  assert.deepEqual(alerts.map((a) => a.rule), [repeated, correlated]);
  const success = alerts[1];
  assert.equal(success.severity, 'high');
  assert.equal(success.count, 3);
  assert.deepEqual(success.eventIds, events.slice(0, 3).map((e) => e.id));
});

test('success must occur inside configured window for the same source, host and account', () => {
  const events = parsed(
    record(0), record(0.5), record(1, { kind: 'auth_success', sourceIp: '192.0.2.99' }),
    record(2, { kind: 'auth_success', severity: 'info' }),
  );
  assert.deepEqual(rules(events, { windowMinutes: 1, failureThreshold: 2 }), [repeated]);
});

test('repeated alert cooldown avoids flooding; later independent episode alerts again', () => {
  const events = parsed(record(0), record(1), record(2), record(3), record(10), record(11), record(12));
  const alerts = analyze(events, { windowMinutes: 5, failureThreshold: 2 });
  assert.deepEqual(alerts.map((a) => a.rule), [repeated, repeated]);
  assert.deepEqual(alerts.map((a) => a.endedAt), [events[1].ts, events[5].ts]);
});

test('a successful sign-in resets repeated-alert cooldown and group history', () => {
  const events = parsed(
    record(0), record(1), record(2, { kind: 'auth_success' }), record(3), record(4),
  );
  assert.deepEqual(rules(events, { failureThreshold: 2 }), [repeated, correlated, repeated]);
});

test('elevated severity detection reports supplied labels without independent inference', () => {
  const events = parsed(
    record(0, { kind: 'security_event', severity: 'medium' }),
    record(1, { kind: 'system_event', severity: 'high' }),
    record(2, { kind: 'security_event', severity: 'critical' }),
  );
  const alerts = analyze(events);
  assert.deepEqual(alerts.map((a) => a.rule), [elevated, elevated]);
  assert.deepEqual(alerts.map((a) => a.severity), ['high', 'critical']);
  assert.deepEqual(alerts.map((a) => a.count), [1, 1]);
  assert.ok(alerts.every((a) => a.startedAt === a.endedAt));
});

test('events sort chronologically; equal timestamps retain original line order', () => {
  const events = parsed(record(2), record(1), record(1, { kind: 'auth_success' }));
  assert.deepEqual(events.map((e) => e.ts), [
    '2026-03-06T08:01:00.000Z', '2026-03-06T08:01:00.000Z', '2026-03-06T08:02:00.000Z',
  ]);
  assert.deepEqual(events.map((e) => e.kind), ['auth_failure', 'auth_success', 'auth_failure']);
  assert.deepEqual(events.map((e) => e.id), ['evt-00001','evt-00002','evt-00003']);
});

test('analysis is deterministic, independent of normalized array order, and nonmutating', () => {
  const events = parsed(record(0), record(1), record(2, { kind: 'auth_success' }));
  const before = JSON.stringify(events);
  const first = analyze(events, { failureThreshold: 2 });
  const second = analyze([...events].reverse(), { failureThreshold: 2 });
  assert.deepEqual(first, second);
  assert.equal(JSON.stringify(events), before);
  assert.equal(new Set(first.map((alert) => alert.id)).size, first.length);
});

test('setting validation rejects nonintegers and out-of-bound values', () => {
  for (const settings of [
    { windowMinutes: 0 }, { windowMinutes: 1441 }, { windowMinutes: '10' },
    { failureThreshold: 1 }, { failureThreshold: 101 }, { failureThreshold: 2.5 },
  ]) assert.throws(() => analyze([], settings), RangeError);
  assert.deepEqual(analyze([], { windowMinutes: 1440, failureThreshold: 100 }), []);
});

test('fictional fixture uses only example hosts and documentation addresses, with stable counts', () => {
  const result = parseNDJSON(SAMPLE_NDJSON);
  assert.deepEqual(result.errors, []);
  assert.equal(result.events.length, 62);
  for (const event of result.events) {
    assert.match(event.host, /\.example$/);
    assert.match(event.sourceIp, /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/);
  }
  const counts = Object.fromEntries(
    ['auth_failure','auth_success','security_event','system_event'].map(
      (k) => [k, result.events.filter((event) => event.kind === k).length],
    ),
  );
  assert.deepEqual(counts, { auth_failure: 17, auth_success: 13, security_event: 13, system_event: 19 });
  const alerts = analyze(result.events);
  assert.deepEqual(alerts.map((a) => a.rule), [repeated, correlated, repeated, elevated, elevated]);
  assert.deepEqual(alerts.map((a) => a.severity), ['medium','high','medium','high','critical']);
  const ids = new Set(result.events.map((e) => e.id));
  assert.ok(alerts.every((a) => a.count === a.eventIds.length && a.eventIds.every((id) => ids.has(id))));
});