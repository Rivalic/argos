/**
 * ARGOS: deterministic, local-only event parsing and rule analysis.
 * This module does not perform any network requests, storage or telemetry.
 */

export const MAX_INPUT_BYTES = 1024 * 1024;
export const MAX_EVENTS = 5000;
export const EVENT_KINDS = Object.freeze([
  'auth_failure', 'auth_success', 'security_event', 'system_event',
]);
export const SEVERITIES = Object.freeze(['info', 'low', 'medium', 'high', 'critical']);
export const DEFAULT_SETTINGS = Object.freeze({ windowMinutes: 10, failureThreshold: 5 });

const allowedFields = new Set([
  'ts', 'host', 'sourceIp', 'kind', 'username', 'severity', 'message',
]);
const hostnamePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
// Reject explicit control/formatting characters that can reorder or split
// evidentiary text, plus ill-formed Unicode. With the Unicode (u) flag, the
// surrogate range matches only lone UTF-16 surrogates, not valid non-BMP pairs.
// Ordinary RTL scripts and script-shaping ZWJ/ZWNJ characters stay intact.
const unsafeDisplay = /[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u2028-\u202E\u2066-\u206F\uD800-\uDFFF]/u;

function validIPv4(value) {
  if (typeof value !== 'string' || unsafeDisplay.test(value)) return false;
  const segments = value.split('.');
  return segments.length === 4 && segments.every(
    (segment) => /^(?:0|[1-9]\d{0,2})$/.test(segment) && Number(segment) <= 255,
  );
}

function canonicalTimestamp(value) {
  // Explicit UTC, no local-zone ambiguity. A component comparison rejects
  // invalid civil dates that Date.parse might otherwise silently normalize.
  if (typeof value !== 'string') return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/.exec(value);
  if (!match || match[0].length !== value.length) return null;
  const expected = `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}.${(match[7] ?? '').padEnd(3, '0')}Z`;
  const ms = Date.parse(expected);
  if (!Number.isFinite(ms)) return null;
  const canonical = new Date(ms).toISOString();
  return canonical === expected ? canonical : null;
}

function boundedString(value, maxLength, { allowEmpty = false } = {}) {
  return (
    typeof value === 'string' &&
    value.length <= maxLength &&
    (allowEmpty || value.trim().length > 0) &&
    !unsafeDisplay.test(value)
  );
}

function validateRecord(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    return { reason: 'Expected a JSON object.' };
  }
  if (Object.keys(input).some((key) => !allowedFields.has(key))) {
    return { reason: 'Unknown field; use the documented schema.' };
  }
  const ts = canonicalTimestamp(input.ts);
  if (!ts) return { reason: 'ts must be a valid ISO 8601 UTC timestamp ending in Z.' };
  if (typeof input.host !== 'string' || unsafeDisplay.test(input.host) || !hostnamePattern.test(input.host)) {
    return { reason: 'host must be 1–100 hostname characters (letters, digits, dots, underscores, hyphens).' };
  }
  if (!validIPv4(input.sourceIp)) return { reason: 'sourceIp must be an IPv4 address in dotted decimal form.' };
  if (!EVENT_KINDS.includes(input.kind)) return { reason: 'kind is not supported.' };
  if (input.username !== undefined && !boundedString(input.username, 80, { allowEmpty: true })) {
    return { reason: 'username must be a string of at most 80 characters without control characters, explicit direction controls or ill-formed Unicode.' };
  }
  if (!SEVERITIES.includes(input.severity)) return { reason: 'severity is not supported.' };
  if (!boundedString(input.message, 512)) {
    return { reason: 'message must be 1–512 characters without control characters, explicit direction controls or ill-formed Unicode.' };
  }
  return {
    event: {
      ts,
      host: input.host.toLowerCase(),
      sourceIp: input.sourceIp,
      kind: input.kind,
      username: input.username ?? '',
      severity: input.severity,
      message: input.message,
    },
  };
}

/**
 * Parse newline-delimited JSON; blank lines are ignored. Invalid records are
 * reported by source line and reason; the original content is not echoed.
 * Oversized text or more than MAX_EVENTS nonblank records is rejected as a
 * whole, rather than returning a misleading partial dataset.
 */
export function parseNDJSON(text) {
  if (typeof text !== 'string') {
    return { events: [], errors: [{ line: null, reason: 'Input must be text.' }] };
  }
  if (text.length > MAX_INPUT_BYTES || new TextEncoder().encode(text).byteLength > MAX_INPUT_BYTES) {
    return { events: [], errors: [{ line: null, reason: 'Input exceeds the 1 MiB UTF-8 limit.' }] };
  }
  const lines = text.replace(/^\uFEFF/, '').split(/\r\n|\r|\n/);
  const rows = [];
  const errors = [];
  let count = 0;
  for (let index = 0; index < lines.length; index += 1) {
    if (!lines[index].trim()) continue;
    count += 1;
    if (count > MAX_EVENTS) {
      return {
        events: [],
        errors: [{ line: null, reason: 'Input exceeds the 5000 nonblank record limit.' }],
      };
    }
    let input;
    try {
      input = JSON.parse(lines[index]);
    } catch {
      errors.push({ line: index + 1, reason: 'Malformed JSON.' });
      continue;
    }
    const result = validateRecord(input);
    if (!result.event) {
      errors.push({ line: index + 1, reason: result.reason });
      continue;
    }
    rows.push({ ...result.event, sourceLine: index + 1 });
  }
  // Source-line order defines ties at exactly the same instant; all other
  // ordering is chronological, independent of input line order.
  rows.sort((a, b) => a.ts.localeCompare(b.ts, 'en') || a.sourceLine - b.sourceLine);
  const events = rows.map(({ sourceLine, ...event }, index) => ({
    id: `evt-${String(index + 1).padStart(5, '0')}`,
    ...event,
  }));
  return { events, errors };
}

function validateSettings(settings) {
  const { windowMinutes = DEFAULT_SETTINGS.windowMinutes, failureThreshold = DEFAULT_SETTINGS.failureThreshold } = settings;
  if (!Number.isInteger(windowMinutes) || windowMinutes < 1 || windowMinutes > 1440) {
    throw new RangeError('windowMinutes must be an integer from 1 to 1440.');
  }
  if (!Number.isInteger(failureThreshold) || failureThreshold < 2 || failureThreshold > 100) {
    throw new RangeError('failureThreshold must be an integer from 2 to 100.');
  }
  return { windowMinutes, failureThreshold };
}

function createAlert(rule, trigger, evidence, severity, title, summary) {
  return {
    id: `alert-${rule}-${trigger.id}`,
    rule,
    title,
    severity,
    summary,
    eventIds: evidence.map((event) => event.id),
    sourceIp: trigger.sourceIp,
    host: trigger.host,
    username: trigger.username ?? '',
    startedAt: evidence[0].ts,
    endedAt: trigger.ts,
    count: evidence.length,
  };
}

/**
 * Analyze normalized events from parseNDJSON. Input is never mutated.
 * The window is inclusive. Failure evidence is grouped by source IP,
 * normalized host and username. A success consumes the preceding failure
 * history for that same group. Repeated-failure alerts have an inclusive
 * per-group cooldown equal to the analysis window, reset after success.
 * No clocks, randomness, remote enrichment or assessment of attacker identity.
 */
export function analyze(events, settings = {}) {
  if (!Array.isArray(events) || events.length > MAX_EVENTS) {
    throw new TypeError('Expected up to 5000 normalized events.');
  }
  const { windowMinutes, failureThreshold } = validateSettings(settings);
  const windowMs = windowMinutes * 60 * 1000;
  const sorted = [...events].sort(
    (a, b) => Date.parse(a.ts) - Date.parse(b.ts) || a.id.localeCompare(b.id, 'en'),
  );
  const groups = new Map();
  const alerts = [];

  for (const event of sorted) {
    // Severity records represent supplied instrumentation, not verified threat
    // intelligence. The rule surfaces them unchanged for review.
    if (event.severity === 'high' || event.severity === 'critical') {
      alerts.push(createAlert(
        'high-severity-event', event, [event], event.severity,
        event.severity === 'critical' ? 'Critical event reported' : 'High-severity event reported',
        'The supplied event has an elevated severity label and should be reviewed.',
      ));
    }
    if (event.kind !== 'auth_failure' && event.kind !== 'auth_success') continue;

    const ms = Date.parse(event.ts);
    const key = JSON.stringify([event.sourceIp, event.host, event.username ?? '']);
    let group = groups.get(key);
    if (!group) {
      group = { failures: [], lastRepeatedAt: null };
      groups.set(key, group);
    }
    while (group.failures.length && ms - Date.parse(group.failures[0].ts) > windowMs) {
      group.failures.shift();
    }

    if (event.kind === 'auth_failure') {
      group.failures.push(event);
      if (group.failures.length >= failureThreshold &&
          (group.lastRepeatedAt === null || ms - group.lastRepeatedAt > windowMs)) {
        const evidence = [...group.failures];
        alerts.push(createAlert(
          'repeated-auth-failures', event, evidence, 'medium',
          'Repeated authentication failures',
          `${evidence.length} failed sign-ins for the same source, host and account within ${windowMinutes} minutes.`,
        ));
        group.lastRepeatedAt = ms;
      }
    } else {
      if (group.failures.length >= failureThreshold) {
        const evidence = [...group.failures, event];
        alerts.push(createAlert(
          'success-after-failures', event, evidence, 'high',
          'Successful sign-in after failures',
          `A successful sign-in followed ${group.failures.length} failed sign-ins for the same source, host and account within ${windowMinutes} minutes.`,
        ));
      }
      group.failures = [];
      group.lastRepeatedAt = null;
    }
  }

  // Deterministic timeline ascending by trigger time and lexical alert id.
  return alerts.sort(
    (a, b) => a.endedAt.localeCompare(b.endedAt, 'en') || a.id.localeCompare(b.id, 'en'),
  );
}