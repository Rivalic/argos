/**
 * Fictional training fixture. Hosts use reserved .example names and every
 * address belongs to the RFC 5737 IPv4 documentation networks. No log was
 * taken from a real host, account, person, or network.
 */
const start = Date.parse('2026-03-06T08:00:00Z');
const timestamp = (minutes) => new Date(start + minutes * 60_000).toISOString();

const routine = [
  ['system_event', 'info', 'Synthetic health check completed.'],
  ['auth_success', 'info', 'Demo account sign-in recorded.'],
  ['system_event', 'low', 'Training service configuration refreshed.'],
  ['security_event', 'medium', 'Simulated policy check scheduled for review.'],
  ['auth_success', 'info', 'Demo account session established.'],
  ['auth_failure', 'low', 'Single fictional sign-in failure.'],
  ['system_event', 'info', 'Synthetic audit checkpoint completed.'],
  ['security_event', 'low', 'Training simulator reported routine policy evaluation.'],
];
const routineHosts = ['portal.training.example', 'files.training.example', 'gateway.training.example'];
const routineSources = ['192.0.2.12', '198.51.100.23', '203.0.113.34', '192.0.2.56'];
const routineUsers = ['demo.viewer', 'demo.operator', 'demo.reader'];

const rows = Array.from({ length: 48 }, (_, index) => {
  const [kind, severity, message] = routine[index % routine.length];
  return {
    ts: timestamp(index * 2),
    host: routineHosts[index % routineHosts.length],
    sourceIp: routineSources[index % routineSources.length],
    kind,
    username: kind.startsWith('auth_') ? routineUsers[index % routineUsers.length] : '',
    severity,
    message,
  };
});

for (let offset = 0; offset < 5; offset += 1) {
  rows.push({
    ts: timestamp(35 + offset),
    host: 'portal.training.example',
    sourceIp: '192.0.2.44',
    kind: 'auth_failure',
    username: 'demo.admin',
    severity: 'low',
    message: 'Simulated authentication failure for a fictional training account.',
  });
}
rows.push({
  ts: timestamp(41),
  host: 'portal.training.example',
  sourceIp: '192.0.2.44',
  kind: 'auth_success',
  username: 'demo.admin',
  severity: 'info',
  message: 'Simulated sign-in succeeded after preceding fictional failures.',
});

for (let offset = 0; offset < 6; offset += 1) {
  rows.push({
    ts: timestamp(72 + offset),
    host: 'gateway.training.example',
    sourceIp: '198.51.100.72',
    kind: 'auth_failure',
    username: 'demo.guest',
    severity: 'low',
    message: 'Simulated invalid sign-in for repeat-failure training.',
  });
}
rows.push(
  {
    ts: timestamp(79),
    host: 'files.training.example',
    sourceIp: '203.0.113.89',
    kind: 'security_event',
    username: '',
    severity: 'high',
    message: 'Fictional policy-change event supplied with a high severity label.',
  },
  {
    ts: timestamp(88),
    host: 'gateway.training.example',
    sourceIp: '203.0.113.95',
    kind: 'system_event',
    username: '',
    severity: 'critical',
    message: 'Synthetic integrity-monitor exception supplied with a critical severity label.',
  },
);

rows.sort((a, b) => a.ts.localeCompare(b.ts, 'en'));
export const SAMPLE_NDJSON = rows.map((row) => JSON.stringify(row)).join('\n') + '\n';