/**
 * Recall factory watchdog: the pure evaluator / cooldown planner, plus the real `scripts/recall-factory-watchdog.mts`
 * spawned end to end against a scratch HOME / state / runs dir and a 127.0.0.1 stand-in for the Pino room endpoint.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import {
  evaluateWatchdogState,
  planAlertSends,
  type WatchdogAlertCode,
  type WatchdogLedger,
  type WatchdogSnapshot,
} from '../scripts/recall-factory-watchdog.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI = join(import.meta.dirname, '..', 'scripts', 'recall-factory-watchdog.mts')
const HOUR_MS = 3_600_000
const NOW_MS = Date.parse('2026-12-15T12:00:00Z')

// ---------------------------------------------------------------- pure evaluator

const healthySnapshot: WatchdogSnapshot = {
  nowMs: NOW_MS,
  kernelFpFuzz: { kind: 'ok', source: 'fuzz', value: { ok: true } },
  scoreboard: { kind: 'ok', source: 'board', value: { decoyFp: 0 } },
  flywheel: { kind: 'ok', source: 'fly', value: { decoyFp: 0 } },
  redLock: { kind: 'absent' },
  fleet: {
    kind: 'ok',
    source: 'ticks',
    value: { violatingTicks: 1, since: '2026-12-15T11:00:00Z' },
  },
  morningBrief: {
    kind: 'ok',
    source: 'state',
    value: { startedAtMs: NOW_MS - 11 * HOUR_MS, morningReportWritten: false },
  },
}
const OPTS = { redLockMaxAgeSec: 900 }
const codes = (s: WatchdogSnapshot) => evaluateWatchdogState(s, OPTS).alerts.map(a => a.code)

test('all-healthy snapshot is healthy with no alerts', () => {
  assert.deepEqual(evaluateWatchdogState(healthySnapshot, OPTS), { healthy: true, alerts: [] })
  const absent = { kind: 'absent' } as const
  const empty: WatchdogSnapshot = {
    nowMs: NOW_MS,
    kernelFpFuzz: absent,
    scoreboard: absent,
    flywheel: absent,
    redLock: absent,
    fleet: absent,
    morningBrief: absent,
  }
  assert.deepEqual(evaluateWatchdogState(empty, OPTS), { healthy: true, alerts: [] })
})

test('each anomaly fires exactly its own alert', () => {
  const cases: [Partial<WatchdogSnapshot>, WatchdogAlertCode][] = [
    [{ kernelFpFuzz: { kind: 'ok', source: 'f', value: { ok: false } } }, 'KERNEL_FP_FUZZ_FAILED'],
    [{ scoreboard: { kind: 'ok', source: 'b', value: { decoyFp: 1 } } }, 'LIVE_FP_DETECTED'],
    [{ flywheel: { kind: 'ok', source: 'y', value: { decoyFp: 2 } } }, 'LIVE_FP_DETECTED'],
    [
      {
        redLock: {
          kind: 'ok',
          source: 'l',
          value: { token: 'rl-1', activeSinceMs: NOW_MS - 901_000 },
        },
      },
      'RED_LOCK_STALE',
    ],
    [
      { fleet: { kind: 'ok', source: 't', value: { violatingTicks: 2, since: 'x' } } },
      'FLEET_STALLED',
    ],
    [
      {
        morningBrief: {
          kind: 'ok',
          source: 's',
          value: { startedAtMs: NOW_MS - 12 * HOUR_MS, morningReportWritten: false },
        },
      },
      'MORNING_BRIEF_DUE',
    ],
    [
      { fleet: { kind: 'invalid', source: 't', reason: 'not valid JSON' } },
      'WATCHDOG_INPUT_UNREADABLE',
    ],
  ]
  for (const [patch, code] of cases)
    assert.deepEqual(codes({ ...healthySnapshot, ...patch }), [code], code)
})

test('thresholds: fresh red lock, written brief and a pending fleet streak stay quiet', () => {
  assert.deepEqual(
    codes({
      ...healthySnapshot,
      redLock: {
        kind: 'ok',
        source: 'l',
        value: { token: 'rl-1', activeSinceMs: NOW_MS - 900_000 },
      },
      morningBrief: {
        kind: 'ok',
        source: 's',
        value: { startedAtMs: NOW_MS - 20 * HOUR_MS, morningReportWritten: true },
      },
      flywheel: { kind: 'ok', source: 'y', value: { decoyFp: null } },
    }),
    [],
  )
})

test('cooldown suppresses an identical fingerprint and re-fires on a changed one or an elapsed cooldown', () => {
  const [alert] = evaluateWatchdogState(
    { ...healthySnapshot, scoreboard: { kind: 'ok', source: 'b', value: { decoyFp: 1 } } },
    OPTS,
  ).alerts
  const ledger: WatchdogLedger = {
    schema: 'kovo.recall-factory-watchdog-alerts/v1',
    alerts: {
      [alert.key]: {
        lastSentAt: new Date(NOW_MS - 60_000).toISOString(),
        fingerprint: alert.fingerprint,
      },
    },
    redLock: null,
  }
  assert.equal(planAlertSends([alert], ledger, NOW_MS, 3600).due.length, 0)
  assert.equal(planAlertSends([alert], ledger, NOW_MS, 60).due.length, 1)
  const changed = { ...alert, fingerprint: 'scoreboard=2;canary10=0' }
  assert.equal(planAlertSends([changed], ledger, NOW_MS, 3600).due.length, 1)
})

// ---------------------------------------------------------------- real process

type Sandbox = { home: string; state: string; runs: string }

function sandbox(t: TestContext): Sandbox {
  const home = mkdtempSync(join(tmpdir(), 'kovo-recall-watchdog-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const sb = { home, state: join(home, 'state'), runs: join(home, 'runs') }
  mkdirSync(sb.state, { recursive: true })
  mkdirSync(sb.runs, { recursive: true })
  return sb
}

const json = (path: string, value: unknown) => writeFileSync(path, `${JSON.stringify(value)}\n`)
const scoreboard = (decoyFp: number) =>
  `<pino-facts>12 org-bench apps · 11 completed · Exact 5/104 (4.8%) · Below-floor Low 0/1 · ${decoyFp} Decoy FP · ` +
  '$13.79 total · Updated 2026-12-15T05:52:24Z</pino-facts>\n'

function seedHealthy(sb: Sandbox): void {
  json(join(sb.runs, 'kernel-fp-fuzz-latest.json'), { ok: true })
  writeFileSync(join(sb.runs, 'org-bench-scoreboard.md'), scoreboard(0))
  json(join(sb.state, 'recall-flywheel-state.json'), {
    lastCanary10: { sha: 'abc1234', at: '2026-12-15T00:00:00Z', decoyFp: 0 },
  })
  json(join(sb.state, 'fleet-saturation-ticks.json'), {
    schema: 'kovo.fleet-saturation-ticks/v1',
    violatingTicks: 0,
    since: null,
  })
  json(join(sb.runs, 'recall-factory-12h-state.json'), { startedAt: new Date().toISOString() })
}

function seedAnomalies(sb: Sandbox): void {
  json(join(sb.runs, 'kernel-fp-fuzz-latest.json'), { ok: false })
  writeFileSync(join(sb.runs, 'org-bench-scoreboard.md'), scoreboard(1))
  json(join(sb.state, 'fleet-saturation-ticks.json'), {
    schema: 'kovo.fleet-saturation-ticks/v1',
    violatingTicks: 3,
    since: '2026-12-15T08:00:00Z',
  })
  json(join(sb.runs, 'recall-factory-12h-state.json'), {
    startedAt: new Date(Date.now() - 13 * HOUR_MS).toISOString(),
    morningReportWritten: false,
  })
  const lock = join(sb.state, 'main-red.lock')
  writeFileSync(lock, 'reason=merged tree red\nsha=abc1234\n')
  const old = (Date.now() - 20 * 60_000) / 1000
  utimesSync(lock, old, old)
}

/** 127.0.0.1 stand-in for Pino: records every POST body; answers `status`. */
async function pino(t: TestContext, status = 200) {
  const posts: { path: string; body: { text: string } }[] = []
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', d => (raw += d))
    req.on('end', () => {
      posts.push({ path: req.url ?? '', body: JSON.parse(raw) as { text: string } })
      res.writeHead(status, { 'content-type': 'application/json' }).end('{}')
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, posts }
}

async function run(t: TestContext, sb: Sandbox, url: string, extra: readonly string[] = []) {
  const args = ['--state-dir', sb.state, '--runs-dir', sb.runs, '--pino-url', url, ...extra]
  return spawnAsync(t, process.execPath, [CLI, ...args], {
    cwd: sb.home,
    env: { PATH: process.env.PATH, HOME: sb.home },
    timeout: 4000,
  })
}

test('real process: healthy state is completely silent, sends nothing and writes no ledger', async t => {
  const sb = sandbox(t)
  seedHealthy(sb)
  const room = await pino(t)
  const quiet = await run(t, sb, room.url)
  assert.deepEqual([quiet.status, quiet.stdout, quiet.stderr], [0, '', ''])
  const asJson = await run(t, sb, room.url, ['--json'])
  assert.equal(asJson.status, 0)
  assert.deepEqual(JSON.parse(asJson.stdout), {
    action: 'silent',
    healthy: true,
    alerts: [],
    sent: [],
    suppressed: [],
  })
  assert.equal(room.posts.length, 0)
  assert.equal(existsSync(join(sb.state, 'watchdog-alerts.json')), false)
})

test('real process: every anomaly posts once, cooldown suppresses repeats, a changed fingerprint re-fires', async t => {
  const sb = sandbox(t)
  seedAnomalies(sb)
  const room = await pino(t)
  const first = await run(t, sb, room.url, ['--json'])
  assert.equal(first.status, 0, first.stderr)
  const out = JSON.parse(first.stdout) as { action: string; alerts: { code: string }[] }
  assert.equal(out.action, 'posted')
  const all = [
    'KERNEL_FP_FUZZ_FAILED',
    'LIVE_FP_DETECTED',
    'RED_LOCK_STALE',
    'FLEET_STALLED',
    'MORNING_BRIEF_DUE',
  ]
  assert.deepEqual(
    out.alerts.map(a => a.code),
    all,
  )
  assert.equal(room.posts.length, 1)
  assert.equal(room.posts[0].path, '/api/rooms/coordinator/chat')
  for (const code of all) assert.match(room.posts[0].body.text, new RegExp(`- ${code}: `))
  const ledger = JSON.parse(
    readFileSync(join(sb.state, 'watchdog-alerts.json'), 'utf8'),
  ) as WatchdogLedger
  assert.deepEqual(Object.keys(ledger.alerts).sort(), [...all].sort())
  assert.ok(ledger.redLock?.token)

  const repeat = await run(t, sb, room.url)
  assert.deepEqual([repeat.status, repeat.stdout], [0, ''])
  assert.equal(room.posts.length, 1)

  writeFileSync(join(sb.runs, 'org-bench-scoreboard.md'), scoreboard(2))
  const changed = await run(t, sb, room.url, ['--json'])
  assert.deepEqual(JSON.parse(changed.stdout).sent, ['LIVE_FP_DETECTED'])
  assert.equal(room.posts.length, 2)
  assert.match(
    room.posts[1].body.text,
    /^\[Recall factory watchdog\] 1 anomaly:\n- LIVE_FP_DETECTED: .*2 decoy FP/,
  )

  const elapsed = await run(t, sb, room.url, ['--cooldown-sec', '0', '--json'])
  assert.equal(JSON.parse(elapsed.stdout).sent.length, all.length)
  assert.equal(room.posts.length, 3)
})

test('real process: --dry-run reports without posting, refreshing or writing the ledger', async t => {
  const sb = sandbox(t)
  seedAnomalies(sb)
  writeFileSync(
    join(sb.runs, 'recall-factory-12h-live.mjs'),
    "import{writeFileSync}from'node:fs';writeFileSync('refreshed','1')\n",
  )
  const room = await pino(t)
  const r = await run(t, sb, room.url, ['--dry-run'])
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /^\[dry-run\] \[Recall factory watchdog\] 5 anomalies:/)
  assert.equal(room.posts.length, 0)
  assert.equal(existsSync(join(sb.state, 'watchdog-alerts.json')), false)
  assert.equal(existsSync(join(sb.runs, 'refreshed')), false)
})

test('real process: a failed POST exits 1 and records nothing, so the next tick retries', async t => {
  const sb = sandbox(t)
  seedAnomalies(sb)
  const room = await pino(t, 503)
  const r = await run(t, sb, room.url)
  assert.equal(r.status, 1)
  assert.match(r.stderr, /RECALL_FACTORY_WATCHDOG_POST_FAILED .*HTTP 503/)
  assert.equal(room.posts.length, 1)
  assert.equal(existsSync(join(sb.state, 'watchdog-alerts.json')), false)
})

test('real process: unreadable input fails closed; live refresh runs and its failure is non-fatal', async t => {
  const sb = sandbox(t)
  seedHealthy(sb)
  writeFileSync(join(sb.state, 'fleet-saturation-ticks.json'), '{not json')
  writeFileSync(
    join(sb.runs, 'recall-factory-12h-live.mjs'),
    "import{writeFileSync}from'node:fs';writeFileSync('refreshed','1');process.exit(3)\n",
  )
  const room = await pino(t)
  const r = await run(t, sb, room.url, ['--json'])
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /RECALL_FACTORY_LIVE_REFRESH_FAILED .*exit 3/)
  assert.equal(existsSync(join(sb.runs, 'refreshed')), true)
  assert.deepEqual(
    JSON.parse(r.stdout).alerts.map((a: { code: string }) => a.code),
    ['WATCHDOG_INPUT_UNREADABLE'],
  )
  assert.equal(room.posts.length, 1)
})

test('real process: bad flags exit 2 with usage', async t => {
  const sb = sandbox(t)
  const r = await run(t, sb, 'http://127.0.0.1:9', ['--cooldown-sec', '-5'])
  assert.equal(r.status, 2)
  assert.match(r.stderr, /Usage: node scripts\/recall-factory-watchdog\.mts/)
})
