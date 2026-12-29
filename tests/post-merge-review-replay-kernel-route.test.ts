/**
 * `check-post-merge-review.mts --replay-errors` routes each errored review to its own lane (post-merge-review-replay-
 * child.mts). Incident 2026-12-20: four orphaned `kernel-r305-*` reviews replayed through the generic range review,
 * which wrote fresh `rv-` rows, never the kernel ids, and every replay ended `review_failed: replay child exit 0
 * without an outcome`. Now:
 *   (a) a `kernel-*` id spawns the kernel lane's `run` argv with its ledger pending / base / head (no `rv-` row);
 *   (b) an `rv-` id still spawns the range review;
 *   (c) a child that exits 0 without ledgering an outcome is the typed REPLAY_CHILD_NO_OUTCOME fault (never
 *       `review_failed`), and the kernel review stays errored (R3-05 fail-closed);
 *   (d) an env with no reviewer route is refused up front (real process): the ledger is byte-identical.
 *   (e) the merge train's refusal of an approved closer reaches the next attempt's reviewer (2026-12-28: five approved
 *       closers in a row wrote the same refused corpus case, since each retry started without the refusal).
 *   (f) an errored review whose closer landed by another branch is over: it no longer blocks a release or replays.
 * Spawn is injected (no reviewer, pool or network); the kernel preflight reads a `systemctl` PATH shim.
 */
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../scripts/check-post-merge-review.mts'
import {
  type LedgerRecord,
  appendLedger,
  foldLedger,
  ledgerPath,
  readLedger,
  reviewBlindness,
  reviewIdFor,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { settleReviewsClosedOnMain } from '../scripts/lib/post-merge-review-closed-on-main.mts'
import { closerRefusalLines } from '../scripts/lib/post-merge-review-kernel-settle.mts'
import { foldReviewStates } from '../scripts/lib/post-merge-review-state.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CHECK = join(ROOT, 'scripts/check-post-merge-review.mts')
const KERNEL_CHILD = join(ROOT, 'scripts/lib/kernel-post-merge-review.mts')
const RANGE_CHILD = join(ROOT, 'scripts/lib/post-merge-review.mts')
const [BASE, HEAD, PENDING] = ['a', 'b', 'c'].map(c => c.repeat(40)) as [string, string, string]
const KERNEL_ID = 'kernel-r305-x'
const ROUTE_ENV = [
  ...[
    'ANTHROPIC_API_KEY',
    'ANTHROPIC_AUTH_TOKEN',
    'CLAUDE_CODE_OAUTH_TOKEN',
    'CLAUDE_CODE_USE_BEDROCK',
  ],
  ...[
    'CLAUDE_CODE_USE_VERTEX',
    'CLAUDE_CODE_USE_FOUNDRY',
    'CLAUDE_CONFIG_DIR',
    'KOVO_COMPUTE_POOL',
  ],
  ...[
    'KOVO_CYBER_ENV_FILE',
    'KOVO_OPUS_REVIEW_LOCAL',
    'KOVO_REVIEW_QUEUE_FILE',
    'NODE_TEST_CONTEXT',
  ],
]

/** An errored review (start + orphaned error) the replay selects. */
function errored(reviewId: string, landed: string[], ts: string): LedgerRecord[] {
  const range = { reviewId, base: BASE, head: HEAD, landed }
  return [
    { kind: 'review_started', ...range, ts, backstopSec: 60, reviewer: null },
    {
      ...{ kind: 'review_error', ...range, ts, reason: 'orphaned' },
      ...{ errorClass: 'review_orphaned', gateFailures: [] },
    },
  ]
}

function fixture(t: TestContext, routed: boolean) {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-replay-kroute-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const gate = join(dir, 'gate')
  const bin = join(dir, 'bin')
  mkdirSync(gate, { recursive: true })
  mkdirSync(bin, { recursive: true })
  // The standing consumer unit's PATH (kernel-post-review-preflight.mts) holds the reviewer CLI.
  const shim = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  shim('systemctl', `printf 'LoadState=loaded\\nEnvironment=PATH=${bin}\\n'`)
  shim('claude', 'exit 0')
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const k of ROUTE_ENV) delete env[k]
  Object.assign(env, {
    PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: gate,
  })
  // Presence only: the route check never reads the value.
  if (routed) env.ANTHROPIC_API_KEY = 'presence-only'
  const ledger = ledgerPath(gate)
  return { dir, gate, env, ledger, queue: join(dir, 'train-queue.json') }
}

/** A fake review child: records its argv, optionally ledgers an outcome, then closes with `code`. */
function fakeSpawn(onChild: (argv: string[]) => number) {
  const spawned: string[][] = []
  const spawnChild = ((_cmd: string, args: string[]) => {
    spawned.push(args)
    const child = Object.assign(new EventEmitter(), { unref: () => {}, pid: 4242 })
    const code = onChild(args)
    setImmediate(() => child.emit('close', code, null))
    return child
  }) as unknown as typeof spawn
  const scopeProbe = () => ({
    env: {},
    run: () => ({ status: 1, stdout: '', stderr: '' }),
    platform: 'darwin' as const,
  })
  return { spawned, deps: { spawnChild, scopeProbe } }
}

const replay = (f: ReturnType<typeof fixture>, deps: ReturnType<typeof fakeSpawn>['deps']) =>
  main(
    ['--replay-errors', '--state-dir', f.gate, '--queue', f.queue, '--concurrency', '1'],
    f.env,
    deps,
  )

const flag = (argv: readonly string[], name: string) => argv[argv.indexOf(name) + 1]

test('(a) a kernel id replays via the kernel run argv with its ledger pending/base/head, no rv- row', async t => {
  const f = fixture(t, true)
  appendLedger(f.ledger, errored(KERNEL_ID, [PENDING], '2026-12-20T09:00:00.000Z'))
  const s = fakeSpawn(argv => {
    // The kernel child ledgers its own id's terminal row (as the real child does through commitTerminal).
    appendLedger(f.ledger, [
      {
        ...{
          kind: 'review_error',
          reviewId: KERNEL_ID,
          base: BASE,
          head: HEAD,
          landed: [flag(argv, '--pending-sha')!],
        },
        ...{
          ts: new Date().toISOString(),
          reason: 'pool fuzz infra fault',
          errorClass: 'review_failed',
          gateFailures: [],
        },
      },
    ])
    return 1
  })
  assert.equal(await replay(f, s.deps), 1)
  assert.equal(s.spawned.length, 1)
  const argv = s.spawned[0]!
  assert.equal(argv[0], KERNEL_CHILD)
  assert.ok(!argv.includes(RANGE_CHILD), argv.join(' '))
  assert.equal(argv[1], 'run')
  assert.equal(flag(argv, '--review-id'), 'r305-x')
  assert.equal(flag(argv, '--pending-sha'), PENDING)
  assert.equal(flag(argv, '--base'), BASE)
  assert.equal(flag(argv, '--head'), HEAD)
  assert.equal(flag(argv, '--reviewer'), 'opus')
  const records = readLedger(f.ledger).records
  assert.ok(!records.some(r => 'reviewId' in r && r.reviewId.startsWith('rv-')), 'no rv- row')
  // The claim carries the kernel backstop + route, never the 8-Rule review's.
  const claim = records.filter(r => r.kind === 'review_started' && r.reviewId === KERNEL_ID).at(-1)
  assert.equal(claim?.kind === 'review_started' && claim.reviewer?.kind, 'opus')
  assert.ok(claim?.kind === 'review_started' && claim.backstopSec > 60)
})

test('(b) an rv- id still replays through the range review', async t => {
  const f = fixture(t, true)
  const rid = reviewIdFor(BASE, HEAD)
  appendLedger(f.ledger, errored(rid, ['agents/b1'], '2026-12-20T09:00:00.000Z'))
  const s = fakeSpawn(() => 1)
  await replay(f, s.deps)
  assert.equal(s.spawned.length, 1)
  const argv = s.spawned[0]!
  assert.equal(argv[0], RANGE_CHILD)
  assert.equal(argv[1], 'run')
  assert.equal(flag(argv, '--base'), BASE)
  assert.equal(flag(argv, '--head'), HEAD)
  assert.equal(flag(argv, '--branch'), `agents/b1=${HEAD}`)
})

test('(c) a child exit 0 without an outcome is the typed no-outcome fault, never review_failed', async t => {
  const f = fixture(t, true)
  appendLedger(f.ledger, errored(KERNEL_ID, [PENDING], '2026-12-20T09:00:00.000Z'))
  const s = fakeSpawn(() => 0)
  assert.equal(await replay(f, s.deps), 1)
  const rv = foldLedger(readLedger(f.ledger).records).reviews.find(r => r.reviewId === KERNEL_ID)
  assert.equal(rv?.state, 'error', 'a replay fault never closes a kernel review')
  assert.equal(rv?.errorClass, 'transport_failed')
  assert.match(rv?.reason ?? '', /^REPLAY_CHILD_NO_OUTCOME id=kernel-r305-x: /)
})

test('(d) no reviewer route in the env: refused up front (real process), ledger unchanged', t => {
  const f = fixture(t, false)
  appendLedger(f.ledger, errored(KERNEL_ID, [PENDING], '2026-12-20T09:00:00.000Z'))
  const before = readFileSync(f.ledger, 'utf8')
  const r = spawnSync(
    process.execPath,
    [CHECK, '--replay-errors', '--state-dir', f.gate, '--queue', f.queue],
    {
      cwd: f.dir,
      env: f.env,
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 1, r.stderr)
  const lines = r.stderr.trim().split('\n')
  assert.equal(lines.length, 1, r.stderr)
  assert.match(lines[0]!, /REPLAY_REFUSED no reviewer route configured/)
  assert.equal(readFileSync(f.ledger, 'utf8'), before)
  assert.ok(!existsSync(join(f.gate, 'review-proxy-outage.json')), 'no outage recorded')
  assert.ok(!existsSync(join(f.gate, 'merge-logs')), 'no review log written')
})

test('(e) a refused closer names its failing test to the next attempt; an infra fault names nothing', () => {
  const failure = 'FLAKE_RETRY_FAIL: tests/census.test.ts — failed again in isolation (hard FAIL)'
  const row = "+   'r305-x-tp/before/prb',"
  const stderr = [
    'merge-train-queue: ENQUEUE_AUTOFIX branch=agents/r305-close-x result=clean',
    'merge-train-queue: PRE_ENQUEUE_FAIL branch=agents/r305-close-x reason=tests',
    '-- FAIL tests (last 4 log lines)',
    `   | ${row}`,
    `   | ${failure}`,
    `   | ${failure}`,
    '   | test-slots: 158/159 child spawn(s) waited for a host slot (total 861.6s)',
  ].join('\n')
  const gateFailures = closerRefusalLines(stderr)
  assert.deepEqual(gateFailures, [
    'PRE_ENQUEUE_FAIL branch=agents/r305-close-x reason=tests',
    '-- FAIL tests (last 4 log lines)',
    row,
    failure,
  ])
  assert.deepEqual(closerRefusalLines('merge-train-queue: spawn ssh ETIMEDOUT'), [])

  const [started, error] = errored(KERNEL_ID, [PENDING], '2026-12-28T08:00:00.000Z')
  const refused = { ...error, errorClass: 'review_failed', gateFailures } as LedgerRecord
  const retry = { ...started, ts: '2026-12-28T08:10:00.000Z' } as LedgerRecord
  const next = foldReviewStates([started!, refused, retry]).get(KERNEL_ID)?.attempt
  assert.equal(next?.kind, 'started')
  assert.deepEqual(next?.kind === 'started' && next.priorGateFailures, gateFailures)
})

// ── (f) an errored review main already closed ──

const closedRange = (id: string) => ({
  reviewId: `kernel-${id}`,
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  landed: ['c'.repeat(40)],
})
const startedRow = (id: string, ts: string): LedgerRecord => ({
  kind: 'review_started',
  ...closedRange(id),
  ts,
  backstopSec: 60,
  reviewer: { kind: 'opus' },
})
const erroredRow = (id: string, ts: string): LedgerRecord => ({
  kind: 'review_error',
  ...closedRange(id),
  ts,
  reason: 'enqueue refused',
  errorClass: 'review_failed',
  gateFailures: [],
})
const at = (min: number) => `2026-12-20T10:0${min}:00.000Z`

test('only an errored review that main closed is settled, once, and a new attempt still opens', () => {
  const dir = mkdtempSync(join(tmpdir(), 'closed-on-main-'))
  try {
    const ledger = join(dir, 'reviews.jsonl')
    const ids = ['r-landed', 'r-open', 'r-reopened', 'r-running']
    appendLedger(ledger, [
      ...ids.map(id => startedRow(id, at(0))),
      ...ids.slice(0, 3).map(id => erroredRow(id, at(1))),
    ])
    const scan = {
      open: [{ reviewId: 'r-open' }, { reviewId: 'r-reopened' }],
      closed: [{ reviewId: 'r-landed' }, { reviewId: 'r-reopened' }, { reviewId: 'r-running' }],
    }
    const said: string[] = []
    const settle = () => settleReviewsClosedOnMain(ledger, scan, l => void said.push(l))
    assert.deepEqual(settle(), ['kernel-r-landed'])
    assert.deepEqual(settle(), [], 'a settled review is not settled again')
    assert.equal(said.length, 1)
    const { records } = readLedger(ledger)
    assert.deepEqual(
      reviewBlindness(records).errored.map(r => r.reviewId),
      ['kernel-r-open', 'kernel-r-reopened'],
    )
    assert.equal(foldReviewStates(records).get('kernel-r-running')?.attempt.kind, 'started')
    const again = foldReviewStates([...records, startedRow('r-landed', at(5))])
    assert.equal(again.get('kernel-r-landed')?.attempt.kind, 'started')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('any other skip still leaves an errored review errored', () => {
  const skip = {
    kind: 'review_skipped',
    ...closedRange('r-a'),
    reason: 'range_settled',
    ts: at(2),
  } as const
  const states = foldReviewStates([startedRow('r-a', at(0)), erroredRow('r-a', at(1)), skip])
  assert.equal(states.get('kernel-r-a')?.attempt.kind, 'errored')
})
